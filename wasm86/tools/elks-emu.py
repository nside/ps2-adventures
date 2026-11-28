#!/usr/bin/env python3
"""Unicorn 16-bit 8086 ELKS Linux-8086 emulator for testing wasm86 --format elks binaries off-hardware.

Supports all three ELKS binary formats emitted by wasm86 (matching ELKS v0.9.2 exec.c):
  - Standard 32-byte separate I&D Minix a.out (hlen=32)
  - ELKS medium-model 64-byte Minix a.out (hlen=64, tseg + esh_ftseg)
  - ELKS OS/2 v1.x NE multi-segment executable (MZ + NE, up to MAX_SEGS=5 segments)

Emulates ELKS INT 80h POSIX, termios, fmemalloc/fmemfree, and ktcp AF_INET=0 TCP socket syscalls
with optional in-process virtual filesystem and virtual TCP service hooks (e.g. DNS-over-TCP,
HTTP/1.1, Gopher, OpenSSL ssl.MemoryBIO TLS 1.3, SSH-2) requiring zero host network permissions.

Requires `pip install unicorn`.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import time
import zlib
from typing import Callable, Dict, List, Optional, Tuple

from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR, UC_MODE_16, Uc, UcError
from unicorn.x86_const import (
    UC_X86_INS_IN,
    UC_X86_INS_OUT,
    UC_X86_REG_AX,
    UC_X86_REG_BX,
    UC_X86_REG_CS,
    UC_X86_REG_CX,
    UC_X86_REG_DI,
    UC_X86_REG_DS,
    UC_X86_REG_DX,
    UC_X86_REG_ES,
    UC_X86_REG_IP,
    UC_X86_REG_SI,
    UC_X86_REG_SP,
    UC_X86_REG_SS,
)

# ELKS ABI constants (verified against ELKS v0.9.2 kernel headers)
MINIX_SPLITID = 0x04200301
MINIX_SPLITID_AHISTORICAL = 0x04300301
ELKS_MAX_SEGS = 5
ELKS_AF_INET = 0
ELKS_SOCK_STREAM = 1

SYS_EXIT = 1
SYS_READ = 3
SYS_WRITE = 4
SYS_OPEN = 5
SYS_CLOSE = 6
SYS_IOCTL = 54
SYS_GETTIMEOFDAY = 62
SYS_SELECT = 63
SYS_SOCKET = 75
SYS_BIND = 76
SYS_CONNECT = 79
SYS_SETSOCKOPT = 80
SYS_FMEMALLOC = 82
SYS_FMEMFREE = 83

TCGETS = 0x5401
TCSETS = 0x5402
TIOCGWINSZ = 0x5413

O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0o100
O_TRUNC = 0o1000
O_APPEND = 0o2000

ENOENT = 2
EBADF = 9
ENOMEM = 12
EINVAL = 22
ECONNREFUSED = 111


class VirtualSocket:
    """Base interface for in-process mock TCP connections inside ElksEmulator."""

    def on_send(self, data: bytes) -> None:
        raise NotImplementedError

    def on_recv(self, max_len: int) -> bytes:
        raise NotImplementedError

    def has_readable(self) -> bool:
        return True

    def on_close(self) -> None:
        pass


class MemoryAllocator:
    """First-fit paragraph allocator modeling ELKS main RAM (0x1000..0xA000 = 576 KB)."""

    def __init__(self, start_para: int = 0x1000, end_para: int = 0xA000) -> None:
        self.start_para = start_para
        self.end_para = end_para
        self.allocs: Dict[int, int] = {}  # base_para -> size_paras

    def alloc(self, paras: int) -> Optional[int]:
        if paras <= 0:
            return None
        used = sorted(self.allocs.items())
        cur = self.start_para
        for base, size in used:
            if cur + paras <= base:
                self.allocs[cur] = paras
                return cur
            cur = max(cur, base + size)
        if cur + paras <= self.end_para:
            self.allocs[cur] = paras
            return cur
        return None

    def free(self, seg: int) -> bool:
        return self.allocs.pop(seg, None) is not None

    def used_bytes(self) -> int:
        return sum(self.allocs.values()) * 16

    def free_bytes(self) -> int:
        return (self.end_para - self.start_para) * 16 - self.used_bytes()


class ElksEmulator:
    """Executes ELKS Linux-8086 binaries on Unicorn 16-bit x86."""

    def __init__(
        self,
        *,
        ram_top_para: int = 0xA000,
        stdin_bytes: bytes = b"",
        env: Optional[Dict[str, str]] = None,
        vfs_files: Optional[Dict[str, bytes]] = None,
        tcp_factory: Optional[Callable[[str, int], Optional[VirtualSocket]]] = None,
        strict_elks_bind: bool = True,
        trace_syscalls: bool = False,
        count_insns: bool = False,
    ) -> None:
        self.uc = Uc(UC_ARCH_X86, UC_MODE_16)
        self.uc.mem_map(0, 0x110000)
        self.mm = MemoryAllocator(0x1200, ram_top_para)
        self.stdin_buf = bytearray(stdin_bytes)
        self.stdout_buf = bytearray()
        self.stderr_buf = bytearray()
        self.env = dict(env or {"LOCALIP": "10.0.2.15", "GATEWAY": "10.0.2.2", "DNSIP": "10.0.2.2"})
        self.vfs: Dict[str, bytearray] = {k: bytearray(v) for k, v in (vfs_files or {}).items()}
        self.tcp_factory = tcp_factory
        self.strict_elks_bind = strict_elks_bind
        self.trace_syscalls = trace_syscalls
        self.count_insns = count_insns

        # Termios state (34 bytes: c_iflag, c_oflag, c_cflag, c_lflag, c_line, c_cc[17])
        self.termios = bytearray(struct.pack("<IIIIB17s", 0x0500, 0x0005, 0x00BF, 0x8A3B, 0, b"\x00" * 17))
        self.initial_termios = bytes(self.termios)
        self.winsize = (25, 80)

        self.fds: Dict[int, dict] = {}
        self.next_fd = 3
        self.exit_code: Optional[int] = None
        self.insn_count = 0
        self.syscall_count = 0
        self.peak_ram_bytes = 0
        self.base_time = int(time.time())
        self.fake_usec = 123456
        self.entry_addr = 0
        self.loaded_format = ""
        self.loaded_segments: List[Tuple[str, int, int]] = []

        # IBM MCGA / VGA hardware state (0xA0000 VRAM + 256-color DAC + 0x3DA status)
        self.video_mode = 0x03
        self.palette: List[Tuple[int, int, int]] = self._default_vga_palette()
        self._dac_idx = 0
        self._dac_rgb: List[int] = []
        self._vblank_toggle = 0

    @staticmethod
    def _default_vga_palette() -> List[Tuple[int, int, int]]:
        pal: List[Tuple[int, int, int]] = [
            (0x00, 0x00, 0x00), (0x00, 0x00, 0xAA), (0x00, 0xAA, 0x00), (0x00, 0xAA, 0xAA),
            (0xAA, 0x00, 0x00), (0xAA, 0x00, 0xAA), (0xAA, 0x55, 0x00), (0xAA, 0xAA, 0xAA),
            (0x55, 0x55, 0x55), (0x55, 0x55, 0xFF), (0x55, 0xFF, 0x55), (0x55, 0xFF, 0xFF),
            (0xFF, 0x55, 0x55), (0xFF, 0x55, 0xFF), (0xFF, 0xFF, 0x55), (0xFF, 0xFF, 0xFF),
        ]
        for i in range(16, 256):
            g = ((i - 16) * 255) // 239
            pal.append((g, g, g))
        return pal

    def _track_ram(self) -> None:
        used = self.mm.used_bytes()
        if used > self.peak_ram_bytes:
            self.peak_ram_bytes = used

    def load_binary(self, path_or_bytes: bytes | str, argv: List[str]) -> None:
        img = open(path_or_bytes, "rb").read() if isinstance(path_or_bytes, str) else path_or_bytes
        if len(img) < 32:
            raise ValueError("ELKS binary too short")

        if img[:2] == b"MZ":
            self._load_os2_ne(img, argv)
        else:
            self._load_aout(img, argv)

    def _setup_stack(self, ds_seg: int, end_seg: int, argv: List[str]) -> int:
        # Build ELKS argv/envp block at top of data segment (matching exec.c finalize_exec).
        env_strs = [f"{k}={v}".encode("latin-1") + b"\x00" for k, v in self.env.items()]
        arg_strs = [a.encode("latin-1") + b"\x00" for a in argv]
        n_ptrs = 1 + len(arg_strs) + 1 + len(env_strs) + 1
        ptr_bytes = n_ptrs * 2
        str_blob = b"".join(arg_strs) + b"".join(env_strs)
        total = (ptr_bytes + len(str_blob) + 1) & ~1
        beg_stack = (end_seg - total) & ~1
        if beg_stack < 0x100:
            raise MemoryError("ELKS data segment too small for stack + argv/envp")

        # Write pointers + strings into DS:beg_stack
        cur_str = beg_stack + ptr_bytes
        words = [len(arg_strs)]
        for s in arg_strs:
            words.append(cur_str)
            cur_str += len(s)
        words.append(0)
        for s in env_strs:
            words.append(cur_str)
            cur_str += len(s)
        words.append(0)

        payload = struct.pack(f"<{len(words)}H", *words) + str_blob
        self.uc.mem_write(ds_seg * 16 + beg_stack, payload)
        return beg_stack

    def _load_aout(self, img: bytes, argv: List[str]) -> None:
        magic, hlen, _res, ver, tseg, dseg, bseg, entry, chmem, minstack, _syms = struct.unpack_from(
            "<IBBHIIIIHHI", img, 0
        )
        if magic not in (MINIX_SPLITID, MINIX_SPLITID_AHISTORICAL) or tseg == 0:
            raise ValueError(f"Invalid ELKS a.out magic=0x{magic:08x} tseg={tseg}")
        if hlen not in (32, 48, 64) or ver != 1:
            raise ValueError(f"Unsupported ELKS a.out hlen={hlen} ver={ver}")

        ftseg = 0
        if hlen == 64:
            _tr, _dr, _tb, _db, ftseg, _ftr = struct.unpack_from("<IIIIII", img, 32)
            self.loaded_format = "a.out medium (2 code segs)" if ftseg > 0 else "a.out (hlen=64)"
        else:
            self.loaded_format = "a.out (1 code seg)"

        t_paras = (tseg + 15) >> 4
        ft_paras = (ftseg + 15) >> 4
        code_seg = self.mm.alloc(t_paras + ft_paras)
        if code_seg is None:
            raise MemoryError("ENOMEM allocating ELKS a.out code segment")

        pos = hlen
        self.uc.mem_write(code_seg * 16, img[pos : pos + tseg])
        self.loaded_segments.append(("text", code_seg, tseg))
        pos += tseg
        if ftseg > 0:
            ft_seg = code_seg + t_paras
            self.uc.mem_write(ft_seg * 16, img[pos : pos + ftseg])
            self.loaded_segments.append(("ftext", ft_seg, ftseg))
            pos += ftseg

        stack = minstack or 4096
        heap = chmem or 4096
        env_reserve = 1024
        data_len = ((dseg + bseg + stack + heap + env_reserve) + 15) & ~15
        if data_len > 0xFFF0:
            raise MemoryError(f"ELKS a.out data segment overflow: {data_len}")
        data_seg = self.mm.alloc(data_len >> 4)
        if data_seg is None:
            raise MemoryError("ENOMEM allocating ELKS a.out data segment")
        self.uc.mem_write(data_seg * 16, img[pos : pos + dseg])
        self.uc.mem_write(data_seg * 16 + dseg, b"\x00" * (data_len - dseg))
        self.loaded_segments.append(("data", data_seg, data_len))

        sp = self._setup_stack(data_seg, data_len, argv)
        self._set_initial_regs(code_seg, entry, data_seg, sp)
        self._track_ram()

    def _load_os2_ne(self, img: bytes, argv: List[str]) -> None:
        ext_off = struct.unpack_from("<I", img, 0x3C)[0]
        if ext_off + 64 > len(img) or img[ext_off : ext_off + 2] != b"NE":
            raise ValueError("MZ file is not an ELKS OS/2 NE executable")
        ne = img[ext_off : ext_off + 64]
        prog_flags = ne[0x0C]
        auto_ds, heap_sz, stack_sz, reg_ip, reg_cs, _reg_sp, _reg_ss, num_segs, num_mods = (
            struct.unpack_from("<HHHHHHHHH", ne, 0x0E)
        )
        seg_tbl_off = struct.unpack_from("<H", ne, 0x22)[0]
        align_shift = struct.unpack_from("<H", ne, 0x32)[0]
        target_os = ne[0x36]
        if target_os != 1 or (prog_flags & 0x1F) != 0x02 or num_mods != 0:
            raise ValueError("Unsupported OS/2 NE flags for ELKS")
        if num_segs > ELKS_MAX_SEGS:
            raise ValueError(f"Too many NE segments: {num_segs} > ELKS MAX_SEGS={ELKS_MAX_SEGS}")
        if not (1 <= auto_ds <= num_segs and 1 <= reg_cs <= num_segs):
            raise ValueError("Invalid NE auto_ds or reg_cs")

        self.loaded_format = f"OS/2 NE ({num_segs - 1} code segs + 1 data seg)"
        seg_entries = []
        mm_table: List[int] = []
        auto_data_len = 0

        for idx in range(num_segs):
            off, size, flags, min_alloc = struct.unpack_from("<HHHH", img, ext_off + seg_tbl_off + idx * 8)
            if size == 0 or min_alloc == 0 or min_alloc > 0xFFF0:
                raise ValueError(f"NE seg {idx+1}: invalid size={size} min_alloc={min_alloc}")
            paras = ((min_alloc + 15) & ~15) >> 4
            if idx + 1 == auto_ds:
                h = heap_sz or 4096
                st = stack_sz or 4096
                paras += (st + 1024 + h + 15) >> 4
                if paras >= 0x1000:
                    raise MemoryError("NE auto data segment exceeds 64 KB")
                auto_data_len = paras << 4
            base = self.mm.alloc(paras)
            if base is None:
                raise MemoryError(f"ENOMEM allocating NE segment {idx+1} ({paras*16} B)")
            mm_table.append(base)
            seg_entries.append((off, size, flags, min_alloc, base, paras << 4))
            kind = "data" if (flags & 1) else f"code{idx}"
            self.loaded_segments.append((kind, base, paras << 4))
            if min_alloc > size:
                self.uc.mem_write(base * 16 + size, b"\x00" * (min_alloc - size))

        # Load payloads and apply relocations (matching exec.c lines 715-775)
        for idx, (off, size, flags, _min_alloc, base, _alloc_len) in enumerate(seg_entries):
            fpos = off << align_shift
            self.uc.mem_write(base * 16, img[fpos : fpos + size])
            if flags & 0x0100:  # NESEG_RELOCINFO
                rpos = fpos + size
                (nrel,) = struct.unpack_from("<H", img, rpos)
                rpos += 2
                for _ in range(nrel):
                    src_type, rflags, src_chain, target_seg, _zero, target_off = struct.unpack_from(
                        "<BBHBBH", img, rpos
                    )
                    rpos += 8
                    if (rflags & 3) != 0:
                        raise ValueError(f"Unsupported NE fixup target flags={rflags}")
                    target_base = mm_table[target_seg - 1]
                    if src_type == 2:  # NEFIXSRC_SEGMENT
                        if rflags & 4:
                            raise ValueError("Additive NEFIXSRC_SEGMENT unsupported")
                        self.uc.mem_write(base * 16 + src_chain, struct.pack("<H", target_base))
                    elif src_type == 3:  # NEFIXSRC_FARADDR
                        off_val = target_off
                        if rflags & 4:
                            prev = struct.unpack("<H", self.uc.mem_read(base * 16 + src_chain, 2))[0]
                            off_val = (prev + target_off) & 0xFFFF
                        self.uc.mem_write(base * 16 + src_chain, struct.pack("<HH", off_val, target_base))
                    else:
                        raise ValueError(f"Unsupported NE fixup src_type={src_type}")

        code_seg = mm_table[reg_cs - 1]
        data_seg = mm_table[auto_ds - 1]
        sp = self._setup_stack(data_seg, auto_data_len, argv)
        self._set_initial_regs(code_seg, reg_ip, data_seg, sp)
        self._track_ram()

    def _set_initial_regs(self, cs: int, ip: int, ds: int, sp: int) -> None:
        self.uc.reg_write(UC_X86_REG_CS, cs)
        self.uc.reg_write(UC_X86_REG_IP, ip)
        self.uc.reg_write(UC_X86_REG_DS, ds)
        self.uc.reg_write(UC_X86_REG_ES, ds)
        self.uc.reg_write(UC_X86_REG_SS, ds)
        self.uc.reg_write(UC_X86_REG_SP, sp)
        self.entry_addr = cs * 16 + ip

    def _r(self, reg: int) -> int:
        return self.uc.reg_read(reg) & 0xFFFF

    def _ret_ax(self, val: int) -> None:
        self.uc.reg_write(UC_X86_REG_AX, val & 0xFFFF)

    def _read_ds_asciiz(self, off: int, max_len: int = 256) -> str:
        base = self._r(UC_X86_REG_DS) * 16 + off
        out = bytearray()
        for i in range(max_len):
            b = self.uc.mem_read(base + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("latin-1")

    def _hook_intr(self, uc: Uc, intno: int, _user) -> None:
        if intno == 0x10:
            ax = self._r(UC_X86_REG_AX)
            ah = (ax >> 8) & 0xFF
            al = ax & 0xFF
            if ah == 0x00:
                self.video_mode = al
                if al in (0x13, 0x11):
                    uc.mem_write(0xA0000, b"\x00" * 65536)
            return

        if intno != 0x80:
            self.stderr_buf.extend(f"[elks-emu: unexpected INT 0x{intno:02x}]\n".encode())
            self.exit_code = 254
            uc.emu_stop()
            return

        self.syscall_count += 1
        nr = self._r(UC_X86_REG_AX)
        bx = self._r(UC_X86_REG_BX)
        cx = self._r(UC_X86_REG_CX)
        dx = self._r(UC_X86_REG_DX)
        di = self._r(UC_X86_REG_DI)
        si = self._r(UC_X86_REG_SI)
        ds_base = self._r(UC_X86_REG_DS) * 16

        if self.trace_syscalls:
            print(f"[SYS {nr:2d}] bx={bx:#x} cx={cx:#x} dx={dx:#x} di={di:#x} si={si:#x}", file=sys.stderr)

        if nr == SYS_EXIT:
            self.exit_code = bx & 0xFF
            uc.emu_stop()
            return

        if nr == SYS_READ:
            fd, buf_off, count = bx, cx, dx
            if fd == 0:
                take = min(count, len(self.stdin_buf))
                if take > 0:
                    data = bytes(self.stdin_buf[:take])
                    del self.stdin_buf[:take]
                    uc.mem_write(ds_base + buf_off, data)
                self._ret_ax(take)
                return
            entry = self.fds.get(fd)
            if not entry:
                self._ret_ax(-EBADF)
                return
            if entry["kind"] == "file":
                data = entry["buf"]
                pos = entry["pos"]
                chunk = bytes(data[pos : pos + count])
                entry["pos"] = pos + len(chunk)
                if chunk:
                    uc.mem_write(ds_base + buf_off, chunk)
                self._ret_ax(len(chunk))
                return
            if entry["kind"] == "sock" and entry.get("conn") is not None:
                chunk = entry["conn"].on_recv(count)
                if chunk:
                    uc.mem_write(ds_base + buf_off, chunk)
                self._ret_ax(len(chunk))
                return
            self._ret_ax(-EBADF)
            return

        if nr == SYS_WRITE:
            fd, buf_off, count = bx, cx, dx
            data = bytes(uc.mem_read(ds_base + buf_off, count))
            if fd == 1:
                self.stdout_buf.extend(data)
                self._ret_ax(len(data))
                return
            if fd == 2:
                self.stderr_buf.extend(data)
                self._ret_ax(len(data))
                return
            entry = self.fds.get(fd)
            if not entry:
                self._ret_ax(-EBADF)
                return
            if entry["kind"] == "file":
                pos = entry["pos"]
                buf: bytearray = entry["buf"]
                if pos + len(data) > len(buf):
                    buf.extend(b"\x00" * (pos + len(data) - len(buf)))
                buf[pos : pos + len(data)] = data
                entry["pos"] = pos + len(data)
                self._ret_ax(len(data))
                return
            if entry["kind"] == "sock" and entry.get("conn") is not None:
                entry["conn"].on_send(data)
                self._ret_ax(len(data))
                return
            self._ret_ax(-EBADF)
            return

        if nr == SYS_OPEN:
            path = self._read_ds_asciiz(bx)
            flags = cx
            if path in self.vfs:
                if flags & O_TRUNC:
                    self.vfs[path].clear()
                buf = self.vfs[path]
            elif flags & O_CREAT:
                self.vfs[path] = bytearray()
                buf = self.vfs[path]
            else:
                self._ret_ax(-ENOENT)
                return
            fd = self.next_fd
            self.next_fd += 1
            pos = len(buf) if (flags & O_APPEND) else 0
            self.fds[fd] = {"kind": "file", "path": path, "buf": buf, "pos": pos}
            self._ret_ax(fd)
            return

        if nr == SYS_CLOSE:
            entry = self.fds.pop(bx, None)
            if entry is None:
                self._ret_ax(-EBADF)
                return
            if entry["kind"] == "sock" and entry.get("conn") is not None:
                entry["conn"].on_close()
            self._ret_ax(0)
            return

        if nr == SYS_IOCTL:
            _fd, req, arg_off = bx, cx, dx
            if req == TCGETS:
                uc.mem_write(ds_base + arg_off, bytes(self.termios))
                self._ret_ax(0)
            elif req == TCSETS:
                self.termios = bytearray(uc.mem_read(ds_base + arg_off, 34))
                self._ret_ax(0)
            elif req == TIOCGWINSZ:
                rows, cols = self.winsize
                uc.mem_write(ds_base + arg_off, struct.pack("<HHHH", rows, cols, 0, 0))
                self._ret_ax(0)
            else:
                self._ret_ax(-EINVAL)
            return

        if nr == SYS_GETTIMEOFDAY:
            self.fake_usec = (self.fake_usec + 17321) % 1_000_000
            uc.mem_write(ds_base + bx, struct.pack("<II", self.base_time, self.fake_usec))
            self._ret_ax(0)
            return

        if nr == SYS_SELECT:
            nfds, rfds_off, _wfds_off = bx, cx, dx
            ready = 0
            if rfds_off != 0:
                mask = struct.unpack("<I", uc.mem_read(ds_base + rfds_off, 4))[0]
                out_mask = 0
                for fd in range(min(nfds, 20)):
                    if not (mask & (1 << fd)):
                        continue
                    is_r = False
                    if fd == 0:
                        is_r = len(self.stdin_buf) > 0
                    elif fd in self.fds:
                        ent = self.fds[fd]
                        if ent["kind"] == "sock" and ent.get("conn") is not None:
                            is_r = ent["conn"].has_readable()
                        else:
                            is_r = True
                    if is_r:
                        out_mask |= 1 << fd
                        ready += 1
                uc.mem_write(ds_base + rfds_off, struct.pack("<I", out_mask))
            self._ret_ax(ready)
            return

        if nr == SYS_SOCKET:
            family, stype, _proto = bx, cx, dx
            if family != ELKS_AF_INET or stype != ELKS_SOCK_STREAM:
                self._ret_ax(-EINVAL)
                return
            fd = self.next_fd
            self.next_fd += 1
            self.fds[fd] = {"kind": "sock", "bound": False, "conn": None}
            self._ret_ax(fd)
            return

        if nr == SYS_BIND:
            fd, addr_off, addr_len = bx, cx, dx
            ent = self.fds.get(fd)
            if not ent or ent["kind"] != "sock" or addr_len != 8:
                self._ret_ax(-EINVAL)
                return
            fam = struct.unpack("<H", uc.mem_read(ds_base + addr_off, 2))[0]
            if fam != ELKS_AF_INET:
                self._ret_ax(-EINVAL)
                return
            ent["bound"] = True
            self._ret_ax(0)
            return

        if nr == SYS_CONNECT:
            fd, addr_off, addr_len = bx, cx, dx
            ent = self.fds.get(fd)
            if not ent or ent["kind"] != "sock" or addr_len != 8:
                self._ret_ax(-EINVAL)
                return
            if self.strict_elks_bind and not ent["bound"]:
                self.stderr_buf.extend(b"[elks-emu: connect() without bind() rejected per ELKS af_inet.c]\n")
                self._ret_ax(-EINVAL)
                return
            fam, port_be, b0, b1, b2, b3 = struct.unpack("<HHBBBB", uc.mem_read(ds_base + addr_off, 8))
            if fam != ELKS_AF_INET:
                self._ret_ax(-EINVAL)
                return
            port = ((port_be & 0xFF) << 8) | (port_be >> 8)
            ip = f"{b0}.{b1}.{b2}.{b3}"
            if self.tcp_factory is None:
                self._ret_ax(-ECONNREFUSED)
                return
            conn = self.tcp_factory(ip, port)
            if conn is None:
                self._ret_ax(-ECONNREFUSED)
                return
            ent["conn"] = conn
            self._ret_ax(0)
            return

        if nr == SYS_SETSOCKOPT:
            self._ret_ax(0)
            return

        if nr == SYS_FMEMALLOC:
            paras, seg_ptr_off = bx, cx
            seg = self.mm.alloc(paras)
            if seg is None:
                self._ret_ax(-ENOMEM)
                return
            uc.mem_write(ds_base + seg_ptr_off, struct.pack("<H", seg))
            self._track_ram()
            self._ret_ax(0)
            return

        if nr == SYS_FMEMFREE:
            seg = bx
            if self.mm.free(seg):
                self._ret_ax(0)
            else:
                self._ret_ax(-EINVAL)
            return

        self.stderr_buf.extend(f"[elks-emu: unhandled syscall {nr}]\n".encode())
        self._ret_ax(-EINVAL)

    def _hook_in(self, _uc: Uc, port: int, _size: int, _user) -> int:
        if port == 0x3DA:
            self._vblank_toggle ^= 1
            return 0x08 if self._vblank_toggle else 0x00
        return 0

    def _hook_out(self, _uc: Uc, port: int, _size: int, value: int, _user) -> None:
        if port == 0x3C8:
            self._dac_idx = value & 0xFF
            self._dac_rgb.clear()
        elif port == 0x3C9:
            self._dac_rgb.append(value & 0x3F)
            if len(self._dac_rgb) == 3:
                r, g, b = self._dac_rgb
                self.palette[self._dac_idx & 0xFF] = (
                    (r << 2) | (r >> 4),
                    (g << 2) | (g >> 4),
                    (b << 2) | (b >> 4),
                )
                self._dac_idx = (self._dac_idx + 1) & 0xFF
                self._dac_rgb.clear()

    def save_vram_png(self, path: str) -> None:
        """Dumps MCGA Mode 13h VRAM (`0xA0000`, 320x200) through the active DAC palette to a PNG."""
        vram = self.uc.mem_read(0xA0000, 320 * 200)
        pal = self.palette
        rows = b"".join(
            b"\x00" + b"".join(bytes(pal[px]) for px in vram[y * 320 : (y + 1) * 320])
            for y in range(200)
        )

        def chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        png = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 320, 200, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b"")
        )
        with open(path, "wb") as f:
            f.write(png)

    def _hook_code(self, _uc: Uc, _addr: int, _size: int, _user) -> None:
        self.insn_count += 1

    def run(self, max_insns: int = 500_000_000) -> int:
        self.uc.hook_add(UC_HOOK_INTR, self._hook_intr)
        self.uc.hook_add(UC_HOOK_INSN, self._hook_in, None, 1, 0, UC_X86_INS_IN)
        self.uc.hook_add(UC_HOOK_INSN, self._hook_out, None, 1, 0, UC_X86_INS_OUT)
        if self.count_insns:
            self.uc.hook_add(UC_HOOK_CODE, self._hook_code)
        try:
            self.uc.emu_start(self.entry_addr, 0x10FFFF, count=max_insns)
        except UcError as e:
            cs = self._r(UC_X86_REG_CS)
            ip = self._r(UC_X86_REG_IP)
            ds = self._r(UC_X86_REG_DS)
            sp = self._r(UC_X86_REG_SP)
            self.stderr_buf.extend(
                f"[elks-emu: UcError {e} at CS:IP={cs:04x}:{ip:04x} DS={ds:04x} SP={sp:04x}]\n".encode()
            )
            return 255
        return self.exit_code if self.exit_code is not None else 124


def main() -> int:
    ap = argparse.ArgumentParser(description="Run an ELKS Linux-8086 binary under Unicorn 16-bit 8086.")
    ap.add_argument("binary", help="Path to ELKS a.out or OS/2 NE binary")
    ap.add_argument("args", nargs="*", help="argv[1..] passed to the ELKS binary")
    ap.add_argument("--max", type=int, default=500_000_000, help="Max 8086 instructions (default: 500M)")
    ap.add_argument("--keys", default="", help="Stdin bytes to feed to fd 0")
    ap.add_argument("--env", action="append", default=[], help="KEY=VAL environment entries")
    ap.add_argument("--vfs", action="append", default=[], help="GUEST_PATH=HOST_PATH file mappings")
    ap.add_argument("--trace", action="store_true", help="Trace INT 80h syscalls to stderr")
    ap.add_argument("--stats", action="store_true", help="Print format, RAM, and instruction stats to stderr")
    ap.add_argument("--vram-png", default="", help="Dump 320x200 MCGA VRAM (0xA0000) to PNG on exit")
    ns = ap.parse_args()

    env = {"LOCALIP": "10.0.2.15", "GATEWAY": "10.0.2.2", "DNSIP": "10.0.2.2"}
    for item in ns.env:
        if "=" in item:
            k, v = item.split("=", 1)
            env[k] = v
    vfs: Dict[str, bytes] = {}
    for item in ns.vfs:
        if "=" in item:
            gp, hp = item.split("=", 1)
            vfs[gp] = open(hp, "rb").read()

    emu = ElksEmulator(
        stdin_bytes=ns.keys.encode("latin-1"),
        env=env,
        vfs_files=vfs,
        trace_syscalls=ns.trace,
        count_insns=ns.stats,
    )
    argv = [os.path.basename(ns.binary)] + ns.args
    emu.load_binary(ns.binary, argv)
    rc = emu.run(max_insns=ns.max)
    if emu.stdout_buf:
        sys.stdout.buffer.write(emu.stdout_buf)
        sys.stdout.buffer.flush()
    if emu.stderr_buf:
        sys.stderr.buffer.write(emu.stderr_buf)
    if ns.vram_png:
        emu.save_vram_png(ns.vram_png)
    if ns.stats:
        segs = ", ".join(f"{n}@{b:#x}({s}B)" for n, b, s in emu.loaded_segments)
        print(
            f"[elks-emu] format={emu.loaded_format} rc={rc} syscalls={emu.syscall_count} "
            f"insns={emu.insn_count} peak_ram={emu.peak_ram_bytes}B segs=[{segs}]",
            file=sys.stderr,
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
