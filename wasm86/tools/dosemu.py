#!/usr/bin/env python3
"""Minimal DOS .COM/.EXE harness on Unicorn for testing wasm86 output off-hardware.

Usage: dosemu.py FILE.{COM,EXE} [ARGS...] [--max N] [--keys STR [--key-ticks N]] [--scan TICK:CODE,...]
                 [--trace] [--profile FILE] [--vram-png FILE] [--text-screen]

Emulates only the DOS and BIOS services the wasm86 runtime uses. Program output
goes to stdout, diagnostics to stderr. Exits with the program's DOS exit code,
or 124 if it did not terminate within --max instructions.
Requires `pip install unicorn`.
"""
import sys
import struct
import argparse
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR, UC_HOOK_CODE, UC_HOOK_INSN, UcError
from unicorn.x86_const import *

PSP = 0x1000
MEM_TOP = 0xA000  # paragraphs (640 KB)

ap = argparse.ArgumentParser()
ap.add_argument("com")
ap.add_argument("cmdline", nargs="*", help="command tail, as typed after the program name")
ap.add_argument("--max", type=int, default=200_000_000)
ap.add_argument("--trace", action="store_true")
ap.add_argument("--keys", default="")
ap.add_argument("--key-ticks", type=int, default=0,
                help="release one queued key every N timer ticks instead of all at once")
ap.add_argument("--text-screen", action="store_true", help="print the 80x25 text screen at the end")
ap.add_argument("--scan", default="",
                help="port 60h scan codes as TICK:CODE pairs (hex code), e.g. 40:1e,42:9e,90:01")
ap.add_argument("--profile", help="write estimated clocks per instruction address here")
ap.add_argument("--vram-png", help="write the mode 13h screen here at the end")
args = ap.parse_args()

uc = Uc(UC_ARCH_X86, UC_MODE_16)
uc.mem_map(0, 0x110000)
img = open(args.com, "rb").read()
uc.mem_write(PSP * 16, b"\xCD\x20")
tail = (" " + " ".join(args.cmdline)).encode() if args.cmdline else b""
uc.mem_write(PSP * 16 + 0x80, bytes([len(tail)]) + tail + b"\r")
scans = sorted((int(t), int(c, 16)) for t, c in (e.split(":") for e in args.scan.split(",") if e))
files = {}
# BDA tick counter
uc.mem_write(0x46C, b"\x00\x00\x00\x00")

if img[:2] == b"MZ":
    if len(img) < 28:
        sys.exit("dosemu: truncated MZ header")
    (last_page, pages, reloc_count, header_paras, min_extra, _max_extra,
     init_ss, init_sp, _checksum, init_ip, init_cs, reloc_off) = struct.unpack_from("<12H", img, 2)
    hdr_bytes = header_paras * 16
    exe_size = pages * 512 if last_page == 0 else (pages - 1) * 512 + last_page
    body_end = min(len(img), exe_size) if pages > 0 else len(img)
    body = bytearray(img[hdr_bytes:body_end])
    load_seg = PSP + 0x10
    for i in range(reloc_count):
        r_off, r_seg = struct.unpack_from("<2H", img, reloc_off + i * 4)
        pos = r_seg * 16 + r_off
        val = struct.unpack_from("<H", body, pos)[0]
        struct.pack_into("<H", body, pos, (val + load_seg) & 0xFFFF)
    uc.mem_write(load_seg * 16, bytes(body))
    cs = (load_seg + init_cs) & 0xFFFF
    ss = (load_seg + init_ss) & 0xFFFF
    for reg, v in ((UC_X86_REG_CS, cs), (UC_X86_REG_IP, init_ip),
                   (UC_X86_REG_DS, PSP), (UC_X86_REG_ES, PSP),
                   (UC_X86_REG_SS, ss), (UC_X86_REG_SP, init_sp)):
        uc.reg_write(reg, v)
    entry_addr = cs * 16 + init_ip
    base_addr = load_seg * 16
    next_free = load_seg + ((len(body) + 15) // 16) + min_extra
else:
    uc.mem_write(PSP * 16 + 0x100, img)
    for reg, v in ((UC_X86_REG_CS, PSP), (UC_X86_REG_DS, PSP), (UC_X86_REG_ES, PSP),
                   (UC_X86_REG_SS, PSP), (UC_X86_REG_SP, 0xFFFE)):
        uc.reg_write(reg, v)
    entry_addr = PSP * 16 + 0x100
    base_addr = PSP * 16
    next_free = PSP + 0x1000
out = bytearray()
keys = list(args.keys.encode())
key_ready_tick = args.key_ticks
exit_code = None
steps = 0


def r(reg):
    return uc.reg_read(reg)


def w(reg, v):
    uc.reg_write(reg, v & 0xFFFF)


def _flag(bit, on):
    fl = r(UC_X86_REG_EFLAGS)
    uc.reg_write(UC_X86_REG_EFLAGS, (fl | bit) if on else (fl & ~bit))


def set_cf(c):
    _flag(0x01, c)


def set_zf_frame(z):
    _flag(0x40, z)


def do_iret():
    # Unicorn's INTR hook runs in place of the IVT dispatch; IP is already past INT.
    pass


def ticks():
    return int.from_bytes(uc.mem_read(0x46C, 4), "little")


def key_ready():
    return bool(keys) and ticks() >= key_ready_tick


SCANCODES = {0x1B: 0x01, 0x0D: 0x1C, 0x20: 0x39, 0x08: 0x0E}
SCANCODES.update({ord(c): 0x02 + i for i, c in enumerate("1234567890")})
for row, first in (("qwertyuiop", 0x10), ("asdfghjkl", 0x1E), ("zxcvbnm", 0x2C)):
    SCANCODES.update({ord(c): first + i for i, c in enumerate(row)})


def key_word(ascii):
    return SCANCODES.get(ascii | 0x20 if 0x41 <= ascii <= 0x5A else ascii, 0) << 8 | ascii


def take_key():
    global key_ready_tick
    key_ready_tick = ticks() + args.key_ticks
    return key_word(keys.pop(0))


def read_asciiz(a):
    b = bytearray()
    while (c := uc.mem_read(a + len(b), 1)[0]) != 0:
        b.append(c)
    return b.decode("latin-1")


def hook_intr(uc, intno, _):
    global next_free, exit_code
    ah = r(UC_X86_REG_AH)
    if intno == 0x21:
        if ah == 0x4A:
            if r(UC_X86_REG_ES) == PSP:
                bx = r(UC_X86_REG_BX)
                if PSP + bx > MEM_TOP:
                    w(UC_X86_REG_AX, 8)
                    w(UC_X86_REG_BX, MEM_TOP - PSP)
                    set_cf(True)
                else:
                    next_free = PSP + bx
                    set_cf(False)
            else:
                set_cf(False)
        elif ah == 0x48:
            bx = r(UC_X86_REG_BX)
            if next_free + bx > MEM_TOP:
                w(UC_X86_REG_AX, 8)
                w(UC_X86_REG_BX, MEM_TOP - next_free)
                set_cf(True)
            else:
                w(UC_X86_REG_AX, next_free)
                next_free += bx
                set_cf(False)
        elif ah == 0x49:
            set_cf(False)
        elif ah == 0x02:
            out.append(r(UC_X86_REG_DL))
        elif ah == 0x09:
            a = r(UC_X86_REG_DS) * 16 + r(UC_X86_REG_DX)
            while True:
                c = uc.mem_read(a, 1)[0]
                if c == ord("$"):
                    break
                out.append(c)
                a += 1
        elif ah == 0x30:
            w(UC_X86_REG_AX, 0x1E03)
            w(UC_X86_REG_BX, 0)
            w(UC_X86_REG_CX, 0)
        elif ah == 0x3D:
            path = read_asciiz(r(UC_X86_REG_DS) * 16 + r(UC_X86_REG_DX))
            try:
                data = open(path, "rb").read()
            except OSError:
                w(UC_X86_REG_AX, 2)
                set_cf(True)
            else:
                handle = 5 + len(files)
                files[handle] = [data, 0]
                w(UC_X86_REG_AX, handle)
                set_cf(False)
        elif ah == 0x3F:
            f = files.get(r(UC_X86_REG_BX))
            if f is None:
                w(UC_X86_REG_AX, 6)
                set_cf(True)
            else:
                data, pos = f
                chunk = data[pos:pos + r(UC_X86_REG_CX)]
                uc.mem_write(r(UC_X86_REG_DS) * 16 + r(UC_X86_REG_DX), chunk)
                f[1] = pos + len(chunk)
                w(UC_X86_REG_AX, len(chunk))
                set_cf(False)
        elif ah == 0x3E:
            ok = files.pop(r(UC_X86_REG_BX), None) is not None
            if not ok:
                w(UC_X86_REG_AX, 6)
            set_cf(not ok)
        elif ah == 0x4C:
            exit_code = r(UC_X86_REG_AL)
            uc.emu_stop()
            return
        else:
            print(f"\n[unhandled INT 21h AH={ah:02X}]", file=sys.stderr)
    elif intno == 0x20:
        exit_code = 0
        uc.emu_stop()
        return
    elif intno == 0x10:
        pass
    elif intno == 0x12:
        w(UC_X86_REG_AX, 640)
    elif intno == 0x16:
        if ah in (0x00, 0x10):
            w(UC_X86_REG_AX, take_key() if keys else 0x1B)
        elif ah in (0x01, 0x11):
            if key_ready():
                w(UC_X86_REG_AX, key_word(keys[0]))
                set_zf_frame(False)
            else:
                set_zf_frame(True)
    elif intno == 0x1A:
        w(UC_X86_REG_CX, 0)
        w(UC_X86_REG_DX, 0)
    else:
        print(f"\n[unhandled INT {intno:02X}h AH={ah:02X}]", file=sys.stderr)
    do_iret()


uc.hook_add(UC_HOOK_INTR, hook_intr)

# An 8 MHz 8088 (see cost()): 18.2 timer ticks and 70 video frames a second.
CPU_HZ = 8_000_000
TICK_CYCLES = CPU_HZ * 10 // 182
FRAME_CYCLES = CPU_HZ // 70
cycles = 0
port_state = {"dac_w": 0, "dac_i": 0}
palette = [(i, i, i) for i in range(256)]
dac = []


def hook_in(uc, port, size, _):
    if port == 0x3DA:
        port_state["reads"] = port_state.get("reads", 0) + 1
        # 70 Hz frames against the 18.2 Hz tick; retrace is the last tenth.
        return 0x08 if cycles % FRAME_CYCLES >= FRAME_CYCLES * 9 // 10 else 0
    if port == 0x60:
        now = ticks()
        return next((c for t, c in reversed(scans) if t <= now), 0)
    return 0


def hook_out(uc, port, size, value, _):
    if port == 0x3C8:
        port_state["dac_w"] = value & 0xFF
        dac.clear()
    elif port == 0x3C9:
        dac.append(value & 0x3F)
        if len(dac) == 3:
            palette[port_state["dac_w"] & 0xFF] = tuple(c * 4 for c in dac)
            port_state["dac_w"] += 1
            dac.clear()


uc.hook_add(UC_HOOK_INSN, hook_in, None, 1, 0, UC_X86_INS_IN)
uc.hook_add(UC_HOOK_INSN, hook_out, None, 1, 0, UC_X86_INS_OUT)

last = []
prof = {} if args.profile else None

MODRM_OPS = set(range(0x00, 0x40)) - {o for o in range(0x00, 0x40) if o & 7 >= 4}
MODRM_OPS |= set(range(0x80, 0x90)) | {0xC4, 0xC5, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF}
STRING_COST = {0xA4: 18, 0xA5: 26, 0xAA: 11, 0xAB: 15, 0xAC: 13, 0xAD: 17, 0xA6: 22, 0xA7: 30, 0xAE: 15, 0xAF: 19}
BRANCHES = set(range(0x70, 0x80)) | {0xE0, 0xE1, 0xE2, 0xE3}


def cost(code):
    """Approximate 8088 clocks: the 8-bit bus makes every instruction byte and
    every byte of data cost about 4 clocks, plus execution time for the slow
    operations. Taken branches add their queue flush in hook_code."""
    i = 0
    while code[i] in (0x26, 0x2E, 0x36, 0x3E, 0xF0, 0xF2, 0xF3):
        i += 1
    op = code[i]
    if op in STRING_COST:
        return STRING_COST[op]  # per iteration; REP runs the hook once per element
    c = 4 * len(code) + 2
    word = 2 if op & 1 or op in (0x8C, 0x8D, 0x8E, 0xC4, 0xC5) else 1
    if op in MODRM_OPS:
        modrm = code[i + 1]
        reg = (modrm >> 3) & 7
        if op in (0xF6, 0xF7) and reg >= 4:
            c += (70, 80, 80, 90)[reg - 4] + 50 * (word - 1)
        if modrm >> 6 != 3 and op != 0x8D:
            rmw = (op < 0x40 and not op & 2 and op & 0x38 != 0x38) or op in (0x86, 0x87, 0xD0, 0xD1, 0xD2, 0xD3) \
                or (0x80 <= op <= 0x83 and reg != 7) or (op in (0xF6, 0xF7) and reg in (2, 3)) \
                or (op in (0xFE, 0xFF) and reg in (0, 1))
            c += 8 + 4 * word * (2 if rmw else 1) + (4 * word if op in (0xC4, 0xC5) else 0)
            if op == 0xFF and reg in (2, 6) or op == 0x8F:
                c += 8
    elif 0x50 <= op <= 0x5F or op in (0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x9C, 0x9D):
        c += 10
    elif op in (0xE8, 0xC3, 0xC2):
        c += 20
    elif op in (0xE9, 0xEB):
        c += 12
    elif 0xA0 <= op <= 0xA3:
        c += 4 * word
    elif op in (0xCD, 0xCF):
        c += 50
    elif op in (0xE4, 0xE5, 0xE6, 0xE7, 0xEC, 0xED, 0xEE, 0xEF):
        c += 6
    return c


costs = {}
prev_branch = None


def hook_code(uc, addr, size, _):
    global steps, cycles, prev_branch
    steps += 1
    if prev_branch is not None and addr != prev_branch:
        cycles += 12
    c = costs.get(addr)
    if c is None:
        code = bytes(uc.mem_read(addr, size))
        op = next(b for b in code if b not in (0x26, 0x2E, 0x36, 0x3E, 0xF0, 0xF2, 0xF3))
        c = costs[addr] = (cost(code), addr + size if op in BRANCHES else None)
    before = cycles
    cycles += c[0]
    prev_branch = c[1]
    last.append(addr)
    if prof is not None:
        prof[addr] = prof.get(addr, 0) + c[0]
    if len(last) > 64:
        last.pop(0)
    if args.trace:
        print(f"{addr - base_addr:04X}", file=sys.stderr)
    if cycles // TICK_CYCLES != before // TICK_CYCLES:
        t = int.from_bytes(uc.mem_read(0x46C, 4), "little") + 1
        uc.mem_write(0x46C, t.to_bytes(4, "little"))


uc.hook_add(UC_HOOK_CODE, hook_code)

try:
    uc.emu_start(entry_addr, 0, count=args.max)
except UcError as e:
    print(f"\n[unicorn error: {e}]", file=sys.stderr)

sys.stdout.write(out.decode("cp437", "replace"))
print(f"\n[exit={exit_code} steps={steps} cycles={cycles} cs:ip={r(UC_X86_REG_CS):04X}:{r(UC_X86_REG_IP):04X} "
      f"sp={r(UC_X86_REG_SP):04X}]", file=sys.stderr)
print(f"[3DAh reads={port_state.get('reads', 0)}]", file=sys.stderr)
if exit_code is None:
    print("[last IPs] " + " ".join(f"{a - base_addr:04X}" for a in last[-24:]), file=sys.stderr)

if args.text_screen:
    text = uc.mem_read(0xB8000, 80 * 25 * 2)
    for row in range(25):
        line = bytes(text[(row * 80 + col) * 2] or 0x20 for col in range(80))
        print(line.decode("cp437").rstrip(), file=sys.stderr)

if args.vram_png:
    import zlib
    vram = uc.mem_read(0xA0000, 320 * 200)
    rows = b"".join(b"\x00" + b"".join(bytes(palette[px]) for px in vram[y*320:(y+1)*320]) for y in range(200))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 320, 200, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
    open(args.vram_png, "wb").write(png)

if prof is not None:
    with open(args.profile, "w") as f:
        for a, n in sorted(prof.items()):
            f.write(f"{a - base_addr:04X} {n}\n")

sys.exit(124 if exit_code is None else exit_code)
