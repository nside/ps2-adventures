#!/usr/bin/env python3
"""End-to-end 16-bit 8086 Unicorn ELKS verification for `elks_dash` (/bin/dash86).

Tests the compiled ELKS binary (`build/elks/dash86`) combining:
  - ELKS INT 80h BSD TCP sockets (`TcpStream` -> live HTTP `/metrics` telemetry server)
  - Direct IBM MCGA Mode 13h (`320x200x256` VRAM at `0xA0000`, DAC palette `0x3C8`/`0x3C9`)
  - Interactive refresh (`r`) and clean return to Mode 03h text mode (`q`) with `termios` restore
  - PNG framebuffer export via `ElksEmulator.save_vram_png()`
"""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ELKS_EMU_PATH = ROOT / "wasm86" / "tools" / "elks-emu.py"

spec = importlib.util.spec_from_file_location("elks_emu", ELKS_EMU_PATH)
assert spec and spec.loader
elks_emu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elks_emu)

ElksEmulator = elks_emu.ElksEmulator
VirtualSocket = elks_emu.VirtualSocket


class MetricsHttpSocket(VirtualSocket):
    def __init__(self, body: bytes, requests_seen: list[bytes]) -> None:
        self.body = body
        self.requests_seen = requests_seen
        self.rx = bytearray()
        self.tx = bytearray()
        self.responded = False

    def on_send(self, data: bytes) -> None:
        self.rx.extend(data)
        if not self.responded and b"\r\n\r\n" in self.rx:
            self.requests_seen.append(bytes(self.rx))
            self.responded = True
            hdr = (
                b"HTTP/1.0 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Connection: close\r\n\r\n"
            )
            self.tx.extend(hdr + self.body)

    def on_recv(self, max_len: int) -> bytes:
        chunk = bytes(self.tx[:max_len])
        del self.tx[:max_len]
        return chunk


def main() -> int:
    dash_bin = ROOT / "build" / "elks" / "dash86"
    if not dash_bin.is_file():
        print(f"ERROR: {dash_bin} not found; build it first with `make elks-dash`", file=sys.stderr)
        return 1

    requests_seen: list[bytes] = []
    frames = [
        (
            b"host=mac-studio.lan\n"
            b"cpu=42\n"
            b"mem=68\n"
            b"net=37\n"
            b"temp=54\n"
            b"up=4d 12h\n"
            b"clock=11:42:08\n"
            b"msg=SLIP 38400 OK\n"
            b"hist=18,22,25,30,28,35,44,41,38,49,55,52,46,42,40,47,58,64,59,51,45,42,39,42\n"
        ),
        (
            b"host=mac-studio.lan\n"
            b"cpu=79\n"
            b"mem=71\n"
            b"net=63\n"
            b"temp=62\n"
            b"up=4d 12h\n"
            b"clock=11:42:15\n"
            b"msg=PPP 115200 OK\n"
            b"hist=22,25,30,28,35,44,41,38,49,55,52,46,42,40,47,58,64,59,51,45,42,39,42,79\n"
        ),
    ]

    # 1. `--once` over live ELKS TCP -> MCGA Mode 13h framebuffer + PNG dump.
    def factory_once(ip: str, port: int):
        if ip == "10.0.2.2" and port == 8080:
            return MetricsHttpSocket(frames[0], requests_seen)
        return None

    emu1 = ElksEmulator(tcp_factory=factory_once, count_insns=True)
    emu1.load_binary(str(dash_bin), ["dash86", "10.0.2.2", "8080", "--once"])
    rc1 = emu1.run(max_insns=200_000_000)
    assert rc1 == 0, f"Test 1 failed rc={rc1} stderr={emu1.stderr_buf!r}"
    assert len(requests_seen) == 1 and b"GET /metrics HTTP/1.0" in requests_seen[0]
    assert emu1.video_mode == 0x13, f"expected video mode 0x13, got {emu1.video_mode:#x}"

    vram = bytes(emu1.uc.mem_read(0xA0000, 320 * 200))
    distinct_colors = len(set(vram))
    assert distinct_colors >= 12, f"expected rich multi-color MCGA dashboard, got only {distinct_colors} palette indices"

    out_png = os.environ.get("ELKS_DASH_PNG") or os.path.join(tempfile.gettempdir(), "elks_dash_test.png")
    emu1.save_vram_png(out_png)
    png_bytes = Path(out_png).read_bytes()
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n" and len(png_bytes) > 1000
    print(
        f"[PASS] 1. TCP HTTP -> MCGA 13h ({emu1.loaded_format}, {distinct_colors} colors, "
        f"{len(png_bytes)}B PNG, {emu1.insn_count:,} insns, peak {emu1.peak_ram_bytes:,} B)"
    )

    # 2. Interactive refresh (`r`) + quit (`q`) -> 2 TCP fetches, Mode 03h restored, termios restored.
    req_idx = [0]
    requests_2: list[bytes] = []

    def factory_interactive(ip: str, port: int):
        if ip == "10.0.2.2" and port == 9090:
            body = frames[min(req_idx[0], len(frames) - 1)]
            req_idx[0] += 1
            return MetricsHttpSocket(body, requests_2)
        return None

    emu2 = ElksEmulator(
        stdin_bytes=b"rq",
        tcp_factory=factory_interactive,
        count_insns=True,
    )
    emu2.load_binary(str(dash_bin), ["dash86", "10.0.2.2", "9090"])
    rc2 = emu2.run(max_insns=200_000_000)
    assert rc2 == 0, f"Test 2 failed rc={rc2} stderr={emu2.stderr_buf!r}"
    assert len(requests_2) == 2, f"expected initial + refresh TCP fetch, got {len(requests_2)}"
    assert emu2.video_mode == 0x03, f"expected text mode 0x03 restored on quit, got {emu2.video_mode:#x}"
    assert bytes(emu2.termios) == emu2.initial_termios, "termios was not cleanly restored on exit"
    print(
        f"[PASS] 2. Interactive [R]efresh+[Q]uit (2 live TCP syncs, Mode 03h & termios restored, "
        f"{emu2.insn_count:,} insns)"
    )

    print("\nALL ELKS MCGA NETWORK DASHBOARD TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
