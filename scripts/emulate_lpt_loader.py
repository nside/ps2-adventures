#!/usr/bin/env python3
"""Exercise the hand-entered loader and safe probe in a 16-bit x86 emulator."""

from pathlib import Path

from unicorn import UC_ARCH_X86, UC_HOOK_INTR, UC_HOOK_INSN, UC_MODE_16, Uc, UcError
from unicorn.x86_const import (
    UC_X86_INS_IN,
    UC_X86_REG_AH,
    UC_X86_REG_AL,
    UC_X86_REG_CS,
    UC_X86_REG_CX,
    UC_X86_REG_DS,
    UC_X86_REG_IP,
    UC_X86_REG_SP,
    UC_X86_REG_SS,
)


ROOT = Path(__file__).resolve().parents[1]
SEGMENT = 0x2366
BASE = SEGMENT << 4


def main() -> None:
    loader = (ROOT / "build/lpt_loader.bin").read_bytes()
    probe = (ROOT / "build/lpt_probe.bin").read_bytes()
    payload = probe.ljust(256, b"\xCC")

    emu = Uc(UC_ARCH_X86, UC_MODE_16)
    emu.mem_map(0, 1024 * 1024)
    emu.mem_write(BASE + 0x0100, loader)
    emu.reg_write(UC_X86_REG_CS, SEGMENT)
    # DEBUG leaves general registers unspecified; exercise a dirty CX value.
    emu.reg_write(UC_X86_REG_CX, 0xA5F3)
    # Deliberately start with the wrong DS to verify the loader fixes it.
    emu.reg_write(UC_X86_REG_DS, 0x0000)
    emu.reg_write(UC_X86_REG_SS, SEGMENT)
    emu.reg_write(UC_X86_REG_SP, 0xFFFE)
    emu.reg_write(UC_X86_REG_IP, 0x0100)

    state = {"byte": 0, "bit": 0, "screen": bytearray(), "int3": False}

    def in_port(uc: Uc, port: int, size: int, _user_data: object) -> int:
        assert port == 0x0378 and size == 1
        ip = uc.reg_read(UC_X86_REG_IP)
        byte_index = min(state["byte"], 255)
        bit = (payload[byte_index] >> state["bit"]) & 1
        data = bit << 4  # DTR is wired to LPT D4.

        if ip == 0x011B:  # Low-clock wait: consume one transmitted bit.
            state["bit"] += 1
            if state["bit"] == 8:
                state["bit"] = 0
                state["byte"] += 1
            return data

        # Initial/high-clock waits see RTS on LPT D3 asserted.
        return data | 0x08

    def interrupt(uc: Uc, number: int, _user_data: object) -> None:
        if number == 0x10 and uc.reg_read(UC_X86_REG_AH) == 0x0E:
            state["screen"].append(uc.reg_read(UC_X86_REG_AL))
            return
        if number == 0x03:
            state["int3"] = True
            uc.emu_stop()
            return
        raise AssertionError(f"unexpected interrupt 0x{number:02X}")

    emu.hook_add(UC_HOOK_INSN, in_port, None, 1, 0, UC_X86_INS_IN)
    emu.hook_add(UC_HOOK_INTR, interrupt)
    try:
        emu.emu_start(BASE + 0x0100, BASE + 0x10000, count=2_000_000)
    except UcError:
        ip = emu.reg_read(UC_X86_REG_IP)
        opcode = bytes(emu.mem_read(BASE + ip, 8)).hex(" ")
        raise AssertionError(f"emulation failed at {SEGMENT:04X}:{ip:04X}: {opcode}")

    received = bytes(emu.mem_read(BASE + 0x0140, 256))
    assert received == payload, "loader did not reconstruct the payload exactly"
    assert state["byte"] == 256, f"received only {state['byte']} bytes"
    assert state["int3"], "probe did not return through INT 3"
    screen = state["screen"].decode("ascii")
    assert screen == "\r\nLINK OK - PAYLOAD RECEIVED\r\n"

    print("PASS: loader copied all 256 bytes exactly to CS:0140")
    print("PASS: loader repaired DS from 0000 to CS")
    print(f"PASS: probe printed {screen.strip()!r} and reached INT 3")


if __name__ == "__main__":
    main()
