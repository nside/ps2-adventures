# PS/2 MCP Server: Spec and Status

Status as of 2026-11-09: **built and passing in the emulator; not yet run on the
real PS/2.** For how to use it, see [ps2-mcp.md](ps2-mcp.md).

## Goal

Let an agent (Claude Code or any MCP client) operate the physical IBM PS/2 Model 25
over COM1: read the screen, type keys, inspect and change memory and ports, move files,
and push and run 8086 binaries. The same server drives 86Box so work can be tested
before it touches the hardware.

The loop this enables: write assembly on the Mac, assemble, push, run on real silicon,
read the result, iterate, with no human at the PS/2 keyboard.

## Non-goals

- Remote reset or power control. A machine that has crashed, or hangs with interrupts
  disabled, needs a human to power-cycle it. (A program that merely loops can be ended
  remotely, see ABORT.)
- A general remote desktop. Screen reads are snapshots, not a stream.
- Speed. Correctness and recoverability come first; the link is 11.5 KB/s.
- Networking (SLIP, mTCP) and the Mac-served disk. Those are separate projects that
  can share the link library.

## What exists

| Piece | Where | Size |
|---|---|---|
| MON25, the 8086 monitor | `src/mon25.asm` | 2,444-byte .COM; 8.0 KB resident |
| Link library (transport, protocol, operations, mock) | `uplink/ps2-link/` | |
| 8086 helper routines the host loads on demand | `uplink/ps2-link/helpers/` | 6 routines, 21 to 203 bytes |
| Command-line tool | `uplink/target/release/ps2-mon` | |
| MCP server, 18 tools | `uplink/ps2-mcp/`, registered in `.mcp.json` | |
| Emulator launcher | `scripts/emu.sh` | |
| Demo written and run through the tools | `src/demos/plasma.asm` | 411 bytes |
| End-to-end test | `scripts/mcp_e2e.py` | 20 checks |

## Constraints that shape the design

| Constraint | Consequence |
|---|---|
| 8086 at 8 MHz, UART without FIFO | About 700 CPU clocks per byte at 115,200. The PS/2 receives with interrupts off in a polled loop of roughly 100 clocks per byte. |
| Timer tick every 55 ms | A host-to-PS/2 frame carries at most 512 payload bytes (about 45 ms with interrupts off). |
| PS/2-to-host direction has no such limit | Replies carry up to 4096 payload bytes and are sent with interrupts enabled. |
| One process can own the serial port | The port is opened exclusively. Run either the MCP server or `ps2-mon`, not both at once. |
| DOS 3.30 is not reentrant | Calls that enter DOS run only when DOS allows it (see "DOS-safe calls"). |
| No remote reset | The monitor never waits forever with interrupts off, re-arms the UART by itself, and reloads from `AUTOEXEC.BAT` after a power cycle. |

## Architecture

```
MCP client (Claude Code)
      | stdio, newline-delimited JSON-RPC
ps2-mcp        tools, safety gates, write log, NASM invocation
      |
ps2-link       transport, framing, retries, screen/file/disk operations
      | serial (USB adapter, or the pty 86Box exposes for COM1)
MON25          resident monitor on the PS/2
```

`uplink/` is one Cargo workspace: the original `ps2-uplink` tool at the root, plus
`ps2-link` (library and the `ps2-mon` binary) and `ps2-mcp`.

## MON25

### Principle

The monitor implements nine primitives and nothing else. Screen capture, file
transfer, palette reads and program launch are composed on the host. Less 8086 code
means fewer ways to wedge a machine nobody can reset remotely.

### Run modes

- `MON25` runs in the foreground and polls COM1 until Esc. Memory, port, interrupt,
  code and file commands work; anything that needs DOS in the foreground (typing
  commands, reading a running program's screen) does not.
- `MON25 /R` stays resident and answers from the COM1 interrupt (IRQ4) while DOS or
  another program runs. Run again, it replaces the resident copy inside the same
  memory block, so an update costs no memory. The interrupt vectors point at three
  jumps at fixed addresses in the monitor's header, not at the handlers, so the
  replacement works even after another resident program has hooked the same
  interrupts on top of it.
- `MON25 /U` removes the resident copy.
- `/1` to `/9` select the baud divisor (1 = 115,200, 2 = 57,600, 3 = 38,400).

### Wire protocol

The host always initiates; the monitor never sends unprompted.

1. Host sends attention, `0xA5`.
2. Monitor disables interrupts and answers ready, `0x5A`.
3. Host sends `cmd u8 | seq u8 | len u16 | payload (0..512) | crc16`.
4. Monitor re-enables interrupts, verifies, executes, and replies
   `0x55 | status u8 | seq u8 | len u16 | payload (0..4096) | crc16`.

- CRC is CRC-16/XMODEM over everything between the lead byte and the CRC.
  Multi-byte fields are little-endian.
- The receive loop times out per byte (about 0.28 s at 8 MHz) and answers
  `BAD_FRAME`.
- A repeated `(cmd, seq)` for a state-changing command returns the cached reply
  without executing again, so the host retries freely.
- Status codes: 0 `OK`, 1 `BAD_FRAME`, 2 `BAD_CMD`, 3 `BUSY`.

### Commands

| Cmd | Name | Request payload | Reply payload |
|---|---|---|---|
| 01 | INFO | none | 28 bytes: version, mode, segment, scratch area, DOS version, InDOS address and value, video mode, limits, image end, idle counter, divisor |
| 02 | PEEK | off, seg, len (up to 4096) | bytes |
| 03 | POKE | off, seg, data (up to 508) | none |
| 04 | IN | port, count (up to 64) | bytes, all from the one port |
| 05 | OUT | port, data | none |
| 06 | INT | number, flags, AX BX CX DX SI DI BP DS ES | the same registers, then FLAGS |
| 07 | CALL | unused, flags, 9 registers, off, seg | as INT; the routine returns with RETF |
| 08 | KEYS | (ASCII, scan code) pairs | count accepted |
| 09 | ABORT | none | none |

### DOS-safe calls

INT and CALL carry a flag saying the call enters DOS or the disk BIOS. In resident
mode such a call runs:

- immediately, if DOS's InDOS and critical-error flags are clear;
- otherwise from the DOS idle interrupt (INT 28h), which fires while DOS waits for
  console input, such as at the prompt;
- otherwise from the timer tick, as soon as the flags clear;
- and if none of that happens within about 2 seconds, the reply is `BUSY`.

While such a call runs, the critical-error handler (INT 24h) is replaced by one that
fails the call, so a missing floppy returns an error instead of stopping at "Abort,
Retry, Ignore?".

### Staying reachable

- **Watchdog.** Once a second the timer hook checks the UART's line settings,
  divisor, interrupt enable, OUT2 line and the interrupt mask, and restores them.
  `HELLO.COM` reprograms COM1 and used to cut the link permanently; now it costs at
  most a second.
- **ABORT.** Terminates the interrupted program as if it had called DOS exit with
  code 255. Refused with `BUSY` while DOS or another interrupt handler is active.
  This is how a looping program is ended remotely. Vectors the program hooked stay
  hooked, so it is a rescue, not a clean exit.
- **First contact.** `ps2-mon bootstrap build/mon25.com` types the monitor into
  `DEBUG < COM1` at 2400 baud. `ps2-mon linktest` then measures how many full-size
  frames need resending at the chosen baud rate.
- **MON25 owns COM1.** A program that uses COM1 itself (such as `BACKUP25.COM`)
  will fight it; remove the monitor with `MON25 /U` first. Its two jobs, the ROM dump
  and the disk image, can now be done through the monitor instead.

## Host-side composition

- **Text screen**: one read of the BIOS data area for mode, size and cursor, one read
  of video memory, decoded from code page 437.
- **Graphics screen**: frame buffer read plus the palette (through a 20-byte routine
  that reads the DAC ports), encoded as PNG. Modes 04h/05h, 06h, 11h and 13h.
- **Files**: helper routines that open, seek, read or write, and close within one
  call, so no handle outlives a call. Writes are verified by a CRC computed on the
  PS/2.
- **Directory listing**: a helper that saves and restores the interrupted program's
  disk transfer area.
- **DOS command**: check that DOS is idle (its idle counter advances over two sample
  windows), type the line, wait for the keyboard buffer to drain and DOS to go idle
  again, then return the screen, or the redirected output file.
- **Disk sectors**: BIOS INT 13h through the scratch buffer, one track run at a time.
- **Disk image** (`ps2-mon image`): a helper reads up to 8 sectors and reports which
  are a single repeated byte; only the others cross the link. The image file is
  written in order, so an interrupted run resumes from the end of the file.

## MCP tools

| Tool | Does | Gate |
|---|---|---|
| `ps2_status` | Target, monitor, DOS, video mode, whether DOS is waiting for input | read-only |
| `ps2_read_screen` | Screen text and cursor, or a PNG in graphics modes | read-only |
| `ps2_type` | Text and named keys; returns the screen afterwards | |
| `ps2_run_command` | One DOS command line; screen or redirected output | needs resident mode |
| `ps2_run_program` | NASM source or a binary: assemble, upload, run, report | system files protected |
| `ps2_abort_program` | End a hung foreground program, back to text mode | |
| `ps2_set_clock` | Set the DOS clock from the Mac (DOS boots in 1980) | |
| `ps2_read_memory` | Hex dump, or save up to 64 KB to a file | read-only |
| `ps2_write_memory` | Write bytes | the monitor's own image needs `force` |
| `ps2_io_read`, `ps2_io_write` | I/O ports | |
| `ps2_call_interrupt` | BIOS or DOS call with registers in and out | DOS console functions refused |
| `ps2_exec_code` | Load machine code into the scratch area and far-call it | |
| `ps2_list_dir`, `ps2_get_file` | Directory listing, file download | read-only |
| `ps2_put_file` | Upload with checksum verification | system files need `--allow-system-files` |
| `ps2_read_sectors` | Raw sectors by cylinder/head/sector | read-only |
| `ps2_write_sectors` | Raw sector write | off unless `--allow-raw-disk`; on hardware also needs a disk image in `backup/` |

When the monitor stops answering, tools return `{"error": "link_down", ...}` with
what to do next, and the server reconnects on the next call. Every state-changing
call is logged with its arguments and outcome to `logs/ps2-mcp.log`.

## What was tested, and how

| Test | Result |
|---|---|
| Unit tests against an in-memory mock monitor (`make test`) | 44 pass: framing, retries, de-duplication, chunking, key tables, screen decoding, disk addressing, DEBUG script, argument handling, safety gates |
| End to end through the MCP server on 86Box (`make e2e`) | 20 of 20 checks |
| 1 MB of memory reads, every read compared | 0 mismatches |
| On the real monitor: retry de-duplication, damaged frame, unknown command, oversize request | correct |
| DOS held busy for 4 s, then 1 s | `BUSY` after 2.5 s; deferred call succeeds after 0.8 s |
| Program that reprograms COM1 | link recovers within a second |
| Looping program in graphics mode | ended by ABORT, DOS prompt back in text mode |
| Update in place three times | same segment, free memory unchanged |
| Update in place while another resident program has hooked the timer and DOS idle interrupts | works; uninstall is correctly refused |
| `MODE COM1:24,N,8,1` typed at the prompt (reprograms the port to 2400 baud) | link back within a second |
| First contact: `DEBUG < COM1`, `ps2-mon bootstrap`, then `MON25 /R` | file byte-identical, monitor answers |
| A 411-byte palette-cycled plasma, uploaded and run through the MCP tools | runs, animates, exits on a key |
| Whole-disk image (41,752 sectors), killed once and resumed | byte-identical to the emulator's disk file; 40,392 blank sectors skipped |
| Link test with full-size frames, at start and after 4 and 8 minutes | 0 damaged frames (a busy Mac produces some; they are resent) |
| Uninstall, foreground mode, Esc | work |
| Emulator stopped mid-session, then restarted | `link_down`, then automatic reconnect |

## What was not tested

- **The real PS/2.** Nothing here has run on the hardware.
- **Receive timing at 115,200.** 86Box hands host bytes to its emulated UART without
  pacing and loses them unless the host leaves about 2 ms between bytes (more when
  the Mac is busy), so the emulator says nothing about the real margin. The estimate
  from instruction timings is 100 to 130 CPU clocks per byte in the receive loop
  against 694 available, about a fivefold margin. `ps2-mon linktest` measures it on
  the real machine.
- **MCGA.** This 86Box build (6.0) has no 8086 Model 25 or Model 30 machine, even
  though the ROM set is installed, so the emulator is a generic 8 MHz XT with a VGA
  card. The 640x480 mode and the palette read are untested against real MCGA.
- **SideKick.** The emulator disk does not have it.

## Differences from the original plan

- The server speaks JSON-RPC directly instead of using the `rmcp` SDK. The serial work
  is blocking and single-threaded, and this avoids an async runtime.
- No Unicorn-based tests; the mock covers the protocol and 86Box covers the 8086 code.
- The resident size is 8.0 KB, not 2 KB: 4.6 KB of that is the scratch buffer that
  makes 4 KB file chunks possible, and 1 KB is the stack that BIOS disk calls run on.
- Added: ABORT, the UART watchdog, clock setting, update in place, the link test,
  resumable disk imaging, and a DEBUG bootstrap that works over a pty as well as a
  real port.
- On the emulator the host paces its bytes and adapts: it slows down when the monitor
  reports damaged frames and speeds back up after a run of good ones, and it sends
  writes in 124-byte frames so a lost byte costs little. None of this applies to the
  real port.
- The command-line tool is a separate binary, `ps2-mon`, so the original
  `ps2-uplink` is untouched except that `bootstrap` now names the file after the
  payload instead of always `BACKUP25.COM`.
- PEEK, POKE and CALL take `off, seg` (far-pointer order), not `seg, off`.

## Milestones

| # | Deliverable | Status |
|---|---|---|
| M0 | Link proven on hardware, ROM dump and disk image taken | **open** |
| M1 | Link library, MON25 foreground mode, command-line tool | done in the emulator |
| M2 | MCP server with status, memory, port, interrupt and exec tools | done in the emulator |
| M3 | Resident mode, key injection, text screen, DOS commands | done in the emulator |
| M4 | File tools, assemble-and-run, output capture | done in the emulator |
| M5 | Graphics screenshots, sector tools, safety gates, log, docs | done in the emulator |
| M6 | Bring-up on the real PS/2 (steps in [ps2-mcp.md](ps2-mcp.md)) | **open** |

## Open questions

- Is 115,200 reliable on the real cable and UART? If not, use `MON25 /R /2` (57,600)
  or `/3` (38,400) with the matching `--baud`.
- Does resident mode coexist with SideKick, and in which load order?
- Does the Model 25 BIOS keep the row count at 0040:0084? The host falls back to 25
  rows if it reads zero.
- Which palette entries does MCGA use for the two colours of the 640x480 mode?
  Screenshots of that mode are black and white for now.
- Programs that read the keyboard through port 60h or their own INT 9 handler do not
  see injected keys. Is a scan-code-level injection path worth adding?
- A damaged frame whose length field shrank can leave the monitor reading the rest
  of that frame as new input. The 16-bit checksum makes a false accept unlikely
  (about 1 in 65,000 per such event) and real serial lines rarely corrupt bytes, but
  a 32-bit checksum would close it.
- Does the USB adapter's latency timer need lowering on macOS? It adds up to 16 ms
  to each small exchange.
