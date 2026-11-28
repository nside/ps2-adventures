# Using the PS/2 MCP server

How to run the MCP server and the `ps2-mon` command-line tool, against the emulator
today and against the real PS/2 once the monitor is on it. For the design and test
status, see [ps2-mcp-plan.md](ps2-mcp-plan.md).

## Against the emulator

```sh
make mcp          # builds build/mon25.com and the Rust tools
make emu-start    # boots 86Box with MON25 resident; wait about 15 s for DOS
make e2e          # optional: 20 end-to-end checks through the MCP server
make emu-stop
```

`make emu-start` works on a copy of `vm/ps2_20mb.img` in `build/emu/`, so the VM
under `vm/` is never modified. Each start begins from a fresh copy; use
`scripts/emu.sh start --keep-disk` to keep the previous one.

### From Claude Code

`.mcp.json` registers the server as `ps2`, pointed at the emulator. Start a new
Claude Code session in this directory and approve the server; its tools appear as
`ps2_status`, `ps2_run_program`, and so on. Start the emulator first, or the tools
answer `link_down` until you do.

### From the command line

```sh
M="uplink/target/release/ps2-mon --emulator"
$M info
$M screen
$M run 'DIR \DOS'
$M run --capture CHKDSK
$M put build/hello.com 'C:\ASSIST2\HELLO.COM'
$M get 'C:\AUTOEXEC.BAT'
$M peek F000:FFF0 16
$M int 0x12
$M geometry
$M linktest
$M abort
$M --help
```

Only one program can hold the port. Close the Claude Code session, or do not call
its `ps2` tools, while using `ps2-mon`, and the other way round.

## On the real PS/2

None of this has been run on the hardware yet. The steps below are the intended
path.

1. **Build.** `make mcp uplink`

2. **Get MON25 onto the machine** through DEBUG. Start `ps2-mon` on the Mac
   **first** so the USB serial adapter asserts DTR and RTS (DOS `INT 14h`
   refuses to read `COM1` unless DSR and CTS are high):

   ```sh
   export PS2_PORT=/dev/cu.usbserial-XXXXXXXX
   uplink/target/release/ps2-mon bootstrap build/mon25.com
   ```

   Then on the PS/2:

   ```
   MODE COM1:24,N,8,1
   DEBUG < COM1
   ```

   Press Enter on the Mac once the PS/2 cursor is waiting in `DEBUG < COM1`.
   This types `MON25.COM` into DEBUG at 2400 baud and takes a little over two
   minutes. The whole chain (DEBUG, the file it writes, `MON25 /R` afterwards) has
   been run in the emulator with `scripts/emu.sh start --bootstrap-test`; the file
   came out byte-identical.

3. **Start it.** On the PS/2: `MON25 /R`

4. **Check the link.**

   ```sh
   uplink/target/release/ps2-mon info
   uplink/target/release/ps2-mon linktest
   ```

   `linktest` sends full-size frames both ways and reports how many had to be
   resent. If it is not clean at 115,200, restart the monitor slower
   (`MON25 /R /2` is 57,600, `/3` is 38,400) and pass the matching `--baud`.

5. **Take the backups first**, before using anything that writes:

   ```sh
   uplink/target/release/ps2-mon peek F000:0000 65536 --out backup/ps2_bios_f000_64k.bin
   uplink/target/release/ps2-mon peek C800:0000 32768 --out backup/ps2_optrom_c800_32k.bin
   uplink/target/release/ps2-mon image --out backup/ps2_disk.img
   ```

   `image` reads the whole disk through the BIOS, shows progress, and does not
   transfer sectors that are a single repeated byte. If it is interrupted, run the
   same command again and it resumes where the file ends. Unreadable sectors are
   zero-filled and listed at the end. Expect up to 35 minutes for a full 20 MB
   disk, less if much of it is blank.

6. **Make it load at boot.** Add `C:\ASSIST2\MON25 /R` to `AUTOEXEC.BAT` at the
   PS/2 keyboard. Where it should go relative to SideKick is not known yet.

7. **Point Claude Code at it.** Add a second entry to `.mcp.json`:

   ```json
   "ps2-hw": {
     "command": "uplink/target/release/ps2-mcp",
     "args": ["--target", "hardware", "--port", "/dev/cu.usbserial-XXXXXXXX"]
   }
   ```

### Updating the monitor later

Upload the new `MON25.COM` with `ps2_put_file` (or `ps2-mon put`), then run
`MON25 /R`. The new version moves into the old one's memory and the link stays up.

## Server options

| Option | Meaning |
|---|---|
| `--target emulator` | Default. Port defaults to `build/emu/com1`; 2 ms between sent bytes |
| `--target hardware` | The real machine; needs `--port` or `$PS2_PORT` |
| `--port PATH` | Serial device or pty |
| `--baud N` | Default 115200; must match the monitor's divisor |
| `--tx-gap-us N` | Pause after each byte sent |
| `--allow-raw-disk` | Enable `ps2_write_sectors` |
| `--allow-system-files` | Let `ps2_put_file` and `ps2_run_program` replace `COMMAND.COM`, `IBMBIO.COM`, `IBMDOS.COM`, `CONFIG.SYS`, `AUTOEXEC.BAT` |
| `--log PATH` | Log of state-changing calls; default `logs/ps2-mcp.log` |
| `--backup-dir PATH` | Where disk images live; default `backup` |
| `--elks-addr HOST:PORT` | Default ELKS Telnet endpoint forwarded by `serial-nat -L 2323:23` (default `127.0.0.1:2323`) |
| `--elks-user NAME` | Default ELKS login username (default `root`) |

## ELKS Linux-8086 Remote Control (`elks_*` Tools)

When the PS/2 (or 86Box) has booted ELKS Linux-8086 via `IMGBOOT` and `serial-nat` is bridging `COM1` with `-L 2323:23`, `ps2-mcp` exposes 4 additional MCP tools alongside the 18 DOS `MON25` tools (**22 tools total**):

| Tool | Purpose |
|---|---|
| `elks_connect` | Connects to the forwarded ELKS Telnet port (default `127.0.0.1:2323`), negotiates RFC 854 IAC options, logs in as `root` (or custom user/password), or closes the session (`disconnect: true`). |
| `elks_exec` | Executes a single-line ELKS shell command wrapped in unique start/end sentinels and returns exact stdout, integer `exit_code`, and elapsed milliseconds. |
| `elks_status` | Returns the connected ELKS endpoint, `uname -a`, `meminfo`, and network state (`ifconfig` / `net show`). |
| `elks_transfer` | Uploads (`write`) or downloads (`read`) files (including arbitrary binary executables) using pure octal `printf` chunks sized for ELKS's 256-byte canonical TTY buffer and `od`/`hd` decoding. Blocks raw device writes (`/dev/hd*`, `/dev/fd*`, `/dev/mem`, etc.) unless `--allow-raw-disk` is enabled. |

## When something goes wrong

| Symptom | Cause and fix |
|---|---|
| `link_down` on every call, emulator | The VM is not running or still booting. `scripts/emu.sh status`, then `make emu-start` and wait 15 s |
| `link_down` after running a program | The program crashed the machine or hung with interrupts off. Restart the emulator; on hardware, power-cycle |
| A program runs forever | `ps2_abort_program` (or `ps2-mon abort`) |
| A program waits at a prompt | `ps2_type`; Ctrl+C is `keys: ["Ctrl+C"]` |
| `busy` | DOS stayed inside a call for 2 s. Retry; `ps2_status` shows what is running |
| "DOS is not waiting for input" from `ps2_run_command` | A program is in the foreground. Finish or abort it first |
| `cannot open ...: Resource busy` | Another process holds the port (the MCP server or `ps2-mon`) |
| Keys are typed but the program ignores them | It reads the keyboard hardware directly; injected keys only reach the BIOS buffer |
| File dates say 1980 | `ps2_set_clock` (or `ps2-mon clock`) after each boot |
| Uploads to the emulator are slow, `ps2_status` shows damaged frames | The Mac is busy and 86Box is dropping bytes; the pacing adapts and every frame is resent until it arrives intact. It speeds up again when the load passes |
| The resident monitor will not uninstall | Another resident program (SideKick, for example) hooked the same interrupts after it. `MON25 /R` still updates it in place |
