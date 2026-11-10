#!/bin/bash
# Runs 86Box as a stand-in for the PS/2, with COM1 exposed as a pty at
# build/emu/com1 and MON25 loaded resident from AUTOEXEC.BAT.
#
#   scripts/emu.sh start [--keep-disk] [--machine NAME] [--no-autostart | --bootstrap-test]
#
#   --no-autostart     MON25.COM is on the disk but not started
#   --bootstrap-test   MON25.COM is NOT on the disk; AUTOEXEC.BAT instead waits in
#                      "DEBUG < COM1" for `ps2-uplink bootstrap`, as on first
#                      contact with the real machine, then runs MON25 /R
#   scripts/emu.sh stop
#   scripts/emu.sh status
#
# The VM lives in build/emu and works on a copy of vm/ps2_20mb.img, so nothing
# under vm/ is modified.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EMU_DIR="$ROOT/build/emu"
EMULATOR="${EMULATOR:-/Applications/86Box.app/Contents/MacOS/86Box}"
NASM="${NASM:-nasm}"
MTOOLS_PART="@@8704"
PTY_LINK="$EMU_DIR/com1"
PID_FILE="$EMU_DIR/86box.pid"

is_running() {
    [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null
}

stop() {
    if is_running; then
        local pid
        pid="$(cat "$PID_FILE")"
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 30); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE" "$PTY_LINK"
}

start() {
    local keep_disk=0 machine="" autostart=1
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --keep-disk) keep_disk=1 ;;
            --machine) machine="$2"; shift ;;
            --no-autostart) autostart=0 ;;
            --bootstrap-test) autostart=2 ;;
            *) echo "unknown option: $1" >&2; exit 2 ;;
        esac
        shift
    done

    stop
    mkdir -p "$EMU_DIR"
    "$NASM" -f bin "$ROOT/src/mon25.asm" -o "$ROOT/build/mon25.com"

    local hdd="$EMU_DIR/ps2_20mb.img"
    if [[ $keep_disk -eq 0 || ! -f "$hdd" ]]; then
        cp "$ROOT/vm/ps2_20mb.img" "$hdd"
        if [[ $autostart -ne 0 ]]; then
            local tmp
            tmp="$(mktemp -d)"
            mcopy -n -i "$hdd$MTOOLS_PART" ::/AUTOEXEC.BAT "$tmp/AUTOEXEC.BAT"
            if [[ $autostart -eq 2 ]]; then
                printf 'MODE COM1:24,N,8,1\r\nDEBUG < COM1\r\nMON25 /R\r\n' >> "$tmp/AUTOEXEC.BAT"
            else
                printf '\\MON25 /R\r\n' >> "$tmp/AUTOEXEC.BAT"
            fi
            mcopy -o -i "$hdd$MTOOLS_PART" "$tmp/AUTOEXEC.BAT" ::/AUTOEXEC.BAT
            rm -rf "$tmp"
        fi
    fi
    if [[ $autostart -ne 2 ]]; then
        mcopy -o -i "$hdd$MTOOLS_PART" "$ROOT/build/mon25.com" ::/MON25.COM
    fi

    # Base the config on the user's VM, minus any port sections, plus COM1 on
    # a pty whose path 86Box hands to our command in $PTY.
    awk '
        /^\[/ { skip = ($0 ~ /^\[Ports \(COM & LPT\)\]/ || $0 ~ /^\[Virtual Console/ || $0 ~ /^\[Serial Passthrough/) }
        !skip { print }
    ' "$ROOT/vm/86box.cfg" > "$EMU_DIR/86box.cfg"
    if [[ -n "$machine" ]]; then
        sed -i '' "s/^machine = .*/machine = $machine/" "$EMU_DIR/86box.cfg"
    fi
    cat >> "$EMU_DIR/86box.cfg" <<CFG

[Ports (COM & LPT)]
serial1_device = stdio

[Virtual Console (COM) #1]
mode = 3
command = ln -sf "\$PTY" "$PTY_LINK"
CFG

    "$EMULATOR" -N -P "$EMU_DIR" -V "PS/2 Model 25 (MON25 test)" "$EMU_DIR/86box.cfg" \
        > "$EMU_DIR/86box.out" 2> "$EMU_DIR/86box.err" &
    echo $! > "$PID_FILE"

    for _ in $(seq 1 100); do
        if [[ -L "$PTY_LINK" ]]; then
            echo "86Box running (pid $(cat "$PID_FILE")), COM1 at $PTY_LINK -> $(readlink "$PTY_LINK")"
            return 0
        fi
        is_running || { echo "86Box exited; see $EMU_DIR/86box.err" >&2; exit 1; }
        sleep 0.1
    done
    echo "86Box did not create the COM1 pty; see $EMU_DIR/86box.err" >&2
    exit 1
}

case "${1:-}" in
    start) shift; start "$@" ;;
    stop) stop; echo "stopped" ;;
    status)
        if is_running; then
            echo "running (pid $(cat "$PID_FILE")), COM1 at $(readlink "$PTY_LINK" 2>/dev/null || echo '?')"
        else
            echo "not running"
        fi
        ;;
    *) sed -n '2,10p' "$0"; exit 2 ;;
esac
