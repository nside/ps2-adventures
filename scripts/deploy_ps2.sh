#!/usr/bin/env bash
# Upload the wasm86 Rust showcase demos, IMGBOOT.COM, and any staged .BIN models
# in build/ps2-pack/ to C:\ASSIST2\ on the IBM PS/2 Model 25 (or 86Box) via ps2-mon.
# Optionally uploads a prepared ELKS floppy image to C:\ELKS\ELKS.IMG (--elks).
#
# Usage:
#   scripts/deploy_ps2.sh --emulator [--elks [build/elks/ELKS.IMG]]
#   scripts/deploy_ps2.sh --port /dev/cu.usbserial-XXXX [--baud 115200] [--elks [PATH]]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MON="$ROOT/uplink/target/release/ps2-mon"
PACK="$ROOT/build/ps2-pack"
ELKS_IMG=""
MON_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --elks)
            if [[ $# -ge 2 && "$2" != --* ]]; then
                ELKS_IMG="$2"
                shift 2
            else
                ELKS_IMG="$ROOT/build/elks/ELKS.IMG"
                shift
            fi
            ;;
        --elks=*)
            ELKS_IMG="${1#--elks=}"
            shift
            ;;
        *)
            MON_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ ${#MON_ARGS[@]} -eq 0 ]]; then
    echo "Usage: $0 [--emulator | --port /dev/cu.usbserial-...] [extra ps2-mon flags] [--elks [PATH]]" >&2
    exit 2
fi

if [[ ! -x "$MON" ]]; then
    echo "Building ps2-mon..."
    cargo build --release --manifest-path "$ROOT/uplink/Cargo.toml"
fi

if [[ ! -d "$PACK" ]]; then
    echo "Staging demos and IMGBOOT.COM into $PACK..."
    make -C "$ROOT" rust-demos imgboot
    mkdir -p "$PACK"
    for name in gpt train86 raycast mandel fire snake chip8 sysinfo; do
        src="$ROOT/build/wasm86/$name.com"
        upper="$(echo "$name" | tr '[:lower:]' '[:upper:]')"
        cp "$src" "$PACK/$upper.COM"
    done
    cp "$ROOT/build/imgboot.com" "$PACK/IMGBOOT.COM"
elif [[ ! -f "$PACK/IMGBOOT.COM" ]]; then
    make -C "$ROOT" imgboot
    cp "$ROOT/build/imgboot.com" "$PACK/IMGBOOT.COM"
fi

echo "Uploading files from $PACK to C:\\ASSIST2\\ ..."
for file in "$PACK"/*; do
    [[ -f "$file" ]] || continue
    base="$(basename "$file")"
    size="$(wc -c < "$file" | tr -d ' ')"
    echo "  -> C:\\ASSIST2\\$base ($size bytes)"
    "$MON" "${MON_ARGS[@]}" put "$file" "C:\\ASSIST2\\$base"
done

if [[ -n "$ELKS_IMG" ]]; then
    if [[ ! -f "$ELKS_IMG" ]]; then
        echo "Error: ELKS image not found: $ELKS_IMG" >&2
        echo "Prepare one with: python3 scripts/prep_elks.py --input fd1440-fat.img --output $ELKS_IMG" >&2
        exit 1
    fi
    size="$(wc -c < "$ELKS_IMG" | tr -d ' ')"
    echo "Ensuring C:\\ELKS exists and uploading $ELKS_IMG ($size bytes) ..."
    "$MON" "${MON_ARGS[@]}" run 'MKDIR C:\ELKS' >/dev/null 2>&1 || true
    "$MON" "${MON_ARGS[@]}" put "$ELKS_IMG" 'C:\ELKS\ELKS.IMG'
fi

echo "Done! Try on the PS/2 Model 25 (in C:\\ASSIST2):"
echo "  GPT                            (built-in 14 KB Q4+BPE-256 Shakespeare)"
echo "  GPT SHAKES4B.BIN               (259 KB 468K-param far-RAM Shakespeare, if staged)"
echo "  TRAIN86                        (live on-device 8086 neural trainer + MCGA loss curve)"
echo "  RAYCAST                        (Wolf3D-style textured MCGA raycaster)"
echo "  MANDEL                         (interactive Mandelbrot & Julia explorer)"
echo "  FIRE / SNAKE / CHIP8 / SYSINFO"
echo "  IMGBOOT C:\\ELKS\\ELKS.IMG /LOCK (boot ELKS Linux-8086; then run serial-nat on Mac)"
