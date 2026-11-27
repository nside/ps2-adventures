#!/usr/bin/env bash
# Upload the wasm86 Rust showcase demos (and any staged .BIN models in
# build/ps2-pack/) to C:\ASSIST2\ on the IBM PS/2 Model 25 (or 86Box) via ps2-mon.
#
# Usage:
#   scripts/deploy_ps2.sh --emulator
#   scripts/deploy_ps2.sh --port /dev/cu.usbserial-XXXX [--baud 115200]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MON="$ROOT/uplink/target/release/ps2-mon"
PACK="$ROOT/build/ps2-pack"

if [[ $# -eq 0 ]]; then
    echo "Usage: $0 [--emulator | --port /dev/cu.usbserial-...] [extra ps2-mon flags]" >&2
    exit 2
fi

if [[ ! -x "$MON" ]]; then
    echo "Building ps2-mon..."
    cargo build --release --manifest-path "$ROOT/uplink/Cargo.toml"
fi

if [[ ! -d "$PACK" ]]; then
    echo "Staging demos into $PACK..."
    make -C "$ROOT" rust-demos
    mkdir -p "$PACK"
    for name in gpt train86 raycast mandel fire snake chip8 sysinfo; do
        src="$ROOT/build/wasm86/$name.com"
        upper="$(echo "$name" | tr '[:lower:]' '[:upper:]')"
        cp "$src" "$PACK/$upper.COM"
    done
fi

echo "Uploading files from $PACK to C:\\ASSIST2\\ ..."
for file in "$PACK"/*; do
    [[ -f "$file" ]] || continue
    base="$(basename "$file")"
    size="$(wc -c < "$file" | tr -d ' ')"
    echo "  -> C:\\ASSIST2\\$base ($size bytes)"
    "$MON" "$@" put "$file" "C:\\ASSIST2\\$base"
done

echo "Done! Try on the PS/2 Model 25 (in C:\\ASSIST2):"
echo "  GPT                 (built-in 14 KB Q4+BPE-256 Shakespeare)"
echo "  GPT SHAKES4B.BIN    (259 KB 468K-param far-RAM Shakespeare, if staged)"
echo "  TRAIN86             (live on-device 8086 neural trainer + MCGA loss curve)"
echo "  RAYCAST             (Wolf3D-style textured MCGA raycaster)"
echo "  MANDEL              (interactive Mandelbrot & Julia explorer)"
echo "  FIRE / SNAKE / CHIP8 / SYSINFO"
