# Roadmap — Generic 8086 / DOS / ELKS Linux Toolkit

This roadmap tracks milestones for turning **PS/2 Adventures** from a single-machine 1987 IBM PS/2 Model 25 bring-up into a **reusable, generic open-source systems toolkit** for real-mode Intel 8086/8088 PCs, emulators, DOS, and ELKS Linux-8086.

---

## Completed Foundation

- [x] **Resident Serial Monitor & AI Control (`MON25` + `ps2-link` + `ps2-mcp`)** — 2.4 KB DOS TSR on `COM1`, CP437/PNG screen capture, 18-tool MCP server with safety gates, and 20-check 86Box E2E suite.
- [x] **Virtual Floppy over Serial (`VFD25` + `ps2-vfd`)** — `INT 13h` `A:` TSR + host daemon over `COM1`.
- [x] **`wasm86` Compiler (`#![no_std]` Rust → 8086)** — DOS `.COM`, multi-segment DOS MZ `.EXE`, **ELKS Linux-8086** (`a.out` 32 B, medium-model `a.out` 128 KB, OS/2 `NE` up to 256 KB across 4 code segments), `wasm86-sdk`, Unicorn test harness, and 11 examples (incl. Q4_0/Q8_0 Mini-GPT, on-device neural trainer `train86`, MCGA raycaster, Mandelbrot/Julia explorer, CHIP-8, and `elks_hello`).
- [x] **Universal Floppy Chainloader (`IMGBOOT.COM`)** — 5.2 KB DOS HDD-backed `INT 13h` EBDA shim with `/RO`, `/LOCK`, `/DRY` and 6 Unicorn test suites.
- [x] **Zero-`sudo` SLIP TCP/IP Router (`serial-nat`)** — Userspace RFC 1055 SLIP IPv4/ICMP/UDP(DNS)/TCP(incl. `:53` DNS) NAT & port-forwarding bridge over RS-232 or emulator PTY.
- [x] **Standalone `#![no_std]` Crypto & Browser Engines (`web86/tls86` + `web86/browser`)** — Native 8086 TLS 1.3 (`X25519` + `ChaCha20-Poly1305` + `SHA-256`/`HKDF`) + streaming `gzip` + HTTP/1.1, Gopher, streaming HTML/forms/tables, and 80×25 ANSI TUI.

---

## Phase 0 — On-Device 8086 Browser Integration (`web86` `/bin/web`)

- [x] Wire `web86/elks-bin` (`/bin/web`) bridging `wasm86_sdk::elks`, `tls86`, and `web86-browser` with far-RAM `fmemalloc` page & gzip ring buffers, `/etc/hosts` + `DNSIP` TCP DNS, bookmarks, downloads, and `--dump` CLI mode.
- [x] Verify `/bin/web` live on emulated 16-bit 8086 (`scripts/test_web86_elks.py`, 9/9 passing) across `about:home`, `file://`, `http://` (302+cookie+chunked+gzip), DNS-over-TCP, **live OpenSSL TLS 1.3 `https://` + gzip**, `gemini://` + TOFU pins, `gopher://`, and interactive 80×25 ANSI TUI.
- [x] Add `docs/web86.md`, wire `web86` (and `ssh86`/`chat86`/`elks-gpt`) into `Makefile` and `scripts/prep_elks.py --web`, and add repository-wide CI (`.github/workflows/ci.yml`).

---

## Phase 1 — Physical Hardware Bring-Up & 8086 Crypto Acceleration

- [ ] **Real IBM PS/2 Model 25 (`8525-004`) Bring-Up:**
  - Deploy `IMGBOOT.COM` + `ELKS.IMG` (with `/bin/web`, `/bin/ssh86`, `/bin/chat86`, `/bin/gpt`) over `COM1` via `scripts/deploy_ps2.sh`.
  - Cold-boot ELKS Linux-8086 on physical 8 MHz 8086 silicon with `/LOCK`, bring up `serial-nat` at 38,400 bps (and test 57,600 / 115,200 bps), and verify live `http://` + on-device TLS 1.3 `https://` from the physical keyboard and MCGA CRT.
  - Complete full archival backup of the physical BIOS ROM and 20 MB fixed disk via `ps2-mon`.
- [x] **8086 Assembly Crypto Intrinsics in `wasm86`:**
  - Implemented pure-8086 `sha256_compress_asm`, `chacha20_block_asm`, and `x25519_gf_mul_asm` in `wasm86` + `wasm86_sdk::crypto` + `tls86` `asm-crypto` feature, verified bit-for-bit against NIST FIPS 180-4 / RFC 8439 / RFC 7748 vectors under Unicorn (**8.56× speedup**: `292.1M -> 34.1M` 8086 insns; full live TLS 1.3 HTTPS page fetch in `76.2M` insns).

---

## Phase 2 — Standalone Multi-Target 8086 Rust Compiler (`wasm86` v0.2)

- [x] **Multi-Segment Code for DOS MZ `.EXE` (up to 512 KB code on DOS):**
  - Ported the far-call pointer-table & Balanced LPT segment-splitting pass (`2..=8` code segments) to DOS MZ `.EXE` using standard MZ header segment relocations; verified >85 KB multi-segment code `.EXE` bit-for-bit under `dosemu.py` (`emulated_multiseg_exe_over_64k_code`).
- [x] **Codegen Density & Speed Pass:**
  - Added `--no-mem-bounds`, Balanced LPT bin packing, compact 32/64-bit runtime math/comparison helpers, call-aware dead-register/flag elimination, redundant constant-load elimination, and `inc`/`dec` idioms in `peephole.rs`.
- [x] **Off-Hardware ELKS CI Emulator (`wasm86/tools/elks-emu.py`):**
  - Built Unicorn 8086 ELKS `INT 80h` harness supporting 32 B `a.out`, 64 B medium `a.out`, and multi-segment OS/2 `NE` with pluggable VFS & `VirtualSocket`, integrated into `wasm86` tests and `.github/workflows/ci.yml`.
- [x] **Standalone Packaging & Releases:**
  - Published **`wasm86`**, **`wasm86-sdk`**, **`tls86`**, and **`serial-nat`** to `crates.io` (`cargo install wasm86 serial-nat`).
  - Added automated GitHub Release workflow (`.github/workflows/release.yml` building Linux/macOS host tools + 8086 DOS & ELKS suites on `v*` tags) and crates.io OIDC publishing workflow (`.github/workflows/publish-crates.yml`).

---

## Phase 3 — Native 8086 Internet & Creative Suite (All On-Device Rust)

- [x] **`web86` v2 (`Ed25519`, Persistent TOFU Pins, Gemini):**
  - Added compact RFC 8032 `Ed25519` + RFC 6234 `SHA-512` (sharing 8086 `x25519_gf_mul_asm`) in `web86/tls86/src/ed25519.rs` (all RFC 8032 §7.1 vectors verified), persistent TOFU pin store (`/root/.web86.pins` with MITM rejection), and native `gemini://` (`port 1965` over TLS 1.3 + Gemtext renderer) in `web86`.
- [x] **Native 8086 SSH-2 Client (`ssh86`) + Accelerated Ed25519:**
  - Built `web86/ssh86` (`/bin/ssh86`, `176,762 B` / `173 KB` OS/2 NE, `252,096 B` / `246 KB` peak RAM) speaking `curve25519-sha256` + `ssh-ed25519` + `chacha20-poly1305@openssh.com` + `kex-strict` + password & Ed25519 pubkey auth + TOFU pinning + `exec` & interactive `vt100` shell; accelerated Ed25519 with dedicated RFC 8032 `ed_double`, cached-point additions, Shamir's simultaneous double-scalar multiplication, constant-time 2-bit fixed-window `scalarbase`, and `sign_with_pubkey` (**1.73×–2.03× faster on 8086**: password `211.8M → 122.5M` insns, Ed25519 pubkey `425.1M → 209.4M` insns); 5/5 live 16-bit 8086 Unicorn tests passing against OpenSSL.
- [x] **Native 8086 HTTPS AI Terminal (`chat86`) & ELKS Port of Mini-GPT (`/bin/gpt`):**
  - Built `web86/chat86` (`/bin/chat86`, `151,110 B` / `148 KB` OS/2 NE, `226,448 B` / `221 KB` peak RAM) streaming OpenAI-compatible SSE over live TLS 1.3 + multi-turn REPL, and `wasm86/examples/elks_gpt` (`/bin/gpt`, `50,950 B` / `50 KB` `a.out`, `160,240 B` / `156 KB` peak RAM) with ELKS hardware LUT Q4/Q8 matmul kernels; both verified live on emulated 16-bit 8086.
- [x] **Networked MCGA Apps (`elks_dash` `/bin/dash86`):**
  - Enabled direct MCGA/VGA BIOS & VRAM imports on ELKS in `wasm86` + `elks-emu.py --vram-png`, and built `wasm86/examples/elks_dash` (`33,488 B` `a.out`, `108,992 B` peak RAM) + `scripts/dash86_server.py`: fetches live HTTP `/metrics` over ELKS BSD TCP and renders a 320×200×256 MCGA telemetry dashboard (color gauges, analog CPU dial, 24-sample sparkline) in `1.68M` 8086 insns; 2/2 live Unicorn tests passing.

---

## Phase 4 — Unlocking the Existing `#![no_std]` Rust Ecosystem

- [x] **`embedded-io`-Style Trait Layer (`wasm86_sdk::io`):**
  - Implemented zero-dep `#![no_std]` `Read` / `Write` / `ErrorType` traits on `elks::TcpStream`, `ElksFd`, `dos::File`, and slice cursors with unit tests.
- [x] **MCGA/VGA 2D Graphics Layer (`wasm86_sdk::gfx`):**
  - Implemented `DrawTarget`, `Mcga13h` (320×200×256), `Mcga11h` (640×480 mono), `MemoryCanvas`, integer lines/rects/circles, and built-in 5×7 ASCII bitmap font, plus `wasm86/examples/gfx_demo` verified to PNG via `dosemu.py --vram-png`.
- [x] **One-Command Retro Dev UX (`wasm86 run`):**
  - Added `wasm86 run [--format com|exe|elks] <INPUT> [-- ARGS...]` invoking `tools/dosemu.py` or `tools/elks-emu.py` automatically (verified in `emulated_elks_and_cli_run`).

---

## Phase 5 — Universal Retro-PC Networking & Hardware-in-the-Loop CI

- [x] **PPP (RFC 1661 / RFC 1662 / RFC 1332) Mode in `serial-nat` (`--ppp`):**
  - Implemented HDLC async framing + 16-bit CCITT FCS, LCP & IPCP negotiation (IPv4 + DNS assignment, Echo, Protocol-Reject, ACFC/PFC), and shared IPv4 NAT/forwarding; 30/30 unit + 3 integration tests passing.
- [x] **`IMGBOOT` v2.0 Multi-OS Boot Menu (`/MENU` + `IMGBOOT.CFG`):**
  - Added interactive text-mode menu (up to 8 entries, `DEFAULT=`, `TIMEOUT=` countdown, quick-boot `1`–`8`, clean `ESC`/`EXIT` return to DOS) in `7,557 bytes` pure 8086; 8/8 Unicorn test suites passing.
- [x] **ELKS Mode in `ps2-mcp` (22 Total Tools):**
  - Added `ps2_link::elks` (RFC 854 Telnet IAC filter, sentinel `exec`, octal `printf`/`od` binary transfer, raw-device safety gate) and 4 MCP tools (`elks_connect`, `elks_exec`, `elks_status`, `elks_transfer`); 59/59 tests passing.
- [ ] **Higher-Speed Physical Interconnect (Optional Hardware):**
  - Explore **PLIP (IP over `LPT1`)** on ELKS (frees `COM1`, ~5–10× RS-232 throughput) or ISA-8 **XT-CF / PicoMEM** expansion.

---

## Phase 6 — Releases & Community Launch

- [ ] Publish standalone crates, prebuilt host binaries, downloadable ready-to-boot floppy/HDD demo images, and technical deep-dives for the Rust, ELKS, and retrocomputing communities.
