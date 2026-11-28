# `ssh86`, `chat86`, and ELKS Mini-GPT: Native 8086 Internet & AI Suite

Built with [`wasm86 --format elks`](../wasm86/README.md) and [`web86/tls86`](../web86/tls86/), these standalone `#![no_std]` Rust binaries execute 100% natively on a 16-bit Intel 8086 running ELKS Linux-8086—with zero Mac/host crypto or SSH proxies.

## 1. `ssh86` (`/bin/ssh86`) — Native 8086 SSH-2 Client

[`web86/ssh86`](../web86/ssh86/) implements the modern SSH-2 wire protocol (RFC 4253 / 4252 / 4254 / 8731 / 8709) directly on an 8086 CPU using `tls86`'s hardware-accelerated 8086 crypto (`x25519`, `chacha20_block_asm`, `sha256_compress_asm`, and RFC 8032 `ed25519`):

- **Key Exchange:** `curve25519-sha256` with OpenSSH `kex-strict-c-v00@openssh.com` support and RFC 4253 fallback.
- **Host Key Verification & TOFU:** Verifies `ssh-ed25519` host key signatures directly on the 8086 and pins SHA-256 fingerprints in `/root/.ssh86.hosts` (aborting with exit code `2` on MITM mismatch).
- **Packet Cipher:** Exact OpenSSH `chacha20-poly1305@openssh.com` AEAD (`K_2` length encryption + `K_1` Poly1305 MAC & payload encryption).
- **Authentication:** `password` (`--password`, `SSH86_PASS`, or hidden terminal prompt) and `ssh-ed25519` `publickey` (`-i <64-hex-seed|file>`).
- **Channels:** Non-interactive `exec` (streaming stdout/stderr + exact remote `exit-status`) and interactive `pty-req("vt100", cols, rows)` + `shell` with raw `termios` save/restore.
- **Footprint & Speed:** `176,762 B` (`173 KB`) ELKS OS/2 `NE` binary (3 code segs + 1 data seg), `252,096 B` (`246 KB`) peak ELKS RAM. Uses dedicated RFC 8032 `ed_double`, cached-point additions, Shamir's simultaneous double-scalar multiplication, constant-time 2-bit fixed-window `scalarbase`, and `sign_with_pubkey` (`122.5M` 8086 insns password auth, `209.4M` insns Ed25519 pubkey auth — **1.73×–2.03× faster**).

```sh
# Build & verify live on emulated 16-bit 8086 against an OpenSSL SSH-2 server (5/5 tests)
make ssh86 test-ssh86

# Usage on ELKS Linux-8086
ssh86 -p 22 --password secret alice@10.0.2.2 uname -a
ssh86 -i /root/.ssh86.seed alice@server.example.com
```

## 2. `chat86` (`/bin/chat86`) — Native 8086 HTTPS Streaming AI Terminal

[`web86/chat86`](../web86/chat86/) talks directly to any OpenAI-compatible `/v1/chat/completions` endpoint over native on-device **TLS 1.3** (`tls86` with `asm-crypto`) or HTTP, streaming Server-Sent Events (`data: {...}` deltas) to the 8086 console in real time:

- Supports `--url`, `--host`/`--port`/`--path`/`--http`, `--key` / `CHAT86_API_KEY`, `--model`, `--system`, `--once "<prompt>"`, and an interactive multi-turn REPL (`/clear`, `/model <m>`, `/quit`) with rolling 4 KB conversation history.
- Resolves hostnames via `/etc/hosts` or RFC 1035 DNS-over-TCP using `/bootopts` `DNSIP=` / `GATEWAY=`.
- **Footprint:** `151,110 B` (`148 KB`) ELKS OS/2 `NE` binary (3 code segs + 1 data seg), `226,448 B` (`221 KB`) peak ELKS RAM.

```sh
# Build & verify live on emulated 16-bit 8086 against OpenSSL TLS 1.3 SSE server
make chat86 test-chat86

# Usage on ELKS Linux-8086
CHAT86_API_KEY=sk-... chat86 --url https://api.openai.com/v1/chat/completions --once "Say hi to my 1987 IBM PS/2"
chat86 --host 10.0.2.2 --port 11434 --path /v1/chat/completions --http --model llama3
```

## 3. ELKS Mini-GPT (`/bin/gpt`)

[`wasm86/examples/elks_gpt`](../wasm86/examples/elks_gpt/) ports the Q4_0 / Q8_0 BPE-256 Transformer (`wasm86/examples/gpt`) natively to ELKS Linux-8086, using `wasm86`'s hardware-accelerated 8086 LUT matmul kernels (`far::q4_matmul`, `far::q8_matmul`, `far::q8_quantize`) backed by ELKS `SYS_fmemalloc`:

- **Footprint:** `50.9 KB` single-segment ELKS `a.out`, `160 KB` peak ELKS RAM, built-in 14 KB TinyShakespeare checkpoint (or pass an external `.gpt8` file).

```sh
make elks-gpt
wasm86/tools/elks-emu.py --stats build/elks/gpt -- -n 16 -t 7 -s 42
```

## 4. Networked MCGA Telemetry Dashboard (`/bin/dash86`)

[`wasm86/examples/elks_dash`](../wasm86/examples/elks_dash/) combines ELKS BSD TCP sockets (`wasm86_sdk::elks::TcpStream`) with direct IBM MCGA Mode `13h` (`320×200×256` via `wasm86_sdk::gfx::Mcga13h`) in a single `33.5 KB` ELKS `a.out` binary (`109 KB` peak RAM, `1.68M` 8086 insns per full render):

- Fetches plain `key=value` telemetry over `GET /metrics HTTP/1.0` (pair with [`scripts/dash86_server.py`](../scripts/dash86_server.py) on macOS/Linux) and renders color-coded CPU/MEM/NET/TMP gauges, an analog circular CPU dial, and a 24-sample history sparkline.
- Supports `--once` (headless MCGA framebuffer snapshot), `--demo` (offline built-in sample data), and interactive `[R]` refresh / `[Q]` clean restore to BIOS Mode `03h` text mode + `termios`.

```sh
# Build & verify live on emulated 16-bit 8086 (exports 320x200 PNG via elks-emu.py)
make elks-dash test-elks-dash

# Serve live host telemetry to a real PS/2 Model 25 over serial-nat
python3 scripts/dash86_server.py --port 8080
# On ELKS: dash86 10.0.2.2 8080
```
