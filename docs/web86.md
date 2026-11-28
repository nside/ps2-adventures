# `web86` (`/bin/web`): On-Device 8086 Web Browser for ELKS Linux-8086

`web86` is a 100% on-device, zero-external-dependency `#![no_std]` Rust web browser compiled directly to real-mode Intel 8086 machine code by [`wasm86 --format elks`](../wasm86/README.md). Every byte of TLS 1.3 cryptography, gzip decompression, DNS-over-TCP, HTTP/1.1, Gemini, Gopher, HTML layout, and 80×25 ANSI TUI rendering executes on the 8086 CPU itself—no Mac/host HTTP or TLS proxy is used.

## Architecture

| Crate | Purpose |
|---|---|
| [`web86/tls86`](../web86/tls86/) | Standalone `#![no_std]` RFC 8446 **TLS 1.3** (`X25519`, `ChaCha20-Poly1305`, `SHA-256`/`HKDF`, `Ed25519`/`SHA-512`) + streaming RFC 1952/1951 **gzip/DEFLATE** with pluggable `RingWindow`. Enables `features = ["asm-crypto"]` on `wasm32` for pure-8086 hardware-accelerated `sha256_compress_asm`, `chacha20_block_asm`, and `x25519_gf_mul_asm` (**8.56× faster** on 8086!). |
| [`web86/browser`](../web86/browser/) | Standalone `#![no_std]` URL parser/resolver, RFC 1035 DNS-over-TCP client + `/etc/hosts` + LRU cache, HTTP/1.1 client (redirects, cookies, chunked transfer encoding), Gopher renderer, streaming HTML/forms/tables/UTF-8 layout engine, and 80×25 ANSI/VT100 TUI. |
| [`web86/elks-bin`](../web86/elks-bin/) | ELKS Linux-8086 `/bin/web` executable (`ELKS OS/2 NE`, 4 code segments + 1 data segment, `278,834 B` / `272 KB`, `419,680 B` / `410 KB` peak RAM inside a 640 KB PC). Uses ELKS `SYS_fmemalloc` far RAM for the 32 KB rendered page buffer and on-demand 32 KB gzip sliding window, persistent bookmarks (`/root/.web86.bmk`), persistent TLS TOFU pins (`/root/.web86.pins`), and native `gemini://` (`port 1965` + Gemtext). |

## Supported Protocols & Features

- **`http://`** — HTTP/1.1 `GET`/`POST`, 301/302/303/307/308 redirect chain, `Set-Cookie` / `Cookie` jar, `Transfer-Encoding: chunked`, streaming `Content-Encoding: gzip`.
- **`https://`** — Native on-device **TLS 1.3** (`TLS_CHACHA20_POLY1305_SHA256`, `x25519`, SNI, `record_size_limit`, leaf X.509 CN & SHA-256 extraction) + persistent **TOFU pinning** in `/root/.web86.pins` (`[NEW]` on first visit, `[PIN]` on match, hard abort on `TOFU MISMATCH`).
- **`gemini://`** — Native Gemini (`port 1965` over TLS 1.3 + TOFU pinning), `3x` redirects, and Gemtext rendering (headings, clickable resolved `=>` links, quotes, preformatted blocks).
- **`gopher://`** — Gopher directory menus, text files, and type-7 search prompts.
- **`file://` & `about:home` / `about:bookmarks`** — Local ELKS files, built-in start page, and persistent bookmarks.
- **Interactive 80×25 ANSI TUI & CLI `--dump`** — Keyboard-driven browsing (`j`/`k`/Arrows/PgUp/PgDn scroll, `Tab`/`n`/`p` links & form widgets, `Enter`/`#N` open/submit, `g` go URL, `b`/`f` history, `/` search, `m`/`a` bookmarks, `\` view source, `d` save page, `q` quit with clean `termios` restore).

## Build & Off-Hardware 8086 Verification

```sh
# Build /bin/web (ELKS OS/2 NE multi-segment 8086 binary)
make web86

# Run all 9 live 16-bit 8086 Unicorn tests (HTTP/1.1 + gzip + DNS-over-TCP +
# live OpenSSL TLS 1.3 HTTPS + Gemini + TOFU pin/MITM + Gopher + file:// + TUI):
make test-web86
```

## Running on ELKS Linux-8086

```sh
# Dump a page to stdout (scriptable / serial console friendly)
web --dump about:home
web --dump http://info.cern.ch/
web --dump https://text.npr.org/
web --dump gemini://kennedy.gemi.dev/

# Launch interactive 80x25 ANSI TUI
web https://lite.duckduckgo.com/lite/
```

DNS queries automatically use `DNSIP` (from `/bootopts`, set by `scripts/prep_elks.py --slip` to `GATEWAY=10.0.2.2` where `serial-nat` proxies TCP `:53`), after checking `/etc/hosts` and an in-memory LRU cache.
