#!/usr/bin/env python3
"""End-to-end 16-bit 8086 Unicorn ELKS verification suite for web86 (/bin/web).

Runs the actual compiled ELKS 8086 binary (`build/elks/web`) on an emulated 16-bit
8086 CPU (`wasm86/tools/elks-emu.py`) against in-process virtual servers (zero real
network sockets required), including a real OpenSSL TLS 1.3 server via `ssl.MemoryBIO`:

  1. `web --dump about:home`           (built-in homepage, form, links)
  2. `web --dump file:///var/www/index.html` (ELKS local file HTML rendering)
  3. `web --dump http://10.0.2.15/`    (HTTP/1.1 302 redirect + cookie + chunked + gzip!)
  4. `web --dump http://retro.test/`   (RFC 1035 DNS-over-TCP to 10.0.2.2:53 + HTTP/1.1)
  5. `web --dump https://web86.local.test/` (LIVE OpenSSL TLS 1.3 + gzip + CN/SHA-256 TOFU!)
  6. `web --dump gopher://10.0.2.15/1/` (Gopher menu + link & search items)
  7. Interactive 80x25 ANSI TUI (`web http://10.0.2.15/` with Tab/Enter/q + termios restore)
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import os
import ssl
import struct
import subprocess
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


class VirtualDnsTcpSocket(VirtualSocket):
    """Minimal RFC 1035 DNS-over-TCP responder mapping hostnames to IPv4 addresses."""

    def __init__(self, records: dict[str, bytes]) -> None:
        self.records = {k.lower(): v for k, v in records.items()}
        self.rx = bytearray()
        self.tx = bytearray()

    def on_send(self, data: bytes) -> None:
        self.rx.extend(data)
        if len(self.rx) < 2:
            return
        qlen = struct.unpack_from(">H", self.rx, 0)[0]
        if len(self.rx) < 2 + qlen:
            return
        msg = bytes(self.rx[2 : 2 + qlen])
        txid = msg[0:2]
        # Parse QNAME
        pos = 12
        labels = []
        while pos < len(msg) and msg[pos] != 0:
            ln = msg[pos]
            pos += 1
            labels.append(msg[pos : pos + ln].decode("ascii", "ignore"))
            pos += ln
        qend = pos + 5  # NUL + QTYPE(2) + QCLASS(2)
        host = ".".join(labels).lower()
        question = msg[12:qend]
        ip = self.records.get(host)
        if ip is not None:
            hdr = txid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
            ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + ip
            resp = hdr + question + ans
        else:
            hdr = txid + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0)
            resp = hdr + question
        self.tx.extend(struct.pack(">H", len(resp)) + resp)

    def on_recv(self, max_len: int) -> bytes:
        chunk = bytes(self.tx[:max_len])
        del self.tx[: len(chunk)]
        return chunk


class VirtualHttpSocket(VirtualSocket):
    """In-process HTTP/1.1 server supporting 302 redirect, cookies, chunked, and gzip."""

    def __init__(self, handler) -> None:
        self.handler = handler
        self.rx = bytearray()
        self.tx = bytearray()
        self.handled = False

    def on_send(self, data: bytes) -> None:
        self.rx.extend(data)
        if not self.handled and b"\r\n\r\n" in self.rx:
            self.handled = True
            self.tx.extend(self.handler(bytes(self.rx)))

    def on_recv(self, max_len: int) -> bytes:
        chunk = bytes(self.tx[:max_len])
        del self.tx[: len(chunk)]
        return chunk


class VirtualTls13HttpSocket(VirtualSocket):
    """Real OpenSSL TLS 1.3 server over ssl.MemoryBIO — zero OS sockets required!"""

    def __init__(self, ctx: ssl.SSLContext, handler) -> None:
        self.handler = handler
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.ssl_obj = ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
        self.handshake_done = False
        self.app_rx = bytearray()
        self.responded = False
        self.closed = False
        self.peer_sni: str | None = None
        self.negotiated_cipher: tuple | None = None

    def _pump(self) -> None:
        if not self.handshake_done:
            try:
                self.ssl_obj.do_handshake()
                self.handshake_done = True
                self.negotiated_cipher = self.ssl_obj.cipher()
            except ssl.SSLWantReadError:
                return
        if self.handshake_done and not self.responded:
            while True:
                try:
                    data = self.ssl_obj.read(4096)
                    if not data:
                        break
                    self.app_rx.extend(data)
                except ssl.SSLWantReadError:
                    break
            if b"\r\n\r\n" in self.app_rx:
                self.responded = True
                resp = self.handler(bytes(self.app_rx))
                # Write in chunks, then send TLS close_notify!
                view = memoryview(resp)
                pos = 0
                while pos < len(view):
                    n = self.ssl_obj.write(view[pos : pos + 2048])
                    pos += n
                try:
                    self.ssl_obj.unwrap()
                except (ssl.SSLWantReadError, ssl.SSLError):
                    pass
                self.closed = True

    def on_send(self, data: bytes) -> None:
        self.in_bio.write(data)
        self._pump()

    def on_recv(self, max_len: int) -> bytes:
        self._pump()
        data = self.out_bio.read(max_len)
        return data


class VirtualTls13GeminiSocket(VirtualSocket):
    """Real OpenSSL TLS 1.3 Gemini (port 1965) server over ssl.MemoryBIO."""

    def __init__(self, ctx: ssl.SSLContext, handler) -> None:
        self.handler = handler
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.ssl_obj = ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
        self.handshake_done = False
        self.app_rx = bytearray()
        self.responded = False

    def _pump(self) -> None:
        if not self.handshake_done:
            try:
                self.ssl_obj.do_handshake()
                self.handshake_done = True
            except ssl.SSLWantReadError:
                return
        if self.handshake_done and not self.responded:
            while True:
                try:
                    data = self.ssl_obj.read(4096)
                    if not data:
                        break
                    self.app_rx.extend(data)
                except ssl.SSLWantReadError:
                    break
            if b"\r\n" in self.app_rx:
                self.responded = True
                resp = self.handler(bytes(self.app_rx))
                view = memoryview(resp)
                pos = 0
                while pos < len(view):
                    n = self.ssl_obj.write(view[pos : pos + 2048])
                    pos += n
                try:
                    self.ssl_obj.unwrap()
                except (ssl.SSLWantReadError, ssl.SSLError):
                    pass

    def on_send(self, data: bytes) -> None:
        self.in_bio.write(data)
        self._pump()

    def on_recv(self, max_len: int) -> bytes:
        self._pump()
        return self.out_bio.read(max_len)


class VirtualGopherSocket(VirtualSocket):
    def __init__(self) -> None:
        self.rx = bytearray()
        self.tx = bytearray()
        self.handled = False

    def on_send(self, data: bytes) -> None:
        self.rx.extend(data)
        if not self.handled and b"\r\n" in self.rx:
            self.handled = True
            menu = (
                "iWelcome to Web86 Gopher!\tfake\t(NULL)\t0\r\n"
                "0Read Me\t/readme.txt\t10.0.2.15\t70\r\n"
                "7Search Gopher\t/search\t10.0.2.15\t70\r\n"
                ".\r\n"
            ).encode("ascii")
            self.tx.extend(menu)

    def on_recv(self, max_len: int) -> bytes:
        chunk = bytes(self.tx[:max_len])
        del self.tx[: len(chunk)]
        return chunk


def make_chunked(payload: bytes, chunk_size: int = 97) -> bytes:
    out = bytearray()
    for i in range(0, len(payload), chunk_size):
        c = payload[i : i + chunk_size]
        out.extend(f"{len(c):x}\r\n".encode("ascii"))
        out.extend(c)
        out.extend(b"\r\n")
    out.extend(b"0\r\n\r\n")
    return bytes(out)


def build_tls13_context() -> tuple[ssl.SSLContext, str, dict]:
    td = tempfile.mkdtemp(prefix="web86_tls_")
    key_path = os.path.join(td, "server.key")
    crt_path = os.path.join(td, "server.crt")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_path,
            "-out",
            crt_path,
            "-days",
            "1",
            "-subj",
            "/CN=web86.local.test",
        ],
        check=True,
        capture_output=True,
    )
    der = subprocess.check_output(["openssl", "x509", "-in", crt_path, "-outform", "DER"])
    sha_prefix = hashlib.sha256(der).hexdigest()[:12]

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(crt_path, key_path)
    meta: dict = {"sni": None}

    def sni_cb(_sock, server_name, _ctx):
        meta["sni"] = server_name

    ctx.sni_callback = sni_cb
    return ctx, sha_prefix, meta


def main() -> int:
    web_bin = ROOT / "build" / "elks" / "web"
    if not web_bin.is_file():
        print(f"ERROR: {web_bin} not found", file=sys.stderr)
        return 1

    tls_ctx, expected_sha12, tls_meta = build_tls13_context()
    rogue_tls_ctx, _rogue_sha12, _rogue_meta = build_tls13_context()
    active_gemini_ctx = [tls_ctx]
    tls_sessions: list[VirtualTls13HttpSocket] = []

    def http_10_0_2_15(req: bytes) -> bytes:
        first_line = req.split(b"\r\n", 1)[0]
        if b"GET / " in first_line:
            return (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: /home\r\n"
                b"Set-Cookie: ps2=8086; Path=/\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
        cookie_ok = b"ps2=8086" in req
        gzip_ok = b"gzip" in req.lower()
        html = (
            "<html><head><title>ELKS 8086 Live HTTP</title></head><body>"
            "<script>var ignored = 1 < 2 && 3 > 1;</script>"
            f"<h1>Hello from 8086 HTTP!</h1>"
            f"<p>CookieOK={cookie_ok} GzipReq={gzip_ok}</p>"
            '<p><a href="/next">Next Page</a></p>'
            "</body></html>"
        ).encode("utf-8")
        if gzip_ok:
            gz = gzip.compress(html)
            body = make_chunked(gz, 64)
            return (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n"
                b"Content-Encoding: gzip\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                + body
            )
        return (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            + f"Content-Length: {len(html)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + html
        )

    def http_retro_dns(_req: bytes) -> bytes:
        html = (
            b"<html><head><title>DNS Resolved Page</title></head><body>"
            b"<h1>Resolved via TCP DNS!</h1>"
            b"<p>retro.test mapped to 93.184.216.34</p>"
            b"</body></html>"
        )
        return (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            + f"Content-Length: {len(html)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + html
        )

    def https_tls13_handler(req: bytes) -> bytes:
        # Return a gzipped, chunked HTML document over live TLS 1.3!
        html = (
            b"<html><head><title>Native 8086 TLS 1.3 Success</title></head><body>"
            b"<h1>Encrypted HTTPS on 16-bit 8086!</h1>"
            b"<p>Cipher: TLS_CHACHA20_POLY1305_SHA256 + X25519 + streaming gzip.</p>"
            b"<p><a href=\"/secret\">Verified Link</a></p>"
            b"</body></html>"
        )
        gz = gzip.compress(html)
        body = make_chunked(gz, 73)
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Content-Encoding: gzip\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            + body
        )

    def gemini_handler(req: bytes) -> bytes:
        req_line = req.split(b"\r\n", 1)[0].decode("ascii", "ignore")
        if req_line.endswith("/old"):
            return b"31 /capsule\r\n"
        return (
            b"20 text/gemini\r\n"
            b"# 8086 Geminispace Capsule\n"
            b"Welcome to Gemini over native TLS 1.3 on an IBM PS/2!\n"
            b"=> /about About this 8086\n"
            b"=> https://web86.local.test/ HTTPS Mirror\n"
            b"> Zero-dep Rust compiled by wasm86\n"
        )

    def tcp_factory(ip: str, port: int):
        if ip == "10.0.2.2" and port == 53:
            return VirtualDnsTcpSocket(
                {
                    "retro.test": bytes([93, 184, 216, 34]),
                    "web86.local.test": bytes([10, 0, 2, 2]),
                }
            )
        if ip == "10.0.2.15" and port == 80:
            return VirtualHttpSocket(http_10_0_2_15)
        if ip == "93.184.216.34" and port == 80:
            return VirtualHttpSocket(http_retro_dns)
        if ip == "10.0.2.2" and port == 443:
            sock = VirtualTls13HttpSocket(tls_ctx, https_tls13_handler)
            tls_sessions.append(sock)
            return sock
        if ip == "10.0.2.2" and port == 1965:
            return VirtualTls13GeminiSocket(active_gemini_ctx[0], gemini_handler)
        if ip == "10.0.2.15" and port == 70:
            return VirtualGopherSocket()
        return None

    vfs = {
        "/etc/hosts": b"127.0.0.1 localhost\n10.0.2.15 ps2\n",
        "/var/www/index.html": (
            b"<html><head><title>PS/2 Local File</title></head><body>"
            b"<h1>IBM PS/2 Model 25</h1>"
            b"<p>Local file:// rendering works!</p>"
            b'<a href="http://10.0.2.15/">Local Server</a></body></html>'
        ),
    }

    def run_web(args: list[str], stdin_bytes: bytes = b"") -> tuple[int, str, str, ElksEmulator]:
        emu = ElksEmulator(
            stdin_bytes=stdin_bytes,
            vfs_files=vfs,
            tcp_factory=tcp_factory,
            count_insns=True,
        )
        emu.load_binary(str(web_bin), ["web"] + args)
        rc = emu.run(max_insns=200_000_000)
        return rc, emu.stdout_buf.decode("latin-1"), emu.stderr_buf.decode("latin-1"), emu

    # 1. about:home
    rc, out, err, emu = run_web(["--dump", "about:home"])
    assert rc == 0, f"about:home failed rc={rc} err={err}"
    assert "TITLE: Web86 - 8086 Web Browser" in out and "CERN First Website" in out, out
    print(f"[PASS] 1. about:home        ({emu.loaded_format}, {emu.insn_count:,} insns, peak {emu.peak_ram_bytes:,} B)")

    # 2. file:///var/www/index.html
    rc, out, err, emu = run_web(["--dump", "file:///var/www/index.html"])
    assert rc == 0, f"file:// failed rc={rc} err={err}"
    assert "TITLE: PS/2 Local File" in out and "IBM PS/2 Model 25" in out and "[1] http://10.0.2.15/" in out, out
    print(f"[PASS] 2. file://           ({emu.insn_count:,} insns)")

    # 3. http://10.0.2.15/ (302 redirect + cookie + chunked + gzip!)
    rc, out, err, emu = run_web(["--dump", "http://10.0.2.15/"])
    assert rc == 0, f"http:// failed rc={rc} err={err}"
    assert "URL: http://10.0.2.15/home" in out, out
    assert "TITLE: ELKS 8086 Live HTTP" in out, out
    assert "CookieOK=True GzipReq=True" in out, out
    assert "var ignored" not in out, out
    assert "[1] http://10.0.2.15/next" in out, out
    print(f"[PASS] 3. http://+302+gzip  ({emu.insn_count:,} insns, peak {emu.peak_ram_bytes:,} B)")

    # 4. http://retro.test/ (DNS-over-TCP to 10.0.2.2:53!)
    rc, out, err, emu = run_web(["--dump", "http://retro.test/"])
    assert rc == 0, f"DNS+http:// failed rc={rc} err={err}"
    assert "TITLE: DNS Resolved Page" in out and "Resolved via TCP DNS!" in out, out
    print(f"[PASS] 4. DNS-over-TCP+HTTP ({emu.insn_count:,} insns)")

    # 5. https://web86.local.test/ (LIVE OpenSSL 3.5.4 TLS 1.3 + gzip + TOFU CN/SHA-256!)
    rc, out, err, emu = run_web(["--dump", "https://web86.local.test/"])
    assert rc == 0, f"https:// TLS 1.3 failed rc={rc} err={err}\nout={out}"
    assert tls_meta["sni"] == "web86.local.test", f"SNI mismatch: {tls_meta}"
    assert tls_sessions and tls_sessions[-1].negotiated_cipher, "TLS handshake did not complete"
    cipher_name = tls_sessions[-1].negotiated_cipher[0]
    assert "CHACHA20_POLY1305" in cipher_name, f"unexpected cipher {cipher_name}"
    assert f"CN=web86.local.test SHA256:{expected_sha12}" in out, f"missing TOFU cert info:\n{out}"
    assert "TITLE: Native 8086 TLS 1.3 Success" in out, out
    assert "Encrypted HTTPS on 16-bit 8086!" in out, out
    assert "[1] https://web86.local.test/secret" in out, out
    print(
        f"[PASS] 5. HTTPS TLS 1.3+gz  ({cipher_name}, SNI={tls_meta['sni']}, "
        f"{emu.insn_count:,} 8086 insns, peak {emu.peak_ram_bytes:,} B)"
    )

    # 6. gopher://10.0.2.15/1/
    rc, out, err, emu = run_web(["--dump", "gopher://10.0.2.15/1/"])
    assert rc == 0, f"gopher:// failed rc={rc} err={err}"
    assert "Welcome to Web86 Gopher!" in out and "Read Me" in out, out
    print(f"[PASS] 6. gopher://         ({emu.insn_count:,} insns)")

    # 7. Interactive 80x25 ANSI TUI + termios restore
    rc, out, err, emu = run_web(["http://10.0.2.15/"], stdin_bytes=b"\t\rq")
    assert rc == 0, f"TUI failed rc={rc} err={err}"
    assert "\x1b[2J" in out and "ELKS 8086 Live HTTP" in out, "missing TUI ANSI render"
    assert bytes(emu.termios) == emu.initial_termios, "TUI did not restore termios on exit!"
    print(f"[PASS] 7. Interactive TUI   ({emu.insn_count:,} insns, termios cleanly restored)")

    # 8. gemini://web86.local.test/ (LIVE OpenSSL TLS 1.3 port 1965 + Gemtext + TOFU save!)
    rc, out, err, emu = run_web(["--dump", "gemini://web86.local.test/"])
    assert rc == 0, f"gemini:// failed rc={rc} err={err}\nout={out}"
    assert "TITLE: 8086 Geminispace Capsule" in out, out
    assert f"CN=web86.local.test SHA256:{expected_sha12} [NEW]" in out, out
    assert "[1] gemini://web86.local.test/about" in out, out
    assert "[2] https://web86.local.test/" in out, out
    assert "/root/.web86.pins" in emu.vfs, "TOFU pins file was not created"
    pins_saved = emu.vfs["/root/.web86.pins"]
    assert b"web86.local.test:1965 " in pins_saved, pins_saved
    print(f"[PASS] 8. gemini:// TLS 1.3 ({emu.insn_count:,} insns, TOFU pin saved)")

    # 9. Persistent TOFU pin match ([PIN]) AND MITM cert-change rejection!
    vfs["/root/.web86.pins"] = bytes(pins_saved)
    rc, out, err, emu = run_web(["--dump", "gemini://web86.local.test/"])
    assert rc == 0 and "[PIN]" in out, f"TOFU pin match failed rc={rc} out={out} err={err}"

    active_gemini_ctx[0] = rogue_tls_ctx
    rc, out, err, emu = run_web(["--dump", "gemini://web86.local.test/"])
    assert rc != 0 and "TOFU MISMATCH" in err, f"MITM cert should have been rejected! rc={rc} err={err}"
    print(f"[PASS] 9. TOFU pin+MITM     (matched [PIN], rejected rogue cert with TOFU MISMATCH)")

    print("\nALL 9 ON-DEVICE 8086 WEB86 TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
