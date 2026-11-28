#!/usr/bin/env python3
"""End-to-end 16-bit 8086 Unicorn ELKS verification suite for chat86.

Runs the compiled ELKS 8086 binary (`build/elks/chat86`) on an emulated 16-bit
Intel 8086 CPU (`wasm86/tools/elks-emu.py`) against in-process virtual servers
(zero OS network sockets required), including a real OpenSSL TLS 1.3 server via
`ssl.MemoryBIO`:

  1. `--once` over LIVE OpenSSL TLS 1.3 HTTPS + `/bootopts` `DNSIP=` DNS-over-TCP
     + `Transfer-Encoding: chunked` + SSE token streaming (mid-stream flush check!)
  2. Interactive multi-turn REPL over HTTP (`CHAT86_API_KEY`, 2 turns + `/clear`
     + `/model` + 3rd turn + `/quit`, plus clean EOF exit)
  3. Non-streaming JSON (`Content-Type: application/json`, `message.content`,
     `Content-Length`) + `--host/--port/--path/--http` + `/bootopts` `GATEWAY=` DNS
  4. HTTP 401 JSON error & HTTP 500 plain-text error (non-zero rc + stderr diagnostic)
"""

from __future__ import annotations

import importlib.util
import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
ELKS_EMU_PATH = ROOT / "wasm86" / "tools" / "elks-emu.py"

spec = importlib.util.spec_from_file_location("elks_emu", ELKS_EMU_PATH)
assert spec and spec.loader
elks_emu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elks_emu)

ElksEmulator = elks_emu.ElksEmulator
VirtualSocket = elks_emu.VirtualSocket


def parse_http_request(raw: bytes) -> tuple[str, dict[str, str], bytes] | None:
    """Returns `(request_line, lower_headers, body)` once full Content-Length body arrives."""
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        return None
    head_bytes = raw[:sep]
    body = raw[sep + 4 :]
    lines = head_bytes.decode("latin-1").split("\r\n")
    req_line = lines[0]
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    clen = int(headers.get("content-length", "0"))
    if len(body) < clen:
        return None
    return req_line, headers, body[:clen]


def make_chunked(chunks: list[bytes]) -> bytes:
    out = bytearray()
    for c in chunks:
        if c:
            out.extend(f"{len(c):x}\r\n".encode("ascii"))
            out.extend(c)
            out.extend(b"\r\n")
    out.extend(b"0\r\n\r\n")
    return bytes(out)


class VirtualDnsTcpSocket(VirtualSocket):
    """Minimal RFC 1035 DNS-over-TCP responder mapping hostnames to IPv4 addresses."""

    def __init__(self, records: dict[str, bytes], query_log: list[str]) -> None:
        self.records = {k.lower(): v for k, v in records.items()}
        self.query_log = query_log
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
        pos = 12
        labels = []
        while pos < len(msg) and msg[pos] != 0:
            ln = msg[pos]
            pos += 1
            labels.append(msg[pos : pos + ln].decode("ascii", "ignore"))
            pos += ln
        qend = pos + 5
        host = ".".join(labels).lower()
        self.query_log.append(host)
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


class VirtualHttpPostSocket(VirtualSocket):
    """In-process HTTP/1.1 POST server supporting full Content-Length body assembly."""

    def __init__(self, handler: Callable[[str, dict[str, str], bytes], bytes]) -> None:
        self.handler = handler
        self.rx = bytearray()
        self.tx = bytearray()
        self.handled = False

    def on_send(self, data: bytes) -> None:
        self.rx.extend(data)
        if not self.handled:
            parsed = parse_http_request(bytes(self.rx))
            if parsed is not None:
                self.handled = True
                self.tx.extend(self.handler(*parsed))

    def on_recv(self, max_len: int) -> bytes:
        chunk = bytes(self.tx[:max_len])
        del self.tx[: len(chunk)]
        return chunk


class VirtualTls13StreamingSocket(VirtualSocket):
    """Real OpenSSL TLS 1.3 server over ssl.MemoryBIO that drips SSE chunks across TLS records."""

    def __init__(
        self,
        ctx: ssl.SSLContext,
        handler: Callable[[str, dict[str, str], bytes], list[bytes]],
        stdout_probe: Callable[[], bytes] | None = None,
    ) -> None:
        self.handler = handler
        self.stdout_probe = stdout_probe
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.ssl_obj = ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
        self.handshake_done = False
        self.app_rx = bytearray()
        self.pending_writes: list[bytes] = []
        self.responded = False
        self.unwrapped = False
        self.negotiated_cipher: tuple | None = None
        self.mid_stream_stdout_len = 0

    def _enqueue_next_record(self) -> None:
        if self.out_bio.pending > 0:
            return
        if self.pending_writes:
            # Before releasing the very last SSE chunk (`[DONE]`), probe emulator stdout to
            # verify earlier tokens were ALREADY streamed live to stdout!
            if len(self.pending_writes) == 1 and self.stdout_probe is not None:
                self.mid_stream_stdout_len = len(self.stdout_probe())
            part = self.pending_writes.pop(0)
            self.ssl_obj.write(part)
        elif self.responded and not self.unwrapped:
            self.unwrapped = True
            try:
                self.ssl_obj.unwrap()
            except (ssl.SSLWantReadError, ssl.SSLError):
                pass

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
            parsed = parse_http_request(bytes(self.app_rx))
            if parsed is not None:
                self.responded = True
                self.pending_writes = list(self.handler(*parsed))
                self._enqueue_next_record()

    def on_send(self, data: bytes) -> None:
        self.in_bio.write(data)
        self._pump()

    def on_recv(self, max_len: int) -> bytes:
        self._pump()
        if self.handshake_done and self.responded:
            self._enqueue_next_record()
        return self.out_bio.read(max_len)


def build_tls13_context(cn: str) -> tuple[ssl.SSLContext, dict]:
    td = tempfile.mkdtemp(prefix="chat86_tls_")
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
            f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(crt_path, key_path)
    meta: dict = {"sni": None}

    def sni_cb(_sock, server_name, _ctx):
        meta["sni"] = server_name

    ctx.sni_callback = sni_cb
    return ctx, meta


def main() -> int:
    chat_bin = ROOT / "build" / "elks" / "chat86"
    if not chat_bin.is_file():
        print(f"ERROR: {chat_bin} not found", file=sys.stderr)
        return 1

    # -----------------------------------------------------------------------
    # Test 1: `--once` over LIVE OpenSSL TLS 1.3 HTTPS + `/bootopts` DNSIP +
    #         DNS-over-TCP + `Transfer-Encoding: chunked` + SSE streaming!
    # -----------------------------------------------------------------------
    tls_ctx, tls_meta = build_tls13_context("ai.chat86.test")
    dns_queries_1: list[str] = []
    captured_tls_req: list[tuple[str, dict[str, str], dict]] = []
    tls_sessions: list[VirtualTls13StreamingSocket] = []

    def https_sse_handler(req_line: str, headers: dict[str, str], body: bytes) -> list[bytes]:
        payload = json.loads(body.decode("utf-8"))
        captured_tls_req.append((req_line, headers, payload))

        # Construct HTTP chunked SSE parts delivered as separate TLS 1.3 records,
        # intentionally splitting one SSE JSON line across two HTTP chunks!
        hdr = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream; charset=utf-8\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
        )
        ev1 = (
            b": keep-alive\n\n"
            b'data: {"id":"cmpl-1","choices":[{"index":0,"delta":{"role":"assistant","content":null}}]}\n\n'
            b'data: {"id":"cmpl-1","choices":[{"index":0,"delta":{"content":"Hello"}}]}\n\n'
        )
        ev2_full = (
            b'data: {"id":"cmpl-1","choices":[{"index":0,"delta":{"content":" from \\"8086\\"!"}}]}\n\n'
        )
        ev2_a, ev2_b = ev2_full[:31], ev2_full[31:]
        ev3 = (
            b'data: {"id":"cmpl-1","choices":[{"index":0,"delta":{"content":"\\nLine 2\\tOK \\u0026 \\u2713"}}]}\n\n'
        )
        ev_done = b"data: [DONE]\n\n"

        def chunk_frame(b: bytes) -> bytes:
            return f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n"

        return [
            hdr + chunk_frame(ev1),
            chunk_frame(ev2_a),
            chunk_frame(ev2_b) + chunk_frame(ev3),
            chunk_frame(ev_done) + b"0\r\n\r\n",
        ]

    emu1_ref: list[ElksEmulator] = []

    def tcp_factory_1(ip: str, port: int):
        if ip == "10.0.2.53" and port == 53:
            return VirtualDnsTcpSocket(
                {"ai.chat86.test": bytes([10, 0, 2, 42])},
                dns_queries_1,
            )
        if ip == "10.0.2.42" and port == 443:
            sock = VirtualTls13StreamingSocket(
                tls_ctx,
                https_sse_handler,
                stdout_probe=lambda: bytes(emu1_ref[0].stdout_buf),
            )
            tls_sessions.append(sock)
            return sock
        return None

    emu1 = ElksEmulator(
        vfs_files={
            "/bootopts": b"# ELKS bootopts\nLOCALIP=10.0.2.15\nGATEWAY=10.0.2.2\nDNSIP=10.0.2.53\n",
        },
        tcp_factory=tcp_factory_1,
        count_insns=True,
    )
    emu1_ref.append(emu1)
    emu1.load_binary(
        str(chat_bin),
        [
            "chat86",
            "--url",
            "https://ai.chat86.test/v1/chat/completions",
            "--key",
            "sk-8086-live",
            "--model",
            "gpt-4o-mini",
            "--system",
            'You are "8086" AI.',
            "--once",
            'Say "hi" to ELKS\\8086\tnow!',
        ],
    )
    rc1 = emu1.run(max_insns=200_000_000)
    out1 = emu1.stdout_buf.decode("utf-8")
    err1 = emu1.stderr_buf.decode("utf-8", "replace")
    assert rc1 == 0, f"Test 1 failed rc={rc1} err={err1!r} out={out1!r}"
    assert err1 == "", f"Test 1 unexpected stderr: {err1!r}"
    assert dns_queries_1 == ["ai.chat86.test"], f"DNS queries mismatch: {dns_queries_1}"
    assert tls_meta["sni"] == "ai.chat86.test", f"SNI mismatch: {tls_meta}"
    assert tls_sessions and tls_sessions[-1].negotiated_cipher, "TLS handshake did not complete"
    cipher_name = tls_sessions[-1].negotiated_cipher[0]
    assert "CHACHA20_POLY1305" in cipher_name, f"unexpected cipher: {cipher_name}"
    assert len(captured_tls_req) == 1
    req_line, hdrs, body_json = captured_tls_req[0]
    assert req_line == "POST /v1/chat/completions HTTP/1.1", req_line
    assert hdrs.get("host") == "ai.chat86.test", hdrs
    assert hdrs.get("authorization") == "Bearer sk-8086-live", hdrs
    assert hdrs.get("content-type") == "application/json", hdrs
    assert body_json == {
        "model": "gpt-4o-mini",
        "stream": True,
        "messages": [
            {"role": "system", "content": 'You are "8086" AI.'},
            {"role": "user", "content": 'Say "hi" to ELKS\\8086\tnow!'},
        ],
    }, f"JSON body mismatch: {body_json}"
    expected_out1 = 'Hello from "8086"!\nLine 2\tOK & ✓\n'
    assert out1 == expected_out1, f"Test 1 stdout mismatch:\ngot:  {out1!r}\nwant: {expected_out1!r}"
    assert tls_sessions[-1].mid_stream_stdout_len > 0, (
        "Expected live mid-stream stdout flush before [DONE] chunk was delivered!"
    )
    print(
        f"[PASS] 1. HTTPS TLS 1.3+DNS+SSE ({emu1.loaded_format}, {cipher_name}, "
        f"SNI={tls_meta['sni']}, live_midstream={tls_sessions[-1].mid_stream_stdout_len}B, "
        f"{emu1.insn_count:,} 8086 insns, peak {emu1.peak_ram_bytes:,} B)"
    )

    # -----------------------------------------------------------------------
    # Test 2: Interactive multi-turn REPL over HTTP (`CHAT86_API_KEY`, 2 turns
    #         + `/clear` + `/model` + 3rd turn + `/quit`, plus clean EOF exit)
    # -----------------------------------------------------------------------
    repl_requests: list[tuple[dict[str, str], dict]] = []

    def http_repl_handler(_req_line: str, headers: dict[str, str], body: bytes) -> bytes:
        payload = json.loads(body.decode("utf-8"))
        repl_requests.append((headers, payload))
        turn_no = len(repl_requests)
        last_user = payload["messages"][-1]["content"]
        reply = f"Reply#{turn_no}({payload['model']}): {last_user}"
        ev1 = (
            "data: "
            + json.dumps({"choices": [{"delta": {"content": reply[:10]}}]})
            + "\n\n"
        ).encode("utf-8")
        ev2 = (
            "data: "
            + json.dumps({"choices": [{"delta": {"content": reply[10:]}}]})
            + "\n\n"
            + "data: [DONE]\n\n"
        ).encode("utf-8")
        chunked = make_chunked([ev1, ev2])
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            + chunked
        )

    def tcp_factory_repl(ip: str, port: int):
        if ip == "10.0.2.15" and port == 8080:
            return VirtualHttpPostSocket(http_repl_handler)
        return None

    repl_stdin = (
        b"First question on 8086\n"
        b"Follow-up referencing turn 1\n"
        b"/clear\n"
        b"/model llama-8086\n"
        b"Fresh turn after clear\n"
        b"/quit\n"
    )
    emu2 = ElksEmulator(
        stdin_bytes=repl_stdin,
        env={"LOCALIP": "10.0.2.15", "GATEWAY": "10.0.2.2", "CHAT86_API_KEY": "sk-env-repl"},
        tcp_factory=tcp_factory_repl,
        count_insns=True,
    )
    emu2.load_binary(
        str(chat_bin),
        [
            "chat86",
            "--url",
            "http://10.0.2.15:8080/v1/chat/completions",
            "--model",
            "gpt-4o-mini",
            "--system",
            "Be concise.",
        ],
    )
    rc2 = emu2.run(max_insns=200_000_000)
    out2 = emu2.stdout_buf.decode("utf-8")
    err2 = emu2.stderr_buf.decode("utf-8", "replace")
    assert rc2 == 0, f"Test 2 REPL failed rc={rc2} err={err2!r} out={out2!r}"
    assert err2 == "", f"Test 2 unexpected stderr: {err2!r}"
    assert len(repl_requests) == 3, f"expected 3 turns, got {len(repl_requests)}"

    # Verify Authorization header from CHAT86_API_KEY env var on every turn.
    for idx, (hdrs, _) in enumerate(repl_requests):
        assert hdrs.get("authorization") == "Bearer sk-env-repl", f"turn {idx+1} auth: {hdrs}"

    # Turn 1: system + user1
    assert repl_requests[0][1]["model"] == "gpt-4o-mini"
    assert repl_requests[0][1]["messages"] == [
        {"role": "system", "content": "Be concise."},
        {"role": "user", "content": "First question on 8086"},
    ], repl_requests[0][1]

    # Turn 2: MUST include turn 1's user + assistant history!
    assert repl_requests[1][1]["model"] == "gpt-4o-mini"
    assert repl_requests[1][1]["messages"] == [
        {"role": "system", "content": "Be concise."},
        {"role": "user", "content": "First question on 8086"},
        {"role": "assistant", "content": "Reply#1(gpt-4o-mini): First question on 8086"},
        {"role": "user", "content": "Follow-up referencing turn 1"},
    ], repl_requests[1][1]

    # Turn 3: AFTER `/clear` + `/model llama-8086`, history MUST be reset and model updated!
    assert repl_requests[2][1]["model"] == "llama-8086"
    assert repl_requests[2][1]["messages"] == [
        {"role": "system", "content": "Be concise."},
        {"role": "user", "content": "Fresh turn after clear"},
    ], repl_requests[2][1]

    assert "you> " in out2
    assert "[history cleared]" in out2
    assert "[model: llama-8086]" in out2
    assert "Reply#3(llama-8086): Fresh turn after clear" in out2
    print(
        f"[PASS] 2. Multi-turn HTTP REPL  (3 turns, history preserved + /clear + /model + /quit, "
        f"{emu2.insn_count:,} insns, peak {emu2.peak_ram_bytes:,} B)"
    )

    # Test 2b: REPL EOF exit cleanly
    emu2b = ElksEmulator(stdin_bytes=b"", tcp_factory=tcp_factory_repl, count_insns=True)
    emu2b.load_binary(str(chat_bin), ["chat86", "--host", "10.0.2.15", "--port", "8080", "--http"])
    rc2b = emu2b.run(max_insns=50_000_000)
    assert rc2b == 0, f"REPL EOF failed rc={rc2b}"
    assert emu2b.stdout_buf.startswith(b"you> "), emu2b.stdout_buf
    print(f"[PASS] 2b. REPL EOF clean exit  ({emu2b.insn_count:,} insns)")

    # -----------------------------------------------------------------------
    # Test 3: Non-streaming JSON + `--host/--port/--path/--http` + `/bootopts`
    #         `GATEWAY=` DNS fallback
    # -----------------------------------------------------------------------
    dns_queries_3: list[str] = []

    def http_nonstream_handler(req_line: str, headers: dict[str, str], _body: bytes) -> bytes:
        assert req_line == "POST /custom/chat HTTP/1.1", req_line
        assert headers.get("host") == "plain.chat86.test:8081", headers
        assert "authorization" not in headers, "empty key should omit Authorization header"
        resp_body = json.dumps(
            {
                "id": "cmpl-plain",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": 'Non-stream "JSON" OK!'},
                    }
                ],
            }
        ).encode("utf-8")
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + resp_body
        )

    def tcp_factory_3(ip: str, port: int):
        if ip == "10.0.2.9" and port == 53:
            return VirtualDnsTcpSocket({"plain.chat86.test": bytes([10, 0, 2, 20])}, dns_queries_3)
        if ip == "10.0.2.20" and port == 8081:
            return VirtualHttpPostSocket(http_nonstream_handler)
        return None

    emu3 = ElksEmulator(
        vfs_files={"/bootopts": b"LOCALIP=10.0.2.15\nGATEWAY=10.0.2.9\n"},
        tcp_factory=tcp_factory_3,
        count_insns=True,
    )
    emu3.load_binary(
        str(chat_bin),
        [
            "chat86",
            "--host",
            "plain.chat86.test",
            "--port",
            "8081",
            "--path",
            "/custom/chat",
            "--http",
            "--once",
            "Ping",
        ],
    )
    rc3 = emu3.run(max_insns=100_000_000)
    out3 = emu3.stdout_buf.decode("utf-8")
    err3 = emu3.stderr_buf.decode("utf-8", "replace")
    assert rc3 == 0, f"Test 3 failed rc={rc3} err={err3!r}"
    assert dns_queries_3 == ["plain.chat86.test"], dns_queries_3
    assert out3 == 'Non-stream "JSON" OK!\n', f"Test 3 stdout mismatch: {out3!r}"
    print(f"[PASS] 3. Non-stream JSON+GW    ({emu3.insn_count:,} insns, peak {emu3.peak_ram_bytes:,} B)")

    # -----------------------------------------------------------------------
    # Test 4: HTTP 401 (JSON error) and HTTP 500 (plain-text error) handling
    # -----------------------------------------------------------------------
    def http_401_handler(_req_line: str, _headers: dict[str, str], _body: bytes) -> bytes:
        err_body = json.dumps(
            {"error": {"message": "Incorrect API key provided", "type": "invalid_request_error"}}
        ).encode("utf-8")
        return (
            b"HTTP/1.1 401 Unauthorized\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(err_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + err_body
        )

    def http_500_handler(_req_line: str, _headers: dict[str, str], _body: bytes) -> bytes:
        err_body = b"Backend model overloaded\n"
        return (
            b"HTTP/1.1 500 Internal Server Error\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(err_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + err_body
        )

    emu4a = ElksEmulator(
        tcp_factory=lambda ip, port: VirtualHttpPostSocket(http_401_handler)
        if (ip == "10.0.2.15" and port == 80)
        else None,
        count_insns=True,
    )
    emu4a.load_binary(
        str(chat_bin),
        ["chat86", "--url", "http://10.0.2.15/v1/chat/completions", "--key", "bad", "--once", "Hi"],
    )
    rc4a = emu4a.run(max_insns=50_000_000)
    err4a = emu4a.stderr_buf.decode("utf-8", "replace")
    assert rc4a != 0, f"HTTP 401 must exit non-zero, got rc={rc4a}"
    assert emu4a.stdout_buf == b"", f"HTTP 401 should not write stdout: {emu4a.stdout_buf!r}"
    assert "401" in err4a and "Incorrect API key provided" in err4a, f"401 stderr mismatch: {err4a!r}"
    print(f"[PASS] 4a. HTTP 401 JSON error  (rc={rc4a}, stderr={err4a.strip()!r}, {emu4a.insn_count:,} insns)")

    emu4b = ElksEmulator(
        tcp_factory=lambda ip, port: VirtualHttpPostSocket(http_500_handler)
        if (ip == "10.0.2.15" and port == 80)
        else None,
        count_insns=True,
    )
    emu4b.load_binary(
        str(chat_bin),
        ["chat86", "--url", "http://10.0.2.15/v1/chat/completions", "--once", "Hi"],
    )
    rc4b = emu4b.run(max_insns=50_000_000)
    err4b = emu4b.stderr_buf.decode("utf-8", "replace")
    assert rc4b != 0, f"HTTP 500 must exit non-zero, got rc={rc4b}"
    assert emu4b.stdout_buf == b"", f"HTTP 500 should not write stdout: {emu4b.stdout_buf!r}"
    assert "500" in err4b and "Backend model overloaded" in err4b, f"500 stderr mismatch: {err4b!r}"
    print(f"[PASS] 4b. HTTP 500 text error  (rc={rc4b}, stderr={err4b.strip()!r}, {emu4b.insn_count:,} insns)")

    print("\nALL ON-DEVICE 8086 CHAT86 TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
