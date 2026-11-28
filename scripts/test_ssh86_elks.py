#!/usr/bin/env python3
"""End-to-end 16-bit 8086 Unicorn ELKS verification suite for ssh86 (build/elks/ssh86).

Runs the actual compiled ELKS 8086 binary (`build/elks/ssh86`) on an emulated 16-bit
8086 CPU (`wasm86/tools/elks-emu.py`) against an in-process real SSH-2 server
(`curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com`, strict-kex):

  1. Password auth + `exec` command -> verifies stdout, stderr, exit 0, and TOFU pin
     saved to `/root/.ssh86.hosts`!
  2. Re-connect to same host with `ssh-ed25519` public-key auth (`-i <seed_hex>`) + `exec`
     -> verifies 8086's Ed25519 signature (independently via OpenSSL/cryptography) and
     existing TOFU pin match!
  3. Re-connect to same host with a DIFFERENT server Ed25519 host key (MITM attack) ->
     verifies `ssh86` detects mismatch, prints MITM warning, and aborts with exit code 2!
  4. Non-zero remote `exit-status` (42) + DNS-over-TCP via `/bootopts` `DNSIP=` + `-p 2222`
     + `--hosts` + `SSH86_PASS` env var!
  5. Interactive shell mode (`pty-req("vt100", 80, 25)` + `shell` + raw termios restore)!
"""

from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path
from typing import Callable, Optional

ROOT = Path(__file__).resolve().parent.parent
ELKS_EMU_PATH = ROOT / "wasm86" / "tools" / "elks-emu.py"

spec = importlib.util.spec_from_file_location("elks_emu", ELKS_EMU_PATH)
assert spec and spec.loader
elks_emu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elks_emu)

ElksEmulator = elks_emu.ElksEmulator
VirtualSocket = elks_emu.VirtualSocket

# ---------------------------------------------------------------------------
# Crypto backend: prefer independent `cryptography` (OpenSSL), fallback pure-Python
# ---------------------------------------------------------------------------

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _cg_ed25519
    from cryptography.hazmat.primitives.asymmetric import x25519 as _cg_x25519
    from cryptography.hazmat.primitives.ciphers import Cipher as _CgCipher
    from cryptography.hazmat.primitives.ciphers import algorithms as _cg_algs
    from cryptography.hazmat.primitives.poly1305 import Poly1305 as _CgPoly1305

    CRYPTO_BACKEND = "cryptography (OpenSSL)"

    def x25519_public(priv_bytes: bytes) -> bytes:
        return _cg_x25519.X25519PrivateKey.from_private_bytes(priv_bytes).public_key().public_bytes_raw()

    def x25519_exchange(priv_bytes: bytes, peer_pub: bytes) -> bytes:
        priv = _cg_x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
        peer = _cg_x25519.X25519PublicKey.from_public_bytes(peer_pub)
        return priv.exchange(peer)

    def ed25519_public(seed: bytes) -> bytes:
        return _cg_ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()

    def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
        return _cg_ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(msg)

    def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            _cg_ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except Exception:
            return False

    def chacha20_xor(key: bytes, counter: int, seqno: int, data: bytes) -> bytes:
        nonce16 = struct.pack("<I", counter) + b"\x00" * 8 + struct.pack(">I", seqno)
        enc = _CgCipher(_cg_algs.ChaCha20(key, nonce16), mode=None).encryptor()
        return enc.update(data)

    def poly1305_tag(otk: bytes, data: bytes) -> bytes:
        return _CgPoly1305.generate_tag(otk, data)

except ImportError:
    CRYPTO_BACKEND = "pure-python RFC 7748/8032/8439"

    _P = (1 << 255) - 19
    _L = (1 << 252) + 27742317777372353535851937790883648493
    _D = (-121665 * pow(121666, _P - 2, _P)) % _P
    _I = pow(2, (_P - 1) // 4, _P)
    _BY = (4 * pow(5, _P - 2, _P)) % _P
    _BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
    _B = (_BX, _BY, 1, (_BX * _BY) % _P)

    def _x25519_ladder(k_bytes: bytes, u_bytes: bytes) -> bytes:
        k = bytearray(k_bytes)
        k[0] &= 248
        k[31] &= 127
        k[31] |= 64
        scalar = int.from_bytes(k, "little")
        u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
        x1, x2, z2, x3, z3 = u, 1, 0, u, 1
        swap = 0
        for t in range(254, -1, -1):
            kt = (scalar >> t) & 1
            swap ^= kt
            if swap:
                x2, x3 = x3, x2
                z2, z3 = z3, z2
            swap = kt
            a = (x2 + z2) % _P
            aa = (a * a) % _P
            b = (x2 - z2) % _P
            bb = (b * b) % _P
            e = (aa - bb) % _P
            c = (x3 + z3) % _P
            d = (x3 - z3) % _P
            da = (d * a) % _P
            cb = (c * b) % _P
            x3 = pow(da + cb, 2, _P)
            z3 = (x1 * pow(da - cb, 2, _P)) % _P
            x2 = (aa * bb) % _P
            z2 = (e * (aa + 121665 * e)) % _P
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        return ((x2 * pow(z2, _P - 2, _P)) % _P).to_bytes(32, "little")

    def x25519_public(priv_bytes: bytes) -> bytes:
        return _x25519_ladder(priv_bytes, (9).to_bytes(32, "little"))

    def x25519_exchange(priv_bytes: bytes, peer_pub: bytes) -> bytes:
        return _x25519_ladder(priv_bytes, peer_pub)

    def _ed_add(p, q):
        x1, y1, z1, t1 = p
        x2, y2, z2, t2 = q
        a = ((y1 - x1) * (y2 - x2)) % _P
        b = ((y1 + x1) * (y2 + x2)) % _P
        c = (2 * _D * t1 * t2) % _P
        d = (2 * z1 * z2) % _P
        e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
        return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)

    def _ed_mul(p, s: int):
        r = (0, 1, 1, 0)
        q = p
        while s > 0:
            if s & 1:
                r = _ed_add(r, q)
            q = _ed_add(q, q)
            s >>= 1
        return r

    def _ed_pack(p) -> bytes:
        x, y, z, _ = p
        zi = pow(z, _P - 2, _P)
        ax, ay = (x * zi) % _P, (y * zi) % _P
        out = bytearray(ay.to_bytes(32, "little"))
        out[31] |= (ax & 1) << 7
        return bytes(out)

    def _ed_unpack(b: bytes):
        y = int.from_bytes(b, "little") & ((1 << 255) - 1)
        if y >= _P:
            return None
        sign = b[31] >> 7
        u = (y * y - 1) % _P
        v = (_D * y * y + 1) % _P
        x = (u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P)) % _P
        if (v * x * x) % _P != u:
            x = (x * _I) % _P
        if (v * x * x) % _P != u:
            return None
        if x == 0 and sign:
            return None
        if (x & 1) != sign:
            x = (-x) % _P
        return (x, y, 1, (x * y) % _P)

    def ed25519_public(seed: bytes) -> bytes:
        h = bytearray(hashlib.sha512(seed).digest())
        h[0] &= 248
        h[31] &= 63
        h[31] |= 64
        s = int.from_bytes(h[:32], "little")
        return _ed_pack(_ed_mul(_B, s))

    def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
        h = bytearray(hashlib.sha512(seed).digest())
        h[0] &= 248
        h[31] &= 63
        h[31] |= 64
        s = int.from_bytes(h[:32], "little")
        pub = _ed_pack(_ed_mul(_B, s))
        r = int.from_bytes(hashlib.sha512(bytes(h[32:]) + msg).digest(), "little") % _L
        r_enc = _ed_pack(_ed_mul(_B, r))
        k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _L
        sv = (r + k * s) % _L
        return r_enc + sv.to_bytes(32, "little")

    def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
        if len(sig) != 64:
            return False
        s = int.from_bytes(sig[32:], "little")
        if s >= _L:
            return False
        a = _ed_unpack(pub)
        r = _ed_unpack(sig[:32])
        if a is None or r is None:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
        lhs = _ed_pack(_ed_mul(_B, s))
        rhs = _ed_pack(_ed_add(r, _ed_mul(a, k)))
        return lhs == rhs

    def _rotl32(v: int, n: int) -> int:
        return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))

    def _chacha_block(key: bytes, counter: int, seqno: int) -> bytes:
        nonce = b"\x00" * 8 + struct.pack(">I", seqno)
        st = list(struct.unpack("<4I", b"expand 32-byte k"))
        st.extend(struct.unpack("<8I", key))
        st.append(counter & 0xFFFFFFFF)
        st.extend(struct.unpack("<3I", nonce))
        w = st[:]
        for _ in range(10):
            for a, b, c, d in (
                (0, 4, 8, 12),
                (1, 5, 9, 13),
                (2, 6, 10, 14),
                (3, 7, 11, 15),
                (0, 5, 10, 15),
                (1, 6, 11, 12),
                (2, 7, 8, 13),
                (3, 4, 9, 14),
            ):
                w[a] = (w[a] + w[b]) & 0xFFFFFFFF
                w[d] = _rotl32(w[d] ^ w[a], 16)
                w[c] = (w[c] + w[d]) & 0xFFFFFFFF
                w[b] = _rotl32(w[b] ^ w[c], 12)
                w[a] = (w[a] + w[b]) & 0xFFFFFFFF
                w[d] = _rotl32(w[d] ^ w[a], 8)
                w[c] = (w[c] + w[d]) & 0xFFFFFFFF
                w[b] = _rotl32(w[b] ^ w[c], 7)
        return struct.pack("<16I", *((w[i] + st[i]) & 0xFFFFFFFF for i in range(16)))

    def chacha20_xor(key: bytes, counter: int, seqno: int, data: bytes) -> bytes:
        out = bytearray(data)
        pos = 0
        c = counter
        while pos < len(out):
            ks = _chacha_block(key, c, seqno)
            take = min(64, len(out) - pos)
            for i in range(take):
                out[pos + i] ^= ks[i]
            pos += take
            c += 1
        return bytes(out)

    def poly1305_tag(otk: bytes, data: bytes) -> bytes:
        r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
        s = int.from_bytes(otk[16:32], "little")
        p = (1 << 130) - 5
        acc = 0
        for i in range(0, len(data), 16):
            blk = data[i : i + 16]
            n = int.from_bytes(blk + b"\x01", "little")
            acc = ((acc + n) * r) % p
        return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


# ---------------------------------------------------------------------------
# SSH-2 wire helpers & RFC 1035 DNS-over-TCP responder
# ---------------------------------------------------------------------------

SSH_MSG_SERVICE_REQUEST = 5
SSH_MSG_SERVICE_ACCEPT = 6
SSH_MSG_EXT_INFO = 7
SSH_MSG_KEXINIT = 20
SSH_MSG_NEWKEYS = 21
SSH_MSG_KEX_ECDH_INIT = 30
SSH_MSG_KEX_ECDH_REPLY = 31
SSH_MSG_USERAUTH_REQUEST = 50
SSH_MSG_USERAUTH_FAILURE = 51
SSH_MSG_USERAUTH_SUCCESS = 52
SSH_MSG_CHANNEL_OPEN = 90
SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91
SSH_MSG_CHANNEL_WINDOW_ADJUST = 93
SSH_MSG_CHANNEL_DATA = 94
SSH_MSG_CHANNEL_EXTENDED_DATA = 95
SSH_MSG_CHANNEL_EOF = 96
SSH_MSG_CHANNEL_CLOSE = 97
SSH_MSG_CHANNEL_REQUEST = 98
SSH_MSG_CHANNEL_SUCCESS = 99
SSH_MSG_CHANNEL_FAILURE = 100


def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def ssh_u32(v: int) -> bytes:
    return struct.pack(">I", v)


def ssh_mpint(b: bytes) -> bytes:
    stripped = b.lstrip(b"\x00")
    if not stripped:
        return ssh_u32(0)
    if stripped[0] & 0x80:
        stripped = b"\x00" + stripped
    return ssh_str(stripped)


def read_ssh_str(buf: bytes, pos: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, pos)
    pos += 4
    return buf[pos : pos + n], pos + n


def read_ssh_u32(buf: bytes, pos: int) -> tuple[int, int]:
    (v,) = struct.unpack_from(">I", buf, pos)
    return v, pos + 4


def derive_ssh_key64(shared: bytes, h: bytes, letter: bytes, session_id: bytes) -> tuple[bytes, bytes]:
    mp = ssh_mpint(shared)
    k1 = hashlib.sha256(mp + h + letter + session_id).digest()
    k2 = hashlib.sha256(mp + h + k1).digest()
    return k1, k2


class VirtualDnsTcpSocket(VirtualSocket):
    """Minimal RFC 1035 DNS-over-TCP responder."""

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
        pos = 12
        labels = []
        while pos < len(msg) and msg[pos] != 0:
            ln = msg[pos]
            pos += 1
            labels.append(msg[pos : pos + ln].decode("ascii", "ignore"))
            pos += ln
        qend = pos + 5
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

    def has_readable(self) -> bool:
        return len(self.tx) > 0


class VirtualSshServer(VirtualSocket):
    """Real in-process SSH-2 server (RFC 4253/4252/4254 + OpenSSH chacha20-poly1305@openssh.com)."""

    SERVER_BANNER = b"SSH-2.0-PyOpenSSH_9.8"

    def __init__(
        self,
        *,
        host_seed: bytes,
        eph_seed: bytes = bytes(range(1, 33)),
        strict_kex: bool = True,
        valid_passwords: Optional[dict[str, bytes]] = None,
        valid_pubkeys: Optional[dict[str, bytes]] = None,
        exec_handler: Optional[Callable[[str, bytes], tuple[bytes, bytes, int]]] = None,
    ) -> None:
        self.host_seed = host_seed
        self.host_pub = ed25519_public(host_seed)
        self.host_key_blob = ssh_str(b"ssh-ed25519") + ssh_str(self.host_pub)
        self.host_key_fp_hex = hashlib.sha256(self.host_key_blob).hexdigest()
        self.eph_seed = eph_seed
        self.strict_kex = strict_kex
        self.valid_passwords = valid_passwords or {}
        self.valid_pubkeys = valid_pubkeys or {}
        self.exec_handler = exec_handler

        self.rx = bytearray()
        self.tx = bytearray()
        self.closed = False

        self.phase = "banner"
        self.tx_seq = 0
        self.rx_seq = 0
        self.tx_encrypted = False
        self.rx_encrypted = False
        self.c2s_main = b""
        self.c2s_hdr = b""
        self.s2c_main = b""
        self.s2c_hdr = b""
        self.session_id = b""

        self.client_banner = b""
        self.client_kexinit = b""
        self.server_kexinit = b""
        self.authed_user = ""
        self.auth_method_used = ""
        self.client_chan = 0
        self.pty_requested: Optional[tuple[str, int, int]] = None
        self.shell_active = False
        self.shell_buf = bytearray()
        self.saw_newkeys = False

        # Send pre-banner notice + real SSH-2.0 identification string
        self.tx.extend(b"PS/2 Model 25 SSH-2 Test Bastion\r\n")
        self.tx.extend(self.SERVER_BANNER + b"\r\n")

    def _send_pkt(self, payload: bytes) -> None:
        if self.tx_encrypted:
            rem = (1 + len(payload)) % 8
            pad = 0 if rem == 0 else (8 - rem)
            if pad < 4:
                pad += 8
        else:
            rem = (5 + len(payload)) % 8
            pad = 0 if rem == 0 else (8 - rem)
            if pad < 4:
                pad += 8
        pkt_len = 1 + len(payload) + pad
        raw_hdr = ssh_u32(pkt_len)
        raw_body = bytes([pad]) + payload + (b"\x5a" * pad)

        if self.tx_encrypted:
            enc_hdr = chacha20_xor(self.s2c_hdr, 0, self.tx_seq, raw_hdr)
            otk = chacha20_xor(self.s2c_main, 0, self.tx_seq, b"\x00" * 32)
            enc_body = chacha20_xor(self.s2c_main, 1, self.tx_seq, raw_body)
            tag = poly1305_tag(otk, enc_hdr + enc_body)
            self.tx.extend(enc_hdr + enc_body + tag)
        else:
            self.tx.extend(raw_hdr + raw_body)
        self.tx_seq = (self.tx_seq + 1) & 0xFFFFFFFF

    def _try_recv_pkt(self) -> Optional[bytes]:
        if len(self.rx) < 4:
            return None
        enc_hdr = bytes(self.rx[:4])
        if self.rx_encrypted:
            dec_hdr = chacha20_xor(self.c2s_hdr, 0, self.rx_seq, enc_hdr)
            (pkt_len,) = struct.unpack(">I", dec_hdr)
            if len(self.rx) < 4 + pkt_len + 16:
                return None
            enc_body = bytes(self.rx[4 : 4 + pkt_len])
            tag = bytes(self.rx[4 + pkt_len : 4 + pkt_len + 16])
            del self.rx[: 4 + pkt_len + 16]

            otk = chacha20_xor(self.c2s_main, 0, self.rx_seq, b"\x00" * 32)
            expected_tag = poly1305_tag(otk, enc_hdr + enc_body)
            if tag != expected_tag:
                raise AssertionError(f"Client Poly1305 MAC mismatch on seq={self.rx_seq}")
            body = chacha20_xor(self.c2s_main, 1, self.rx_seq, enc_body)
            self.rx_seq = (self.rx_seq + 1) & 0xFFFFFFFF
            pad_len = body[0]
            assert pad_len >= 4 and 1 + pad_len <= pkt_len
            return body[1 : pkt_len - pad_len]
        else:
            (pkt_len,) = struct.unpack(">I", enc_hdr)
            if len(self.rx) < 4 + pkt_len:
                return None
            body = bytes(self.rx[4 : 4 + pkt_len])
            del self.rx[: 4 + pkt_len]
            self.rx_seq = (self.rx_seq + 1) & 0xFFFFFFFF
            pad_len = body[0]
            assert pad_len >= 4 and 1 + pad_len <= pkt_len
            return body[1 : pkt_len - pad_len]

    def _pump(self) -> None:
        while True:
            if self.phase == "banner":
                nl = self.rx.find(b"\n")
                if nl < 0:
                    return
                line = bytes(self.rx[: nl + 1])
                del self.rx[: nl + 1]
                self.client_banner = line.rstrip(b"\r\n")
                assert self.client_banner.startswith(b"SSH-2.0-"), self.client_banner

                kex_list = b"curve25519-sha256,kex-strict-s-v00@openssh.com" if self.strict_kex else b"curve25519-sha256"
                self.server_kexinit = (
                    bytes([SSH_MSG_KEXINIT])
                    + bytes(range(16, 32))
                    + ssh_str(kex_list)
                    + ssh_str(b"ssh-ed25519")
                    + ssh_str(b"chacha20-poly1305@openssh.com")
                    + ssh_str(b"chacha20-poly1305@openssh.com")
                    + ssh_str(b"hmac-sha2-256")
                    + ssh_str(b"hmac-sha2-256")
                    + ssh_str(b"none")
                    + ssh_str(b"none")
                    + ssh_str(b"")
                    + ssh_str(b"")
                    + b"\x00"
                    + ssh_u32(0)
                )
                self._send_pkt(self.server_kexinit)
                self.phase = "kexinit"
                continue

            pkt = self._try_recv_pkt()
            if pkt is None:
                return
            msg = pkt[0]

            if self.phase == "kexinit":
                assert msg == SSH_MSG_KEXINIT, f"expected KEXINIT got {msg}"
                self.client_kexinit = pkt
                # Check if client offered strict-kex
                pos = 17
                c_kex, _ = read_ssh_str(pkt, pos)
                self.strict_kex = self.strict_kex and (b"kex-strict-c-v00@openssh.com" in c_kex.split(b","))
                self.phase = "ecdh"
                continue

            if self.phase == "ecdh":
                assert msg == SSH_MSG_KEX_ECDH_INIT, f"expected KEX_ECDH_INIT got {msg}"
                q_c, _ = read_ssh_str(pkt, 1)
                assert len(q_c) == 32
                q_s = x25519_public(self.eph_seed)
                shared = x25519_exchange(self.eph_seed, q_c)

                h_input = (
                    ssh_str(self.client_banner)
                    + ssh_str(self.SERVER_BANNER)
                    + ssh_str(self.client_kexinit)
                    + ssh_str(self.server_kexinit)
                    + ssh_str(self.host_key_blob)
                    + ssh_str(q_c)
                    + ssh_str(q_s)
                    + ssh_mpint(shared)
                )
                ex_hash = hashlib.sha256(h_input).digest()
                self.session_id = ex_hash

                sig = ed25519_sign(self.host_seed, ex_hash)
                sig_blob = ssh_str(b"ssh-ed25519") + ssh_str(sig)
                reply = (
                    bytes([SSH_MSG_KEX_ECDH_REPLY])
                    + ssh_str(self.host_key_blob)
                    + ssh_str(q_s)
                    + ssh_str(sig_blob)
                )
                self._send_pkt(reply)
                self._send_pkt(bytes([SSH_MSG_NEWKEYS]))

                self.c2s_main, self.c2s_hdr = derive_ssh_key64(shared, ex_hash, b"C", self.session_id)
                self.s2c_main, self.s2c_hdr = derive_ssh_key64(shared, ex_hash, b"D", self.session_id)
                self.tx_encrypted = True
                if self.strict_kex:
                    self.tx_seq = 0
                # Send an OpenSSH-style SSH_MSG_EXT_INFO after NEWKEYS to test noise skipping!
                self._send_pkt(bytes([SSH_MSG_EXT_INFO]) + ssh_u32(1) + ssh_str(b"server-sig-algs") + ssh_str(b"ssh-ed25519"))
                self.phase = "newkeys"
                continue

            if self.phase == "newkeys":
                assert msg == SSH_MSG_NEWKEYS, f"expected NEWKEYS got {msg}"
                self.saw_newkeys = True
                self.rx_encrypted = True
                if self.strict_kex:
                    self.rx_seq = 0
                self.phase = "service"
                continue

            if self.phase == "service":
                assert msg == SSH_MSG_SERVICE_REQUEST, f"expected SERVICE_REQUEST got {msg}"
                svc, _ = read_ssh_str(pkt, 1)
                assert svc == b"ssh-userauth"
                self._send_pkt(bytes([SSH_MSG_SERVICE_ACCEPT]) + ssh_str(svc))
                self.phase = "auth"
                continue

            if self.phase == "auth":
                assert msg == SSH_MSG_USERAUTH_REQUEST, f"expected USERAUTH_REQUEST got {msg}"
                user_b, pos = read_ssh_str(pkt, 1)
                svc, pos = read_ssh_str(pkt, pos)
                method, pos = read_ssh_str(pkt, pos)
                assert svc == b"ssh-connection"
                user = user_b.decode("utf-8")
                ok = False
                if method == b"password":
                    change = pkt[pos]
                    pos += 1
                    assert change == 0
                    pw, _ = read_ssh_str(pkt, pos)
                    ok = self.valid_passwords.get(user) == pw
                    if ok:
                        self.auth_method_used = "password"
                elif method == b"publickey":
                    has_sig = pkt[pos]
                    pos += 1
                    alg, pos = read_ssh_str(pkt, pos)
                    pk_blob, pos = read_ssh_str(pkt, pos)
                    sig_blob, pos = read_ssh_str(pkt, pos)
                    assert has_sig == 1 and alg == b"ssh-ed25519"
                    pk_alg, ppos = read_ssh_str(pk_blob, 0)
                    pk32, _ = read_ssh_str(pk_blob, ppos)
                    sig_alg, spos = read_ssh_str(sig_blob, 0)
                    sig64, _ = read_ssh_str(sig_blob, spos)
                    assert pk_alg == b"ssh-ed25519" and len(pk32) == 32
                    assert sig_alg == b"ssh-ed25519" and len(sig64) == 64

                    to_sign = (
                        ssh_str(self.session_id)
                        + bytes([SSH_MSG_USERAUTH_REQUEST])
                        + ssh_str(user_b)
                        + ssh_str(b"ssh-connection")
                        + ssh_str(b"publickey")
                        + b"\x01"
                        + ssh_str(b"ssh-ed25519")
                        + ssh_str(pk_blob)
                    )
                    if self.valid_pubkeys.get(user) == pk32 and ed25519_verify(pk32, to_sign, sig64):
                        ok = True
                        self.auth_method_used = "publickey:ssh-ed25519"

                if ok:
                    self.authed_user = user
                    self._send_pkt(bytes([SSH_MSG_USERAUTH_SUCCESS]))
                    self.phase = "channel"
                else:
                    self._send_pkt(
                        bytes([SSH_MSG_USERAUTH_FAILURE]) + ssh_str(b"publickey,password") + b"\x00"
                    )
                continue

            if self.phase == "channel":
                if msg == SSH_MSG_CHANNEL_OPEN:
                    ctype, pos = read_ssh_str(pkt, 1)
                    sender_chan, pos = read_ssh_u32(pkt, pos)
                    _win, pos = read_ssh_u32(pkt, pos)
                    _maxp, pos = read_ssh_u32(pkt, pos)
                    assert ctype == b"session"
                    self.client_chan = sender_chan
                    self._send_pkt(
                        bytes([SSH_MSG_CHANNEL_OPEN_CONFIRMATION])
                        + ssh_u32(self.client_chan)
                        + ssh_u32(1)  # server channel id
                        + ssh_u32(32768)
                        + ssh_u32(2048)
                    )
                elif msg == SSH_MSG_CHANNEL_REQUEST:
                    _rc, pos = read_ssh_u32(pkt, 1)
                    req, pos = read_ssh_str(pkt, pos)
                    want_reply = pkt[pos]
                    pos += 1
                    if req == b"exec":
                        cmd, _ = read_ssh_str(pkt, pos)
                        if want_reply:
                            self._send_pkt(bytes([SSH_MSG_CHANNEL_SUCCESS]) + ssh_u32(self.client_chan))
                        if self.exec_handler:
                            out_b, err_b, code = self.exec_handler(self.authed_user, cmd)
                        else:
                            out_b, err_b, code = (b"ok\n", b"", 0)
                        if out_b:
                            # Send in two chunks to exercise streaming!
                            mid = max(1, len(out_b) // 2)
                            self._send_pkt(
                                bytes([SSH_MSG_CHANNEL_DATA]) + ssh_u32(self.client_chan) + ssh_str(out_b[:mid])
                            )
                            if mid < len(out_b):
                                self._send_pkt(
                                    bytes([SSH_MSG_CHANNEL_DATA]) + ssh_u32(self.client_chan) + ssh_str(out_b[mid:])
                                )
                        if err_b:
                            self._send_pkt(
                                bytes([SSH_MSG_CHANNEL_EXTENDED_DATA])
                                + ssh_u32(self.client_chan)
                                + ssh_u32(1)
                                + ssh_str(err_b)
                            )
                        self._send_pkt(bytes([SSH_MSG_CHANNEL_EOF]) + ssh_u32(self.client_chan))
                        self._send_pkt(
                            bytes([SSH_MSG_CHANNEL_REQUEST])
                            + ssh_u32(self.client_chan)
                            + ssh_str(b"exit-status")
                            + b"\x00"
                            + ssh_u32(code)
                        )
                        self._send_pkt(bytes([SSH_MSG_CHANNEL_CLOSE]) + ssh_u32(self.client_chan))
                    elif req == b"pty-req":
                        term, pos = read_ssh_str(pkt, pos)
                        cols, pos = read_ssh_u32(pkt, pos)
                        rows, pos = read_ssh_u32(pkt, pos)
                        self.pty_requested = (term.decode("ascii"), cols, rows)
                        if want_reply:
                            self._send_pkt(bytes([SSH_MSG_CHANNEL_SUCCESS]) + ssh_u32(self.client_chan))
                    elif req == b"shell":
                        self.shell_active = True
                        if want_reply:
                            self._send_pkt(bytes([SSH_MSG_CHANNEL_SUCCESS]) + ssh_u32(self.client_chan))
                        self._send_pkt(
                            bytes([SSH_MSG_CHANNEL_DATA])
                            + ssh_u32(self.client_chan)
                            + ssh_str(b"elks-ssh$ ")
                        )
                    else:
                        if want_reply:
                            self._send_pkt(bytes([SSH_MSG_CHANNEL_FAILURE]) + ssh_u32(self.client_chan))
                elif msg == SSH_MSG_CHANNEL_DATA and self.shell_active:
                    _rc, pos = read_ssh_u32(pkt, 1)
                    data, _ = read_ssh_str(pkt, pos)
                    self.shell_buf.extend(data)
                    if b"exit\n" in self.shell_buf or b"exit\r" in self.shell_buf:
                        self._send_pkt(
                            bytes([SSH_MSG_CHANNEL_DATA])
                            + ssh_u32(self.client_chan)
                            + ssh_str(b"bye from 8086 shell!\r\n")
                        )
                        self._send_pkt(bytes([SSH_MSG_CHANNEL_EOF]) + ssh_u32(self.client_chan))
                        self._send_pkt(
                            bytes([SSH_MSG_CHANNEL_REQUEST])
                            + ssh_u32(self.client_chan)
                            + ssh_str(b"exit-status")
                            + b"\x00"
                            + ssh_u32(0)
                        )
                        self._send_pkt(bytes([SSH_MSG_CHANNEL_CLOSE]) + ssh_u32(self.client_chan))
                elif msg == SSH_MSG_CHANNEL_CLOSE:
                    self.closed = True
                elif msg in (SSH_MSG_CHANNEL_EOF, SSH_MSG_CHANNEL_WINDOW_ADJUST):
                    pass

    def on_send(self, data: bytes) -> None:
        self.rx.extend(data)
        self._pump()

    def on_recv(self, max_len: int) -> bytes:
        self._pump()
        chunk = bytes(self.tx[:max_len])
        del self.tx[: len(chunk)]
        return chunk

    def has_readable(self) -> bool:
        self._pump()
        return len(self.tx) > 0 or self.closed


def main() -> int:
    ssh_bin = ROOT / "build" / "elks" / "ssh86"
    if not ssh_bin.is_file():
        print(f"ERROR: {ssh_bin} not found", file=sys.stderr)
        return 1

    print(
        f"Running live 16-bit 8086 Unicorn ELKS SSH-2 suite "
        f"({ssh_bin.stat().st_size:,} B, server crypto: {CRYPTO_BACKEND})",
        flush=True,
    )

    host_seed_a = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
    host_seed_mitm = bytes.fromhex("deadbeefcafebabe00112233445566778899aabbccddeeff0102030405060708")
    # RFC 8032 test vector 1 seed for client Ed25519 user key
    user_seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    user_pub = ed25519_public(bytes.fromhex(user_seed_hex))

    def exec_handler(user: str, cmd: bytes) -> tuple[bytes, bytes, int]:
        cmd_s = cmd.decode("utf-8", "replace")
        if cmd_s == "uname -a":
            return (
                f"Linux ps2-bastion 6.12 x86_64 user={user}\n".encode(),
                b"[stderr] motd notice\n",
                0,
            )
        if cmd_s == "id":
            return (f"uid=1000({user}) ed25519-verified=true\n".encode(), b"", 0)
        if cmd_s == "exit 42":
            return (b"failing gracefully\n", b"exit-code-42-err\n", 42)
        return (f"ran: {cmd_s}\n".encode(), b"", 0)

    # Persistent VFS across tests 1 -> 2 -> 3 to exercise real TOFU pinning on disk!
    shared_vfs: dict[str, bytes] = {
        "/etc/hosts": b"127.0.0.1 localhost\n",
        "/bootopts": b"LOCALIP=10.0.2.15\nDNSIP=10.0.2.53\nGATEWAY=10.0.2.1\n",
    }

    sessions: list[VirtualSshServer] = []
    active_host_seed = [host_seed_a]

    def make_factory(strict_kex: bool = True):
        def tcp_factory(ip: str, port: int):
            if ip == "10.0.2.53" and port == 53:
                return VirtualDnsTcpSocket({"bastion.ps2.test": bytes([10, 0, 2, 99])})
            if (ip == "10.0.2.2" and port == 22) or (ip == "10.0.2.99" and port == 2222):
                srv = VirtualSshServer(
                    host_seed=active_host_seed[0],
                    strict_kex=strict_kex,
                    valid_passwords={"alice": b"ps2-8086-secret", "bob": b"envpass!"},
                    valid_pubkeys={"alice": user_pub},
                    exec_handler=exec_handler,
                )
                sessions.append(srv)
                return srv
            return None

        return tcp_factory

    def run_ssh(
        args: list[str],
        *,
        stdin_bytes: bytes = b"",
        env: Optional[dict[str, str]] = None,
        strict_kex: bool = True,
    ) -> tuple[int, str, str, ElksEmulator]:
        emu = ElksEmulator(
            stdin_bytes=stdin_bytes,
            env=env,
            vfs_files=shared_vfs,
            tcp_factory=make_factory(strict_kex=strict_kex),
            count_insns=True,
        )
        emu.load_binary(str(ssh_bin), ["ssh86"] + args)
        rc = emu.run(max_insns=600_000_000)
        # Persist VFS writes back into shared_vfs (just like ELKS disk!)
        for k, v in emu.vfs.items():
            shared_vfs[k] = bytes(v)
        return rc, emu.stdout_buf.decode("latin-1"), emu.stderr_buf.decode("latin-1"), emu

    # -----------------------------------------------------------------------
    # Test 1: Password auth + exec + TOFU pin save to /root/.ssh86.hosts
    # -----------------------------------------------------------------------
    rc, out, err, emu1 = run_ssh(["--password", "ps2-8086-secret", "alice@10.0.2.2", "uname", "-a"])
    assert rc == 0, f"Test 1 failed rc={rc}\nout={out}\nerr={err}"
    assert out == "Linux ps2-bastion 6.12 x86_64 user=alice\n", f"bad stdout: {out!r}"
    assert "[stderr] motd notice\n" in err, f"missing remote stderr: {err!r}"
    assert "pinned ed25519 host key for 10.0.2.2:22" in err, f"missing pin notice: {err!r}"
    assert sessions[-1].auth_method_used == "password"
    assert "/root/.ssh86.hosts" in shared_vfs, "TOFU pin file /root/.ssh86.hosts not created!"
    expected_pin_line = f"10.0.2.2:22 {sessions[-1].host_key_fp_hex}\n".encode("ascii")
    assert shared_vfs["/root/.ssh86.hosts"] == expected_pin_line, (
        f"unexpected pin content: {shared_vfs['/root/.ssh86.hosts']!r} != {expected_pin_line!r}"
    )
    print(
        f"[PASS] 1. Password auth + exec + TOFU pin "
        f"({emu1.loaded_format}, {emu1.insn_count:,} insns, peak {emu1.peak_ram_bytes:,} B)",
        flush=True,
    )

    # -----------------------------------------------------------------------
    # Test 2: Re-connect with ssh-ed25519 public-key auth (-i <seed_hex>) + TOFU match
    # -----------------------------------------------------------------------
    rc, out, err, emu2 = run_ssh(["-i", user_seed_hex, "alice@10.0.2.2", "id"])
    assert rc == 0, f"Test 2 failed rc={rc}\nout={out}\nerr={err}"
    assert out == "uid=1000(alice) ed25519-verified=true\n", f"bad stdout: {out!r}"
    assert "pinned ed25519" not in err, f"should have matched existing pin, got: {err!r}"
    assert sessions[-1].auth_method_used == "publickey:ssh-ed25519"
    assert shared_vfs["/root/.ssh86.hosts"] == expected_pin_line, "pin file modified on match!"
    print(
        f"[PASS] 2. Ed25519 pubkey auth + TOFU match "
        f"({emu2.insn_count:,} insns, peak {emu2.peak_ram_bytes:,} B)",
        flush=True,
    )

    # -----------------------------------------------------------------------
    # Test 3: Re-connect with DIFFERENT server host key -> MITM detection, exit code 2!
    # -----------------------------------------------------------------------
    active_host_seed[0] = host_seed_mitm
    rc, out, err, emu3 = run_ssh(["-i", user_seed_hex, "alice@10.0.2.2", "id"])
    assert rc == 2, f"Test 3 expected exit code 2 on MITM, got rc={rc}\nout={out}\nerr={err}"
    assert "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED" in err, f"missing MITM warning: {err!r}"
    assert "MITM / host key mismatch for 10.0.2.2:22" in err, err
    assert not sessions[-1].saw_newkeys, "ssh86 must abort BEFORE NEWKEYS/auth on MITM!"
    assert out == "", f"expected empty stdout on MITM abort, got {out!r}"
    print(
        f"[PASS] 3. MITM host-key mismatch abort     "
        f"(rc={rc}, aborted pre-NEWKEYS, {emu3.insn_count:,} insns, peak {emu3.peak_ram_bytes:,} B)",
        flush=True,
    )

    # -----------------------------------------------------------------------
    # Test 4: Non-zero exit-status (42) + /bootopts DNSIP DNS-over-TCP + -p 2222 + --hosts + SSH86_PASS
    # -----------------------------------------------------------------------
    active_host_seed[0] = host_seed_a
    rc, out, err, emu4 = run_ssh(
        ["-p", "2222", "--hosts", "/tmp/custom.hosts", "bob@bastion.ps2.test", "exit", "42"],
        env={"LOCALIP": "10.0.2.15", "SSH86_PASS": "envpass!"},
        strict_kex=False,  # Also verify non-strict RFC 4253 seqno mode!
    )
    assert rc == 42, f"Test 4 expected remote exit status 42, got rc={rc}\nout={out}\nerr={err}"
    assert out == "failing gracefully\n", f"bad stdout: {out!r}"
    assert "exit-code-42-err\n" in err, f"missing stderr: {err!r}"
    assert "/tmp/custom.hosts" in shared_vfs, "--hosts custom pin file not created!"
    assert f"bastion.ps2.test:2222 {sessions[-1].host_key_fp_hex}\n".encode() == shared_vfs["/tmp/custom.hosts"]
    print(
        f"[PASS] 4. Exit-status 42 + /bootopts DNS   "
        f"(rc={rc}, non-strict RFC4253, {emu4.insn_count:,} insns, peak {emu4.peak_ram_bytes:,} B)",
        flush=True,
    )

    # -----------------------------------------------------------------------
    # Test 5: Interactive shell mode (pty-req vt100 + shell + termios raw/restore)
    # -----------------------------------------------------------------------
    rc, out, err, emu5 = run_ssh(
        ["--password", "ps2-8086-secret", "alice@10.0.2.2"],
        stdin_bytes=b"exit\n",
    )
    assert rc == 0, f"Test 5 shell failed rc={rc}\nout={out}\nerr={err}"
    assert sessions[-1].pty_requested == ("vt100", 80, 25), f"unexpected pty: {sessions[-1].pty_requested}"
    assert "elks-ssh$ " in out and "bye from 8086 shell!" in out, f"bad shell output: {out!r}"
    assert bytes(emu5.termios) == emu5.initial_termios, "ssh86 did not restore termios after shell!"
    print(
        f"[PASS] 5. Interactive vt100 shell + raw    "
        f"(pty={sessions[-1].pty_requested}, termios restored, {emu5.insn_count:,} insns, peak {emu5.peak_ram_bytes:,} B)",
        flush=True,
    )

    print("\nALL 5 LIVE 16-BIT 8086 UNICORN SSH86 TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
