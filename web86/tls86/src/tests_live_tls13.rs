use std::format;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::string::{String, ToString};
use std::vec::Vec;

use crate::gzip::{ArrayWindow, GzipDecoder};
use crate::sha256::sha256;
use crate::tls13::{ByteStream, Tls13Client, TlsError};

struct TcpByteStream(TcpStream);

impl ByteStream for TcpByteStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.0.read(buf).map_err(|_| -1)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.0.write_all(buf).map_err(|_| -2)
    }
}

struct MockStream {
    rx: Vec<u8>,
    rx_pos: usize,
    tx: Vec<u8>,
}

impl ByteStream for MockStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if self.rx_pos >= self.rx.len() {
            return Ok(0);
        }
        let take = buf.len().min(self.rx.len() - self.rx_pos);
        buf[..take].copy_from_slice(&self.rx[self.rx_pos..self.rx_pos + take]);
        self.rx_pos += take;
        Ok(take)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.tx.extend_from_slice(buf);
        Ok(())
    }
}

#[test]
fn test_hello_retry_request_rejected_cleanly() {
    // Minimal ServerHello with RFC 8446 HRR sentinel random.
    let hrr_random: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C,
    ];
    let mut sh = Vec::new();
    sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
    sh.extend_from_slice(&hrr_random);
    sh.push(0); // empty session id
    sh.extend_from_slice(&[0x13, 0x03, 0x00, 0x00, 0x00]); // cipher, comp, empty ext

    let mut rec = Vec::new();
    let hs_len = sh.len();
    let rec_len = 4 + hs_len;
    rec.extend_from_slice(&[0x16, 0x03, 0x03, (rec_len >> 8) as u8, rec_len as u8]);
    rec.extend_from_slice(&[
        0x02,
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ]);
    rec.extend_from_slice(&sh);

    let mock = MockStream {
        rx: rec,
        rx_pos: 0,
        tx: Vec::new(),
    };
    let err = Tls13Client::handshake(mock, "example.com", [7u8; 32]).err();
    assert_eq!(err, Some(TlsError::HelloRetryUnsupported));
}

#[test]
fn test_live_openssl_tls13_handshake_small_large_and_gzip() {
    // 1. Create a temporary directory and generate a self-signed certificate via OpenSSL.
    let tmp_dir = std::env::temp_dir().join(format!("tls86_live_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let ca_key_path = tmp_dir.join("ca.key");
    let ca_cert_path = tmp_dir.join("ca.crt");
    let key_path = tmp_dir.join("server.key");
    let csr_path = tmp_dir.join("server.csr");
    let cert_path = tmp_dir.join("server.crt");
    let chain_path = tmp_dir.join("chain.pem");
    let der_path = tmp_dir.join("server.der");

    // Generate Root CA with a DIFFERENT CN ("Web86 Test Root CA") to prove Issuer CN is skipped.
    let status_ca = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/C=US/O=Web86 CA/CN=Web86 Test Root CA",
            "-keyout",
        ])
        .arg(&ca_key_path)
        .arg("-out")
        .arg(&ca_cert_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl must be installed");
    assert!(status_ca.success(), "openssl CA req failed");

    // Generate leaf CSR signed by the Root CA -> 2-cert RSA-2048 chain (~2.5 KB > 1024 B buffer!).
    let status_csr = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/C=US/O=Web86 Test Org/CN=web86.local.test",
            "-keyout",
        ])
        .arg(&key_path)
        .arg("-out")
        .arg(&csr_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status_csr.success(), "openssl leaf CSR failed");

    let status_sign = Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr_path)
        .arg("-CA")
        .arg(&ca_cert_path)
        .arg("-CAkey")
        .arg(&ca_key_path)
        .args(["-CAcreateserial", "-days", "1", "-out"])
        .arg(&cert_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status_sign.success(), "openssl x509 sign failed");

    // Bundle leaf + CA into chain.pem so the server sends a >2 KB Certificate handshake record!
    let mut chain_pem = std::fs::read(&cert_path).unwrap();
    chain_pem.extend_from_slice(&std::fs::read(&ca_cert_path).unwrap());
    std::fs::write(&chain_path, &chain_pem).unwrap();

    let status_der = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&cert_path)
        .args(["-outform", "DER", "-out"])
        .arg(&der_path)
        .status()
        .unwrap();
    assert!(status_der.success(), "openssl x509 -outform DER failed");

    let der_bytes = std::fs::read(&der_path).unwrap();
    let expected_fingerprint = sha256(&der_bytes);

    // 2. Launch a real Python OpenSSL TLS 1.3 server on 127.0.0.1:0 handling 3 connections:
    //    - Connection 1: small HTTP response (< 200 bytes)
    //    - Connection 2: large > 16 KB uncompressed HTTP response (tests streaming > 1024 B records)
    //    - Connection 3: large > 20 KB HTML sent gzip-compressed over TLS 1.3 (tests Tls13Client + GzipDecoder end-to-end)
    let server_script = r#"
import socket, ssl, sys, zlib

cert_path, key_path = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

sni_seen = []
def sni_cb(sock, server_name, _ctx):
    sni_seen.append(server_name)
ctx.sni_callback = sni_cb

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('127.0.0.1', 0))
port = sock.getsockname()[1]
sock.listen(5)
print(f"PORT {port}", flush=True)

for _ in range(3):
    raw_conn, _ = sock.accept()
    with ctx.wrap_socket(raw_conn, server_side=True) as conn:
        req = b""
        while b"\r\n\r\n" not in req:
            chunk = conn.recv(4096)
            if not chunk:
                break
            req += chunk
        first_line = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        cipher = conn.cipher()[0]
        if "/small" in first_line:
            body = f"HELLO-TLS13 cipher={cipher} sni={sni_seen[-1]}".encode()
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            conn.sendall(resp)
        elif "/large" in first_line:
            # 18 KB deterministic payload with embedded zero runs to stress streaming record filter!
            parts = []
            for i in range(180):
                parts.append(f"LINE-{i:04d}:".encode() + b"\x00\x00\x00" + (b"X" * 87) + b"\n")
            body = b"".join(parts)
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            conn.sendall(resp)
        elif "/gzip" in first_line:
            html = b"<html><body>" + b"".join(
                f"<p>Row {i}: Hello from live OpenSSL TLS 1.3 + gzip on 8086!</p>\n".encode()
                for i in range(350)
            ) + b"</body></html>"
            co = zlib.compressobj(6, zlib.DEFLATED, 16 + 15)
            gz = co.compress(html) + co.flush()
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                + f"Content-Length: {len(gz)}\r\nConnection: close\r\n\r\n".encode()
                + gz
            )
            conn.sendall(resp)
        # Perform clean TLS close_notify shutdown
        try:
            conn.unwrap()
        except Exception:
            pass
sock.close()
"#;

    let mut server = Command::new("python3")
        .arg("-c")
        .arg(server_script)
        .arg(&chain_path)
        .arg(&key_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to start python TLS 1.3 server");

    let mut stdout_reader = BufReader::new(server.stdout.take().unwrap());
    let mut port_line = String::new();
    stdout_reader.read_line(&mut port_line).unwrap();
    let port: u16 = port_line
        .trim()
        .strip_prefix("PORT ")
        .expect("expected PORT line from python server")
        .parse()
        .unwrap();

    let addr = format!("127.0.0.1:{port}");

    // --- Connection 1: Small response + cert SHA-256 + CN + SNI verification ---
    {
        let tcp = TcpStream::connect(&addr).unwrap();
        let mut tls =
            Tls13Client::handshake(TcpByteStream(tcp), "web86.local.test", [0x11u8; 32]).unwrap();

        assert_eq!(tls.cert_sha256, expected_fingerprint);
        assert_eq!(tls.cert_cn_bytes(), b"web86.local.test");

        tls.write_all(b"GET /small HTTP/1.1\r\nHost: web86.local.test\r\n\r\n")
            .unwrap();

        let mut resp = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = tls.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&buf[..n]);
        }
        let resp_str = String::from_utf8(resp).unwrap();
        assert!(resp_str.contains("200 OK"), "resp: {resp_str}");
        assert!(
            resp_str
                .contains("HELLO-TLS13 cipher=TLS_CHACHA20_POLY1305_SHA256 sni=web86.local.test"),
            "resp: {resp_str}"
        );
        let _ = tls.close();
    }

    // --- Connection 2: Large >18 KB response with embedded zeros (streaming record decryption!) ---
    {
        let tcp = TcpStream::connect(&addr).unwrap();
        let mut tls =
            Tls13Client::handshake(TcpByteStream(tcp), "web86.local.test", [0x22u8; 32]).unwrap();

        // Also send a >1200 B request header to verify multi-record <=1024 B write_all splitting!
        let pad_hdr = "X-Padding: ".to_string() + &"P".repeat(1400) + "\r\n";
        let req = format!("GET /large HTTP/1.1\r\nHost: web86.local.test\r\n{pad_hdr}\r\n");
        tls.write_all(req.as_bytes()).unwrap();

        let mut resp = Vec::new();
        let mut buf = [0u8; 333]; // odd read chunk size to exercise streaming boundary handling
        loop {
            let n = tls.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&buf[..n]);
        }

        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("missing HTTP header separator");
        let body = &resp[split + 4..];

        let mut expected_body = Vec::new();
        for i in 0..180 {
            expected_body.extend_from_slice(format!("LINE-{i:04}:").as_bytes());
            expected_body.extend_from_slice(&[0u8, 0, 0]);
            expected_body.extend_from_slice(&[b'X'; 87]);
            expected_body.push(b'\n');
        }
        assert_eq!(body.len(), expected_body.len());
        assert_eq!(body, expected_body.as_slice());
        let _ = tls.close();
    }

    // --- Connection 3: Live HTTPS + streaming GzipDecoder end-to-end ---
    {
        let tcp = TcpStream::connect(&addr).unwrap();
        let mut tls =
            Tls13Client::handshake(TcpByteStream(tcp), "web86.local.test", [0x33u8; 32]).unwrap();

        tls.write_all(b"GET /gzip HTTP/1.1\r\nHost: web86.local.test\r\n\r\n")
            .unwrap();

        // Read HTTP headers byte-by-byte until \r\n\r\n, then pipe `tls` directly into GzipDecoder::read!
        let mut hdrs = Vec::new();
        let mut b = [0u8; 1];
        while !hdrs.ends_with(b"\r\n\r\n") {
            let n = tls.read(&mut b).unwrap();
            assert_eq!(n, 1);
            hdrs.push(b[0]);
        }

        let mut gz = GzipDecoder::new(ArrayWindow::new());
        let mut html = Vec::new();
        let mut out = [0u8; 256];
        loop {
            let n = gz.read(&mut tls, &mut out).unwrap();
            if n == 0 {
                break;
            }
            html.extend_from_slice(&out[..n]);
        }
        assert!(gz.is_finished());

        let mut expected_html = Vec::new();
        expected_html.extend_from_slice(b"<html><body>");
        for i in 0..350 {
            expected_html.extend_from_slice(
                format!("<p>Row {i}: Hello from live OpenSSL TLS 1.3 + gzip on 8086!</p>\n")
                    .as_bytes(),
            );
        }
        expected_html.extend_from_slice(b"</body></html>");
        assert_eq!(html, expected_html);
        let _ = tls.close();
    }

    let srv_status = server.wait().unwrap();
    assert!(srv_status.success(), "python TLS 1.3 server failed");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
