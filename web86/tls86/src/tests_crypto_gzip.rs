use std::process::Command;
use std::string::ToString;
use std::vec::Vec;
use std::{format, vec};

use crate::chacha::{
    aead_open, aead_seal, chacha20_block, chacha20_xor_at, AeadDecryptor, AeadEncryptor, Poly1305,
};
use crate::gzip::{ArrayWindow, GzipDecoder, GzipError};
use crate::sha256::{
    derive_secret, hkdf_expand, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256, Sha256,
};
use crate::tls13::ByteStream;
use crate::x25519::{x25519, x25519_base};

fn hex_to_vec(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':')
        .collect();
    assert_eq!(clean.len() % 2, 0);
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_to_arr<const N: usize>(s: &str) -> [u8; N] {
    hex_to_vec(s).try_into().unwrap()
}

// ===========================================================================
// SHA-256, HMAC-SHA256, HKDF (RFC 5869 & RFC 8448) test vectors
// ===========================================================================

#[test]
fn test_sha256_nist_vectors() {
    assert_eq!(
        sha256(b""),
        hex_to_arr::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abc"),
        hex_to_arr::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        hex_to_arr::<32>("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );

    // Streaming 1,000,000 'a's in irregular chunks + clone_state transcript check.
    let mut h = Sha256::new();
    let chunk = [b'a'; 137];
    let mut rem = 1_000_000usize;
    while rem > 0 {
        let take = rem.min(chunk.len());
        h.update(&chunk[..take]);
        rem -= take;
        if rem == 500_000 {
            let mid = h.clone_state().finalize();
            let direct_mid = sha256(&vec![b'a'; 500_000]);
            assert_eq!(mid, direct_mid);
        }
    }
    assert_eq!(
        h.finalize(),
        hex_to_arr::<32>("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
    );
}

#[test]
fn test_hmac_sha256_rfc4231() {
    // Test Case 1
    let key = [0x0bu8; 20];
    assert_eq!(
        hmac_sha256(&key, b"Hi There"),
        hex_to_arr::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );

    // Test Case 2
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        hex_to_arr::<32>("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );

    // Test Case 3
    assert_eq!(
        hmac_sha256(&[0xaau8; 20], &[0xddu8; 50]),
        hex_to_arr::<32>("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
    );

    // Test Case 6 (key > 64 bytes -> hashed down first)
    assert_eq!(
        hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        hex_to_arr::<32>("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
}

#[test]
fn test_hkdf_rfc5869_and_rfc8448() {
    // RFC 5869 Appendix A.1 (Basic test case)
    let ikm = [0x0bu8; 22];
    let salt = hex_to_vec("000102030405060708090a0b0c");
    let info = hex_to_vec("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract(&salt, &ikm);
    assert_eq!(
        prk,
        hex_to_arr::<32>("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    hkdf_expand(&prk, &info, &mut okm);
    assert_eq!(
        okm.as_slice(),
        hex_to_vec(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        )
        .as_slice()
    );

    // RFC 5869 Appendix A.3 (Zero-length salt and info)
    let prk3 = hkdf_extract(&[], &[0x0bu8; 22]);
    assert_eq!(
        prk3,
        hex_to_arr::<32>("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    );
    let mut okm3 = [0u8; 42];
    hkdf_expand(&prk3, &[], &mut okm3);
    assert_eq!(
        okm3.as_slice(),
        hex_to_vec(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        )
        .as_slice()
    );

    // RFC 8448 Section 3 TLS 1.3 Early Secret & Derived Secret
    let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    assert_eq!(
        early,
        hex_to_arr::<32>("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
    );
    let empty_hash = sha256(b"");
    let derived = derive_secret(&early, b"derived", &empty_hash);
    assert_eq!(
        derived,
        hex_to_arr::<32>("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    );

    // RFC 8448 Section 3 Handshake Traffic Key & IV derivation
    let s_hs = hex_to_arr::<32>("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    hkdf_expand_label(&s_hs, b"key", &[], &mut key);
    hkdf_expand_label(&s_hs, b"iv", &[], &mut iv);
    assert_eq!(key, hex_to_arr::<16>("3fce516009c21727d0f2e4e86ee403bc"));
    assert_eq!(iv, hex_to_arr::<12>("5d313eb2671276ee13000b30"));
}

// ===========================================================================
// ChaCha20, Poly1305, and ChaCha20-Poly1305 AEAD (RFC 8439) test vectors
// ===========================================================================

#[test]
fn test_chacha20_rfc8439() {
    // Section 2.3.2
    let key = hex_to_arr::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let nonce = hex_to_arr::<12>("000000090000004a00000000");
    let block = chacha20_block(&key, 1, &nonce);
    let expected = hex_to_vec(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );
    assert_eq!(block.as_slice(), expected.as_slice());

    // Section 2.4.2
    let nonce2 = hex_to_arr::<12>("000000000000004a00000000");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = hex_to_vec(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );

    let mut ct = pt.to_vec();
    chacha20_xor_at(&key, 1, &nonce2, 0, &mut ct);
    assert_eq!(ct, expected_ct);

    // Chunked XOR at arbitrary non-64-byte-aligned offsets
    let mut ct_chunked = pt.to_vec();
    let mut off = 0usize;
    for &step in &[1usize, 7, 13, 42, 1, 64, 50] {
        let end = (off + step).min(ct_chunked.len());
        chacha20_xor_at(&key, 1, &nonce2, off, &mut ct_chunked[off..end]);
        off = end;
    }
    assert_eq!(ct_chunked, expected_ct);
}

#[test]
fn test_poly1305_rfc8439() {
    // Section 2.5.2
    let key = hex_to_arr::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    let msg = b"Cryptographic Forum Research Group";
    let expected = hex_to_arr::<16>("a8061dc1305136c6c22b8baf0c0127a9");

    let mut p = Poly1305::new(&key);
    p.update(msg);
    assert_eq!(p.finalize(), expected);

    // Streaming 1-byte and odd-chunk updates
    let mut p2 = Poly1305::new(&key);
    for chunk in msg.chunks(3) {
        p2.update(chunk);
    }
    assert_eq!(p2.finalize(), expected);
}

#[test]
fn test_aead_rfc8439_oneshot_and_streaming() {
    // Section 2.8.2
    let key = hex_to_arr::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = hex_to_arr::<12>("070000004041424344454647");
    let aad = hex_to_vec("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = hex_to_vec(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag = hex_to_arr::<16>("1ae10b594f09e26a7e902ecbd0600691");

    // One-shot seal & open
    let mut buf = pt.to_vec();
    let tag = aead_seal(&key, &nonce, &aad, &mut buf);
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    let mut untouched = buf.clone();
    assert!(!aead_open(&key, &nonce, &aad, &mut untouched, &bad_tag));
    assert_eq!(untouched, expected_ct);

    assert!(aead_open(&key, &nonce, &aad, &mut buf, &tag));
    assert_eq!(buf.as_slice(), pt.as_slice());

    // Streaming AeadDecryptor with small non-aligned chunks (RFC 8439 vector)
    let mut dec = AeadDecryptor::new(&key, &nonce, &aad);
    let mut ct_stream = expected_ct.clone();
    let mut off = 0usize;
    for &step in &[1usize, 5, 16, 17, 63, 12] {
        let end = (off + step).min(ct_stream.len());
        dec.decrypt_chunk(&mut ct_stream[off..end]);
        off = end;
    }
    assert!(dec.finish_and_verify(&expected_tag));
    assert_eq!(ct_stream.as_slice(), pt.as_slice());

    // Large 16 KB record streamed in 256-byte chunks via AeadEncryptor & AeadDecryptor
    let big_pt: Vec<u8> = (0..16384u32)
        .map(|i| ((i.wrapping_mul(37)) ^ (i >> 3)) as u8)
        .collect();
    let mut big_ct = big_pt.clone();
    let mut enc = AeadEncryptor::new(&key, &nonce, &aad);
    for chunk in big_ct.chunks_mut(257) {
        enc.encrypt_chunk(chunk);
    }
    let big_tag = enc.finish();

    let mut big_dec = big_ct.clone();
    let mut dec2 = AeadDecryptor::new(&key, &nonce, &aad);
    for chunk in big_dec.chunks_mut(256) {
        dec2.decrypt_chunk(chunk);
    }
    assert!(dec2.finish_and_verify(&big_tag));
    assert_eq!(big_dec, big_pt);
}

// ===========================================================================
// X25519 (RFC 7748) test vectors
// ===========================================================================

#[test]
fn test_x25519_rfc7748() {
    // Section 5.2 Vector 1
    let s1 = hex_to_arr::<32>("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u1 = hex_to_arr::<32>("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let o1 = hex_to_arr::<32>("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    assert_eq!(x25519(s1, u1), o1);

    // Section 5.2 Vector 2
    let s2 = hex_to_arr::<32>("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    let u2 = hex_to_arr::<32>("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    let o2 = hex_to_arr::<32>("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    assert_eq!(x25519(s2, u2), o2);

    // Section 5.2 Iterated test vector (1 and 1,000 iterations)
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;

    let next = x25519(k, u);
    assert_eq!(
        next,
        hex_to_arr::<32>("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    );
    u = k;
    k = next;
    for _ in 1..1000 {
        let t = x25519(k, u);
        u = k;
        k = t;
    }
    assert_eq!(
        k,
        hex_to_arr::<32>("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );

    // Section 6.1 Diffie-Hellman key exchange
    let alice_priv =
        hex_to_arr::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pub =
        hex_to_arr::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_priv =
        hex_to_arr::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pub =
        hex_to_arr::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared =
        hex_to_arr::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    assert_eq!(x25519_base(alice_priv), alice_pub);
    assert_eq!(x25519_base(bob_priv), bob_pub);
    assert_eq!(x25519(alice_priv, bob_pub), shared);
    assert_eq!(x25519(bob_priv, alice_pub), shared);
}

// ===========================================================================
// Gzip & DEFLATE (RFC 1951 / RFC 1952) tests
// ===========================================================================

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
    max_chunk: usize,
}

impl ByteStream for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let take = buf
            .len()
            .min(self.max_chunk)
            .min(self.data.len() - self.pos);
        buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }

    fn write_all(&mut self, _buf: &[u8]) -> Result<(), i32> {
        Ok(())
    }
}

fn py_compress_gzip(data: &[u8], level: u8, with_headers: bool) -> Vec<u8> {
    let script = r#"
import sys, zlib, struct
level = int(sys.argv[1])
with_headers = sys.argv[2] == '1'
raw = sys.stdin.buffer.read()
if with_headers:
    # Build custom gzip header with FEXTRA + FNAME + FCOMMENT + FHCRC
    flg = 0x04 | 0x08 | 0x10 | 0x02
    hdr = bytearray(b'\x1f\x8b\x08' + bytes([flg]) + b'\x00\x00\x00\x00\x00\xff')
    extra = b'EX\x02\x00OK'
    hdr += struct.pack('<H', len(extra)) + extra
    hdr += b'index.html\x00'
    hdr += b'web86 gzip test\x00'
    hcrc = zlib.crc32(hdr) & 0xffff
    hdr += struct.pack('<H', hcrc)
    co = zlib.compressobj(level, zlib.DEFLATED, -15)
    body = co.compress(raw) + co.flush()
    trailer = struct.pack('<II', zlib.crc32(raw) & 0xffffffff, len(raw) & 0xffffffff)
    sys.stdout.buffer.write(bytes(hdr) + body + trailer)
else:
    co = zlib.compressobj(level, zlib.DEFLATED, 16 + 15)
    sys.stdout.buffer.write(co.compress(raw) + co.flush())
"#;
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(level.to_string())
        .arg(if with_headers { "1" } else { "0" })
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3 must be available");
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(data).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    out.stdout
}

fn py_compress_fixed_gzip(data: &[u8]) -> Vec<u8> {
    let script = r#"
import sys, zlib, struct
raw = sys.stdin.buffer.read()
co = zlib.compressobj(6, zlib.DEFLATED, -15, 8, zlib.Z_FIXED)
body = co.compress(raw) + co.flush()
hdr = b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff'
trailer = struct.pack('<II', zlib.crc32(raw) & 0xffffffff, len(raw) & 0xffffffff)
sys.stdout.buffer.write(hdr + body + trailer)
"#;
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3 must be available");
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(data).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    out.stdout
}

fn make_html_sample(repeats: usize) -> Vec<u8> {
    let mut html = Vec::new();
    html.extend_from_slice(
        b"<!DOCTYPE html><html><head><title>Web86 on PS/2 Model 25</title></head><body>\n",
    );
    for i in 0..repeats {
        html.extend_from_slice(
            format!(
                "<article id=\"item-{i}\"><h2>Article {i}</h2>\
                 <p>Running TLS 1.3 and streaming DEFLATE on an 8086 CPU! \
                 Repeated pattern: AAAAAAAAAAAAAAAAAAAAAAAAAA abcdefghij0123456789.</p></article>\n"
            )
            .as_bytes(),
        );
    }
    html.extend_from_slice(b"</body></html>\n");
    html
}

fn decompress_streaming_feed(gz: &[u8], in_chunk: usize, out_chunk: usize) -> Vec<u8> {
    let mut dec = GzipDecoder::new(ArrayWindow::new());
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut tmp = vec![0u8; out_chunk];
    loop {
        let end = (pos + in_chunk).min(gz.len());
        let res = dec.feed(&gz[pos..end], &mut tmp).unwrap();
        pos += res.consumed;
        out.extend_from_slice(&tmp[..res.written]);
        if res.finished {
            assert_eq!(pos, gz.len());
            break;
        }
        assert!(res.consumed > 0 || res.written > 0, "decoder stalled");
    }
    out
}

#[test]
fn test_gzip_stored_fixed_dynamic_and_optional_headers() {
    let html_small = make_html_sample(20);
    // 1. Stored block (level 0) + all optional gzip header fields (FEXTRA, FNAME, FCOMMENT, FHCRC)
    let gz_stored = py_compress_gzip(&html_small, 0, true);
    assert_eq!(decompress_streaming_feed(&gz_stored, 7, 19), html_small);

    // 2. Fixed Huffman block (Z_FIXED)
    let gz_fixed = py_compress_fixed_gzip(&html_small);
    assert_eq!(decompress_streaming_feed(&gz_fixed, 1, 13), html_small);

    // 3. Dynamic Huffman block with >32 KB output (exercises 32 KB ring window wrap-around!)
    let html_large = make_html_sample(300);
    assert!(html_large.len() > 40_000);
    let gz_dyn = py_compress_gzip(&html_large, 9, false);
    assert_eq!(decompress_streaming_feed(&gz_dyn, 31, 257), html_large);

    // 4. Exact-sized single-call `feed` finishes cleanly with finished == true
    let mut dec = GzipDecoder::new(ArrayWindow::new());
    let mut exact = vec![0u8; html_small.len()];
    let res = dec.feed(&gz_fixed, &mut exact).unwrap();
    assert!(res.finished);
    assert_eq!(res.consumed, gz_fixed.len());
    assert_eq!(res.written, html_small.len());
    assert_eq!(exact, html_small);

    // 5. Pull-based `read` over ByteStream with small reads
    let mut reader = SliceReader {
        data: &gz_dyn,
        pos: 0,
        max_chunk: 17,
    };
    let mut dec_pull = GzipDecoder::new(ArrayWindow::new());
    let mut pulled = Vec::new();
    let mut buf = [0u8; 113];
    loop {
        let n = dec_pull.read(&mut reader, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        pulled.extend_from_slice(&buf[..n]);
    }
    assert!(dec_pull.is_finished());
    assert_eq!(pulled, html_large);
}

#[test]
fn test_gzip_error_detection() {
    let html = make_html_sample(5);
    let gz = py_compress_gzip(&html, 6, false);

    // Corrupt CRC byte in trailer
    let mut bad_crc = gz.clone();
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 0xff;
    let mut dec = GzipDecoder::new(ArrayWindow::new());
    let mut out = vec![0u8; html.len() + 16];
    assert_eq!(dec.feed(&bad_crc, &mut out), Err(GzipError::BadCrc));

    // Corrupt ISIZE byte in trailer
    let mut bad_size = gz.clone();
    bad_size[n - 1] ^= 0x01;
    let mut dec2 = GzipDecoder::new(ArrayWindow::new());
    assert_eq!(dec2.feed(&bad_size, &mut out), Err(GzipError::BadSize));

    // Corrupt gzip magic
    let mut bad_hdr = gz;
    bad_hdr[0] = 0x00;
    let mut dec3 = GzipDecoder::new(ArrayWindow::new());
    assert_eq!(dec3.feed(&bad_hdr, &mut out), Err(GzipError::InvalidHeader));
}
