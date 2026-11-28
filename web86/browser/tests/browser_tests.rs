//! Comprehensive unit and integration tests for url, dns, http, gopher, html, tui, and app.

use web86_browser::app::{BrowserApp, BrowserHost, BrowserState, FetchError, FetchResult};
use web86_browser::dns::{
    build_tcp_dns_query, lookup_hosts, lookup_hosts_line, parse_ipv4, parse_tcp_dns_response,
    resolve_via_tcp, DnsCache,
};
use web86_browser::gopher::{gopher_request_selector, GopherRenderer};
use web86_browser::html::{
    Document, HtmlRenderer, InputKind, PageStorage, PlainTextRenderer, SliceStorage,
};
use web86_browser::http::{
    next_redirect_request, read_response_head, send_request, ChunkedReader, CookieJar, HttpRequest,
    Method, NetStream,
};
use web86_browser::tui::{
    render_screen, AnsiKeyDecoder, FocusItem, Key, PromptKind, RenderContext,
};
use web86_browser::url::{form_urlencode, percent_encode, Scheme, Url};

fn fmt_url(u: &Url) -> String {
    let mut buf = [0u8; 320];
    let n = u.format(&mut buf);
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn doc_lines_plain(doc: &Document, storage: &dyn PageStorage) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = [0u8; 80];
    for i in 0..doc.line_count as usize {
        let n = doc.read_line_plain(storage, i, &mut line);
        out.push(String::from_utf8(line[..n].to_vec()).unwrap());
    }
    out
}

// ============================================================================
// 1. URL Tests
// ============================================================================

#[test]
fn test_url_parse_and_format() {
    let u = Url::parse(b"https://Example.COM:8443/dir/page.html?x=1&y=2#sec").unwrap();
    assert!(u.scheme == Scheme::Https);
    assert_eq!(u.host(), b"example.com");
    assert_eq!(u.port, 8443);
    assert_eq!(u.path(), b"/dir/page.html?x=1&y=2");
    assert_eq!(u.fragment(), b"sec");
    assert_eq!(
        fmt_url(&u),
        "https://example.com:8443/dir/page.html?x=1&y=2#sec"
    );

    let u2 = Url::parse(b"http://info.cern.ch").unwrap();
    assert!(u2.scheme == Scheme::Http);
    assert_eq!(u2.port, 80);
    assert_eq!(u2.path(), b"/");
    assert_eq!(fmt_url(&u2), "http://info.cern.ch/");

    let g = Url::parse(b"gopher://gopher.floodgap.com/1/world").unwrap();
    assert!(g.scheme == Scheme::Gopher);
    assert_eq!(g.port, 70);
    assert_eq!(g.path(), b"/1/world");

    let f = Url::parse(b"file:///etc/hosts").unwrap();
    assert!(f.scheme == Scheme::File);
    assert_eq!(f.path(), b"/etc/hosts");
    assert_eq!(fmt_url(&f), "file:///etc/hosts");

    let a = Url::parse(b"about:home#keys").unwrap();
    assert!(a.scheme == Scheme::About);
    assert_eq!(a.path(), b"home");
    assert_eq!(a.fragment(), b"keys");
    assert_eq!(fmt_url(&a), "about:home#keys");

    // Bare hostname defaults to http://
    let bare = Url::parse(b"localhost:8080/test").unwrap();
    assert!(bare.scheme == Scheme::Http);
    assert_eq!(bare.host(), b"localhost");
    assert_eq!(bare.port, 8080);
    assert_eq!(bare.path(), b"/test");

    // Reject unknown schemes and invalid inputs
    assert!(Url::parse(b"").is_none());
    assert!(Url::parse(b"ftp://example.com/a").is_none());
    assert!(Url::parse(b"javascript:alert(1)").is_none());
    assert!(Url::parse(b"mailto:test@example.com").is_none());
    assert!(Url::parse(b"http://bad host/x").is_none());
}

#[test]
fn test_url_resolve_relative() {
    let base = Url::parse(b"https://example.com/a/b/c.html?old=1#top").unwrap();

    assert_eq!(
        fmt_url(&base.resolve_relative(b"//cdn.example.net/img.png").unwrap()),
        "https://cdn.example.net/img.png"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"/abs/path?k=v").unwrap()),
        "https://example.com/abs/path?k=v"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"sibling.html").unwrap()),
        "https://example.com/a/b/sibling.html"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"../up.html").unwrap()),
        "https://example.com/a/up.html"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"../../../../clamp.html").unwrap()),
        "https://example.com/clamp.html"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"./stay/./here/..").unwrap()),
        "https://example.com/a/b/stay/"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"?new=2#bot").unwrap()),
        "https://example.com/a/b/c.html?new=2#bot"
    );
    assert_eq!(
        fmt_url(&base.resolve_relative(b"#section2").unwrap()),
        "https://example.com/a/b/c.html?old=1#section2"
    );
    assert!(base.resolve_relative(b"javascript:void(0)").is_none());
}

#[test]
fn test_percent_encoding() {
    let mut dst = [0u8; 64];
    let n = percent_encode(b"hello world! a=1&b=2~_-.", &mut dst);
    assert_eq!(&dst[..n], b"hello%20world%21%20a%3D1%26b%3D2~_-.");

    let m = form_urlencode(b"hello world+more", &mut dst);
    assert_eq!(&dst[..m], b"hello+world%2Bmore");
}

// ============================================================================
// 2. DNS-over-TCP, /etc/hosts, and DnsCache Tests
// ============================================================================

#[test]
fn test_ipv4_and_hosts_lookup() {
    assert_eq!(parse_ipv4(b"127.0.0.1"), Some([127, 0, 0, 1]));
    assert_eq!(parse_ipv4(b"192.168.0.255"), Some([192, 168, 0, 255]));
    assert_eq!(parse_ipv4(b"256.0.0.1"), None);
    assert_eq!(parse_ipv4(b"1.2.3"), None);
    assert_eq!(parse_ipv4(b"1.2.3.4.5"), None);
    assert_eq!(parse_ipv4(b"1.2.3.a"), None);

    assert_eq!(
        lookup_hosts_line(b"10.0.2.15   elks.local  MYHOST # comment", b"myhost"),
        Some([10, 0, 2, 15])
    );
    assert_eq!(
        lookup_hosts_line(b"# 10.0.0.1 commented", b"commented"),
        None
    );

    let hosts = b"# /etc/hosts\n127.0.0.1 localhost loopback\n192.168.1.50 router.lan gw\n";
    assert_eq!(lookup_hosts(hosts, b"LOCALHOST"), Some([127, 0, 0, 1]));
    assert_eq!(lookup_hosts(hosts, b"gw"), Some([192, 168, 1, 50]));
    assert_eq!(lookup_hosts(hosts, b"unknown"), None);
}

#[test]
fn test_tcp_dns_query_and_compressed_multi_rr_response() {
    let mut q = [0u8; 128];
    let qlen = build_tcp_dns_query(b"www.example.com.", 0x1234, &mut q).unwrap();
    let tcp_len = u16::from_be_bytes([q[0], q[1]]) as usize;
    assert_eq!(tcp_len + 2, qlen);
    assert_eq!(&q[2..4], &[0x12, 0x34]); // txid
    assert_eq!(&q[4..6], &[0x01, 0x00]); // RD=1
    assert_eq!(&q[6..8], &[0x00, 0x01]); // QDCOUNT=1
    assert_eq!(&q[14..31], b"\x03www\x07example\x03com\x00");
    assert_eq!(&q[31..35], &[0x00, 0x01, 0x00, 0x01]); // TYPE A, CLASS IN

    // Construct a realistic DNS-over-TCP response with:
    // - Question: www.example.com (at msg offset 12)
    // - Answer 1: CNAME with compression pointer 0xC0 0x0C -> target "example.com" (0xC0 0x10)
    // - Answer 2: AAAA (type 28, rdlen 16) with compression pointer 0xC0 0x10
    // - Answer 3: A (type 1, class 1, rdlen 4) = 93.184.216.34
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0x12, 0x34]); // ID
    msg.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    msg.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    msg.extend_from_slice(&[0x00, 0x03]); // ANCOUNT=3
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS=0, AR=0
                                                      // Question at offset 12:
    msg.extend_from_slice(b"\x03www\x07example\x03com\x00");
    msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // Answer 1: CNAME
    msg.extend_from_slice(&[0xC0, 0x0C]); // ptr -> www.example.com
    msg.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]); // CNAME, IN
    msg.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // TTL
    msg.extend_from_slice(&[0x00, 0x02, 0xC0, 0x10]); // rdlen=2 -> ptr to example.com
                                                      // Answer 2: AAAA
    msg.extend_from_slice(&[0xC0, 0x10]);
    msg.extend_from_slice(&[0x00, 0x1C, 0x00, 0x01]); // AAAA, IN
    msg.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]);
    msg.extend_from_slice(&[0x00, 0x10]); // rdlen=16
    msg.extend_from_slice(&[0x26, 0x06, 0x28, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    // Answer 3: A record
    msg.extend_from_slice(&[0xC0, 0x10]);
    msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
    msg.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]);
    msg.extend_from_slice(&[0x00, 0x04, 93, 184, 216, 34]);

    let mut tcp_pkt = Vec::new();
    tcp_pkt.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    tcp_pkt.extend_from_slice(&msg);

    assert_eq!(parse_tcp_dns_response(&tcp_pkt), Some([93, 184, 216, 34]));

    // Test resolve_via_tcp over a fragmented mock NetStream
    let mut mock = MockStream::new(tcp_pkt.clone(), 5);
    assert_eq!(
        resolve_via_tcp(&mut mock, b"www.example.com", 0x1234),
        Ok([93, 184, 216, 34])
    );
    assert_eq!(mock.written, q[..qlen]);

    // NXDOMAIN (RCODE=3) must fail
    let mut nx = tcp_pkt.clone();
    nx[5] = 0x83;
    assert_eq!(parse_tcp_dns_response(&nx), None);
}

#[test]
fn test_dns_cache_lru() {
    let mut cache = DnsCache::new();
    for i in 0u8..8 {
        let h = format!("h{i}.test");
        cache.insert(h.as_bytes(), [10, 0, 0, i]);
    }
    // Touch h0 so h1 becomes LRU
    assert_eq!(cache.lookup(b"H0.TEST"), Some([10, 0, 0, 0]));
    cache.insert(b"h8.test", [10, 0, 0, 8]);
    assert_eq!(cache.lookup(b"h0.test"), Some([10, 0, 0, 0]));
    assert_eq!(cache.lookup(b"h1.test"), None);
    assert_eq!(cache.lookup(b"h8.test"), Some([10, 0, 0, 8]));
}

// ============================================================================
// 3. HTTP, ChunkedReader, CookieJar, and Redirect Tests
// ============================================================================

struct MockStream {
    rx: Vec<u8>,
    rx_pos: usize,
    max_chunk: usize,
    written: Vec<u8>,
}

impl MockStream {
    fn new(rx: Vec<u8>, max_chunk: usize) -> Self {
        Self {
            rx,
            rx_pos: 0,
            max_chunk,
            written: Vec::new(),
        }
    }
}

impl NetStream for MockStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if self.rx_pos >= self.rx.len() {
            return Ok(0);
        }
        let avail = self.rx.len() - self.rx_pos;
        let take = buf.len().min(avail).min(self.max_chunk);
        buf[..take].copy_from_slice(&self.rx[self.rx_pos..self.rx_pos + take]);
        self.rx_pos += take;
        Ok(take)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.written.extend_from_slice(buf);
        Ok(())
    }
}

#[test]
fn test_http_request_response_cookies_chunked_and_redirect() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        b"sub.example.com",
        b"sid=abc123; Domain=.example.com; Path=/app",
    );
    jar.parse_set_cookie(b"sub.example.com", b"sec=onlytls; Secure; Path=/");
    jar.parse_set_cookie(b"sub.example.com", b"bad=1; Domain=evil.com"); // must stay scoped to host

    let mut cbuf = [0u8; 128];
    let n = jar.format_cookie_header(b"www.example.com", b"/app/home", false, &mut cbuf);
    assert_eq!(&cbuf[..n], b"sid=abc123");

    let n2 = jar.format_cookie_header(b"sub.example.com", b"/app/home", true, &mut cbuf);
    let s2 = String::from_utf8(cbuf[..n2].to_vec()).unwrap();
    assert!(s2.contains("sid=abc123"));
    assert!(s2.contains("sec=onlytls"));

    // Delete cookie with Max-Age=0
    jar.parse_set_cookie(b"sub.example.com", b"sid=; Domain=example.com; Max-Age=0");
    let n3 = jar.format_cookie_header(b"www.example.com", b"/app/home", false, &mut cbuf);
    assert_eq!(n3, 0);

    // HTTP POST request formatting
    let url = Url::parse(b"http://example.com:8080/submit").unwrap();
    let req = HttpRequest::post(b"application/x-www-form-urlencoded", b"a=1&b=2");
    let resp = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Set-Cookie: token=xyz; Path=/\r\n",
        "\r\n",
        "5;ext=1\r\nHello\r\n",
        "7\r\n, Web86\r\n",
        "0\r\n",
        "X-Trailer: done\r\n",
        "\r\n"
    );
    let mut stream = MockStream::new(resp.as_bytes().to_vec(), 3);
    send_request(&mut stream, &url, &req, &jar).unwrap();
    let sent = String::from_utf8(stream.written.clone()).unwrap();
    assert!(sent.starts_with("POST /submit HTTP/1.1\r\nHost: example.com:8080\r\n"));
    assert!(sent.contains("Content-Length: 7\r\n"));
    assert!(sent.ends_with("\r\n\r\na=1&b=2"));

    let head = read_response_head(&mut stream, url.host(), &mut jar).unwrap();
    assert_eq!(head.status, 200);
    assert!(head.chunked);
    assert!(!head.gzip);
    assert!(head.is_html());

    // Stream chunked body using 2-byte output slices
    let mut cr = ChunkedReader::new();
    let mut body = Vec::new();
    let mut tmp = [0u8; 2];
    loop {
        let r = cr.read(&mut stream, &mut tmp).unwrap();
        if r == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..r]);
    }
    assert!(cr.is_done());
    assert_eq!(body, b"Hello, Web86");

    // Cookie from Set-Cookie should now be stored
    let nc = jar.format_cookie_header(b"example.com", b"/", false, &mut cbuf);
    assert_eq!(&cbuf[..nc], b"token=xyz");

    // Redirect helper tests
    let redir_resp = b"HTTP/1.1 303 See Other\r\nLocation: /done\r\n\r\n";
    let mut rstream = MockStream::new(redir_resp.to_vec(), 4);
    let rhead = read_response_head(&mut rstream, url.host(), &mut jar).unwrap();
    let (next_u, next_m) = next_redirect_request(&rhead, &url, Method::Post).unwrap();
    assert_eq!(fmt_url(&next_u), "http://example.com:8080/done");
    assert!(next_m == Method::Get);
}

// ============================================================================
// 4. Gopher Tests
// ============================================================================

#[test]
fn test_gopher_selector_and_menu_renderer() {
    let u = Url::parse(b"gopher://gopher.floodgap.com/7/v2/vs%09intel").unwrap();
    let mut sel = [0u8; 64];
    let (kind, n) = gopher_request_selector(&u, &mut sel);
    assert_eq!(kind, b'7');
    assert_eq!(&sel[..n], b"/v2/vs\tintel\r\n");

    let menu = concat!(
        "iWelcome to Floodgap Gopher!\tfake\t(NULL)\t0\r\n",
        "0Read Me\t/readme.txt\tgopher.floodgap.com\t70\r\n",
        "1Gopher World\t/world\tgopher.floodgap.com\t70\r\n",
        "7Search Veronica-2\t/v2/vs\tgopher.floodgap.com\t70\r\n",
        "hWeb86 Website\tURL:https://example.com/\tgopher.floodgap.com\t70\r\n",
        "3Missing item\t\t\t0\r\n",
        ".\r\n"
    );

    let mut doc = Document::new();
    let mut backing = [0u8; 8192];
    let mut storage = SliceStorage(&mut backing);
    {
        let mut r = GopherRenderer::new(&mut doc, &mut storage, b"Floodgap");
        for chunk in menu.as_bytes().chunks(7) {
            r.feed(chunk);
        }
        r.finish();
    }

    assert_eq!(doc.title(), b"Floodgap");
    assert_eq!(doc.link_count, 3);
    assert_eq!(
        doc.link_url(0),
        b"gopher://gopher.floodgap.com/0/readme.txt"
    );
    assert_eq!(doc.link_url(1), b"gopher://gopher.floodgap.com/1/world");
    assert_eq!(doc.link_url(2), b"https://example.com/");
    assert_eq!(doc.form_count, 1);

    // Fill search box and submit Gopher search form
    doc.inputs[0].set_value(b"8086 retro");
    let mut out_url = Url::empty();
    let mut body = [0u8; 64];
    let base = Url::parse(b"gopher://gopher.floodgap.com/1/").unwrap();
    let (m, blen) = doc
        .build_form_submission(0, Some(1), &base, &mut out_url, &mut body)
        .unwrap();
    assert!(m == Method::Get);
    assert_eq!(blen, 0);
    assert_eq!(
        fmt_url(&out_url),
        "gopher://gopher.floodgap.com/7/v2/vs%098086%20retro"
    );
}

// ============================================================================
// 5. Streaming HTML Parser & Form Engine Tests
// ============================================================================

#[test]
fn test_html_huge_script_skip_entities_utf8_and_layout() {
    let mut html = Vec::new();
    html.extend_from_slice(
        b"<!DOCTYPE html><html><head><title>Retro &amp; 8086 \xE2\x80\x94 Test</title>\
          <style>body { color: red; } /* </styl */</style>\
          <script>",
    );
    // Inject > 48 KB of hostile JS containing '<', '</scr', comments, etc.
    for _ in 0..1200 {
        html.extend_from_slice(b"if (a < b && c > d) { var s = '</scr' + 'ipt>'; }\n");
    }
    html.extend_from_slice(
        b"</script></head><body>\
          <!-- comment with <h1>ignored</h1> -->\
          <svg><path d=\"M0 0\"/>SVG NOISE</svg>\
          <noscript>NOJS NOISE</noscript>\
          <h1>Hello &ldquo;World&rdquo;</h1>\
          <p>Entities: &amp; &lt; &gt; &quot; &apos; &nbsp;&mdash; &ndash; &hellip; &copy; &bull; &laquo;ok&raquo; &#65; &#x42;.</p>\
          <p>UTF-8: Caf\xC3\xA9 \xE2\x80\x94 don\xE2\x80\x99t \xE2\x80\x9Cstop\xE2\x80\x9D \xE2\x80\xA2 \xE2\x80\xA6</p>\
          <ul><li>First</li><li>Second</li></ul>\
          <ol><li>One</li><li>Two</li></ol>\
          <blockquote>Quoted <b>bold</b> and <i>dim</i>.</blockquote>\
          <pre>  pre  kept\nline2</pre>\
          <table><tr><th>ColA</th><th>ColB</th></tr><tr><td>1</td><td>2</td></tr></table>\
          <p><a href=\"/next?a=1&amp;b=2\">Next Page</a> <img src=\"x.png\" alt=\"Logo\"></p>\
          </body></html>",
    );

    let base = Url::parse(b"https://example.com/dir/index.html").unwrap();
    let mut doc = Document::new();
    let mut backing = [0u8; 16384];
    let mut storage = SliceStorage(&mut backing);
    {
        let mut r = HtmlRenderer::new(&mut doc, &mut storage, &base);
        // Feed in 32-byte streaming chunks!
        for chunk in html.chunks(32) {
            r.feed(chunk);
        }
        r.finish();
    }

    assert_eq!(doc.title(), b"Retro & 8086 -- Test");
    assert!(!doc.truncated);
    let lines = doc_lines_plain(&doc, &storage);
    let joined = lines.join("\n");

    assert!(!joined.contains("SVG NOISE"));
    assert!(!joined.contains("NOJS NOISE"));
    assert!(!joined.contains("ignored"));
    assert!(!joined.contains("var s ="));
    assert!(joined.contains("Hello \"World\""));
    assert!(joined.contains("Entities: & < > \" ' -- - ... (c) * <<ok>> A B."));
    assert!(joined.contains("UTF-8: Cafe -- don't \"stop\" * ..."));
    assert!(joined.contains("* First"));
    assert!(joined.contains("1. One"));
    assert!(joined.contains("2. Two"));
    assert!(joined.contains("| Quoted bold and dim."));
    assert!(joined.contains("  pre  kept"));
    assert!(joined.contains("ColA | ColB"));
    assert!(joined.contains("1 | 2"));
    assert!(joined.contains("[1]Next Page"));
    assert!(joined.contains("[IMG: Logo]"));

    assert_eq!(doc.link_count, 1);
    assert_eq!(doc.link_url(0), b"https://example.com/next?a=1&b=2");
}

#[test]
fn test_html_forms_get_and_post() {
    let html = b"\
        <html><body>\
        <form action=\"/search\" method=\"GET\">\
          <input type=\"search\" name=\"q\" value=\"initial\">\
          <input type=\"submit\" name=\"btn\" value=\"Go\">\
        </form>\
        <form action=\"/post\" method=\"POST\">\
          <input type=\"hidden\" name=\"csrf\" value=\"tok99\">\
          <input type=\"text\" name=\"user\" value=\"\">\
          <input type=\"password\" name=\"pw\" value=\"\">\
          <input type=\"checkbox\" name=\"agree\" value=\"yes\">\
          <input type=\"radio\" name=\"plan\" value=\"free\" checked>\
          <input type=\"radio\" name=\"plan\" value=\"pro\">\
          <select name=\"os\">\
            <option value=\"dos\">MS-DOS</option>\
            <option value=\"elks\" selected>ELKS 8086</option>\
          </select>\
          <textarea name=\"bio\">Hello</textarea>\
          <button type=\"submit\" name=\"act\" value=\"save\">Save Now</button>\
        </form>\
        </body></html>";

    let base = Url::parse(b"http://example.com/page").unwrap();
    let mut doc = Document::new();
    let mut backing = [0u8; 8192];
    let mut storage = SliceStorage(&mut backing);
    {
        let mut r = HtmlRenderer::new(&mut doc, &mut storage, &base);
        for chunk in html.chunks(19) {
            r.feed(chunk);
        }
        r.finish();
    }

    assert_eq!(doc.form_count, 2);
    // Form 0: GET search
    doc.inputs[0].set_value(b"8086 linux");
    let mut out_url = Url::empty();
    let mut body = [0u8; 256];
    let (m0, b0) = doc
        .build_form_submission(0, Some(1), &base, &mut out_url, &mut body)
        .unwrap();
    assert!(m0 == Method::Get);
    assert_eq!(b0, 0);
    assert_eq!(
        fmt_url(&out_url),
        "http://example.com/search?q=8086+linux&btn=Go"
    );

    // Form 1: POST with edited fields, toggled checkbox, switched radio, cycled select
    // inputs[2]=hidden csrf, [3]=user, [4]=pw, [5]=checkbox, [6]=radio free, [7]=radio pro, [8]=select, [9]=textarea, [10]=button
    assert!(doc.inputs[2].kind == InputKind::Hidden);
    doc.inputs[3].set_value(b"alice");
    doc.inputs[4].set_value(b"s3cr3t");
    doc.toggle_checkbox(5);
    assert!(doc.inputs[5].checked);
    doc.select_radio(7);
    assert!(!doc.inputs[6].checked);
    assert!(doc.inputs[7].checked);
    assert_eq!(doc.inputs[8].value(), b"elks");
    doc.cycle_select(8);
    assert_eq!(doc.inputs[8].value(), b"dos");
    doc.cycle_select(8);
    assert_eq!(doc.inputs[8].value(), b"elks");
    doc.inputs[9].set_value(b"hi there");

    let (m1, b1) = doc
        .build_form_submission(1, Some(10), &base, &mut out_url, &mut body)
        .unwrap();
    assert!(m1 == Method::Post);
    assert_eq!(fmt_url(&out_url), "http://example.com/post");
    assert_eq!(
        &body[..b1],
        b"csrf=tok99&user=alice&pw=s3cr3t&agree=yes&plan=pro&os=elks&bio=hi+there&act=save"
    );
}

#[test]
fn test_plain_text_renderer() {
    let mut doc = Document::new();
    let mut backing = [0u8; 4096];
    let mut storage = SliceStorage(&mut backing);
    let mut r = PlainTextRenderer::new(&mut doc, &mut storage, b"readme.txt");
    r.feed(b"Line1\r\n\tTabbed\n");
    r.feed(&[b'A'; 85]);
    r.finish();
    let lines = doc_lines_plain(&doc, &storage);
    assert_eq!(lines[0], "Line1");
    assert_eq!(lines[1], "    Tabbed");
    assert_eq!(lines[2].len(), 80);
    assert_eq!(lines[3], "AAAAA");
}

// ============================================================================
// 6. TUI, Key Decoder, and BrowserApp Tests
// ============================================================================

#[test]
fn test_ansi_key_decoder() {
    let mut dec = AnsiKeyDecoder::new();
    let feed_seq = |d: &mut AnsiKeyDecoder, seq: &[u8]| -> Vec<Key> {
        seq.iter().filter_map(|&b| d.feed(b)).collect()
    };
    assert!(
        feed_seq(&mut dec, b"\x1b[A\x1b[B\x1b[C\x1b[D")
            == vec![Key::Up, Key::Down, Key::Right, Key::Left]
    );
    assert!(
        feed_seq(&mut dec, b"\x1b[5~\x1b[6~\x1b[Z")
            == vec![Key::PageUp, Key::PageDown, Key::BackTab]
    );
    assert!(
        feed_seq(&mut dec, b"\t\r\x7f\x1b\x1ba")
            == vec![
                Key::Tab,
                Key::Enter,
                Key::Backspace,
                Key::Esc,
                Key::Char(b'a')
            ]
    );
    assert!(dec.feed(0x1B).is_none());
    assert!(dec.flush_esc() == Some(Key::Esc));
}

struct MemoryHost {
    term_out: Vec<u8>,
    pages: Vec<(String, String, bool)>, // (url, html, is_tls)
    bookmarks: Vec<u8>,
    saved_files: Vec<(String, Vec<u8>)>,
}

impl MemoryHost {
    fn new() -> Self {
        Self {
            term_out: Vec::new(),
            pages: Vec::new(),
            bookmarks: Vec::new(),
            saved_files: Vec::new(),
        }
    }
}

impl BrowserHost for MemoryHost {
    fn write_term(&mut self, bytes: &[u8]) {
        self.term_out.extend_from_slice(bytes);
    }

    fn read_term_byte(&mut self) -> Option<u8> {
        None
    }

    fn open_and_fetch(
        &mut self,
        url: &Url,
        _req: &HttpRequest<'_>,
        _cookies: &mut CookieJar,
        doc: &mut Document,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        raw_len: &mut usize,
        view_source: bool,
    ) -> Result<FetchResult, FetchError> {
        let u = fmt_url(url);
        for (pu, html, is_tls) in &self.pages {
            if pu == &u {
                let b = html.as_bytes();
                let take = b.len().min(raw_src.len());
                raw_src[..take].copy_from_slice(&b[..take]);
                *raw_len = take;
                if view_source {
                    let mut r = PlainTextRenderer::new(doc, storage, u.as_bytes());
                    r.feed(b);
                    r.finish();
                } else {
                    let mut r = HtmlRenderer::new(doc, storage, url);
                    r.feed(b);
                    r.finish();
                }
                let mut res = FetchResult::new(url.clone(), 200, *is_tls);
                res.raw_truncated = take < b.len();
                if *is_tls {
                    res.set_tls_info(b"CN=retro.test fp=DEADBEEF");
                }
                return Ok(res);
            }
        }
        Err(FetchError::HttpError)
    }

    fn load_bookmarks(&mut self, buf: &mut [u8]) -> usize {
        let n = self.bookmarks.len().min(buf.len());
        buf[..n].copy_from_slice(&self.bookmarks[..n]);
        n
    }

    fn save_bookmarks(&mut self, data: &[u8]) -> bool {
        self.bookmarks = data.to_vec();
        true
    }

    fn save_file(&mut self, path: &[u8], data: &[u8]) -> bool {
        self.saved_files
            .push((String::from_utf8_lossy(path).into_owned(), data.to_vec()));
        true
    }
}

fn send_keys(
    app: &mut BrowserApp<'_>,
    host: &mut MemoryHost,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    keys: &[Key],
) {
    for &k in keys {
        app.handle_key(host, storage, raw_src, k);
    }
}

fn type_str(s: &[u8]) -> Vec<Key> {
    s.iter().map(|&b| Key::Char(b)).collect()
}

#[test]
fn test_browser_app_navigation_history_search_bookmarks_source_save_and_tui() {
    let mut host = MemoryHost::new();
    host.pages.push((
        "https://retro.test/".into(),
        "<html><head><title>Retro TLS Page</title></head><body>\
         <h1>Welcome</h1><p>Findable needle alpha.</p>\
         <p><a href=\"/page2\">Go Page 2</a></p>\
         <p>Second needle beta.</p></body></html>"
            .into(),
        true,
    ));
    host.pages.push((
        "https://retro.test/page2".into(),
        "<html><head><title>Page Two</title></head><body><p>Arrived at Page 2!</p></body></html>"
            .into(),
        true,
    ));

    let mut state = Box::new(BrowserState::new());
    let mut backing = vec![0u8; 16384];
    let mut storage = SliceStorage(&mut backing);
    let mut raw_src = vec![0u8; 4096];

    let mut app = BrowserApp::new(&mut state);

    // Open built-in about:home via 'h'
    assert!(app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'h')));
    assert_eq!(app.state.doc.title(), b"Web86 - 8086 Web Browser");
    assert!(app.state.doc.link_count >= 7);

    // Press 'g' to Go URL -> https://retro.test/
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'g'));
    send_keys(
        &mut app,
        &mut host,
        &mut storage,
        &mut raw_src,
        &type_str(b"https://retro.test/"),
    );
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter);
    assert_eq!(app.state.doc.title(), b"Retro TLS Page");
    assert!(app.state.is_tls);

    // Render screen and check [TLS] badge and TLS cert info in ANSI output
    host.term_out.clear();
    app.render(&mut host, &storage);
    let frame = String::from_utf8(host.term_out.clone()).unwrap();
    assert!(frame.contains("Web86"));
    assert!(frame.contains("Retro TLS Page"));
    assert!(frame.contains("[TLS]"));
    assert!(frame.contains("https://retro.test/page2"));

    // Add bookmark ('a') and open bookmarks ('m')
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'a'));
    assert!(String::from_utf8_lossy(&host.bookmarks).contains("https://retro.test/"));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'm'));
    assert_eq!(app.state.doc.title(), b"Web86 Bookmarks");
    assert_eq!(app.state.doc.link_url(0), b"https://retro.test/");

    // Back ('b') returns to Retro TLS Page
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'b'));
    assert_eq!(app.state.doc.title(), b"Retro TLS Page");

    // Digit prefix jump '1' + Enter follows link #1 -> /page2
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'1'));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter);
    assert_eq!(app.state.doc.title(), b"Page Two");

    // Back ('Left') & Forward ('Right')
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Left);
    assert_eq!(app.state.doc.title(), b"Retro TLS Page");
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Right);
    assert_eq!(app.state.doc.title(), b"Page Two");

    // Search '/' and repeat 'N'
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'b'));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'/'));
    send_keys(
        &mut app,
        &mut host,
        &mut storage,
        &mut raw_src,
        &type_str(b"needle"),
    );
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter);
    assert!(
        String::from_utf8_lossy(&app.state.status_msg[..app.state.status_len as usize])
            .contains("Found at line")
    );
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'N'));
    assert!(
        String::from_utf8_lossy(&app.state.status_msg[..app.state.status_len as usize])
            .contains("Found at line")
    );

    // View Source toggle ('\')
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'\\'));
    assert!(app.state.view_source);
    let src_lines = doc_lines_plain(&app.state.doc, &storage).join("\n");
    assert!(src_lines.contains("<html><head><title>Retro TLS Page</title>"));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'\\'));
    assert!(!app.state.view_source);
    assert_eq!(app.state.doc.title(), b"Retro TLS Page");

    // Save page ('d')
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'd'));
    // Clear default "page.txt" and confirm or just hit Enter to save as page.txt
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter);
    assert_eq!(host.saved_files.len(), 1);
    assert_eq!(host.saved_files[0].0, "page.txt");
    assert!(String::from_utf8_lossy(&host.saved_files[0].1).contains("Retro TLS Page"));

    // Quit ('q') returns false
    assert!(!app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'q')));
}

#[test]
fn test_tui_live_form_widget_rendering() {
    let html = b"<form><input type=\"password\" name=\"p\" value=\"secret\">\
                 <input type=\"checkbox\" name=\"c\" checked></form>";
    let base = Url::parse(b"http://test/").unwrap();
    let mut doc = Document::new();
    let mut backing = [0u8; 4096];
    let mut storage = SliceStorage(&mut backing);
    {
        let mut r = HtmlRenderer::new(&mut doc, &mut storage, &base);
        r.feed(html);
        r.finish();
    }
    let ctx = RenderContext {
        scroll: 0,
        focus: FocusItem::Input(0),
        is_tls: false,
        view_source: false,
        current_url: b"http://test/",
        status_msg: b"",
        tls_info: b"",
        search_query: b"",
        prompt_kind: PromptKind::None,
        prompt_buf: b"",
        jump_num: 0,
        jump_digits: 0,
    };
    let mut out = Vec::new();
    let mut emit = |b: &[u8]| out.extend_from_slice(b);
    render_screen(&mut emit, &doc, &storage, &ctx);
    let s = String::from_utf8(out).unwrap();
    assert!(s.contains("[******____________]"));
    assert!(s.contains("[X]"));
    assert!(!s.contains("secret"));
}

#[test]
fn test_struct_footprints_stay_compact_for_8086() {
    assert!(core::mem::size_of::<Url>() < 384);
    assert!(core::mem::size_of::<Document>() < 11_000);
    assert!(core::mem::size_of::<BrowserState>() < 22_000);
    assert!(core::mem::size_of::<HtmlRenderer<'_, SliceStorage<'_>>>() <= 1024);
}
