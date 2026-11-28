//! End-to-end integration test driving `BrowserApp` against a real local Python 3 HTTP/1.1 server
//! (testing redirects, cookies, chunked transfer encoding, link navigation, and GET/POST forms).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use web86_browser::app::{
    fetch_http_over_stream, BrowserApp, BrowserHost, BrowserState, FetchError, FetchResult,
};
use web86_browser::html::{Document, PageStorage, SliceStorage};
use web86_browser::http::{next_redirect_request, CookieJar, HttpRequest, Method, NetStream};
use web86_browser::tui::{FocusItem, Key};
use web86_browser::url::{Scheme, Url};

struct StdTcpNetStream(TcpStream);

impl NetStream for StdTcpNetStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.0.read(buf).map_err(|_| -1)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.0.write_all(buf).map_err(|_| -2)
    }
}

struct LiveTcpHost {
    term_out: Vec<u8>,
}

impl LiveTcpHost {
    fn new() -> Self {
        Self {
            term_out: Vec::new(),
        }
    }
}

impl BrowserHost for LiveTcpHost {
    fn write_term(&mut self, bytes: &[u8]) {
        self.term_out.extend_from_slice(bytes);
    }

    fn read_term_byte(&mut self) -> Option<u8> {
        None
    }

    fn open_and_fetch(
        &mut self,
        url: &Url,
        req: &HttpRequest<'_>,
        cookies: &mut CookieJar,
        doc: &mut Document,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        raw_len: &mut usize,
        view_source: bool,
    ) -> Result<FetchResult, FetchError> {
        if url.scheme != Scheme::Http {
            return Err(FetchError::UnsupportedScheme);
        }

        let mut cur_url = url.clone();
        let mut cur_method = req.method;
        let mut cur_ct = req.content_type;
        let mut cur_body = req.body;

        for _hop in 0..6 {
            let host_str =
                std::str::from_utf8(cur_url.host()).map_err(|_| FetchError::DnsFailed)?;
            let addr = format!("{host_str}:{}", cur_url.port);
            let tcp = TcpStream::connect(&addr).map_err(|_| FetchError::ConnectFailed)?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut stream = StdTcpNetStream(tcp);

            let hop_req = HttpRequest {
                method: cur_method,
                content_type: cur_ct,
                body: cur_body,
                accept_gzip: false,
            };

            let (head, raw_truncated) = fetch_http_over_stream(
                &mut stream,
                &cur_url,
                &hop_req,
                cookies,
                doc,
                storage,
                raw_src,
                raw_len,
                view_source,
            )?;

            if let Some((next_u, next_m)) = next_redirect_request(&head, &cur_url, cur_method) {
                cur_url = next_u;
                cur_method = next_m;
                if cur_method == Method::Get {
                    cur_ct = None;
                    cur_body = None;
                }
                continue;
            }

            let mut res = FetchResult::new(cur_url, head.status, false);
            res.truncated = doc.truncated;
            res.raw_truncated = raw_truncated;
            return Ok(res);
        }

        Err(FetchError::TooManyRedirects)
    }

    fn load_bookmarks(&mut self, _buf: &mut [u8]) -> usize {
        0
    }

    fn save_bookmarks(&mut self, _data: &[u8]) -> bool {
        true
    }

    fn save_file(&mut self, _path: &[u8], _data: &[u8]) -> bool {
        true
    }
}

struct PyServerGuard(Child);

impl Drop for PyServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const PY_SERVER_SCRIPT: &str = r#"
import http.server
import socketserver
import sys
import urllib.parse

LAST_POST = {}

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        cookie = self.headers.get("Cookie", "")

        if parsed.path == "/start":
            self.send_response(302)
            self.send_header("Set-Cookie", "sid=web86live; Path=/")
            self.send_header("Location", "/welcome")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if parsed.path == "/welcome":
            # Send a chunked HTML response with a big script tag + cookie echo + link to /form
            big_script = "<script>" + ("if (x < y) { var z = 1; }\n" * 400) + "</script>"
            body = (
                "<html><head><title>Live Python Server</title></head><body>"
                + big_script
                + f"<h1>Welcome!</h1><p>Cookie={cookie}</p>"
                + '<p><a href="/form">Open Form</a></p>'
                + "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            for i in range(0, len(body), 120):
                chunk = body[i:i+120]
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return

        if parsed.path == "/form":
            body = (
                "<html><head><title>Feedback Form</title></head><body>"
                "<h1>Submit Info</h1>"
                '<form action="/submit" method="POST">'
                '<input type="hidden" name="token" value="t42">'
                '<input type="text" name="nick" value="">'
                '<input type="checkbox" name="opt" value="yes">'
                '<input type="submit" value="Send">'
                "</form>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/done":
            nick = LAST_POST.get("nick", "")
            opt = LAST_POST.get("opt", "")
            tok = LAST_POST.get("token", "")
            body = (
                f"<html><head><title>Done</title></head><body>"
                f"<p>Result: nick={nick} opt={opt} token={tok} cookie={cookie}</p>"
                f"</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.send_header("Content-Length", "9")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        qs = urllib.parse.parse_qs(raw)
        LAST_POST.clear()
        for k, v in qs.items():
            LAST_POST[k] = v[0] if v else ""
        self.send_response(303)
        self.send_header("Location", "/done")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

with socketserver.TCPServer(("127.0.0.1", 0), Handler) as httpd:
    port = httpd.server_address[1]
    print(f"PORT={port}", flush=True)
    httpd.serve_forever()
"#;

fn doc_text(doc: &Document, storage: &dyn PageStorage) -> String {
    let mut out = String::new();
    let mut line = [0u8; 80];
    for i in 0..doc.line_count as usize {
        let n = doc.read_line_plain(storage, i, &mut line);
        out.push_str(std::str::from_utf8(&line[..n]).unwrap());
        out.push('\n');
    }
    out
}

#[test]
fn test_end_to_end_real_python_http_server() {
    let mut child = Command::new("python3")
        .arg("-u")
        .arg("-c")
        .arg(PY_SERVER_SCRIPT)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn python3 HTTP server");

    let stdout = child.stdout.take().unwrap();
    let _guard = PyServerGuard(child);

    let mut reader = BufReader::new(stdout);
    let mut port_line = String::new();
    reader
        .read_line(&mut port_line)
        .expect("failed to read server port");
    let port: u16 = port_line
        .trim()
        .strip_prefix("PORT=")
        .expect("expected PORT=<n>")
        .parse()
        .expect("invalid port");

    let mut host = LiveTcpHost::new();
    let mut state = Box::new(BrowserState::new());
    let mut backing = vec![0u8; 16384];
    let mut storage = SliceStorage(&mut backing);
    let mut raw_src = vec![0u8; 16384];

    let mut app = BrowserApp::new(&mut state);

    // 1. Navigate to /start -> follows 302 redirect to /welcome with Set-Cookie + chunked HTML + big script
    let start_url_str = format!("http://127.0.0.1:{port}/start");
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'g'));
    for &b in start_url_str.as_bytes() {
        app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b));
    }
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter);

    let status = String::from_utf8_lossy(&app.state.status_msg[..app.state.status_len as usize])
        .into_owned();
    assert_eq!(
        app.state.doc.title(),
        b"Live Python Server",
        "status={status}"
    );
    let welcome_txt = doc_text(&app.state.doc, &storage);
    assert!(
        welcome_txt.contains("Cookie=sid=web86live"),
        "welcome={welcome_txt}"
    );
    assert!(
        !welcome_txt.contains("var z = 1"),
        "script leaked into layout"
    );
    assert_eq!(app.state.doc.link_count, 1);

    // 2. Follow link [1] Open Form -> /form
    assert!(app.state.focus == FocusItem::Link(0));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter);
    assert_eq!(app.state.doc.title(), b"Feedback Form");

    // 3. Edit text input (inputs[1] = nick), toggle checkbox (inputs[2] = opt), submit (inputs[3] = Send)
    assert!(app.state.focus == FocusItem::Input(1));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter); // open Edit prompt
    for &b in b"elks86" {
        app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b));
    }
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter); // save nick

    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Tab); // focus checkbox
    assert!(app.state.focus == FocusItem::Input(2));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter); // toggle checked

    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Tab); // focus Submit
    assert!(app.state.focus == FocusItem::Input(3));
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Enter); // POST -> 303 -> /done

    // 4. Verify POST body fields + hidden field + session cookie all survived end-to-end!
    assert_eq!(app.state.doc.title(), b"Done");
    let done_txt = doc_text(&app.state.doc, &storage);
    assert!(
        done_txt.contains("Result: nick=elks86 opt=yes token=t42 cookie=sid=web86live"),
        "unexpected done page: {done_txt}"
    );

    // 5. History Back returns to /form
    app.handle_key(&mut host, &mut storage, &mut raw_src, Key::Char(b'b'));
    assert_eq!(app.state.doc.title(), b"Feedback Form");
}
