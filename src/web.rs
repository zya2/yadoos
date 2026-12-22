//! Web GUI: LAN-only hypervisor management. HTTPS (default 8443,
//! persisted self-signed certificate, fingerprint on the console
//! GUI) is the primary interface; HTTP (default 8080) redirects to
//! it. Login is a 6-digit PIN shown on the console GUI, regenerated
//! every boot and on demand; the same PIN is the VNC password for
//! guest consoles while VNC binds 127.0.0.1 only (the PIN must
//! not be brute-forceable from the LAN via the DES challenge).
//! Opt-in external VNC (v0.5.5) binds the host LAN IP with a
//! dedicated per-VM password instead, for direct VNC clients.
//! Sessions (Secure cookie) + CSRF tokens + login
//! rate limiting follow the SabaOS/TokiOS admin design.
//!
//! Uploads (ISO, disk images, update packages) are streamed to the
//! data partition, never held in RAM: a 2 GiB ISO must not OOM the
//! host that is supposed to run the guests.

use crate::ops2;
use crate::retro;
use crate::secboot;
use crate::settings::{self, Settings};
use crate::state;
use crate::vm::{self, VmDef};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct WebState {
    pin: Mutex<String>,
    sessions: Mutex<HashMap<String, Session>>,
    login_gate: Mutex<LoginGate>,
    data_dir: PathBuf,
}

/// Connection cap: a LAN flood must not spawn unbounded threads
/// on the host that runs the guests.
static ACTIVE_CONNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const MAX_CONNS: usize = 64;
static ACTIVE_WS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const MAX_WS: usize = 8;

thread_local! {
    static CURRENT_CSRF: std::cell::RefCell<String> =
        const { std::cell::RefCell::new(String::new()) };
    /// External-VNC password generated during the current
    /// create/edit post, shown to the user exactly once in the
    /// response page (never in a URL or the log).
    static GENERATED_VNC_PW: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static CURRENT_USER: std::cell::RefCell<(String, crate::accounts::Role)> =
        const { std::cell::RefCell::new((String::new(), crate::accounts::Role::Admin)) };
}

fn take_generated_vnc_pw() -> Option<String> {
    GENERATED_VNC_PW.with(|c| c.borrow_mut().take())
}

/// One-time password display page (no redirect, no-store).
fn vnc_password_page(stream: &mut dyn ReadWrite, id: u32, pw: &str, note: &str) {
    let body = format!(
        "<div class=\"card\"><h2>外部VNCパスワード</h2>\
<p>{}</p>\
<p style=\"font-size:28px;letter-spacing:2px\"><code>{}</code></p>\
<p class=\"meta\">このパスワードはこの画面でのみ表示されます。VNC認証はDESで8文字までしか効かないため、LAN内でのみ使い、インターネットへポート転送しないでください。忘れた場合はVMページで再生成できます。</p>\
<p><a class=\"btn\" href=\"/vm?id={id}\">VMページへ戻る</a></p></div>",
        esc(note),
        esc(pw)
    );
    respond_html(stream, "200 OK", &page_at("外部VNCパスワード", "", &body));
}

pub fn current_user() -> (String, crate::accounts::Role) {
    CURRENT_USER.with(|c| c.borrow().clone())
}

pub fn current_csrf() -> String {
    CURRENT_CSRF.with(|c| c.borrow().clone())
}

struct Session {
    csrf: String,
    created: Instant,
    user: String, // "" = PIN bootstrap admin
    role: crate::accounts::Role,
}

static WEB: Mutex<Option<std::sync::Arc<WebState>>> = Mutex::new(None);

/// Fail-closed randomness: if /dev/urandom is unavailable we
/// return empty rather than predictable time/pid-derived bytes.
/// Callers must treat empty as "cannot proceed" (no PIN, no
/// session, no CSRF token is ever issued from weak randomness).
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    for _ in 0..5 {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf.iter().map(|b| format!("{b:02x}")).collect();
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    state::log_line("[web] WARNING: /dev/urandom unavailable; refusing weak randomness");
    String::new()
}

fn new_pin() -> String {
    let hex = random_hex(3);
    if hex.is_empty() {
        return "------".into();
    }
    let n = u32::from_str_radix(&hex, 16).unwrap_or(0) % 1_000_000;
    format!("{n:06}")
}

pub fn pin() -> String {
    WEB.lock()
        .unwrap()
        .as_ref()
        .map(|w| w.pin.lock().unwrap().clone())
        .unwrap_or_else(|| "------".into())
}

pub fn regenerate_pin() -> String {
    let p = new_pin();
    if let Some(w) = WEB.lock().unwrap().as_ref() {
        *w.pin.lock().unwrap() = p.clone();
        w.sessions.lock().unwrap().clear();
    }
    // The PIN itself is shown only on the console GUI, never in
    // the log or a URL. Running guests get the new VNC password
    // immediately so console access does not silently break.
    state::log_line("[web] PIN regenerated (see console GUI)");
    if p.chars().all(|c| c.is_ascii_digit()) {
        vm::resend_vnc_password(&p);
    }
    p
}

static LISTENING: AtomicBool = AtomicBool::new(false);

pub fn listening() -> bool {
    LISTENING.load(Ordering::Relaxed)
}

pub fn spawn(data_dir: PathBuf, http_port: u16, https_port: u16) {
    // Test hook: yadoos.testpin=NNNNNN on the kernel command line
    // pins the login PIN so automated QEMU tests do not need the
    // PIN in the serial log. Shipped boot entries never set it;
    // setting it requires bootloader access, which already shows
    // the PIN on the console.
    let initial_pin = crate::sys::cmdline_token("yadoos.testpin")
        .filter(|p| p.len() == 6 && p.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(new_pin);
    let web = std::sync::Arc::new(WebState {
        pin: Mutex::new(initial_pin),
        sessions: Mutex::new(HashMap::new()),
        login_gate: Mutex::new(LoginGate {
            per_peer: HashMap::new(),
            global: (0, Instant::now()),
        }),
        data_dir,
    });
    *WEB.lock().unwrap() = Some(web.clone());
    state::log_line("[web] PIN shown on console GUI (not logged)");
    {
        let web = web.clone();
        std::thread::spawn(move || serve_loop(web, http_port, false));
    }
    std::thread::spawn(move || serve_loop(web, https_port, true));
}

fn serve_loop(web: std::sync::Arc<WebState>, port: u16, tls: bool) {
    crate::sys::set_thread_nice(10);
    // Attack-surface separation (v0.6.0): bind ONLY loopback +
    // management-role NIC addresses, reconciled as DHCP/roles
    // change. VM-network NICs never get a management listener;
    // nftables drops the ports there as a second layer.
    let mut listeners: std::collections::HashMap<
        String,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    > = std::collections::HashMap::new();
    loop {
        if tls && crate::tls::server_config().is_none() {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        let mut desired: Vec<String> = vec!["127.0.0.1".into()];
        for ip in crate::hostdev::management_ips() {
            if !desired.contains(&ip) {
                desired.push(ip);
            }
        }
        // Stop listeners no longer desired (role/IP removed).
        let stale: Vec<String> = listeners
            .keys()
            .filter(|a| !desired.contains(a))
            .cloned()
            .collect();
        for addr in stale {
            if let Some(stop) = listeners.remove(&addr) {
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = TcpStream::connect((addr.as_str(), port));
                state::log_line(format!(
                    "[web] {}://{addr}:{port}/ 待ち受け停止（管理用NICでなくなったため）",
                    if tls { "https" } else { "http" }
                ));
            }
        }
        for addr in &desired {
            if listeners.contains_key(addr) {
                continue;
            }
            match TcpListener::bind((addr.as_str(), port)) {
                Ok(listener) => {
                    let stop = std::sync::Arc::new(
                        std::sync::atomic::AtomicBool::new(false),
                    );
                    listeners.insert(addr.clone(), stop.clone());
                    state::log_line(format!(
                        "[web] web GUI on {}://{addr}:{port}/ (管理用NICのみ)",
                        if tls { "https" } else { "http" }
                    ));
                    if tls && addr != "127.0.0.1" {
                        LISTENING.store(true, Ordering::Relaxed);
                    }
                    let web = web.clone();
                    std::thread::spawn(move || {
                        for conn in listener.incoming() {
                            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                                return;
                            }
                            match conn {
                                Ok(stream) => {
                                    // Defence in depth: never serve
                                    // a connection whose local
                                    // address is not management.
                                    let local_ok = stream
                                        .local_addr()
                                        .map(|a| {
                                            let ip = a.ip().to_string();
                                            ip == "127.0.0.1"
                                                || crate::hostdev::management_ips()
                                                    .contains(&ip)
                                        })
                                        .unwrap_or(false);
                                    if !local_ok {
                                        state::log_line(
                                            "[web] 管理用でないアドレスへの接続を遮断しました",
                                        );
                                        drop(stream);
                                        continue;
                                    }
                                    if ACTIVE_CONNS.load(Ordering::Relaxed) >= MAX_CONNS {
                                        drop(stream);
                                        continue;
                                    }
                                    ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
                                    let web = web.clone();
                                    std::thread::spawn(move || {
                                        crate::sys::set_thread_nice(10);
                                        let result = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                handle_conn(stream, &web, tls)
                                            }),
                                        );
                                        if result.is_err() {
                                            state::log_line(
                                                "[web] connection handler panicked; contained",
                                            );
                                        }
                                        ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
                                    });
                                }
                                Err(_) => std::thread::sleep(Duration::from_millis(100)),
                            }
                        }
                    });
                }
                Err(e) => {
                    state::log_line(format!("[web] bind {addr}:{port} failed: {e}; retrying"));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn handle_conn(stream: TcpStream, web: &WebState, tls: bool) {
    let peer = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    if tls {
        let Some(config) = crate::tls::server_config() else {
            return;
        };
        match rustls::ServerConnection::new(config) {
            Ok(conn) => {
                let boxed: Box<dyn ReadWrite> = Box::new(rustls::StreamOwned::new(conn, stream));
                handle(boxed, web, true, &peer);
            }
            Err(e) => eprintln!("[web] TLS setup failed: {e}"),
        }
    } else {
        let boxed: Box<dyn ReadWrite> = Box::new(stream);
        handle(boxed, web, false, &peer);
    }
}

trait ReadWrite: Read + Write + Send {
    /// Short read timeout for the WebSocket console pump, where
    /// one thread must interleave browser and guest traffic.
    fn set_read_timeout_ms(&self, _ms: u64) {}
    fn set_write_timeout_ms(&self, _ms: u64) {}
}
impl ReadWrite for TcpStream {
    fn set_read_timeout_ms(&self, ms: u64) {
        let _ = self.set_read_timeout(Some(Duration::from_millis(ms)));
    }
    fn set_write_timeout_ms(&self, ms: u64) {
        let _ = self.set_write_timeout(Some(Duration::from_millis(ms)));
    }
}
impl ReadWrite for rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    fn set_read_timeout_ms(&self, ms: u64) {
        let _ = self.sock.set_read_timeout(Some(Duration::from_millis(ms)));
    }
    fn set_write_timeout_ms(&self, ms: u64) {
        let _ = self.sock.set_write_timeout(Some(Duration::from_millis(ms)));
    }
}

// ------------------------------------------------------------- HTTP core --

struct Request {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    peer: String,
    content_length: usize,
    /// Body bytes already read past the header terminator.
    initial: Vec<u8>,
}

fn read_head(stream: &mut dyn ReadWrite, peer: String) -> Option<Request> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    let header_end;
    loop {
        if Instant::now() > deadline {
            return None;
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return None,
        };
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            // Duplicate Content-Length / any Transfer-Encoding
            // is a request-smuggling shape: reject outright.
            if key == "transfer-encoding" {
                return None;
            }
            if key == "content-length" && headers.contains_key("content-length") {
                return None;
            }
            headers.insert(key, v.trim().to_string());
        }
    }
    let content_length: usize = match headers.get("content-length") {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        peer,
        content_length,
        initial: buf[header_end..].to_vec(),
    })
}

/// Streaming body reader: initial buffered bytes + socket, bounded
/// by Content-Length.
struct BodyReader<'a> {
    stream: &'a mut dyn ReadWrite,
    buf: Vec<u8>,
    pos: usize,
    remaining: usize, // bytes still to pull from the socket
    deadline: Instant,
}

impl<'a> BodyReader<'a> {
    fn new(stream: &'a mut dyn ReadWrite, req: &Request) -> BodyReader<'a> {
        let initial_len = req.initial.len().min(req.content_length);
        // Total body deadline scaled by size (slow LAN uploads
        // of big ISOs still work; a trickling body does not
        // hold a connection slot forever).
        let budget_secs = 120u64
            .saturating_add((req.content_length as u64) / (256 * 1024))
            .min(4 * 3600);
        BodyReader {
            stream,
            buf: req.initial[..initial_len].to_vec(),
            pos: 0,
            remaining: req.content_length - initial_len,
            deadline: Instant::now() + Duration::from_secs(budget_secs),
        }
    }

    /// Fill the internal buffer once. Returns false at end of body.
    fn fill(&mut self) -> bool {
        if Instant::now() > self.deadline {
            self.remaining = 0;
            return !self.buf.is_empty() && self.pos < self.buf.len();
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        if self.remaining == 0 {
            return !self.buf.is_empty();
        }
        let mut chunk = [0u8; 65536];
        let want = chunk.len().min(self.remaining);
        match self.stream.read(&mut chunk[..want]) {
            Ok(0) => {
                self.remaining = 0;
                !self.buf.is_empty()
            }
            Ok(n) => {
                self.remaining -= n;
                self.buf.extend_from_slice(&chunk[..n]);
                true
            }
            Err(_) => {
                self.remaining = 0;
                !self.buf.is_empty()
            }
        }
    }

    fn read_all(&mut self, limit: usize) -> Result<Vec<u8>, String> {
        if self.remaining + (self.buf.len() - self.pos) > limit {
            return Err("リクエストが大きすぎます".into());
        }
        let mut out = Vec::new();
        loop {
            if self.pos < self.buf.len() {
                out.extend_from_slice(&self.buf[self.pos..]);
                self.pos = self.buf.len();
            }
            if self.remaining == 0 {
                break;
            }
            if !self.fill() {
                break;
            }
        }
        Ok(out)
    }

    /// Body bytes not yet consumed (buffered + still on socket).
    fn remaining_total(&self) -> usize {
        self.remaining + (self.buf.len() - self.pos)
    }
}

/// How long / how much to drain after an early rejection. The
/// response is already sent; draining the rest of the request body
/// before close is what lets the browser actually *see* it instead
/// of a TCP RST / dead page (audit v0.5.3 upload crash). Bounded so
/// a hostile sender cannot hold the connection slot forever.
fn drain_plan(remaining: usize) -> (usize, Duration) {
    (remaining, Duration::from_secs(30))
}

fn drain_body(stream: &mut dyn ReadWrite, remaining: usize) {
    let (mut left, budget) = drain_plan(remaining);
    if left == 0 {
        return;
    }
    let deadline = Instant::now() + budget;
    stream.set_read_timeout_ms(2_000);
    let mut chunk = [0u8; 65536];
    while left > 0 && Instant::now() < deadline {
        let want = chunk.len().min(left);
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => left -= n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

/// Drain whatever a BodyReader has not consumed yet. Buffered
/// bytes are already off the socket; only `remaining` needs reads.
fn drain_reader(reader: &mut BodyReader) {
    let left = reader.remaining;
    reader.remaining = 0;
    drain_body(reader.stream, left);
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(
    stream: &mut dyn ReadWrite,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n",
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn respond_html(stream: &mut dyn ReadWrite, status: &str, body: &str) {
    respond(
        stream,
        status,
        "text/html; charset=utf-8",
        body.as_bytes(),
        &[],
    );
}

/// Stream a (possibly multi-GB) file as an attachment without
/// loading it into RAM.
fn respond_file(stream: &mut dyn ReadWrite, path: &Path, filename: &str) {
    let Ok(mut file) = std::fs::File::open(path) else {
        respond_html(
            stream,
            "404 Not Found",
            &page_at("見つかりません", "", "<p>そのファイルはありません。</p>"),
        );
        return;
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let safe_name: String = filename
        .chars()
        .map(|c| {
            if c == '"' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Disposition: attachment; filename=\"{safe_name}\"\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn redirect(stream: &mut dyn ReadWrite, location: &str, extra: &[(&str, &str)]) {
    let mut headers = vec![("Location", location)];
    headers.extend_from_slice(extra);
    respond(
        stream,
        "303 See Other",
        "text/html; charset=utf-8",
        b"",
        &headers,
    );
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 3 <= bytes.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(bytes[i]);
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn form_parse(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn query_get(query: &str, key: &str) -> Option<String> {
    form_parse(query).get(key).cloned()
}

// ---------------------------------------------------------- multipart ----

/// Upload temp file removed on drop unless explicitly kept:
/// no error path can leak a multi-GB temp file.
struct TempUpload(PathBuf);
impl Drop for TempUpload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct MultipartResult {
    fields: HashMap<String, String>,
    /// (field name, original filename, temp file, size)
    file: Option<(String, String, TempUpload, u64)>,
}

/// Per-route upload caps (bytes of file content).
fn upload_cap(path: &str) -> u64 {
    match path {
        "/config/import" => 1024 * 1024,
        "/floppy/upload" => 2_949_120,
        "/update/upload" => 512 * 1024 * 1024,
        _ => 64 * 1024 * 1024 * 1024,
    }
}

fn upload_error_target(path: &str) -> &'static str {
    match path {
        "/media/upload" | "/iso/upload" | "/floppy/upload" => "/media",
        "/template/upload" => "/templates",
        "/backup/upload" => "/backup",
        "/update/upload" => "/host#update",
        "/config/import" => "/host#config",
        _ => "/",
    }
}

/// Reserve kept free on the data partition during uploads so the
/// host (config saves, logs, VM state) never hits a full disk.
pub const UPLOAD_RESERVE_BYTES: u64 = 256 * 1024 * 1024;

/// Effective upload cap: route cap, but never more than the data
/// partition can actually hold minus the reserve. In live mode
/// /data is tmpfs (75% of RAM), so this is the RAM ceiling.
fn effective_upload_cap(route_cap: u64, free_bytes: u64) -> u64 {
    route_cap.min(free_bytes.saturating_sub(UPLOAD_RESERVE_BYTES))
}

fn upload_capacity_error(required: u64, free_bytes: u64, effective: u64) -> String {
    if vm::live_mode() {
        format!(
            "ライブモードではRAM容量までしかアップロードできません（必要 {} / 空き {} / 上限 {}）。大きなイメージは先に内蔵ディスクへインストールしてからアップロードしてください",
            vm::fmt_bytes(required),
            vm::fmt_bytes(free_bytes),
            vm::fmt_bytes(effective)
        )
    } else {
        format!(
            "アップロード先の空き容量が不足しています（必要 {} / 空き {} / 上限 {}）。不要なイメージやバックアップを削除してください",
            vm::fmt_bytes(required),
            vm::fmt_bytes(free_bytes),
            vm::fmt_bytes(effective)
        )
    }
}

/// Live-mode / capacity note + data attributes for an upload form.
/// The JS in the page shell pre-checks the file size and shows a
/// progress bar; without JS the server precheck still protects.
fn upload_form_attrs(path: &str) -> String {
    let free = vm::data_free_bytes();
    let effective = effective_upload_cap(upload_cap(path), free);
    format!(
        " data-upload-limit=\"{effective}\" data-upload-free=\"{free}\"{}",
        if vm::live_mode() { " data-upload-live=\"1\"" } else { "" }
    )
}

fn upload_live_note(path: &str) -> String {
    let free = vm::data_free_bytes();
    let effective = effective_upload_cap(upload_cap(path), free);
    if vm::live_mode() {
        format!(
            "<p class=\"err\">ライブモードではRAM容量まで（空き約{}、アップロード上限{}）。大きなイメージは先に内蔵ディスクへインストールしてください。再起動で消えます。</p>",
            vm::fmt_bytes(free),
            vm::fmt_bytes(effective)
        )
    } else {
        format!(
            "<p class=\"meta\">データ空き{} / アップロード上限{}（空き容量から自動計算）。</p>",
            vm::fmt_bytes(free),
            vm::fmt_bytes(effective)
        )
    }
}

/// Stream-parse a multipart/form-data body. Text fields are kept in
/// memory (small); the file part is streamed to data/tmp/. Our forms
/// always put text fields before the file input.
fn read_multipart(
    reader: &mut BodyReader,
    content_type: &str,
    tmp_dir: &Path,
    max_file: u64,
    expected_csrf: &str,
) -> Result<MultipartResult, String> {
    let boundary = content_type
        .split(';')
        .filter_map(|p| p.trim().strip_prefix("boundary="))
        .next()
        .ok_or("multipart boundaryがありません")?
        .trim_matches('"')
        .to_string();
    if boundary.is_empty() || boundary.len() > 200 {
        return Err("multipart boundaryが不正です".into());
    }
    let first_delim = format!("--{boundary}").into_bytes();
    let part_delim = format!("\r\n--{boundary}").into_bytes();
    let _ = std::fs::create_dir_all(tmp_dir);

    // Skip preamble up to the first delimiter.
    loop {
        if let Some(pos) = find_bytes(&reader.buf[reader.pos..], &first_delim) {
            reader.pos += pos + first_delim.len();
            break;
        }
        if reader.remaining == 0 {
            return Err("multipart本文が不正です（開始境界なし）".into());
        }
        // Keep a tail that could contain a split delimiter.
        let keep = first_delim.len();
        if reader.buf.len() - reader.pos > keep {
            reader.pos = reader.buf.len() - keep;
        }
        reader.fill();
    }

    let mut fields = HashMap::new();
    let mut file: Option<(String, String, TempUpload, u64)> = None;
    loop {
        // After a delimiter: "--" ends, "\r\n" starts a part.
        while reader.buf.len() - reader.pos < 2 && reader.remaining > 0 {
            reader.fill();
        }
        let tail = &reader.buf[reader.pos..];
        if tail.starts_with(b"--") {
            break;
        }
        if !tail.starts_with(b"\r\n") {
            return Err("multipart本文が不正です（パート開始）".into());
        }
        reader.pos += 2;
        // Part headers (capped: a header without terminator
        // must not grow the buffer without bound).
        let header_end = loop {
            if let Some(pos) = find_bytes(&reader.buf[reader.pos..], b"\r\n\r\n") {
                break pos;
            }
            if reader.buf.len() - reader.pos > 16 * 1024 {
                return Err("multipartパートヘッダが大きすぎます".into());
            }
            if reader.remaining == 0 {
                return Err("multipartパートヘッダが不正です".into());
            }
            reader.fill();
        };
        let headers =
            String::from_utf8_lossy(&reader.buf[reader.pos..reader.pos + header_end]).into_owned();
        reader.pos += header_end + 4;
        let mut name = String::new();
        let mut filename: Option<String> = None;
        for line in headers.lines() {
            if line
                .to_ascii_lowercase()
                .starts_with("content-disposition:")
            {
                for part in line.split(';') {
                    let part = part.trim();
                    if let Some(v) = part.strip_prefix("name=") {
                        name = v.trim_matches('"').to_string();
                    } else if let Some(v) = part.strip_prefix("filename=") {
                        filename = Some(v.trim_matches('"').to_string());
                    }
                }
            }
        }
        // Part data until \r\n--boundary, streamed to its sink.
        let is_file = filename.as_deref().map(|f| !f.is_empty()).unwrap_or(false);
        if is_file {
            // CSRF-first: the csrf field must precede the file
            // part, so a cross-site post is rejected before we
            // stream gigabytes to disk.
            match fields.get("csrf") {
                Some(v) if !expected_csrf.is_empty() && v == expected_csrf => {}
                _ => return Err("CSRFトークンが不正です（ページを再読み込みしてください）".into()),
            }
            if file.is_some() {
                return Err("ファイルは1つだけアップロードできます".into());
            }
        }
        let mut sink_file: Option<std::fs::File> = None;
        // RAII from creation: every error return below (cap,
        // ENOSPC, truncated body) removes the partial temp file.
        let mut sink_path: Option<TempUpload> = None;
        let mut sink_mem: Vec<u8> = Vec::new();
        let mut sink_size: u64 = 0;
        if is_file {
            static UPLOAD_COUNTER: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let n = UPLOAD_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = tmp_dir.join(format!(
                "upload-{}-{n}-{}",
                std::process::id(),
                random_hex(8)
            ));
            sink_path = Some(TempUpload(path.clone()));
            sink_file = Some(
                std::fs::File::create(&path)
                    .map_err(|e| format!("アップロード一時ファイル作成失敗: {e}"))?,
            );
        }
        loop {
            if let Some(pos) = find_bytes(&reader.buf[reader.pos..], &part_delim) {
                let data = reader.buf[reader.pos..reader.pos + pos].to_vec();
                sink_size += data.len() as u64;
                if sink_size > max_file {
                    return Err(format!(
                        "アップロードが大きすぎます（上限{}。空き容量が不足している場合は不要なファイルを削除するか、ライブモードでは先にインストールしてください）",
                        vm::fmt_bytes(max_file)
                    ));
                }
                if let Some(f) = sink_file.as_mut() {
                    f.write_all(&data)
                        .map_err(|e| format!("アップロード書き込み失敗: {e}"))?;
                } else {
                    sink_mem.extend_from_slice(&data);
                }
                reader.pos += pos + part_delim.len();
                break;
            }
            if reader.remaining == 0 {
                return Err("multipart本文が途中で終わりました".into());
            }
            // Flush all but a tail that may hold a split delimiter.
            let avail = reader.buf.len() - reader.pos;
            let keep = part_delim.len() + 2;
            if avail > keep {
                let flush = avail - keep;
                let data = reader.buf[reader.pos..reader.pos + flush].to_vec();
                sink_size += data.len() as u64;
                if sink_size > max_file {
                    return Err(format!(
                        "アップロードが大きすぎます（上限{}。空き容量が不足している場合は不要なファイルを削除するか、ライブモードでは先にインストールしてください）",
                        vm::fmt_bytes(max_file)
                    ));
                }
                if let Some(f) = sink_file.as_mut() {
                    f.write_all(&data)
                        .map_err(|e| format!("アップロード書き込み失敗: {e}"))?;
                } else {
                    if sink_mem.len() + data.len() > 1024 * 1024 {
                        return Err("フォーム項目が大きすぎます".into());
                    }
                    sink_mem.extend_from_slice(&data);
                }
                reader.pos += flush;
            }
            reader.fill();
        }
        if let Some(f) = sink_file.as_mut() {
            let _ = f.sync_all();
        }
        if is_file {
            file = Some((
                name,
                filename.unwrap_or_default(),
                sink_path.take().unwrap(),
                sink_size,
            ));
        } else if !name.is_empty() {
            fields.insert(name, String::from_utf8_lossy(&sink_mem).into_owned());
        }
    }
    Ok(MultipartResult { fields, file })
}

// ------------------------------------------------------------- auth ----

fn session_of(
    req: &Request,
    web: &WebState,
) -> Option<(String, String, String, crate::accounts::Role)> {
    let cookie = req.headers.get("cookie")?;
    for part in cookie.split(';') {
        if let Some(token) = part.trim().strip_prefix("yadoos_session=") {
            let mut sessions = web.sessions.lock().unwrap();
            sessions.retain(|_, s| s.created.elapsed() < Duration::from_secs(12 * 3600));
            if let Some(s) = sessions.get(token) {
                // Account disabled/deleted/role-changed sessions
                // die immediately (PIN bootstrap user is exempt).
                if !s.user.is_empty() {
                    let still = crate::accounts::list().into_iter().find(|a| {
                        a.name == s.user && a.enabled && a.role == s.role
                    });
                    if still.is_none() {
                        sessions.remove(token);
                        return None;
                    }
                }
                return Some((
                    token.to_string(),
                    s.csrf.clone(),
                    s.user.clone(),
                    s.role,
                ));
            }
        }
    }
    None
}

/// Login attempt accounting (audit v0.5.3 C-H2). The old code
/// checked the lock, verified the PIN, then counted the failure:
/// 64 parallel connections all passed the check before any of them
/// counted. Now the attempt slot is *reserved* under the same lock
/// before verification, so at most 5 (per peer) / 20 (global)
/// attempts per minute can even be verified.
struct LoginGate {
    per_peer: HashMap<String, (u32, Instant)>,
    global: (u32, Instant),
}

impl LoginGate {
    /// Reserve one verification slot. False = locked out.
    fn reserve(&mut self, peer: &str, now: Instant) -> bool {
        if now.duration_since(self.global.1) >= Duration::from_secs(60) {
            self.global = (0, now);
        }
        if self.global.0 >= 20 {
            return false;
        }
        self.per_peer
            .retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(3600));
        let entry = self.per_peer.entry(peer.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) >= Duration::from_secs(60) {
            *entry = (0, now);
        }
        if entry.0 >= 5 {
            return false;
        }
        entry.0 += 1;
        entry.1 = now;
        self.global.0 += 1;
        self.global.1 = now;
        true
    }

    /// A correct PIN clears the peer's count (the global count
    /// stays: it throttles distributed guessing, and one success
    /// must not reset it for everyone).
    fn success(&mut self, peer: &str) {
        self.per_peer.remove(peer);
    }
}

/// Validate a Host header value for redirect construction:
/// hostname / IPv4 / [IPv6] with optional port, nothing else.
fn valid_host_header(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    let name = if let Some(rest) = host.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        if addr.is_empty()
            || !addr
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return None;
        }
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .map(|p| p.parse::<u16>().is_ok())
                .unwrap_or(false)
        {
            return None;
        }
        return Some(format!("[{addr}]"));
    } else {
        match host.rsplit_once(':') {
            Some((h, port)) if port.parse::<u16>().is_ok() => h,
            _ => host,
        }
    };
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        || name.starts_with('.')
        || name.contains("..")
    {
        return None;
    }
    Some(name.to_string())
}

fn handle(mut stream: Box<dyn ReadWrite>, web: &WebState, tls: bool, peer: &str) {
    let Some(req) = read_head(&mut *stream, peer.to_string()) else {
        return;
    };
    // HTTP -> HTTPS redirect (the PIN must never travel in clear).
    if !tls {
        let host = req
            .headers
            .get("host")
            .and_then(|h| valid_host_header(h))
            .unwrap_or_else(|| crate::brand::HOSTNAME.into());
        let query = if req.query.is_empty() {
            String::new()
        } else {
            format!("?{}", req.query)
        };
        let location = format!(
            "https://{}:{}{}{}",
            host,
            settings::get().https_port,
            req.path,
            query
        );
        redirect(&mut *stream, &location, &[]);
        return;
    }
    stream.set_read_timeout_ms(60_000);

    let path = req.path.as_str();
    // Login is the only unauthenticated route.
    if path == "/login" {
        match req.method.as_str() {
            "GET" => respond_html(&mut *stream, "200 OK", &login_page("")),
            "POST" => handle_login(&mut *stream, &req, web),
            _ => respond_html(
                &mut *stream,
                "405 Method Not Allowed",
                &login_page("メソッドが不正です"),
            ),
        }
        return;
    }
    // API-token (Bearer) auth for /api/* and /metrics: no PIN
    // session, no redirect; 401 JSON on failure.
    if path.starts_with("/api/") || path == "/metrics" {
        if let Some(auth) = req.headers.get("authorization") {
            if let Some(token) = auth.strip_prefix("Bearer ") {
                handle_api_token(&mut *stream, &req, token.trim());
                return;
            }
        }
    }
    let Some((_token, csrf, user, role)) = session_of(&req, web) else {
        redirect(&mut *stream, "/login", &[]);
        return;
    };
    CURRENT_CSRF.with(|c| *c.borrow_mut() = csrf.clone());
    CURRENT_USER.with(|c| *c.borrow_mut() = (user.clone(), role));
    // Role gate (v0.5.6): viewer is read-only; operator cannot
    // touch host/account/token/update/installer surfaces.
    if let Err(e) = role_gate(role, &req.method, path) {
        state::log_line(format!(
            "[audit] denied user={} role={} {} {}",
            if user.is_empty() { "(PIN)" } else { &user },
            role.as_str(),
            req.method,
            path
        ));
        respond_html(
            &mut *stream,
            "403 Forbidden",
            &page_at("権限がありません", "", &format!("<p>{}</p>", esc(&e))),
        );
        return;
    }
    if req.method == "POST" {
        state::log_line(format!(
            "[audit] user={} role={} POST {}",
            if user.is_empty() { "(PIN)" } else { &user },
            role.as_str(),
            path
        ));
    }

    if req.method == "GET" && path.starts_with("/api/vm/") && path.ends_with("/console.ws") {
        handle_console_ws(stream, &req, web, &csrf);
        return;
    }
    if req.method == "GET" && path.starts_with("/api/vm/") && path.ends_with("/spice.ws") {
        handle_spice_ws(stream, &req, web, &csrf);
        return;
    }
    match (req.method.as_str(), path) {
        ("GET", "/") => respond_html(&mut *stream, "200 OK", &dashboard_page(&req, &csrf)),
        ("GET", "/vm") => {
            let id: u32 = query_get(&req.query, "id")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            match vm_page(id, &req, &csrf) {
                Some(html) => respond_html(&mut *stream, "200 OK", &html),
                None => respond_html(
                    &mut *stream,
                    "404 Not Found",
                    &page_at("見つかりません", "", "<p>その仮想マシンはありません。</p>"),
                ),
            }
        }
        ("GET", "/create") => respond_html(&mut *stream, "200 OK", &create_page(&req, &csrf)),
        ("GET", "/templates") => respond_html(&mut *stream, "200 OK", &templates_page(&req, &csrf)),
        ("GET", "/media") => respond_html(&mut *stream, "200 OK", &media_page(&req, &csrf)),
        ("GET", "/host") => respond_html(&mut *stream, "200 OK", &host_page(&req, &csrf)),
        ("GET", "/pools") => respond_html(&mut *stream, "200 OK", &pools_page(&req, &csrf)),
        ("GET", "/peers") => respond_html(&mut *stream, "200 OK", &peers_page(&req, &csrf)),
        ("GET", "/vm/spice") => {
            let id: u32 = query_get(&req.query, "id")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            match spice_page(id, &csrf) {
                Some(html) => respond_html(&mut *stream, "200 OK", &html),
                None => respond_html(&mut *stream, "404 Not Found", &page_at("見つかりません", "", "<p>その仮想マシンはありません。</p>")),
            }
        }
        ("GET", p) if p.starts_with("/spice-html5/") => {
            serve_spice_html5(&mut *stream, p)
        }
        ("GET", "/log") => respond_html(&mut *stream, "200 OK", &log_page()),
        ("GET", "/backup") => respond_html(&mut *stream, "200 OK", &backup_page(&req, &csrf)),
        ("GET", "/history") => respond_html(&mut *stream, "200 OK", &history_page(&req, &csrf)),
        ("GET", "/metrics-history") => {
            respond_html(&mut *stream, "200 OK", &metrics_history_page(&req, &csrf))
        }
        ("GET", "/api/history") => respond(
            &mut *stream,
            "200 OK",
            "application/json",
            history_json_for_query(&req.query).as_bytes(),
            &[],
        ),
        ("GET", "/host/diag/download") => {
            let name = query_get(&req.query, "name").unwrap_or_default();
            match diag_bundle_path(&name) {
                Some(path) => respond_file(&mut *stream, &path, &name),
                None => respond_html(
                    &mut *stream,
                    "404 Not Found",
                    &page_at("見つかりません", "", "<p>その診断バンドルはありません。</p>"),
                ),
            }
        }
        ("GET", "/accounts") => {
            respond_html(&mut *stream, "200 OK", &accounts_page(&req, &csrf))
        }
        ("GET", "/tokens") => {
            respond_html(&mut *stream, "200 OK", &tokens_page(&req, &csrf, None))
        }
        ("GET", "/metrics") => respond(
            &mut *stream,
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            crate::ops::metrics_text().as_bytes(),
            &[],
        ),
        ("GET", "/backup/download") => {
            let name = query_get(&req.query, "name").unwrap_or_default();
            match crate::backup::backup_path(&name) {
                Some(path) => respond_file(&mut *stream, &path, &name),
                None => respond_html(
                    &mut *stream,
                    "404 Not Found",
                    &page_at("見つかりません", "", "<p>そのバックアップはありません。</p>"),
                ),
            }
        }
        ("GET", "/api/status") => respond(
            &mut *stream,
            "200 OK",
            "application/json",
            api_status().as_bytes(),
            &[],
        ),
        ("GET", "/config/export") => respond(
            &mut *stream,
            "200 OK",
            "text/plain; charset=utf-8",
            vm::export_config().as_bytes(),
            &[(
                "Content-Disposition",
                "attachment; filename=\"yadoos.conf\"",
            )],
        ),
        ("GET", "/logout") => {
            // Logout is POST+CSRF only (a cross-site <img> must
            // not log the operator out).
            respond_html(
                &mut *stream,
                "405 Method Not Allowed",
                &page_at(
                    "メソッドが不正です",
                    "",
                    "<p>ログアウトは画面右上のボタンから行ってください。</p>",
                ),
            );
        }
        ("GET", p) if p.starts_with("/api/vm/") && p.ends_with("/screen.bmp") => {
            let id: u32 = p
                .trim_start_matches("/api/vm/")
                .trim_end_matches("/screen.bmp")
                .parse()
                .unwrap_or(0);
            match vm::screenshot_bmp(id) {
                Ok(bmp) => respond(&mut *stream, "200 OK", "image/bmp", &bmp, &[]),
                Err(e) => respond(
                    &mut *stream,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    e.as_bytes(),
                    &[],
                ),
            }
        }
        ("GET", "/floppy/download") => {
            let name = query_get(&req.query, "name").unwrap_or_default();
            if !vm::valid_upload_filename(&name) {
                respond_html(
                    &mut *stream,
                    "404 Not Found",
                    &page_at("見つかりません", "", "<p>そのファイルはありません。</p>"),
                );
            } else {
                respond_file(
                    &mut *stream,
                    &vm::data_dir().join("floppy").join(&name),
                    &name,
                );
            }
        }
        ("GET", "/media/download") => {
            let name = query_get(&req.query, "name").unwrap_or_default();
            if !vm::valid_media_filename(&name) {
                respond_html(
                    &mut *stream,
                    "404 Not Found",
                    &page_at("見つかりません", "", "<p>そのファイルはありません。</p>"),
                );
            } else {
                match vm::media_path(&vm::data_dir(), &name) {
                    Some(path) => respond_file(&mut *stream, &path, &name),
                    None => respond_html(
                        &mut *stream,
                        "404 Not Found",
                        &page_at("見つかりません", "", "<p>そのファイルはありません。</p>"),
                    ),
                }
            }
        }
        ("POST", _) => handle_post(&mut *stream, &req, web, &csrf),
        _ => respond_html(
            &mut *stream,
            "404 Not Found",
            &page_at("見つかりません", "", "<p>ページがありません。</p>"),
        ),
    }
}

/// Role permission gate. Admin: everything. Operator: VM and
/// media operations, no host/account/token/update/installer/
/// config surfaces. Viewer: GET only (no downloads of backups or
/// config), console input dropped in the WS pump.
pub fn role_gate(
    role: crate::accounts::Role,
    method: &str,
    path: &str,
) -> Result<(), String> {
    use crate::accounts::Role;
    match role {
        Role::Admin => Ok(()),
        Role::Viewer => {
            if method != "GET" {
                return Err("閲覧のみアカウントでは操作できません".into());
            }
            if matches!(
                path,
                "/backup/download"
                    | "/config/export"
                    | "/accounts"
                    | "/tokens"
                    | "/host/diag/download"
            ) {
                return Err("閲覧のみアカウントではこのページを開けません".into());
            }
            Ok(())
        }
        Role::Operator => {
            let admin_only = path.starts_with("/host")
                || path.starts_with("/accounts")
                || path.starts_with("/tokens")
                || path.starts_with("/update")
                || path.starts_with("/installer")
                || path.starts_with("/config")
                || path.starts_with("/history")
                || path == "/backup/restore"
                || path == "/backup/delete"
                || path == "/backup/upload"
                // External backup (device mount + copy), diagnostic
                // bundle and notification settings are admin-only;
                // /host/* above already covers diag/notify/history
                // settings, this covers the /backup/external* pair.
                || path.starts_with("/backup/external")
                || path.starts_with("/pools")
                || path.starts_with("/peers")
                || path.starts_with("/migrate")
                || path.starts_with("/replica");
            if admin_only {
                return Err("この操作には管理者アカウントが必要です".into());
            }
            Ok(())
        }
    }
}

fn handle_login(stream: &mut dyn ReadWrite, req: &Request, web: &WebState) {
    let mut reader = BodyReader::new(stream, req);
    let body = match reader.read_all(64 * 1024) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => {
            let left = reader.remaining;
            drop(reader);
            respond_html(
                stream,
                "400 Bad Request",
                &login_page("リクエストが不正です"),
            );
            drain_body(stream, left);
            return;
        }
    };
    let form = form_parse(&body);
    // Reserve the attempt slot BEFORE verifying credentials
    // (per-peer + global lockout, same gate for PIN and accounts).
    if !web.login_gate.lock().unwrap().reserve(&req.peer, Instant::now()) {
        respond_html(
            stream,
            "429 Too Many Requests",
            &login_page("試行回数が多すぎます。60秒待ってください"),
        );
        return;
    }
    let username = form.get("username").cloned().unwrap_or_default();
    let password = form.get("password").cloned().unwrap_or_default();
    let given_pin = form.get("pin").cloned().unwrap_or_default();
    // Account login; PIN bootstrap only while no enabled admin
    // account exists (first setup / migration). Once an admin is
    // created the PIN alone no longer logs in - recovery is the
    // console GUI account reset.
    let auth: Option<(String, crate::accounts::Role)> = if !username.trim().is_empty() {
        crate::accounts::authenticate(username.trim(), &password)
            .map(|a| (a.name, a.role))
    } else if !crate::accounts::has_admin() {
        let pin_now = web.pin.lock().unwrap().clone();
        if pin_now.len() == 6
            && pin_now.chars().all(|c| c.is_ascii_digit())
            && given_pin == pin_now
        {
            Some((String::new(), crate::accounts::Role::Admin))
        } else {
            None
        }
    } else {
        None
    };
    match auth {
        Some((user, role)) => {
            web.login_gate.lock().unwrap().success(&req.peer);
            let token = random_hex(24);
            let csrf = random_hex(16);
            if token.is_empty() || csrf.is_empty() {
                respond_html(
                    stream,
                    "503 Service Unavailable",
                    &login_page("乱数生成に失敗しました。本体画面で確認してください"),
                );
                return;
            }
            web.sessions.lock().unwrap().insert(
                token.clone(),
                Session {
                    csrf,
                    created: Instant::now(),
                    user: user.clone(),
                    role,
                },
            );
            state::log_line(format!(
                "[audit] login ok user={} role={} from {}",
                if user.is_empty() { "(PIN bootstrap)" } else { &user },
                role.as_str(),
                req.peer
            ));
            redirect(
                stream,
                if user.is_empty() { "/accounts" } else { "/" },
                &[(
                    "Set-Cookie",
                    &format!(
                        "yadoos_session={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=43200"
                    ),
                )],
            );
        }
        None => {
            state::log_line(format!(
                "[audit] login failed user={} from {}",
                if username.trim().is_empty() {
                    "(PIN)"
                } else {
                    username.trim()
                },
                req.peer
            ));
            respond_html(
                stream,
                "403 Forbidden",
                &login_page("ユーザー名またはパスワードが違います"),
            );
        }
    }
}

fn flash_redirect(stream: &mut dyn ReadWrite, target: &str, result: Result<String, String>) {
    // Query goes before any #fragment (/host#bridges -> /host?msg=..#bridges).
    let (path, frag) = match target.split_once('#') {
        Some((p, f)) => (p, format!("#{f}")),
        None => (target, String::new()),
    };
    let sep = if path.contains('?') { "&" } else { "?" };
    match result {
        Ok(msg) => redirect(
            stream,
            &format!("{path}{sep}msg={}{frag}", url_encode(&msg)),
            &[],
        ),
        Err(e) => redirect(
            stream,
            &format!("{path}{sep}err={}{frag}", url_encode(&e)),
            &[],
        ),
    }
}

fn check_csrf(form: &HashMap<String, String>, csrf: &str) -> Result<(), String> {
    match form.get("csrf") {
        Some(v) if !csrf.is_empty() && v == csrf => Ok(()),
        _ => Err("CSRFトークンが不正です（ページを再読み込みしてください）".into()),
    }
}

fn form_vm(form: &HashMap<String, String>, id: u32) -> Result<VmDef, String> {
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    let has = |k: &str| form.contains_key(k);
    // A detailed-settings post carries the new field names; a legacy
    // post (vcpu / disk_gib / disk_bus / nic_model / iso / boot /
    // forwards) must keep working, so every new field falls back to
    // its legacy counterpart or to the new_default value.
    let detailed =
        has("sockets") || has("guest_os") || has("disk0_size") || has("nic0_model") || has("video");
    let name = get("name").trim().to_string();
    let mut def = vm::new_default(id, &name);
    def.name = name;

    let parse_u32 = |key: &str, label: &str| -> Result<Option<u32>, String> {
        match form.get(key) {
            Some(v) if !v.trim().is_empty() => v
                .trim()
                .parse::<u32>()
                .map(Some)
                .map_err(|_| format!("{label}が不正です: {}", v.trim())),
            _ => Ok(None),
        }
    };

    // General.
    if has("guest_os") && !get("guest_os").trim().is_empty() {
        def.guest_os = get("guest_os").trim().to_string();
    }
    if has("notes") {
        def.notes = get("notes").trim().to_string();
    }

    // CPU topology. Legacy posts carry a flat vcpu count.
    if let Some(v) = parse_u32("sockets", "ソケット数")? {
        def.sockets = v;
    }
    if let Some(v) = parse_u32("cores", "コア数")? {
        def.cores = v;
    }
    if let Some(v) = parse_u32("threads", "スレッド数")? {
        def.threads = v;
    }
    if !has("sockets") && !has("cores") && !has("threads") {
        if let Some(vcpu) = parse_u32("vcpu", "vCPU")? {
            def.sockets = 1;
            def.cores = vcpu;
            def.threads = 1;
        }
    }
    if def.sockets == 0 || def.cores == 0 || def.threads == 0 {
        return Err("CPU構成（ソケット／コア／スレッド）は1以上にしてください".into());
    }
    def.vcpu = def
        .sockets
        .checked_mul(def.cores)
        .and_then(|n| n.checked_mul(def.threads))
        .ok_or("vCPU数が大きすぎます")?;
    if has("cpu_model") && !get("cpu_model").trim().is_empty() {
        def.cpu_model = get("cpu_model").trim().to_string();
    }
    if has("machine") && !get("machine").trim().is_empty() {
        def.machine = get("machine").trim().to_string();
    }
    if has("arch") && !get("arch").trim().is_empty() {
        def.arch = get("arch").trim().to_string();
    }
    if detailed {
        def.nested_virt = has("nested_virt");
    }
    if has("hv_enlighten") && !get("hv_enlighten").trim().is_empty() {
        def.hv_enlighten = get("hv_enlighten").trim().to_string();
    }

    // Memory.
    if let Some(v) = parse_u32("ram_mib", "メモリ")? {
        def.ram_mib = v;
    }
    if detailed {
        def.balloon = has("balloon");
    }

    // Hard disks: up to 8 slots, slot 0 always present. Enabled
    // slots must be a prefix: removing a middle disk would shift
    // the index-addressed disk files of every later disk, so
    // only trailing disks can be removed.
    let boot_slot: usize = parse_u32("boot_disk", "起動ディスク")?
        .map(|v| v as usize)
        .unwrap_or(0);
    let mut disks: Vec<vm::DiskDef> = Vec::new();
    let mut boot_disk = 0usize;
    let mut disk_gap = false;
    for i in 0..8 {
        let enabled = i == 0 || has(&format!("disk{i}_enabled"));
        if !enabled {
            disk_gap = true;
            continue;
        }
        if disk_gap {
            return Err(format!(
                "ハードディスクは末尾から順にのみ削除できます（{}台目が無効で{}台目が有効になっています）",
                i,
                i + 1
            ));
        }
        let size = match parse_u32(&format!("disk{i}_size"), "ディスク容量")? {
            Some(v) => v,
            None if i == 0 => match parse_u32("disk_gib", "ディスク容量")? {
                Some(v) => v,
                None => def
                    .disks
                    .first()
                    .map(|d| d.size_gib)
                    .unwrap_or(def.disk_gib),
            },
            None => return Err(format!("ハードディスク {} の容量が未入力です", i + 1)),
        };
        let mut bus = get(&format!("disk{i}_bus")).trim().to_string();
        if bus.is_empty() && i == 0 {
            bus = get("disk_bus").trim().to_string();
        }
        if bus.is_empty() {
            bus = "virtio".into();
        }
        let mut cache = get(&format!("disk{i}_cache")).trim().to_string();
        if cache.is_empty() {
            cache = "writeback".into();
        }
        if i == boot_slot {
            boot_disk = disks.len();
        }
        // Attached / copy-source library image (.img etc.).
        let source = get(&format!("disk{i}_source")).trim().to_string();
        let source_mode = get(&format!("disk{i}_source_mode")).trim().to_string();
        disks.push(vm::DiskDef {
            size_gib: size,
            bus,
            cache,
            discard: if detailed || has(&format!("disk{i}_bus")) {
                has(&format!("disk{i}_discard"))
            } else {
                true
            },
            copy_source: !source.is_empty() && source_mode == "copy",
            readonly: has(&format!("disk{i}_readonly")),
            source,
            format: String::new(), // detected server-side
        });
    }
    def.disks = disks;
    def.boot_disk = boot_disk as u32;

    // CD/DVD drives: up to 2 slots; legacy posts carry a single iso.
    let mut cdroms: Vec<String> = Vec::new();
    if has("cd0_iso") || has("cd1_iso") {
        // Preserve slot positions: empty unit0 + ISO in unit1
        // must stay that way (audit C-M3).
        for i in 0..2 {
            cdroms.push(get(&format!("cd{i}_iso")).trim().to_string());
        }
        while cdroms.last().map(|c| c.is_empty()).unwrap_or(false) {
            cdroms.pop();
        }
    }
    if cdroms.is_empty() && !has("cd0_iso") && !get("iso").trim().is_empty() {
        cdroms.push(get("iso").trim().to_string());
    }
    def.cdroms = cdroms;

    // Network adapters: up to 4 slots, slot 0 always present,
    // enabled slots a prefix (identity must not shift).
    let mut nics: Vec<vm::NicDef> = Vec::new();
    let mut nic_gap = false;
    for i in 0..4 {
        let enabled = i == 0 || has(&format!("nic{i}_enabled"));
        if !enabled {
            nic_gap = true;
            continue;
        }
        if nic_gap {
            return Err("ネットワークアダプタは末尾から順にのみ削除できます".into());
        }
        let mut model = get(&format!("nic{i}_model")).trim().to_string();
        if model.is_empty() && i == 0 {
            model = get("nic_model").trim().to_string();
        }
        if model.is_empty() {
            model = "virtio".into();
        }
        let mac = get(&format!("nic{i}_mac")).trim().to_string();
        if !mac.is_empty() && !vm::valid_mac(&mac) {
            return Err(format!(
                "ネットワークアダプタ {} のMACアドレスが不正です: {mac}（例 52:54:00:12:34:56）",
                i + 1
            ));
        }
        let forwards_text = if has(&format!("nic{i}_forwards")) {
            get(&format!("nic{i}_forwards"))
        } else if i == 0 {
            get("forwards")
        } else {
            String::new()
        };
        let forwards = vm::parse_forwards(&forwards_text)
            .map_err(|e| format!("ネットワークアダプタ {}: {e}", i + 1))?;
        let mode = {
            let m = get(&format!("nic{i}_mode")).trim().to_string();
            if m.is_empty() {
                "nat".to_string()
            } else {
                m
            }
        };
        let bridge = get(&format!("nic{i}_bridge")).trim().to_string();
        let vlan_raw = get(&format!("nic{i}_vlan"));
        let vlan: u16 = if vlan_raw.trim().is_empty() {
            0
        } else {
            vlan_raw
                .trim()
                .parse()
                .map_err(|_| format!("ネットワークアダプタ {} のVLAN IDが不正です", i + 1))?
        };
        nics.push(vm::NicDef {
            model,
            mac,
            connected: if detailed || has(&format!("nic{i}_model")) {
                has(&format!("nic{i}_connected"))
            } else {
                true
            },
            forwards: if mode == "bridge" {
                Vec::new()
            } else {
                forwards
            },
            mode,
            bridge,
            vlan,
        });
    }
    def.nics = nics;

    // Video / sound / USB / clock.
    if has("video") && !get("video").trim().is_empty() {
        def.video = get("video").trim().to_string();
    }
    if let Some(v) = parse_u32("vram_mib", "ビデオメモリ")? {
        def.vram_mib = v;
    }
    if detailed {
        def.vnc_enabled = has("vnc_enabled");
        def.vnc_external = has("vnc_external");
        if has("vnc_bind") && !get("vnc_bind").trim().is_empty() {
            def.vnc_bind = get("vnc_bind").trim().to_string();
        }
        def.vnc_password = get("vnc_password").trim().to_string();
        def.vnc_accounts = crate::accounts::list()
            .into_iter()
            .filter(|a| has(&format!("vnc_acct_{}", a.name)))
            .map(|a| a.name)
            .collect();
        if def.vnc_external && def.vnc_accounts.is_empty() && def.vnc_password.is_empty() {
            // Newly enabled without a typed password: generate
            // one and show it once in the response page.
            let pw = vm::generate_vnc_password();
            if pw.is_empty() {
                return Err("乱数を取得できないため外部VNCパスワードを生成できません".into());
            }
            GENERATED_VNC_PW.with(|c| *c.borrow_mut() = Some(pw.clone()));
            def.vnc_password = pw;
        }
        def.hpet = has("hpet");
        def.boot_menu = has("boot_menu");
    }
    if has("sound") && !get("sound").trim().is_empty() {
        def.sound = get("sound").trim().to_string();
    }
    if has("usb") && !get("usb").trim().is_empty() {
        def.usb = get("usb").trim().to_string();
    }
    if has("rtc_base") && !get("rtc_base").trim().is_empty() {
        def.rtc_base = get("rtc_base").trim().to_string();
    }

    // Boot options. Legacy posts carry boot=disk|cdrom.
    if has("firmware") && !get("firmware").trim().is_empty() {
        def.firmware = get("firmware").trim().to_string();
    }
    if has("boot_order") && !get("boot_order").trim().is_empty() {
        def.boot_order = get("boot_order").trim().to_string();
    } else if has("boot") {
        def.boot_order = if get("boot").trim() == "cdrom" {
            "cdrom,disk,network".into()
        } else {
            "disk,cdrom,network".into()
        };
    }
    if let Some(v) = parse_u32("boot_delay_secs", "起動遅延")? {
        def.boot_delay_secs = v;
    }

    // Autostart.
    def.autostart = has("autostart");
    if let Some(v) = parse_u32("autostart_order", "自動起動の順序")? {
        def.autostart_order = v;
    }
    if let Some(v) = parse_u32("autostart_delay_secs", "自動起動の遅延")? {
        def.autostart_delay_secs = v;
    }

    // Serial ports (RS-232C): 4 slots with an enable checkbox.
    // Legacy posts carry no serial fields -> empty (COM1 file log).
    let mut serials: Vec<vm::SerialDef> = Vec::new();
    let mut serial_gap = false;
    for i in 0..4 {
        if !has(&format!("serial{i}_enabled")) {
            serial_gap = true;
            continue;
        }
        if serial_gap {
            return Err("シリアルポートは末尾から順にのみ削除できます（COM番号がずれます）".into());
        }
        let mut backend = get(&format!("serial{i}_backend")).trim().to_string();
        if backend.is_empty() {
            backend = "device".into();
        }
        serials.push(vm::SerialDef {
            backend,
            target: get(&format!("serial{i}_target")).trim().to_string(),
        });
    }
    def.serials = serials;

    // Floppy drives: 2 slots (A:/B:).
    let mut floppies: Vec<vm::FloppyDef> = Vec::new();
    let mut floppy_gap = false;
    for i in 0..2 {
        if !has(&format!("floppy{i}_enabled")) {
            floppy_gap = true;
            continue;
        }
        if floppy_gap {
            return Err("フロッピーは末尾から順にのみ削除できます（A:/B:がずれます）".into());
        }
        floppies.push(vm::FloppyDef {
            image: get(&format!("floppy{i}_image")).trim().to_string(),
            write_protect: has(&format!("floppy{i}_wp")),
        });
    }
    def.floppies = floppies;

    // Audio output backend + USB passthrough.
    if has("audio_backend") && !get("audio_backend").trim().is_empty() {
        def.audio_backend = get("audio_backend").trim().to_string();
    }
    if has("audio_device") {
        def.audio_device = get("audio_device").trim().to_string();
    }
    if has("usb_passthrough") {
        let entries: Vec<String> = get("usb_passthrough")
            .split(',')
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        for entry in &entries {
            if vm::parse_usb_passthrough(entry).is_none() {
                return Err(format!(
                    "USBパススルー指定が不正です: {entry}（例 0403:6001 または @2:3、カンマ区切り）"
                ));
            }
        }
        def.usb_passthrough = entries;
    }

    // PCI passthrough slots (VFIO): 4 device pickers.
    if has("pci0_addr") || has("pci_acs_ack") {
        let mut list: Vec<vm::PciDef> = Vec::new();
        for i in 0..4 {
            let addr = get(&format!("pci{i}_addr")).trim().to_lowercase();
            if addr.is_empty() {
                continue;
            }
            list.push(vm::PciDef {
                addr,
                romfile: get(&format!("pci{i}_romfile")).trim().to_string(),
                x_vga: has(&format!("pci{i}_xvga")),
            });
        }
        def.pci_passthrough = list;
        def.pci_acs_ack = has("pci_acs_ack");
    }

    // Low-latency profile.
    if has("low_latency_present") {
        def.low_latency = has("low_latency");
        def.cpu_pin = get("cpu_pin").trim().to_string();
        if has("sched") {
            def.sched = get("sched").trim().to_string();
        }
        def.mem_prealloc = has("mem_prealloc");
        def.hugepages = has("hugepages");
        def.iothread = has("iothread");
        def.vhost_net = has("vhost_net");
        if has("disk_aio") {
            def.disk_aio = get("disk_aio").trim().to_string();
        }
    }

    // Watchdog + Wake-on-LAN.
    if has("watchdog_present") {
        def.watchdog = has("watchdog");
        if let Some(v) = parse_u32("watchdog_max_retries", "最大再起動回数")? {
            def.watchdog_max_retries = v;
        }
        if let Some(v) = parse_u32("watchdog_backoff_secs", "再起動間隔")? {
            def.watchdog_backoff_secs = v;
        }
        if has("watchdog_health") {
            def.watchdog_health = get("watchdog_health").trim().to_string();
        }
        if let Some(v) = parse_u32("watchdog_health_port", "ヘルスチェックポート")? {
            def.watchdog_health_port = v.min(65535) as u16;
        }
        def.wol = has("wol");
    }

    // Kernel direct boot / icount / parallel (v0.9.0).
    if has("kernel") {
        def.kernel = get("kernel").trim().to_string();
    }
    if has("initrd") {
        def.initrd = get("initrd").trim().to_string();
    }
    if has("kernel_append") {
        def.kernel_append = get("kernel_append").trim().to_string();
    }
    if has("icount") && !get("icount").trim().is_empty() {
        def.icount = get("icount").trim().to_string();
    }
    if has("parallel") && !get("parallel").trim().is_empty() {
        def.parallel = get("parallel").trim().to_string();
    }
    if has("towns_rom") {
        def.towns_rom = get("towns_rom").trim().to_string();
    }
    // Retro machines (v0.12.0): towns_rom is reused as the ROM
    // zip for PC-98 / X68000 / MSX, retro_cart is the MSX
    // cartridge image. Legacy posts without the fields keep the
    // stored values instead of wiping them.
    if has("retro_cart") {
        def.retro_cart = get("retro_cart").trim().to_string();
    } else if let Some(old) = vm::get_vm(id) {
        def.retro_cart = old.retro_cart;
        if !has("towns_rom") {
            def.towns_rom = old.towns_rom;
        }
    }
    // Secure Boot / TPM (v0.12.0). The detailed form carries a
    // marker so an unchecked box means "off"; legacy posts keep
    // the stored values.
    if has("secboot_present") {
        def.secure_boot = has("secure_boot");
        let tpm = get("tpm");
        def.tpm = if tpm.trim().is_empty() {
            "none".into()
        } else {
            tpm.trim().to_string()
        };
    } else if let Some(old) = vm::get_vm(id) {
        def.secure_boot = old.secure_boot;
        def.tpm = old.tpm;
    }
    // Storage pool / SPICE (v0.13.0).
    if has("pool") && !get("pool").trim().is_empty() {
        def.pool = get("pool").trim().to_string();
    } else if let Some(old) = vm::get_vm(id) {
        def.pool = old.pool;
    }
    if has("spice_present") {
        def.spice_enabled = has("spice_enabled");
        def.spice_external = has("spice_external");
        let pw = get("spice_password");
        if !pw.trim().is_empty() {
            def.spice_password = pw.trim().to_string();
        } else if let Some(old) = vm::get_vm(id) {
            def.spice_password = old.spice_password;
        }
        if has("clear_migrated") {
            def.migrated_to.clear();
        } else if let Some(old) = vm::get_vm(id) {
            def.migrated_to = old.migrated_to;
        }
    } else if let Some(old) = vm::get_vm(id) {
        def.spice_enabled = old.spice_enabled;
        def.spice_external = old.spice_external;
        def.spice_password = old.spice_password;
        def.migrated_to = old.migrated_to;
    }
    // Per-VM firewall rules are edited on their own card
    // (POST /vm/firewall); a settings save must not wipe them.
    if let Some(old) = vm::get_vm(id) {
        def.fw_rules = old.fw_rules;
    }
    if get("wizard_preset").trim() == "fmtowns" || def.guest_os == "fmtowns" {
        def.arch = "fmtowns".into();
        def.guest_os = "fmtowns".into();
    }
    {
        let preset = get("wizard_preset");
        let preset = preset.trim();
        if retro::is_retro_arch(preset) {
            def.arch = preset.to_string();
            def.guest_os = preset.to_string();
        } else if has("wizard") && retro::is_retro_arch(&def.guest_os) {
            def.arch = def.guest_os.clone();
        }
    }

    // Legacy mirrors, then let normalize() reconcile everything.
    if let Some(d0) = def.disks.first() {
        def.disk_gib = d0.size_gib;
        def.disk_bus = d0.bus.clone();
    }
    if let Some(n0) = def.nics.first() {
        def.nic_model = n0.model.clone();
        def.forwards = n0.forwards.clone();
    }
    def.iso = def.cdroms.first().cloned().unwrap_or_default();
    def.boot = if def.boot_order.starts_with("cdrom") {
        "cdrom".into()
    } else {
        "disk".into()
    };
    def.created = 0;
    if def.arch != "x86_64" {
        // Architecture preset wins for bus/model/video/firmware;
        // user-entered sizes, media and network mode are kept.
        let (ram, cores) = (def.ram_mib, def.cores);
        let disks = def.disks.clone();
        let nics = def.nics.clone();
        let cdroms = def.cdroms.clone();
        let serials = def.serials.clone();
        let floppies = def.floppies.clone();
        let (sound, audio_backend, audio_device, boot_order, towns_rom) = (
            def.sound.clone(), def.audio_backend.clone(),
            def.audio_device.clone(), def.boot_order.clone(),
            def.towns_rom.clone(),
        );
        let (kernel, initrd, kernel_append, icount) = (
            def.kernel.clone(),
            def.initrd.clone(),
            def.kernel_append.clone(),
            def.icount.clone(),
        );
        let (retro_cart, secure_boot, tpm, fw_rules) = (
            def.retro_cart.clone(),
            def.secure_boot,
            def.tpm.clone(),
            def.fw_rules.clone(),
        );
        let arch_id = def.arch.clone();
        vm::apply_arch_preset(&mut def, &arch_id)?;
        def.ram_mib = ram;
        def.cores = cores;
        def.sockets = 1;
        def.threads = 1;
        def.vcpu = cores;
        def.disks = disks;
        def.nics = nics;
        def.cdroms = cdroms;
        def.serials = serials;
        if def.arch == "fmtowns" {
            if !floppies.is_empty() { def.floppies = floppies.clone(); }
            if sound != "none" { def.sound = sound.clone(); }
            def.audio_backend = audio_backend.clone();
            def.audio_device = audio_device.clone();
            if !boot_order.is_empty() { def.boot_order = boot_order.clone(); }
            def.towns_rom = towns_rom.clone();
            // Wizard defaults (2048MiB/16GiB) are not TOWNS-shaped.
            if def.ram_mib > 6 { def.ram_mib = 4; }
            def.cores = 1; def.vcpu = 1;
        }
        if let Some(spec) = retro::spec_for_arch(&def.arch) {
            // PC-98 / X68000 / MSX shape, like FM TOWNS above:
            // keep the operator's media/audio choices, clamp the
            // wizard-sized RAM/CPU to what the machine has.
            if !floppies.is_empty() { def.floppies = floppies; }
            if sound != "none" { def.sound = sound; }
            def.audio_backend = audio_backend;
            def.audio_device = audio_device;
            if !boot_order.is_empty() { def.boot_order = boot_order; }
            def.towns_rom = towns_rom;
            if def.ram_mib > spec.max_ram_mib { def.ram_mib = spec.ram_mib; }
            if def.ram_mib == 0 { def.ram_mib = spec.ram_mib; }
            def.cores = 1; def.vcpu = 1;
            def.guest_os = spec.arch.into();
        }
        def.retro_cart = retro_cart;
        def.secure_boot = secure_boot;
        def.tpm = tpm;
        def.fw_rules = fw_rules;
        def.kernel = kernel;
        def.initrd = initrd;
        def.kernel_append = kernel_append;
        def.icount = icount;
        let info = vm::arch_info(&def.arch).unwrap();
        for d in &mut def.disks {
            if !matches!(d.bus.as_str(), "ide" | "sata" | "scsi" | "virtio" | "none")
                || (def.arch == "sparc" && d.bus != "scsi")
                || (matches!(def.arch.as_str(), "aarch64" | "arm" | "riscv64" | "riscv32" | "loongarch64" | "xtensa" | "or1k") && d.bus == "ide")
                || (def.arch == "s390x" && matches!(d.bus.as_str(), "ide" | "sata"))
                || (def.arch == "hppa" && d.bus != "scsi")
                || (def.arch == "fmtowns" && d.bus != "scsi")
                || (retro::is_retro_arch(&def.arch) && d.bus != info.disk_bus)
                || (def.arch == "sh4" && d.bus != "ide")
                || (matches!(def.arch.as_str(), "microblaze" | "rx" | "tricore" | "avr" | "hexagon") && d.bus != "none")
                || (d.bus == "none" && !matches!(def.arch.as_str(), "microblaze" | "rx" | "tricore" | "avr" | "hexagon")) {
                d.bus = info.disk_bus.into();
            }
        }
        for n in &mut def.nics {
            let ok = match def.arch.as_str() {
                "sparc" => n.model == "lance",
                "rx" | "tricore" | "avr" | "hexagon" | "fmtowns" | "pc98" | "x68000"
                | "msx" => n.model == "none",
                "microblaze" => n.model == "onboard",
                "m68k" | "s390x" => n.model == "virtio",
                "sparc64" => matches!(n.model.as_str(), "sunhme" | "e1000" | "rtl8139" | "virtio"),
                "ppc" => matches!(n.model.as_str(), "sungem" | "e1000" | "rtl8139" | "pcnet" | "virtio"),
                _ => matches!(n.model.as_str(), "virtio" | "e1000" | "rtl8139" | "pcnet" | "ne2k_pci"),
            };
            if !ok { n.model = info.nic_model.into(); }
        }
    }
    // Secure Boot needs x86_64 + UEFI + q35 (SMM). On x86_64 we
    // fix firmware/machine up instead of dead-ending the save;
    // the form says so. Other arches get the validator's error.
    if def.secure_boot && def.arch == "x86_64" {
        def.firmware = "uefi".into();
        def.machine = "q35".into();
    }
    {
        let cfg = secboot::SecBootCfg::new(def.secure_boot, secboot::TpmKind::parse(&def.tpm)?);
        cfg.validate(&def.arch, &def.firmware, &def.machine)?;
        def.tpm = cfg.tpm.as_str().to_string();
    }
    def.normalize();
    Ok(def)
}

/// Quick-create form -> VmDef (+ template slug when cloning).
/// One screen: name + media + size preset; everything else comes
/// from the guest-OS preset (inferred from the media name unless
/// explicitly chosen).
fn quick_form_vm(
    form: &HashMap<String, String>,
    id: u32,
) -> Result<(VmDef, Option<String>), String> {
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    let media = get("quick_media");
    let (kind, media_name) = match media.split_once(':') {
        Some((k, n)) => (k.to_string(), n.to_string()),
        None => ("none".to_string(), String::new()),
    };
    let preset_choice = get("quick_preset");
    let preset = if preset_choice.is_empty() || preset_choice == "auto" {
        vm::infer_guest_preset(&media_name).unwrap_or("linux")
    } else {
        preset_choice.as_str()
    }
    .to_string();
    let mut name = get("quick_name").trim().to_string();
    if name.is_empty() {
        name = if media_name.is_empty() {
            format!("vm{id}")
        } else {
            media_name
                .rsplit_once('.')
                .map(|(a, _)| a)
                .unwrap_or(&media_name)
                .chars()
                .take(48)
                .collect()
        };
    }
    let mut def = vm::new_default(id, &name);
    if retro::is_retro_arch(&preset) {
        // Retro shape is fixed by the machine spec; the guest
        // preset (when present) only refines it.
        let _ = vm::apply_guest_preset(&mut def, &preset);
        let spec = retro::spec_for_arch(&preset).unwrap();
        def.arch = spec.arch.into();
        def.guest_os = spec.arch.into();
        def.ram_mib = spec.ram_mib;
        def.sockets = 1;
        def.cores = 1;
        def.threads = 1;
        def.vcpu = 1;
        def.balloon = false;
        if let Some(info) = vm::arch_info(spec.arch) {
            def.machine = info.machine.into();
            def.firmware = info.firmware.into();
            def.video = info.video.into();
            def.usb = info.usb.into();
            for d in &mut def.disks {
                d.bus = info.disk_bus.into();
            }
            for n in &mut def.nics {
                n.model = info.nic_model.into();
            }
        }
    } else {
        vm::apply_guest_preset(&mut def, &preset)?;
    }
    let size = get("quick_size");
    if preset == "fmtowns" || retro::is_retro_arch(&preset) {
        // TOWNS shape is fixed by the preset (4MiB/1core).
        if let Some(d0) = def.disks.first_mut() { d0.size_gib = 1; }
    } else {
        vm::apply_quick_size(&mut def, if size.is_empty() { "medium" } else { &size })?;
    }
    let mut slug = None;
    match kind.as_str() {
        "none" => {}
        "iso" => {
            if vm::media_kind(&media_name) != "iso" {
                return Err("ISOイメージを選択してください".into());
            }
            def.cdroms = vec![media_name];
            def.boot_order = "cdrom,disk,network".into();
        }
        "img" => {
            if vm::media_kind(&media_name) != "disk" {
                return Err("ディスクイメージ（.img等）を選択してください".into());
            }
            let (_fmt, virtual_bytes) = vm::media_image_info(&vm::data_dir(), &media_name)?;
            if let Some(d0) = def.disks.first_mut() {
                d0.source = media_name;
                d0.copy_source = true; // library original preserved
                d0.size_gib = (((virtual_bytes + (1 << 30) - 1) >> 30).max(1)) as u32;
            }
            def.boot_order = if preset == "fmtowns" {
                "cdrom,floppy,disk".into()
            } else {
                "disk,cdrom,network".into()
            };
        }
        "template" => {
            let cfg = vm::config_snapshot();
            let template = cfg
                .templates
                .iter()
                .find(|t| t.slug == media_name)
                .ok_or_else(|| format!("テンプレート {media_name} がありません"))?;
            if let Some(d0) = def.disks.first_mut() {
                d0.size_gib = d0.size_gib.max(template.virtual_gib.max(1));
            }
            slug = Some(media_name);
        }
        other => return Err(format!("不明なメディア種別です: {other}")),
    }
    if form.contains_key("quick_lowlatency") || form.contains_key("wizard_lowlatency") {
        vm::apply_low_latency_preset(&mut def);
    }
    def.normalize();
    Ok((def, slug))
}

/// Shared create/clone path for the wizard, quick-create and the
/// legacy detailed form. `start_after` powers the VM on right away;
/// a start failure is reported on the VM page, not hidden.
fn create_from_form(
    form: &HashMap<String, String>,
    id: u32,
    force_clone: bool,
) -> Result<String, String> {
    let (mut def, slug) = if form.contains_key("quick") {
        quick_form_vm(form, id)?
    } else {
        let def = form_vm(form, id)?;
        let slug = form
            .get("slug")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        (def, slug)
    };
    if form.contains_key("wizard_lowlatency") && !form.contains_key("quick") {
        vm::apply_low_latency_preset(&mut def);
    }
    let created = if force_clone || slug.is_some() {
        let slug = slug.ok_or("テンプレートを選択してください")?;
        vm::clone_template(&slug, def)
            .map(|v| format!("VM {} {} をテンプレートから作成しました", v.id, v.name))?
    } else {
        let vid = def.id;
        vm::create_vm(def).map(|_| format!("VM {vid} を作成しました"))?
    };
    if form.contains_key("start_after") {
        match vm::start_vm(id) {
            Ok(_) => Ok(format!("{created}（起動しました）")),
            Err(e) => Ok(format!("{created}。ただし起動に失敗しました: {e}")),
        }
    } else {
        Ok(created)
    }
}

fn handle_post(stream: &mut dyn ReadWrite, req: &Request, web: &WebState, csrf: &str) {
    vm::set_config_source("web");
    let content_type = req.headers.get("content-type").cloned().unwrap_or_default();
    let is_multipart = content_type.starts_with("multipart/form-data");
    let path = req.path.as_str();

    if is_multipart {
        // Every early rejection below responds first, then drains
        // the request body (bounded) before close, so the browser
        // receives the error instead of a dead page (RST while it
        // is still sending). See drain_body.
        let unread = req
            .content_length
            .saturating_sub(req.initial.len().min(req.content_length));
        // Origin check before reading the body (when the browser
        // sends one), then CSRF-field-first inside the parser.
        if let Some(origin) = req.headers.get("origin") {
            let host = req.headers.get("host").cloned().unwrap_or_default();
            let origin_host = origin
                .split("://")
                .nth(1)
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("");
            if origin_host != host {
                flash_redirect(stream, "/", Err("Originが一致しません".into()));
                drain_body(stream, unread);
                return;
            }
        }
        // OS update in live mode is meaningless (RAM-only /data, no
        // ESP slots to write): refuse before reading the body.
        if path == "/update/upload" && vm::live_mode() {
            flash_redirect(
                stream,
                "/host#update",
                Err("ライブモードではOSアップデートできません。先に内蔵ディスクへインストールしてから、インストール済みシステムで適用してください".into()),
            );
            drain_body(stream, unread);
            return;
        }
        let route_cap = upload_cap(path);
        // Capacity precheck BEFORE reading the body: Content-Length
        // vs free space on the data partition minus a reserve. In
        // live mode /data is tmpfs, so this is what stops a 2GiB
        // ISO from filling RAM and killing the page (v0.5.3 bug).
        let free = vm::data_free_bytes();
        let cap = effective_upload_cap(route_cap, free);
        if req.content_length as u64 > cap + 1024 * 1024 {
            let err = if (req.content_length as u64) > route_cap + 1024 * 1024 {
                format!(
                    "アップロードが大きすぎます（この操作の上限は{}です）",
                    vm::fmt_bytes(route_cap)
                )
            } else {
                upload_capacity_error(req.content_length as u64, free, cap)
            };
            flash_redirect(stream, upload_error_target(path), Err(err));
            drain_body(stream, unread);
            return;
        }
        let tmp_dir = web.data_dir.join("tmp");
        let mut reader = BodyReader::new(stream, req);
        let result = read_multipart(&mut reader, &content_type, &tmp_dir, cap, csrf);
        let mp = match result {
            Ok(mp) => mp,
            Err(e) => {
                let left = reader.remaining;
                drop(reader);
                flash_redirect(stream, upload_error_target(path), Err(e));
                drain_body(stream, left);
                return;
            }
        };
        if let Err(e) = check_csrf(&mp.fields, csrf) {
            let left = reader.remaining;
            drop(reader);
            flash_redirect(stream, upload_error_target(path), Err(e));
            drain_body(stream, left);
            return;
        }
        drop(reader);
        handle_upload(stream, req, web, mp);
        return;
    }

    let mut reader = BodyReader::new(stream, req);
    let body = match reader.read_all(1024 * 1024) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            let left = reader.remaining;
            drop(reader);
            flash_redirect(stream, "/", Err(e));
            drain_body(stream, left);
            return;
        }
    };
    drop(reader);
    let form = form_parse(&body);
    if let Err(e) = check_csrf(&form, csrf) {
        flash_redirect(stream, "/", Err(e));
        return;
    }
    let id: u32 = form.get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
    let vm_target = format!("/vm?id={id}");

    match path {
        "/logout" => {
            if let Some((token, _, _, _)) = session_of(req, web) {
                web.sessions.lock().unwrap().remove(&token);
            }
            redirect(
                stream,
                "/login",
                &[(
                    "Set-Cookie",
                    "yadoos_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
                )],
            );
        }
        "/host/ram-ack" => {
            vm::acknowledge_ram_fallback();
            flash_redirect(
                stream,
                "/",
                Ok("RAMのみ動作を確認しました（再起動でVM定義とディスクは消えます）".into()),
            );
        }
        "/vm/create" | "/vm/clone" => {
            let room: u32 = form.get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
            let _ = take_generated_vnc_pw();
            let result = create_from_form(&form, room, path == "/vm/clone");
            match result {
                Ok(msg) => match take_generated_vnc_pw() {
                    Some(pw) => vnc_password_page(
                        stream,
                        room,
                        &pw,
                        &format!("{msg}。外部VNCパスワードを自動生成しました。"),
                    ),
                    None => redirect(
                        stream,
                        &format!("/vm?id={room}&msg={}", url_encode(&msg)),
                        &[],
                    ),
                },
                Err(e) => {
                    let _ = take_generated_vnc_pw();
                    flash_redirect(
                    stream,
                    if form.contains_key("quick") {
                        "/create#quick"
                    } else if path == "/vm/clone" && !form.contains_key("wizard") {
                        "/templates"
                    } else {
                        "/create"
                    },
                    Err(e),
                    )
                }
            }
        }
        "/vm/edit" => {
            // Blank password field = keep the stored one (the
            // form never renders it back). Only a newly enabled
            // external VNC with no stored password generates.
            let mut form = form.clone();
            if form
                .get("vnc_password")
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
            {
                if let Some(old) = vm::get_vm(id) {
                    if !old.vnc_password.is_empty() {
                        form.insert("vnc_password".into(), old.vnc_password);
                    }
                }
            }
            let _ = take_generated_vnc_pw();
            let result = form_vm(&form, id)
                .and_then(|def| vm::edit_vm(def).map(|_| format!("VM {id} の設定を保存しました")));
            match result {
                Ok(msg) => match take_generated_vnc_pw() {
                    Some(pw) => vnc_password_page(
                        stream,
                        id,
                        &pw,
                        &format!("{msg}。外部VNCパスワードを自動生成しました。"),
                    ),
                    None => flash_redirect(stream, &vm_target, Ok(msg)),
                },
                Err(e) => {
                    let _ = take_generated_vnc_pw();
                    flash_redirect(stream, &vm_target, Err(e));
                }
            }
        }
        "/vm/vnc-password" => {
            // Regenerate (or set) the dedicated external-VNC
            // password; applied live via QMP when running.
            let typed = form.get("vnc_password").cloned().unwrap_or_default();
            let typed = typed.trim();
            match vm::set_vnc_password(id, if typed.is_empty() { None } else { Some(typed) }) {
                Ok(pw) => vnc_password_page(
                    stream,
                    id,
                    &pw,
                    "外部VNCパスワードを変更しました（稼働中なら即時適用、接続中のクライアントは切断されません）。",
                ),
                Err(e) => flash_redirect(stream, &vm_target, Err(e)),
            }
        }
        "/vm/action" => {
            let action = form.get("action").cloned().unwrap_or_default();
            let result = match action.as_str() {
                "start" => vm::start_vm(id),
                "shutdown" => vm::shutdown_vm(id),
                "reboot" => vm::reboot_vm(id),
                "force" => vm::force_stop_vm(id),
                "pause" => vm::pause_vm(id),
                "resume" => vm::resume_vm(id),
                "delete" => {
                    if form.get("confirm").map(|v| v.as_str()) == Some("DELETE") {
                        vm::delete_vm(id).map(|_| format!("VM {id} を削除しました"))
                    } else {
                        Err("削除するには確認欄に DELETE と入力してください".into())
                    }
                }
                _ => Err(format!("不明な操作です: {action}")),
            };
            if action == "delete" && result.is_ok() {
                flash_redirect(stream, "/", result);
            } else {
                flash_redirect(stream, &vm_target, result);
            }
        }
        "/vm/snapshot" => {
            let action = form.get("action").cloned().unwrap_or_default();
            let name = form.get("name").cloned().unwrap_or_default();
            let result = match action.as_str() {
                "create" => vm::create_snapshot(id, name.trim()),
                "rollback" => vm::rollback_snapshot(id, name.trim()),
                "delete" => vm::delete_snapshot(id, name.trim()),
                _ => Err(format!("不明な操作です: {action}")),
            };
            flash_redirect(stream, &vm_target, result);
        }
        "/vm/key" => {
            let key = form.get("key").cloned().unwrap_or_default();
            flash_redirect(stream, &vm_target, vm::send_key(id, &key));
        }
        "/vm/text" => {
            let text = form.get("text").cloned().unwrap_or_default();
            flash_redirect(stream, &vm_target, vm::send_text(id, &text));
        }
        "/template/delete" => {
            let slug = form.get("slug").cloned().unwrap_or_default();
            flash_redirect(stream, "/templates", vm::delete_template(&slug));
        }
        "/floppy/delete" => {
            let name = form.get("name").cloned().unwrap_or_default();
            flash_redirect(stream, "/media", vm::delete_floppy(&name));
        }
        "/floppy/create" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let size: u32 = form
                .get("size_kib")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1440);
            flash_redirect(stream, "/media", vm::create_blank_floppy(name.trim(), size));
        }
        "/vm/floppy" => {
            let unit: usize = form.get("unit").and_then(|v| v.parse().ok()).unwrap_or(0);
            let image = form.get("image").cloned().unwrap_or_default();
            flash_redirect(
                stream,
                &vm_target,
                vm::change_floppy(id, unit, image.trim()),
            );
        }
        "/iso/delete" | "/media/delete" => {
            let name = form.get("name").cloned().unwrap_or_default();
            flash_redirect(stream, "/media", vm::delete_media(&name));
        }
        "/vm/preset-lowlatency" => {
            let result = (|| -> Result<String, String> {
                let mut def = vm::get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
                vm::apply_low_latency_preset(&mut def);
                vm::edit_vm(def)?;
                Ok("TokiOS向け低遅延プリセットを適用しました（USBパススルーは設定で追加してください）".into())
            })();
            flash_redirect(stream, &vm_target, result);
        }
        "/host/settings" => {
            let result = (|| -> Result<String, String> {
                // Clone-modify so fields this form does not carry
                // (bridges, NIC roles, notify/ext_backup/history/
                // setup_ack) survive the save.
                let mut s = settings::get();
                s.hostname = form
                    .get("hostname")
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                s.web_port = form
                    .get("web_port")
                    .and_then(|v| v.parse().ok())
                    .ok_or("HTTPポートが不正です")?;
                s.https_port = form
                    .get("https_port")
                    .and_then(|v| v.parse().ok())
                    .ok_or("HTTPSポートが不正です")?;
                s.governor = form
                    .get("governor")
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if let Some(v) = form.get("backup_keep").and_then(|v| v.parse().ok()) {
                    s.backup_keep = v;
                }
                s.backup_schedule = form
                    .get("backup_schedule")
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if let Some(v) = form.get("alert_disk_pct").and_then(|v| v.parse().ok()) {
                    s.alert_disk_pct = v;
                }
                if let Some(v) = form.get("alert_temp_c").and_then(|v| v.parse().ok()) {
                    s.alert_temp_c = v;
                }
                settings::update(s.clone())?;
                crate::sys::set_hostname(&s.hostname);
                let mut msg = "ホスト設定を保存しました（ポート変更は再起動後に有効）".to_string();
                if !s.governor.is_empty() {
                    match vm::set_cpu_governor(&s.governor) {
                        Ok(m) => msg.push_str(&format!("。{m}")),
                        Err(e) => msg.push_str(&format!("。{e}")),
                    }
                }
                Ok(msg)
            })();
            flash_redirect(stream, "/host", result);
        }
        "/host/bridge" => {
            let f = |k: &str| form.get(k).cloned().unwrap_or_default().trim().to_string();
            let def = crate::settings::BridgeDef {
                name: f("name"),
                uplink: f("uplink"),
                ip_mode: f("ip_mode"),
                ip: f("ip"),
                mask: f("mask"),
                gateway: f("gateway"),
                dns: f("dns"),
                dhcp_server: form.contains_key("dhcp_server"),
            };
            let result = crate::hostdev::validate_bridge_change(&def).map(|()| {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(600));
                    match crate::hostdev::apply_bridge_change(def) {
                        Ok(msg) => crate::state::log_line(format!("[net] {msg}")),
                        Err(e) => crate::state::log_line(format!("[net] ブリッジ変更失敗: {e}")),
                    }
                });
                "ネットワーク変更を適用しています。数秒後に再読み込みし、60秒以内に確定してください"
                    .to_string()
            });
            flash_redirect(stream, "/host#bridges", result);
        }
        "/host/bridge/delete" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let name = name.trim().to_string();
            let result = crate::hostdev::validate_bridge_delete(&name).map(|()| {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(600));
                    match crate::hostdev::delete_bridge_change(&name) {
                        Ok(msg) => crate::state::log_line(format!("[net] {msg}")),
                        Err(e) => crate::state::log_line(format!("[net] ブリッジ削除失敗: {e}")),
                    }
                });
                "ブリッジ削除を適用しています。数秒後に再読み込みし、60秒以内に確定してください"
                    .to_string()
            });
            flash_redirect(stream, "/host#bridges", result);
        }
        "/host/bridge/confirm" => {
            flash_redirect(stream, "/host#bridges", crate::hostdev::confirm_pending());
        }
        "/host/bridge/revert" => {
            flash_redirect(stream, "/host#bridges", crate::hostdev::revert_pending());
        }
        "/host/nic-roles" => {
            // Form fields role_<mac with dashes> per present NIC.
            let mut roles: Vec<crate::settings::NicRoleDef> = Vec::new();
            for i in crate::hostdev::list_ifaces().iter().filter(|i| !i.is_bridge) {
                let key = format!("role_{}", i.mac.replace(':', "-"));
                if let Some(role) = form.get(&key) {
                    let role = role.trim().to_string();
                    if role != "both" {
                        roles.push(crate::settings::NicRoleDef {
                            mac: i.mac.clone(),
                            role,
                        });
                    }
                }
            }
            // Keep roles for NICs not currently present (USB
            // unplugged): they reapply when the NIC returns.
            let present: Vec<String> = crate::hostdev::list_ifaces()
                .iter()
                .map(|i| i.mac.clone())
                .collect();
            for r in crate::settings::get().nic_roles {
                if !present.iter().any(|m| m.eq_ignore_ascii_case(&r.mac))
                    && !roles.iter().any(|x| x.mac.eq_ignore_ascii_case(&r.mac))
                {
                    roles.push(r);
                }
            }
            let result = crate::hostdev::validate_roles(
                &roles,
                &crate::hostdev::list_ifaces(),
            )
            .map(|()| {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(600));
                    match crate::hostdev::apply_roles_change(roles) {
                        Ok(msg) => crate::state::log_line(format!("[net] {msg}")),
                        Err(e) => crate::state::log_line(format!("[net] NIC役割変更失敗: {e}")),
                    }
                });
                "NIC役割を適用しています。数秒後に再読み込みし、60秒以内に確定してください"
                    .to_string()
            });
            flash_redirect(stream, "/host#bridges", result);
        }
        "/host/pin" => {
            let _p = regenerate_pin();
            // Never put the PIN in a URL: it is on the console
            // GUI. Sessions were cleared, so this redirect lands
            // on the login page.
            flash_redirect(
                stream,
                "/host",
                Ok("PINを再生成しました（本体画面に表示されます。再ログインが必要です）".into()),
            );
        }
        "/host/cert" => {
            let result = crate::tls::regenerate()
                .map(|info| format!("証明書を再生成しました。指紋: {}", info.fingerprint));
            flash_redirect(stream, "/host", result);
        }
        "/host/power" => {
            let action = form.get("action").cloned().unwrap_or_default();
            if form.get("confirm").map(|v| v.as_str()) != Some("POWER") {
                flash_redirect(
                    stream,
                    "/host",
                    Err("電源操作には確認欄に POWER と入力してください".into()),
                );
                return;
            }
            let reboot = action == "reboot";
            // Single-flight: claim maintenance before responding
            // so a second power/installer/update cannot race.
            let guard = match vm::claim_maintenance("power") {
                Ok(g) => g,
                Err(e) => {
                    flash_redirect(stream, "/host", Err(e));
                    return;
                }
            };
            respond_html(
                stream,
                "200 OK",
                &page_at(
                    "電源操作中",
                    "host",
                    "<p>仮想マシンを停止してからホストを再起動/シャットダウンします。しばらくお待ちください。</p>",
                ),
            );
            std::thread::spawn(move || {
                let _guard = guard;
                power_action(reboot);
            });
        }
        "/update/rollback" => {
            let result =
                vm::claim_maintenance("update-rollback").and_then(|_g| crate::update::rollback());
            flash_redirect(stream, "/host", result);
        }
        "/installer/start" => {
            let disk = form.get("disk").cloned().unwrap_or_default();
            let migrate = form.contains_key("migrate");
            let result = if form.get("confirm").map(|v| v.as_str()) != Some("INSTALL")
                || !form.contains_key("ack")
            {
                Err("インストールには確認チェックと INSTALL の入力が必要です".into())
            } else if vm::statuses().iter().any(|s| s.running) {
                Err("稼働中のVMがあるためインストールできません".into())
            } else {
                crate::installer::start(&disk, migrate)
                    .map(|_| format!("/dev/{disk} へのインストールを開始しました"))
            };
            flash_redirect(stream, "/host", result);
        }
        "/backup/create" => {
            let target = form.get("target").cloned().unwrap_or_default();
            let result = match target.as_str() {
                "all" => crate::backup::backup_all("web"),
                "config" => crate::backup::backup_config("web"),
                other => match other.parse::<u32>() {
                    Ok(vid) => crate::backup::backup_vm(vid, "web"),
                    Err(_) => Err("バックアップ対象が不正です".into()),
                },
            };
            flash_redirect(stream, "/backup", result);
        }
        "/backup/delete" => {
            let name = form.get("name").cloned().unwrap_or_default();
            flash_redirect(stream, "/backup", crate::backup::delete_backup(name.trim()));
        }
        "/backup/restore" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let target: Option<u32> = form
                .get("target")
                .and_then(|v| v.trim().parse().ok());
            let result = if form.get("confirm").map(|v| v.as_str()) != Some("RESTORE") {
                Err("復元するには確認欄に RESTORE と入力してください".into())
            } else {
                crate::backup::restore_backup(name.trim(), target)
            };
            flash_redirect(stream, "/backup", result);
        }
        "/history/restore" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let result = if form.get("confirm").map(|v| v.as_str()) != Some("RESTORE") {
                Err("復元するには確認欄に RESTORE と入力してください".into())
            } else {
                crate::ops::restore_history(name.trim())
            };
            flash_redirect(stream, "/history", result);
        }
        "/accounts/create" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let password = form.get("password").cloned().unwrap_or_default();
            let role = crate::accounts::Role::parse(
                form.get("role").map(|v| v.as_str()).unwrap_or("viewer"),
            )
            .unwrap_or(crate::accounts::Role::Viewer);
            let result = crate::accounts::create(name.trim(), &password, role)
                .map(|_| format!("アカウント {} を作成しました", name.trim()));
            flash_redirect(stream, "/accounts", result);
        }
        "/accounts/delete" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let result = crate::accounts::delete(name.trim())
                .map(|_| format!("アカウント {} を削除しました", name.trim()));
            flash_redirect(stream, "/accounts", result);
        }
        "/accounts/toggle" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let enabled = form.get("enabled").map(|v| v == "1").unwrap_or(false);
            let result = crate::accounts::set_enabled(name.trim(), enabled)
                .map(|_| format!("アカウント {} を更新しました", name.trim()));
            flash_redirect(stream, "/accounts", result);
        }
        "/accounts/role" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let role = crate::accounts::Role::parse(
                form.get("role").map(|v| v.as_str()).unwrap_or("viewer"),
            )
            .unwrap_or(crate::accounts::Role::Viewer);
            let result = crate::accounts::set_role(name.trim(), role)
                .map(|_| format!("アカウント {} のロールを変更しました", name.trim()));
            flash_redirect(stream, "/accounts", result);
        }
        "/accounts/password" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let password = form.get("password").cloned().unwrap_or_default();
            let result = crate::accounts::set_password(name.trim(), &password)
                .map(|_| format!("アカウント {} のパスワードを変更しました", name.trim()));
            flash_redirect(stream, "/accounts", result);
        }
        "/accounts/vnc-password" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let typed = form.get("vnc_password").cloned().unwrap_or_default();
            let pw = if typed.trim().is_empty() {
                crate::vm::generate_vnc_password()
            } else {
                typed.trim().to_string()
            };
            match crate::accounts::set_vnc_password(name.trim(), &pw) {
                Ok(()) => {
                    let body = format!(
                        "<div class=\"card\"><h2>VNCパスワード</h2><p>アカウント {} のVNC専用パスワード:</p><p style=\"font-size:28px;letter-spacing:2px\"><code>{}</code></p><p class=\"meta\">この画面でのみ表示されます。VNC認証はDESで8文字までしか効かないため、LAN内でのみ使い、インターネットへポート転送しないでください。</p><p><a class=\"btn\" href=\"/accounts\">アカウント画面へ戻る</a></p></div>",
                        esc(name.trim()),
                        esc(&pw)
                    );
                    respond_html(stream, "200 OK", &page_at("VNCパスワード", "accounts", &body));
                }
                Err(e) => flash_redirect(stream, "/accounts", Err(e)),
            }
        }
        "/tokens/create" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let scope = form.get("scope").cloned().unwrap_or_default();
            match crate::ops::create_token(name.trim(), scope.trim()) {
                Ok((_tid, secret)) => {
                    respond_html(stream, "200 OK", &tokens_page(req, csrf, Some(&secret)))
                }
                Err(e) => flash_redirect(stream, "/tokens", Err(e)),
            }
        }
        "/tokens/revoke" => {
            let tid = form.get("token_id").cloned().unwrap_or_default();
            flash_redirect(stream, "/tokens", crate::ops::revoke_token(tid.trim()));
        }
        "/vm/cd" => {
            let unit: usize = form.get("unit").and_then(|v| v.parse().ok()).unwrap_or(0);
            let image = form.get("image").cloned().unwrap_or_default();
            flash_redirect(stream, &vm_target, vm::change_cd(id, unit, image.trim()));
        }
        "/vm/disk-grow" => {
            let index: usize = form.get("index").and_then(|v| v.parse().ok()).unwrap_or(0);
            let new_gib: u32 = form
                .get("new_gib")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            flash_redirect(stream, &vm_target, vm::grow_disk(id, index, new_gib));
        }
        // ---- v0.12.0 operations (setup/diag/notify/history/
        // external backup/VM firewall/secure boot) ----
        "/host/setup-ack" => {
            let ack = form.get("ack_tcg").map(|v| v == "1").unwrap_or(false);
            let result = update_settings(|s| s.setup_ack_kvm_tcg = ack).map(|_| {
                if ack {
                    "TCG運用を確認済みにしました（セットアップ進捗に反映されます）".to_string()
                } else {
                    "TCG運用の確認を取り消しました".to_string()
                }
            });
            flash_redirect(stream, "/host#setup", result);
        }
        "/host/diag" => {
            // Admin-only (role_gate: /host/*). Runs on a worker
            // thread; the host page shows progress + download.
            let options = ops2::DiagOptions {
                mask_ip_mac: form.contains_key("mask_ip_mac"),
                log_lines: form
                    .get("log_lines")
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(5000),
            };
            let result = start_job(&DIAG_JOB, "診断バンドル生成", move || {
                let path = ops2::save_diag_bundle(&options)?;
                Ok(path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default())
            });
            flash_redirect(stream, "/host#diag", result);
        }
        "/host/notify" => {
            let result = parse_notify_form(&form).and_then(|cfg| {
                let summary = cfg.summary();
                update_settings(|s| s.notify = cfg)?;
                Ok(format!("通知設定を保存しました（{summary}）"))
            });
            flash_redirect(stream, "/host#notify", result);
        }
        "/host/notify/test" => {
            // Save the form first (blank secrets keep the stored
            // ones), then test-send on a worker thread so a slow
            // SMTP/webhook endpoint cannot stall the page.
            let result = parse_notify_form(&form).and_then(|cfg| {
                update_settings(|s| s.notify = cfg.clone())?;
                start_job(&NOTIFY_JOB, "通知テスト送信", move || {
                    let results = ops2::notify_test(&cfg)?;
                    let lines: Vec<String> = results
                        .iter()
                        .map(|r| {
                            format!(
                                "{}: {}（{}）",
                                r.channel,
                                if r.ok { "送信成功" } else { "送信失敗" },
                                r.detail
                            )
                        })
                        .collect();
                    if results.iter().all(|r| r.ok) {
                        Ok(lines.join("\n"))
                    } else {
                        Err(lines.join("\n"))
                    }
                })
            });
            flash_redirect(stream, "/host#notify", result);
        }
        "/host/history-settings" => {
            let result = parse_history_form(&form).and_then(|cfg| {
                let msg = format!(
                    "履歴設定を保存しました（{}、記録間隔{}秒、保持{}日）",
                    if cfg.enabled { "有効" } else { "無効" },
                    cfg.interval_secs,
                    cfg.keep_days
                );
                update_settings(|s| s.history = cfg)?;
                Ok(msg)
            });
            flash_redirect(stream, "/metrics-history", result);
        }
        "/backup/external/settings" => {
            let result = parse_ext_backup_form(&form).and_then(|cfg| {
                update_settings(|s| s.ext_backup = cfg)?;
                Ok("外部バックアップ設定を保存しました".to_string())
            });
            flash_redirect(stream, "/backup#external", result);
        }
        "/backup/external" => {
            // Save the form, then copy on a worker thread (a USB
            // copy of several archives takes a while); the backup
            // page shows the running state and the final report.
            let result = parse_ext_backup_form(&form).and_then(|cfg| {
                update_settings(|s| s.ext_backup = cfg.clone())?;
                start_job(&EXT_BACKUP_JOB, "外部バックアップ", move || {
                    let mut run_cfg = cfg.clone();
                    // A manual run is an explicit request even when
                    // automatic external backup is disabled.
                    run_cfg.enabled = true;
                    let report = ops2::run_ext_backup(&run_cfg, None)?;
                    let mut lines = vec![report.summary()];
                    for name in &report.copied {
                        lines.push(format!("コピー: {name}"));
                    }
                    for name in &report.skipped {
                        lines.push(format!("検証済みスキップ: {name}"));
                    }
                    for name in &report.pruned {
                        lines.push(format!("世代整理で削除: {name}"));
                    }
                    for e in &report.errors {
                        lines.push(format!("エラー: {e}"));
                    }
                    if report.is_ok() {
                        Ok(lines.join("\n"))
                    } else {
                        Err(lines.join("\n"))
                    }
                })
            });
            flash_redirect(stream, "/backup#external", result);
        }
        "/vm/firewall" => {
            let result = (|| -> Result<String, String> {
                let rules = parse_fw_form(&form)?;
                let def = vm::get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
                let warnings = ops2::fw_warnings(&def, &rules);
                let count = rules.len();
                vm::save_config_mutated(|cfg| {
                    let vm_def = cfg
                        .vms
                        .iter_mut()
                        .find(|v| v.id == id)
                        .ok_or_else(|| format!("VM {id}がありません"))?;
                    vm_def.fw_rules = rules.clone();
                    Ok(())
                })?;
                // Apply the whole ruleset (all VMs) right away;
                // works while the VM runs (nftables, no restart).
                let by_vm: HashMap<u32, Vec<ops2::VmFwRule>> = vm::config_snapshot()
                    .vms
                    .into_iter()
                    .map(|v| (v.id, v.fw_rules))
                    .collect();
                let applied = match ops2::apply_vm_firewall(&by_vm) {
                    Ok(m) => m,
                    Err(e) => format!("適用に失敗しました: {e}（設定は保存済みです）"),
                };
                let mut msg = format!(
                    "VM {id} のファイアウォールルール{count}件を保存しました。{applied}"
                );
                for w in &warnings {
                    msg.push_str(&format!(" 警告: {w}"));
                }
                Ok(msg)
            })();
            flash_redirect(stream, &format!("{vm_target}#firewall"), result);
        }
        "/vm/secboot-reset" => {
            let action = form.get("action").cloned().unwrap_or_default();
            let result = (|| -> Result<String, String> {
                if form.get("confirm").map(|v| v.as_str()) != Some("RESET") {
                    return Err("リセットするには確認欄に RESET と入力してください".into());
                }
                if vm::is_running(id) {
                    return Err("稼働中のVMではリセットできません（先に停止してください）".into());
                }
                let def = vm::get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
                let dir = vm::vm_dir(&vm::data_dir(), id);
                match action.as_str() {
                    "nvram" => {
                        let nvram = dir.join("nvram.fd");
                        if !nvram.exists() {
                            return Err(
                                "NVRAM（nvram.fd）がまだありません（次回UEFI起動時に作成されます）"
                                    .into(),
                            );
                        }
                        std::fs::rename(&nvram, dir.join("nvram.fd.bak"))
                            .map_err(|e| format!("NVRAM退避失敗: {e}"))?;
                        let _ = std::fs::remove_file(dir.join("nvram.code"));
                        crate::sys::sync_disks();
                        state::log_line(format!(
                            "[secboot] VM {id} NVRAMをリセットしました（旧: nvram.fd.bak）"
                        ));
                        Ok(format!(
                            "VM {id} のNVRAMをリセットしました（旧ファイルは nvram.fd.bak）。次回起動時に{}作り直されます（ブートエントリと登録キーは初期化されます）",
                            if def.secure_boot {
                                "Microsoftキー登録済みで"
                            } else {
                                ""
                            }
                        ))
                    }
                    "tpm" => {
                        let removed = secboot::reset_tpm_state(&dir)?;
                        crate::sys::sync_disks();
                        state::log_line(format!(
                            "[secboot] VM {id} TPM状態をリセットしました（削除: {removed}）"
                        ));
                        Ok(if removed {
                            format!(
                                "VM {id} のTPM状態を削除しました。次回起動時に新しいTPMになります（BitLocker等は回復キーが必要になる場合があります）"
                            )
                        } else {
                            format!("VM {id} のTPM状態はまだありませんでした")
                        })
                    }
                    other => Err(format!("不明な操作です: {other}")),
                }
            })();
            flash_redirect(stream, &format!("{vm_target}#secboot"), result);
        }
        "/pools/create" => {
            let result = (|| -> Result<String, String> {
                let pool_id = form.get("pool_id").cloned().unwrap_or_default();
                let members: Vec<String> = crate::pool::candidate_disks()
                    .into_iter()
                    .filter(|d| form.contains_key(&format!("member_{}", d.name)))
                    .map(|d| d.name)
                    .collect();
                if members.is_empty() {
                    return Err("初期化するディスクを選んでください".into());
                }
                let def = crate::pool::PoolDef {
                    id: pool_id.trim().to_string(),
                    name: form.get("pool_name").cloned().unwrap_or_default().trim().to_string(),
                    kind: form.get("pool_kind").cloned().unwrap_or_else(|| "single".into()),
                    members,
                    created: crate::state::unix_now(),
                };
                if crate::settings::get().pools.iter().any(|p| p.id == def.id) {
                    return Err(format!("プール {} は既にあります", def.id));
                }
                let confirm = form.get("confirm").cloned().unwrap_or_default();
                match crate::pool::create_pool(&vm::data_dir(), &def, confirm.trim()) {
                    Ok(msg) => {
                        let def2 = def.clone();
                        update_settings(|s| s.pools.push(def2))?;
                        Ok(format!("プール「{}」を作成しました。{msg}", def.name))
                    }
                    Err(e) if e.contains("フォーマット済み") => {
                        // Formatted but mount failed: persist the
                        // definition so it can be retried.
                        let def2 = def.clone();
                        update_settings(|s| s.pools.push(def2))?;
                        Err(format!("{e}（プール定義は保存しました）"))
                    }
                    Err(e) => Err(e),
                }
            })();
            flash_redirect(stream, "/pools", result);
        }
        "/pools/add" => {
            let result = (|| -> Result<String, String> {
                let pool_id = form.get("pool_id").cloned().unwrap_or_default();
                let disks: Vec<String> = crate::pool::candidate_disks()
                    .into_iter()
                    .filter(|d| form.contains_key(&format!("member_{}", d.name)))
                    .map(|d| d.name)
                    .collect();
                if disks.len() != 1 {
                    return Err("追加するディスクを1台選んでください".into());
                }
                let mut def = crate::settings::get()
                    .pools
                    .into_iter()
                    .find(|p| p.id == pool_id)
                    .ok_or_else(|| format!("プール {pool_id} がありません"))?;
                let confirm = form.get("confirm").cloned().unwrap_or_default();
                let msg = crate::pool::add_device(
                    &vm::data_dir(),
                    &mut def,
                    &disks[0],
                    confirm.trim(),
                )?;
                let def2 = def.clone();
                update_settings(|s| {
                    if let Some(slot) = s.pools.iter_mut().find(|p| p.id == def2.id) {
                        *slot = def2;
                    }
                })?;
                Ok(msg)
            })();
            flash_redirect(stream, "/pools", result);
        }
        "/peers/add" => {
            let result = (|| -> Result<String, String> {
                let peer = crate::migrate::PeerDef {
                    id: form.get("peer_id").cloned().unwrap_or_default().trim().to_string(),
                    name: form.get("peer_name").cloned().unwrap_or_default().trim().to_string(),
                    address: form.get("peer_address").cloned().unwrap_or_default().trim().to_string(),
                    token: form.get("peer_token").cloned().unwrap_or_default().trim().to_string(),
                    created: crate::state::unix_now(),
                };
                crate::migrate::validate_peer(&peer)?;
                if crate::settings::get().peers.iter().any(|p| p.id == peer.id) {
                    return Err(format!("ピア {} は既に登録されています", peer.id));
                }
                let name = peer.name.clone();
                update_settings(|s| s.peers.push(peer))?;
                Ok(format!("ピア「{name}」を登録しました"))
            })();
            flash_redirect(stream, "/peers", result);
        }
        "/peers/delete" => {
            let peer_id = form.get("peer_id").cloned().unwrap_or_default();
            let result = update_settings(|s| {
                s.peers.retain(|p| p.id != peer_id);
                s.replicas.retain(|r| r.peer_id != peer_id);
            })
            .map(|_| format!("ピア {peer_id} を削除しました"));
            flash_redirect(stream, "/peers", result);
        }
        "/peers/check" => {
            let peer_id = form.get("peer_id").cloned().unwrap_or_default();
            let result = (|| -> Result<String, String> {
                let peer = crate::migrate::find_peer(&peer_id)
                    .ok_or_else(|| format!("ピア {peer_id} がありません"))?;
                let st = crate::migrate::peer_status(&peer)?;
                Ok(format!(
                    "ピア「{}」接続OK: YadoOS v{}、空き{}、VM{}台",
                    peer.name,
                    st.version,
                    vm::fmt_bytes(st.data_free_bytes),
                    st.vms.len()
                ))
            })();
            flash_redirect(stream, "/peers", result);
        }
        "/migrate/start" => {
            let peer_id = form.get("peer_id").cloned().unwrap_or_default();
            let result = crate::migrate::start_migration(id, &peer_id);
            flash_redirect(stream, "/peers", result);
        }
        "/migrate/cancel" => {
            let result = crate::migrate::cancel_migration();
            flash_redirect(stream, "/peers", result);
        }
        "/replica/now" => {
            let peer_id = form.get("peer_id").cloned().unwrap_or_default();
            let result = (|| -> Result<String, String> {
                if crate::migrate::find_peer(&peer_id).is_none() {
                    return Err(format!("ピア {peer_id} がありません"));
                }
                std::thread::spawn(move || {
                    match crate::migrate::replicate_now(id, &peer_id) {
                        Ok(msg) => state::log_line(format!("[replica] {msg}")),
                        Err(e) => state::log_line(format!("[replica] VM {id} 複製失敗: {e}")),
                    }
                });
                Ok(format!("VM {id} の複製を開始しました（完了はログとピア画面で確認してください）"))
            })();
            flash_redirect(stream, "/peers", result);
        }
        "/replica/add" => {
            let result = (|| -> Result<String, String> {
                let peer_id = form.get("peer_id").cloned().unwrap_or_default().trim().to_string();
                if crate::migrate::find_peer(&peer_id).is_none() {
                    return Err(format!("ピア {peer_id} がありません"));
                }
                if vm::get_vm(id).is_none() {
                    return Err(format!("VM {id} がありません"));
                }
                let interval: u32 = form
                    .get("interval_hours")
                    .and_then(|v| v.parse().ok())
                    .filter(|v| (1..=8760).contains(v))
                    .ok_or("間隔は1〜8760時間で指定してください")?;
                update_settings(|s| {
                    s.replicas
                        .retain(|r| !(r.vm_id == id && r.peer_id == peer_id));
                    s.replicas.push(crate::migrate::ReplicaDef {
                        vm_id: id,
                        peer_id: peer_id.clone(),
                        interval_hours: interval,
                        last_ok: 0,
                        last_error: String::new(),
                    });
                })?;
                Ok(format!("VM {id} → {peer_id} の定期複製（{interval}時間ごと）を追加しました"))
            })();
            flash_redirect(stream, "/peers", result);
        }
        "/replica/delete" => {
            let peer_id = form.get("peer_id").cloned().unwrap_or_default();
            let result = update_settings(|s| {
                s.replicas
                    .retain(|r| !(r.vm_id == id && r.peer_id == peer_id));
            })
            .map(|_| "定期複製を削除しました".to_string());
            flash_redirect(stream, "/peers", result);
        }
        "/media/virtio-win" => {
            std::thread::spawn(|| match crate::ops::download_virtio_win() {
                Ok(msg) => state::log_line(format!("[media] {msg}")),
                Err(e) => state::log_line(format!("[media] virtio-win取得失敗: {e}")),
            });
            flash_redirect(
                stream,
                "/media",
                Ok("virtio-win.iso のダウンロードを開始しました（約700MB。完了はログとイメージ一覧で確認してください）".into()),
            );
        }
        _ => respond_html(
            stream,
            "404 Not Found",
            &page_at("見つかりません", "", "<p>ページがありません。</p>"),
        ),
    }
}

fn power_action(reboot: bool) {
    state::log_line(format!(
        "[web] host {} requested; stopping VMs first",
        if reboot { "reboot" } else { "shutdown" }
    ));
    vm::stop_all(20);
    crate::sys::sync_disks();
    std::thread::sleep(Duration::from_millis(500));
    if reboot {
        let e = crate::sys::reboot();
        eprintln!("[web] reboot failed: {e}");
    } else {
        let e = crate::sys::poweroff();
        eprintln!("[web] poweroff failed: {e}");
    }
}

fn handle_upload(stream: &mut dyn ReadWrite, req: &Request, web: &WebState, mp: MultipartResult) {
    vm::set_config_source("web");
    let path = req.path.as_str();
    let Some((_field, filename, tmp_guard, _size)) = &mp.file else {
        flash_redirect(stream, "/", Err("ファイルが選択されていません".into()));
        return;
    };
    let filename = filename.clone();
    let tmp_path = tmp_guard.0.clone();
    let cleanup = |tmp: &Path| {
        let _ = std::fs::remove_file(tmp);
    };
    match path {
        "/iso/upload" | "/media/upload" => {
            let result = (|| -> Result<String, String> {
                if !vm::valid_media_filename(&filename) {
                    return Err(format!(
                        "ファイル名が不正です: {filename}（: ; , は使えません）"
                    ));
                }
                let kind = vm::media_kind(&filename);
                if !matches!(kind, "iso" | "disk" | "kernel" | "rom" | "cart") {
                    return Err(format!(
                        "対応していない拡張子です: {filename}（.iso/.cue/.chd/.img/.qcow2/.vmdk/.raw/.hd/.hdi、レトロ機ROMは.zip、MSXカートリッジは.rom/.mx1、カーネル直接起動用は拡張子なしELF/.elf/.fs/.gz等。フロッピーは下のフロッピー欄へ）"
                    ));
                }
                if vm::media_path(&web.data_dir, &filename).is_some() {
                    return Err(format!("イメージ {filename} は既にあります"));
                }
                // 0-byte / format-mismatch / backing-file /
                // corrupt-qcow2 images are refused at the door.
                vm::validate_uploaded_image(&tmp_path, &filename)?;
                let dest = web
                    .data_dir
                    .join(vm::media_subdir(&filename))
                    .join(&filename);
                std::fs::rename(&tmp_path, &dest)
                    .or_else(|_| std::fs::copy(&tmp_path, &dest).map(|_| ()))
                    .map_err(|e| format!("イメージ保存失敗: {e}"))?;
                crate::sys::sync_disks();
                Ok(format!(
                    "イメージ {filename} をアップロードしました（{}）",
                    match kind {
                        "iso" => "CD/DVDへ装着できます",
                        "rom" => "レトロ機VM設定の「ROM」で選べます",
                        "cart" => "MSX VM設定の「カートリッジ」で選べます",
                        "kernel" => "VM詳細設定の「カーネル直接起動」で指定できます",
                        _ => "「VMを作成」やVM設定のハードディスク接続で使えます",
                    }
                ))
            })();
            cleanup(&tmp_path);
            flash_redirect(stream, "/media", result);
        }
        "/floppy/upload" => {
            let result = (|| -> Result<String, String> {
                if !vm::valid_floppy_filename(&filename) {
                    return Err(format!(
                        "ファイル名が不正です: {filename}（空白・|・;・, は不可、.img/.ima/.vfd/.d88等）"
                    ));
                }
                let size = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
                if !vm::valid_floppy_image(&filename, size) {
                    return Err(format!(
                        "フロッピーイメージのサイズが標準ジオメトリではありません（{size}バイト。720K/1.2M/1232K/1.44M/2.88M、.d88等は8MiBまで）"
                    ));
                }
                let dest = web.data_dir.join("floppy").join(&filename);
                if dest.exists() {
                    return Err(format!("フロッピーイメージ {filename} は既にあります"));
                }
                std::fs::rename(&tmp_path, &dest)
                    .or_else(|_| std::fs::copy(&tmp_path, &dest).map(|_| ()))
                    .map_err(|e| format!("フロッピーイメージ保存失敗: {e}"))?;
                crate::sys::sync_disks();
                Ok(format!(
                    "フロッピーイメージ {filename} をアップロードしました"
                ))
            })();
            cleanup(&tmp_path);
            flash_redirect(stream, "/media", result);
        }
        "/template/upload" => {
            let slug = mp.fields.get("slug").cloned().unwrap_or_default();
            let name = mp.fields.get("name").cloned().unwrap_or_default();
            let result = vm::import_template(slug.trim(), name.trim(), &tmp_path)
                .map(|t| format!("テンプレート {}（{}）を取り込みました", t.name, t.slug));
            cleanup(&tmp_path);
            flash_redirect(stream, "/templates", result);
        }
        "/update/upload" => {
            let force = mp.fields.contains_key("force");
            let result = (|| -> Result<String, String> {
                let _maintenance = vm::claim_maintenance("update")?;
                if vm::statuses().iter().any(|s| s.running) {
                    return Err(
                        "稼働中のVMがあるため更新を適用できません（全て停止してください）".into(),
                    );
                }
                let bytes = std::fs::read(&tmp_path)
                    .map_err(|e| format!("更新パッケージ読み取り失敗: {e}"))?;
                let pkg = crate::update::parse_package(&bytes, force)?;
                crate::update::apply_package(&pkg)
            })();
            cleanup(&tmp_path);
            flash_redirect(stream, "/host", result);
        }
        "/backup/upload" => {
            let result = (|| -> Result<String, String> {
                if !crate::backup::valid_backup_name(&filename) {
                    return Err(format!(
                        "バックアップファイル名が不正です: {filename}（vm<ID>-….yadobak.tar / config-….yadobak.tar 形式のままにしてください）"
                    ));
                }
                let dest = web.data_dir.join("backups").join(&filename);
                if dest.exists() {
                    return Err(format!("バックアップ {filename} は既にあります"));
                }
                std::fs::rename(&tmp_path, &dest)
                    .or_else(|_| std::fs::copy(&tmp_path, &dest).map(|_| ()))
                    .map_err(|e| format!("バックアップ保存失敗: {e}"))?;
                crate::sys::sync_disks();
                Ok(format!(
                    "バックアップ {filename} をアップロードしました（一覧の「復元」から復元できます）"
                ))
            })();
            cleanup(&tmp_path);
            flash_redirect(stream, "/backup", result);
        }
        "/config/import" => {
            let result = (|| -> Result<String, String> {
                let text = std::fs::read_to_string(&tmp_path)
                    .map_err(|e| format!("設定ファイル読み取り失敗: {e}"))?;
                vm::import_config(&text)
            })();
            cleanup(&tmp_path);
            flash_redirect(stream, "/host", result);
        }
        _ => {
            cleanup(&tmp_path);
            respond_html(
                stream,
                "404 Not Found",
                &page_at("見つかりません", "", "<p>ページがありません。</p>"),
            );
        }
    }
}

// ------------------------------------------------------------- pages ----
//
// Calm, light management UI in the spirit of a hypervisor host
// client: dark slate header, light navigator tree on the left,
// white content, datagrid tables, one restrained blue accent.

const CSS: &str = r#"
*{box-sizing:border-box}
body{margin:0;background:#fafafa;color:#313131;font:14px/1.55 "Hiragino Kaku Gothic ProN","Noto Sans JP","Segoe UI",sans-serif}
a{color:#0079b8;text-decoration:none}a:hover{text-decoration:underline}
header.top{background:#2f3a45;color:#fff;display:flex;align-items:center;gap:16px;padding:0 18px;height:48px}
header.top .product{font-size:16px;font-weight:600;letter-spacing:.02em}
header.top .product small{color:#b8c4cf;font-weight:400;margin-left:8px;font-size:12px}
header.top .spacer{flex:1}
header.top .hostinfo{color:#d7dee5;font-size:13px}
header.top a{color:#fff}
.layout{display:flex;align-items:stretch;min-height:calc(100vh - 48px)}
aside.nav{width:216px;flex:0 0 216px;background:#f2f2f2;border-right:1px solid #e0e0e0;padding:14px 0}
aside.nav h4{margin:16px 16px 4px;font-size:11px;font-weight:600;color:#737373;letter-spacing:.08em}
aside.nav h4:first-child{margin-top:0}
aside.nav a{display:block;padding:5px 16px 5px 24px;color:#313131;font-size:13px}
aside.nav a:hover{background:#e8e8e8;text-decoration:none}
aside.nav a.active{background:#e1f0f7;color:#004a70;font-weight:600;box-shadow:inset 3px 0 0 #0079b8}
main{flex:1;min-width:0;padding:18px 24px 28px;max-width:1240px}
h1{font-size:20px;font-weight:500;margin:2px 0 6px}
h2{font-size:15px;font-weight:600;margin:0 0 10px}
h3{font-size:13px;font-weight:600;margin:0 0 8px;color:#454545}
.sub{color:#737373;font-size:13px;margin:0 0 14px}
.card{background:#fff;border:1px solid #e0e0e0;border-radius:3px;padding:16px 18px;margin-bottom:16px}
.meta{color:#737373;font-size:13px}
.msg{background:#eef7e6;border:1px solid #b7d9a3;border-left:4px solid #62a420;color:#2f4d14;padding:9px 14px;border-radius:3px;margin-bottom:14px;font-size:13px}
.err{background:#fdecea;border:1px solid #f0b8b0;border-left:4px solid #c92100;color:#7a1500;padding:9px 14px;border-radius:3px;margin-bottom:14px;font-size:13px}
.upload-progress{margin:10px 0}.upload-bar{height:14px;background:#e8e8e8;border:1px solid #d0d0d0;border-radius:3px;overflow:hidden}.upload-bar>div{height:100%;width:0;background:#0079b8;transition:width .2s}.upload-status{font-size:13px;color:#454545;margin-top:4px}
button,.btn{background:#fff;color:#313131;border:1px solid #b3b3b3;border-radius:3px;padding:5px 14px;cursor:pointer;font-size:13px;display:inline-block;line-height:1.5}
button:hover,.btn:hover{border-color:#0079b8;color:#0079b8;text-decoration:none}
button.primary,.btn.primary{background:#0079b8;border-color:#0079b8;color:#fff}
button.primary:hover,.btn.primary:hover{background:#006a9e;color:#fff}
button.danger{color:#c92100;border-color:#d9a49c}
button.danger:hover{border-color:#c92100;color:#c92100}
button:disabled{opacity:.45;cursor:default}
form.inline{display:inline}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
table{border-collapse:collapse;width:100%}
.datagrid th{background:#f2f2f2;color:#454545;font-weight:600;font-size:12px;text-align:left;padding:7px 10px;border-bottom:1px solid #d9d9d9;white-space:nowrap}
.datagrid td{padding:7px 10px;border-bottom:1px solid #e8e8e8;font-size:13px;vertical-align:middle}
.datagrid tr:hover td{background:#f7fafc}
.kv th{background:#fafafa;color:#737373;font-weight:600;font-size:13px;text-align:left;padding:7px 12px;border-bottom:1px solid #ececec;width:210px;vertical-align:top}
.kv td{padding:7px 12px;border-bottom:1px solid #ececec;font-size:13px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#b3b3b3;vertical-align:baseline;margin-right:7px}
.dot.on{background:#62a420}
.bar{height:6px;background:#e0e0e0;border-radius:3px;overflow:hidden;margin:4px 0 2px}
.bar>i{display:block;height:100%;background:#0079b8}
.hoststrip{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px 28px}
.hoststrip .metric .k{font-size:11px;color:#737373;letter-spacing:.06em}
.hoststrip .metric .v{font-size:15px;margin:1px 0 2px}
.tabs{display:flex;gap:2px;border-bottom:1px solid #d9d9d9;margin:14px 0 16px}
.tabs a{padding:7px 16px;color:#454545;font-size:13px;border-bottom:2px solid transparent;margin-bottom:-1px}
.tabs a:hover{color:#0079b8;text-decoration:none}
.tabs a.active{color:#0079b8;border-bottom-color:#0079b8;font-weight:600}
input,select,textarea{background:#fff;color:#313131;border:1px solid #b3b3b3;border-radius:3px;padding:5px 8px;font-size:13px;font-family:inherit}
input:focus,select:focus,textarea:focus{outline:2px solid #bfe0f2;border-color:#0079b8}
input:disabled,select:disabled,textarea:disabled{background:#f2f2f2;color:#8c8c8c}
label{font-size:13px}
.frow{display:grid;grid-template-columns:230px 1fr;gap:6px 18px;padding:5px 0;align-items:center}
.frow>label{color:#454545}
.frow .note{grid-column:2;color:#737373;font-size:12px}
.setgroup{border-top:1px solid #e8e8e8;padding:14px 0 8px}
.setgroup:first-child{border-top:none;padding-top:2px}
.setgroup>h3{font-size:12px;letter-spacing:.06em;color:#737373;text-transform:none;margin-bottom:6px}
.slot{border:1px solid #e8e8e8;border-radius:3px;padding:10px 14px;margin:8px 0;background:#fcfcfc}
.slot>h4{margin:0 0 4px;font-size:13px;font-weight:600;color:#454545}
.inline-fields{display:flex;gap:14px;flex-wrap:wrap;align-items:center}
code{background:#f2f2f2;padding:1px 5px;border-radius:3px;font-size:12px}
.screen{max-width:100%;border:1px solid #d9d9d9;background:#000}
.live-console{background:#101418;border:1px solid #8d99a5;border-radius:3px;padding:8px;outline:none}
.live-console:focus{border-color:#0079b8;box-shadow:0 0 0 2px #bfe0f2}
.live-console canvas{width:100%;height:auto;display:block;background:#000;cursor:crosshair}
.live-console:fullscreen{background:#000}
.live-console:fullscreen canvas{height:calc(100vh - 60px);object-fit:contain}
.live-bar{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:8px}
.live-status{color:#a9b8c4;font-size:12px;margin-right:auto}
.keys{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px;color:#454545;margin:0}
details>summary{cursor:pointer;color:#0079b8;font-size:13px;padding:4px 0}
.wiz-tabs{display:flex;flex-wrap:wrap;gap:0;border:1px solid #d9d9d9;border-radius:3px;overflow:hidden;margin-bottom:16px}
.wiz-tab{flex:1;min-width:104px;border:none;border-right:1px solid #e0e0e0;border-radius:0;background:#f2f2f2;color:#737373;padding:9px 6px;font-size:13px}
.wiz-tab:last-child{border-right:none}
.wiz-tab .n{display:inline-block;width:20px;height:20px;line-height:20px;border-radius:50%;background:#b3b3b3;color:#fff;margin-right:6px;font-size:12px}
.wiz-tab.active{background:#fff;color:#004a70;font-weight:600;box-shadow:inset 0 -3px 0 #0079b8}
.wiz-tab.active .n{background:#0079b8}
.wiz-tab.done{color:#2f4d14}.wiz-tab.done .n{background:#62a420}
.wiz-step>h2{font-size:16px}
.wiz-nav{display:flex;gap:8px;align-items:center;margin-top:18px;padding-top:14px;border-top:1px solid #e8e8e8}
.wiz-nav .spacer{flex:1}
.wiz-error{display:none;background:#fdecea;border:1px solid #f0b8b0;border-left:4px solid #c92100;color:#7a1500;padding:8px 12px;border-radius:3px;margin:10px 0;font-size:13px}
.preset-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin:8px 0}
.preset-card{display:block;border:1px solid #d9d9d9;border-radius:3px;padding:12px;cursor:pointer;background:#fff}
.preset-card:hover{border-color:#0079b8}
.preset-card input{margin-right:6px}
.preset-card .icon{font-size:20px;display:block;margin-bottom:4px;color:#2f3a45}
.preset-card b{display:block;font-size:14px}
.preset-card span{color:#737373;font-size:12px}
.preset-card:has(input:checked){border-color:#0079b8;background:#e1f0f7;box-shadow:inset 0 0 0 1px #0079b8}
.media-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px;margin:8px 0}
.stepper{display:inline-flex;align-items:center;gap:6px}
.stepper button{width:32px;padding:4px 0}
input[type=range]{width:280px;max-width:60vw;vertical-align:middle;accent-color:#0079b8}
.quick-grid{display:flex;gap:14px;flex-wrap:wrap;align-items:end}
.quick-grid .frow{display:block;padding:0}
.quick-grid .frow>label{display:block;margin-bottom:4px}
@media(max-width:820px){.wiz-tab{min-width:31%}}
footer{color:#8c8c8c;font-size:12px;padding:14px 24px;border-top:1px solid #e8e8e8}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f2f2f2;padding:20px}
.login{background:#fff;border:1px solid #e0e0e0;border-radius:3px;padding:32px 36px;width:360px;max-width:100%;text-align:center;box-shadow:0 2px 8px rgba(0,0,0,.06)}
.login h1{font-size:22px;margin-bottom:2px}
.login input[name=pin]{font-size:26px;text-align:center;letter-spacing:8px;width:210px;padding:8px}
@media(max-width:820px){.layout{flex-direction:column}aside.nav{width:auto;flex:none;border-right:none;border-bottom:1px solid #e0e0e0}main{padding:14px}.frow{grid-template-columns:1fr}.frow .note{grid-column:1}header.top .hostinfo{display:none}}
"#;

fn host_label() -> String {
    let hostname = settings::get().hostname;
    let ip = state::shared()
        .ip
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "-".into());
    format!("{} ({})", esc(&hostname), esc(&ip))
}

/// Page shell: slate header + left navigator. `active` names the
/// navigator entry to highlight.
/// Upload enhancement for every multipart form: pre-check the
/// file size against the server-computed limit (free space minus
/// reserve; in live mode that is the RAM ceiling), upload via XHR
/// with a progress bar, and always show the server's error instead
/// of a dead page. Without JS the plain form + server precheck +
/// body drain still deliver the error.
const UPLOAD_JS: &str = r#"<script>
(function(){
function fmt(n){if(n>=1073741824)return (n/1073741824).toFixed(1)+' GiB';if(n>=1048576)return Math.round(n/1048576)+' MiB';return n+' B';}
document.querySelectorAll('form[data-upload-limit]').forEach(function(form){
  var limit=parseInt(form.getAttribute('data-upload-limit'),10);
  var live=form.getAttribute('data-upload-live')==='1';
  var file=form.querySelector('input[type=file]');
  if(!file)return;
  var box=document.createElement('div');box.className='upload-progress';box.style.display='none';
  box.innerHTML='<div class="upload-bar"><div></div></div><div class="upload-status"></div>';
  form.appendChild(box);
  var bar=box.querySelector('.upload-bar>div'),status=box.querySelector('.upload-status');
  var errBox=document.createElement('div');errBox.className='err';errBox.style.display='none';
  form.insertBefore(errBox,form.firstChild);
  function showErr(msg){errBox.textContent=msg;errBox.style.display='block';box.style.display='none';}
  function tooBig(size){
    return (live?'ライブモードではRAM容量までしかアップロードできません。大きなイメージは先に内蔵ディスクへインストールしてください。':'アップロード先の空き容量が不足しています。')
      +'（ファイル '+fmt(size)+' / 上限 '+fmt(limit)+'）';
  }
  file.addEventListener('change',function(){
    errBox.style.display='none';
    if(file.files.length&&file.files[0].size>limit)showErr(tooBig(file.files[0].size));
  });
  form.addEventListener('submit',function(ev){
    if(!file.files.length)return;
    var size=file.files[0].size;
    if(size>limit){ev.preventDefault();showErr(tooBig(size));return;}
    ev.preventDefault();
    errBox.style.display='none';box.style.display='block';
    bar.style.width='0%';status.textContent='アップロード中… 0%';
    var btn=form.querySelector('button[type=submit],button.primary');
    if(btn)btn.disabled=true;
    var xhr=new XMLHttpRequest();
    xhr.open('POST',form.action);
    xhr.upload.onprogress=function(e){
      if(e.lengthComputable){
        var pct=Math.round(e.loaded*100/e.total);
        bar.style.width=pct+'%';
        status.textContent='アップロード中… '+pct+'%（'+fmt(e.loaded)+' / '+fmt(e.total)+'）';
      }
    };
    xhr.onload=function(){
      if(btn)btn.disabled=false;
      if(xhr.responseURL){window.location.href=xhr.responseURL;return;}
      showErr('アップロード結果を確認できませんでした。ページを再読み込みしてください。');
    };
    xhr.onerror=function(){
      if(btn)btn.disabled=false;
      showErr('アップロード中に接続が切れました。空き容量とネットワークを確認して、もう一度お試しください。');
    };
    xhr.send(new FormData(form));
  });
});
})();
</script>"#;

fn page_at(title: &str, active: &str, inner: &str) -> String {
    let sections: [(&str, &[(&str, &str, &str)]); 4] = [
        (
            "ホスト",
            &[
                ("overview", "概要", "/"),
                ("host", "ホスト", "/host"),
                ("log", "ログ", "/log"),
                ("history", "設定履歴", "/history"),
                ("metrics-history", "リソース履歴", "/metrics-history"),
                ("tokens", "APIトークン", "/tokens"),
                ("accounts", "アカウント", "/accounts"),
            ],
        ),
        (
            "仮想マシン",
            &[
                ("vms", "仮想マシン一覧", "/"),
                ("create", "仮想マシンの作成", "/create"),
                ("templates", "テンプレート", "/templates"),
            ],
        ),
        (
            "ストレージ",
            &[
                ("media", "イメージ", "/media"),
                ("pools", "ストレージプール", "/pools"),
                ("templates-storage", "テンプレート", "/templates"),
                ("backup", "バックアップ", "/backup"),
            ],
        ),
        (
            "ネットワーク",
            &[
                ("network", "ブリッジ", "/host#bridges"),
                ("peers", "ピアホスト／移行", "/peers"),
                ("pci", "PCI / IOMMU", "/host#pci"),
            ],
        ),
    ];
    let mut nav = String::new();
    for (heading, links) in sections {
        nav.push_str(&format!("<h4>{heading}</h4>"));
        for (key, label, href) in links {
            nav.push_str(&format!(
                "<a href=\"{href}\"{}>{label}</a>",
                if *key == active {
                    " class=\"active\""
                } else {
                    ""
                }
            ));
        }
    }
    // Annotate upload forms with the capacity limit + live note.
    let mut inner_owned = inner.to_string();
    for action in [
        "/media/upload",
        "/template/upload",
        "/backup/upload",
        "/floppy/upload",
        "/update/upload",
        "/config/import",
    ] {
        let tag = format!(
            "<form method=\"post\" action=\"{action}\" enctype=\"multipart/form-data\">"
        );
        if inner_owned.contains(&tag) {
            let replacement = format!(
                "<form method=\"post\" action=\"{action}\" enctype=\"multipart/form-data\"{ }>{}",
                upload_form_attrs(action),
                upload_live_note(action)
            );
            inner_owned = inner_owned.replace(&tag, &replacement);
        }
    }
    let inner = &inner_owned;
    let logout_csrf = csrf_input(&current_csrf());
    let mut banner = String::new();
    if let Some(msg) = vm::config_degraded() {
        banner.push_str(&format!(
            "<div class=\"err\">設定ファイルに問題があります: {}（保存すると現在の設定で上書きされます。元のファイルは退避されています）</div>",
            esc(&msg)
        ));
    }
    if !crate::accounts::has_admin() {
        banner.push_str(
            "<div class=\"err\">管理者アカウントが未作成です。<a href=\"/accounts\">アカウント画面</a>で作成してください（作成後はPIN単独ログインが無効になります）。</div>",
        );
    }
    if vm::live_mode() {
        banner.push_str(
            "<div class=\"err\">ライブモード：再起動で消えます、インストールしてください（ISO起動中。VM・設定はRAMのみです）</div>",
        );
    }
    if !vm::persistence_is_persistent() {
        if vm::ram_fallback_acknowledged() {
            banner.push_str(
                "<div class=\"err\">警告: データディスクが見つからずRAMのみで動作中です。再起動するとVM定義・ディスク・設定はすべて消えます。</div>",
            );
        } else {
            banner.push_str(&format!(
                "<div class=\"err\">警告: データディスクが見つからずRAMのみで動作中です。再起動するとすべて消えます。VMを作成する前に確認してください。<form class=\"inline\" method=\"post\" action=\"/host/ram-ack\">{}<button type=\"submit\">理解して続行</button></form></div>",
                csrf_input(&current_csrf())
            ));
        }
    }
    for alert in crate::ops::host_health().alerts {
        banner.push_str(&format!(
            "<div class=\"{}\">[{}] {}</div>",
            if alert.level == "crit" { "err" } else { "msg" },
            esc(&alert.level),
            esc(&alert.message)
        ));
    }
    if let Some(what) = vm::maintenance_active() {
        banner.push_str(&format!(
            "<div class=\"msg\">メンテナンス処理中です（{}）。VMの起動・作成・編集は一時的にできません。</div>",
            esc(&what)
        ));
    }
    format!(
        "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} - {} ({})</title><style>{CSS}</style></head><body>\
<header class=\"top\"><div class=\"product\">{}<small>{} v{}</small></div>\
<div class=\"spacer\"></div><div class=\"hostinfo\">{}</div>\
<div class=\"hostinfo\">{}</div><form class=\"inline\" method=\"post\" action=\"/logout\">{logout_csrf}<button type=\"submit\">ログアウト</button></form></header>\
<div class=\"layout\"><aside class=\"nav\">{nav}</aside>\
<div style=\"flex:1;min-width:0;display:flex;flex-direction:column\">\
<main>{banner}{inner}</main>\
<footer>{} ({}) v{} - {} / LAN専用。インターネットへ公開しないでください。</footer>\
</div></div>{UPLOAD_JS}</body></html>",
        esc(title),
        crate::brand::NAME,
        crate::brand::NAME_JP,
        crate::brand::NAME,
        crate::brand::NAME_JP,
        state::VERSION,
        host_label(),
        {
            let (u, r) = current_user();
            if u.is_empty() {
                "PINログイン中（管理者アカウント未作成）".to_string()
            } else {
                format!("{}（{}）", esc(&u), r.label())
            }
        },
        crate::brand::NAME,
        crate::brand::NAME_JP,
        state::VERSION,
        crate::brand::TAGLINE,
    )
}

fn flash_html(req: &Request) -> String {
    let mut out = String::new();
    if let Some(msg) = query_get(&req.query, "msg") {
        out.push_str(&format!("<div class=\"msg\">{}</div>", esc(&msg)));
    }
    if let Some(err) = query_get(&req.query, "err") {
        out.push_str(&format!("<div class=\"err\">{}</div>", esc(&err)));
    }
    out
}

fn login_page(error: &str) -> String {
    let err = if error.is_empty() {
        String::new()
    } else {
        format!("<div class=\"err\">{}</div>", esc(error))
    };
    let pin_form = if crate::accounts::has_admin() {
        String::new()
    } else {
        "<hr><p class=\"meta\">初回セットアップ: 本体画面の6桁PINでログインし、管理者アカウントを作成してください。管理者作成後はPIN単独ログインは無効になります。</p>\
<form method=\"post\" action=\"/login\">\
<p><input name=\"pin\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"6\" placeholder=\"PIN\"></p>\
<p><button type=\"submit\">PINでログイン（初回のみ）</button></p></form>"
            .to_string()
    };
    format!(
        "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} ({}) ログイン</title><style>{CSS}</style></head><body>\
<div class=\"login-wrap\"><div class=\"login\"><h1>{}</h1>\
<p class=\"sub\">{} v{} / {}</p>{err}\
<form method=\"post\" action=\"/login\">\
<p><input name=\"username\" autocomplete=\"username\" placeholder=\"ユーザー名\" autofocus></p>\
<p><input name=\"password\" type=\"password\" autocomplete=\"current-password\" placeholder=\"パスワード\"></p>\
<p><button class=\"primary\" type=\"submit\">ログイン</button></p></form>{pin_form}\
</div></div></body></html>",
        crate::brand::NAME,
        crate::brand::NAME_JP,
        crate::brand::NAME,
        crate::brand::NAME_JP,
        state::VERSION,
        crate::brand::TAGLINE,
    )
}

fn csrf_input(csrf: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(csrf)
    )
}

fn status_dot(running: bool) -> String {
    format!(
        "<span class=\"dot{}\"></span>{}",
        if running { " on" } else { "" },
        if running { "稼働中" } else { "停止中" }
    )
}

fn guest_os_label(guest_os: &str) -> String {
    match guest_os {
        "linux" => "Linux".into(),
        "windows" => "Windows".into(),
        "freebsd" => "FreeBSD".into(),
        "sabaos" => "SabaOS".into(),
        "tokios" => "TokiOS".into(),
        "rust-os" => "rust-os".into(),
        "dos" => "DOS（レガシー）".into(),
        "fmtowns" => "FM TOWNS".into(),
        "pc98" => "PC-98".into(),
        "x68000" => "X68000".into(),
        "msx" => "MSX".into(),
        "other" | "" => "その他".into(),
        other => other.to_string(),
    }
}


// ------------------------------------------------- v0.12.0 operations ----
// Setup progress / KVM guide / diagnostic bundle / notifications /
// external backup / resource history / per-VM firewall / Secure
// Boot + TPM / retro machines. Core logic lives in ops2.rs,
// retro.rs and secboot.rs; this is only the Web GUI wiring.

fn is_admin() -> bool {
    current_user().1 == crate::accounts::Role::Admin
}

/// Clone-modify-save host settings so a form that carries only
/// some fields never wipes the others.
fn update_settings<F>(mutate: F) -> Result<(), String>
where
    F: FnOnce(&mut Settings),
{
    let mut s = settings::get();
    mutate(&mut s);
    settings::update(s)
}

/// One background job slot (diagnostic bundle, notification test,
/// external backup). The POST starts the work on a worker thread
/// and redirects; the page renders running/result from here and
/// auto-reloads while running.
struct JobState {
    running: bool,
    label: String,
    started: i64,
    finished: i64,
    result: Option<Result<String, String>>,
}

static DIAG_JOB: Mutex<JobState> = Mutex::new(JobState {
    running: false,
    label: String::new(),
    started: 0,
    finished: 0,
    result: None,
});
static NOTIFY_JOB: Mutex<JobState> = Mutex::new(JobState {
    running: false,
    label: String::new(),
    started: 0,
    finished: 0,
    result: None,
});
static EXT_BACKUP_JOB: Mutex<JobState> = Mutex::new(JobState {
    running: false,
    label: String::new(),
    started: 0,
    finished: 0,
    result: None,
});

fn start_job<F>(job: &'static Mutex<JobState>, label: &str, work: F) -> Result<String, String>
where
    F: FnOnce() -> Result<String, String> + Send + 'static,
{
    {
        let mut state = job.lock().unwrap();
        if state.running {
            return Err(format!("{}は実行中です（完了までお待ちください）", state.label));
        }
        state.running = true;
        state.label = label.to_string();
        state.started = state::unix_now();
        state.finished = 0;
        state.result = None;
    }
    let label_owned = label.to_string();
    std::thread::spawn(move || {
        crate::sys::set_thread_nice(10);
        let result = work();
        match &result {
            Ok(_) => state::log_line(format!("[ops] {label_owned}が完了しました")),
            Err(e) => state::log_line(format!("[ops] {label_owned}に失敗しました: {e}")),
        }
        let mut state = job.lock().unwrap();
        state.running = false;
        state.finished = state::unix_now();
        state.result = Some(result);
    });
    Ok(format!(
        "{label}を開始しました（この画面で結果を確認できます）"
    ))
}

/// Render a job slot: running note (+ auto-reload), or the last
/// result. `render_ok` turns a success payload into HTML (the
/// diagnostic job stores a file name, the others plain text).
fn job_status_html(job: &Mutex<JobState>, render_ok: &dyn Fn(&str) -> String) -> String {
    let state = job.lock().unwrap();
    if state.running {
        return format!(
            "<div class=\"msg\">{}を実行中です（開始 {}）。自動で再読み込みします…</div>\
<script>setTimeout(function(){{location.reload();}},3000);</script>",
            esc(&state.label),
            fmt_unix_jst(state.started)
        );
    }
    match &state.result {
        Some(Ok(text)) => format!(
            "<div class=\"msg\">{}（{}）<br>{}</div>",
            esc(&state.label),
            fmt_unix_jst(state.finished),
            render_ok(text)
        ),
        Some(Err(e)) => format!(
            "<div class=\"err\">{}に失敗しました（{}）<br>{}</div>",
            esc(&state.label),
            fmt_unix_jst(state.finished),
            esc(e).replace('\n', "<br>")
        ),
        None => String::new(),
    }
}

fn diag_bundle_path(name: &str) -> Option<PathBuf> {
    if !name.starts_with("yadoos-diag-")
        || !name.ends_with(".zip")
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    let path = vm::data_dir().join("diag").join(name);
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

/// Notification form -> config. Secret fields are never rendered
/// back: a blank secret keeps the stored value, the matching
/// "clear" checkbox removes it.
fn parse_notify_form(form: &HashMap<String, String>) -> Result<ops2::NotifyConfig, String> {
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    let mut cfg = settings::get().notify;
    cfg.enabled = form.contains_key("notify_enabled");
    if form.contains_key("clear_webhook_url") {
        cfg.webhook_url = String::new();
    } else if !get("webhook_url").trim().is_empty() {
        cfg.webhook_url = get("webhook_url").trim().to_string();
    }
    if !get("webhook_format").trim().is_empty() {
        cfg.webhook_format = get("webhook_format").trim().to_string();
    }
    if form.contains_key("clear_webhook_auth") {
        cfg.webhook_auth = String::new();
    } else if !get("webhook_auth").is_empty() {
        cfg.webhook_auth = get("webhook_auth");
    }
    cfg.smtp_host = get("smtp_host").trim().to_string();
    cfg.smtp_port = if get("smtp_port").trim().is_empty() {
        0
    } else {
        get("smtp_port")
            .trim()
            .parse()
            .map_err(|_| "SMTPポートが不正です".to_string())?
    };
    if !get("smtp_security").trim().is_empty() {
        cfg.smtp_security = get("smtp_security").trim().to_string();
    }
    cfg.smtp_user = get("smtp_user").trim().to_string();
    if form.contains_key("clear_smtp_password") {
        cfg.smtp_password = String::new();
    } else if !get("smtp_password").is_empty() {
        cfg.smtp_password = get("smtp_password");
    }
    cfg.smtp_from = get("smtp_from").trim().to_string();
    cfg.smtp_to = get("smtp_to").trim().to_string();
    cfg.events = ops2::NOTIFY_EVENTS
        .iter()
        .filter(|kind| **kind != "test")
        .filter(|kind| form.contains_key(&format!("notify_event_{kind}")))
        .map(|kind| kind.to_string())
        .collect();
    if !get("min_level").trim().is_empty() {
        cfg.min_level = get("min_level").trim().to_string();
    }
    if !get("cooldown_secs").trim().is_empty() {
        cfg.cooldown_secs = get("cooldown_secs")
            .trim()
            .parse()
            .map_err(|_| "クールダウン秒数が不正です".to_string())?;
    }
    cfg.validate()?;
    Ok(cfg)
}

fn parse_ext_backup_form(
    form: &HashMap<String, String>,
) -> Result<ops2::ExtBackupConfig, String> {
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    let mut cfg = settings::get().ext_backup;
    cfg.enabled = form.contains_key("ext_enabled");
    if !get("ext_mode").trim().is_empty() {
        cfg.mode = get("ext_mode").trim().to_string();
    }
    cfg.device = get("ext_device").trim().to_string();
    cfg.dir = get("ext_dir").trim().to_string();
    if !get("ext_subdir").trim().is_empty() {
        cfg.subdir = get("ext_subdir").trim().to_string();
    }
    if !get("ext_keep").trim().is_empty() {
        cfg.keep = get("ext_keep")
            .trim()
            .parse()
            .map_err(|_| "保持世代数が不正です".to_string())?;
    }
    cfg.after_backup = form.contains_key("ext_after_backup");
    cfg.include_config = form.contains_key("ext_include_config");
    cfg.validate()?;
    Ok(cfg)
}

fn parse_history_form(form: &HashMap<String, String>) -> Result<ops2::HistoryConfig, String> {
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    let mut cfg = settings::get().history;
    cfg.enabled = form.contains_key("history_enabled");
    if !get("history_interval_secs").trim().is_empty() {
        cfg.interval_secs = get("history_interval_secs")
            .trim()
            .parse()
            .map_err(|_| "記録間隔が不正です".to_string())?;
    }
    if !get("history_keep_days").trim().is_empty() {
        cfg.keep_days = get("history_keep_days")
            .trim()
            .parse()
            .map_err(|_| "保持日数が不正です".to_string())?;
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Firewall editor form -> rules. Rows without the "use" box are
/// ignored (that is also how a rule is deleted); a used row with
/// every match field empty is an intentional drop/accept-all.
fn parse_fw_form(form: &HashMap<String, String>) -> Result<Vec<ops2::VmFwRule>, String> {
    let get = |k: String| form.get(&k).cloned().unwrap_or_default();
    let count: usize = form
        .get("fw_count")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
        .min(64);
    let mut rules = Vec::new();
    for i in 0..count {
        if !form.contains_key(&format!("fw{i}_use")) {
            continue;
        }
        let rule = ops2::VmFwRule {
            enabled: form.contains_key(&format!("fw{i}_enabled")),
            direction: get(format!("fw{i}_direction")).trim().to_string(),
            action: get(format!("fw{i}_action")).trim().to_string(),
            proto: get(format!("fw{i}_proto")).trim().to_string(),
            src: get(format!("fw{i}_src")).trim().to_string(),
            dst: get(format!("fw{i}_dst")).trim().to_string(),
            dst_port: get(format!("fw{i}_port")).trim().to_string(),
            note: get(format!("fw{i}_note")).trim().to_string(),
        };
        rule.validate()
            .map_err(|e| format!("ルール{}: {e}", rules.len() + 1))?;
        rules.push(rule);
    }
    if rules.len() > 64 {
        return Err("ファイアウォールルールは1VMあたり64件までです".into());
    }
    Ok(rules)
}

/// GET /api/history body. `range=1h|6h|24h|7d|30d|all` or an
/// explicit `from`/`to` unix range (0 = unbounded).
fn history_json_for_query(query: &str) -> String {
    let now = state::unix_now();
    let mut from = query_get(query, "from")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    let to = query_get(query, "to")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    if from == 0 {
        let span = match query_get(query, "range").as_deref() {
            Some("1h") => 3600,
            Some("6h") => 6 * 3600,
            Some("7d") => 7 * 86400,
            Some("30d") => 30 * 86400,
            Some("all") => 0,
            _ => 86400,
        };
        if span > 0 {
            from = now - span;
        }
    }
    let samples = ops2::load_history(&vm::data_dir());
    ops2::history_json(&samples, from, to)
}

fn setup_step_link(id: &str) -> &'static str {
    match id {
        "install" => "/host#installer",
        "admin" => "/accounts",
        "network" | "nic_roles" => "/host#bridges",
        "kvm" => "/host#kvm",
        "vm" => "/create",
        "backup" | "ext_backup" => "/backup#external",
        "media" => "/media",
        "backup_schedule" => "/host#network",
        "notify" => "/host#notify",
        _ => "/host#setup",
    }
}

/// First-run setup progress (dashboard compact / host full).
fn setup_card(csrf: &str, full: bool) -> String {
    let settings = settings::get();
    let facts = ops2::collect_setup_facts(
        &settings.notify,
        &settings.ext_backup,
        settings.setup_ack_kvm_tcg,
    );
    let progress = ops2::evaluate_setup(&facts);
    if progress.complete && !full {
        return format!(
            "<div class=\"card\" id=\"setup\"><h2>セットアップ</h2>\
<p class=\"meta\">必須項目は完了しています（{}/{}）。詳細は<a href=\"/host#setup\">ホスト画面</a>で確認できます。</p></div>",
            progress.required_done, progress.required_total
        );
    }
    let mut rows = String::new();
    for step in &progress.steps {
        if !full && step.done && !step.required {
            continue;
        }
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}{}</td><td>{}</td><td>{}</td></tr>",
            if step.done { "✓ 完了" } else { "未完了" },
            esc(&step.label),
            if step.required {
                " <span class=\"meta\">（必須）</span>"
            } else {
                " <span class=\"meta\">（推奨）</span>"
            },
            esc(&step.detail),
            if step.done {
                String::new()
            } else {
                format!(
                    "{} <a href=\"{}\">設定する</a>",
                    esc(&step.hint),
                    setup_step_link(step.id)
                )
            }
        ));
    }
    let live_guide = if facts.live_mode {
        "<div class=\"err\"><b>ライブモードから内蔵ディスクへの引っ越し</b><br>\
1. 稼働中のVMを全て停止してください（インストール中はVMを起動できません）。<br>\
2. <a href=\"/host#installer\">ホスト画面のインストーラー</a>で対象の内蔵ディスクを選び、\
「現在のデータを移行する」にチェックが入っていることを確認してください（設定・VM・証明書が移行されます）。<br>\
3. 確認チェックと INSTALL の入力をしてインストールを開始し、完了まで待ってください（対象ディスクは全消去されます）。<br>\
4. インストール完了後、ISO/USBを抜いて内蔵ディスクから再起動してください。\
再起動後にこの進捗の「内蔵ディスクへインストール」が完了になっていれば引っ越し成功です。<br>\
注意: ライブモードのまま再起動すると、移行していない変更は消えます。</div>"
            .to_string()
    } else if !facts.installed {
        "<div class=\"err\">データがRAMのみです。再起動で設定・VMが消えるため、\
<a href=\"/host#installer\">インストーラー</a>から内蔵ディスクへインストールしてください\
（データ移行チェックで現在の設定・VMを引き継げます）。</div>"
            .to_string()
    } else {
        String::new()
    };
    let ack_form = if full && !facts.kvm_ready && is_admin() {
        if settings.setup_ack_kvm_tcg {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"/host/setup-ack\">{}\
<input type=\"hidden\" name=\"ack_tcg\" value=\"0\">\
<button type=\"submit\">TCG運用の確認を取り消す</button></form>",
                csrf_input(csrf)
            )
        } else {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"/host/setup-ack\">{}\
<input type=\"hidden\" name=\"ack_tcg\" value=\"1\">\
<button type=\"submit\">TCGのまま使うことを確認済みにする</button></form> \
<span class=\"meta\">KVMを有効化できる場合は<a href=\"/host#kvm\">KVMガイド</a>を先に確認してください。</span>",
                csrf_input(csrf)
            )
        }
    } else {
        String::new()
    };
    format!(
        "<div class=\"card\" id=\"setup\"><h2>セットアップ進捗（必須 {}/{}、{}%）</h2>\
<div class=\"bar\"><i style=\"width:{}%\"></i></div>{live_guide}\
<table class=\"datagrid\"><tr><th>状態</th><th>項目</th><th>現在</th><th>案内</th></tr>{rows}</table>\
<p>{ack_form}</p></div>",
        progress.required_done,
        progress.required_total,
        progress.percent,
        progress.percent
    )
}

/// KVM troubleshooting guide (per-cause, from ops2::kvm_guide).
fn kvm_card() -> String {
    let probe = vm::kvm_probe();
    let virt = crate::hostdev::virt_info();
    let lines: Vec<String> = ops2::kvm_guide(&probe, &virt)
        .iter()
        .map(|line| format!("<li>{}</li>", esc(line)))
        .collect();
    format!(
        "<div class=\"card\" id=\"kvm\"><h2>KVMガイド</h2>\
<p class=\"meta\">現在の状態: {} / {}</p><ul>{}</ul></div>",
        esc(&probe.reason()),
        esc(&virt.summary()),
        lines.join("")
    )
}

/// Diagnostic bundle card (admin only; download is admin-gated
/// in role_gate as well).
fn diag_card(csrf: &str) -> String {
    if !is_admin() {
        return String::new();
    }
    let status = job_status_html(&DIAG_JOB, &|name| {
        if diag_bundle_path(name).is_some() {
            format!(
                "診断バンドル <code>{}</code> を生成しました。\
<a class=\"btn primary\" href=\"/host/diag/download?name={}\">ダウンロード</a>",
                esc(name),
                esc(&url_encode(name))
            )
        } else {
            format!("診断バンドル <code>{}</code> を生成しました。", esc(name))
        }
    });
    let mut bundles = String::new();
    let dir = vm::data_dir().join("diag");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        let mut files: Vec<(String, u64)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("yadoos-diag-") && name.ends_with(".zip") {
                    Some((name, e.metadata().map(|m| m.len()).unwrap_or(0)))
                } else {
                    None
                }
            })
            .collect();
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, size) in files.iter().take(5) {
            bundles.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td>\
<td><a class=\"btn\" href=\"/host/diag/download?name={}\">ダウンロード</a></td></tr>",
                esc(name),
                vm::fmt_bytes(*size),
                esc(&url_encode(name))
            ));
        }
    }
    let bundles_table = if bundles.is_empty() {
        String::new()
    } else {
        format!(
            "<table class=\"datagrid\"><tr><th>生成済みバンドル</th><th>サイズ</th><th></th></tr>{bundles}</table>"
        )
    };
    format!(
        "<div class=\"card\" id=\"diag\"><h2>診断バンドル</h2>{status}\
<p class=\"meta\">ホスト情報・設定（秘密情報はマスク）・ログ・VM一覧をzipにまとめます。\
不具合報告や実機確認に使ってください。パスワード・トークン・Webhook URL等は含まれません。</p>\
<form method=\"post\" action=\"/host/diag\">{}{}{}\
<p><button class=\"primary\" type=\"submit\">診断バンドルを生成</button></p></form>{bundles_table}</div>",
        csrf_input(csrf),
        frow_note(
            "IP/MACマスク",
            "<label><input type=\"checkbox\" name=\"mask_ip_mac\"> IPアドレスとMACアドレスも伏せる（共有用）</label>",
            "通常は秘密情報だけをマスクします。外部へ渡す場合はチェックしてください。",
        ),
        frow_note(
            "ログ行数",
            "<input name=\"log_lines\" type=\"number\" min=\"0\" max=\"5000\" value=\"0\" style=\"width:110px\"> 行（0=既定200行）",
            "",
        ),
    )
}

fn notify_event_label(kind: &str) -> &'static str {
    match kind {
        "alert" => "ホスト異常アラート（容量/温度/SMART等）",
        "backup_ok" => "バックアップ成功",
        "backup_fail" => "バックアップ失敗",
        "vm_crash" => "VMクラッシュ",
        "update" => "OSアップデート/ロールバック",
        _ => "テスト",
    }
}

/// Notification settings (admin only; secrets never rendered).
fn notify_card(csrf: &str) -> String {
    if !is_admin() {
        return "<div class=\"card\" id=\"notify\"><h2>通知</h2>\
<p class=\"meta\">通知設定は管理者アカウントでのみ変更できます。</p></div>"
            .to_string();
    }
    let cfg = settings::get().notify;
    let status = job_status_html(&NOTIFY_JOB, &|text| esc(text).replace('\n', "<br>"));
    let secret_note = |set: bool| {
        if set {
            "設定済み（空欄で現在の値を維持、削除は右のチェック）"
        } else {
            "未設定"
        }
    };
    let mut event_checks = String::new();
    for kind in ops2::NOTIFY_EVENTS.iter().filter(|k| **k != "test") {
        let checked = cfg.events.is_empty() || cfg.events.iter().any(|e| e == kind);
        event_checks.push_str(&format!(
            "<label>{} {}</label> ",
            check_input(&format!("notify_event_{kind}"), checked, false),
            notify_event_label(kind)
        ));
    }
    format!(
        "<div class=\"card\" id=\"notify\"><h2>通知（Webhook / メール）</h2>{status}\
<p class=\"meta\">現在の設定: {}</p>\
<form method=\"post\" action=\"/host/notify\">{}{}{}{}{}{}{}{}{}{}{}{}{}\
<p><button class=\"primary\" type=\"submit\">通知設定を保存</button> \
<button type=\"submit\" formaction=\"/host/notify/test\">保存してテスト送信</button></p>\
<p class=\"meta\">テスト送信は保存した設定で実際に送ります（結果はこの画面に表示）。\
Webhook URL・認証ヘッダ・SMTPパスワードは画面に再表示されません。</p></form></div>",
        esc(&cfg.summary()),
        csrf_input(csrf),
        frow(
            "通知",
            &format!(
                "<label>{} 有効にする</label>",
                check_input("notify_enabled", cfg.enabled, false)
            ),
        ),
        frow_note(
            "Webhook URL",
            &format!(
                "<input name=\"webhook_url\" type=\"password\" autocomplete=\"off\" \
placeholder=\"{}\" style=\"width:100%;max-width:520px\"> \
<label><input type=\"checkbox\" name=\"clear_webhook_url\"> 削除</label>",
                secret_note(cfg.has_webhook())
            ),
            "Discord/SlackのIncoming Webhook、または汎用JSON受け口のURL（https推奨）。トークンを含むため秘密情報として扱います。",
        ),
        frow(
            "Webhook形式",
            &select_html(
                "webhook_format",
                &cfg.webhook_format,
                &[
                    ("generic", "汎用JSON"),
                    ("discord", "Discord"),
                    ("slack", "Slack"),
                ],
                false,
            ),
        ),
        frow_note(
            "Webhook認証ヘッダ",
            &format!(
                "<input name=\"webhook_auth\" type=\"password\" autocomplete=\"off\" \
placeholder=\"{}\" style=\"width:100%;max-width:520px\"> \
<label><input type=\"checkbox\" name=\"clear_webhook_auth\"> 削除</label>",
                secret_note(!cfg.webhook_auth.is_empty())
            ),
            "Authorizationヘッダの値（例 Bearer …）。不要なら空欄。",
        ),
        frow_note(
            "SMTPホスト / ポート",
            &format!(
                "<span class=\"inline-fields\">\
<input name=\"smtp_host\" value=\"{}\" placeholder=\"smtp.example.com\" style=\"width:240px\"> \
<input name=\"smtp_port\" type=\"number\" min=\"0\" max=\"65535\" value=\"{}\" style=\"width:100px\"> \
<span class=\"meta\">ポート0=方式ごとの既定（587/465/25）、現在 {}</span></span>",
                esc(&cfg.smtp_host),
                cfg.smtp_port,
                cfg.smtp_effective_port()
            ),
            "",
        ),
        frow(
            "SMTPセキュリティ",
            &select_html(
                "smtp_security",
                &cfg.smtp_security,
                &[
                    ("starttls", "STARTTLS（推奨）"),
                    ("tls", "TLS（暗黙）"),
                    ("none", "なし（パスワード送信不可）"),
                ],
                false,
            ),
        ),
        frow(
            "SMTPユーザー",
            &format!(
                "<input name=\"smtp_user\" value=\"{}\" autocomplete=\"off\" style=\"width:280px\">",
                esc(&cfg.smtp_user)
            ),
        ),
        frow_note(
            "SMTPパスワード",
            &format!(
                "<input name=\"smtp_password\" type=\"password\" autocomplete=\"new-password\" \
placeholder=\"{}\" style=\"width:280px\"> \
<label><input type=\"checkbox\" name=\"clear_smtp_password\"> 削除</label>",
                secret_note(!cfg.smtp_password.is_empty())
            ),
            "",
        ),
        frow(
            "送信元アドレス",
            &format!(
                "<input name=\"smtp_from\" value=\"{}\" placeholder=\"yadoos@example.com\" style=\"width:280px\">",
                esc(&cfg.smtp_from)
            ),
        ),
        frow_note(
            "宛先アドレス",
            &format!(
                "<input name=\"smtp_to\" value=\"{}\" placeholder=\"admin@example.com\" style=\"width:100%;max-width:520px\">",
                esc(&cfg.smtp_to)
            ),
            "複数はカンマ区切り。",
        ),
        frow_note(
            "通知するイベント",
            &event_checks,
            "全部チェック（または全部外す）と全イベントが対象になります。",
        ),
        frow_note(
            "最低レベル / クールダウン",
            &format!(
                "<span class=\"inline-fields\">{} \
<input name=\"cooldown_secs\" type=\"number\" min=\"0\" max=\"604800\" value=\"{}\" style=\"width:110px\"> 秒</span>",
                select_html(
                    "min_level",
                    &cfg.min_level,
                    &[
                        ("info", "info以上（全部）"),
                        ("warn", "warn以上"),
                        ("crit", "critのみ"),
                    ],
                    false,
                ),
                cfg.cooldown_secs
            ),
            "同じ種類・同じ題名の通知はクールダウン中は繰り返し送りません。",
        ),
    )
}

/// External backup card (backup page): candidate devices,
/// settings form, manual run with result display. Admin only.
fn ext_backup_card(csrf: &str) -> String {
    if !is_admin() {
        return "<div class=\"card\" id=\"external\"><h2>外部バックアップ</h2>\
<p class=\"meta\">外部バックアップの設定と実行は管理者アカウントでのみ行えます。</p></div>"
            .to_string();
    }
    let cfg = settings::get().ext_backup;
    let candidates = ops2::list_ext_candidates();
    let status = job_status_html(&EXT_BACKUP_JOB, &|text| esc(text).replace('\n', "<br>"));
    let mut rows = String::new();
    for c in &candidates {
        rows.push_str(&format!(
            "<tr><td><code>/dev/{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}{}{}</td></tr>",
            esc(&c.device),
            if c.label.is_empty() {
                "-".to_string()
            } else {
                esc(&c.label)
            },
            esc(&c.fstype),
            if c.size_bytes > 0 {
                vm::fmt_bytes(c.size_bytes)
            } else {
                "-".to_string()
            },
            if c.usb { "USB " } else { "" },
            if c.removable { "リムーバブル " } else { "" },
            if c.mounted_at.is_empty() {
                "未マウント".to_string()
            } else {
                format!("マウント中: {}", esc(&c.mounted_at))
            },
        ));
    }
    if candidates.is_empty() {
        rows = "<tr><td colspan=\"5\" class=\"meta\">候補デバイスがありません（USBディスク/メモリを挿して再読み込みしてください。対応FS: ext4 / exFAT / NTFS / FAT32）</td></tr>".into();
    }
    let device_labels: Vec<String> = candidates
        .iter()
        .map(|c| {
            format!(
                "/dev/{}（{} / {} / {}）",
                c.device,
                if c.label.is_empty() { "ラベルなし" } else { &c.label },
                c.fstype,
                vm::fmt_bytes(c.size_bytes)
            )
        })
        .collect();
    let mut device_opts: Vec<(&str, &str)> = vec![("", "（デバイスを選択）")];
    for (c, label) in candidates.iter().zip(device_labels.iter()) {
        device_opts.push((&c.device, label));
    }
    if !cfg.device.is_empty() && !candidates.iter().any(|c| c.device == cfg.device) {
        device_opts.push((&cfg.device, &cfg.device));
    }
    let fat_warn = candidates
        .iter()
        .find(|c| c.device == cfg.device && c.fstype == "vfat")
        .map(|_| {
            "<div class=\"err\">選択中のデバイスはFAT32です。4GiBを超えるバックアップは保存できません。exFATかext4を推奨します。</div>"
        })
        .unwrap_or("");
    format!(
        "<div class=\"card\" id=\"external\"><h2>外部バックアップ（USB等へコピー）</h2>{status}{fat_warn}\
<p class=\"meta\">バックアップアーカイブを外部デバイスへコピーし、SHA-256で検証して世代整理します。\
本体ディスクが壊れても残るよう、定期的に外部へ逃がしてください。実行時は自動でマウントし、完了後にアンマウントします（取り外せます）。</p>\
<table class=\"datagrid\"><tr><th>候補デバイス</th><th>ラベル</th><th>FS</th><th>容量</th><th>状態</th></tr>{rows}</table>\
<form method=\"post\" action=\"/backup/external/settings\" style=\"margin-top:12px\">{}{}{}{}{}{}{}\
<p><button class=\"primary\" type=\"submit\">外部バックアップ設定を保存</button> \
<button type=\"submit\" formaction=\"/backup/external\">保存して今すぐ外部バックアップ</button></p>\
<p class=\"meta\">今すぐ実行は「自動外部バックアップ」が無効でも実行します。結果はこの画面に表示されます。</p></form></div>",
        csrf_input(csrf),
        frow(
            "自動外部バックアップ",
            &format!(
                "<label>{} 有効にする</label>",
                check_input("ext_enabled", cfg.enabled, false)
            ),
        ),
        frow_note(
            "方式",
            &select_html(
                "ext_mode",
                &cfg.mode,
                &[
                    ("usb", "USB/ブロックデバイス（自動マウント）"),
                    ("dir", "マウント済みフォルダ（絶対パス）"),
                ],
                false,
            ),
            "NFS/SMBは現在のイメージにモジュールが無いため未対応です（マウント済みフォルダ方式で代替できます）。",
        ),
        frow(
            "デバイス",
            &select_html("ext_device", &cfg.device, &device_opts, false),
        ),
        frow_note(
            "フォルダ（dir方式）",
            &format!(
                "<input name=\"ext_dir\" value=\"{}\" placeholder=\"/mnt/share\" style=\"width:320px\">",
                esc(&cfg.dir)
            ),
            "データパーティション内は指定できません（同じディスクへのコピーは外部バックアップになりません）。",
        ),
        frow_note(
            "サブフォルダ / 保持世代",
            &format!(
                "<span class=\"inline-fields\">\
<input name=\"ext_subdir\" value=\"{}\" style=\"width:200px\"> \
<input name=\"ext_keep\" type=\"number\" min=\"0\" max=\"100\" value=\"{}\" style=\"width:90px\"> 世代（VM/設定ごと、0=無制限）</span>",
                esc(&cfg.subdir),
                cfg.keep
            ),
            "",
        ),
        frow(
            "オプション",
            &format!(
                "<span class=\"inline-fields\">\
<label>{} バックアップ作成後に自動コピー</label>\
<label>{} 設定バックアップも含める</label></span>",
                check_input("ext_after_backup", cfg.after_backup, false),
                check_input("ext_include_config", cfg.include_config, false)
            ),
        ),
    )
}

fn history_settings_card(csrf: &str) -> String {
    let cfg = settings::get().history;
    if !is_admin() {
        return format!(
            "<div class=\"card\"><h2>履歴設定</h2><p class=\"meta\">記録: {} / 間隔{}秒 / 保持{}日（変更は管理者のみ）</p></div>",
            if cfg.enabled { "有効" } else { "無効" },
            cfg.interval_secs,
            cfg.keep_days
        );
    }
    format!(
        "<div class=\"card\" id=\"history-settings\"><h2>履歴設定</h2>\
<form method=\"post\" action=\"/host/history-settings\">{}{}{}{}\
<p><button class=\"primary\" type=\"submit\">履歴設定を保存</button></p>\
<p class=\"meta\">直近24時間は全サンプル、それより古い分は10分平均に圧縮して保持します。</p></form></div>",
        csrf_input(csrf),
        frow(
            "記録",
            &format!(
                "<label>{} リソース履歴を記録する</label>",
                check_input("history_enabled", cfg.enabled, false)
            ),
        ),
        frow(
            "記録間隔",
            &format!(
                "<input name=\"history_interval_secs\" type=\"number\" min=\"10\" max=\"3600\" value=\"{}\" style=\"width:110px\"> 秒（10〜3600）",
                cfg.interval_secs
            ),
        ),
        frow(
            "保持期間",
            &format!(
                "<input name=\"history_keep_days\" type=\"number\" min=\"1\" max=\"90\" value=\"{}\" style=\"width:110px\"> 日（1〜90）",
                cfg.keep_days
            ),
        ),
    )
}

const HISTORY_JS: &str = r#"<script>
(function(){
var range='24h';
var buttons=Array.prototype.slice.call(document.querySelectorAll('[data-history-range]'));
var status=document.getElementById('history-status');
function series(samples,key){return samples.map(function(s){return [s.t,s[key]];});}
function rate(samples,key){
  var out=[];
  for(var i=1;i<samples.length;i++){
    var dt=samples[i].t-samples[i-1].t;
    if(dt<=0)continue;
    var diff=samples[i][key]-samples[i-1][key];
    if(diff<0)diff=0;
    out.push([samples[i].t,diff/dt*8/1000000]);
  }
  return out;
}
function draw(id,title,lines){
  var canvas=document.getElementById(id);
  if(!canvas)return;
  var w=canvas.clientWidth||860,h=180;
  canvas.width=w;canvas.height=h;
  var ctx=canvas.getContext('2d');
  ctx.clearRect(0,0,w,h);
  ctx.fillStyle='#454545';ctx.font='12px sans-serif';
  ctx.fillText(title,6,14);
  var all=[];
  lines.forEach(function(l){l.data.forEach(function(p){if(p[1]!==null&&p[1]!==undefined)all.push(p);});});
  if(!all.length){
    ctx.fillStyle='#737373';
    ctx.fillText('データがまだありません（記録が始まると表示されます）',6,44);
    return;
  }
  var t0=Math.min.apply(null,all.map(function(p){return p[0];}));
  var t1=Math.max.apply(null,all.map(function(p){return p[0];}));
  var vmax=0;
  all.forEach(function(p){if(p[1]>vmax)vmax=p[1];});
  if(vmax<=0)vmax=1;
  vmax*=1.15;
  var left=52,right=10,top=24,bottom=22;
  ctx.strokeStyle='#d9d9d9';ctx.fillStyle='#737373';
  for(var g=0;g<=4;g++){
    var y=top+(h-top-bottom)*g/4;
    ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(w-right,y);ctx.stroke();
    ctx.fillText((vmax*(1-g/4)).toFixed(vmax<10?1:0),6,y+4);
  }
  function fmtTime(t){
    var d=new Date(t*1000);
    function p(n){return (n<10?'0':'')+n;}
    return p(d.getMonth()+1)+'/'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes());
  }
  ctx.fillText(fmtTime(t0),left,h-6);
  var end=fmtTime(t1);
  ctx.fillText(end,w-right-ctx.measureText(end).width,h-6);
  lines.forEach(function(line,li){
    ctx.strokeStyle=line.color;ctx.lineWidth=1.6;ctx.beginPath();
    var started=false;
    line.data.forEach(function(p){
      if(p[1]===null||p[1]===undefined){started=false;return;}
      var x=left+(w-left-right)*(t1>t0?(p[0]-t0)/(t1-t0):0);
      var y=top+(h-top-bottom)*(1-p[1]/vmax);
      if(!started){ctx.moveTo(x,y);started=true;}else{ctx.lineTo(x,y);}
    });
    ctx.stroke();
    ctx.fillStyle=line.color;
    ctx.fillText(line.label,left+li*150,14);
  });
}
function load(){
  if(status)status.textContent='読み込み中…';
  fetch('/api/history?range='+encodeURIComponent(range),{credentials:'same-origin'})
    .then(function(r){return r.json();})
    .then(function(data){
      var s=data.samples||[];
      draw('chart-cpu','CPU % / load',[
        {label:'CPU使用率 %',color:'#0079b8',data:series(s,'cpu')},
        {label:'load1',color:'#c92100',data:series(s,'load')}
      ]);
      draw('chart-mem','メモリ / データ領域 %',[
        {label:'メモリ使用率 %',color:'#62a420',data:series(s,'mem')},
        {label:'データ領域 %',color:'#7a4fa3',data:series(s,'data')}
      ]);
      draw('chart-net','ネットワークIO Mbps',[
        {label:'受信 Mbps',color:'#0079b8',data:rate(s,'rx')},
        {label:'送信 Mbps',color:'#e08a00',data:rate(s,'tx')}
      ]);
      draw('chart-temp','温度 ℃ / 稼働VM',[
        {label:'最高温度 ℃',color:'#c92100',data:series(s,'temp')},
        {label:'稼働VM台数',color:'#454545',data:series(s,'running')}
      ]);
      if(status){
        status.textContent=s.length?
          ('サンプル '+s.length+'件（期間 '+range+'）'):
          'この期間のサンプルはまだありません。記録間隔ごとに増えます。';
      }
    })
    .catch(function(e){
      if(status)status.textContent='履歴の取得に失敗しました: '+e;
    });
}
buttons.forEach(function(btn){
  btn.addEventListener('click',function(){
    range=btn.getAttribute('data-history-range');
    buttons.forEach(function(b){b.classList.toggle('primary',b===btn);});
    load();
  });
});
var refresh=document.getElementById('history-refresh');
if(refresh)refresh.addEventListener('click',load);
load();
})();
</script>"#;

fn metrics_history_page(req: &Request, csrf: &str) -> String {
    let samples = ops2::load_history(&vm::data_dir());
    let latest = samples.last().map(|s| {
        format!(
            "最新サンプル: {} / CPU {} / メモリ {:.1}% / データ {:.1}% / load {:.2} / 稼働VM {}/{}台",
            fmt_unix_jst(s.unix),
            s.cpu_pct
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into()),
            s.mem_used_pct,
            s.data_used_pct,
            s.load1,
            s.vms_running,
            s.vms_total
        )
    });
    let inner = format!(
        "{}<h1>リソース履歴</h1>\
<p class=\"sub\">ホストのCPU・メモリ・ネットワークIO・温度の履歴です。JSONは <code>GET /api/history?range=24h</code>（1h/6h/24h/7d/30d/all、または from/to）でも取得できます。VMごとのCPU/RSSもJSONの vms に含まれます。</p>\
<div class=\"card\"><div class=\"actions\" style=\"margin-bottom:10px\">\
<button type=\"button\" data-history-range=\"1h\">1時間</button>\
<button type=\"button\" data-history-range=\"6h\">6時間</button>\
<button type=\"button\" class=\"primary\" data-history-range=\"24h\">24時間</button>\
<button type=\"button\" data-history-range=\"7d\">7日</button>\
<button type=\"button\" data-history-range=\"30d\">30日</button>\
<button type=\"button\" id=\"history-refresh\">再読み込み</button></div>\
<p class=\"meta\" id=\"history-status\">読み込み中…</p>\
<p class=\"meta\">{}</p>\
<canvas id=\"chart-cpu\" style=\"width:100%;height:180px\"></canvas>\
<canvas id=\"chart-mem\" style=\"width:100%;height:180px\"></canvas>\
<canvas id=\"chart-net\" style=\"width:100%;height:180px\"></canvas>\
<canvas id=\"chart-temp\" style=\"width:100%;height:180px\"></canvas></div>{}{}",
        flash_html(req),
        esc(&latest.unwrap_or_else(|| "サンプルはまだありません".into())),
        history_settings_card(csrf),
        HISTORY_JS
    );
    page_at("リソース履歴", "metrics-history", &inner)
}

/// Per-VM firewall editor (VM page). Saving applies the whole
/// nftables ruleset immediately, including while the VM runs.
fn vm_firewall_card(id: u32, def: &VmDef, csrf: &str) -> String {
    let warnings = ops2::fw_warnings(def, &def.fw_rules);
    let (applied_ok, drop_count) = ops2::vm_firewall_status();
    let bridged = def.nics.iter().filter(|n| n.mode == "bridge").count();
    let nat = def.nics.len().saturating_sub(bridged);
    let mut warn_html = String::new();
    if nat > 0 {
        warn_html.push_str(&format!(
            "<div class=\"err\">NAT（user-mode）NICが{nat}枚あります。NAT経由の通信はホストのnftablesを通らないため、ファイアウォールはブリッジNICにだけ適用されます。NATのまま制限したい場合はブリッジ接続へ変更してください。</div>"
        ));
    }
    for w in &warnings {
        warn_html.push_str(&format!("<div class=\"err\">警告: {}</div>", esc(w)));
    }
    let blank_rows = if def.fw_rules.len() >= 64 {
        0
    } else {
        4.min(64 - def.fw_rules.len())
    };
    let row_count = def.fw_rules.len() + blank_rows;
    let mut rows = String::new();
    for i in 0..row_count {
        let rule = def.fw_rules.get(i).cloned().unwrap_or_default();
        let used = i < def.fw_rules.len();
        rows.push_str(&format!(
            "<div class=\"slot\"><h4>ルール {}{}</h4>\
<div class=\"inline-fields\">\
<label>{} このルールを使う</label>\
<label>{} 有効</label> {} {} {}\
<label>送信元 <input name=\"fw{i}_src\" value=\"{}\" placeholder=\"192.168.1.0/24\" style=\"width:150px\"></label>\
<label>宛先 <input name=\"fw{i}_dst\" value=\"{}\" placeholder=\"203.0.113.0/24\" style=\"width:150px\"></label>\
<label>宛先ポート <input name=\"fw{i}_port\" value=\"{}\" placeholder=\"443 / 8000-8010\" style=\"width:120px\"></label>\
<label>メモ <input name=\"fw{i}_note\" value=\"{}\" maxlength=\"128\" style=\"width:180px\"></label>\
</div>{}</div>",
            i + 1,
            if used {
                format!("（{}）", esc(&rule.describe()))
            } else {
                "（新規）".to_string()
            },
            check_input(&format!("fw{i}_use"), used, false),
            check_input(&format!("fw{i}_enabled"), rule.enabled, false),
            select_html(
                &format!("fw{i}_direction"),
                &rule.direction,
                &[
                    ("out", "送信（ゲスト→外）"),
                    ("in", "受信（外→ゲスト）"),
                    ("both", "送受信"),
                ],
                false,
            ),
            select_html(
                &format!("fw{i}_action"),
                &rule.action,
                &[("drop", "拒否"), ("accept", "許可（例外）")],
                false,
            ),
            select_html(
                &format!("fw{i}_proto"),
                &rule.proto,
                &[
                    ("any", "全プロトコル"),
                    ("tcp", "TCP"),
                    ("udp", "UDP"),
                    ("icmp", "ICMP"),
                ],
                false,
            ),
            esc(&rule.src),
            esc(&rule.dst),
            esc(&rule.dst_port),
            esc(&rule.note),
            if used {
                "<p class=\"meta\">削除するには「このルールを使う」のチェックを外して保存してください。</p>"
            } else {
                "<p class=\"meta\">使う場合はチェックを入れてください。送信元・宛先・ポートが全部空欄の拒否ルールは全通信拒否になります。</p>"
            },
        ));
    }
    format!(
        "<div class=\"card\" id=\"firewall\"><h2>ファイアウォール（VM単位）</h2>{warn_html}\
<p class=\"meta\">既定は全許可で、ここに書いたルールだけが上から順に適用されます（先に一致したルールが勝ちます）。\
「許可」は後ろの広い「拒否」に対する例外用です。保存すると即時適用されます（VM再起動不要、稼働中でも可）。\
現在の適用状態: {} / 拒否ルール{}件。ブリッジNIC {}枚 / NAT NIC {}枚。</p>\
<form method=\"post\" action=\"/vm/firewall\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\
<input type=\"hidden\" name=\"fw_count\" value=\"{row_count}\">{rows}\
<p><button class=\"primary\" type=\"submit\">ファイアウォールを保存して適用</button></p></form></div>",
        if applied_ok {
            "適用済み"
        } else {
            "未適用または適用失敗（ログを確認）"
        },
        drop_count,
        bridged,
        nat,
        csrf_input(csrf),
    )
}

/// Secure Boot / TPM state + NVRAM/TPM reset (stopped only,
/// RESET confirmation).
fn vm_secboot_card(id: u32, def: &VmDef, running: bool, csrf: &str) -> String {
    let dir = vm::vm_dir(&vm::data_dir(), id);
    let nvram = dir.join("nvram.fd");
    let cfg = secboot::SecBootCfg::new(
        def.secure_boot,
        secboot::TpmKind::parse(&def.tpm).unwrap_or_default(),
    );
    let vars_text = if nvram.is_file() {
        match std::fs::read(&nvram)
            .ok()
            .and_then(|bytes| secboot::inspect_vars(&bytes).ok())
        {
            Some(info) => format!(
                "あり（変数{}件 / PK {} / KEK {} / db {} / dbx {} / SecureBootEnable {}）",
                info.var_count,
                if info.has_pk { "あり" } else { "なし" },
                if info.has_kek { "あり" } else { "なし" },
                if info.has_db { "あり" } else { "なし" },
                if info.has_dbx { "あり" } else { "なし" },
                match info.secure_boot_enable {
                    Some(true) => "有効",
                    Some(false) => "無効",
                    None => "不明",
                }
            ),
            None => "あり（内容を解析できませんでした）".to_string(),
        }
    } else {
        "まだありません（次回UEFI起動時に作成）".to_string()
    };
    let tpm_text = if cfg.tpm == secboot::TpmKind::None {
        "無効（設定でTPMを選ぶと有効になります）".to_string()
    } else {
        format!(
            "{} / 状態: {} / swtpm: {}",
            cfg.tpm.as_str(),
            if secboot::tpm_state_exists(&dir, &cfg) {
                "あり（TPMの同一性として保持）"
            } else {
                "まだありません（次回起動時に作成）"
            },
            if secboot::swtpm_binary().exists() {
                "あり"
            } else {
                "見つかりません（起動時にエラーになります）"
            }
        )
    };
    let disabled = if running { " disabled" } else { "" };
    format!(
        "<div class=\"card\" id=\"secboot\"><h2>Secure Boot / TPM</h2>\
<table class=\"kv\">\
<tr><th>Secure Boot</th><td>{}</td></tr>\
<tr><th>TPM</th><td>{}</td></tr>\
<tr><th>NVRAM</th><td>{}</td></tr></table>\
<p class=\"meta\">Secure Boot/TPMの切り替えは設定の「Secure Boot / TPM」で行います。\
切り替えるとNVRAMが作り直され（旧ファイルは nvram.fd.bak）、ブートエントリと登録キーは初期化されます。\
TPM状態を消すと別のTPMになるため、BitLocker等は回復キーが必要になる場合があります。\
リセットは停止中のみ、確認欄に RESET の入力が必要です。</p>\
<form method=\"post\" action=\"/vm/secboot-reset\" class=\"inline-fields\" style=\"margin:6px 0\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\
<label>確認のため RESET と入力 <input name=\"confirm\" style=\"width:110px\"{}></label>\
<button name=\"action\" value=\"nvram\"{}>NVRAMをリセット</button>\
<button class=\"danger\" name=\"action\" value=\"tpm\"{}>TPM状態をリセット</button></form>{}</div>",
        if def.secure_boot {
            "有効（Microsoftキー登録、x86_64 + UEFI + q35）"
        } else {
            "無効"
        },
        esc(&tpm_text),
        esc(&vars_text),
        csrf_input(csrf),
        disabled,
        disabled,
        disabled,
        if running {
            "<p class=\"meta\">稼働中のためリセットできません。停止してから行ってください。</p>"
        } else {
            ""
        },
    )
}

fn dashboard_page(req: &Request, csrf: &str) -> String {
    let statuses = vm::statuses();
    let host = vm::host_info();
    let running = statuses.iter().filter(|s| s.running).count();
    let mem_used = host.mem_total_mib.saturating_sub(host.mem_available_mib);
    let mem_pct = if host.mem_total_mib > 0 {
        mem_used * 100 / host.mem_total_mib
    } else {
        0
    };
    let data_used = host.data_total_bytes.saturating_sub(host.data_free_bytes);
    let disk_pct = if host.data_total_bytes > 0 {
        data_used * 100 / host.data_total_bytes
    } else {
        0
    };
    let cpu_pct = if host.cpu_count > 0 {
        ((host.load1 / host.cpu_count as f64) * 100.0).min(100.0) as u64
    } else {
        0
    };
    let ip = state::shared()
        .ip
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "-".into());
    let mut inner = flash_html(req);
    inner.push_str(&format!(
        "<h1>仮想マシン</h1>\
<p class=\"sub\">{} / IP {} / アクセラレーション {} / 稼働時間 {} / 稼働中VM {}/{}台</p>\
<div class=\"card\"><div class=\"hoststrip\">\
<div class=\"metric\"><div class=\"k\">CPU</div><div class=\"v\">{}コア / load {:.2}</div>\
<div class=\"bar\"><i style=\"width:{cpu_pct}%\"></i></div><div class=\"meta\">{}</div></div>\
<div class=\"metric\"><div class=\"k\">メモリ</div><div class=\"v\">{} / {} MiB</div>\
<div class=\"bar\"><i style=\"width:{mem_pct}%\"></i></div><div class=\"meta\">使用率 {mem_pct}%</div></div>\
<div class=\"metric\"><div class=\"k\">データ領域</div><div class=\"v\">{} / {}</div>\
<div class=\"bar\"><i style=\"width:{disk_pct}%\"></i></div><div class=\"meta\">使用率 {disk_pct}%（空き {}）</div></div>\
</div></div>",
        esc(&settings::get().hostname),
        esc(&ip),
        host.accel.to_uppercase(),
        state::fmt_uptime(host.uptime_secs),
        running,
        statuses.len(),
        host.cpu_count,
        host.load1,
        esc(&host.cpu_model),
        mem_used,
        host.mem_total_mib,
        vm::fmt_bytes(data_used),
        vm::fmt_bytes(host.data_total_bytes),
        vm::fmt_bytes(host.data_free_bytes),
    ));
    inner.push_str(&setup_card(csrf, false));
    inner.push_str(
        "<div class=\"actions\" style=\"margin-bottom:12px\">\
<a class=\"btn primary\" href=\"/create\">仮想マシンの作成</a> <a class=\"btn\" href=\"/create#quick\">クイック作成</a> <a class=\"btn\" href=\"/create?preset=lowlatency\">TokiOS向け低遅延で作成</a>\
<a class=\"btn\" href=\"/templates\">テンプレートから作成</a></div>",
    );
    if statuses.is_empty() {
        inner.push_str(
            "<div class=\"card\"><p class=\"meta\">仮想マシンはまだありません。\
<a href=\"/create\">仮想マシンを作成</a>するか、<a href=\"/templates\">テンプレート</a>からクローンしてください。</p></div>",
        );
    } else {
        inner.push_str(
            "<div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\"><tr>\
<th>状態</th><th>ID</th><th>名前</th><th>ゲストOS</th><th>vCPU</th><th>メモリ</th>\
<th>ディスク</th><th>自動起動</th><th>アクション</th></tr>",
        );
        for s in &statuses {
            let disk_total: u32 = if s.def.disks.is_empty() {
                s.def.disk_gib
            } else {
                s.def.disks.iter().map(|d| d.size_gib).sum()
            };
            inner.push_str(&format!(
                "<tr><td>{}</td><td>{}</td>\
<td><a href=\"/vm?id={}\">{}</a></td><td>{}</td><td>{}</td><td>{} MiB</td>\
<td>{} GiB（実使用 {}）</td><td>{}</td>\
<td><a href=\"/vm?id={}\">開く</a></td></tr>",
                status_dot(s.running),
                s.def.id,
                s.def.id,
                esc(&s.def.name),
                format!("{}<div class=\"meta\">{}</div>", esc(&guest_os_label(&s.def.guest_os)), esc(&s.def.arch)),
                s.def.vcpu,
                s.def.ram_mib,
                disk_total,
                vm::fmt_bytes(s.disk_actual_bytes),
                if s.def.autostart { "有効" } else { "無効" },
                s.def.id,
            ));
        }
        inner.push_str("</table></div>");
    }
    page_at("仮想マシン", "overview", &inner)
}

// ------------------------------------------------- VM settings form ----

#[derive(Clone, Copy, PartialEq)]
enum VmFormMode {
    Create,
    Clone,
    Edit,
    /// Edit while the VM is running: every input disabled.
    EditRunning,
}

fn select_html(name: &str, current: &str, options: &[(&str, &str)], disabled: bool) -> String {
    let mut out = format!(
        "<select name=\"{name}\"{}>",
        if disabled { " disabled" } else { "" }
    );
    let mut seen_current = current.is_empty();
    for (value, label) in options {
        if *value == current {
            seen_current = true;
        }
        out.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            esc(value),
            if *value == current { " selected" } else { "" },
            esc(label)
        ));
    }
    if !seen_current {
        // Keep a custom value selectable instead of silently dropping it.
        out.push_str(&format!(
            "<option value=\"{}\" selected>{}</option>",
            esc(current),
            esc(current)
        ));
    }
    out.push_str("</select>");
    out
}

fn num_input(name: &str, value: u32, min: u32, max: Option<u32>, disabled: bool) -> String {
    format!(
        "<input name=\"{name}\" type=\"number\" min=\"{min}\"{} value=\"{value}\"{} style=\"width:110px\">",
        max.map(|m| format!(" max=\"{m}\"")).unwrap_or_default(),
        if disabled { " disabled" } else { "" }
    )
}

fn check_input(name: &str, checked: bool, disabled: bool) -> String {
    format!(
        "<input type=\"checkbox\" name=\"{name}\"{}{}>",
        if checked { " checked" } else { "" },
        if disabled { " disabled" } else { "" }
    )
}

fn frow(label: &str, control: &str) -> String {
    format!("<div class=\"frow\"><label>{label}</label><div>{control}</div></div>")
}

fn frow_note(label: &str, control: &str, note: &str) -> String {
    format!(
        "<div class=\"frow\"><label>{label}</label><div>{control}</div>\
<div class=\"note\">{note}</div></div>"
    )
}

fn setgroup(title: &str, body: &str) -> String {
    format!("<div class=\"setgroup\"><h3>{title}</h3>{body}</div>")
}

/// Shared detailed-settings fields (create / clone / edit), grouped
/// host-client edit-settings style. Field names are parsed by form_vm().
/// ROM picker label + guidance per retro machine (towns_rom is
/// reused as the ROM zip for every retro arch).
fn retro_rom_label_note(arch: &str) -> (&'static str, String) {
    match arch {
        "fmtowns" => (
            "FM TOWNS ROM（必須）",
            "FM TOWNS専用。システムROMは著作権物のため同梱していません。「イメージ」からROMセットzip（fmtowns.zip等、fmt_sys.rom/fmt_dos.rom/fmt_fnt.rom/fmt_dic.rom入り）または互換ROMのROMS.zipをアップロードしてここで選んでください。未設定のまま起動すると案内エラーになります。".into(),
        ),
        "pc98" => (
            "PC-98 ROM（任意）",
            format!(
                "{}。「イメージ」からROMセットzipをアップロードして選んでください（未設定でも起動できます）。{}",
                retro::PC98.rom_hint, retro::PC98.note
            ),
        ),
        "x68000" => (
            "X68000 ROM（必須）",
            format!(
                "{}。「イメージ」からROMセットzipをアップロードして選んでください。{}",
                retro::X68000.rom_hint, retro::X68000.note
            ),
        ),
        "msx" => (
            "MSX ROM（任意・C-BIOS同梱）",
            format!(
                "{}。「イメージ」からROMセットzipをアップロードして選んでください。{}",
                retro::MSX.rom_hint, retro::MSX.note
            ),
        ),
        _ => (
            "レトロROM（FM TOWNS/PC-98/X68000/MSX）",
            "レトロ機（FM TOWNS/PC-98/X68000/MSX）用システムROMのzipです。「イメージ」へアップロードして選んでください。必要かどうかは機種によります（アーキテクチャを選ぶと案内が変わります）。通常のVMでは使いません。".into(),
        ),
    }
}

/// Keep the ROM label/guidance in sync when the arch select in
/// the same form changes (no page reload).
fn retro_rom_label_script() -> String {
    let mut entries = String::new();
    for arch in ["fmtowns", "pc98", "x68000", "msx"] {
        let (label, note) = retro_rom_label_note(arch);
        entries.push_str(&format!(
            "{}:[{},{}],",
            crate::json::quoted(arch),
            crate::json::quoted(label),
            crate::json::quoted(&note)
        ));
    }
    let (label, note) = retro_rom_label_note("");
    format!(
        "<script>(function(){{var f=document.currentScript.closest('form');if(!f)return;\
var map={{{entries}}};var fallback=[{},{}];\
var arch=f.querySelector('[name=\"arch\"]');if(!arch)return;\
function update(){{var v=map[arch.value]||fallback;\
var l=f.querySelector('.retro-rom-label');if(l)l.textContent=v[0];\
var n=f.querySelector('.retro-rom-note');if(n)n.textContent=v[1];}}\
arch.addEventListener('change',update);update();}})();</script>",
        crate::json::quoted(label),
        crate::json::quoted(&note)
    )
}

fn vm_form_fields(def: &VmDef, media: &[vm::MediaFile], mode: VmFormMode) -> String {
    let dis = mode == VmFormMode::EditRunning;
    let mut out = String::new();

    // General.
    let mut body = String::new();
    body.push_str(&frow(
        "名前",
        &format!(
            "<input name=\"name\" value=\"{}\" maxlength=\"48\" required{} style=\"width:280px\">",
            esc(&def.name),
            if dis { " disabled" } else { "" }
        ),
    ));
    body.push_str(&frow(
        "ゲストOS",
        &select_html(
            "guest_os",
            &def.guest_os,
            &[
                ("other", "その他"),
                ("linux", "Linux"),
                ("windows", "Windows"),
                ("freebsd", "FreeBSD"),
                ("sabaos", "SabaOS"),
                ("tokios", "TokiOS"),
                ("rust-os", "rust-os"),
                ("dos", "DOS（レガシー）"),
                ("fmtowns", "FM TOWNS"),
                ("pc98", "PC-98"),
                ("x68000", "X68000"),
                ("msx", "MSX"),
            ],
            dis,
        ),
    ));
    {
        let opts: Vec<(&str, &str)> = vm::ARCHES.iter().map(|a| (a.id, a.label)).collect();
        body.push_str(&frow_note(
            "アーキテクチャ",
            &select_html("arch", &def.arch, &opts, dis),
            "x86_64/i386以外はTCGエミュレーション（実機の概ね1/5〜1/20速度、保存・検証用）。FM TOWNS/X68000/MSXはMAME、PC-98はDOSBox-Xで実行します。変更すると保存時にディスクバス/NIC/ビデオ/ファームウェアへアーキ用プリセットを適用します。",
        ));
    }
    {
        // Retro ROM zip (towns_rom reused for PC-98/X68000/MSX).
        // Label and guidance follow the selected machine; the
        // inline script below updates them when arch changes.
        let roms: Vec<&vm::MediaFile> = media.iter().filter(|m| m.kind == "rom").collect();
        let labels: Vec<String> = roms.iter()
            .map(|m| format!("{}（{}）", m.name, vm::fmt_bytes(m.size_bytes))).collect();
        let mut opts: Vec<(&str, &str)> = vec![("", "（未設定）")];
        for (m, label) in roms.iter().zip(labels.iter()) { opts.push((&m.name, label)); }
        if !def.towns_rom.is_empty() && !roms.iter().any(|m| m.name == def.towns_rom) {
            opts.push((&def.towns_rom, &def.towns_rom));
        }
        let (rom_label, rom_note) = retro_rom_label_note(&def.arch);
        body.push_str(&frow_note(
            &format!("<span class=\"retro-rom-label\">{}</span>", esc(rom_label)),
            &select_html("towns_rom", &def.towns_rom, &opts, dis),
            &format!("<span class=\"retro-rom-note\">{}</span>", esc(&rom_note)),
        ));
        // MSX cartridge image (retro_cart). Any library file can
        // be picked; .rom/.mx1 cartridges are the usual case.
        let carts: Vec<&vm::MediaFile> = media.iter()
            .filter(|m| m.kind == "cart" || m.name.to_lowercase().ends_with(".bin"))
            .collect();
        let cart_labels: Vec<String> = carts.iter()
            .map(|m| format!("{}（{}）", m.name, vm::fmt_bytes(m.size_bytes))).collect();
        let mut cart_opts: Vec<(&str, &str)> = vec![("", "（なし）")];
        for (m, label) in carts.iter().zip(cart_labels.iter()) {
            cart_opts.push((&m.name, label));
        }
        if !def.retro_cart.is_empty() && !carts.iter().any(|m| m.name == def.retro_cart) {
            cart_opts.push((&def.retro_cart, &def.retro_cart));
        }
        body.push_str(&frow_note(
            "カートリッジ（MSX）",
            &select_html("retro_cart", &def.retro_cart, &cart_opts, dis),
            "MSXのカートリッジイメージ（.rom/.mx1等。「イメージ」へアップロードして選んでください）。PC-98/X68000/FM TOWNSでは使いません（フロッピー/CD/HDDは各欄へ）。",
        ));
        body.push_str(&retro_rom_label_script());
    }
    body.push_str(&frow(
        "メモ",
        &format!(
            "<input name=\"notes\" value=\"{}\" maxlength=\"200\"{} style=\"width:100%;max-width:520px\">",
            esc(&def.notes),
            if dis { " disabled" } else { "" }
        ),
    ));
    out.push_str(&setgroup("一般", &body));

    // CPU.
    let total = def.sockets * def.cores * def.threads;
    let mut body = String::new();
    body.push_str(&frow_note(
        "ソケット数 × コア数 × スレッド数",
        &format!(
            "<span class=\"inline-fields\">{} × {} × {} \
<span class=\"meta\">合計 <b class=\"cpu-total\">{total}</b> vCPU</span></span>",
            num_input("sockets", def.sockets, 1, Some(16), dis),
            num_input("cores", def.cores, 1, Some(64), dis),
            num_input("threads", def.threads, 1, Some(8), dis),
        ),
        "合計vCPUはソケット×コア×スレッドです。",
    ));
    body.push_str(&frow(
        "CPUモデル",
        &select_html(
            "cpu_model",
            &def.cpu_model,
            &[
                ("auto", "自動（KVM: host / TCG: qemu64）"),
                ("host", "host（KVMのみ）"),
                ("qemu64", "qemu64"),
                ("Nehalem", "Nehalem"),
                ("SandyBridge", "SandyBridge"),
                ("Haswell", "Haswell"),
                ("486", "486（DOS用・TCG）"),
                ("pentium", "Pentium（DOS用・TCG）"),
                ("pentium2", "Pentium II（DOS用・TCG）"),
                ("pentium3", "Pentium III（TCG）"),
                ("qemu32", "qemu32（TCG）"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow_note(
        "マシンタイプ",
        &select_html(
            "machine",
            &def.machine,
            &[
                ("pc", "pc (i440FX、標準)"),
                ("q35", "q35（GPUパススルー向け）"),
                ("fmtowns", "fmtowns（FM TOWNS / MAME）"),
                ("pc98", "pc98（PC-98 / DOSBox-X）"),
                ("x68000", "x68000（X68000 / MAME）"),
                ("msx", "msx（MSX2 / MAME）"),
            ],
            dis,
        ),
        "GPUパススルー（GTX 1060等）ではq35が推奨です。q35ではIDEディスク/UHCIは使えません。",
    ));
    body.push_str(&frow_note(
        "ゲスト内仮想化",
        &format!(
            "<label>{} 仮想化命令（VT-x/AMD-V）をゲストへ渡す</label>",
            check_input("nested_virt", def.nested_virt, dis)
        ),
        &format!(
            "KVM＋ホストのnested有効時のみ起動できます。現在のホスト: {}",
            esc(&crate::hostdev::virt_info().summary())
        ),
    ));
    body.push_str(&frow_note(
        "Hyper-V拡張 (hv_*)",
        &select_html(
            "hv_enlighten",
            &def.hv_enlighten,
            &[
                ("auto", "自動（Windowsゲスト＋KVMで有効）"),
                ("on", "有効"),
                ("off", "無効"),
            ],
            dis,
        ),
        "Windowsゲスト向けの準仮想化拡張（hv_relaxed/hv_vapic/hv_time等）。KVMのみ。",
    ));
    out.push_str(&setgroup("CPU", &body));

    // Memory.
    let mut body = String::new();
    body.push_str(&frow(
        "メモリ (MiB)",
        &num_input("ram_mib", def.ram_mib, 1, Some(262144), dis),
    ));
    body.push_str(&frow(
        "バルーンドライバ",
        &format!(
            "<label>{} 有効（virtio-balloon）</label>",
            check_input("balloon", def.balloon, dis)
        ),
    ));
    out.push_str(&setgroup("メモリ", &body));

    // Hard disks (8 slots; removal is trailing-only so the
    // index-addressed disk files never shift).
    let mut body = String::new();
    body.push_str(
        "<p class=\"meta\">ディスクは最大8台。削除は末尾のディスクから順に行ってください（途中のディスクを外すと後続ディスクのファイル対応がずれるため、保存時に拒否されます）。</p>",
    );
    for i in 0..8 {
        let existing = def.disks.get(i);
        let enabled = existing.is_some() || i == 0;
        let size = existing.map(|d| d.size_gib).unwrap_or(16);
        let bus = existing.map(|d| d.bus.as_str()).unwrap_or("virtio");
        let cache = existing.map(|d| d.cache.as_str()).unwrap_or("writeback");
        let discard = existing.map(|d| d.discard).unwrap_or(false);
        body.push_str(&format!(
            "<div class=\"slot\"><h4>ハードディスク {}</h4>",
            i + 1
        ));
        body.push_str(&frow(
            "有効",
            &format!(
                "<label>{} このディスクを使用する{}</label>",
                check_input(&format!("disk{i}_enabled"), enabled, dis),
                if i == 0 { "（1台目は必須）" } else { "" }
            ),
        ));
        body.push_str(&frow(
            "容量 (GiB)",
            &num_input(&format!("disk{i}_size"), size, 1, Some(4096), dis),
        ));
        body.push_str(&frow(
            "バス",
            &select_html(
                &format!("disk{i}_bus"),
                bus,
                &[
                    ("virtio", "virtio（高速・Linux/自作OS向け）"),
                    ("ide", "IDE（互換性優先）"),
                    ("sata", "SATA (AHCI)"),
                    ("scsi", "SCSI (virtio-scsi)"),
                    ("none", "なし（ディスク無し組み込みアーキ）"),
                ],
                dis,
            ),
        ));
        body.push_str(&frow(
            "キャッシュ",
            &select_html(
                &format!("disk{i}_cache"),
                cache,
                &[
                    ("writeback", "writeback（標準）"),
                    ("none", "none（ホストキャッシュなし）"),
                    ("writethrough", "writethrough"),
                    ("unsafe", "unsafe（高速・停電時に破損の恐れ）"),
                ],
                dis,
            ),
        ));
        body.push_str(&frow(
            "オプション",
            &format!(
                "<span class=\"inline-fields\">\
<label>{} discard（TRIM）</label>\
<label><input type=\"radio\" name=\"boot_disk\" value=\"{i}\"{}{}> 起動ディスク</label></span>",
                check_input(&format!("disk{i}_discard"), discard, dis),
                if def.boot_disk as usize == i {
                    " checked"
                } else {
                    ""
                },
                if dis { " disabled" } else { "" },
            ),
        ));
        // Library image attach / copy (.img first-class).
        let cur_source = existing.map(|d| d.source.as_str()).unwrap_or("");
        let cur_readonly = existing.map(|d| d.readonly).unwrap_or(false);
        let disk_images: Vec<&vm::MediaFile> = media.iter().filter(|m| m.kind == "disk").collect();
        let mut src_options: Vec<(&str, &str)> = vec![("", "（なし：VM専用ディスクを作成）")];
        let src_labels: Vec<String> = disk_images
            .iter()
            .map(|m| format!("{}（{}）", m.name, vm::fmt_bytes(m.size_bytes)))
            .collect();
        for (m, label) in disk_images.iter().zip(src_labels.iter()) {
            src_options.push((&m.name, label));
        }
        if !cur_source.is_empty() && !disk_images.iter().any(|m| m.name == cur_source) {
            src_options.push((cur_source, cur_source));
        }
        body.push_str(&frow_note(
            "接続イメージ (.img等)",
            &select_html(&format!("disk{i}_source"), cur_source, &src_options, dis),
            "ストレージにアップロードした .img/.qcow2/.vmdk をこのディスクとして使います。SabaOS/TokiOSの .img はここで接続（またはコピー）して起動できます。",
        ));
        body.push_str(&frow(
            "イメージの扱い",
            &format!(
                "<span class=\"inline-fields\">{} <label>{} 読み取り専用で接続</label></span>",
                select_html(
                    &format!("disk{i}_source_mode"),
                    if existing.map(|d| d.copy_source).unwrap_or(false) {
                        "copy"
                    } else {
                        "attach"
                    },
                    &[
                        ("attach", "そのまま接続（ライブラリのファイルを直接使用）"),
                        ("copy", "コピーしてVM専用ディスクにする（元は保持）"),
                    ],
                    dis,
                ),
                check_input(&format!("disk{i}_readonly"), cur_readonly, dis),
            ),
        ));
        body.push_str("</div>");
    }
    body.push_str(
        "<p class=\"meta\">VM専用ディスクは拡大のみ可能です（縮小はできません）。\
無効にしたディスクのファイルは保存時に削除されます。接続イメージは容量がイメージの仮想容量に固定され、\
同じイメージを読み書きで2台のVMへ同時接続はできません（読み取り専用なら共有可）。\
接続イメージを外してVM専用に戻す／その逆も、停止中なら保存時に切り替わります（置き換えた旧ディスクファイルは削除されます）。</p>",
    );
    out.push_str(&setgroup("ハードディスク", &body));

    // CD/DVD (2 slots).
    let mut body = String::new();
    for i in 0..2 {
        let current = def.cdroms.get(i).map(|s| s.as_str()).unwrap_or("");
        let mut options: Vec<(&str, &str)> = vec![("", "（なし）")];
        let cd_media: Vec<&vm::MediaFile> = media
            .iter()
            .filter(|m| matches!(m.kind, "iso" | "disk"))
            .collect();
        let labels: Vec<String> = cd_media
            .iter()
            .map(|m| {
                format!(
                    "{}（{}、{}）",
                    m.name,
                    if m.kind == "iso" {
                        "ISO"
                    } else {
                        "ディスクイメージ"
                    },
                    vm::fmt_bytes(m.size_bytes)
                )
            })
            .collect();
        for (m, label) in cd_media.iter().zip(labels.iter()) {
            options.push((&m.name, label));
        }
        if !current.is_empty() && !media.iter().any(|m| m.name == current) {
            options.push((current, current));
        }
        body.push_str(&frow(
            &format!("CD/DVDドライブ {}", i + 1),
            &select_html(&format!("cd{i}_iso"), current, &options, dis),
        ));
    }
    body.push_str(
        "<p class=\"meta\">.iso のほか .img 等も装着できますが、ハードディスク用 .img はCDドライブからは通常起動しません。\
OSの .img を起動したい場合は上の「ハードディスク」の接続イメージで接続してください。</p>",
    );
    out.push_str(&setgroup("CD/DVD", &body));

    // Network adapters (4 slots).
    let mut body = String::new();
    for i in 0..4 {
        let existing = def.nics.get(i);
        let enabled = existing.is_some() || i == 0;
        let model = existing.map(|n| n.model.as_str()).unwrap_or("virtio");
        let mac = existing.map(|n| n.mac.as_str()).unwrap_or("");
        let connected = existing.map(|n| n.connected).unwrap_or(true);
        let forwards = existing
            .map(|n| vm::render_forwards(&n.forwards))
            .unwrap_or_default();
        body.push_str(&format!(
            "<div class=\"slot\"><h4>ネットワークアダプタ {}</h4>",
            i + 1
        ));
        body.push_str(&frow(
            "有効",
            &format!(
                "<label>{} このアダプタを使用する{}</label>",
                check_input(&format!("nic{i}_enabled"), enabled, dis),
                if i == 0 { "（1台目は必須）" } else { "" }
            ),
        ));
        body.push_str(&frow(
            "モデル",
            &select_html(
                &format!("nic{i}_model"),
                model,
                &[
                    ("virtio", "virtio-net（高速・Linux/自作OS向け）"),
                    ("e1000", "e1000（互換性優先）"),
                    ("rtl8139", "rtl8139（旧OS向け）"),
                    ("ne2k_isa", "NE2000 ISA（DOS用、0x300/IRQ9）"),
                    ("ne2k_pci", "NE2000 PCI"),
                    ("pcnet", "PCnet（Malta等）"),
                    ("sungem", "Sungem（ppc mac99）"),
                    ("sunhme", "Sun HME（sparc64）"),
                    ("lance", "LANCE（sparc SS-5内蔵）"),
                    ("onboard", "オンボード（MicroBlaze）"),
                    ("none", "なし（NIC無し組み込みアーキ）"),
                ],
                dis,
            ),
        ));
        body.push_str(&frow_note(
            "MACアドレス",
            &format!(
                "<input name=\"nic{i}_mac\" value=\"{}\" placeholder=\"自動: {}\"{} style=\"width:220px\">",
                esc(mac),
                esc(&def.mac_for(i)),
                if dis { " disabled" } else { "" }
            ),
            "空欄の場合は自動割り当てされます。",
        ));
        body.push_str(&frow(
            "接続",
            &format!(
                "<label>{} 起動時に接続する</label>",
                check_input(&format!("nic{i}_connected"), connected, dis)
            ),
        ));
        let nic_mode = existing.map(|n| n.mode.as_str()).unwrap_or("nat");
        let nic_bridge = existing.map(|n| n.bridge.as_str()).unwrap_or("");
        let nic_vlan = existing.map(|n| n.vlan).unwrap_or(0);
        body.push_str(&frow_note(
            "接続方式",
            &select_html(
                &format!("nic{i}_mode"),
                nic_mode,
                &[
                    ("nat", "NAT（user-mode、ポート転送可）"),
                    ("bridge", "ブリッジ（LANへ直接接続）"),
                ],
                dis,
            ),
            "ブリッジではゲストがLAN上の1台として見えます（DHCPもLANから取得）。ポート転送は使えません。",
        ));
        let bridge_names: Vec<String> = crate::settings::get()
            .bridges
            .iter()
            .map(|b| b.name.clone())
            .collect();
        let mut bridge_opts: Vec<(&str, &str)> = vec![("vmbr0", "vmbr0")];
        for name in &bridge_names {
            if name != "vmbr0" {
                bridge_opts.push((name, name));
            }
        }
        body.push_str(&frow_note(
            "ブリッジ",
            &format!(
                "<span class=\"inline-fields\">{} VLAN ID <input name=\"nic{i}_vlan\" type=\"number\" min=\"0\" max=\"4094\" value=\"{nic_vlan}\"{} style=\"width:90px\"></span>",
                select_html(
                    &format!("nic{i}_bridge"),
                    if nic_bridge.is_empty() { "vmbr0" } else { nic_bridge },
                    &bridge_opts,
                    dis,
                ),
                if dis { " disabled" } else { "" }
            ),
            "ブリッジはホストページの「ネットワーク（ブリッジ）」で作成します。VLAN ID 0=タグなし、1〜4094=802.1Qタグ付き。",
        ));
        body.push_str(&frow_note(
            "ポート転送",
            &format!(
                "<input name=\"nic{i}_forwards\" value=\"{}\" placeholder=\"tcp:8080:80\"{} style=\"width:320px\">",
                esc(&forwards),
                if dis { " disabled" } else { "" }
            ),
            "user-mode NATのホスト→ゲスト転送。例 tcp:8080:80, tcp:2222:22",
        ));
        body.push_str("</div>");
    }
    out.push_str(&setgroup("ネットワーク", &body));

    // Video.
    let mut body = String::new();
    body.push_str(&frow(
        "ビデオカード",
        &select_html(
            "video",
            &def.video,
            &[
                ("std", "std (VGA)"),
                ("virtio", "virtio-gpu"),
                ("cirrus", "Cirrus（旧OS向け）"),
                ("qxl", "QXL（SPICE向け、x86のみ）"),
                ("none", "なし"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow(
        "ビデオメモリ (MiB)",
        &num_input("vram_mib", def.vram_mib, 4, Some(1024), dis),
    ));
    body.push_str(&frow_note(
        "VNCコンソール",
        &format!(
            "<label>{} 有効</label>",
            check_input("vnc_enabled", def.vnc_enabled, dis)
        ),
        &format!("既定はlocalhost:{} のみ（Web GUI／本体画面のコンソール用）。", def.vnc_port()),
    ));
    body.push_str(&frow_note(
        "外部VNCを許可",
        &format!(
            "<label>{} LANからVNCクライアントで直接接続できるようにする</label>",
            check_input("vnc_external", def.vnc_external, dis)
        ),
        "⚠ LAN内のみで使ってください。VNC認証はDESでパスワードは8文字までしか効かず、総当たりに弱いため、インターネットへポート転送しないでください。変更はVM再起動後に反映されます。",
    ));
    body.push_str(&frow_note(
        "外部VNCの待ち受け",
        &select_html(
            "vnc_bind",
            &def.vnc_bind,
            &[
                ("host", "ホストIPのみ（推奨）"),
                ("all", "全インターフェース (0.0.0.0)"),
            ],
            dis,
        ),
        &format!(
            "接続先は <code>ホストIP:{}</code> です（TigerVNC／RealVNC等でそのまま指定）。",
            def.vnc_port()
        ),
    ));
    {
        let mut checks = String::new();
        for a in crate::accounts::list() {
            checks.push_str(&format!(
                "<label>{} {}（{}）</label> ",
                check_input(
                    &format!("vnc_acct_{}", a.name),
                    def.vnc_accounts.iter().any(|n| n == &a.name),
                    dis
                ),
                esc(&a.name),
                a.role.label()
            ));
        }
        if checks.is_empty() {
            checks = "アカウントがありません（アカウント画面で追加し、VNCパスワードを設定してください）".into();
        }
        body.push_str(&frow_note(
            "外部VNC許可アカウント",
            &checks,
            "選んだアカウントのVNC専用パスワードでのみ接続できます（接続ログにアカウント名が残ります）。1つも選ばない場合は下のVM専用パスワード方式になります。",
        ));
    }
    body.push_str(&frow_note(
        "外部VNCパスワード（VM専用・旧方式）",
        &format!(
            "<input name=\"vnc_password\" type=\"password\" maxlength=\"8\" autocomplete=\"new-password\" placeholder=\"{}\"{} style=\"width:220px\">",
            if def.vnc_password.is_empty() {
                "空欄で自動生成"
            } else {
                "空欄で現在のパスワードを維持"
            },
            if dis { " disabled" } else { "" }
        ),
        "Web GUIのPINとは別の専用パスワード（4〜8文字）。自動生成した場合は保存後に一度だけ表示されます。",
    ));
    // Storage pool + SPICE (v0.13.0).
    {
        let pools = crate::settings::get().pools;
        let mut opts: Vec<(&str, &str)> = vec![("default", "既定プール（データパーティション）")];
        let labels: Vec<String> = pools
            .iter()
            .map(|p| format!("{}（{} / {}）", p.name, p.id, p.kind))
            .collect();
        for (p, l) in pools.iter().zip(labels.iter()) {
            opts.push((&p.id, l));
        }
        body.push_str(&frow_note(
            "ストレージプール",
            &select_html("pool", &def.pool, &opts, dis),
            "VMの自前ディスクの置き場。変更すると保存時にディスクを移動します（停止中のみ）。プール作成はホスト画面の「ストレージプール」から。",
        ));
    }
    body.push_str("<input type=\"hidden\" name=\"spice_present\" value=\"1\">");
    body.push_str(&frow_note(
        "SPICEコンソール",
        &format!(
            "<label>{} 有効（Web GUIのSPICE画面から接続）</label>",
            check_input("spice_enabled", def.spice_enabled, dis)
        ),
        "既定はlocalhostのみで、Web GUIの認証済み画面からspice-html5で接続します。QXLビデオ＋ゲストのspice-vdagentでクリップボード共有、音声出力先「なし」時はSPICE音声になります。USBリダイレクトはブラウザ版では使えません（外部SPICEクライアント用にデバイスは用意します）。",
    ));
    body.push_str(&frow_note(
        "外部SPICEを許可",
        &format!(
            "<label>{} LANからSPICEクライアント（virt-viewer等）で直接接続できるようにする</label>",
            check_input("spice_external", def.spice_external, dis)
        ),
        &format!(
            "⚠ LAN内のみ。接続先は <code>ホストIP:{}</code>、専用パスワード必須です。インターネットへポート転送しないでください。",
            crate::spice::spice_port(def.id)
        ),
    ));
    body.push_str(&frow_note(
        "SPICEパスワード",
        &format!(
            "<input name=\"spice_password\" type=\"password\" maxlength=\"32\" autocomplete=\"new-password\" placeholder=\"{}\"{} style=\"width:220px\">",
            if def.spice_password.is_empty() {
                "空欄で自動生成"
            } else {
                "空欄で現在のパスワードを維持"
            },
            if dis { " disabled" } else { "" }
        ),
        "英数字8〜32文字。Web GUIのSPICE画面では自動で使われるため入力不要です（外部クライアント接続時に必要）。",
    ));
    if !def.migrated_to.is_empty() {
        body.push_str(&frow_note(
            "移行済みマーク",
            &format!(
                "<label>{} 解除する（移行先で停止を確認済みの場合のみ）</label>",
                check_input("clear_migrated", false, dis)
            ),
            &format!(
                "このVMは{}へライブマイグレーション済みです。二重起動防止のため起動できません。",
                esc(&def.migrated_to)
            ),
        ));
    }
    out.push_str(&setgroup("ビデオ", &body));

    // Sound / USB / clock.
    let mut body = String::new();
    body.push_str(&frow(
        "サウンド",
        &select_html(
            "sound",
            &def.sound,
            &[
                ("none", "なし"),
                ("hda", "Intel HD Audio (hda)"),
                ("ac97", "AC97"),
                ("sb16", "Sound Blaster 16 + PCスピーカー（DOS用）"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow(
        "USBコントローラ",
        &select_html(
            "usb",
            &def.usb,
            &[
                ("none", "なし"),
                ("uhci", "UHCI (USB 1.1)"),
                ("ehci", "EHCI (USB 2.0)"),
                ("xhci", "xHCI (USB 3.0)"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow(
        "RTC基準時刻",
        &select_html(
            "rtc_base",
            &def.rtc_base,
            &[
                ("utc", "UTC（Linux/自作OS向け）"),
                ("localtime", "ローカル時刻（Windows向け）"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow(
        "HPET",
        &format!("<label>{} 有効</label>", check_input("hpet", def.hpet, dis)),
    ));
    out.push_str(&setgroup("サウンド / USB / 時計", &body));

    // Audio output.
    let audio_devices = vm::list_audio_devices();
    let mut body = String::new();
    body.push_str(&frow_note(
        "出力先",
        &select_html(
            "audio_backend",
            &def.audio_backend,
            &[
                ("none", "なし（音声を破棄）"),
                ("host", "ホスト出力（ALSA既定デバイス）"),
                ("device", "ALSAデバイス指定"),
            ],
            dis,
        ),
        "「サウンド」で選んだゲスト音源の出力先です。ホスト出力はALSAのdefault（dmix）経由で、複数VMの音がミックスされます。",
    ));
    body.push_str(&frow_note(
        "ALSAデバイス",
        &format!(
            "<input name=\"audio_device\" value=\"{}\" placeholder=\"hw:0,0\"{} style=\"width:220px\">",
            esc(&def.audio_device),
            if dis { " disabled" } else { "" }
        ),
        &format!(
            "「ALSAデバイス指定」のときだけ使います。検出されたデバイス: {}。hw: は排他、plughw:/default は共有（dmix）です。VMごとの音量はゲスト側ミキサーで調整してください。",
            if audio_devices.is_empty() {
                "なし（サウンドカード未検出）".to_string()
            } else {
                esc(&audio_devices.join(" / "))
            }
        ),
    ));
    out.push_str(&setgroup("音声出力", &body));

    // Serial ports (RS-232C).
    let serial_devices = vm::list_serial_devices();
    let mut body = String::new();
    for i in 0..4 {
        let existing = def.serials.get(i);
        let enabled = existing.is_some();
        let backend = existing.map(|x| x.backend.as_str()).unwrap_or("device");
        let target = existing.map(|x| x.target.as_str()).unwrap_or("");
        body.push_str(&format!(
            "<div class=\"slot\"><h4>シリアルポート COM{}</h4>",
            i + 1
        ));
        body.push_str(&frow(
            "有効",
            &format!(
                "<label>{} このポートを使用する</label>",
                check_input(&format!("serial{i}_enabled"), enabled, dis)
            ),
        ));
        body.push_str(&frow(
            "バックエンド",
            &select_html(
                &format!("serial{i}_backend"),
                backend,
                &[
                    ("none", "なし"),
                    ("device", "ホストシリアルデバイス"),
                    ("tcp-listen", "TCP待ち受け"),
                    ("tcp-connect", "TCP接続"),
                    ("file", "ファイルログ"),
                    ("pty", "PTY"),
                    ("null", "null（破棄）"),
                ],
                dis,
            ),
        ));
        body.push_str(&frow_note(
            "接続先",
            &format!(
                "<input name=\"serial{i}_target\" value=\"{}\" placeholder=\"/dev/ttyUSB0 または 127.0.0.1:19001\"{} style=\"width:320px\">",
                esc(target),
                if dis { " disabled" } else { "" }
            ),
            "デバイス: /dev/ttyS0・/dev/ttyUSB0・/dev/ttyACM0 など。TCP: host:port（待ち受けは1024以上）。ファイル: VMフォルダ内のログ名。",
        ));
        body.push_str("</div>");
    }
    body.push_str(&format!(
        "<p class=\"meta\">検出されたホストシリアルデバイス: {}。</p><p class=\"meta\">注意: シリアル（chardev）接続ではモデム信号線（DCD）の状態やPPSのタイミングはゲストへ正確には伝わりません。TokiOSでGPSのPPSを使う場合は、下の「USBパススルー」でFTDIアダプタ自体をゲストへ渡してください。シリアル接続はNMEA文やコンソール用です。1つも有効にしない場合、COM1は従来どおりファイルログになります。</p>",
        if serial_devices.is_empty() {
            "なし".to_string()
        } else {
            esc(&serial_devices
                .iter()
                .map(|d| format!("{}（{}）", d.path, d.label))
                .collect::<Vec<_>>()
                .join(" / "))
        }
    ));
    out.push_str(&setgroup("シリアルポート (RS-232C)", &body));

    // Floppy drives.
    let floppy_images = vm::list_floppy();
    let mut body = String::new();
    for i in 0..2 {
        let existing = def.floppies.get(i);
        let enabled = existing.is_some();
        let current = existing.map(|x| x.image.as_str()).unwrap_or("");
        let wp = existing.map(|x| x.write_protect).unwrap_or(false);
        let mut options: Vec<(&str, &str)> = vec![("", "（空）")];
        let labels: Vec<String> = floppy_images
            .iter()
            .map(|f| format!("{}（{}）", f.name, vm::floppy_size_label(f.size_bytes)))
            .collect();
        for (f, label) in floppy_images.iter().zip(labels.iter()) {
            options.push((&f.name, label));
        }
        body.push_str(&format!(
            "<div class=\"slot\"><h4>フロッピードライブ {}</h4>",
            if i == 0 { "A:" } else { "B:" }
        ));
        body.push_str(&frow(
            "有効",
            &format!(
                "<label>{} このドライブを使用する</label>",
                check_input(&format!("floppy{i}_enabled"), enabled, dis)
            ),
        ));
        body.push_str(&frow(
            "イメージ",
            &select_html(&format!("floppy{i}_image"), current, &options, dis),
        ));
        body.push_str(&frow(
            "書き込み禁止",
            &format!(
                "<label>{} ライトプロテクト</label>",
                check_input(&format!("floppy{i}_wp"), wp, dis)
            ),
        ));
        body.push_str("</div>");
    }
    body.push_str(
        "<p class=\"meta\">イメージは「イメージ」ページのフロッピーライブラリで作成・アップロードできます。稼働中のメディア交換・取り出しはVM概要ページから行えます。起動順序でフロッピーを先頭にするとフロッピー起動します。</p>",
    );
    out.push_str(&setgroup("フロッピードライブ", &body));

    // USB passthrough.
    let usb_devices = vm::list_usb_devices();
    let mut body = String::new();
    body.push_str(&frow_note(
        "USBデバイス",
        &format!(
            "<input name=\"usb_passthrough\" value=\"{}\" placeholder=\"0403:6001\"{} style=\"width:320px\">",
            esc(&def.usb_passthrough.join(",")),
            if dis { " disabled" } else { "" }
        ),
        &format!(
            "vendor:product（例 0403:6001=FTDI、後から挿しても認識されます）または @bus:addr（例 @2:3、起動時に存在が必要）をカンマ区切りで。USBコントローラの有効化が必要です。GPS+PPS（TokiOS）ではFTDIアダプタをここで渡すのが正解です。検出されたUSBデバイス: {}",
            if usb_devices.is_empty() {
                "なし".to_string()
            } else {
                esc(&usb_devices
                    .iter()
                    .map(|d| {
                        format!(
                            "{}:{} @{}:{}（{}）",
                            d.vendor, d.product, d.bus, d.addr, d.label
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" / "))
            }
        ),
    ));
    out.push_str(&setgroup("USBパススルー", &body));

    // PCI passthrough (VFIO).
    let pci_devices = crate::hostdev::list_pci_devices();
    let virt = crate::hostdev::virt_info();
    let mut body = String::new();
    body.push_str(&format!(
        "<p class=\"meta\">IOMMU: {}。GPUは音声（.1）と一緒に。NICは役割をVM用/未使用にしてブリッジから外すと渡せます。NVMe/USBコントローラはホスト未使用のものだけ。IOMMUグループ全台を同じVMへが原則です。入れ子QEMUでは起動時に拒否されます。</p>",
        esc(&virt.summary())
    ));
    for i in 0..4 {
        let existing = def.pci_passthrough.get(i);
        let current = existing.map(|d| d.addr.as_str()).unwrap_or("");
        let mut options: Vec<(&str, &str)> = vec![("", "（なし）")];
        let labels: Vec<String> = pci_devices
            .iter()
            .map(|d| {
                format!(
                    "{}{}",
                    d.label(),
                    if d.in_use_reason.is_empty() {
                        String::new()
                    } else {
                        format!("（不可: {}）", d.in_use_reason)
                    }
                )
            })
            .collect();
        for (d, label) in pci_devices.iter().zip(labels.iter()) {
            options.push((&d.addr, label));
        }
        if !current.is_empty() && !pci_devices.iter().any(|d| d.addr == current) {
            options.push((current, current));
        }
        body.push_str(&format!(
            "<div class=\"slot\"><h4>PCIデバイス {}</h4>",
            i + 1
        ));
        body.push_str(&frow(
            "デバイス",
            &select_html(&format!("pci{i}_addr"), current, &options, dis),
        ));
        body.push_str(&frow_note(
            "ROMファイル",
            &format!(
                "<input name=\"pci{i}_romfile\" value=\"{}\" placeholder=\"（任意）gpu.rom\"{} style=\"width:220px\">",
                esc(existing.map(|d| d.romfile.as_str()).unwrap_or("")),
                if dis { " disabled" } else { "" }
            ),
            "roms/ フォルダ内のファイル名。UEFI対応GPUでは通常不要です。",
        ));
        body.push_str(&frow(
            "x-vga",
            &format!(
                "<label>{} レガシーBIOSでプライマリVGAとして渡す</label>",
                check_input(
                    &format!("pci{i}_xvga"),
                    existing.map(|d| d.x_vga).unwrap_or(false),
                    dis
                )
            ),
        ));
        body.push_str("</div>");
    }
    body.push_str(&frow_note(
        "IOMMUグループ不完全",
        &format!(
            "<label>{} グループ内の他デバイスを渡さないリスクを承知する</label>",
            check_input("pci_acs_ack", def.pci_acs_ack, dis)
        ),
        "通常はグループ全デバイスを同じVMへ渡してください。これを有効にすると不完全なグループでも起動を試みます（ACSオーバーライド相当の自己責任）。",
    ));
    out.push_str(&setgroup("PCIパススルー (VFIO)", &body));

    // Kernel direct boot + legacy timing/parallel (v0.9.0).
    {
        let mut body = String::new();
        let kernel_files: Vec<&vm::MediaFile> = media
            .iter()
            .filter(|m| matches!(m.kind, "kernel" | "disk"))
            .collect();
        for (field, label, current) in [
            ("kernel", "カーネル (-kernel)", def.kernel.as_str()),
            ("initrd", "initrd (-initrd)", def.initrd.as_str()),
        ] {
            let mut options: Vec<(&str, &str)> = vec![("", "（なし）")];
            let labels: Vec<String> = kernel_files
                .iter()
                .map(|m| format!("{}（{}）", m.name, vm::fmt_bytes(m.size_bytes)))
                .collect();
            for (m, lab) in kernel_files.iter().zip(labels.iter()) {
                options.push((&m.name, lab));
            }
            if !current.is_empty() && !kernel_files.iter().any(|m| m.name == current) {
                options.push((current, current));
            }
            body.push_str(&frow(
                label,
                &select_html(field, current, &options, dis),
            ));
        }
        body.push_str(&frow_note(
            "カーネル引数 (-append)",
            &format!(
                "<input name=\"kernel_append\" value=\"{}\" maxlength=\"512\" placeholder=\"root=md0a console=ttyS0\"{} style=\"width:100%;max-width:520px\">",
                esc(&def.kernel_append),
                if dis { " disabled" } else { "" }
            ),
            "alpha/mips/mips64/m68kはブートファームウェアが無いためカーネル直接起動が必要です（カーネル系ファイルは「イメージ」からアップロード: 拡張子なしELF/.elf/.fs/.gz等）。存在チェックは起動時。",
        ));
        body.push_str(&frow_note(
            "icount（速度調整）",
            &select_html(
                "icount",
                &def.icount,
                &[
                    ("off", "off（通常）"),
                    ("4", "shift=4"),
                    ("5", "shift=5"),
                    ("6", "shift=6（遅め・DOSゲーム向け）"),
                    ("7", "shift=7"),
                ],
                dis,
            ),
            "TCGのみ有効。指定するとKVM環境でもTCGで起動します（理由はログ/画面に表示）。",
        ));
        body.push_str(&frow_note(
            "パラレルポート (LPT1)",
            &select_html(
                "parallel",
                &def.parallel,
                &[
                    ("none", "なし"),
                    ("file", "ファイル出力（parallel.log）"),
                ],
                dis,
            ),
            "x86_64のみ。ゲストの印刷出力はVMフォルダの parallel.log に残ります。",
        ));
        out.push_str(&setgroup("カーネル直接起動 / レガシー", &body));
    }

    // Boot options.
    let mut body = String::new();
    body.push_str(&frow(
        "ファームウェア",
        &select_html(
            "firmware",
            &def.firmware,
            &[("bios", "BIOS (SeaBIOS)"), ("uefi", "UEFI (OVMF)")],
            dis,
        ),
    ));
    body.push_str(&frow(
        "起動順序",
        &select_html(
            "boot_order",
            &def.boot_order,
            &[
                ("disk,cdrom,network", "ディスク → CD/DVD → ネットワーク"),
                ("cdrom,disk,network", "CD/DVD → ディスク → ネットワーク"),
                ("floppy,disk,cdrom", "フロッピー → ディスク → CD/DVD"),
                ("disk,floppy,cdrom", "ディスク → フロッピー → CD/DVD"),
                ("disk,network", "ディスク → ネットワーク"),
                ("network,disk", "ネットワーク → ディスク"),
                ("cdrom,disk", "CD/DVD → ディスク"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow(
        "起動メニュー",
        &format!(
            "<label>{} 起動時にブートメニューを表示する</label>",
            check_input("boot_menu", def.boot_menu, dis)
        ),
    ));
    body.push_str(&frow(
        "起動遅延 (秒)",
        &num_input("boot_delay_secs", def.boot_delay_secs, 0, Some(60), dis),
    ));
    out.push_str(&setgroup("起動オプション", &body));
    // Secure Boot / TPM (v0.12.0, Windows 11 combination).
    {
        let mut body = String::new();
        body.push_str("<input type=\"hidden\" name=\"secboot_present\" value=\"1\">");
        body.push_str(&frow_note(
            "Secure Boot",
            &format!(
                "<label><input type=\"checkbox\" name=\"secure_boot\"{}{} \
onchange=\"if(!confirm('Secure Bootを切り替えるとNVRAMが作り直され、ブートエントリと登録キーは初期化されます（旧NVRAMは nvram.fd.bak に退避）。続けますか？'))this.checked=!this.checked;\"> 有効にする（Microsoftキー登録済み）</label>",
                if def.secure_boot { " checked" } else { "" },
                if dis { " disabled" } else { "" }
            ),
            "x86_64 + UEFI + q35 が必要です（保存時にファームウェアとマシンタイプを自動で合わせます）。Windows 11と署名済みLinux（shim）がそのまま起動します。切り替え時はNVRAMが作り直されます。",
        ));
        body.push_str(&frow_note(
            "TPM",
            &format!(
                "<select name=\"tpm\"{} \
onfocus=\"this.dataset.prev=this.value\" \
onchange=\"if(this.value!==this.dataset.prev&&!confirm('TPMの種類を変えると、既存のTPM状態と合わなくなる場合があります（BitLocker等は回復キーが必要になることがあります）。続けますか？'))this.value=this.dataset.prev;\">{}</select>",
                if dis { " disabled" } else { "" },
                [
                    ("none", "なし"),
                    ("tpm2-tis", "TPM 2.0（TIS、Windows 11向け・推奨）"),
                    ("tpm2-crb", "TPM 2.0（CRB）"),
                    ("tpm1.2-tis", "TPM 1.2（TIS、旧ゲスト向け）"),
                ]
                .iter()
                .map(|(value, label)| {
                    format!(
                        "<option value=\"{value}\"{}>{label}</option>",
                        if def.tpm == *value
                            || (def.tpm.is_empty() && *value == "none")
                        {
                            " selected"
                        } else {
                            ""
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join("")
            ),
            "swtpmでエミュレーションします（x86_64/i386のみ）。TPM状態はVMフォルダに保存され、TPMの同一性そのものです。Windows 11は Secure Boot 有効 + TPM 2.0 の組み合わせです。",
        ));
        out.push_str(&setgroup("Secure Boot / TPM", &body));
    }

    // Autostart.
    let mut body = String::new();
    body.push_str(&frow(
        "自動起動",
        &format!(
            "<label>{} ホスト起動時に自動起動する</label>",
            check_input("autostart", def.autostart, dis)
        ),
    ));
    body.push_str(&frow(
        "起動順序",
        &num_input("autostart_order", def.autostart_order, 0, Some(999), dis),
    ));
    body.push_str(&frow(
        "起動遅延 (秒)",
        &num_input(
            "autostart_delay_secs",
            def.autostart_delay_secs,
            0,
            Some(3600),
            dis,
        ),
    ));
    let autostart_body = body;
    // Low-latency profile (TokiOS-class time guests).
    let mut body = String::new();
    body.push_str("<input type=\"hidden\" name=\"low_latency_present\" value=\"1\">");
    body.push_str(&frow_note(
        "低遅延プロファイル",
        &format!(
            "<label>{} 有効にする（バルーン自動無効、メモリオーバーコミット時は起動拒否）</label>",
            check_input("low_latency", def.low_latency, dis)
        ),
        "TokiOSのような時刻ゲスト向け。プリセットは作成画面の「TokiOS向け低遅延で作成」か、VMページの適用ボタンから。",
    ));
    body.push_str(&frow_note(
        "CPUピン留め",
        &format!(
            "<input name=\"cpu_pin\" value=\"{}\" placeholder=\"auto / 2,3 / 空=なし\"{}>",
            esc(&def.cpu_pin),
            if dis { " disabled" } else { "" }
        ),
        "vCPUスレッドをホストコアへ固定。autoは最上位コアから割当（core0はホスト用）。全コア指定・他VMとの重複は拒否。",
    ));
    body.push_str(&frow(
        "スケジューリング",
        &select_html(
            "sched",
            &def.sched,
            &[
                ("normal", "通常"),
                ("nice", "nice -5"),
                ("fifo", "SCHED_FIFO prio10（上限付き・注意）"),
            ],
            dis,
        ),
    ));
    body.push_str(&frow(
        "メモリ",
        &format!(
            "<label>{} 事前確保+ロック</label> <label>{} Hugepages</label>",
            check_input("mem_prealloc", def.mem_prealloc, dis),
            check_input("hugepages", def.hugepages, dis)
        ),
    ));
    body.push_str(&frow(
        "ディスクIO",
        &format!(
            "<span class=\"inline-fields\"><label>{} 専用IOThread</label> {}</span>",
            check_input("iothread", def.iothread, dis),
            select_html(
                "disk_aio",
                &def.disk_aio,
                &[
                    ("threads", "AIO: threads"),
                    ("native", "AIO: native"),
                    ("io_uring", "AIO: io_uring"),
                ],
                dis,
            )
        ),
    ));
    body.push_str(&frow_note(
        "vhost-net",
        &format!(
            "<label>{} 希望する</label>",
            check_input("vhost_net", def.vhost_net, dis)
        ),
        "ブリッジ接続＋KVMのときカーネル内データパス（vhost-net）を使います。NAT/TCGでは無効です。",
    ));
    out.push_str(&setgroup("低遅延（TokiOS向け）", &body));
    // Watchdog + Wake-on-LAN.
    let mut body = String::new();
    body.push_str("<input type=\"hidden\" name=\"watchdog_present\" value=\"1\">");
    body.push_str(&frow_note(
        "ウォッチドッグ",
        &format!("<label>{} クラッシュ時に自動再起動する</label>", check_input("watchdog", def.watchdog, dis)),
        "QEMUが異常終了（クラッシュ）したときだけ再起動します。手動停止・ゲストの正常シャットダウンでは再起動しません。手動停止後は次に手動起動するまで無効です。TokiOS/SabaOSプリセットでは既定で有効です。",
    ));
    body.push_str(&frow(
        "最大再起動回数",
        &format!("<input name=\"watchdog_max_retries\" type=\"number\" min=\"0\" max=\"20\" value=\"{}\"{} style=\"width:90px\"> 回（連続クラッシュで諦めるまで）", def.watchdog_max_retries, if dis { " disabled" } else { "" }),
    ));
    body.push_str(&frow(
        "再起動間隔",
        &format!("<input name=\"watchdog_backoff_secs\" type=\"number\" min=\"1\" max=\"3600\" value=\"{}\"{} style=\"width:90px\"> 秒（失敗のたびに2倍、最大600秒。10分安定稼働でリセット）", def.watchdog_backoff_secs, if dis { " disabled" } else { "" }),
    ));
    body.push_str(&frow_note(
        "ヘルスチェック",
        &select_html("watchdog_health", &def.watchdog_health, &[
            ("process", "プロセスのみ（クラッシュ検知）"),
            ("qmp", "QMP応答（ハング検知）"),
            ("tcp", "TCPポート接続（ゲストサービス）"),
        ], dis),
        "qmp/tcpは起動60秒後から15秒ごとに確認し、3回連続失敗で強制終了して再起動します。tcpはホスト側ポート（ポートフォワード先）に接続します。",
    ));
    body.push_str(&frow(
        "TCPポート",
        &format!("<input name=\"watchdog_health_port\" type=\"number\" min=\"0\" max=\"65535\" value=\"{}\"{} style=\"width:110px\">（ヘルスチェック=tcpのとき必須。例: HTTPフォワードの8080）", def.watchdog_health_port, if dis { " disabled" } else { "" }),
    ));
    body.push_str(&frow_note(
        "Wake-on-LAN",
        &format!("<label>{} マジックパケットで起動する</label>", check_input("wol", def.wol, dis)),
        "このVMのNICのMACアドレス宛てマジックパケット（UDP 9/7番、ブロードキャスト）をホストが受けるとVMを起動します。パケットがホストのNIC/ブリッジまで届くネットワーク構成が必要です。",
    ));
    out.push_str(&setgroup("ウォッチドッグ / Wake-on-LAN", &body));
    out.push_str(&setgroup("自動起動", &autostart_body));

    // Live vCPU total for the topology inputs above.
    out.push_str(
        r#"<script>(function(){var f=document.currentScript.closest('form');if(!f)return;
function u(){var g=function(n){var e=f.querySelector('[name="'+n+'"]');return e?parseInt(e.value,10)||0:0;};
var t=f.querySelector('.cpu-total');if(t)t.textContent=g('sockets')*g('cores')*g('threads');}
['sockets','cores','threads'].forEach(function(n){var e=f.querySelector('[name="'+n+'"]');
if(e)e.addEventListener('input',u);});u();})();</script>"#,
    );
    out
}

/// Wizard additions for v0.12.0 (retro presets, Secure Boot/TPM,
/// retro ROM/cartridge) layered over wizard.js without editing
/// it: listeners run after wizard.js's own preset handler and
/// before its form-level sync, so the detailed form stays the
/// single submitted source. The server re-checks everything.
const WIZARD_EXTRA_JS: &str = r#"<script>
(function(){
var form=document.getElementById('wizard-form');
if(!form)return;
function el(id){return document.getElementById(id);}
function adv(name){
  var box=document.getElementById('wiz-advanced');
  return box?box.querySelector('[name="'+name+'"]'):null;
}
function setVal(id,v){var e=el(id);if(e)e.value=v;}
function advSet(name,v){var e=adv(name);if(e)e.value=v;}
function advCheck(name,v){var e=adv(name);if(e)e.checked=!!v;}
var RETRO={
  pc98:{ram:16,bus:'ide'},
  x68000:{ram:16,bus:'scsi'},
  msx:{ram:16,bus:'scsi'}
};
function applyRetro(key){
  var p=RETRO[key];
  if(!p)return;
  setVal('w-arch',key);
  advSet('arch',key);
  advSet('guest_os',key);
  setVal('w-cores','1');
  setVal('w-ram-num',String(p.ram));
  setVal('w-ram-range',String(p.ram));
  setVal('w-disk-bus',p.bus);
  setVal('w-nic-model','none');
  var balloon=el('w-balloon');if(balloon)balloon.checked=false;
  var arch=adv('arch');
  if(arch)arch.dispatchEvent(new Event('change',{bubbles:true}));
}
Array.prototype.slice.call(form.querySelectorAll('input[name="wizard_preset"]'))
.forEach(function(radio){
  radio.addEventListener('change',function(){
    if(RETRO[radio.value]){
      applyRetro(radio.value);
    }else if(radio.value!=='fmtowns'){
      var arch=el('w-arch');
      if(arch&&(RETRO[arch.value]||arch.value==='fmtowns')){
        arch.value='x86_64';
        advSet('arch','x86_64');
      }
    }
  });
});
var secure=el('w-secure-boot'),tpm=el('w-tpm');
function syncSecboot(){
  if(secure)advCheck('secure_boot',secure.checked);
  if(tpm)advSet('tpm',tpm.value);
  if(secure&&secure.checked)setVal('w-machine','q35');
}
if(secure)secure.addEventListener('change',syncSecboot);
if(tpm)tpm.addEventListener('change',syncSecboot);
var rom=el('w-retro-rom'),cart=el('w-retro-cart');
if(rom)rom.addEventListener('change',function(){advSet('towns_rom',rom.value);});
if(cart)cart.addEventListener('change',function(){advSet('retro_cart',cart.value);});
// A retro VM opened via ?preset= starts below the wizard's
// 16MiB RAM floor; lift the wizard field (the server clamps
// back to the machine's real RAM on save).
var arch0=el('w-arch');
if(arch0&&RETRO[arch0.value]){
  var ram=el('w-ram-num');
  if(ram&&(parseInt(ram.value,10)||0)<16)ram.value='16';
  var range=el('w-ram-range');
  if(range&&(parseInt(range.value,10)||0)<16)range.value='16';
}
})();
</script>"#;

fn create_page(req: &Request, csrf: &str) -> String {
    let cfg = vm::config_snapshot();
    let id = vm::next_free_room(&cfg);
    let media = vm::list_media_all();
    let host = vm::host_info();
    let mut def = vm::new_default(id, &format!("vm{id}"));
    let mut preset = "linux".to_string();
    let mut media_kind_sel = "none".to_string();
    let mut sel_iso = String::new();
    let mut sel_img = String::new();
    let mut sel_template = String::new();
    let mut low_latency = false;
    let mut note = String::new();

    // /create?image=<name>: boot an uploaded disk image (.img path).
    // Default copy semantics (library original preserved), UEFI,
    // guest preset inferred from the file name.
    if let Some(image) = query_get(&req.query, "image") {
        if vm::valid_media_filename(&image) && vm::media_kind(&image) == "disk" {
            if let Ok((_fmt, virtual_bytes)) = vm::media_image_info(&vm::data_dir(), &image) {
                let stem = image
                    .rsplit_once('.')
                    .map(|(a, _)| a)
                    .unwrap_or(&image)
                    .to_string();
                def.name = stem.chars().take(48).collect();
                if let Some(p) = vm::infer_guest_preset(&image) {
                    preset = p.to_string();
                    let _ = vm::apply_guest_preset(&mut def, p);
                    def.name = stem.chars().take(48).collect();
                }
                def.firmware = "uefi".into();
                if let Some(d0) = def.disks.first_mut() {
                    d0.source = image.clone();
                    d0.copy_source = true;
                    d0.size_gib = (((virtual_bytes + (1 << 30) - 1) >> 30).max(1)) as u32;
                }
                media_kind_sel = "img".into();
                sel_img = image.clone();
                note = format!(
                    "<div class=\"msg\">イメージ <b>{}</b> を起動ディスクとして作成します。既定は「コピーしてVM専用ディスクにする」ため元のファイルは保持されます。そのまま使いたい場合はステップ2で「そのまま接続」に変更してください。ファームウェアはUEFI（GPT/ESPイメージ用）が既定です。レガシーBIOSイメージの場合はステップ1で「レガシーBIOS」を選んでください。</div>",
                    esc(&image)
                );
            }
        }
    }
    if let Some(iso) = query_get(&req.query, "iso") {
        if vm::valid_media_filename(&iso) && vm::media_kind(&iso) == "iso" {
            media_kind_sel = "iso".into();
            sel_iso = iso.clone();
            if let Some(p) = vm::infer_guest_preset(&iso) {
                preset = p.to_string();
                let _ = vm::apply_guest_preset(&mut def, p);
            }
            def.cdroms = vec![iso];
            def.boot_order = "cdrom,disk,network".into();
        }
    }
    if let Some(slug) = query_get(&req.query, "template") {
        if let Some(t) = cfg.templates.iter().find(|t| t.slug == slug) {
            media_kind_sel = "template".into();
            sel_template = slug;
            def.name = t.name.clone();
            if let Some(p) = vm::infer_guest_preset(&t.name) {
                preset = p.to_string();
                let _ = vm::apply_guest_preset(&mut def, p);
                def.name = t.name.clone();
            }
            def.firmware = "uefi".into();
            if let Some(d0) = def.disks.first_mut() {
                d0.size_gib = d0.size_gib.max(t.virtual_gib.max(1));
            }
        }
    }
    if let Some(p) = query_get(&req.query, "preset") {
        if retro::is_retro_arch(&p) || p == "fmtowns" {
            preset = p.clone();
            let _ = vm::apply_guest_preset(&mut def, &p);
            def.arch = p.clone();
            def.guest_os = p.clone();
            if let Some(spec) = retro::spec_for_arch(&p) {
                def.ram_mib = spec.ram_mib;
                def.cores = 1;
                def.vcpu = 1;
                note = format!(
                    "<div class=\"msg\">{}プリセットで作成します。{}</div>",
                    esc(spec.label),
                    esc(spec.rom_hint)
                );
            }
        }
    }
    if query_get(&req.query, "preset").as_deref() == Some("lowlatency") {
        preset = "tokios".into();
        low_latency = true;
        let _ = vm::apply_guest_preset(&mut def, "tokios");
        vm::apply_low_latency_preset(&mut def);
        note = "<div class=\"msg\">TokiOS向け低遅延プリセットで作成します。GPS用FTDIは作成後に設定のUSBパススルーへ追加してください。</div>".into();
    } else if media_kind_sel == "none" && !retro::is_retro_arch(&preset) && preset != "fmtowns" {
        let _ = vm::apply_guest_preset(&mut def, &preset);
        def.name = format!("vm{id}");
    }
    def.normalize();

    let used_ids = cfg
        .vms
        .iter()
        .map(|v| v.id.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let isos: Vec<&vm::MediaFile> = media.iter().filter(|m| m.kind == "iso").collect();
    let imgs: Vec<&vm::MediaFile> = media.iter().filter(|m| m.kind == "disk").collect();
    let media_options = |list: &[&vm::MediaFile], selected: &str| -> String {
        let mut out = String::from("<option value=\"\">（選択してください）</option>");
        for m in list {
            out.push_str(&format!(
                "<option value=\"{}\"{}>{}（{}）</option>",
                esc(&m.name),
                if m.name == selected { " selected" } else { "" },
                esc(&m.name),
                vm::fmt_bytes(m.size_bytes)
            ));
        }
        out
    };
    let mut template_options = String::from("<option value=\"\">（選択してください）</option>");
    for t in &cfg.templates {
        template_options.push_str(&format!(
            "<option value=\"{}\"{}>{}（{} / {} GiB）</option>",
            esc(&t.slug),
            if t.slug == sel_template {
                " selected"
            } else {
                ""
            },
            esc(&t.name),
            esc(&t.slug),
            t.virtual_gib
        ));
    }
    // Quick-create media select: kind:name in one control.
    let mut quick_media = String::from("<option value=\"none:\">なし（空のディスク）</option>");
    for m in media.iter().filter(|m| matches!(m.kind, "iso" | "disk")) {
        let kind = if m.kind == "iso" { "iso" } else { "img" };
        quick_media.push_str(&format!(
            "<option value=\"{}:{}\">{}: {}（{}）</option>",
            kind,
            esc(&m.name),
            if kind == "iso" { "ISO" } else { "イメージ" },
            esc(&m.name),
            vm::fmt_bytes(m.size_bytes)
        ));
    }
    for t in &cfg.templates {
        quick_media.push_str(&format!(
            "<option value=\"template:{}\">テンプレート: {}（{} GiB）</option>",
            esc(&t.slug),
            esc(&t.name),
            t.virtual_gib
        ));
    }

    let preset_cards = [
        ("tokios", "◷", "TokiOS", "UEFI / 2 vCPU / 512MiB / virtio"),
        ("sabaos", "▤", "SabaOS", "UEFI / 2 vCPU / 1GiB / virtio"),
        ("linux", "◆", "Linux", "UEFI / 2 vCPU / 2GiB / virtio"),
        ("windows", "⊞", "Windows", "UEFI / 2 vCPU / 4GiB / SATA+e1000（Win11はSecure Boot+TPMを有効化）"),
        ("freebsd", "●", "FreeBSD", "UEFI / 2 vCPU / 2GiB / virtio"),
        ("legacy", "▦", "レガシーBIOS", "BIOS / 1 vCPU / 512MiB / IDE"),
        ("dos", "⌨", "DOS（レガシー）", "BIOS / 1 vCPU / 64MiB / IDE / NE2000 ISA / SB16"),
        ("fmtowns", "▣", "FM TOWNS", "MAME fmtowns / 4MiB / CD+フロッピー+SCSI HDD / ROM持ち込み"),
        ("pc98", "▥", "PC-98", "DOSBox-X pc98 / 16MiB / ROM不要（任意で持ち込み）"),
        ("x68000", "▦", "X68000", "MAME x68kxvi / 4MiB / ROM持ち込み必須"),
        ("msx", "▧", "MSX", "MAME nms8250 / C-BIOS同梱 / カートリッジ・フロッピー"),
        ("other", "○", "その他", "UEFI / 2 vCPU / 2GiB / virtio"),
    ]
    .iter()
    .map(|(key, icon, label, desc)| {
        format!(
            "<label class=\"preset-card\"><span class=\"icon\">{icon}</span>\
<input type=\"radio\" name=\"wizard_preset\" value=\"{key}\"{}><b>{label}</b><span>{desc}</span></label>",
            if *key == preset { " checked" } else { "" }
        )
    })
    .collect::<Vec<_>>()
    .join("");
    let media_cards = [
        ("none", "○", "メディアなし", "空のディスクで作成"),
        ("iso", "◎", "ISOイメージ", "CD/DVDからインストール"),
        ("img", "▭", "ディスクイメージ", ".img等を起動ディスクに"),
        ("template", "⧉", "テンプレート", "登録済みテンプレートをクローン"),
    ]
    .iter()
    .map(|(key, icon, label, desc)| {
        format!(
            "<label class=\"preset-card\"><span class=\"icon\">{icon}</span>\
<input type=\"radio\" name=\"wizard_media_kind\" value=\"{key}\"{}><b>{label}</b><span>{desc}</span></label>",
            if *key == media_kind_sel { " checked" } else { "" }
        )
    })
    .collect::<Vec<_>>()
    .join("");
    let step_labels = [
        "一般",
        "OS / メディア",
        "ディスク",
        "CPU",
        "メモリ",
        "ネットワーク",
        "確認",
    ];
    let tabs = step_labels
        .iter()
        .enumerate()
        .map(|(i, label)| {
            format!(
                "<button type=\"button\" class=\"wiz-tab{}\" data-step=\"{i}\" aria-selected=\"{}\"><span class=\"n\">{}</span>{label}</button>",
                if i == 0 { " active" } else { "" },
                i == 0,
                i + 1
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let errors = (0..7)
        .map(|i| format!("<div class=\"wiz-error\" id=\"wiz-error-{i}\" role=\"alert\"></div>"))
        .collect::<Vec<_>>()
        .join("");
    let d0 = def.disks.first().cloned().unwrap_or(vm::DiskDef {
        size_gib: 16,
        bus: "virtio".into(),
        cache: "writeback".into(),
        discard: true,
        source: String::new(),
        format: String::new(),
        readonly: false,
        copy_source: false,
    });
    let nic0 = def
        .nics
        .first()
        .cloned()
        .unwrap_or(vm::NicDef::nat("virtio"));
    let forwards = vm::render_forwards(&nic0.forwards);

    let inner = format!(
        "{flash}<h1>仮想マシンの作成</h1>\
<p class=\"sub\">ステップ形式で作成します。既定値のまま「次へ」を押していくだけで作成できます。詳細項目は最後のステップの「詳細設定」にあります。</p>{note}\
<div class=\"card\" id=\"quick\"><h2>クイック作成</h2>\
<p class=\"meta\">名前とメディアとサイズだけ選べば作成できます（ゲストOSはメディア名から推定）。</p>\
<form method=\"post\" action=\"/vm/create\">{csrf}<input type=\"hidden\" name=\"quick\" value=\"1\">\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\
<div class=\"quick-grid\">\
<div class=\"frow\"><label>名前（空欄で自動）</label><div><input name=\"quick_name\" maxlength=\"48\" placeholder=\"vm{id}\" style=\"width:200px\"></div></div>\
<div class=\"frow\"><label>メディア</label><div><select name=\"quick_media\" style=\"max-width:340px\">{quick_media}</select></div></div>\
<div class=\"frow\"><label>サイズ</label><div><select name=\"quick_size\">\
<option value=\"small\">小（1 vCPU / 512MiB / 8GiB）</option>\
<option value=\"medium\" selected>中（2 vCPU / 2GiB / 16GiB）</option>\
<option value=\"large\">大（4 vCPU / 4GiB / 32GiB）</option></select></div></div>\
<div class=\"frow\"><label>オプション</label><div><label><input type=\"checkbox\" name=\"start_after\"> 作成後に起動</label></div></div>\
<button class=\"primary\" type=\"submit\">クイック作成</button></div></form></div>\
<div class=\"card\"><h2>作成ウィザード</h2>\
<form id=\"wizard-form\" method=\"post\" action=\"/vm/create\" data-used-ids=\"{used_ids}\" data-host-ram=\"{host_ram}\">\
{csrf}<input type=\"hidden\" name=\"wizard\" value=\"1\">\
<div class=\"wiz-tabs\" role=\"tablist\">{tabs}</div>{errors}\
<section class=\"wiz-step\" data-step=\"0\"><h2>1. 一般</h2>\
{f_id}{f_name}\
<div class=\"frow\"><label>ゲストOSプリセット</label><div><div class=\"preset-grid\">{preset_cards}</div>\
<p class=\"meta\">選ぶとファームウェア・CPU・メモリ・ディスク/NICバス・ビデオがおすすめ値になります。後のステップで変更できます。</p></div></div>\
{f_arch}{f_secboot}\
<div class=\"frow\"><label>低遅延プロファイル</label><div><label><input type=\"checkbox\" id=\"w-lowlatency\" name=\"wizard_lowlatency\"{low_checked}> TokiOS向け低遅延を有効にする（CPUピン留め・バルーン無効・IOThread等）</label></div></div>\
</section>\
<section class=\"wiz-step\" data-step=\"1\"><h2>2. OS / メディア</h2>\
<div class=\"media-cards\">{media_cards}</div>\
<div class=\"wiz-media-pane\" data-kind=\"none\"><p class=\"meta\">メディアなしで作成します。後からVM設定でISOやイメージを装着できます。</p></div>\
<div class=\"wiz-media-pane\" data-kind=\"iso\">{f_iso}<p class=\"meta\">ISOから起動してゲストOSをインストールします。</p></div>\
<div class=\"wiz-media-pane\" data-kind=\"img\">{f_img}{f_img_mode}\
<p class=\"meta\">SabaOS / TokiOS の .img はここで起動ディスクにします。既定はコピーしてVM専用化し、元のファイルは保持されます。</p></div>\
<div class=\"wiz-media-pane\" data-kind=\"template\">{f_template}<p class=\"meta\">テンプレートをクローンして作成します。ディスク容量はステップ3で拡大できます。</p></div>\
{f_retro}\
<p class=\"meta\">メディアがまだ無い場合は <a href=\"/media\" target=\"_blank\" rel=\"noopener\">イメージ（アップロード）</a> を別タブで開いてアップロードし、このページを再読み込みしてください。</p>\
</section>\
<section class=\"wiz-step\" data-step=\"2\"><h2>3. ディスク</h2>{f_disk_size}{f_disk_bus}{f_disk_cache}\
<p class=\"meta\">ディスクイメージ／テンプレート選択時は容量がイメージの仮想容量以上になります。追加ディスクは確認ステップの詳細設定から。</p></section>\
<section class=\"wiz-step\" data-step=\"3\"><h2>4. CPU</h2>{f_cores}{f_cpu_model}{f_machine}{f_nested}\
<details><summary>詳細設定（トポロジ）</summary>{f_sockets}{f_threads}</details></section>\
<section class=\"wiz-step\" data-step=\"4\"><h2>5. メモリ</h2>{f_ram}{f_balloon}\
<p class=\"meta\">ホスト搭載メモリ: {host_ram} MiB。入れ子QEMU（スターター）では小さめが無難です。</p></section>\
<section class=\"wiz-step\" data-step=\"5\"><h2>6. ネットワーク</h2>{f_nic_model}{f_nic_conn}{f_nic_mode}{f_nic_bridge}{f_forwards}\
<p class=\"meta\">ゲストは user-mode NAT です。外部から入るにはポート転送を設定してください。</p></section>\
<section class=\"wiz-step\" data-step=\"6\"><h2>7. 確認</h2>\
<table class=\"kv\"><tbody id=\"wiz-summary\"></tbody></table>\
<div class=\"frow\"><label>作成後</label><div><label><input type=\"checkbox\" name=\"start_after\"> 作成後に起動する</label></div></div>\
<details id=\"wiz-advanced\"><summary>詳細設定（全項目）</summary>\
<p class=\"meta\">従来の詳細設定フォームです。ウィザードの入力と同期しています。追加ディスク/NIC、シリアル、フロッピー、USBパススルー、音声出力、自動起動などはここで設定できます。</p>\
{advanced}</details></section>\
<div class=\"wiz-nav\"><button type=\"button\" id=\"wiz-back\" disabled>戻る</button>\
<a class=\"btn\" href=\"/\">キャンセル</a><span class=\"spacer\"></span>\
<button type=\"button\" id=\"wiz-next\" class=\"primary\">次へ</button>\
<button type=\"submit\" id=\"wiz-finish\" class=\"primary\" style=\"display:none\">完了（作成）</button></div>\
<noscript><style>.wiz-step{{display:block!important}}.wiz-nav #wiz-next{{display:none}}#wiz-finish{{display:inline-block!important}}</style>\
<p class=\"meta\">JavaScript無効時は全ステップを表示します。最後の「完了（作成）」で作成できます。</p></noscript>\
</form></div>\
<script>{wizard_js}</script>{wizard_extra_js}",
        flash = flash_html(req),
        csrf = csrf_input(csrf),
        id = id,
        host_ram = host.mem_total_mib,
        low_checked = if low_latency { " checked" } else { "" },
        f_id = frow_note(
            "VM ID（100〜999）",
            &format!(
                "<input id=\"w-id\" name=\"id\" type=\"number\" min=\"100\" max=\"999\" value=\"{id}\" required style=\"width:110px\">"
            ),
            "空いている次のIDを自動提案しています。",
        ),
        f_name = frow(
            "名前",
            &format!(
                "<input id=\"w-name\" value=\"{}\" maxlength=\"48\" required style=\"width:280px\">",
                esc(&def.name)
            ),
        ),
        f_iso = frow(
            "ISOイメージ",
            &format!(
                "<select id=\"w-iso\" style=\"max-width:480px\">{}</select>",
                media_options(&isos, &sel_iso)
            ),
        ),
        f_img = frow(
            "ディスクイメージ (.img等)",
            &format!(
                "<select id=\"w-img\" style=\"max-width:480px\">{}</select>",
                media_options(&imgs, &sel_img)
            ),
        ),
        f_img_mode = frow(
            "イメージの扱い",
            &format!(
                "<span class=\"inline-fields\"><select id=\"w-img-mode\">\
<option value=\"copy\"{}>コピーしてVM専用ディスクにする（元は保持）</option>\
<option value=\"attach\"{}>そのまま接続（ライブラリのファイルを直接使用）</option></select>\
<label><input type=\"checkbox\" id=\"w-img-readonly\"{}> 読み取り専用で接続</label></span>",
                if d0.copy_source { " selected" } else { "" },
                if d0.copy_source { "" } else { " selected" },
                if d0.readonly { " checked" } else { "" },
            ),
        ),
        f_template = frow(
            "テンプレート",
            &format!(
                "<select id=\"w-template\" name=\"slug\" style=\"max-width:480px\">{template_options}</select>"
            ),
        ),
        f_disk_size = frow_note(
            "容量 (GiB)",
            &format!(
                "<input type=\"range\" id=\"w-disk-size-range\" min=\"1\" max=\"256\" step=\"1\" value=\"{}\"> \
<input id=\"w-disk-size-num\" type=\"number\" min=\"1\" max=\"4096\" value=\"{}\" style=\"width:110px\"> GiB \
<span class=\"inline-fields\"><button type=\"button\" data-size-preset=\"small\">小</button>\
<button type=\"button\" data-size-preset=\"medium\">中</button>\
<button type=\"button\" data-size-preset=\"large\">大</button></span>",
                d0.size_gib.min(256),
                d0.size_gib
            ),
            "サイズボタンはCPU/メモリも合わせて変更します。",
        ),
        f_disk_bus = frow(
            "バス",
            &select_html(
                "w-disk-bus",
                &d0.bus,
                &[
                    ("virtio", "virtio（高速・Linux/自作OS向け）"),
                    ("sata", "SATA (AHCI)（Windows向け）"),
                    ("ide", "IDE（互換性優先）"),
                    ("scsi", "SCSI (virtio-scsi)"),
                    ("none", "なし（ディスク無し組み込みアーキ）"),
                ],
                false,
            )
            .replace("name=\"w-disk-bus\"", "id=\"w-disk-bus\""),
        ),
        f_disk_cache = frow(
            "キャッシュ",
            &select_html(
                "w-disk-cache",
                &d0.cache,
                &[
                    ("writeback", "writeback（標準）"),
                    ("none", "none（ホストキャッシュなし・低遅延向け）"),
                    ("writethrough", "writethrough"),
                    ("unsafe", "unsafe（高速・停電時に破損の恐れ）"),
                ],
                false,
            )
            .replace("name=\"w-disk-cache\"", "id=\"w-disk-cache\""),
        ),
        f_arch = {
            let opts: Vec<(&str, &str)> = vm::ARCHES.iter().map(|a| (a.id, a.label)).collect();
            frow_note("アーキテクチャ",
                &select_html("w-arch", &def.arch, &opts, false)
                    .replace("name=\"w-arch\"", "id=\"w-arch\""),
                "x86_64/i386以外はTCGエミュレーション（実機の概ね1/5〜1/20速度）。マシン/ファームウェア/デバイスはアーキ用プリセットが自動適用されます。")
        },
        f_cores = frow_note(
            "コア数",
            &format!(
                "<span class=\"stepper\"><button type=\"button\" data-step-target=\"w-cores\" data-delta=\"-1\" aria-label=\"コアを減らす\">−</button>\
<input id=\"w-cores\" type=\"number\" min=\"1\" max=\"64\" value=\"{}\" style=\"width:80px\">\
<button type=\"button\" data-step-target=\"w-cores\" data-delta=\"1\" aria-label=\"コアを増やす\">＋</button></span> \
<span class=\"meta\">合計 <b id=\"w-cpu-total\">{}</b> vCPU（ホスト {} コア）</span>",
                def.cores, def.vcpu, host.cpu_count
            ),
            "ソケット/スレッド構成は下の詳細設定で変更できます。",
        ),
        f_cpu_model = frow(
            "CPUモデル",
            &select_html(
                "w-cpu-model",
                &def.cpu_model,
                &[
                    ("auto", "自動（KVM: host / TCG: qemu64）"),
                    ("host", "host（KVMのみ）"),
                    ("qemu64", "qemu64"),
                    ("Nehalem", "Nehalem"),
                    ("SandyBridge", "SandyBridge"),
                    ("Haswell", "Haswell"),
                    ("486", "486（DOS用・TCG）"),
                    ("pentium", "Pentium（DOS用・TCG）"),
                    ("pentium2", "Pentium II（DOS用・TCG）"),
                    ("pentium3", "Pentium III（TCG）"),
                    ("qemu32", "qemu32（TCG）"),
                ],
                false,
            )
            .replace("name=\"w-cpu-model\"", "id=\"w-cpu-model\""),
        ),
        f_machine = frow_note(
            "マシンタイプ",
            &select_html(
                "w-machine",
                &def.machine,
                &[
                    ("pc", "pc (i440FX、標準)"),
                    ("q35", "q35（GPUパススルー向け）"),
                ],
                false,
            )
            .replace("name=\"w-machine\"", "id=\"w-machine\""),
            "GPUパススルーを使う場合はq35。PCIデバイスの選択は詳細設定の「PCIパススルー」で行います。",
        ),
        f_nested = frow_note(
            "ゲスト内仮想化",
            &format!(
                "<label><input type=\"checkbox\" id=\"w-nested\"{}> 仮想化命令（VT-x/AMD-V）をゲストへ渡す</label>",
                if def.nested_virt { " checked" } else { "" }
            ),
            &format!("KVM＋nested有効時のみ。現在のホスト: {}", esc(&crate::hostdev::virt_info().summary())),
        ),
        f_sockets = frow(
            "ソケット数",
            &format!(
                "<input id=\"w-sockets\" type=\"number\" min=\"1\" max=\"16\" value=\"{}\" style=\"width:110px\">",
                def.sockets
            ),
        ),
        f_threads = frow(
            "スレッド/コア",
            &format!(
                "<input id=\"w-threads\" type=\"number\" min=\"1\" max=\"8\" value=\"{}\" style=\"width:110px\">",
                def.threads
            ),
        ),
        f_ram = frow_note(
            "メモリ",
            &format!(
                "<input type=\"range\" id=\"w-ram-range\" min=\"16\" max=\"16384\" step=\"16\" value=\"{}\"> \
<input id=\"w-ram-num\" type=\"number\" min=\"16\" max=\"262144\" step=\"64\" value=\"{}\" style=\"width:110px\"> MiB \
<b id=\"w-ram-gib\"></b>",
                def.ram_mib.clamp(16, 16384),
                def.ram_mib
            ),
            "スライダーは16GiBまで、数値入力でそれ以上も指定できます。",
        ),
        f_balloon = frow(
            "バルーンドライバ",
            &format!(
                "<label><input type=\"checkbox\" id=\"w-balloon\"{}> 有効（virtio-balloon）</label>",
                if def.balloon { " checked" } else { "" }
            ),
        ),
        f_nic_model = frow(
            "モデル",
            &select_html(
                "w-nic-model",
                &nic0.model,
                &[
                    ("virtio", "virtio-net（高速・Linux/自作OS向け）"),
                    ("e1000", "e1000（互換性優先）"),
                    ("rtl8139", "rtl8139（旧OS向け）"),
                    ("ne2k_isa", "NE2000 ISA（DOS用、0x300/IRQ9）"),
                    ("ne2k_pci", "NE2000 PCI"),
                    ("pcnet", "PCnet（Malta等）"),
                    ("sungem", "Sungem（ppc mac99）"),
                    ("sunhme", "Sun HME（sparc64）"),
                    ("lance", "LANCE（sparc SS-5内蔵）"),
                    ("onboard", "オンボード（MicroBlaze）"),
                    ("none", "なし（NIC無し組み込みアーキ）"),
                ],
                false,
            )
            .replace("name=\"w-nic-model\"", "id=\"w-nic-model\""),
        ),
        f_nic_conn = frow(
            "接続",
            &format!(
                "<label><input type=\"checkbox\" id=\"w-nic-connected\"{}> 起動時に接続する</label>",
                if nic0.connected { " checked" } else { "" }
            ),
        ),
        f_nic_mode = frow_note(
            "接続方式",
            &select_html(
                "w-nic-mode",
                &nic0.mode,
                &[
                    ("nat", "NAT（ポート転送可）"),
                    ("bridge", "ブリッジ（LANへ直接接続）"),
                ],
                false,
            )
            .replace("name=\"w-nic-mode\"", "id=\"w-nic-mode\""),
            "ブリッジではゲストがLAN上の1台として見えます。ポート転送は使えません。",
        ),
        f_nic_bridge = frow_note(
            "ブリッジ / VLAN",
            &format!(
                "<span class=\"inline-fields\">{} VLAN ID <input id=\"w-nic-vlan\" type=\"number\" min=\"0\" max=\"4094\" value=\"{}\" style=\"width:90px\"></span>",
                {
                    let names: Vec<String> = crate::settings::get()
                        .bridges
                        .iter()
                        .map(|b| b.name.clone())
                        .collect();
                    let mut opts: Vec<(&str, &str)> = vec![("vmbr0", "vmbr0")];
                    for n in &names {
                        if n != "vmbr0" {
                            opts.push((n, n));
                        }
                    }
                    select_html(
                        "w-nic-bridge",
                        if nic0.bridge.is_empty() { "vmbr0" } else { &nic0.bridge },
                        &opts,
                        false,
                    )
                    .replace("name=\"w-nic-bridge\"", "id=\"w-nic-bridge\"")
                },
                nic0.vlan
            ),
            "ブリッジはホストページで作成します。VLAN 0=タグなし。",
        ),
        f_forwards = frow_note(
            "ポート転送",
            &format!(
                "<input id=\"w-forwards\" value=\"{}\" placeholder=\"tcp:8080:80\" style=\"width:320px\"> \
<span class=\"inline-fields\"><button type=\"button\" data-forward=\"tcp:2222:22\">SSH</button>\
<button type=\"button\" data-forward=\"tcp:8080:80\">HTTP</button>\
<button type=\"button\" data-forward=\"tcp:8443:443\">HTTPS</button></span>",
                esc(&forwards)
            ),
            "ホスト→ゲスト転送。例 tcp:8080:80, tcp:2222:22。ボタンでクイック追加できます。",
        ),
        f_secboot = frow_note(
            "Secure Boot / TPM",
            "<span class=\"inline-fields\">\
<label><input type=\"checkbox\" id=\"w-secure-boot\"> Secure Bootを有効にする</label>\
<select id=\"w-tpm\"><option value=\"none\">TPMなし</option>\
<option value=\"tpm2-tis\">TPM 2.0（TIS）</option>\
<option value=\"tpm2-crb\">TPM 2.0（CRB）</option>\
<option value=\"tpm1.2-tis\">TPM 1.2（TIS）</option></select></span>",
            "Windows 11は Secure Boot 有効 + TPM 2.0 が必要です（x86_64のみ。保存時にUEFI+q35へ自動で合わせます）。詳細は確認ステップの詳細設定でも変更できます。",
        ),
        f_retro = {
            let rom_opts = media_options(
                &media.iter().filter(|m| m.kind == "rom").collect::<Vec<_>>(),
                &def.towns_rom,
            );
            let cart_opts = media_options(&media.iter().filter(|m| m.kind == "cart" || m.name.to_lowercase().ends_with(".bin")).collect::<Vec<_>>(), &def.retro_cart);
            format!(
                "{}{}",
                frow_note(
                    "<span class=\"retro-rom-label\">レトロROM</span>",
                    &format!("<select id=\"w-retro-rom\" style=\"max-width:480px\">{rom_opts}</select>"),
                    "<span class=\"retro-rom-note\">FM TOWNS/X68000はROM持ち込み必須、PC-98は任意、MSXは同梱C-BIOSで起動できます（実機BIOSも持ち込み可）。ROM zipは「イメージ」へアップロードしてください。</span>",
                ),
                frow_note(
                    "カートリッジ（MSX）",
                    &format!("<select id=\"w-retro-cart\" style=\"max-width:480px\">{cart_opts}</select>"),
                    "MSXのカートリッジイメージ（.rom/.mx1等）。他のレトロ機では使いません。",
                )
            )
        },
        wizard_extra_js = WIZARD_EXTRA_JS,
        advanced = vm_form_fields(&def, &media, VmFormMode::Create),
        wizard_js = include_str!("wizard.js"),
    );
    page_at("仮想マシンの作成", "create", &inner)
}

fn vm_page(id: u32, req: &Request, csrf: &str) -> Option<String> {
    let status = vm::statuses().into_iter().find(|s| s.def.id == id)?;
    let def = &status.def;
    let ip = state::shared()
        .ip
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "<ホストIP>".into());
    let qmp_status = if status.running {
        vm::vm_qmp_status(id).unwrap_or_else(|| "?".into())
    } else {
        "-".into()
    };
    let mut inner = flash_html(req);
    inner.push_str(&format!(
        "<h1>{}</h1><p class=\"sub\">ID {} / {}</p>\
<div class=\"tabs\"><a class=\"active\" href=\"#summary\">概要</a>\
<a href=\"#console\">コンソール</a><a href=\"#firewall\">ファイアウォール</a><a href=\"#secboot\">Secure Boot/TPM</a><a href=\"#snapshots\">スナップショット</a>\
<a href=\"#settings\">設定</a></div>",
        esc(&def.name),
        def.id,
        status_dot(status.running),
    ));
    // Power actions + summary.
    let btn = |action: &str, label: &str, class: &str, disabled: bool| {
        format!(
            "<form class=\"inline\" method=\"post\" action=\"/vm/action\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\
<button class=\"{class}\" name=\"action\" value=\"{action}\"{}>{label}</button></form>",
            csrf_input(csrf),
            if disabled { " disabled" } else { "" }
        )
    };
    let macs = (0..def.nics.len().max(1))
        .map(|i| {
            let nic = def.nics.get(i);
            let mac = match nic {
                Some(n) if !n.mac.is_empty() => n.mac.clone(),
                _ => def.mac_for(i),
            };
            format!("{}: <code>{}</code>", i + 1, esc(&mac))
        })
        .collect::<Vec<_>>()
        .join(" / ");
    inner.push_str(&format!(
        "<div class=\"card\" id=\"summary\"><h2>概要</h2>\
<div class=\"actions\" style=\"margin-bottom:12px\">{}{}{}{}{}{}</div>\
<table class=\"kv\">\
<tr><th>状態</th><td>{}（QMP: {}）</td></tr>\
<tr><th>アーキテクチャ</th><td>{}</td></tr>\
<tr><th>ゲストOS</th><td>{}</td></tr>\
<tr><th>CPU</th><td>{} vCPU（{}ソケット × {}コア × {}スレッド / {}）</td></tr>\
<tr><th>メモリ</th><td>{} MiB{}</td></tr>\
<tr><th>ファームウェア</th><td>{}</td></tr>\
<tr><th>アクセラレーション</th><td>{}</td></tr>\
<tr><th>pid</th><td>{}</td></tr>\
<tr><th>MACアドレス</th><td>{macs}</td></tr>\
<tr><th>VNC</th><td>{}</td></tr>\
{}</table></div>",
        btn("start", "パワーオン", "primary", status.running),
        btn("shutdown", "シャットダウン (ACPI)", "", !status.running),
        btn("reboot", "リセット", "", !status.running),
        btn("pause", "一時停止", "", !status.running),
        btn("resume", "再開", "", !status.running),
        btn("force", "強制パワーオフ", "danger", !status.running),
        status_dot(status.running),
        esc(&qmp_status),
format!("{}（{}）", esc(&vm::arch_label(&def.arch)),
            match def.arch.as_str() { "x86_64" | "i386" => "KVM可", "fmtowns" => "MAME fmtowns", "pc98" => "DOSBox-X pc98", "x68000" => "MAME x68000", "msx" => "MAME MSX2", _ => "TCGエミュレーション" }),
        esc(&guest_os_label(&def.guest_os)),
        def.vcpu,
        def.sockets,
        def.cores,
        def.threads,
        esc(&def.cpu_model),
        def.ram_mib,
        if def.balloon {
            "（バルーン有効）"
        } else {
            ""
        },
        if def.firmware == "uefi" {
            "UEFI"
        } else {
            "BIOS"
        },
        status.accel.to_uppercase(),
        status
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into()),
        if def.vnc_enabled && def.vnc_external {
            // Copyable connection target. While running, the
            // actual bind recorded at start wins; stopped, show
            // what the next start will bind.
            let host_ip = state::shared()
                .ip
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "<ホストIP>".into());
            let addr = if status.running && !status.vnc_bind.is_empty() {
                if status.vnc_bind == "0.0.0.0" {
                    host_ip.clone()
                } else {
                    status.vnc_bind.clone()
                }
            } else if def.vnc_bind == "all" {
                host_ip.clone()
            } else {
                host_ip.clone()
            };
            format!(
                "外部VNC有効: <code>{addr}:{}</code>（専用パスワード、LAN内のみ）\
<form class=\"inline\" method=\"post\" action=\"/vm/vnc-password\">{}<input type=\"hidden\" name=\"id\" value=\"{id}\"><button type=\"submit\">パスワード再生成</button></form>",
                def.vnc_port(),
                csrf_input(csrf)
            )
        } else if def.vnc_enabled {
            format!(
                "<code>127.0.0.1:{}</code>（localhostのみ。コンソールはWeb GUI/本体内蔵。外部クライアント接続は設定の「外部VNCを許可」で有効化）",
                def.vnc_port()
            )
        } else {
            "無効".to_string()
        },
        {
            let mut rows = String::new();
            if !def.serials.is_empty() {
                let list = def
                    .serials
                    .iter()
                    .enumerate()
                    .map(|(i, x)| format!("COM{}: {} {}", i + 1, esc(&x.backend), esc(&x.target)))
                    .collect::<Vec<_>>()
                    .join(" / ");
                rows.push_str(&format!("<tr><th>シリアル</th><td>{list}</td></tr>"));
            }
            if !def.floppies.is_empty() {
                let list = def
                    .floppies
                    .iter()
                    .enumerate()
                    .map(|(i, x)| {
                        format!(
                            "{}: {}{}",
                            if i == 0 { "A:" } else { "B:" },
                            if x.image.is_empty() {
                                "（空）".to_string()
                            } else {
                                esc(&x.image)
                            },
                            if x.write_protect {
                                "（書込禁止）"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" / ");
                rows.push_str(&format!("<tr><th>フロッピー</th><td>{list}</td></tr>"));
            }
            rows.push_str(&format!(
                "<tr><th>音声出力</th><td>{}（{}）{}</td></tr>",
                esc(&def.sound),
                esc(&def.audio_backend),
                if def.audio_device.is_empty() {
                    String::new()
                } else {
                    format!(" {}", esc(&def.audio_device))
                }
            ));
            if !def.usb_passthrough.is_empty() {
                rows.push_str(&format!(
                    "<tr><th>USBパススルー</th><td>{}</td></tr>",
                    esc(&def.usb_passthrough.join(", "))
                ));
            }
            if !def.notes.is_empty() {
                rows.push_str(&format!(
                    "<tr><th>メモ</th><td>{}</td></tr>",
                    esc(&def.notes)
                ));
            }
            rows
        },
    ));
    inner.push_str(&vm_ops_card(id, def, status.running, csrf));
    inner.push_str(&vm_firewall_card(id, def, csrf));
    inner.push_str(&vm_secboot_card(id, def, status.running, csrf));
    // Floppy media change (works while running).
    if !def.floppies.is_empty() {
        let images = vm::list_floppy();
        let mut forms = String::new();
        for (unit, floppy) in def.floppies.iter().enumerate() {
            let mut options = format!("<option value=\"\">（取り出す）</option>");
            for f in &images {
                options.push_str(&format!(
                    "<option value=\"{}\"{}>{}（{}）</option>",
                    esc(&f.name),
                    if f.name == floppy.image {
                        " selected"
                    } else {
                        ""
                    },
                    esc(&f.name),
                    vm::floppy_size_label(f.size_bytes)
                ));
            }
            forms.push_str(&format!(
                "<form method=\"post\" action=\"/vm/floppy\" class=\"inline-fields\" style=\"margin:6px 0\">{}<input type=\"hidden\" name=\"id\" value=\"{id}\"><input type=\"hidden\" name=\"unit\" value=\"{unit}\"><label>フロッピー{} <select name=\"image\">{options}</select></label><button type=\"submit\">メディア交換</button></form>",
                csrf_input(csrf),
                if unit == 0 { "A:" } else { "B:" }
            ));
        }
        inner.push_str(&format!(
            "<div class=\"card\" id=\"floppy\"><h2>フロッピーメディア</h2>{forms}<p class=\"meta\">稼働中でも交換・取り出しできます。設定にも保存されます。</p></div>"
        ));
    }
    // Console: live RFB over WebSocket (no reload, no polling),
    // with the old screenshot + key buttons as a fallback.
    if status.running && def.vnc_enabled {
        inner.push_str(&format!(
            "<div class=\"card\" id=\"console\"><h2>コンソール（リアルタイム）</h2>\\
<div class=\"live-console\" id=\"live-console\" tabindex=\"0\" data-ws=\"/api/vm/{id}/console.ws?csrf={}\">\\
<canvas id=\"live-screen\" width=\"1280\" height=\"800\"></canvas>\\
<div class=\"live-bar\"><span class=\"live-status\" id=\"live-status\">接続しています…</span>\\
<button type=\"button\" id=\"live-cad\">Ctrl+Alt+Del</button>\\
<button type=\"button\" id=\"live-paste\">貼り付け（タイプ送信）</button>\\
<button type=\"button\" id=\"live-full\">全画面</button>\\
<button type=\"button\" id=\"live-reconnect\">再接続</button></div></div>\\
<p class=\"meta\">画面をクリックするとキーボード／マウス操作がゲストへ送られます。再読み込みなしでリアルタイム表示されます（VNC/RFB、Hextile）。日本語入力はIME確定時にタイプ送信されます。音声はVNCでは転送されません。</p>\\
<script>{}</script>\\
<details><summary>従来のスクリーンショット方式（フォールバック）</summary>\\
<img class=\"screen\" id=\"screen\" src=\"/api/vm/{id}/screen.bmp\" alt=\"guest screen\">\\
<div class=\"keys\">{}</div>\\
<form method=\"post\" action=\"/vm/text\" style=\"margin-top:10px\">{}\\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\\
<input name=\"text\" placeholder=\"ゲストへタイプするテキスト（ASCII）\" size=\"40\"> \\
<button type=\"submit\">送信</button></form>\\
<p class=\"meta\">VNCポートは{}です。外部VNCが無効なVMではlocalhostのみで待ち受け、外部クライアントからは直接接続できません（設定で「外部VNCを許可」するとLANから接続できます）。</p></details></div>",
            esc(csrf),
            include_str!("console.js"),
            [
                ("enter", "Enter"),
                ("esc", "Esc"),
                ("tab", "Tab"),
                ("space", "Space"),
                ("backspace", "BS"),
                ("up", "↑"),
                ("down", "↓"),
                ("left", "←"),
                ("right", "→"),
                ("f2", "F2"),
                ("f12", "F12"),
                ("ctrl-alt-del", "Ctrl+Alt+Del"),
            ]
            .iter()
            .map(|(key, label)| format!(
                "<form class=\"inline\" method=\"post\" action=\"/vm/key\">{}\\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\\
<button name=\"key\" value=\"{key}\">{label}</button></form>",
                csrf_input(csrf)
            ))
            .collect::<Vec<_>>()
            .join(" "),
            csrf_input(csrf),
            def.vnc_port(),
        ));
    } else if status.running {
        // VNC disabled in settings: explain + screenshot fallback.
        inner.push_str(&format!(
            "<div class=\"card\" id=\"console\"><h2>コンソール</h2>\\
<p class=\"meta\">このVMは設定でVNCが無効なため、リアルタイムコンソールは使えません。設定でVNCを有効にして再起動すると使えます。以下は従来のスクリーンショット方式です（2秒ごと更新）。</p>\\
<img class=\"screen\" id=\"screen\" src=\"/api/vm/{id}/screen.bmp\" alt=\"guest screen\">\\
<div class=\"keys\">{}</div>\\
<script>setInterval(function(){{document.getElementById('screen').src='/api/vm/{id}/screen.bmp?t='+Date.now();}},2000);</script></div>",
            [
                ("enter", "Enter"),
                ("esc", "Esc"),
                ("tab", "Tab"),
                ("ctrl-alt-del", "Ctrl+Alt+Del"),
            ]
            .iter()
            .map(|(key, label)| format!(
                "<form class=\"inline\" method=\"post\" action=\"/vm/key\">{}\\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\\
<button name=\"key\" value=\"{key}\">{label}</button></form>",
                csrf_input(csrf)
            ))
            .collect::<Vec<_>>()
            .join(" "),
        ));
    } else {
        inner.push_str(
            "<div class=\"card\" id=\"console\"><h2>コンソール</h2>\\
<p class=\"meta\">仮想マシンは停止中です。パワーオンするとリアルタイムコンソールが表示されます。</p></div>",
        );
    }
    // SPICE console entry (v0.13.0).
    if def.spice_enabled {
        inner.push_str(&format!(
            "<div class=\"card\" id=\"spice\"><h2>SPICEコンソール</h2>\\
<p class=\"meta\">spice-html5で接続します（クリップボード共有・解像度同期はゲストのspice-vdagent、音声再生対応。USBリダイレクト/マイクはブラウザ版では使えません）。{}</p>\\
<p><a class=\"btn primary\" href=\"/vm/spice?id={id}\" target=\"_blank\" rel=\"noopener\">SPICE画面を開く</a></p></div>",
            if def.spice_external {
                format!(
                    "外部SPICE有効: LANのSPICEクライアントからポート{}へ専用パスワードで接続できます（平文セッションのため管理LAN内のみ）。",
                    crate::spice::spice_port(id)
                )
            } else {
                "外部公開は無効です（localhostのみ、Web GUI経由）。".to_string()
            }
        ));
    }
    if !def.migrated_to.is_empty() {
        inner.push_str(&format!(
            "<div class=\"card\"><h2>ライブマイグレーション済み</h2><p class=\"meta\">このVMはピア「{}」へ移行済みのため、このホストでは起動できません。戻す場合はピア側から移行するか、設定画面で移行済みマークを解除してください（両ホストで同時起動するとディスクが壊れます）。</p></div>",
            esc(&def.migrated_to)
        ));
    }
    // Snapshots.
    let snapshots = vm::list_snapshots(id).unwrap_or_default();
    let mut snap_rows = String::new();
    for snap in &snapshots {
        snap_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>\
<form class=\"inline\" method=\"post\" action=\"/vm/snapshot\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\"><input type=\"hidden\" name=\"name\" value=\"{}\">\
<button name=\"action\" value=\"rollback\">戻す</button> \
<button class=\"danger\" name=\"action\" value=\"delete\">削除</button></form></td></tr>",
            esc(&snap.name),
            esc(&snap.date),
            esc(&snap.vm_clock),
            csrf_input(csrf),
            esc(&snap.name),
        ));
    }
    if snapshots.is_empty() {
        snap_rows =
            "<tr><td colspan=\"4\" class=\"meta\">スナップショットはありません</td></tr>".into();
    }
    inner.push_str(&format!(
        "<div class=\"card\" id=\"snapshots\"><h2>スナップショット</h2>\
<table class=\"datagrid\"><tr><th>名前</th><th>日時</th><th>VM時刻</th><th>アクション</th></tr>{snap_rows}</table>\
<form method=\"post\" action=\"/vm/snapshot\" style=\"margin-top:12px\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\
<input name=\"name\" placeholder=\"スナップショット名\" required> \
<button class=\"primary\" name=\"action\" value=\"create\">スナップショットの作成</button></form>\
<p class=\"meta\">qcow2内部スナップショットです。対象はディスク1のみで、複数ディスクのVM・接続イメージのディスク1では作成/復元できません。稼働中の作成は一時停止して取得します（元々一時停止中ならそのまま）。「戻す」は仮想マシンを停止してから適用し、停止状態になります（RAM状態は復元されません）。</p></div>",
        csrf_input(csrf)
    ));
    // Latency check + preset.
    {
        let rows: String = vm::latency_check(def)
            .iter()
            .map(|(pass, msg)| {
                format!(
                    "<tr><td>{}</td><td>{}</td></tr>",
                    if *pass { "OK" } else { "注意" },
                    esc(msg)
                )
            })
            .collect();
        inner.push_str(&format!(
            "<div class=\"card\" id=\"latency\"><h2>遅延チェック（TokiOS向け）</h2>\
<table class=\"datagrid\"><tr><th>判定</th><th>項目</th></tr>{rows}</table>\
<form method=\"post\" action=\"/vm/preset-lowlatency\" style=\"margin-top:12px\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">
<button class=\"primary\" type=\"submit\"{}>TokiOS向け低遅延プリセットを適用</button></form>\
<p class=\"meta\">プリセット: 1〜2vCPUピン留め(auto)、バルーン無効、メモリ事前確保+ロック、専用IOThread、cache=none、io_uring、virtio NIC、自動起動最優先。USBパススルー（FTDI）は設定で追加してください。</p></div>",
            csrf_input(csrf),
            if status.running { " disabled" } else { "" },
        ));
    }
    // Settings (disabled while running).
    inner.push_str(&format!(
        "<div class=\"card\" id=\"settings\"><h2>設定</h2>{}\
<form method=\"post\" action=\"/vm/edit\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">{}\
<p><button class=\"primary\" type=\"submit\"{}>保存</button></p></form></div>",
        if status.running {
            "<div class=\"err\">稼働中のため設定を変更できません。変更するには仮想マシンを停止してください。</div>"
        } else {
            ""
        },
        csrf_input(csrf),
        vm_form_fields(
            def,
            &vm::list_media_all(),
            if status.running {
                VmFormMode::EditRunning
            } else {
                VmFormMode::Edit
            },
        ),
        if status.running { " disabled" } else { "" },
    ));
    // Delete.
    inner.push_str(&format!(
        "<div class=\"card\"><h2>仮想マシンの削除</h2>\
<p class=\"meta\">仮想マシンとそのディスクファイルが削除されます。この操作は取り消せません。</p>\
<form method=\"post\" action=\"/vm/action\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\">\
{}\
<p><button class=\"danger\" name=\"action\" value=\"delete\"{}>削除</button></p></form></div>",
        csrf_input(csrf),
        frow("確認のため DELETE と入力", "<input name=\"confirm\">"),
        if status.running { " disabled" } else { "" },
    ));
    Some(page_at(
        &format!("{} (ID {})", def.name, def.id),
        "vms",
        &inner,
    ))
}

fn templates_page(req: &Request, csrf: &str) -> String {
    let cfg = vm::config_snapshot();
    let id = vm::next_free_room(&cfg);
    let mut inner = flash_html(req);
    inner.push_str("<h1>テンプレート</h1>");
    inner.push_str(&format!(
        "<div class=\"card\"><h2>ディスクイメージの取り込み</h2>\
<p class=\"meta\">SabaOS / TokiOS などの .img / .qcow2 / .vmdk を取り込むと、テンプレートとしてクローンできます。\
取り込み時に qcow2 へ変換されます。</p>\
<form method=\"post\" action=\"/template/upload\" enctype=\"multipart/form-data\">{}\
{}\
{}\
{}\
<p><button class=\"primary\" type=\"submit\">取り込む</button></p></form></div>",
        csrf_input(csrf),
        frow(
            "テンプレートID（小文字英数字・-・_）",
            "<input name=\"slug\" placeholder=\"sabaos\" required>"
        ),
        frow(
            "表示名",
            "<input name=\"name\" placeholder=\"SabaOS\" required>"
        ),
        frow(
            "イメージファイル",
            "<input type=\"file\" name=\"file\" accept=\".img,.qcow2,.vmdk,.raw\" required>"
        ),
    ));
    if cfg.templates.is_empty() {
        inner.push_str(
            "<div class=\"card\"><p class=\"meta\">テンプレートはまだありません。</p></div>",
        );
    } else {
        inner.push_str(
            "<div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\"><tr>\
<th>名前</th><th>ID</th><th>仮想容量</th></tr>",
        );
        for t in &cfg.templates {
            inner.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{} GiB</td></tr>",
                esc(&t.name),
                esc(&t.slug),
                t.virtual_gib
            ));
        }
        inner.push_str("</table></div>");
    }
    for t in &cfg.templates {
        let mut def = vm::new_default(id, &t.name);
        def.sockets = 1;
        def.cores = 2;
        def.threads = 1;
        def.vcpu = 2;
        def.ram_mib = 1024;
        def.firmware = "uefi".into();
        if let Some(d0) = def.disks.first_mut() {
            d0.size_gib = t.virtual_gib.max(1);
        }
        def.normalize();
        inner.push_str(&format!(
            "<div class=\"card\"><h2>{} <span class=\"meta\">({} / {} GiB)</span></h2>\
<form method=\"post\" action=\"/vm/clone\">{}\
<input type=\"hidden\" name=\"slug\" value=\"{}\">\
{}\
<details><summary>詳細設定</summary>{}</details>\
<p><button class=\"primary\" type=\"submit\">クローンして仮想マシンを作成</button> <a class=\"btn\" href=\"/create?template={}\">ウィザードで作成</a></p></form>\
<form method=\"post\" action=\"/template/delete\">{}\
<input type=\"hidden\" name=\"slug\" value=\"{}\">\
<button class=\"danger\" type=\"submit\">テンプレートの削除</button></form></div>",
            esc(&t.name),
            esc(&t.slug),
            t.virtual_gib,
            csrf_input(csrf),
            esc(&t.slug),
            frow(
                "ID（100〜999）",
                &format!(
                    "<input name=\"id\" type=\"number\" min=\"100\" max=\"999\" value=\"{id}\" style=\"width:110px\">"
                )
            ),
            vm_form_fields(&def, &vm::list_media_all(), VmFormMode::Clone),
            esc(&t.slug),
            csrf_input(csrf),
            esc(&t.slug),
        ));
    }
    page_at("テンプレート", "templates", &inner)
}

fn media_page(req: &Request, csrf: &str) -> String {
    let media = vm::list_media_all();
    let mut rows = String::new();
    for m in &media {
        let kind_label = match m.kind {
            "iso" => "ISO（CD/DVD）",
            "kernel" => "カーネル/initrd（直接起動用）",
            "rom" => "レトロROM（zip）",
            "cart" => "カートリッジ（MSX）",
            "floppy" => "フロッピーイメージ",
            _ => "ディスクイメージ",
        };
        let users = vm::media_users(&m.name);
        let user_label = if users.is_empty() {
            String::new()
        } else {
            format!(
                " <span class=\"meta\">使用中: VM {}</span>",
                users
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        // Attach-as choices: disk images can become a VM boot disk
        // (create page prefilled), a template, or CD/DVD media via
        // the VM settings form; ISO media is CD/DVD only.
        let create_btn = if m.kind == "disk" {
            format!(
                "<a class=\"btn primary\" href=\"/create?image={}\">VMを作成</a> ",
                esc(&url_encode(&m.name))
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td>{}{}</td><td>{}</td><td>{}</td><td>{}<a class=\"btn\" href=\"/media/download?name={}\">ダウンロード</a> \
<form class=\"inline\" method=\"post\" action=\"/media/delete\">{}\
<input type=\"hidden\" name=\"name\" value=\"{}\">
<button class=\"danger\" type=\"submit\">削除</button></form></td></tr>",
            esc(&m.name),
            user_label,
            kind_label,
            vm::fmt_bytes(m.size_bytes),
            create_btn,
            esc(&url_encode(&m.name)),
            csrf_input(csrf),
            esc(&m.name),
        ));
    }
    if media.is_empty() {
        rows = "<tr><td colspan=\"4\" class=\"meta\">イメージはありません</td></tr>".into();
    }
    let floppies = vm::list_floppy();
    let mut floppy_rows = String::new();
    for f in &floppies {
        floppy_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}（{}）</td><td><a class=\"btn\" href=\"/floppy/download?name={}\">ダウンロード</a> <form class=\"inline\" method=\"post\" action=\"/floppy/delete\">{}<input type=\"hidden\" name=\"name\" value=\"{}\"><button class=\"danger\" type=\"submit\">削除</button></form></td></tr>",
            esc(&f.name),
            vm::floppy_size_label(f.size_bytes),
            vm::fmt_bytes(f.size_bytes),
            esc(&url_encode(&f.name)),
            csrf_input(csrf),
            esc(&f.name),
        ));
    }
    if floppies.is_empty() {
        floppy_rows =
            "<tr><td colspan=\"3\" class=\"meta\">フロッピーイメージはありません</td></tr>".into();
    }
    let floppy_card = format!(
        "<div class=\"card\"><h2>フロッピーイメージ</h2><p class=\"meta\">720K / 1.2M / 1.44M / 2.88M の .img/.ima/.vfd と、FM TOWNS用 .d88/.hdm/.xdf 等（2HD 1232K含む）をVMのフロッピードライブ（A:/B:）へ装着できます。</p><form method=\"post\" action=\"/floppy/upload\" enctype=\"multipart/form-data\">{}{}<p><button class=\"primary\" type=\"submit\">アップロード</button></p></form><form method=\"post\" action=\"/floppy/create\" style=\"margin-top:14px\">{}{}{}<p><button type=\"submit\">空のFAT12イメージを作成</button></p></form></div><div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\"><tr><th>ファイル</th><th>サイズ</th><th>アクション</th></tr>{floppy_rows}</table></div>",
        csrf_input(csrf),
        frow(
            "フロッピーイメージファイル",
            "<input type=\"file\" name=\"file\" accept=\".img,.ima,.vfd,.d88,.d77,.hdm,.xdf,.tfd,.fdi,.dsk,.bin\" required>"
        ),
        csrf_input(csrf),
        frow(
            "新規イメージ名",
            "<input name=\"name\" placeholder=\"blank.img\" required>"
        ),
        frow(
            "サイズ",
            "<select name=\"size_kib\"><option value=\"720\">720K</option><option value=\"1200\">1.2M</option><option value=\"1440\" selected>1.44M</option><option value=\"2880\">2.88M</option></select>"
        ),
    );
    let inner = format!(
        "{}<h1>イメージ</h1>\
<div class=\"card\"><h2>アップロード</h2>\
<p class=\"meta\">.iso/.cue/.chd（CD/DVD用、FM TOWNS CD含む）と .img / .qcow2 / .vmdk / .raw / .hd / .hdi（ハードディスク用）、レトロ機システムROMの .zip（fmtowns.zip等。ROMは著作権物のため同梱せず持ち込み。PC-98は任意、MSXはC-BIOS同梱）、MSXカートリッジ .rom/.mx1、カーネル直接起動用ファイル（拡張子なしELF / .elf / .fs / .gz等）に対応します。\
数GB級のイメージもストリーミングで受け取るためメモリは圧迫しません（上限は空き容量から自動計算。ライブモードではRAM容量まで）。\
アップロードしたディスクイメージは「VMを作成」で起動ディスクにしたり、VM設定のハードディスク／CD/DVDへ接続したり、テンプレート化したりできます。</p>\
<form method=\"post\" action=\"/media/upload\" enctype=\"multipart/form-data\">{}\
{}\
<p><button class=\"primary\" type=\"submit\">アップロード</button></p></form></div>\
<div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\">\
<tr><th>ファイル</th><th>種類</th><th>サイズ</th><th>アクション</th></tr>{rows}</table></div>",
        flash_html(req),
        csrf_input(csrf),
        frow(
            "イメージファイル",
            "<input type=\"file\" name=\"file\" accept=\".iso,.cue,.chd,.bin,.img,.qcow2,.vmdk,.raw,.hd,.hdi,.zip,.rom,.mx1,.mx2,.elf,.fs,.gz\" required>"
        ),
    );
    let inner = format!("{inner}{}{floppy_card}", virtio_card(csrf));
    page_at("イメージ", "media", &inner)
}

fn bridges_card(csrf: &str) -> String {
    let settings = settings::get();
    let ifaces = crate::hostdev::list_ifaces();
    let mut out =
        String::from("<div class=\"card\" id=\"bridges\"><h2>ネットワーク（ブリッジ）</h2>");
    if let Some((desc, remain)) = crate::hostdev::pending_description() {
        out.push_str(&format!(
            "<div class=\"flash err\">変更を適用しました: {}<br>このページが表示できていれば「確定」を押してください。確定しないとあと{}秒で自動的に元へ戻ります。</div>\
<div class=\"actions\">\
<form class=\"inline\" method=\"post\" action=\"/host/bridge/confirm\">{}<button class=\"primary\" type=\"submit\">確定する</button></form>\
<form class=\"inline\" method=\"post\" action=\"/host/bridge/revert\">{}<button type=\"submit\">今すぐ戻す</button></form></div>",
            esc(&desc),
            remain,
            csrf_input(csrf),
            csrf_input(csrf),
        ));
    }
    out.push_str("<h3>インターフェース</h3><table class=\"grid\"><tr><th>名前</th><th>種別</th><th>ドライバ</th><th>アドレス</th><th>MAC</th><th>状態</th><th>リンク速度</th><th>MTU</th><th>接続先</th><th>役割</th></tr>");
    for i in &ifaces {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td><td>{}{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&i.name),
            if i.is_bridge {
                "ブリッジ"
            } else if i.usb {
                "USB NIC"
            } else {
                "NIC"
            },
            esc(&i.driver),
            esc(&i.addr),
            esc(&i.mac),
            esc(&i.operstate),
            if i.carrier { " / リンク有" } else { "" },
            esc(&i.speed_label()),
            if i.duplex.is_empty() {
                String::new()
            } else {
                format!(" ({})", i.duplex)
            },
            i.mtu,
            esc(&i.master),
            if i.is_bridge {
                "（ブリッジ）".to_string()
            } else {
                crate::settings::role_label(crate::hostdev::role_for_mac(
                    &i.mac,
                    &crate::hostdev::effective_roles(),
                ))
                .to_string()
            },
        ));
    }
    out.push_str("<p class=\"meta\">USB NIC（UGREEN CM648等のRTL8156BG 2.5GbE含む）は起動後の抜き差しにも対応します。挿すと自動で認識し、ホストIPが無ければDHCP、ブリッジのアップリンクに設定済みなら自動で再接続します。2.5Gbpsには対向スイッチとUSB 3.xポートが必要です（USB 2.0では上限約480Mbps）。MTUは既定1500です。</p>");
    out.push_str("</table>");
    // NIC roles (v0.6.0): attack-surface separation.
    {
        let roles = crate::hostdev::effective_roles();
        let (fw_ok, fw_rules) = crate::hostdev::firewall_status();
        out.push_str(&format!(
            "<h3>NICの役割（攻撃面の分離）</h3>\
<p class=\"meta\">管理用NICでのみWeb GUI・API・メトリクス・外部VNC・Wake-on-LANを受け付けます。VMネットワーク用NICにはホストIPを持たせず、管理ポートはファイアウォール（nftables、{}）でも遮断するため、VMゲストやVM側LANから管理画面へは到達できません。役割はMACアドレスで保存され、再起動後も同じNICに適用されます。適用後60秒以内に確定してください（管理接続を失う変更は自動で戻ります）。</p>",
            if fw_ok {
                format!("適用中・{fw_rules}ルール")
            } else {
                "未適用（バインド制限のみ）".to_string()
            }
        ));
        out.push_str(&format!(
            "<form method=\"post\" action=\"/host/nic-roles\">{}",
            csrf_input(csrf)
        ));
        for i in ifaces.iter().filter(|i| !i.is_bridge) {
            let cur = crate::hostdev::role_for_mac(&i.mac, &roles);
            let key = format!("role_{}", i.mac.replace(':', "-"));
            out.push_str(&frow_note(
                &format!("{} ({})", i.name, i.mac),
                &select_html(
                    &key,
                    cur,
                    &[
                        ("both", "兼用（管理＋VM）"),
                        ("mgmt", "管理用（Web GUI/VNC/API）"),
                        ("vm", "VMネットワーク用（管理遮断）"),
                        ("unused", "未使用（リンク停止）"),
                    ],
                    false,
                ),
                &format!(
                    "{} / {} / {}",
                    if i.usb { "USB NIC" } else { "NIC" },
                    i.driver,
                    if i.addr.is_empty() { "IPなし" } else { &i.addr }
                ),
            ));
        }
        out.push_str("<p><button class=\"primary\" type=\"submit\">役割を適用（60秒以内に確定）</button></p></form>");
    }
    out.push_str("<h3>ブリッジ設定</h3>");
    if settings.bridges.is_empty() {
        out.push_str("<p class=\"meta\">ブリッジはまだありません。vmbr0を作成して物理NICを接続すると、ブリッジ接続のVMがLANへ直接出られます。ホストIPはブリッジ側へ移ります。</p>");
    } else {
        out.push_str("<table class=\"grid\"><tr><th>名前</th><th>アップリンク</th><th>ホストIP</th><th>DHCPサーバー</th><th>リース</th><th></th></tr>");
        for b in &settings.bridges {
            let leases: Vec<String> = crate::hostdev::leases_for(&b.name)
                .iter()
                .map(|l| format!("{} ({})", l.ip, l.mac))
                .collect();
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
<td><form class=\"inline\" method=\"post\" action=\"/host/bridge/delete\" onsubmit=\"return confirm('ブリッジ {} を削除しますか？（60秒以内に確定が必要です）')\">{}<input type=\"hidden\" name=\"name\" value=\"{}\"><button type=\"submit\">削除</button></form></td></tr>",
                esc(&b.name),
                esc(if b.uplink.is_empty() { "なし（内部のみ）" } else { &b.uplink }),
                esc(&match b.ip_mode.as_str() {
                    "dhcp" => "DHCP".to_string(),
                    "static" => format!("{}/{}", b.ip, b.mask),
                    _ => "なし".to_string(),
                }),
                if b.dhcp_server { "有効" } else { "無効" },
                esc(&leases.join(", ")),
                esc(&b.name),
                csrf_input(csrf),
                esc(&b.name),
            ));
        }
        out.push_str("</table>");
    }
    // Create / edit form.
    let mut uplink_opts: Vec<(&str, &str)> = vec![("", "なし（内部ブリッジ）")];
    let uplink_labels: Vec<String> = ifaces
        .iter()
        .filter(|i| !i.is_bridge)
        .map(|i| {
                format!(
                    "{} ({}, {}, {})",
                    i.name,
                    i.addr,
                    i.driver,
                    i.speed_label()
                )
            })
        .collect();
    let uplink_names: Vec<&str> = ifaces
        .iter()
        .filter(|i| !i.is_bridge)
        .map(|i| i.name.as_str())
        .collect();
    for (name, label) in uplink_names.iter().zip(uplink_labels.iter()) {
        uplink_opts.push((name, label));
    }
    out.push_str(&format!(
        "<h3>ブリッジの作成・変更</h3>\
<p class=\"meta\">適用後60秒以内にこのページで「確定」してください。確定しない場合は自動で元に戻ります（接続が切れた場合の安全装置）。</p>\
<form method=\"post\" action=\"/host/bridge\">{}{}{}{}{}{}{}<p><button class=\"primary\" type=\"submit\">適用（60秒以内に確定）</button></p></form></div>",
        csrf_input(csrf),
        frow("ブリッジ名", "<input name=\"name\" value=\"vmbr0\" style=\"width:140px\">"),
        frow_note(
            "アップリンクNIC",
            &select_html("uplink", "", &uplink_opts, false),
            "物理NICをブリッジへ接続します。ホストIPはブリッジ側へ移ります。",
        ),
        frow(
            "ホストIP",
            &select_html(
                "ip_mode",
                "dhcp",
                &[
                    ("dhcp", "DHCP（アップリンク有りのとき）"),
                    ("static", "固定IP"),
                    ("none", "なし（VM同士のみ）"),
                ],
                false,
            ),
        ),
        frow(
            "固定IP / マスク",
            "<span class=\"inline-fields\"><input name=\"ip\" placeholder=\"192.168.1.10\" style=\"width:150px\"> / <input name=\"mask\" value=\"255.255.255.0\" style=\"width:150px\"></span>",
        ),
        frow(
            "ゲートウェイ / DNS",
            "<span class=\"inline-fields\"><input name=\"gateway\" placeholder=\"192.168.1.1\" style=\"width:150px\"> <input name=\"dns\" placeholder=\"（任意）\" style=\"width:150px\"></span>",
        ),
        frow_note(
            "DHCPサーバー",
            &format!("<label>{} このブリッジでDHCPを配る</label>", check_input("dhcp_server", false, false)),
            "内部ブリッジ用（固定IPが必要）。LAN接続ブリッジでは通常無効（LANのDHCPを使う）。",
        ),
    ));
    out
}

fn pci_card() -> String {
    let virt = crate::hostdev::virt_info();
    let devices = crate::hostdev::list_pci_devices();
    let mut out = format!(
        "<div class=\"card\" id=\"pci\"><h2>PCI / IOMMU（GPUパススルー）</h2>\
<p class=\"meta\">{}。GPU（GTX 1060等は.0+.1を同じVMへ、q35推奨）・NIC（役割をVM用/未使用にしてブリッジから外す）・NVMe（ホスト未使用のみ）・USBコントローラ（配下全部がゲストへ）が渡せます。IOMMUグループ単位で同じVMへ渡すのが原則です。\
IOMMUグループが無い場合はBIOS/UEFIでVT-d（Intel）/IOMMU・AMD-Vi（AMD）を有効化して再起動してください。入れ子QEMUでは使えません（VM起動時に理由を表示して拒否します）。</p>",
        esc(&virt.summary())
    );
    out.push_str("<table class=\"grid\"><tr><th>アドレス</th><th>デバイス</th><th>クラス</th><th>ドライバ</th><th>IOMMUグループ</th><th>リセット</th><th>状態</th></tr>");
    for d in &devices {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}:{}{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td></tr>",
            esc(&d.addr),
            d.vendor,
            d.device,
            if d.is_gpu() {
                " GPU"
            } else if d.is_audio() {
                " 音声"
            } else {
                ""
            },
            esc(&d.class_label),
            esc(if d.driver.is_empty() { "-" } else { &d.driver }),
            d.iommu_group
                .map(|g| format!("{}（{}台）", g, d.group_members.len()))
                .unwrap_or_else(|| "-".into()),
            if d.reset_supported { "可" } else { "不可" },
            esc(if d.is_unsupported_nic() {
                "ドライバなし（未対応NIC）"
            } else if d.in_use_reason.is_empty() {
                "パススルー可"
            } else {
                &d.in_use_reason
            }),
            if d.note.is_empty() { String::new() } else { format!("<br><span class=\"meta\">{}</span>", esc(&d.note)) },
        ));
    }
    out.push_str("</table>");
    let unsupported = crate::hostdev::unsupported_nics();
    if !unsupported.is_empty() {
        out.push_str("<p class=\"meta\">未対応NIC（ドライバなし）: ");
        out.push_str(&esc(&unsupported.iter().map(|d| format!("{} {}:{}", d.addr, d.vendor, d.device)).collect::<Vec<_>>().join(" / ")));
        out.push_str("。対応ドライバ表はREADME参照。VFIOパススルーでゲストに直接渡すことは可能です。</p>");
    }
    out.push_str("</div>");
    out
}

fn host_page(req: &Request, csrf: &str) -> String {
    let host = vm::host_info();
    let settings = settings::get();
    let update = crate::update::status_cached();
    let ip = state::shared()
        .ip
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "-".into());
    let iface = state::shared()
        .iface
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "-".into());
    let persistent = *state::shared().persistence_data.lock().unwrap();
    let mut inner = flash_html(req);
    inner.push_str(&format!(
        "<h1>ホスト</h1><div class=\"card\" id=\"overview\"><h2>概要</h2><table class=\"kv\">\
<tr><th>バージョン</th><td>{} v{}（スロット {}）</td></tr>\
<tr><th>CPU</th><td>{} / {}コア / load {:.2}</td></tr>\
<tr><th>アクセラレーション</th><td>{}{}</td></tr>\
<tr><th>仮想化機能</th><td>{}</td></tr>\
<tr><th>KVM条件チェック</th><td>{}</td></tr>\
<tr><th>QEMU</th><td>{}</td></tr>\
<tr><th>メモリ</th><td>{} / {} MiB 使用中</td></tr>\
<tr><th>ネットワーク</th><td>{} / {}（DHCP）</td></tr>\
<tr><th>データ領域</th><td>{} 空き {} / {}</td></tr>\
<tr><th>証明書指紋</th><td><code>{}</code></td></tr>\
<tr><th>稼働時間</th><td>{}</td></tr>\
<tr><th>CPUガバナ</th><td>{}</td></tr>\
<tr><th>PSI圧力 (avg10)</th><td>CPU {} / IO {} / メモリ {}</td></tr></table></div>",
        crate::brand::NAME,
        state::VERSION,
        esc(&update.booted_slot.to_uppercase()),
        esc(&host.cpu_model),
        host.cpu_count,
        host.load1,
        host.accel.to_uppercase(),
        if host.accel == "tcg" {
            "（/dev/kvm が無いためエミュレーション。実機ではKVMになります）"
        } else {
            ""
        },
        esc(&crate::hostdev::virt_info().summary()),
        crate::hostdev::virt_info()
            .kvm_rows
            .iter()
            .map(|r| {
                format!(
                    "{} {}: {}",
                    if r.ok { "✓" } else { "✗" },
                    esc(&r.label),
                    esc(&r.detail)
                )
            })
            .collect::<Vec<_>>()
            .join("<br>"),
        esc(&host.qemu_version),
        host.mem_total_mib.saturating_sub(host.mem_available_mib),
        host.mem_total_mib,
        esc(&iface),
        esc(&ip),
        if persistent {
            "ディスク（永続）"
        } else {
            "RAM（再起動で消えます）"
        },
        vm::fmt_bytes(host.data_free_bytes),
        vm::fmt_bytes(host.data_total_bytes),
        esc(&crate::tls::fingerprint()),
        state::fmt_uptime(host.uptime_secs),
        esc(&vm::cpu_governor().unwrap_or_else(|| "取得不可".into())),
        vm::psi_avg10("cpu")
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "-".into()),
        vm::psi_avg10("io")
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "-".into()),
        vm::psi_avg10("memory")
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "-".into()),
    ));
    inner.push_str(&setup_card(csrf, true));
    inner.push_str(&kvm_card());
    inner.push_str(&diag_card(csrf));
    inner.push_str(&notify_card(csrf));
    // Host / network settings.
    inner.push_str(&format!(
        "<div class=\"card\" id=\"network\"><h2>ホスト設定</h2>\
<form method=\"post\" action=\"/host/settings\">{}\
{}\
{}\
{}\
{}\
{}\
{}\
{}\
{}\
<p><button class=\"primary\" type=\"submit\">保存</button></p></form>\
<div class=\"actions\">\
<form class=\"inline\" method=\"post\" action=\"/host/pin\">{}\
<button type=\"submit\">PINの再生成</button></form>\
<form class=\"inline\" method=\"post\" action=\"/host/cert\">{}\
<button type=\"submit\">証明書の再生成</button></form></div></div>",
        csrf_input(csrf),
        frow(
            "ホスト名",
            &format!(
                "<input name=\"hostname\" value=\"{}\">",
                esc(&settings.hostname)
            )
        ),
        frow(
            "HTTPポート（HTTPSへリダイレクト）",
            &format!(
                "<input name=\"web_port\" type=\"number\" value=\"{}\" style=\"width:110px\">",
                settings.web_port
            )
        ),
        frow(
            "HTTPSポート",
            &format!(
                "<input name=\"https_port\" type=\"number\" value=\"{}\" style=\"width:110px\">",
                settings.https_port
            )
        ),
        frow_note(
            "CPUガバナ",
            &select_html(
                "governor",
                &settings.governor,
                &[
                    ("", "変更しない"),
                    ("performance", "performance（低遅延向け）"),
                    ("schedutil", "schedutil"),
                    ("ondemand", "ondemand"),
                    ("powersave", "powersave"),
                ],
                false,
            ),
            "保存時に即時適用し、起動時にも適用します。cpufreqが無い環境では適用できません。",
        ),
        frow_note(
            "バックアップ保持数",
            &format!(
                "<input name=\"backup_keep\" type=\"number\" min=\"0\" max=\"100\" value=\"{}\" style=\"width:90px\"> 件（VMごと、0=無制限）",
                settings.backup_keep
            ),
            "作成成功後に古いものから自動削除します。",
        ),
        frow_note(
            "自動バックアップ時刻",
            &format!(
                "<input name=\"backup_schedule\" value=\"{}\" placeholder=\"03:00\" style=\"width:110px\">（HH:MM JST、空欄=無効）",
                esc(&settings.backup_schedule)
            ),
            "毎日この時刻に全VM＋設定をバックアップします。",
        ),
        frow(
            "容量アラートしきい値",
            &format!(
                "<input name=\"alert_disk_pct\" type=\"number\" min=\"50\" max=\"100\" value=\"{}\" style=\"width:90px\"> %（データパーティション使用率）",
                settings.alert_disk_pct
            ),
        ),
        frow(
            "温度アラートしきい値",
            &format!(
                "<input name=\"alert_temp_c\" type=\"number\" min=\"40\" max=\"120\" value=\"{}\" style=\"width:90px\"> ℃（センサー/SMART）",
                settings.alert_temp_c
            ),
        ),
        csrf_input(csrf),
        csrf_input(csrf),
    ));
    inner.push_str(&health_card());
    // Bridges / host network (v0.4.0).
    inner.push_str(&bridges_card(csrf));
    // PCI / IOMMU.
    inner.push_str(&pci_card());
    // A/B update.
    inner.push_str(&format!(
        "<div class=\"card\" id=\"update\"><h2>OSアップデート（A/Bスロット）</h2>\
<p class=\"meta\">現在のスロット: {} / もう一方: {}（v{}）/ 前回: {}</p>\
<p class=\"meta\">更新パッケージは非アクティブ側スロットにだけ書かれます。仮想マシンのディスクと設定（データ領域）には触れません。\
新しいスロットが正常起動しなければ自動で戻ります。</p>\
<form method=\"post\" action=\"/update/upload\" enctype=\"multipart/form-data\">{}\
{}\
{}\
<p><button class=\"primary\" type=\"submit\">非アクティブスロットへ適用</button></p></form>\
<form method=\"post\" action=\"/update/rollback\">{}\
<button type=\"submit\">もう一方のスロットへ戻す（次回起動から）</button></form></div>",
        esc(&update.booted_slot.to_uppercase()),
        if update.booted_slot == "a" { "B" } else { "A" },
        esc(if update.booted_slot == "a" {
            &update.version_b
        } else {
            &update.version_a
        }),
        esc(&update.last_result),
        csrf_input(csrf),
        frow(
            "ダウングレード",
            "<label><input type=\"checkbox\" name=\"force\"> ダウングレードを許可</label>"
        ),
        frow(
            "更新パッケージ",
            "<input type=\"file\" name=\"file\" accept=\".zip\" required>"
        ),
        csrf_input(csrf),
    ));
    // Config export/import.
    inner.push_str(&format!(
        "<div class=\"card\" id=\"config\"><h2>宣言的設定（yadoos.conf）</h2>\
<p class=\"meta\">ホスト・仮想マシン・テンプレートの定義は1ファイルに集約されています。\
エクスポートしておけば、ディスクと合わせてホストを再構築できます。</p>\
<p><a class=\"btn\" href=\"/config/export\">エクスポート</a></p>\
<form method=\"post\" action=\"/config/import\" enctype=\"multipart/form-data\">{}\
{}\
<p><button type=\"submit\">インポート</button></p></form></div>",
        csrf_input(csrf),
        frow(
            "インポート（全仮想マシン停止中のみ）",
            "<input type=\"file\" name=\"file\" required>"
        ),
    ));
    // Installer.
    let disks = crate::installer::list_disks();
    let install = crate::installer::status();
    let mut disk_rows = String::new();
    for disk in &disks {
        disk_rows.push_str(&format!(
            "<tr><td>/dev/{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&disk.name),
            esc(&disk.model),
            esc(if disk.serial.is_empty() {
                "(不明)"
            } else {
                &disk.serial
            }),
            if disk.removable {
                "リムーバブル"
            } else {
                "内蔵"
            },
            disk.size_label(),
            match &disk.blocked {
                Some(reason) => esc(reason),
                None => "インストール可".to_string(),
            }
        ));
    }
    if disks.is_empty() {
        disk_rows =
            "<tr><td colspan=\"6\" class=\"meta\">ディスクが見つかりません</td></tr>".into();
    }
    let mut disk_options = String::new();
    for disk in disks.iter().filter(|d| d.eligible()) {
        disk_options.push_str(&format!(
            "<option value=\"{}\">/dev/{}（{} / S/N {} / {} / {}）</option>",
            esc(&disk.name),
            esc(&disk.name),
            esc(&disk.model),
            esc(if disk.serial.is_empty() {
                "不明"
            } else {
                &disk.serial
            }),
            if disk.removable {
                "リムーバブル"
            } else {
                "内蔵"
            },
            disk.size_label()
        ));
    }
    inner.push_str(&format!(
        "<div class=\"card\" id=\"installer\"><h2>実機インストーラー</h2>\
<p class=\"meta\">内蔵ディスクへ {} をインストールします（ESP 1GiB A/B + 残り全部がデータ領域）。\
起動ディスクは候補から除外されます。対象ディスクは全消去されます。</p>\
<table class=\"datagrid\"><tr><th>ディスク</th><th>モデル</th><th>シリアル</th><th>種別</th><th>容量</th><th>状態</th></tr>{disk_rows}</table>\
<p class=\"meta\">進行状況: {} {}（{}%）{}</p>\
<form method=\"post\" action=\"/installer/start\">{}\
{}\
{}\
{}\
{}\
<p><button class=\"danger\" type=\"submit\">インストール開始</button></p></form></div>",
        crate::brand::NAME,
        esc(&install.phase),
        esc(&install.stage),
        install.percent,
        if install.message.is_empty() {
            String::new()
        } else {
            format!(" / {}", esc(&install.message))
        },
        csrf_input(csrf),
        frow(
            "対象ディスク",
            &format!("<select name=\"disk\">{disk_options}</select>")
        ),
        frow(
            "データ移行",
            "<label><input type=\"checkbox\" name=\"migrate\" checked> 現在のデータ（設定・仮想マシン・証明書）を移行する</label>"
        ),
        frow(
            "確認",
            "<label><input type=\"checkbox\" name=\"ack\"> 対象ディスクが全消去されることを理解しました</label>"
        ),
        frow("確認のため INSTALL と入力", "<input name=\"confirm\">"),
    ));
    // Host devices (serial / USB / audio enumeration).
    let serial_list = if host.serial_devices.is_empty() {
        "なし".to_string()
    } else {
        host.serial_devices
            .iter()
            .map(|d| format!("<code>{}</code>（{}）", esc(&d.path), esc(&d.label)))
            .collect::<Vec<_>>()
            .join("<br>")
    };
    let usb_list = if host.usb_devices.is_empty() {
        "なし".to_string()
    } else {
        host.usb_devices
            .iter()
            .map(|d| {
                format!(
                    "<code>{}:{}</code> @{}:{}（{}）",
                    esc(&d.vendor),
                    esc(&d.product),
                    d.bus,
                    d.addr,
                    esc(&d.label)
                )
            })
            .collect::<Vec<_>>()
            .join("<br>")
    };
    let audio_list = if host.audio_devices.is_empty() {
        "なし（サウンドカード未検出）".to_string()
    } else {
        host.audio_devices
            .iter()
            .map(|d| format!("<code>{}</code>", esc(d)))
            .collect::<Vec<_>>()
            .join("<br>")
    };
    inner.push_str(&format!(
        "<div class=\"card\" id=\"devices\"><h2>ホストデバイス</h2><table class=\"kv\"><tr><th>シリアルデバイス</th><td>{serial_list}</td></tr><tr><th>USBデバイス</th><td>{usb_list}</td></tr><tr><th>音声出力（ALSA）</th><td>{audio_list}</td></tr></table><p class=\"meta\">シリアル接続ではDCD/PPSは正確に伝わりません。TokiOSでGPS+PPSを使う場合はFTDIアダプタをUSBパススルーでゲストへ渡してください。</p></div>"
    ));
    // Power.
    inner.push_str(&format!(
        "<div class=\"card\" id=\"power\"><h2>電源</h2>\
<p class=\"meta\">仮想マシンを全て停止（ACPI、最大20秒待機）してから実行します。</p>\
<form method=\"post\" action=\"/host/power\">{}\
{}\
<p><button name=\"action\" value=\"reboot\">再起動</button> \
<button class=\"danger\" name=\"action\" value=\"shutdown\">シャットダウン</button></p></form></div>",
        csrf_input(csrf),
        frow("確認のため POWER と入力", "<input name=\"confirm\">"),
    ));
    page_at("ホスト", "host", &inner)
}

fn log_page() -> String {
    let log = state::shared().log.lock().unwrap().clone();
    let inner = format!(
        "<h1>ログ</h1><div class=\"card\"><pre>{}</pre></div>",
        esc(&log.join("\n"))
    );
    page_at("ログ", "log", &inner)
}

fn api_status() -> String {
    let statuses = vm::statuses();
    let host = vm::host_info();
    let update = crate::update::status_cached();
    let vms = statuses
        .iter()
        .map(|s| {
            format!(
                "{{\"id\":{},\"name\":{},\"running\":{},\"pid\":{},\"accel\":{},\"vcpu\":{},\"ram_mib\":{},\"disk_gib\":{},\"vnc_port\":{},\"vnc_external\":{},\"vnc_bind\":{},\"vnc_addr\":{},\"autostart\":{},\"arch\":{},\"guest_os\":{},\"cpu_model\":{},\"sockets\":{},\"cores\":{},\"threads\":{},\"disks\":{},\"disk_sources\":{},\"nics\":{},\"balloon\":{},\"autostart_order\":{},\"serials\":{},\"floppies\":{},\"audio_backend\":{},\"usb_passthrough\":{},\"low_latency\":{},\"cpu_pin\":{},\"sched\":{},\"pinned_cores\":{},\"firmware\":{},\"nic_model\":{},\"disk_bus\":{},\"machine\":{},\"nested_virt\":{},\"hv_enlighten\":{},\"nic_mode\":{},\"nic_bridge\":{},\"nic_vlan\":{},\"pci_passthrough\":{},\"serial_ptys\":{},\"transitional\":{},\"watchdog\":{},\"watchdog_restarts\":{},\"watchdog_given_up\":{},\"watchdog_next_retry\":{},\"wol\":{},\"cd_media\":{},\"kernel\":{},\"initrd\":{},\"kernel_append\":{},\"icount\":{},\"parallel\":{},\"sound\":{},\"towns_rom\":{},\"secure_boot\":{},\"tpm\":{},\"retro_cart\":{},\"fw_rules\":{},\"pool\":{},\"spice_enabled\":{},\"spice_external\":{},\"migrated_to\":{}}}",
                s.def.id,
                crate::json::quoted(&s.def.name),
                s.running,
                s.pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
                crate::json::quoted(&s.accel),
                s.def.vcpu,
                s.def.ram_mib,
                s.def.disk_gib,
                s.def.vnc_port(),
                s.def.vnc_external,
                crate::json::quoted(&s.def.vnc_bind),
                crate::json::quoted(&s.vnc_bind),
                s.def.autostart,
                crate::json::quoted(&s.def.arch),
                crate::json::quoted(&s.def.guest_os),
                crate::json::quoted(&s.def.cpu_model),
                s.def.sockets,
                s.def.cores,
                s.def.threads,
                s.def.disks.len(),
                {
                    let sources = s
                        .def
                        .disks
                        .iter()
                        .map(|d| crate::json::quoted(&d.source))
                        .collect::<Vec<_>>()
                        .join(",");
                    format!("[{sources}]")
                },
                s.def.nics.len(),
                s.def.balloon,
                s.def.autostart_order,
                s.def.serials.len(),
                s.def.floppies.len(),
                crate::json::quoted(&s.def.audio_backend),
                s.def.usb_passthrough.len(),
                s.def.low_latency,
                crate::json::quoted(&s.def.cpu_pin),
                crate::json::quoted(&s.def.sched),
                format!(
                    "[{}]",
                    s.pinned_cores
                        .iter()
                        .map(|c| c.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                crate::json::quoted(&s.def.firmware),
                crate::json::quoted(s.def.nics.first().map(|n| n.model.as_str()).unwrap_or("")),
                crate::json::quoted(s.def.disks.first().map(|d| d.bus.as_str()).unwrap_or("")),
                crate::json::quoted(&s.def.machine),
                s.def.nested_virt,
                crate::json::quoted(&s.def.hv_enlighten),
                crate::json::quoted(s.def.nics.first().map(|n| n.mode.as_str()).unwrap_or("")),
                crate::json::quoted(s.def.nics.first().map(|n| n.bridge.as_str()).unwrap_or("")),
                s.def.nics.first().map(|n| n.vlan).unwrap_or(0),
                s.def.pci_passthrough.len(),
                format!(
                    "[{}]",
                    s.serial_ptys
                        .iter()
                        .map(|p| crate::json::quoted(p))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                crate::json::quoted(
                    &vm::transitional_op(s.def.id).unwrap_or_default(),
                ),
                s.def.watchdog,
                vm::watchdog_state(s.def.id).total_restarts,
                vm::watchdog_state(s.def.id).given_up,
                vm::watchdog_state(s.def.id).next_retry_unix,
                s.def.wol,
                format!(
                    "[{}]",
                    vm::cd_media(s.def.id)
                        .iter()
                        .map(|c| crate::json::quoted(c))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                crate::json::quoted(&s.def.kernel),
                crate::json::quoted(&s.def.initrd),
                crate::json::quoted(&s.def.kernel_append),
                crate::json::quoted(&s.def.icount),
                crate::json::quoted(&s.def.parallel),
                crate::json::quoted(&s.def.sound),
                crate::json::quoted(&s.def.towns_rom),
                s.def.secure_boot,
                crate::json::quoted(&s.def.tpm),
                crate::json::quoted(&s.def.retro_cart),
                s.def.fw_rules.len(),
                crate::json::quoted(&s.def.pool),
                s.def.spice_enabled,
                s.def.spice_external,
                crate::json::quoted(&s.def.migrated_to),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let templates = vm::config_snapshot()
        .templates
        .iter()
        .map(|t| {
            format!(
                "{{\"slug\":{},\"name\":{},\"virtual_gib\":{}}}",
                crate::json::quoted(&t.slug),
                crate::json::quoted(&t.name),
                t.virtual_gib
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let virt = crate::hostdev::virt_info();
    let bridges = crate::settings::get()
        .bridges
        .iter()
        .map(|b| {
            let leases = crate::hostdev::leases_for(&b.name)
                .iter()
                .map(|l| {
                    format!(
                        "{{\"mac\":{},\"ip\":{}}}",
                        crate::json::quoted(&l.mac),
                        crate::json::quoted(&l.ip)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"name\":{},\"uplink\":{},\"ip_mode\":{},\"ip\":{},\"dhcp_server\":{},\"leases\":[{}]}}",
                crate::json::quoted(&b.name),
                crate::json::quoted(&b.uplink),
                crate::json::quoted(&b.ip_mode),
                crate::json::quoted(&b.ip),
                b.dhcp_server,
                leases,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let pci_devices = crate::hostdev::list_pci_devices()
        .iter()
        .map(|d| {
            format!(
                "{{\"addr\":{},\"vendor\":{},\"device\":{},\"class\":{},\"driver\":{},\"iommu_group\":{},\"group_members\":{},\"reset\":{},\"preset\":{},\"unsupported_nic\":{},\"in_use\":{}}}",
                crate::json::quoted(&d.addr),
                crate::json::quoted(&d.vendor),
                crate::json::quoted(&d.device),
                crate::json::quoted(&d.class_label),
                crate::json::quoted(&d.driver),
                d.iommu_group.map(|g| g.to_string()).unwrap_or_else(|| "null".into()),
                d.group_members.len(),
                d.reset_supported,
                crate::json::quoted(&d.preset),
                d.is_unsupported_nic(),
                crate::json::quoted(&d.in_use_reason),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let nic_roles = crate::hostdev::list_ifaces()
        .iter()
        .filter(|i| !i.is_bridge)
        .map(|i| {
            format!(
                "{{\"name\":{},\"mac\":{},\"role\":{},\"addr\":{},\"carrier\":{},\"driver\":{},\"speed_mbps\":{},\"speed\":{}}}",
                crate::json::quoted(&i.name),
                crate::json::quoted(&i.mac),
                crate::json::quoted(crate::hostdev::role_for_mac(
                    &i.mac,
                    &crate::hostdev::effective_roles()
                )),
                crate::json::quoted(&i.addr),
                i.carrier,
                crate::json::quoted(&i.driver),
                i.speed_mbps,
                crate::json::quoted(&i.speed_label()),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let mgmt_ips = crate::hostdev::management_ips()
        .iter()
        .map(|i| crate::json::quoted(i))
        .collect::<Vec<_>>()
        .join(",");
    let (fw_ok, fw_rules) = crate::hostdev::firewall_status();
    let pending = crate::hostdev::pending_description()
        .map(|(d, _)| crate::json::quoted(&d))
        .unwrap_or_else(|| "null".into());
    format!(
        "{{\"name\":{},\"version\":{},\"slot\":{},\"accel\":{},\"ip\":{},\"hostname\":{},\"host\":{{\"cpu_count\":{},\"cpu_model\":{},\"load1\":{:.2},\"mem_total_mib\":{},\"mem_available_mib\":{},\"data_free_bytes\":{},\"data_total_bytes\":{},\"serial_devices\":{},\"usb_devices\":{},\"audio_devices\":{}}},\"virt\":{{\"vmx\":{},\"svm\":{},\"ept\":{},\"npt\":{},\"nested\":{},\"iommu_groups\":{},\"vfio\":{},\"summary\":{}}},\"persistent\":{},\"live\":{},\"config_degraded\":{},\"maintenance\":{},\"nic_roles\":[{}],\"management_ips\":[{}],\"firewall_ok\":{},\"firewall_rules\":{},\"bridges\":[{}],\"pending_bridge\":{},\"pci_devices\":[{}],\"vms\":[{}],\"templates\":[{}]}}",
        crate::json::quoted(crate::brand::NAME),
        crate::json::quoted(state::VERSION),
        crate::json::quoted(&update.booted_slot),
        crate::json::quoted(&host.accel),
        crate::json::quoted(
            &state::shared().ip.lock().unwrap().clone().unwrap_or_default()
        ),
        crate::json::quoted(&crate::settings::get().hostname),
        host.cpu_count,
        crate::json::quoted(&host.cpu_model),
        host.load1,
        host.mem_total_mib,
        host.mem_available_mib,
        host.data_free_bytes,
        host.data_total_bytes,
        host.serial_devices.len(),
        host.usb_devices.len(),
        host.audio_devices.len(),
        virt.vmx,
        virt.svm,
        virt.ept,
        virt.npt,
        match virt.nested_enabled {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        },
        virt.iommu_groups,
        virt.vfio_ready,
        crate::json::quoted(&virt.summary()),
        vm::persistence_is_persistent(),
        vm::live_mode(),
        crate::json::quoted(&vm::config_degraded().unwrap_or_default()),
        crate::json::quoted(&vm::maintenance_active().unwrap_or_default()),
        nic_roles,
        mgmt_ips,
        fw_ok,
        fw_rules,
        bridges,
        pending,
        pci_devices,
        vms,
        templates,
    )
}

// ------------------------------------------- live console (WS/RFB) ----
//
// WebSocket proxy between the browser's RFB client (console.js)
// and the guest QEMU VNC server. The PIN authentication to QEMU
// happens here, server-side; the browser sees a synthetic
// security-none handshake, so the PIN never reaches it. Access
// requires the login session cookie (checked in handle()) plus
// the session CSRF token as a query parameter, which also blocks
// cross-site WebSocket hijacking.

fn ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 0xffff {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Incremental WebSocket frame parser (client frames are masked).
struct WsParser {
    buf: Vec<u8>,
}

impl WsParser {
    fn new() -> WsParser {
        WsParser { buf: Vec::new() }
    }

    fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Next complete frame as (opcode, payload), or None if more
    /// bytes are needed. Fragmented messages are reassembled by
    /// the caller treating continuation payloads as data.
    fn next_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        if self.buf.len() < 2 {
            return None;
        }
        let opcode = self.buf[0] & 0x0f;
        let masked = self.buf[1] & 0x80 != 0;
        let mut len = (self.buf[1] & 0x7f) as usize;
        let mut pos = 2;
        if len == 126 {
            if self.buf.len() < pos + 2 {
                return None;
            }
            len = u16::from_be_bytes(self.buf[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
        } else if len == 127 {
            if self.buf.len() < pos + 8 {
                return None;
            }
            len = u64::from_be_bytes(self.buf[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
        }
        if len > 4 * 1024 * 1024 {
            // Input messages are tiny; refuse abuse.
            self.buf.clear();
            return Some((8, Vec::new()));
        }
        let mask = if masked {
            if self.buf.len() < pos + 4 {
                return None;
            }
            let m: [u8; 4] = self.buf[pos..pos + 4].try_into().unwrap();
            pos += 4;
            Some(m)
        } else {
            None
        };
        if self.buf.len() < pos + len {
            return None;
        }
        let mut payload = self.buf[pos..pos + len].to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        self.buf.drain(..pos + len);
        Some((opcode, payload))
    }
}

struct WsGuard;
impl Drop for WsGuard {
    fn drop(&mut self) {
        ACTIVE_WS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// RFB client-message filter for viewer accounts: keeps
/// SetPixelFormat(0), SetEncodings(2), FramebufferUpdateRequest(3);
/// drops KeyEvent(4), PointerEvent(5), ClientCutText(6) and
/// anything unknown. Stateful across fragments via `buf`.
pub fn rfb_filter_viewer(buf: &mut Vec<u8>, data: &[u8]) -> Vec<u8> {
    buf.extend_from_slice(data);
    let mut out = Vec::new();
    loop {
        if buf.is_empty() {
            break;
        }
        let (len, keep) = match buf[0] {
            0 => (20usize, true),
            2 => {
                if buf.len() < 4 {
                    break;
                }
                let n = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                (4 + 4 * n, true)
            }
            3 => (10, true),
            4 => (8, false),
            5 => (6, false),
            6 => {
                if buf.len() < 8 {
                    break;
                }
                let n = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
                if n > 1_000_000 {
                    buf.clear();
                    break;
                }
                (8 + n, false)
            }
            _ => {
                // Unknown message: drop the buffer (fail closed).
                buf.clear();
                break;
            }
        };
        if buf.len() < len {
            break;
        }
        if keep {
            out.extend_from_slice(&buf[..len]);
        }
        buf.drain(..len);
    }
    out
}

fn handle_console_ws(stream: Box<dyn ReadWrite>, req: &Request, web: &WebState, csrf: &str) {
    let mut stream = stream;
    // Atomic slot reservation: check-then-add let parallel
    // connects overshoot the cap.
    let mut cur = ACTIVE_WS.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_WS {
            respond_html(
                &mut *stream,
                "503 Service Unavailable",
                "コンソール接続が上限に達しています",
            );
            return;
        }
        match ACTIVE_WS.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
    let _ws_guard = WsGuard;
    stream.set_write_timeout_ms(10_000);
    let id: u32 = req
        .path
        .trim_start_matches("/api/vm/")
        .trim_end_matches("/console.ws")
        .parse()
        .unwrap_or(0);
    let upgrade = req
        .headers
        .get("upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);
    let key = req.headers.get("sec-websocket-key").cloned();
    let csrf_ok = query_get(&req.query, "csrf").as_deref() == Some(csrf);
    if !upgrade || key.is_none() || !csrf_ok {
        respond_html(
            &mut *stream,
            "403 Forbidden",
            "WebSocket接続が拒否されました",
        );
        return;
    }
    let Some(def) = vm::get_vm(id) else {
        respond_html(&mut *stream, "404 Not Found", "その仮想マシンはありません");
        return;
    };
    if !def.vnc_enabled {
        respond_html(
            &mut *stream,
            "503 Service Unavailable",
            "このVMはVNCが無効です。設定でVNCを有効にしてください",
        );
        return;
    }
    if !vm::is_running(id) {
        respond_html(
            &mut *stream,
            "503 Service Unavailable",
            "仮想マシンは停止中です",
        );
        return;
    }
    // Authenticate to QEMU server-side: PIN for localhost-only
    // VMs, the dedicated password for external-VNC VMs (whose
    // listener is on the host IP, not loopback, in host mode).
    let bind = vm::statuses()
        .iter()
        .find(|st| st.def.id == id)
        .map(|st| st.vnc_bind.clone())
        .unwrap_or_default();
    let connect_addr = VmDef::vnc_connect_addr(&bind);
    let mut guest = match std::net::TcpStream::connect(("127.0.0.1", def.vnc_internal_port())) {
        Ok(s) => s,
        Err(e) => {
            respond_html(
                &mut *stream,
                "503 Service Unavailable",
                &format!("VNCへ接続できません: {e}"),
            );
            return;
        }
    };
    let _ = guest.set_nodelay(true);
    let _ = guest.set_read_timeout(Some(Duration::from_secs(15)));
    let init = match crate::rfb::rfb_handshake(
        &mut guest,
        &def.vnc_effective_password(&pin()),
        true,
    ) {
        Ok(i) => i,
        Err(e) => {
            respond_html(&mut *stream, "503 Service Unavailable", &esc(&e));
            return;
        }
    };
    let accept = crate::rfb::websocket_accept(&key.unwrap());
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    state::log_line(format!("[web] live console connected: VM {id}"));
    let browser = std::sync::Arc::new(Mutex::new(stream));
    browser.lock().unwrap().set_read_timeout_ms(10);
    let alive = std::sync::Arc::new(AtomicBool::new(true));

    // Synthetic RFB intro for the browser client: protocol
    // version, security type none, result OK, then the real
    // ServerInit. The browser's version/type/ClientInit bytes
    // are consumed and discarded.
    let send_browser = |browser: &Mutex<Box<dyn ReadWrite>>, payload: &[u8]| -> bool {
        let frame = ws_frame(2, payload);
        browser.lock().unwrap().write_all(&frame).is_ok()
    };
    if !send_browser(&browser, b"RFB 003.008\n") {
        return;
    }
    let mut parser = WsParser::new();
    let mut viewer_buf: Vec<u8> = Vec::new();
    let mut last_session_check = Instant::now();
    let mut intro_needed = 12usize; // client protocol version
    let mut intro_stage = 0;
    let mut chunk = [0u8; 16384];
    // Intro state machine, then steady-state browser -> guest pump.
    'pump: loop {
        // Periodic session revalidation: logout / PIN
        // regeneration / expiry must cut a live console too.
        if last_session_check.elapsed() > Duration::from_secs(30) {
            last_session_check = Instant::now();
            match session_of(req, web) {
                Some((_, current_csrf, _, _)) if current_csrf == csrf => {}
                _ => {
                    state::log_line(format!(
                        "[web] live console VM {id} closed: session no longer valid"
                    ));
                    break 'pump;
                }
            }
        }
        let n = {
            let mut guard = browser.lock().unwrap();
            match guard.read(&mut chunk) {
                Ok(n) => n,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    0
                }
                Err(_) => break 'pump,
            }
        };
        if n == 0 {
            if !alive.load(Ordering::Relaxed) {
                break 'pump;
            }
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        parser.feed(&chunk[..n]);
        while let Some((opcode, payload)) = parser.next_frame() {
            match opcode {
                8 => break 'pump, // close
                9 => {
                    // ping -> pong
                    let frame = ws_frame(10, &payload);
                    let _ = browser.lock().unwrap().write_all(&frame);
                }
                1 | 2 | 0 => {
                    let mut data: &[u8] = &payload;
                    if intro_stage < 3 {
                        // Consume intro bytes: 12 version, 1 security
                        // choice, 1 ClientInit.
                        while intro_needed > 0 && !data.is_empty() {
                            let take = intro_needed.min(data.len());
                            data = &data[take..];
                            intro_needed -= take;
                            if intro_needed == 0 {
                                intro_stage += 1;
                                match intro_stage {
                                    1 => {
                                        if !send_browser(&browser, &[1, 1]) {
                                            break 'pump;
                                        }
                                        intro_needed = 1;
                                    }
                                    2 => {
                                        if !send_browser(&browser, &[0, 0, 0, 0]) {
                                            break 'pump;
                                        }
                                        intro_needed = 1;
                                    }
                                    _ => {
                                        if !send_browser(&browser, &init.raw) {
                                            break 'pump;
                                        }
                                        // Start guest -> browser pump.
                                        spawn_guest_pump(
                                            guest.try_clone().unwrap(),
                                            browser.clone(),
                                            alive.clone(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    if intro_stage >= 3 && !data.is_empty() {
                        // Viewer role: display-only. Forward only
                        // SetPixelFormat/SetEncodings/update
                        // requests; drop key/pointer/cut-text.
                        let (_, role) = current_user();
                        let forward: Vec<u8> =
                            if role == crate::accounts::Role::Viewer {
                                rfb_filter_viewer(&mut viewer_buf, data)
                            } else {
                                data.to_vec()
                            };
                        if !forward.is_empty() && guest.write_all(&forward).is_err() {
                            break 'pump;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
    let _ = guest.shutdown(std::net::Shutdown::Both);
    state::log_line(format!("[web] live console disconnected: VM {id}"));
}

fn spawn_guest_pump(
    mut guest: std::net::TcpStream,
    browser: std::sync::Arc<Mutex<Box<dyn ReadWrite>>>,
    alive: std::sync::Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        crate::sys::set_thread_nice(10);
        let _ = guest.set_read_timeout(Some(Duration::from_millis(500)));
        let mut buf = [0u8; 65536];
        while alive.load(Ordering::Relaxed) {
            match guest.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let frame = ws_frame(2, &buf[..n]);
                    if browser.lock().unwrap().write_all(&frame).is_err() {
                        break;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        alive.store(false, Ordering::Relaxed);
        // Close frame so the browser reconnects promptly.
        let frame = ws_frame(8, &[]);
        let _ = browser.lock().unwrap().write_all(&frame);
    });
}


// ------------------------------------------------- v0.5.0 ops pages ----

fn fmt_unix_jst(unix: i64) -> String {
    if unix <= 0 {
        return "-".into();
    }
    let t = unix + 9 * 3600;
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Civil from days (Howard Hinnant algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} JST",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn backup_page(req: &Request, csrf: &str) -> String {
    let backups = crate::backup::list_backups();
    let total = crate::backup::backups_total_bytes();
    let info = vm::host_info();
    let settings = settings::get();
    let statuses = vm::statuses();
    let mut vm_options = String::new();
    for s in &statuses {
        vm_options.push_str(&format!(
            "<option value=\"{}\">VM {} {}（{}）</option>",
            s.def.id,
            s.def.id,
            esc(&s.def.name),
            if s.running { "稼働中" } else { "停止中" }
        ));
    }
    let mut rows = String::new();
    for b in &backups {
        let target_label = if b.kind == "config" {
            "設定のみ".to_string()
        } else {
            format!("VM {} {}", b.vm_id, esc(&b.vm_name))
        };
        let consistency = match b.consistency.as_str() {
            "stopped" => "停止中（完全）",
            "live-crash-consistent" => "稼働中（クラッシュ整合）",
            _ => "-",
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{target_label}</td><td>{}</td><td>{}</td><td>{consistency}</td><td>\
<a class=\"btn\" href=\"/backup/download?name={}\">ダウンロード</a> \
<form class=\"inline\" method=\"post\" action=\"/backup/delete\">{}\
<input type=\"hidden\" name=\"name\" value=\"{}\">\
<button class=\"danger\" type=\"submit\">削除</button></form>\
<details><summary>復元</summary>\
<form method=\"post\" action=\"/backup/restore\">{}\
<input type=\"hidden\" name=\"name\" value=\"{}\">\
<label>復元先VM ID（空欄=元のID） <input name=\"target\" type=\"number\" min=\"100\" max=\"999999\" style=\"width:110px\"></label> \
<label>確認のため RESTORE と入力 <input name=\"confirm\" style=\"width:110px\"></label> \
<button type=\"submit\">復元する</button>\
<p class=\"meta\">既存IDへ復元すると、そのVMの定義とディスクを上書きします（対象VMは停止中のみ）。新しいIDへ復元するとクローンとして作成します（MACは再生成）。</p></form></details></td></tr>",
            esc(&b.name),
            fmt_unix_jst(b.created),
            vm::fmt_bytes(b.bytes),
            esc(&url_encode(&b.name)),
            csrf_input(csrf),
            esc(&b.name),
            csrf_input(csrf),
            esc(&b.name),
        ));
    }
    if backups.is_empty() {
        rows = "<tr><td colspan=\"6\" class=\"meta\">バックアップはありません</td></tr>".into();
    }
    let inner = format!(
        "{}<h1>バックアップ</h1>\
<div class=\"card\"><h2>概要</h2><p class=\"meta\">保存先: データパーティション <code>backups/</code> / 合計 {}（{}件）/ データ空き {} / 保持数: VMごとに最新{}件{} / 自動バックアップ: {}</p>\
<p class=\"meta\">形式は通常のtar（<code>.yadobak.tar</code>）で、VM定義・全ディスク（qcow2圧縮変換）・UEFI NVRAM・SHA-256マニフェストを含みます。稼働中VMはライブバックアップ（クラッシュ整合: 電源断直後と同等の状態。メモリ内容は含みません）。CD/フロッピーメディアの中身とテンプレートは含みません（定義の参照のみ）。接続済みイメージもコピーして含み、復元時はVM専用ディスクになります。</p></div>\
<div class=\"card\"><h2>バックアップ作成</h2>\
<form method=\"post\" action=\"/backup/create\" class=\"inline-fields\">{}\
<label>対象 <select name=\"target\">{vm_options}<option value=\"all\">全VM＋設定</option><option value=\"config\">設定のみ</option></select></label>\
<button class=\"primary\" type=\"submit\">今すぐバックアップ</button></form>\
<p class=\"meta\">大きなVMでは時間がかかります（完了までこの画面で待ちます）。同時に実行できるバックアップは1つだけです。</p></div>\
<div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\">\
<tr><th>ファイル</th><th>対象</th><th>日時</th><th>サイズ</th><th>整合性</th><th>アクション</th></tr>{rows}</table></div>\
<div class=\"card\"><h2>アップロードして復元</h2>\
<form method=\"post\" action=\"/backup/upload\" enctype=\"multipart/form-data\">{}{}{}\
<p><button class=\"primary\" type=\"submit\">アップロード</button></p></form>\
<p class=\"meta\">ファイル名は <code>vm&lt;ID&gt;-….yadobak.tar</code> / <code>config-….yadobak.tar</code> 形式のままにしてください。アップロード後、一覧の「復元」から復元できます。マニフェストのSHA-256を検証し、壊れたアーカイブは復元を拒否します。</p></div>",
        flash_html(req),
        vm::fmt_bytes(total),
        backups.len(),
        vm::fmt_bytes(info.data_free_bytes),
        settings.backup_keep,
        if settings.backup_keep == 0 { "（無制限）" } else { "" },
        if settings.backup_schedule.is_empty() {
            "無効（ホスト設定で毎日時刻を指定）".to_string()
        } else {
            format!("毎日 {} JST（全VM＋設定）", esc(&settings.backup_schedule))
        },
        csrf_input(csrf),
        csrf_input(csrf),
        frow(
            "バックアップファイル",
            "<input type=\"file\" name=\"file\" accept=\".tar\" required>"
        ),
        frow_note(
            "保持数・スケジュール",
            "<a href=\"/host\">ホスト設定</a>で変更できます",
            "保持数を超えた古いバックアップは作成成功後に自動削除されます（VMごと）。",
        ),
    );
    let inner = format!("{}{}", inner, ext_backup_card(csrf));
    page_at("バックアップ", "backup", &inner)
}

fn history_page(req: &Request, csrf: &str) -> String {
    let entries = crate::ops::list_history(&vm::data_dir());
    let view = query_get(&req.query, "view").unwrap_or_default();
    let mut rows = String::new();
    for e in &entries {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>+{} / -{} 行</td><td>{}</td><td>\
<a class=\"btn\" href=\"/history?view={}\">差分</a> \
<form class=\"inline\" method=\"post\" action=\"/history/restore\">{}\
<input type=\"hidden\" name=\"name\" value=\"{}\">\
<input name=\"confirm\" placeholder=\"RESTORE\" style=\"width:90px\">\
<button type=\"submit\">この時点へ戻す</button></form></td></tr>",
            fmt_unix_jst(e.unix),
            esc(&e.source),
            e.added,
            e.removed,
            vm::fmt_bytes(e.bytes),
            esc(&url_encode(&e.name)),
            csrf_input(csrf),
            esc(&e.name),
        ));
    }
    if entries.is_empty() {
        rows = "<tr><td colspan=\"5\" class=\"meta\">履歴はまだありません（設定を保存すると、変更前の設定がここに残ります）</td></tr>".into();
    }
    let mut diff_card = String::new();
    if !view.is_empty() {
        match crate::ops::history_text(&vm::data_dir(), &view) {
            Ok(old) => {
                let current = vm::export_config();
                let (added, removed, text) = crate::ops::diff_lines(&old, &current);
                diff_card = format!(
                    "<div class=\"card\"><h2>差分: {} → 現在</h2>\
<p class=\"meta\">+{added} / -{removed} 行（- が履歴側、+ が現在側。行単位の差分です）</p>\
<pre>{}</pre></div>",
                    fmt_unix_jst(
                        view.split('-').next().and_then(|v| v.parse().ok()).unwrap_or(0)
                    ),
                    esc(&text)
                );
            }
            Err(e) => {
                diff_card = format!("<div class=\"err\">{}</div>", esc(&e));
            }
        }
    }
    let inner = format!(
        "{}<h1>設定履歴</h1>\
<p class=\"sub\">設定を保存するたびに、変更前の yadoos.conf を最大{}件まで自動保存します。復元自体も履歴に残るため、戻し直しもできます。稼働中VMの定義が変わる復元や、ブリッジ構成が変わる復元（VM稼働中）は拒否します。</p>\
<div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\">\
<tr><th>日時</th><th>変更元</th><th>差分</th><th>サイズ</th><th>アクション</th></tr>{rows}</table></div>{diff_card}",
        flash_html(req),
        crate::ops::HISTORY_KEEP,
    );
    page_at("設定履歴", "history", &inner)
}

fn accounts_page(req: &Request, csrf: &str) -> String {
    let mut inner = flash_html(req);
    let accounts = crate::accounts::list();
    inner.push_str("<h1>アカウント</h1>");
    if !crate::accounts::has_admin() {
        inner.push_str("<div class=\"err\">管理者アカウントを作成してください。作成後はPIN単独ログインが無効になります（忘れた場合は本体GUIのアカウントリセットで復旧できます）。</div>");
    }
    inner.push_str(&format!(
        "<div class=\"card\"><h2>アカウント追加</h2>\
<form method=\"post\" action=\"/accounts/create\">{} \
<label>ユーザー名 <input name=\"name\" required maxlength=\"32\"></label> \
<label>パスワード（8文字以上） <input name=\"password\" type=\"password\" required></label> \
<label>ロール <select name=\"role\"><option value=\"admin\">管理者</option><option value=\"operator\">操作者</option><option value=\"viewer\" selected>閲覧のみ</option></select></label> \
<button class=\"primary\" type=\"submit\">追加</button></form>\
<p class=\"meta\">管理者: 全操作。操作者: VM・メディア操作（ホスト設定/アカウント/更新/インストール不可）。閲覧のみ: 参照とコンソール表示のみ（入力不可）。パスワードはPBKDF2ハッシュ保存で、設定エクスポートには含まれません。</p></div>",
        csrf_input(csrf)
    ));
    inner.push_str("<div class=\"card\"><h2>アカウント一覧</h2><table class=\"grid\"><tr><th>ユーザー名</th><th>ロール</th><th>状態</th><th>VNC</th><th>操作</th></tr>");
    for a in &accounts {
        inner.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>\
<form class=\"inline\" method=\"post\" action=\"/accounts/toggle\">{}<input type=\"hidden\" name=\"name\" value=\"{}\">\
<input type=\"hidden\" name=\"enabled\" value=\"{}\"><button type=\"submit\">{}</button></form> \
<form class=\"inline\" method=\"post\" action=\"/accounts/role\">{}<input type=\"hidden\" name=\"name\" value=\"{}\">\
<select name=\"role\"><option value=\"admin\"{}>管理者</option><option value=\"operator\"{}>操作者</option><option value=\"viewer\"{}>閲覧のみ</option></select><button type=\"submit\">ロール変更</button></form> \
<form class=\"inline\" method=\"post\" action=\"/accounts/password\">{}<input type=\"hidden\" name=\"name\" value=\"{}\">\
<input name=\"password\" type=\"password\" placeholder=\"新パスワード\" required><button type=\"submit\">パスワード変更</button></form> \
<form class=\"inline\" method=\"post\" action=\"/accounts/vnc-password\">{}<input type=\"hidden\" name=\"name\" value=\"{}\">\
<input name=\"vnc_password\" maxlength=\"8\" placeholder=\"空欄で自動生成\"><button type=\"submit\">VNCパスワード設定</button></form> \
<form class=\"inline\" method=\"post\" action=\"/accounts/delete\">{}<input type=\"hidden\" name=\"name\" value=\"{}\">\
<button type=\"submit\">削除</button></form></td></tr>",
            esc(&a.name),
            a.role.label(),
            if a.enabled { "有効" } else { "無効" },
            if a.vnc_password.is_empty() { "未設定" } else { "設定済み" },
            csrf_input(csrf), esc(&a.name), if a.enabled { "0" } else { "1" },
            if a.enabled { "無効化" } else { "有効化" },
            csrf_input(csrf), esc(&a.name),
            if a.role == crate::accounts::Role::Admin { " selected" } else { "" },
            if a.role == crate::accounts::Role::Operator { " selected" } else { "" },
            if a.role == crate::accounts::Role::Viewer { " selected" } else { "" },
            csrf_input(csrf), esc(&a.name),
            csrf_input(csrf), esc(&a.name),
            csrf_input(csrf), esc(&a.name),
        ));
    }
    inner.push_str("</table><p class=\"meta\">VNCはプロトコル上ユーザー名が無くDES 8文字が限界のため、アカウントごとのVNC専用パスワードで識別します（接続ログにアカウント名が残ります）。VMごとに許可アカウントはVM設定で選びます。</p></div>");
    page_at("アカウント", "accounts", &inner)
}

fn tokens_page(req: &Request, csrf: &str, new_secret: Option<&str>) -> String {
    let tokens = crate::ops::list_tokens();
    let mut rows = String::new();
    for t in &tokens {
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>\
<form class=\"inline\" method=\"post\" action=\"/tokens/revoke\">{}\
<input type=\"hidden\" name=\"token_id\" value=\"{}\">\
<button class=\"danger\" type=\"submit\">失効</button></form></td></tr>",
            esc(&t.name),
            esc(&t.id),
            if t.scope == "rw" { "読み書き" } else { "読み取り専用" },
            fmt_unix_jst(t.created),
            fmt_unix_jst(t.last_used),
            csrf_input(csrf),
            esc(&t.id),
        ));
    }
    if tokens.is_empty() {
        rows = "<tr><td colspan=\"6\" class=\"meta\">トークンはありません</td></tr>".into();
    }
    let secret_card = match new_secret {
        Some(secret) => format!(
            "<div class=\"card\"><h2>新しいトークン（この画面でのみ表示）</h2>\
<p><code style=\"font-size:15px\">{}</code></p>\
<p class=\"meta\">今コピーしてください。再表示はできません（ホストにはSHA-256ハッシュだけを保存しています）。使い方: <code>curl -k -H \"Authorization: Bearer &lt;トークン&gt;\" https://&lt;ホスト&gt;:8443/api/status</code> / メトリクスは <code>/metrics</code>。</p></div>",
            esc(secret)
        ),
        None => String::new(),
    };
    let inner = format!(
        "{}<h1>APIトークン</h1>{secret_card}\
<div class=\"card\"><h2>トークン作成</h2>\
<form method=\"post\" action=\"/tokens/create\">{}{}{}\
<p><button class=\"primary\" type=\"submit\">作成（1回だけ表示）</button></p></form>\
<p class=\"meta\">読み取り専用: GET /api/status・/metrics・画面キャプチャ。読み書き: 加えて POST /api/vm/action（id, action=start|shutdown|reboot|force|pause|resume）。PINログインとは別系統です。</p></div>\
<div class=\"card\" style=\"padding:6px 10px\"><table class=\"datagrid\">\
<tr><th>名前</th><th>ID</th><th>権限</th><th>作成</th><th>最終使用</th><th>アクション</th></tr>{rows}</table></div>",
        flash_html(req),
        csrf_input(csrf),
        frow("名前", "<input name=\"name\" placeholder=\"prometheus / 監視スクリプト\" required>"),
        frow(
            "権限",
            "<select name=\"scope\"><option value=\"read\">読み取り専用</option><option value=\"rw\">読み書き（VM操作可）</option></select>"
        ),
    );
    page_at("APIトークン", "tokens", &inner)
}

fn health_card() -> String {
    let health = crate::ops::host_health();
    let settings = settings::get();
    let mut out = String::from("<div class=\"card\" id=\"health\"><h2>ホストヘルス（SMART / 温度 / 容量）</h2>");
    if health.alerts.is_empty() {
        out.push_str("<p class=\"meta\">アラートはありません。</p>");
    } else {
        for a in &health.alerts {
            out.push_str(&format!(
                "<div class=\"{}\">[{}] {}</div>",
                if a.level == "crit" { "err" } else { "msg" },
                esc(&a.level),
                esc(&a.message)
            ));
        }
    }
    out.push_str(&format!(
        "<p class=\"meta\">しきい値: データ容量 {}% / 温度 {}℃（ホスト設定で変更）。アラートはログにも記録され、全ページ上部に表示されます。</p>",
        settings.alert_disk_pct, settings.alert_temp_c
    ));
    if !health.temps.is_empty() {
        let list = health
            .temps
            .iter()
            .map(|(label, c)| format!("{}: {:.1}℃", esc(label), c))
            .collect::<Vec<_>>()
            .join(" / ");
        out.push_str(&format!("<p>温度センサー: {list}</p>"));
    } else {
        out.push_str("<p class=\"meta\">温度センサーは検出されませんでした（仮想環境では通常ありません）。</p>");
    }
    if !health.smart_note.is_empty() {
        out.push_str(&format!("<p class=\"meta\">SMART: {}</p>", esc(&health.smart_note)));
    }
    if !health.smart.is_empty() {
        let mut rows = String::new();
        for d in &health.smart {
            rows.push_str(&format!(
                "<tr><td><code>/dev/{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&d.device),
                esc(&d.model),
                esc(&d.health),
                d.temp_c.map(|t| format!("{t}℃")).unwrap_or_else(|| "-".into()),
                d.power_on_hours.map(|h| format!("{h} h")).unwrap_or_else(|| "-".into()),
                d.reallocated.map(|r| r.to_string()).unwrap_or_else(|| "-".into()),
            ));
        }
        out.push_str(&format!(
            "<table class=\"datagrid\"><tr><th>デバイス</th><th>モデル</th><th>SMART</th><th>温度</th><th>通電時間</th><th>代替セクタ</th></tr>{rows}</table>"
        ));
    }
    out.push_str("</div>");
    out
}

fn virtio_card(csrf: &str) -> String {
    let exists = vm::data_dir().join("iso").join("virtio-win.iso").exists();
    format!(
        "<div class=\"card\"><h2>virtioドライバ（Windowsゲスト用）</h2>\
<p class=\"meta\">Windowsゲストでvirtioディスク/NICを使うためのドライバISOです。ライセンスの都合で同梱せず、公式配布元（fedorapeople.org の virtio-win stable）からワンクリックでダウンロードしてイメージ一覧へ入れます。ダウンロード後にSHA-256をログへ記録します。VMのCD/DVDへ装着して、Windowsのデバイスマネージャーからドライバを入れてください。</p>\
<form method=\"post\" action=\"/media/virtio-win\">{}\
<button class=\"primary\" type=\"submit\">{}</button></form></div>",
        csrf_input(csrf),
        if exists {
            "virtio-win.iso は取得済み（再確認する）"
        } else {
            "公式サイトから virtio-win.iso をダウンロード"
        }
    )
}

fn vm_ops_card(id: u32, def: &VmDef, running: bool, csrf: &str) -> String {
    let wd = vm::watchdog_state(id);
    let wd_text = if !def.watchdog {
        "無効（設定で有効化できます。TokiOS/SabaOSプリセットでは既定で有効）".to_string()
    } else if wd.given_up {
        format!(
            "有効 / 諦めました（連続{}回失敗。手動起動でリセット）/ 累計再起動{}回 / 最終クラッシュ {} / {}",
            wd.retries,
            wd.total_restarts,
            fmt_unix_jst(wd.last_crash_unix),
            esc(&wd.last_exit)
        )
    } else if wd.next_retry_unix > 0 {
        format!(
            "有効 / 次回再起動 {}（{}回目）/ 累計再起動{}回 / 最終クラッシュ {} / {}",
            fmt_unix_jst(wd.next_retry_unix),
            wd.retries,
            wd.total_restarts,
            fmt_unix_jst(wd.last_crash_unix),
            esc(&wd.last_exit)
        )
    } else {
        format!(
            "有効（最大{}回、間隔{}秒から2倍、ヘルスチェック: {}{}）/ 累計再起動{}回{}",
            def.watchdog_max_retries,
            def.watchdog_backoff_secs,
            esc(&def.watchdog_health),
            if def.watchdog_health == "tcp" {
                format!(" ポート{}", def.watchdog_health_port)
            } else {
                String::new()
            },
            wd.total_restarts,
            if wd.intentional_stop {
                " / 手動停止中（次回手動起動まで再起動しません）"
            } else {
                ""
            }
        )
    };
    let wol_text = if def.wol {
        match crate::ops::last_wol(id) {
            t if t > 0 => format!("有効 / 最終マジックパケット {}", fmt_unix_jst(t)),
            _ => "有効 / マジックパケット未受信".to_string(),
        }
    } else {
        "無効（設定で有効化できます）".to_string()
    };
    // CD hot-swap forms (2 units).
    let media = vm::list_media_all();
    let current_cd = vm::cd_media(id);
    let mut cd_forms = String::new();
    for unit in 0..2 {
        let cur = current_cd.get(unit).cloned().unwrap_or_default();
        let mut options = format!(
            "<option value=\"\"{}>（取り出す）</option>",
            if cur.is_empty() { " selected" } else { "" }
        );
        for m in &media {
            options.push_str(&format!(
                "<option value=\"{}\"{}>{}</option>",
                esc(&m.name),
                if m.name == cur { " selected" } else { "" },
                esc(&m.name)
            ));
        }
        cd_forms.push_str(&format!(
            "<form method=\"post\" action=\"/vm/cd\" class=\"inline-fields\" style=\"margin:6px 0\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\"><input type=\"hidden\" name=\"unit\" value=\"{unit}\">\
<label>CD/DVD{} <select name=\"image\">{options}</select></label>\
<button type=\"submit\">メディア交換</button></form>",
            csrf_input(csrf),
            unit + 1
        ));
    }
    // Disk grow forms.
    let mut grow_forms = String::new();
    for (i, disk) in def.disks.iter().enumerate() {
        let online_ok = matches!(disk.bus.as_str(), "virtio" | "scsi");
        grow_forms.push_str(&format!(
            "<form method=\"post\" action=\"/vm/disk-grow\" class=\"inline-fields\" style=\"margin:6px 0\">{}\
<input type=\"hidden\" name=\"id\" value=\"{id}\"><input type=\"hidden\" name=\"index\" value=\"{i}\">\
<label>ディスク{}（{} / 現在{} GiB{}）→ <input name=\"new_gib\" type=\"number\" min=\"{}\" max=\"4096\" value=\"{}\" style=\"width:90px\"> GiB</label>\
<button type=\"submit\">拡張</button><span class=\"meta\">{}</span></form>",
            csrf_input(csrf),
            i + 1,
            esc(&disk.bus),
            disk.size_gib,
            if disk.readonly { " / 読取専用" } else { "" },
            disk.size_gib + 1,
            disk.size_gib + 1,
            if running && online_ok {
                "稼働中にオンライン拡張（ゲスト側のパーティション/FS拡張も必要）"
            } else if running {
                "このバスは稼働中拡張に非対応（停止してから拡張）"
            } else {
                "停止中拡張"
            },
        ));
    }
    format!(
        "<div class=\"card\" id=\"ops\"><h2>運用（バックアップ / ウォッチドッグ / メディア / ディスク）</h2>\
<table class=\"kv\">\
<tr><th>ウォッチドッグ</th><td>{wd_text}</td></tr>\
<tr><th>Wake-on-LAN</th><td>{wol_text}</td></tr></table>\
<div class=\"actions\" style=\"margin:10px 0\">\
<form class=\"inline\" method=\"post\" action=\"/backup/create\">{}\
<input type=\"hidden\" name=\"target\" value=\"{id}\">\
<button type=\"submit\">このVMを今すぐバックアップ{}</button></form>\
<a class=\"btn\" href=\"/backup\">バックアップ一覧</a></div>\
<h3>CD/DVDメディア（稼働中交換可）</h3>{cd_forms}\
<h3>ディスク拡張</h3>{grow_forms}</div>",
        csrf_input(csrf),
        if running { "（ライブ、クラッシュ整合）" } else { "" },
    )
}

/// Bearer-token API: read scope = GET status/metrics/screen;
/// rw scope adds POST /api/vm/action. No session, no CSRF (the
/// token itself is the credential; browsers never send it).

// ------------------------------------------------ v0.13.0 pages ----

fn pools_page(req: &Request, csrf: &str) -> String {
    let data = vm::data_dir();
    let settings = crate::settings::get();
    let mut body = String::new();
    body.push_str(&flash_html(req));
    body.push_str("<h2>ストレージプール</h2><p class=\"meta\">追加ディスクをVMディスク置き場にします（btrfs）。既定プールはデータパーティションで、従来どおりです。ミラーは2台以上でraid1（1台故障でも継続）、単体プールは後からディスク追加で容量を増やせます。初期化すると対象ディスクの内容は消えます。</p>");
    let mut rows = String::new();
    let def_status = crate::pool::pool_status(&data, None);
    rows.push_str(&format!(
        "<tr><td>{}</td><td>default</td><td>single</td><td>データパーティション</td><td>{}</td><td>{} / {}</td><td>{}</td></tr>",
        esc(&def_status.name),
        if def_status.mounted { "使用中" } else { "未マウント" },
        vm::fmt_bytes(def_status.total_bytes.saturating_sub(def_status.free_bytes)),
        vm::fmt_bytes(def_status.total_bytes),
        esc(&def_status.health)
    ));
    for pool in &settings.pools {
        let st = crate::pool::pool_status(&data, Some(pool));
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} / {}</td><td>{}</td></tr>",
            esc(&st.name),
            esc(&st.id),
            esc(&st.kind),
            esc(&st.members.join(", ")),
            if st.mounted { "マウント中" } else { "未マウント" },
            vm::fmt_bytes(st.total_bytes.saturating_sub(st.free_bytes)),
            vm::fmt_bytes(st.total_bytes),
            esc(&st.health)
        ));
    }
    body.push_str(&format!(
        "<div class=\"card\"><table class=\"grid\"><tr><th>名前</th><th>ID</th><th>種別</th><th>メンバー</th><th>状態</th><th>使用量</th><th>健全性</th></tr>{rows}</table></div>"
    ));
    // Candidate disks + create form.
    let mut disk_rows = String::new();
    let mut disk_checks = String::new();
    for d in crate::pool::candidate_disks() {
        disk_rows.push_str(&format!(
            "<tr><td>/dev/{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&d.name),
            esc(&d.model),
            esc(&d.serial),
            d.size_label(),
            match &d.blocked {
                Some(r) => esc(r),
                None => "初期化可能".to_string(),
            }
        ));
        if d.eligible() {
            disk_checks.push_str(&format!(
                "<label><input type=\"checkbox\" name=\"member_{}\"> /dev/{}（{}）</label> ",
                esc(&d.name),
                esc(&d.name),
                d.size_label()
            ));
        }
    }
    if disk_checks.is_empty() {
        disk_checks = "初期化可能なディスクがありません（起動ディスク・マウント中・使用中は対象外です）".into();
    }
    body.push_str(&format!(
        "<div class=\"card\"><h3>ディスク一覧</h3><table class=\"grid\"><tr><th>デバイス</th><th>モデル</th><th>シリアル</th><th>容量</th><th>状態</th></tr>{disk_rows}</table></div>"
    ));
    body.push_str(&format!(
        "<div class=\"card\"><h3>プール作成（初期化）</h3>\
         <p class=\"meta\">⚠ 選んだディスクは初期化され、内容は消えます。対象をシリアルまで確認し、確認欄に <code>FORMAT &lt;プールID&gt;</code> と入力してください。</p>\
         <form method=\"post\" action=\"/pools/create\">{}\
         <p>プールID <input name=\"pool_id\" required pattern=\"[a-z0-9][a-z0-9-]*\" maxlength=\"24\" placeholder=\"pool1\"> \
         名前 <input name=\"pool_name\" required maxlength=\"64\" placeholder=\"高速SSD\"> \
         種別 <select name=\"pool_kind\"><option value=\"single\">単体（容量追加可）</option><option value=\"mirror\">ミラー（raid1、2台以上）</option></select></p>\
         <p>{disk_checks}</p>\
         <p>確認 <input name=\"confirm\" required placeholder=\"FORMAT pool1\" style=\"width:220px\"> \
         <button type=\"submit\">初期化してプール作成</button></p></form></div>",
        csrf_input(csrf)
    ));
    // Add device forms per pool.
    for pool in &settings.pools {
        body.push_str(&format!(
            "<div class=\"card\"><h3>プール {} へディスク追加</h3>\
             <p class=\"meta\">追加ディスクは初期化されます。{}確認欄に <code>FORMAT {}</code> と入力してください。</p>\
             <form method=\"post\" action=\"/pools/add\">{}\
             <input type=\"hidden\" name=\"pool_id\" value=\"{}\">\
             <p>{disk_checks}</p>\
             <p>確認 <input name=\"confirm\" required placeholder=\"FORMAT {}\" style=\"width:220px\"> \
             <button type=\"submit\">追加する</button></p></form></div>",
            esc(&pool.name),
            if pool.kind == "mirror" {
                "ミラーのため追加後にraid1へ再配置（balance）が始まります。"
            } else {
                "単体プールの容量が増えます（既存データの再配置はしません）。"
            },
            esc(&pool.id),
            csrf_input(csrf),
            esc(&pool.id),
            esc(&pool.id)
        ));
    }
    body.push_str("<p class=\"meta\">VMの配置プールはVM設定の「ストレージプール」で選びます。バックアップはプール上のディスクも含めて取得され、復元先VMのプール配置に従います。プール定義は宣言的設定（pools=）に保存されますが、ディスク自体は別ホストへ設定だけ移しても付いてきません。</p>");
    page_at("ストレージプール", "pools", &body)
}

fn peers_page(req: &Request, csrf: &str) -> String {
    let settings = crate::settings::get();
    let mut body = String::new();
    body.push_str(&flash_html(req));
    body.push_str("<h2>ピアホスト／移行</h2><p class=\"meta\">別のYadoOSホストを登録すると、稼働中VMのライブマイグレーション（ディスク転送込み、共有ストレージ不要）と定期レプリケーション（停止状態の複製を相手に保持）ができます。相手ホストで発行したrw APIトークンが必要です。通信はHTTPS（自己署名証明書は初回接続時にフィンガープリントを固定します）。移行ストリーム自体は平文のため、管理LAN内でのみ使ってください。</p>");
    if let Some(job) = crate::migrate::job_status() {
        body.push_str(&format!(
            "<div class=\"card\"><h3>移行ジョブ</h3><p>VM {} → {} : {}（{}%）</p><p class=\"meta\">{}</p>{}</div>",
            job.vm_id,
            esc(&job.peer_id),
            esc(&job.phase),
            job.percent,
            esc(&job.message),
            if job.is_active() {
                format!(
                    "<form method=\"post\" action=\"/migrate/cancel\">{}<button type=\"submit\">移行を中止</button></form><script>setTimeout(function(){{location.reload()}},3000)</script>",
                    csrf_input(csrf)
                )
            } else {
                String::new()
            }
        ));
    }
    let mut rows = String::new();
    for peer in &settings.peers {
        let fp = crate::migrate::peer_cert_fingerprint(&peer.id)
            .unwrap_or_else(|| "（未接続）".into());
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td><form method=\"post\" action=\"/peers/check\" style=\"display:inline\">{}<input type=\"hidden\" name=\"peer_id\" value=\"{}\"><button type=\"submit\">接続確認</button></form> \
             <form method=\"post\" action=\"/peers/delete\" style=\"display:inline\">{}<input type=\"hidden\" name=\"peer_id\" value=\"{}\"><button type=\"submit\">削除</button></form></td></tr>",
            esc(&peer.name),
            esc(&peer.id),
            esc(&peer.address),
            if peer.token.is_empty() { "未入力" } else { "登録済み" },
            esc(&fp),
            csrf_input(csrf),
            esc(&peer.id),
            csrf_input(csrf),
            esc(&peer.id)
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"6\">ピアが登録されていません</td></tr>".into();
    }
    body.push_str(&format!(
        "<div class=\"card\"><table class=\"grid\"><tr><th>名前</th><th>ID</th><th>アドレス</th><th>トークン</th><th>証明書フィンガープリント</th><th>操作</th></tr>{rows}</table></div>"
    ));
    body.push_str(&format!(
        "<div class=\"card\"><h3>ピア登録</h3><form method=\"post\" action=\"/peers/add\">{}\
         <p>ID <input name=\"peer_id\" required pattern=\"[a-z0-9][a-z0-9-]*\" maxlength=\"24\" placeholder=\"r320\"> \
         名前 <input name=\"peer_name\" required maxlength=\"64\" placeholder=\"R320\"> \
         アドレス <input name=\"peer_address\" required placeholder=\"192.168.1.10:8443\" style=\"width:200px\"></p>\
         <p>相手のrw APIトークン <input name=\"peer_token\" type=\"password\" required style=\"width:420px\" autocomplete=\"off\"></p>\
         <p><button type=\"submit\">登録</button></p></form>\
         <p class=\"meta\">トークンはこのホストの設定に保存され、設定エクスポートからは除去されます。</p></div>",
        csrf_input(csrf)
    ));
    // Migration / replication actions per VM.
    let vms = vm::statuses();
    let mut vm_rows = String::new();
    for st in &vms {
        let mut peer_opts = String::new();
        for peer in &settings.peers {
            peer_opts.push_str(&format!(
                "<option value=\"{}\">{}</option>",
                esc(&peer.id),
                esc(&peer.name)
            ));
        }
        vm_rows.push_str(&format!(
            "<tr><td>{} {}</td><td>{}</td><td>{}</td>\
             <td><form method=\"post\" action=\"/migrate/start\" style=\"display:inline\">{}<input type=\"hidden\" name=\"id\" value=\"{}\"><select name=\"peer_id\">{peer_opts}</select> <button type=\"submit\"{}>ライブ移行</button></form> \
             <form method=\"post\" action=\"/replica/now\" style=\"display:inline\">{}<input type=\"hidden\" name=\"id\" value=\"{}\"><select name=\"peer_id\">{peer_opts}</select> <button type=\"submit\"{}>今すぐ複製</button></form></td></tr>",
            st.def.id,
            esc(&st.def.name),
            esc(&st.def.arch),
            if st.running { "稼働中" } else { "停止中" },
            csrf_input(csrf),
            st.def.id,
            if st.running && !settings.peers.is_empty() { "" } else { " disabled" },
            csrf_input(csrf),
            st.def.id,
            if settings.peers.is_empty() { " disabled" } else { "" }
        ));
    }
    body.push_str(&format!(
        "<div class=\"card\"><h3>VM移行／複製</h3><table class=\"grid\"><tr><th>VM</th><th>アーキ</th><th>状態</th><th>操作</th></tr>{vm_rows}</table>\
         <p class=\"meta\">ライブ移行はx86_64/i386の稼働中VMのみ（PCI/USBパススルー・TPM・レトロ機は不可、理由は開始時に表示）。成功すると元VMは移行済みマーク付きで停止し、二重起動を防ぎます。複製はバックアップを相手へ送って停止状態で復元します。障害時は相手側で手動起動してください（元VMが本当に止まっている確認が必要です）。</p></div>"
    ));
    // Replica schedules.
    let mut rep_rows = String::new();
    for r in &settings.replicas {
        rep_rows.push_str(&format!(
            "<tr><td>VM {}</td><td>{}</td><td>{}時間ごと</td><td>{}</td><td>{}</td>\
             <td><form method=\"post\" action=\"/replica/delete\" style=\"display:inline\">{}<input type=\"hidden\" name=\"id\" value=\"{}\"><input type=\"hidden\" name=\"peer_id\" value=\"{}\"><button type=\"submit\">削除</button></form></td></tr>",
            r.vm_id,
            esc(&r.peer_id),
            r.interval_hours,
            if r.last_ok > 0 {
                format!("最終成功 {}", fmt_unix_jst(r.last_ok))
            } else {
                "未実行".into()
            },
            esc(&r.last_error),
            csrf_input(csrf),
            r.vm_id,
            esc(&r.peer_id)
        ));
    }
    body.push_str(&format!(
        "<div class=\"card\"><h3>定期レプリケーション</h3><table class=\"grid\"><tr><th>VM</th><th>ピア</th><th>間隔</th><th>状態</th><th>エラー</th><th>操作</th></tr>{rep_rows}</table>\
         <form method=\"post\" action=\"/replica/add\">{}\
         <p>VM ID <input name=\"id\" type=\"number\" min=\"100\" max=\"999\" required style=\"width:90px\"> \
         ピアID <input name=\"peer_id\" required style=\"width:140px\"> \
         間隔（時間） <input name=\"interval_hours\" type=\"number\" min=\"1\" max=\"8760\" value=\"24\" required style=\"width:90px\"> \
         <button type=\"submit\">定期複製を追加</button></p></form></div>",
        csrf_input(csrf)
    ));
    page_at("ピアホスト／移行", "peers", &body)
}

fn spice_page(id: u32, csrf: &str) -> Option<String> {
    let def = vm::get_vm(id)?;
    let body = format!(
        "<h2>SPICEコンソール: VM {} {}</h2>\
         <p class=\"meta\">spice-html5（LGPLv3+、同梱）で接続します。クリップボード共有・解像度同期にはゲスト側spice-vdagentが必要です。音声はSPICE再生（Opus）、USBリダイレクトとマイクはブラウザ版では使えません（外部SPICEクライアント用）。</p>\
         <div id=\"message-div\" class=\"meta\"></div><div id=\"spice-screen\"></div><div id=\"debug-div\" style=\"display:none\"></div>\
         <link rel=\"stylesheet\" type=\"text/css\" href=\"/spice-html5/spice.css\">\
         <script type=\"module\">import * as SpiceHtml5 from '/spice-html5/src/main.js';\
         var scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';\
         var uri = scheme + location.host + '/api/vm/{id}/spice.ws?csrf={csrf}';\
         var sc = new SpiceHtml5.SpiceMainConn({{uri: uri, screen_id: 'spice-screen', dump_id: 'debug-div', message_id: 'message-div', password: {pw}, onerror: function(e){{ document.getElementById('message-div').textContent = '接続エラー: ' + (e && e.message ? e.message : e); }}}});\
         </script>",
        def.id,
        esc(&def.name),
        pw = crate::json::quoted(&def.spice_password)
    );
    Some(page_at("SPICEコンソール", "vms", &body))
}

fn handle_spice_ws(stream: Box<dyn ReadWrite>, req: &Request, web: &WebState, csrf: &str) {
    let mut stream = stream;
    let mut cur = ACTIVE_WS.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_WS {
            respond_html(&mut *stream, "503 Service Unavailable", "コンソール接続が上限に達しています");
            return;
        }
        match ACTIVE_WS.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
    let _ws_guard = WsGuard;
    stream.set_write_timeout_ms(10_000);
    let id: u32 = req
        .path
        .trim_start_matches("/api/vm/")
        .trim_end_matches("/spice.ws")
        .parse()
        .unwrap_or(0);
    let (_, role) = current_user();
    if role == crate::accounts::Role::Viewer {
        // SPICE has no read-only mode; viewers keep VNC console.
        respond_html(&mut *stream, "403 Forbidden", "SPICEコンソールは閲覧のみロールでは使えません（VNCコンソールを使ってください）");
        return;
    }
    let upgrade = req
        .headers
        .get("upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);
    let key = req.headers.get("sec-websocket-key").cloned();
    let csrf_ok = query_get(&req.query, "csrf").as_deref() == Some(csrf);
    if !upgrade || key.is_none() || !csrf_ok {
        respond_html(&mut *stream, "403 Forbidden", "WebSocket接続が拒否されました");
        return;
    }
    let Some(def) = vm::get_vm(id) else {
        respond_html(&mut *stream, "404 Not Found", "その仮想マシンはありません");
        return;
    };
    if !def.spice_enabled {
        respond_html(&mut *stream, "503 Service Unavailable", "このVMはSPICEが無効です。設定でSPICEを有効にしてください");
        return;
    }
    if !vm::is_running(id) {
        respond_html(&mut *stream, "503 Service Unavailable", "仮想マシンは停止中です");
        return;
    }
    let port = if def.spice_external {
        crate::spice::spice_port(id)
    } else {
        crate::spice::spice_internal_port(id)
    };
    let mut guest = match std::net::TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(e) => {
            respond_html(&mut *stream, "503 Service Unavailable", &format!("SPICEへ接続できません: {e}"));
            return;
        }
    };
    let _ = guest.set_nodelay(true);
    let accept = crate::rfb::websocket_accept(&key.unwrap());
    // spice-html5 requires the 'binary' subprotocol echo.
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    state::log_line(format!("[web] SPICE console connected: VM {id}"));
    let browser = std::sync::Arc::new(Mutex::new(stream));
    browser.lock().unwrap().set_read_timeout_ms(10);
    let alive = std::sync::Arc::new(AtomicBool::new(true));
    spawn_guest_pump(guest.try_clone().unwrap(), browser.clone(), alive.clone());
    let mut parser = WsParser::new();
    let mut chunk = [0u8; 16384];
    let mut last_session_check = Instant::now();
    'pump: loop {
        if last_session_check.elapsed() > Duration::from_secs(30) {
            last_session_check = Instant::now();
            match session_of(req, web) {
                Some((_, current_csrf, _, _)) if current_csrf == csrf => {}
                _ => break 'pump,
            }
        }
        let n = {
            let mut guard = browser.lock().unwrap();
            match guard.read(&mut chunk) {
                Ok(n) => n,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    0
                }
                Err(_) => break 'pump,
            }
        };
        if n == 0 {
            if !alive.load(Ordering::Relaxed) {
                break 'pump;
            }
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        parser.feed(&chunk[..n]);
        while let Some((opcode, payload)) = parser.next_frame() {
            match opcode {
                8 => break 'pump,
                9 => {
                    let frame = ws_frame(10, &payload);
                    let _ = browser.lock().unwrap().write_all(&frame);
                }
                1 | 2 | 0 => {
                    if guest.write_all(&payload).is_err() {
                        break 'pump;
                    }
                }
                _ => {}
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
    let _ = guest.shutdown(std::net::Shutdown::Both);
}

fn serve_spice_html5(stream: &mut dyn ReadWrite, path: &str) {
    let rel = path.trim_start_matches("/spice-html5/");
    if rel.is_empty()
        || rel.contains("..")
        || !rel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
    {
        respond_html(stream, "404 Not Found", "ファイルがありません");
        return;
    }
    let file = std::path::Path::new("/usr/share/yadoos/spice-html5").join(rel);
    let Ok(bytes) = std::fs::read(&file) else {
        respond_html(stream, "404 Not Found", "spice-html5ファイルがありません（イメージに同梱されていません）");
        return;
    };
    let ctype = if rel.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if rel.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if rel.ends_with(".html") {
        "text/html; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    respond(stream, "200 OK", ctype, &bytes, &[]);
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::new();
    for c in text.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            c if c.is_whitespace() => continue,
            _ => return Err("base64が不正です".into()),
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut acc: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            acc |= v << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

/// Receiver side of live migration (see migrate.rs protocol).
fn migrate_prepare(form: &HashMap<String, String>) -> Result<String, String> {
    let vm_id: u32 = form
        .get("vm_id")
        .and_then(|v| v.parse().ok())
        .ok_or("vm_idが不正です")?;
    if vm::is_running(vm_id) {
        return Err(format!("VM {vm_id}はこのホストで稼働中のため受け入れできません"));
    }
    let config_text = form.get("config").cloned().unwrap_or_default();
    let report = vm::parse_config_report(&config_text);
    if !report.errors.is_empty() {
        return Err(format!("VM定義が不正です: {}", report.errors.join(" / ")));
    }
    let mut def = report
        .config
        .vms
        .into_iter()
        .find(|v| v.id == vm_id)
        .ok_or("VM定義が含まれていません")?;
    def.normalize();
    def.migrated_to.clear();
    def.autostart = false;
    def.watchdog = false;
    def.wol = false;
    def.pool = "default".into();
    def.vnc_external = false;
    def.spice_external = false;
    if def.spice_enabled && def.spice_password.is_empty() {
        def.spice_password = crate::spice::generate_spice_password();
    }
    // Install/replace the stopped definition.
    let def_commit = def.clone();
    vm::save_config_mutated(|cfg| {
        validate_vm_public(&def_commit, cfg)?;
        match cfg.vms.iter_mut().find(|v| v.id == vm_id) {
            Some(slot) => *slot = def_commit.clone(),
            None => cfg.vms.push(def_commit.clone()),
        }
        Ok(())
    })?;
    crate::settings::adopt(vm::config_snapshot().host);
    // Empty own disks at configured sizes (block migration fills).
    let data = vm::data_dir();
    let dir = vm::vm_dir(&data, vm_id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    for (i, disk) in def.disks.iter().enumerate() {
        if disk.is_attached() {
            continue;
        }
        let path = vm::disk_path_for_arch(&data, vm_id, i, &def.arch);
        let _ = std::fs::remove_file(&path);
        vm::qemu_img(&[
            "create".into(),
            "-f".into(),
            "qcow2".into(),
            path.to_string_lossy().into_owned(),
            format!("{}G", disk.size_gib),
        ])
        .map_err(|e| format!("ディスク{}の作成に失敗しました: {e}", i + 1))?;
    }
    let nvram_b64 = form.get("nvram_b64").cloned().unwrap_or_default();
    if !nvram_b64.trim().is_empty() {
        let bytes = base64_decode(&nvram_b64)?;
        std::fs::write(dir.join("nvram.fd"), bytes)
            .map_err(|e| format!("NVRAM書き込み失敗: {e}"))?;
    }
    let port = 14400u16 + (vm_id - 100) as u16;
    let nbd_port = 15400u16 + (vm_id - 100) as u16;
    vm::set_incoming(vm_id, port);
    let msg = match vm::start_vm(vm_id) {
        Ok(msg) => msg,
        Err(e) => {
            vm::clear_incoming(vm_id);
            return Err(format!("移行先VMの起動に失敗しました: {e}"));
        }
    };
    // QEMU 11 removed blk= block migration; disks move via
    // NBD mirror instead. Export each own disk writable while
    // the guest waits for incoming migration.
    let bind = crate::state::shared()
        .ip
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "0.0.0.0".into());
    let nbd_result = (|| -> Result<(), String> {
        vm::qmp(
            vm_id,
            &format!(
                "{{\"execute\":\"nbd-server-start\",\"arguments\":{{\"addr\":{{\"type\":\"inet\",\"data\":{{\"host\":{},\"port\":\"{nbd_port}\"}}}}}}}}",
                crate::json::quoted(&bind)
            ),
        )?;
        for (i, disk) in def.disks.iter().enumerate() {
            if disk.is_attached() {
                continue;
            }
            vm::qmp(
                vm_id,
                &format!(
                    "{{\"execute\":\"block-export-add\",\"arguments\":{{\"id\":\"mig-hd{i}\",\"node-name\":\"hd{i}\",\"type\":\"nbd\",\"name\":\"hd{i}\",\"writable\":true}}}}"
                ),
            )
            .map_err(|e| format!("ディスク{}のNBDエクスポートに失敗しました: {e}", i + 1))?;
        }
        Ok(())
    })();
    if let Err(e) = nbd_result {
        let _ = vm::force_stop_vm(vm_id);
        return Err(format!("移行先NBD準備に失敗しました: {e}"));
    }
    state::log_line(format!(
        "[migrate] VM {vm_id} incoming準備完了 port={port} nbd={nbd_port}: {msg}"
    ));
    Ok(format!(
        "{{\"ok\":true,\"port\":{port},\"nbd_port\":{nbd_port},\"message\":{}}}",
        crate::json::quoted(&msg)
    ))
}

fn validate_vm_public(def: &VmDef, cfg: &vm::Config) -> Result<(), String> {
    vm::validate_vm(def, cfg, Some(def.id))
}

fn handle_api_token(stream: &mut dyn ReadWrite, req: &Request, token: &str) {
    let Some(scope) = crate::ops::verify_token(token) else {
        respond(
            stream,
            "401 Unauthorized",
            "application/json",
            b"{\"error\":\"invalid token\"}",
            &[("WWW-Authenticate", "Bearer")],
        );
        return;
    };
    vm::set_config_source("api");
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") => respond(
            stream,
            "200 OK",
            "application/json",
            api_status().as_bytes(),
            &[],
        ),
        ("GET", "/api/history") => respond(
            stream,
            "200 OK",
            "application/json",
            history_json_for_query(&req.query).as_bytes(),
            &[],
        ),
        ("GET", "/metrics") => respond(
            stream,
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            crate::ops::metrics_text().as_bytes(),
            &[],
        ),
        ("GET", p) if p.starts_with("/api/vm/") && p.ends_with("/screen.bmp") => {
            let id: u32 = p
                .trim_start_matches("/api/vm/")
                .trim_end_matches("/screen.bmp")
                .parse()
                .unwrap_or(0);
            match vm::screenshot_bmp(id) {
                Ok(bmp) => respond(stream, "200 OK", "image/bmp", &bmp, &[]),
                Err(e) => respond(
                    stream,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    e.as_bytes(),
                    &[],
                ),
            }
        }
        ("POST", "/api/vm/action") => {
            if scope != "rw" {
                respond(
                    stream,
                    "403 Forbidden",
                    "application/json",
                    b"{\"error\":\"read-only token\"}",
                    &[],
                );
                return;
            }
            let mut reader = BodyReader::new(stream, req);
            let body = match reader.read_all(64 * 1024) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    respond(stream, "400 Bad Request", "text/plain; charset=utf-8", e.as_bytes(), &[]);
                    return;
                }
            };
            let form = form_parse(&body);
            let id: u32 = form.get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
            let action = form.get("action").cloned().unwrap_or_default();
            let result = match action.as_str() {
                "start" => vm::start_vm(id),
                "shutdown" => vm::shutdown_vm(id),
                "reboot" => vm::reboot_vm(id),
                "force" => vm::force_stop_vm(id),
                "pause" => vm::pause_vm(id),
                "resume" => vm::resume_vm(id),
                _ => Err(format!("不明な操作です: {action}")),
            };
            match result {
                Ok(msg) => respond(
                    stream,
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"message\":{}}}", crate::json::quoted(&msg)).as_bytes(),
                    &[],
                ),
                Err(e) => respond(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":{}}}", crate::json::quoted(&e)).as_bytes(),
                    &[],
                ),
            }
        }
        ("POST", "/api/migrate/prepare") | ("POST", "/api/migrate/cancel") => {
            if scope != "rw" {
                respond(stream, "403 Forbidden", "application/json", b"{\"error\":\"read-only token\"}", &[]);
                return;
            }
            let mut reader = BodyReader::new(stream, req);
            let body = match reader.read_all(4 * 1024 * 1024) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    respond(stream, "400 Bad Request", "text/plain; charset=utf-8", e.as_bytes(), &[]);
                    return;
                }
            };
            let form = form_parse(&body);
            let result = if req.path == "/api/migrate/prepare" {
                migrate_prepare(&form)
            } else {
                let vm_id: u32 = form.get("vm_id").and_then(|v| v.parse().ok()).unwrap_or(0);
                if vm::is_running(vm_id) {
                    // Only stop a VM still waiting for incoming:
                    // guest never resumed means QMP status is
                    // prelaunch/inmigrate. If running normally, do
                    // nothing (never kill a migrated guest).
                    let status = vm::hmp(vm_id, "info status").unwrap_or_default();
                    if status.contains("prelaunch") || status.contains("inmigrate") {
                        vm::force_stop_vm(vm_id).map(|m| {
                            format!("{{\"ok\":true,\"message\":{}}}", crate::json::quoted(&m))
                        })
                    } else {
                        Ok("{\"ok\":true,\"message\":\"guest already resumed; not stopping\"}".into())
                    }
                } else {
                    Ok("{\"ok\":true,\"message\":\"not running\"}".into())
                }
            };
            match result {
                Ok(json) => respond(stream, "200 OK", "application/json", json.as_bytes(), &[]),
                Err(e) => respond(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":{}}}", crate::json::quoted(&e)).as_bytes(),
                    &[],
                ),
            }
        }
        ("POST", "/api/migrate/replica") => {
            if scope != "rw" {
                respond(stream, "403 Forbidden", "application/json", b"{\"error\":\"read-only token\"}", &[]);
                return;
            }
            let result = receive_replica(stream, req);
            match result {
                Ok(msg) => respond(
                    stream,
                    "200 OK",
                    "application/json",
                    format!("{{\"ok\":true,\"message\":{}}}", crate::json::quoted(&msg)).as_bytes(),
                    &[],
                ),
                Err(e) => respond(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":{}}}", crate::json::quoted(&e)).as_bytes(),
                    &[],
                ),
            }
        }
        _ => respond(
            stream,
            "404 Not Found",
            "application/json",
            b"{\"error\":\"not found\"}",
            &[],
        ),
    }
}

fn receive_replica(stream: &mut dyn ReadWrite, req: &Request) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let vm_id: u32 = req
        .headers
        .get("x-yadoos-vm-id")
        .and_then(|v| v.parse().ok())
        .ok_or("X-YadoOS-VM-Idヘッダが不正です")?;
    if vm::is_running(vm_id) {
        return Err(format!("VM {vm_id}はこのホストで稼働中のため複製を受け入れできません"));
    }
    let name = req
        .headers
        .get("x-yadoos-backup-name")
        .cloned()
        .unwrap_or_default();
    if !crate::backup::valid_backup_name(&name) {
        return Err(format!("バックアップ名が不正です: {name}"));
    }
    let want_sha = req
        .headers
        .get("x-yadoos-sha256")
        .cloned()
        .unwrap_or_default()
        .to_lowercase();
    let data = vm::data_dir();
    let tmp_dir = data.join("tmp");
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("tmp作成失敗: {e}"))?;
    let tmp = tmp_dir.join(format!(".replica-{name}"));
    let mut reader = BodyReader::new(stream, req);
    let mut hasher = Sha256::new();
    {
        let mut file = std::fs::File::create(&tmp).map_err(|e| format!("受信ファイル作成失敗: {e}"))?;
        loop {
            if reader.pos < reader.buf.len() {
                let chunk = &reader.buf[reader.pos..];
                hasher.update(chunk);
                file.write_all(chunk).map_err(|e| format!("受信書き込み失敗: {e}"))?;
                reader.pos = reader.buf.len();
            }
            if reader.remaining == 0 {
                break;
            }
            if !reader.fill() {
                break;
            }
        }
        file.sync_all().ok();
    }
    let got = format!("{:x}", hasher.finalize());
    if !want_sha.is_empty() && got != want_sha {
        let _ = std::fs::remove_file(&tmp);
        return Err("SHA-256が一致しません（転送破損）".into());
    }
    let backups = crate::backup::backups_dir();
    std::fs::create_dir_all(&backups).map_err(|e| format!("backups作成失敗: {e}"))?;
    let dest = backups.join(&name);
    std::fs::rename(&tmp, &dest).map_err(|e| format!("バックアップ配置失敗: {e}"))?;
    let msg = crate::backup::restore_backup(&name, Some(vm_id))?;
    // Replica stays stopped, autostart cleared.
    let _ = vm::save_config_mutated(|cfg| {
        if let Some(v) = cfg.vms.iter_mut().find(|v| v.id == vm_id) {
            v.autostart = false;
            v.migrated_to.clear();
        }
        Ok(())
    });
    crate::settings::adopt(vm::config_snapshot().host);
    state::log_line(format!("[replica] VM {vm_id} 複製を受信・復元しました: {msg}"));
    Ok(format!("VM {vm_id} の複製を復元しました（停止状態）: {msg}"))
}

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod role_tests {
    use super::role_gate;
    use crate::accounts::Role;

    #[test]
    fn viewer_console_filter() {
        let mut buf = Vec::new();
        // UpdateRequest(10, keep) + KeyEvent(8, drop) + Pointer(6, drop)
        let mut data = vec![3u8; 10];
        data.extend_from_slice(&[4u8; 8]);
        data.extend_from_slice(&[5u8; 6]);
        let out = super::rfb_filter_viewer(&mut buf, &data);
        assert_eq!(out.len(), 10);
        assert!(buf.is_empty());
        // Fragmented update request.
        let out = super::rfb_filter_viewer(&mut buf, &[3, 0, 0]);
        assert!(out.is_empty());
        let out = super::rfb_filter_viewer(&mut buf, &[0; 7]);
        assert_eq!(out.len(), 10);
    }

    #[test]
    fn role_permissions() {
        assert!(role_gate(Role::Admin, "POST", "/accounts/create").is_ok());
        assert!(role_gate(Role::Operator, "POST", "/vm/action").is_ok());
        assert!(role_gate(Role::Operator, "POST", "/accounts/create").is_err());
        assert!(role_gate(Role::Operator, "POST", "/host/power").is_err());
        assert!(role_gate(Role::Operator, "GET", "/host").is_err());
        assert!(role_gate(Role::Viewer, "GET", "/").is_ok());
        assert!(role_gate(Role::Viewer, "POST", "/vm/action").is_err());
        assert!(role_gate(Role::Viewer, "GET", "/config/export").is_err());
        assert!(role_gate(Role::Viewer, "GET", "/backup/download").is_err());
        // v0.12.0: diag download / notify / external backup are
        // admin-only; VM firewall is an operator VM operation.
        assert!(role_gate(Role::Admin, "POST", "/host/diag").is_ok());
        assert!(role_gate(Role::Admin, "GET", "/host/diag/download").is_ok());
        assert!(role_gate(Role::Operator, "POST", "/host/diag").is_err());
        assert!(role_gate(Role::Operator, "GET", "/host/diag/download").is_err());
        assert!(role_gate(Role::Viewer, "GET", "/host/diag/download").is_err());
        assert!(role_gate(Role::Operator, "POST", "/host/notify/test").is_err());
        assert!(role_gate(Role::Operator, "POST", "/backup/external").is_err());
        assert!(role_gate(Role::Operator, "POST", "/backup/external/settings").is_err());
        assert!(role_gate(Role::Viewer, "POST", "/backup/external").is_err());
        assert!(role_gate(Role::Operator, "POST", "/vm/firewall").is_ok());
        assert!(role_gate(Role::Viewer, "POST", "/vm/firewall").is_err());
        assert!(role_gate(Role::Viewer, "GET", "/api/history").is_ok());
        assert!(role_gate(Role::Operator, "POST", "/host/history-settings").is_err());
    }
}

mod ws_tests {
    use super::*;


    #[test]
    fn host_header_and_upload_caps() {
        assert_eq!(valid_host_header("192.168.1.10:8443").as_deref(), Some("192.168.1.10"));
        assert_eq!(valid_host_header("r320.local").as_deref(), Some("r320.local"));
        assert_eq!(valid_host_header("[::1]:8443").as_deref(), Some("[::1]"));
        assert!(valid_host_header("evil.com@x").is_none());
        assert!(valid_host_header("a b").is_none());
        assert!(valid_host_header("../etc").is_none());
        assert!(valid_host_header("").is_none());
        assert_eq!(upload_cap("/config/import"), 1024 * 1024);
        assert_eq!(upload_cap("/floppy/upload"), 2_949_120);
        assert_eq!(upload_cap("/update/upload"), 512 * 1024 * 1024);
    }

    #[test]
    fn upload_capacity_and_drain() {
        let gib = 1024 * 1024 * 1024u64;
        // Route cap binds when disk is roomy.
        assert_eq!(effective_upload_cap(64 * gib, 100 * gib), 64 * gib);
        // Live tmpfs: free minus reserve binds.
        assert_eq!(
            effective_upload_cap(64 * gib, 1536 * 1024 * 1024),
            1536 * 1024 * 1024 - UPLOAD_RESERVE_BYTES
        );
        // Nearly full: zero, never underflow.
        assert_eq!(effective_upload_cap(64 * gib, 1024), 0);
        // Drain is bounded in time, full remaining in bytes.
        let (bytes, budget) = drain_plan(2_000_000_000);
        assert_eq!(bytes, 2_000_000_000);
        assert!(budget <= Duration::from_secs(60));
        assert_eq!(esc("a'b\"c<d>&"), "a&#39;b&quot;c&lt;d&gt;&amp;");
    }

    #[test]
    fn login_gate_reservation_race() {
        // 64 parallel attempts: at most 5 per peer may verify.
        let gate = std::sync::Arc::new(Mutex::new(LoginGate {
            per_peer: HashMap::new(),
            global: (0, Instant::now()),
        }));
        let mut handles = Vec::new();
        for _ in 0..64 {
            let gate = gate.clone();
            handles.push(std::thread::spawn(move || {
                gate.lock().unwrap().reserve("10.0.2.2", Instant::now())
            }));
        }
        let allowed = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(allowed, 5);
        // Global cap across peers.
        let mut gate = LoginGate {
            per_peer: HashMap::new(),
            global: (0, Instant::now()),
        };
        let now = Instant::now();
        let mut allowed = 0;
        for i in 0..64 {
            if gate.reserve(&format!("10.0.0.{i}"), now) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 20);
        // Window expiry frees slots; success clears the peer.
        let later = now + Duration::from_secs(61);
        assert!(gate.reserve("10.0.0.1", later));
        gate.success("10.0.0.1");
        for _ in 0..5 {
            assert!(gate.reserve("10.0.0.1", later));
        }
        assert!(!gate.reserve("10.0.0.1", later));
    }

    fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = vec![0x80 | opcode];
        if payload.len() < 126 {
            out.push(0x80 | payload.len() as u8);
        } else {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        out
    }

    #[test]
    fn ws_frame_roundtrip_and_masking() {
        let mut p = WsParser::new();
        let frame = masked_frame(2, b"RFB 003.008\n");
        // Feed in two chunks: parser must wait for completeness.
        p.feed(&frame[..5]);
        assert!(p.next_frame().is_none());
        p.feed(&frame[5..]);
        let (op, payload) = p.next_frame().unwrap();
        assert_eq!(op, 2);
        assert_eq!(payload, b"RFB 003.008\n");
        // Extended length.
        let big = vec![7u8; 300];
        p.feed(&masked_frame(2, &big));
        let (op, payload) = p.next_frame().unwrap();
        assert_eq!((op, payload.len()), (2, 300));
        assert!(payload.iter().all(|&b| b == 7));
        // Server frame encoding lengths.
        assert_eq!(ws_frame(2, &[1, 2, 3])[1], 3);
        assert_eq!(ws_frame(2, &vec![0u8; 200])[1], 126);
        assert_eq!(ws_frame(2, &vec![0u8; 70000])[1], 127);
    }
}
