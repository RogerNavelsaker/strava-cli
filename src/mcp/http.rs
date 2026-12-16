//! Streamable HTTP server (POST /mcp, DELETE /mcp for legacy sessions, GET /healthz), optionally
//! TLS via rustls. Small hand-written HTTP/1.1: one request per connection, bounded head and
//! body, read/write timeouts, thread per connection with a hard cap.

use super::core::{Caller, Core, HttpMeta, Rpc};
use super::tokens::{AuthError, Client, TokenStore};
use crate::oauth;
use base64::Engine;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

pub struct HttpConfig {
    pub allow_origins: Vec<String>,
    /// Lowercase host names (no port) accepted in `Host`.
    pub allow_hosts: Vec<String>,
    pub max_conns: usize,
}

impl HttpConfig {
    /// Default `Host` allow-list: loopback names, plus the bind address and any extras.
    pub fn new(
        bind: SocketAddr,
        allow_origins: Vec<String>,
        extra_hosts: Vec<String>,
        max_clients: usize,
    ) -> Self {
        let mut hosts: Vec<String> = ["localhost", "127.0.0.1", "::1"]
            .into_iter()
            .map(String::from)
            .collect();
        if !bind.ip().is_unspecified() {
            hosts.push(bind.ip().to_string());
        }
        hosts.extend(extra_hosts.into_iter().map(|h| h.to_ascii_lowercase()));
        HttpConfig {
            allow_origins: allow_origins
                .into_iter()
                .map(|o| o.trim_end_matches('/').to_ascii_lowercase())
                .collect(),
            allow_hosts: hosts,
            max_conns: max_clients.saturating_mul(8).max(32),
        }
    }
}

/// Refuse a non-loopback bind unless TLS is configured or plaintext is explicitly accepted.
pub fn check_bind(addr: SocketAddr, tls: bool, insecure_plaintext: bool) -> Result<(), String> {
    if addr.ip().is_loopback() || tls {
        return Ok(());
    }
    if insecure_plaintext {
        eprintln!(
            "WARNING: serving plaintext HTTP on {addr}: client tokens and Strava data cross the network unencrypted. \
             Use only behind a TLS-terminating reverse proxy or a trusted private network (tailnet, VPN)."
        );
        return Ok(());
    }
    Err(format!(
        "refusing to listen on non-loopback address {addr} without TLS: pass --tls-cert/--tls-key, \
         or --insecure-allow-plaintext behind a trusted reverse proxy or tailnet"
    ))
}

pub fn tls_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot read --tls-cert {}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("bad certificate in {}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate found in {}", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("cannot read --tls-key {}: {e}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate/key rejected: {e}"))?;
    Ok(Arc::new(cfg))
}

// ---------------- sessions (legacy era) ----------------

struct Session {
    client: String,
    fingerprint: String,
    last: Instant,
}

/// `Mcp-Session-Id` sessions, each bound to the token that opened it.
pub struct Sessions {
    map: Mutex<HashMap<String, Session>>,
    idle: Duration,
    max: usize,
}

impl Sessions {
    pub fn new(idle: Duration, max: usize) -> Self {
        Sessions {
            map: Mutex::new(HashMap::new()),
            idle,
            max,
        }
    }

    fn prune(&self, m: &mut HashMap<String, Session>) {
        let idle = self.idle;
        m.retain(|_, s| s.last.elapsed() < idle);
    }

    pub fn open(&self, c: &Client) -> Option<String> {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut m);
        if m.len() >= self.max {
            // a client re-initializing replaces its own oldest session before anyone is refused
            let oldest = m
                .iter()
                .filter(|(_, s)| s.client == c.name)
                .min_by_key(|(_, s)| s.last)
                .map(|(k, _)| k.clone());
            m.remove(&oldest?);
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        m.insert(
            id.clone(),
            Session {
                client: c.name.clone(),
                fingerprint: c.fingerprint.clone(),
                last: Instant::now(),
            },
        );
        Some(id)
    }

    /// True if `id` is live and was opened by exactly this token; touches it.
    pub fn check(&self, id: &str, c: &Client) -> bool {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut m);
        match m.get_mut(id) {
            Some(s) if s.client == c.name && s.fingerprint == c.fingerprint => {
                s.last = Instant::now();
                true
            }
            _ => false,
        }
    }

    pub fn close(&self, id: &str, c: &Client) -> bool {
        if !self.check(id, c) {
            return false;
        }
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
            .is_some()
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------- request parsing ----------------

struct Head {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    /// Bytes already read past the header block.
    rest: Vec<u8>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum HeadErr {
    Closed,
    Bad(&'static str),
}

fn read_head(s: &mut dyn Read) -> Result<Head, HeadErr> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD {
            return Err(HeadErr::Bad("request header too large"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(HeadErr::Closed),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| HeadErr::Bad("non-UTF-8 header"))?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(path), Some(ver)) = (first.next(), first.next(), first.next()) else {
        return Err(HeadErr::Bad("malformed request line"));
    };
    if !ver.starts_with("HTTP/1.") {
        return Err(HeadErr::Bad("unsupported HTTP version"));
    }
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').ok_or(HeadErr::Bad("malformed header"))?;
        if k.is_empty() || k.contains([' ', '\t']) {
            return Err(HeadErr::Bad("malformed header name"));
        }
        headers.push((k.to_string(), v.trim().to_string()));
    }
    // duplicated security-relevant headers are a smuggling/confusion vector
    for name in [
        "host",
        "authorization",
        "content-length",
        "origin",
        "mcp-session-id",
    ] {
        if headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
            > 1
        {
            return Err(HeadErr::Bad("duplicate header"));
        }
    }
    Ok(Head {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        rest: buf[end + 4..].to_vec(),
    })
}

fn read_body(s: &mut dyn Read, head: &Head, max: usize) -> Result<Vec<u8>, (u16, &'static str)> {
    if head.header("transfer-encoding").is_some() {
        return Err((
            411,
            "chunked request bodies are not supported; send Content-Length",
        ));
    }
    let len: usize = head
        .header("content-length")
        .ok_or((411, "Content-Length required"))?
        .parse()
        .map_err(|_| (400, "bad Content-Length"))?;
    if len > max {
        return Err((413, "request body too large"));
    }
    let mut body = head.rest.clone();
    if body.len() > len {
        body.truncate(len);
    }
    let mut chunk = [0u8; 8192];
    while body.len() < len {
        let want = (len - body.len()).min(chunk.len());
        match s.read(&mut chunk[..want]) {
            Ok(0) | Err(_) => return Err((400, "incomplete request body")),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    Ok(body)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Service Unavailable",
    }
}

fn respond(s: &mut dyn Write, status: u16, extra: &[(&str, String)], body: Option<&Value>) {
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut out = format!(
        "HTTP/1.1 {status} {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
        reason(status)
    );
    if body.is_some() {
        out.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
    let _ = s.write_all(out.as_bytes());
    let _ = s.write_all(payload.as_bytes());
    let _ = s.flush();
}

/// A connection we can half-close after answering.
trait Conn: Read + Write {
    /// Signal end-of-response and bound how long we wait for the peer afterwards.
    fn half_close(&mut self);
}

impl Conn for TcpStream {
    fn half_close(&mut self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
        let _ = self.set_read_timeout(Some(Duration::from_millis(300)));
    }
}

impl Conn for StreamOwned<ServerConnection, TcpStream> {
    fn half_close(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush();
        let _ = self.sock.shutdown(std::net::Shutdown::Write);
        let _ = self.sock.set_read_timeout(Some(Duration::from_millis(300)));
    }
}

/// Respond to a request whose body we did not (fully) read, then swallow what is already in
/// flight so closing the socket does not reset the connection before the client reads us.
fn reject<S: Conn>(s: &mut S, status: u16, extra: &[(&str, String)], body: Option<&Value>) {
    respond(s, status, extra, body);
    s.half_close();
    let mut sink = [0u8; 8192];
    let mut budget: usize = 64 * 1024;
    while budget > 0 {
        match s.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => budget = budget.saturating_sub(n),
        }
    }
}

fn rpc_error(status: u16, code: i64, msg: &str) -> Rpc {
    Rpc::err(status, Value::Null, code, msg, None)
}

/// `Host` without its port.
fn host_name(h: &str) -> String {
    let h = h.trim();
    if let Some(rest) = h.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_ascii_lowercase();
    }
    match h.rsplit_once(':') {
        Some((n, p)) if p.chars().all(|c| c.is_ascii_digit()) => n.to_ascii_lowercase(),
        _ => h.to_ascii_lowercase(),
    }
}

fn bearer(head: &Head) -> Option<&str> {
    let v = head.header("authorization")?;
    let (scheme, tok) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(tok.trim())
}

pub struct Server<'a> {
    pub core: &'a Core<'a>,
    pub tokens: &'a TokenStore,
    pub cfg: HttpConfig,
    pub sessions: Sessions,
    pub shutdown: &'a AtomicBool,
}

impl Server<'_> {
    /// Accept until `shutdown`, then wait for in-flight requests to finish.
    pub fn run(
        &self,
        listener: &TcpListener,
        tls: Option<Arc<ServerConfig>>,
    ) -> Result<(), String> {
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot configure listener: {e}"))?;
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            while !self.shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
                        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
                        if active.load(Ordering::SeqCst) >= self.cfg.max_conns {
                            let mut tcp = tcp;
                            respond(&mut tcp, 503, &[("Retry-After", "1".into())], None);
                            continue;
                        }
                        active.fetch_add(1, Ordering::SeqCst);
                        let (tls, active) = (tls.clone(), &active);
                        scope.spawn(move || {
                            match tls {
                                Some(cfg) => {
                                    if let Ok(c) = ServerConnection::new(cfg) {
                                        self.serve(StreamOwned::new(c, tcp));
                                    }
                                }
                                None => self.serve(tcp),
                            }
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        self.tokens.flush_last_used();
        Ok(())
    }

    fn serve<S: Conn>(&self, mut s: S) {
        let head = match read_head(&mut s) {
            Ok(h) => h,
            Err(HeadErr::Closed) => return,
            Err(HeadErr::Bad(m)) => {
                let r = rpc_error(400, -32600, m);
                return reject(&mut s, 400, &[], r.body.as_ref());
            }
        };
        if let Err((status, code, msg)) = self.check_host_origin(&head) {
            self.core.audit.event("rejected", None, msg);
            let r = rpc_error(status, code, msg);
            return reject(&mut s, status, &[], r.body.as_ref());
        }
        let path = head.path.split('?').next().unwrap_or("");
        match (head.method.as_str(), path) {
            ("GET", "/healthz") => {
                return reject(&mut s, 200, &[], Some(&json!({"status": "ok"})));
            }
            (_, "/mcp") => {}
            _ => {
                let r = rpc_error(404, -32601, "not found");
                return reject(&mut s, 404, &[], r.body.as_ref());
            }
        }
        let client = match self.tokens.authenticate(bearer(&head), oauth::now()) {
            Ok(c) => c,
            Err(e) => {
                let why = match e {
                    AuthError::Missing => "missing",
                    AuthError::Invalid => "invalid",
                    AuthError::Expired => "expired",
                };
                self.core.audit.event("auth_failed", None, why);
                let r = rpc_error(401, -32001, "unauthorized: valid bearer token required");
                return reject(
                    &mut s,
                    401,
                    &[("WWW-Authenticate", "Bearer realm=\"strava-mcp\"".into())],
                    r.body.as_ref(),
                );
            }
        };
        let sid = head.header("mcp-session-id").map(str::to_string);
        match head.method.as_str() {
            "POST" => self.post(&mut s, &head, &client, sid.as_deref()),
            "DELETE" => {
                let closed = sid
                    .as_deref()
                    .is_some_and(|id| self.sessions.close(id, &client));
                if closed {
                    self.core
                        .audit
                        .event("session_close", Some(&client.name), "delete");
                    respond(&mut s, 200, &[], None);
                } else {
                    // modern servers keep no sessions: DELETE has nothing to terminate
                    let r = rpc_error(404, -32001, "no such session");
                    reject(
                        &mut s,
                        if sid.is_some() { 404 } else { 405 },
                        &[("Allow", "POST".into())],
                        r.body.as_ref(),
                    );
                }
            }
            _ => {
                let r = rpc_error(
                    405,
                    -32601,
                    "use POST (this server offers no standalone event stream)",
                );
                reject(
                    &mut s,
                    405,
                    &[("Allow", "POST, DELETE".into())],
                    r.body.as_ref(),
                );
            }
        }
    }

    fn check_host_origin(&self, head: &Head) -> Result<(), (u16, i64, &'static str)> {
        let host = head.header("host").map(host_name);
        if !host.is_some_and(|h| self.cfg.allow_hosts.contains(&h)) {
            return Err((403, -32600, "Host header not allowed (see --allow-host)"));
        }
        if let Some(o) = head.header("origin") {
            let o = o.trim_end_matches('/').to_ascii_lowercase();
            if !self.cfg.allow_origins.contains(&o) {
                return Err((403, -32600, "Origin not allowed (see --allow-origin)"));
            }
        }
        Ok(())
    }

    fn post<S: Conn>(&self, s: &mut S, head: &Head, client: &Client, sid: Option<&str>) {
        let body = match read_body(s, head, self.core.cfg.max_body) {
            Ok(b) => b,
            Err((status, m)) => {
                let r = rpc_error(status, -32600, m);
                return reject(s, status, &[], r.body.as_ref());
            }
        };
        let msg: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                let r = rpc_error(400, -32700, "parse error");
                return respond(s, 400, &[], r.body.as_ref());
            }
        };
        let modern = msg
            .pointer("/params/_meta")
            .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
            .is_some();
        let is_init = msg.get("method").and_then(Value::as_str) == Some("initialize");
        let legacy = match sid {
            // the modern era keeps no sessions: a stray header is ignored
            Some(id) if !modern && !is_init => {
                if !self.sessions.check(id, client) {
                    let r = rpc_error(404, -32001, "session not found; send `initialize` again");
                    return respond(s, 404, &[], r.body.as_ref());
                }
                true
            }
            _ => false,
        };
        let meta = HttpMeta {
            protocol: head.header("mcp-protocol-version").map(str::to_string),
            method: head.header("mcp-method").map(str::to_string),
            name: head.header("mcp-name").map(str::to_string),
        };
        let caller = Caller {
            name: client.name.clone(),
            grant: client.grant.clone(),
        };
        let rpc = self.core.handle(&caller, &msg, legacy, Some(&meta));
        let mut extra = Vec::new();
        if rpc.initialized {
            match self.sessions.open(client) {
                Some(id) => {
                    self.core
                        .audit
                        .event("session_open", Some(&client.name), "initialize");
                    extra.push(("Mcp-Session-Id", id));
                }
                None => {
                    let r = rpc_error(503, -32000, "too many active clients; retry later");
                    return respond(s, 503, &[("Retry-After", "5".into())], r.body.as_ref());
                }
            }
        }
        respond(s, rpc.status, &extra, rpc.body.as_ref());
    }
}

/// Bind and report the actual address (tests bind port 0).
pub fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), String> {
    let l = TcpListener::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let a = l.local_addr().map_err(|e| e.to_string())?;
    Ok((l, a))
}

pub fn parse_listen(s: &str) -> Result<SocketAddr, String> {
    s.parse::<SocketAddr>()
        .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 8787)))
        .map_err(|_| format!("invalid --listen `{s}` (expected ip:port, e.g. 127.0.0.1:8787)"))
}
