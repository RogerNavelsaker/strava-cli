//! Strava OAuth2 (authorization code; client secret required, no PKCE support documented).

use crate::credstore::Secret;
use crate::transport::{self, Error};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

pub const SCOPES: [&str; 7] = [
    "read",
    "read_all",
    "profile:read_all",
    "profile:write",
    "activity:read",
    "activity:read_all",
    "activity:write",
];
pub const DEFAULT_SCOPES: [&str; 3] = ["read", "activity:read_all", "profile:read_all"];

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Parse a comma/space separated scope list; unknown scopes are rejected, order preserved.
pub fn parse_scopes(s: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for sc in s
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty())
    {
        if !SCOPES.contains(&sc) {
            return Err(format!("unknown scope `{sc}`; valid: {}", SCOPES.join(",")));
        }
        if !out.iter().any(|o| o == sc) {
            out.push(sc.to_string());
        }
    }
    if out.is_empty() {
        return Err("at least one scope is required".into());
    }
    Ok(out)
}

pub fn validate_client_id(id: &str) -> Result<(), String> {
    if !id.is_empty() && id.len() <= 20 && id.chars().all(|c| c.is_ascii_digit()) {
        Ok(())
    } else {
        Err("client id must be the numeric Strava application id".into())
    }
}

/// `have` satisfies `need` if equal, or if it is the `_all` superset (`read_all` ⊇ `read`,
/// `activity:read_all` ⊇ `activity:read`).
pub fn scope_satisfies(have: &[String], need: &str) -> bool {
    have.iter().any(|h| {
        h == need
            || (need == "read" && h == "read_all")
            || (need == "activity:read" && h == "activity:read_all")
    })
}

pub fn random_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("no secure randomness: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub fn authorization_url(
    origin: &Url,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &str,
    force: bool,
) -> Url {
    let mut u = origin.join("/oauth/authorize").expect("static path");
    u.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("approval_prompt", if force { "force" } else { "auto" })
        .append_pair("scope", &scopes.join(","))
        .append_pair("state", state);
    u
}

// ---------- loopback callback ----------

pub struct Callback {
    pub code: Secret,
    /// Scopes the user actually granted (comma-separated in the callback).
    pub scope: Option<String>,
    stream: std::net::TcpStream,
}

impl Callback {
    pub fn finish(self, ok: bool) {
        if ok {
            send_page(
                self.stream,
                "200 OK",
                "Login complete. You can close this tab and return to the terminal.",
            );
        } else {
            send_page(
                self.stream,
                "400 Bad Request",
                "Login failed. Return to the terminal.",
            );
        }
    }
}

pub struct CallbackListener {
    listener: TcpListener,
    pub port: u16,
}

/// Bind the loopback callback (`port` 0 = any free port).
pub fn bind_callback(port: u16) -> Result<CallbackListener, String> {
    let addr: SocketAddr = (std::net::Ipv4Addr::LOCALHOST, port).into();
    let listener = TcpListener::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener setup: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    Ok(CallbackListener { listener, port })
}

pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | ' ' | ','))
        .take(100)
        .collect()
}

fn send_page(mut s: std::net::TcpStream, status: &str, text: &str) {
    let body = format!("<!doctype html><meta charset=utf-8><title>strava</title><p>{text}</p>");
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
}

fn read_head(s: &mut std::net::TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while buf.len() < 8192 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8(buf).ok()
}

impl CallbackListener {
    /// Wait for exactly one valid callback at `/callback`. Other paths/hosts are answered and
    /// ignored; a `state` mismatch or an `error` parameter aborts.
    pub fn wait(self, state: &str, deadline: Instant) -> Result<Callback, String> {
        let host_header = format!("localhost:{}", self.port);
        loop {
            if Instant::now() >= deadline {
                return Err("timed out waiting for the browser callback".into());
            }
            let mut stream = match self.listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(e) => return Err(format!("callback listener: {e}")),
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Some(head) = read_head(&mut stream) else {
                continue;
            };
            let mut lines = head.split("\r\n");
            let mut first = lines.next().unwrap_or_default().split(' ');
            let (method, target) = (first.next(), first.next());
            let host = lines
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.trim().to_string());
            let Some(url) = target
                .filter(|_| method == Some("GET"))
                .and_then(|t| Url::parse(&format!("http://localhost{t}")).ok())
            else {
                send_page(stream, "400 Bad Request", "bad request");
                continue;
            };
            if url.path() != "/callback" || host.as_deref() != Some(host_header.as_str()) {
                send_page(stream, "404 Not Found", "not found");
                continue;
            }
            let q: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            if get("state") != Some(state) {
                send_page(stream, "400 Bad Request", "state mismatch; login aborted");
                return Err("callback `state` mismatch; aborting".into());
            }
            if let Some(e) = get("error") {
                send_page(stream, "400 Bad Request", "authorization failed");
                return Err(format!("authorization denied: {}", sanitize(e)));
            }
            let Some(code) = get("code").filter(|c| !c.is_empty()) else {
                send_page(stream, "400 Bad Request", "missing code");
                return Err("callback carried no authorization code".into());
            };
            return Ok(Callback {
                code: Secret::new(code),
                scope: get("scope").map(String::from),
                stream,
            });
        }
    }
}

// ---------- tokens ----------

/// Everything stored in the OS credential store under the tokens entry. Never printed.
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenBlob {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: u64,
    pub athlete_id: Option<u64>,
    /// Scopes granted by the user (may be fewer than requested).
    pub scope: Vec<String>,
    pub client_id: String,
    pub origin: String,
}

impl std::fmt::Debug for TokenBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBlob")
            .field("tokens", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("athlete_id", &self.athlete_id)
            .field("scope", &self.scope)
            .finish()
    }
}

pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: u64,
    pub athlete_id: Option<u64>,
}

pub enum RefreshError {
    /// The refresh token or client was rejected (400/401): re-login needed.
    InvalidGrant,
    Other(String),
}

fn token_post(origin: &Url, form: &[(&str, &str)]) -> Result<(u16, serde_json::Value), String> {
    let url = origin.join("/oauth/token").expect("static path");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish()
        .into_bytes();
    let r = transport::send_once(
        &url,
        "POST",
        &[
            ("Content-Type", "application/x-www-form-urlencoded".into()),
            ("Accept", "application/json".into()),
        ],
        body,
    )
    .map_err(|e: Error| format!("token request: {e}"))?;
    Ok((
        r.status,
        serde_json::from_slice(&r.body).unwrap_or_default(),
    ))
}

fn error_text(v: &serde_json::Value) -> String {
    let msg = v
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("no message");
    let code = v
        .pointer("/errors/0/code")
        .and_then(|m| m.as_str())
        .unwrap_or("");
    sanitize(&format!("{msg} {code}"))
}

fn parse_tokens(status: u16, v: &serde_json::Value) -> Result<TokenResponse, String> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
    let access_token = s("access_token")
        .ok_or_else(|| format!("token endpoint returned HTTP {status} without access_token"))?;
    let expires_at = v
        .get("expires_at")
        .and_then(|x| x.as_u64())
        .or_else(|| {
            v.get("expires_in")
                .and_then(|x| x.as_u64())
                .map(|n| now() + n)
        })
        .ok_or("token response has no expiry")?;
    Ok(TokenResponse {
        access_token,
        refresh_token: s("refresh_token"),
        expires_at,
        athlete_id: v.pointer("/athlete/id").and_then(|x| x.as_u64()),
    })
}

pub fn exchange(
    origin: &Url,
    client_id: &str,
    secret: &Secret,
    code: &Secret,
) -> Result<TokenResponse, String> {
    let (status, v) = token_post(
        origin,
        &[
            ("client_id", client_id),
            ("client_secret", secret.expose()),
            ("code", code.expose()),
            ("grant_type", "authorization_code"),
        ],
    )?;
    if status != 200 {
        return Err(secret.redact(&code.redact(&format!(
            "code exchange failed: HTTP {status}: {}",
            error_text(&v)
        ))));
    }
    let t = parse_tokens(status, &v)?;
    if t.refresh_token.is_none() {
        return Err("code exchange returned no refresh token".into());
    }
    Ok(t)
}

pub fn refresh(
    origin: &Url,
    client_id: &str,
    secret: &Secret,
    refresh_token: &str,
) -> Result<TokenResponse, RefreshError> {
    let (status, v) = token_post(
        origin,
        &[
            ("client_id", client_id),
            ("client_secret", secret.expose()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ],
    )
    .map_err(RefreshError::Other)?;
    match status {
        200 => parse_tokens(status, &v).map_err(RefreshError::Other),
        400 | 401 => Err(RefreshError::InvalidGrant),
        _ => Err(RefreshError::Other(secret.redact(&format!(
            "token refresh failed: HTTP {status}: {}",
            error_text(&v)
        )))),
    }
}

/// Best-effort remote revocation: `/oauth/revoke` (Basic auth), falling back to the legacy
/// `/oauth/deauthorize`. Returns the endpoint used.
pub fn revoke(
    origin: &Url,
    client_id: &str,
    secret: &Secret,
    access_token: &str,
) -> Result<&'static str, String> {
    let basic = STANDARD.encode(format!("{client_id}:{}", secret.expose()));
    let url = origin.join("/oauth/revoke").expect("static path");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", access_token)
        .append_pair("token_type_hint", "access_token")
        .finish()
        .into_bytes();
    let r = transport::send_once(
        &url,
        "POST",
        &[
            ("Authorization", format!("Basic {basic}")),
            ("Content-Type", "application/x-www-form-urlencoded".into()),
        ],
        body,
    )
    .map_err(|e| e.to_string())?;
    if r.status == 200 {
        return Ok("/oauth/revoke");
    }
    let mut url = origin.join("/oauth/deauthorize").expect("static path");
    url.query_pairs_mut()
        .append_pair("access_token", access_token);
    let r2 = transport::send_once(&url, "POST", &[], Vec::new()).map_err(|e| e.to_string())?;
    if r2.status == 200 {
        Ok("/oauth/deauthorize")
    } else {
        Err(format!(
            "remote revocation failed (revoke HTTP {}, deauthorize HTTP {})",
            r.status, r2.status
        ))
    }
}
