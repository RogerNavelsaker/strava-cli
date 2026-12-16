//! Blocking HTTP transport. Credentials only ever go to the validated Strava origin
//! (https://www.strava.com; loopback http only for tests), and redirects must stay same-origin.

use std::io::Read;
use std::time::Duration;
use url::Url;

pub const STRAVA_ORIGIN: &str = "https://www.strava.com";
pub const MAX_REDIRECTS: usize = 5;
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_BODY: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub struct Prepared {
    pub method: String,
    /// Origin-relative request target, e.g. `/api/v3/athlete?x=1`.
    pub target: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum Error {
    Usage(String),
    Transport(String),
    /// Redirect to another origin (or otherwise unsafe); credentials never follow.
    Redirect(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Usage(m) | Error::Transport(m) | Error::Redirect(m) => f.write_str(m),
        }
    }
}

pub fn is_loopback(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Validate the API origin. Only `https://www.strava.com` is accepted for real use; a loopback
/// http origin is accepted so mock servers can stand in for it in tests.
pub fn validate_origin(s: &str) -> Result<Url, Error> {
    let u = Url::parse(s).map_err(|e| Error::Usage(format!("invalid origin `{s}`: {e}")))?;
    let bare = (u.path() == "/" || u.path().is_empty())
        && u.query().is_none()
        && u.fragment().is_none()
        && u.username().is_empty()
        && u.password().is_none();
    let ok = bare
        && ((u.scheme() == "https"
            && u.host_str() == Some("www.strava.com")
            && u.port().is_none())
            || (u.scheme() == "http" && is_loopback(&u)));
    if ok {
        Ok(u)
    } else {
        Err(Error::Usage(format!(
            "refusing origin `{s}`: credentials may only be sent to {STRAVA_ORIGIN} (loopback http for tests)"
        )))
    }
}

/// Origin from `STRAVA_ORIGIN` (test hook, validated) or the default.
pub fn origin_from_env(get: impl Fn(&str) -> Option<String>) -> Result<Url, Error> {
    validate_origin(&get("STRAVA_ORIGIN").unwrap_or_else(|| STRAVA_ORIGIN.to_string()))
}

pub fn normalize(u: &Url) -> String {
    u.origin().ascii_serialization()
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .into()
}

/// One request with arbitrary extra headers; no redirect following (token endpoints).
pub fn send_once(
    url: &Url,
    method: &str,
    headers: &[(&str, String)],
    body: Vec<u8>,
) -> Result<Response, Error> {
    let mut b = ureq::http::Request::builder()
        .method(method)
        .uri(url.as_str());
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    let req = b
        .body(body)
        .map_err(|e| Error::Usage(format!("cannot build request: {e}")))?;
    read(
        agent()
            .run(req)
            .map_err(|e| Error::Transport(format!("{method} {}: {e}", url.path())))?,
    )
}

fn read(resp: ureq::http::Response<ureq::Body>) -> Result<Response, Error> {
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut body = Vec::new();
    resp.into_body()
        .into_reader()
        .take(MAX_BODY)
        .read_to_end(&mut body)
        .map_err(|e| Error::Transport(format!("reading response body: {e}")))?;
    Ok(Response {
        status,
        content_type,
        headers,
        body,
    })
}

/// Execute `req` against `origin` with a bearer token attached to same-origin hops only.
pub fn execute(origin: &Url, req: &Prepared, token: &str) -> Result<Response, Error> {
    validate_origin(origin.as_str())?;
    let mut url = origin
        .join(&req.target)
        .map_err(|e| Error::Usage(format!("bad request target `{}`: {e}", req.target)))?;
    if url.origin() != origin.origin() {
        return Err(Error::Usage(format!(
            "request target `{}` leaves the Strava origin",
            req.target
        )));
    }
    let mut method = req.method.clone();
    let mut body = Some(req.body.as_slice()).filter(|b| !b.is_empty());
    let mut hops = 0;
    loop {
        let mut headers = vec![("Accept", "*/*".to_string())];
        if let (Some(ct), Some(_)) = (&req.content_type, body) {
            headers.push(("Content-Type", ct.clone()));
        }
        if url.origin() == origin.origin() {
            headers.push(("Authorization", format!("Bearer {token}")));
        }
        let resp = send_once(&url, &method, &headers, body.unwrap_or_default().to_vec())?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| Error::Redirect(format!("HTTP {} without Location", resp.status)))?;
            let next = url
                .join(&loc)
                .map_err(|e| Error::Redirect(format!("bad redirect Location: {e}")))?;
            if next.origin() != origin.origin() {
                return Err(Error::Redirect(format!(
                    "refusing cross-origin redirect (HTTP {}) to {}",
                    resp.status,
                    next.origin().ascii_serialization()
                )));
            }
            hops += 1;
            if hops > MAX_REDIRECTS {
                return Err(Error::Redirect(format!(
                    "more than {MAX_REDIRECTS} redirects"
                )));
            }
            if resp.status == 303
                || (matches!(resp.status, 301 | 302) && method != "GET" && method != "HEAD")
            {
                if method != "HEAD" {
                    method = "GET".into();
                }
                body = None;
            }
            url = next;
            continue;
        }
        return Ok(resp);
    }
}
