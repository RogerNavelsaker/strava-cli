//! Loopback-only mock HTTP/1.1 server. Never touches a real Strava server.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(body: &str) -> Self {
        Reply {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }
    pub fn status(status: u16, body: &str) -> Self {
        Reply {
            status,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: body.as_bytes().to_vec(),
        }
    }
    pub fn redirect(status: u16, location: &str) -> Self {
        Reply {
            status,
            headers: vec![("Location".into(), location.into())],
            body: Vec::new(),
        }
    }
    pub fn binary(content_type: &str, body: &[u8]) -> Self {
        Reply {
            status: 200,
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.to_vec(),
        }
    }
}

pub struct Mock {
    pub origin: String,
    pub log: Arc<Mutex<Vec<Recorded>>>,
}

impl Mock {
    pub fn start(handler: impl Fn(&Recorded) -> Reply + Send + 'static) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if let Some(rec) = read_request(&stream) {
                    let reply = handler(&rec);
                    log2.lock().unwrap().push(rec);
                    write_reply(stream, reply);
                }
            }
        });
        Mock { origin, log }
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log.lock().unwrap().clone()
    }
}

fn read_request(mut s: &TcpStream) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Recorded {
        method,
        target,
        headers,
        body,
    })
}

fn write_reply(mut s: TcpStream, r: Reply) {
    let mut out = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", r.status);
    for (k, v) in &r.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", r.body.len()));
    let _ = s.write_all(out.as_bytes());
    let _ = s.write_all(&r.body);
}

// ---- in-process CLI harness (mock credential store, temp config dir) ----

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use strava_cli::cli::{self, Ctx};
use strava_cli::credstore::MemStore;

pub struct Output {
    pub code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn err(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// One simulated machine: temp config dir + in-memory credential store.
pub struct Machine {
    pub store: std::sync::Arc<MemStore>,
    pub dir: std::path::PathBuf,
}

impl Machine {
    pub fn new() -> Machine {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("strava-cli-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Machine {
            store: std::sync::Arc::new(MemStore::default()),
            dir,
        }
    }

    pub fn run(&self, origin: &str, args: &[&str]) -> Output {
        self.run_with(origin, args, "", None, &[])
    }

    pub fn run_with(
        &self,
        origin: &str,
        args: &[&str],
        stdin: &str,
        browser: Option<strava_cli::cli::Browser<'_>>,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert("STRAVA_CONFIG_DIR".into(), self.dir.display().to_string());
        env.insert("STRAVA_ORIGIN".into(), origin.into());
        for (k, v) in extra_env {
            env.insert((*k).into(), (*v).into());
        }
        let mut input = stdin.as_bytes();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut argv: Vec<std::ffi::OsString> = vec!["strava".into()];
        argv.extend(args.iter().map(Into::into));
        let code = {
            let mut ctx = Ctx {
                env,
                store: &*self.store,
                interactive: false,
                browser,
                stdin: &mut input,
                out: &mut out,
                err: &mut err,
            };
            cli::run(argv, &mut ctx)
        };
        Output {
            code,
            stdout: out,
            stderr: err,
        }
    }
}

pub fn query_param(url: &str, key: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// A "browser" that completes the authorization by hitting the loopback callback.
pub fn auto_browser(
    scope: &'static str,
    state_override: Option<&'static str>,
) -> impl Fn(&str) -> Result<(), String> {
    move |auth_url: &str| {
        let redirect = query_param(auth_url, "redirect_uri").unwrap();
        let state = state_override
            .map(String::from)
            .unwrap_or_else(|| query_param(auth_url, "state").unwrap());
        let cb = format!("{redirect}?state={state}&code=AUTHCODE&scope={scope}");
        std::thread::spawn(move || {
            let _ = ureq::get(&cb).call();
        });
        Ok(())
    }
}

use strava_cli::credstore::{CredentialStore, Kind, Secret};
use strava_cli::oauth::{now, TokenBlob};

pub const SECRET: &str = "client-secret-ZZZ";

/// Create a profile and plant tokens for it, as if `auth login` had succeeded.
pub fn seed(
    m: &Machine,
    origin: &str,
    profile: &str,
    access: &str,
    refresh: &str,
    expires_in: i64,
    scope: &[&str],
) {
    let o = m.run(
        origin,
        &[
            "auth",
            "create",
            profile,
            "--client-id",
            "12345",
            "--scopes",
            "read",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let blob = TokenBlob {
        access_token: access.into(),
        refresh_token: refresh.into(),
        expires_at: (now() as i64 + expires_in) as u64,
        athlete_id: Some(42),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        client_id: "12345".into(),
        origin: origin.into(),
    };
    m.store
        .put(
            Kind::Tokens,
            origin,
            profile,
            &Secret::new(serde_json::to_string(&blob).unwrap()),
        )
        .unwrap();
    m.store
        .put(Kind::ClientSecret, origin, profile, &Secret::new(SECRET))
        .unwrap();
}

pub fn stored(m: &Machine, origin: &str, profile: &str) -> Option<TokenBlob> {
    m.store
        .fetch(Kind::Tokens, origin, profile)
        .unwrap()
        .map(|s| serde_json::from_str(s.expose()).unwrap())
}

pub fn form(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body).into_owned().collect()
}
