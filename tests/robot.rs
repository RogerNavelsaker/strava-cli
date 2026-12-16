//! Robot mode: JSON envelopes, env credentials, state file, in-mode OAuth login.
mod common;
use common::*;
use serde_json::Value;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use strava_cli::cli::{self, Ctx};
use strava_cli::credstore::{CredentialStore, Kind, Secret};

const CSECRET: &str = "robot-client-secret-QQQ";
const CODE: &str = "GOODCODE9";

/// Keyring that must never be touched in robot mode.
#[derive(Default)]
struct FailStore(AtomicUsize);
impl CredentialStore for FailStore {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
    fn fetch(&self, _: Kind, _: &str, _: &str) -> Result<Option<Secret>, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
    fn remove(&self, _: Kind, _: &str, _: &str) -> Result<bool, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
}

struct Rig {
    dir: PathBuf,
    store: FailStore,
}

fn rig() -> Rig {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "strava-robot-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Rig {
        dir,
        store: FailStore::default(),
    }
}

impl Rig {
    fn state_file(&self, suffix: &str) -> PathBuf {
        self.dir
            .join("state")
            .join(format!("{}.json", suffix.to_lowercase()))
    }
    fn env(&self, origin: &str, suffix: &str) -> Vec<(String, String)> {
        vec![
            (
                "STRAVA_CONFIG_DIR".into(),
                self.dir.join("cfg").display().to_string(),
            ),
            (format!("STRAVA_CLIENT_ID_{suffix}"), "12345".into()),
            (format!("STRAVA_CLIENT_SECRET_{suffix}"), CSECRET.into()),
            (format!("STRAVA_BASE_URL_{suffix}"), origin.into()),
            (
                format!("STRAVA_STATE_DIR_{suffix}"),
                self.dir.join("state").display().to_string(),
            ),
        ]
    }
    fn run(&self, env: &[(String, String)], args: &[&str], stdin: &str) -> Output {
        let env: HashMap<String, String> = env.iter().cloned().collect();
        let mut input = stdin.as_bytes();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let argv: Vec<std::ffi::OsString> = std::iter::once("strava")
            .chain(args.iter().copied())
            .map(Into::into)
            .collect();
        let code = {
            let mut ctx = Ctx {
                env,
                store: &self.store,
                interactive: false,
                browser: None,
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
    /// Run and assert stdout is exactly one JSON document.
    fn json(&self, env: &[(String, String)], args: &[&str], stdin: &str) -> (u8, Value, Output) {
        let o = self.run(env, args, stdin);
        let text = o.out();
        assert_eq!(text.trim().lines().count(), 1, "not one line: {text}");
        let v: Value = serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"));
        (o.code, v, o)
    }
}

struct Strava {
    mock: Mock,
    refreshes: Arc<AtomicUsize>,
    persisted_ok: Arc<AtomicBool>,
}

/// Rotating-token Strava stand-in. `state_file` is checked at API time: the newest refresh token
/// must already be on disk when its access token is first used.
fn strava(state_file: Option<PathBuf>) -> Strava {
    let cur = Arc::new(Mutex::new((0usize, false)));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let persisted_ok = Arc::new(AtomicBool::new(true));
    let (r2, p2) = (refreshes.clone(), persisted_ok.clone());
    let mock = Mock::start(move |r| {
        let mut s = cur.lock().unwrap();
        if r.target == "/oauth/token" {
            let f = form(&r.body);
            let get = |k: &str| {
                f.iter()
                    .find(|(n, _)| n == k)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            let at = strava_cli::oauth::now() + 21600;
            if get("client_secret") != CSECRET {
                return Reply::status(401, "{}");
            }
            if get("grant_type") == "authorization_code" {
                if get("code") == CODE && !s.1 {
                    s.1 = true;
                    return Reply::json(&format!(
                        r#"{{"access_token":"AT-0","refresh_token":"RT-0","expires_at":{at},"athlete":{{"id":7}}}}"#
                    ));
                }
                return Reply::status(
                    400,
                    r#"{"message":"Bad Request","errors":[{"code":"invalid"}]}"#,
                );
            }
            if get("refresh_token") == format!("RT-{}", s.0) {
                r2.fetch_add(1, Ordering::SeqCst);
                s.0 += 1;
                return Reply::json(&format!(
                    r#"{{"access_token":"AT-{n}","refresh_token":"RT-{n}","expires_at":{at}}}"#,
                    n = s.0
                ));
            }
            return Reply::status(400, r#"{"message":"Bad Request"}"#);
        }
        if r.header("authorization") != Some(&format!("Bearer AT-{}", s.0)) {
            return Reply::status(401, r#"{"message":"Authorization Error"}"#);
        }
        if let Some(f) = &state_file {
            let disk = std::fs::read_to_string(f).unwrap_or_default();
            if !disk.contains(&format!("RT-{}", s.0)) {
                p2.store(false, Ordering::SeqCst);
            }
        }
        match r.target.as_str() {
            "/api/v3/athlete" => Reply::json(r#"{"id":1}"#),
            "/api/v3/bin" => Reply::binary("application/octet-stream", &[0xff, 0xfe, 0x00, 0x01]),
            "/api/v3/activities/404" => Reply::status(404, r#"{"message":"Record Not Found"}"#),
            "/api/v3/activities/403" => Reply::status(403, r#"{"message":"Forbidden"}"#),
            "/api/v3/activities/429" => {
                let mut r = Reply::status(429, "{}");
                r.headers
                    .push(("X-RateLimit-Limit".into(), "100,1000".into()));
                r.headers
                    .push(("X-RateLimit-Usage".into(), "100,200".into()));
                r
            }
            "/api/v3/activities/500" => {
                Reply::status(500, &format!(r#"{{"message":"boom AT-{}"}}"#, s.0))
            }
            "/api/v3/activities/400" => Reply::status(400, r#"{"message":"bad"}"#),
            "/api/v3/athlete/activities?page=2&per_page=5" => Reply::json("[]"),
            _ => Reply::status(404, "{}"),
        }
    });
    Strava {
        mock,
        refreshes,
        persisted_ok,
    }
}

fn state_json(rig: &Rig, suffix: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(rig.state_file(suffix)).unwrap()).unwrap()
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn no_secrets(o: &Output) {
    let all = format!("{}{}", o.out(), o.err());
    for s in [CSECRET, CODE, "AT-", "RT-"] {
        assert!(!all.contains(s), "leaked {s}: {all}");
    }
}

/// Plant tokens directly in the state file (as if login had happened).
fn plant(rig: &Rig, origin: &str, suffix: &str, at: &str, rt: &str, exp_in: i64) {
    let blob = serde_json::json!({"tokens": {"access_token": at, "refresh_token": rt,
        "expires_at": (strava_cli::oauth::now() as i64 + exp_in) as u64, "athlete_id": 7,
        "scope": ["read"], "client_id": "12345", "origin": origin}});
    std::fs::create_dir_all(rig.dir.join("state")).unwrap();
    let f = rig.state_file(suffix);
    std::fs::write(&f, blob.to_string()).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn login_no_listen_then_complete_round_trip() {
    let s = strava(None);
    let rig = rig();
    let env = rig.env(&s.mock.origin, "P");
    let (c, v, o) = rig.json(
        &env,
        &["--robot-mode", "auth", "login", "p", "--no-listen"],
        "",
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"]["mode"], "manual");
    assert_eq!(v["data"]["expires_in"], 300);
    assert_eq!(v["data"]["redirect_uri"], "http://localhost:8484/callback");
    let url = url::Url::parse(v["data"]["authorize_url"].as_str().unwrap()).unwrap();
    assert_eq!(url.path(), "/oauth/authorize");
    assert_eq!(url.origin().ascii_serialization(), s.mock.origin);
    let state = query_param(url.as_str(), "state").unwrap();
    for (k, want) in [
        ("client_id", "12345"),
        ("redirect_uri", "http://localhost:8484/callback"),
        ("response_type", "code"),
        ("approval_prompt", "auto"),
        ("scope", "read,activity:read_all,profile:read_all"),
    ] {
        assert_eq!(query_param(url.as_str(), k).as_deref(), Some(want), "{k}");
    }
    assert_eq!(url.query_pairs().count(), 6);
    assert!(!url.as_str().contains(CSECRET));
    assert_eq!(mode(&rig.state_file("P")), 0o600);
    assert_eq!(mode(&rig.dir.join("state")), 0o700);
    assert_eq!(state_json(&rig, "P")["pending"]["state"], state.as_str());

    let status = rig
        .json(
            &env,
            &["--robot-mode", "--profile", "p", "auth", "status"],
            "",
        )
        .1;
    assert_eq!(status["data"]["state"], "pending-authorization");

    let redirect = format!(
        "http://localhost:8484/callback?state={state}&code={CODE}&scope=read,activity:read_all"
    );
    let (c, v, o2) = rig.json(
        &env,
        &[
            "--robot-mode",
            "auth",
            "complete",
            "p",
            "--redirect-url-stdin",
        ],
        &redirect,
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["data"]["authenticated"], true);
    assert_eq!(
        v["data"]["granted_scopes"],
        serde_json::json!(["read", "activity:read_all"])
    );
    let st = state_json(&rig, "P");
    assert!(st["pending"].is_null());
    assert_eq!(st["tokens"]["refresh_token"], "RT-0");
    assert_eq!(mode(&rig.state_file("P")), 0o600);
    for out in [&o, &o2] {
        no_secrets(out);
    }

    let (c, v, o3) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!(
        (c, &v["data"]["id"], &v["meta"]["http_status"]),
        (0, &Value::from(1), &Value::from(200))
    );
    assert_eq!(v["meta"]["operation"], "getLoggedInAthlete");
    no_secrets(&o3);
    let st = rig
        .json(
            &env,
            &["--robot-mode", "--profile", "p", "auth", "status"],
            "",
        )
        .1;
    assert_eq!(st["data"]["credential_source"], "env");
    assert_eq!(st["data"]["state"], "logged-in");
    assert_eq!(
        st["data"]["granted_scopes"],
        serde_json::json!(["read", "activity:read_all"])
    );
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0, "keyring touched");
}

fn begin(rig: &Rig, env: &[(String, String)]) -> String {
    let (c, v, _) = rig.json(
        env,
        &["--robot-mode", "auth", "login", "p", "--no-listen"],
        "",
    );
    assert_eq!(c, 0, "{v}");
    query_param(v["data"]["authorize_url"].as_str().unwrap(), "state").unwrap()
}

fn complete(rig: &Rig, env: &[(String, String)], url: &str) -> (u8, Value, Output) {
    rig.json(
        env,
        &[
            "--robot-mode",
            "auth",
            "complete",
            "p",
            "--redirect-url-stdin",
        ],
        url,
    )
}

#[test]
fn complete_rejections() {
    let s = strava(None);
    let rig = rig();
    let env = rig.env(&s.mock.origin, "P");
    let cb = "http://localhost:8484/callback";

    // no pending attempt
    let (c, v, _) = complete(&rig, &env, &format!("{cb}?state=x&code={CODE}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));

    // state mismatch consumes the attempt
    let _state = begin(&rig, &env);
    let (c, v, o) = complete(&rig, &env, &format!("{cb}?state=WRONG&code={CODE}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));
    assert!(v["error"]["message"].as_str().unwrap().contains("state"));
    no_secrets(&o);
    assert!(state_json(&rig, "P")["pending"].is_null());

    // access_denied
    let state = begin(&rig, &env);
    let (c, v, _) = complete(
        &rig,
        &env,
        &format!("{cb}?state={state}&error=access_denied"),
    );
    assert_eq!(c, 3);
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("access_denied"));

    // wrong port / host / path / scheme: usage, attempt NOT consumed
    let state = begin(&rig, &env);
    for bad in [
        format!("http://localhost:9999/callback?state={state}&code={CODE}"),
        format!("http://evil.example:8484/callback?state={state}&code={CODE}"),
        format!("http://localhost:8484/other?state={state}&code={CODE}"),
        format!("https://localhost:8484/callback?state={state}&code={CODE}"),
        "not a url".to_string(),
    ] {
        let (c, v, o) = complete(&rig, &env, &bad);
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (2, Some("usage")),
            "{bad}"
        );
        no_secrets(&o);
    }
    assert!(state_json(&rig, "P")["pending"].is_object());
    assert!(s.mock.requests().is_empty(), "nothing may reach the server");

    // good completion, then replay of the same URL
    let url = format!("{cb}?state={state}&code={CODE}&scope=read");
    assert_eq!(complete(&rig, &env, &url).0, 0);
    let (c, v, _) = complete(&rig, &env, &url);
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));

    // replayed code under a fresh attempt: Strava rejects it
    let state = begin(&rig, &env);
    let (c, v, o) = complete(&rig, &env, &format!("{cb}?state={state}&code={CODE}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));
    no_secrets(&o);

    // expired attempt
    let state = begin(&rig, &env);
    let mut st = state_json(&rig, "P");
    st["pending"]["expires_at"] = 1.into();
    std::fs::write(rig.state_file("P"), st.to_string()).unwrap();
    let (c, v, _) = complete(&rig, &env, &format!("{cb}?state={state}&code=NEW"));
    assert_eq!(c, 3);
    assert!(v["error"]["message"].as_str().unwrap().contains("expired"));

    // neither/both source flags
    let (c, v, _) = rig.json(&env, &["--robot-mode", "auth", "complete", "p"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn complete_reads_redirect_url_from_file() {
    let s = strava(None);
    let rig = rig();
    let env = rig.env(&s.mock.origin, "P");
    let state = begin(&rig, &env);
    let f = rig.dir.join("redirect.txt");
    std::fs::write(
        &f,
        format!("http://localhost:8484/callback?state={state}&code={CODE}\n"),
    )
    .unwrap();
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "auth",
            "complete",
            "p",
            "--redirect-url-file",
            f.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(c, 0, "{v}");
    let (c, _, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "auth",
            "complete",
            "p",
            "--redirect-url-file",
            "/nonexistent/x",
        ],
        "",
    );
    assert_eq!(c, 2);
}

#[test]
fn login_listen_mode_with_mock_callback() {
    let s = strava(None);
    let rig = rig();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut env = rig.env(&s.mock.origin, "P");
    env.push(("STRAVA_REDIRECT_PORT_P".into(), port.to_string()));
    let sf = rig.state_file("P");
    let browser = std::thread::spawn(move || {
        for _ in 0..200 {
            if let Ok(t) = std::fs::read_to_string(&sf) {
                if let Some(state) = serde_json::from_str::<Value>(&t)
                    .ok()
                    .and_then(|v| v["pending"]["state"].as_str().map(String::from))
                {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let u = format!(
                        "http://127.0.0.1:{port}/callback?state={state}&code={CODE}&scope=read"
                    );
                    // Host header must be localhost:<port>
                    let _ = ureq::get(&u)
                        .header("Host", format!("localhost:{port}"))
                        .call();
                    return;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    });
    let (c, v, o) = rig.json(
        &env,
        &["--robot-mode", "auth", "login", "p", "--timeout", "20"],
        "",
    );
    browser.join().unwrap();
    assert_eq!(c, 0, "{v} {}", o.err());
    assert_eq!(v["data"]["authenticated"], true);
    assert_eq!(v["data"]["mode"], "listen");
    assert!(o.err().contains("authorize_url: "));
    assert!(!o.err().contains(CSECRET) && !o.err().contains(CODE));
    assert!(!o.out().contains("RT-0") && !o.out().contains("AT-0"));
    assert_eq!(state_json(&rig, "P")["tokens"]["refresh_token"], "RT-0");

    // timeout without callback: auth error, attempt cleared
    let (c, v, _) = rig.json(
        &env,
        &["--robot-mode", "auth", "login", "p", "--timeout", "1"],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));
    assert!(state_json(&rig, "P")["pending"].is_null());
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn refresh_rotation_is_persisted_before_use_and_state_survives() {
    let rig = rig();
    let s = strava(Some(rig.state_file("P")));
    let env = rig.env(&s.mock.origin, "P");
    // RT-0 / AT-0 are what the mock knows; token about to expire
    plant(&rig, &s.mock.origin, "P", "AT-0", "RT-0", 30);
    let (c, v, o) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(s.refreshes.load(Ordering::SeqCst), 1);
    assert!(
        s.persisted_ok.load(Ordering::SeqCst),
        "new refresh token not on disk before use"
    );
    let st = state_json(&rig, "P");
    assert_eq!(st["tokens"]["refresh_token"], "RT-1");
    assert_eq!(mode(&rig.state_file("P")), 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(rig.dir.join("state"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
    no_secrets(&o);
}

#[test]
fn stale_access_token_401_triggers_one_forced_refresh() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "P");
    // server believes AT-0/RT-0 current; plant a long-lived but wrong access token
    plant(&rig, &s.mock.origin, "P", "OLD", "RT-0", 3600);
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(s.refreshes.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_processes_refresh_exactly_once() {
    let rig = rig();
    let s = strava(None);
    plant(&rig, &s.mock.origin, "P", "AT-0", "RT-0", 30);
    let env = rig.env(&s.mock.origin, "P");
    let children: Vec<_> = (0..5)
        .map(|_| {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_strava"));
            c.env_clear()
                .args([
                    "--robot-mode",
                    "--profile",
                    "p",
                    "api",
                    "getLoggedInAthlete",
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            for (k, v) in &env {
                c.env(k, v);
            }
            c.spawn().unwrap()
        })
        .collect();
    for ch in children {
        let o = ch.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["ok"], true, "{v} {}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(s.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(state_json(&rig, "P")["tokens"]["refresh_token"], "RT-1");
}

#[test]
fn error_kinds_and_exit_codes() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "P");
    plant(&rig, &s.mock.origin, "P", "AT-0", "RT-0", 3600);
    let call = |args: &[&str]| {
        let mut a = vec!["--robot-mode", "--profile", "p"];
        a.extend_from_slice(args);
        rig.json(&env, &a, "")
    };
    type Case<'a> = (&'a [&'a str], &'a str, u8, Option<u64>, bool);
    let cases: [Case; 6] = [
        (
            &["api", "getActivityById", "--id", "404"],
            "not_found",
            5,
            Some(404),
            false,
        ),
        (
            &["api", "getActivityById", "--id", "403"],
            "scope",
            4,
            Some(403),
            false,
        ),
        (
            &["api", "getActivityById", "--id", "429"],
            "rate_limit",
            6,
            Some(429),
            true,
        ),
        (
            &["api", "getActivityById", "--id", "500"],
            "server",
            7,
            Some(500),
            true,
        ),
        (
            &["api", "getActivityById", "--id", "400"],
            "usage",
            9,
            Some(400),
            false,
        ),
        (&["api", "noSuchOperation"], "usage", 2, None, false),
    ];
    for (args, kind, code, http, retry) in cases {
        let (c, v, o) = call(args);
        let e = &v["error"];
        assert_eq!(v["ok"], false);
        assert_eq!(
            (c, e["kind"].as_str(), e["exit_code"].as_u64()),
            (code, Some(kind), Some(code as u64)),
            "{v}"
        );
        assert_eq!(e["http_status"].as_u64(), http);
        assert_eq!(e["retryable"], retry);
        assert!(e["hint"].as_str().is_some() && e["message"].as_str().is_some());
        no_secrets(&o); // the 500 body echoes the access token
    }
    // 401 even after refresh -> auth
    plant(&rig, &s.mock.origin, "P", "WRONG", "RT-9", 3600);
    let (c, v, _) = call(&["api", "getLoggedInAthlete"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));
    // transport: nothing listening
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    };
    let denv = rig.env(&dead, "P");
    plant(&rig, &dead, "P", "AT-0", "RT-0", 3600);
    let (c, v, _) = rig.json(
        &denv,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!(
        (
            c,
            v["error"]["kind"].as_str(),
            v["error"]["retryable"].as_bool()
        ),
        (8, Some("transport"), Some(true))
    );
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn meta_has_pagination_and_rate_limit_and_request_command() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "P");
    plant(&rig, &s.mock.origin, "P", "AT-0", "RT-0", 3600);
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "api",
            "getLoggedInAthleteActivities",
            "--page",
            "2",
            "--per-page",
            "5",
        ],
        "",
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["meta"]["pagination"]["page"], "2");
    assert_eq!(v["meta"]["pagination"]["per_page"], "5");
    assert!(v["meta"]["rate_limit"].is_object());
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "request",
            "GET",
            "/athlete",
        ],
        "",
    );
    assert_eq!((c, &v["meta"]["operation"]), (0, &Value::from("request")));
}

#[test]
fn binary_download_goes_to_output_file() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "P");
    plant(&rig, &s.mock.origin, "P", "AT-0", "RT-0", 3600);
    let (c, v, _) = rig.json(
        &env,
        &["--robot-mode", "--profile", "p", "request", "GET", "/bin"],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    let out = rig.dir.join("dl.bin");
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "--output-file",
            out.to_str().unwrap(),
            "request",
            "GET",
            "/bin",
        ],
        "",
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["data"]["size"], 4);
    assert_eq!(v["data"]["path"], out.to_str().unwrap());
    assert_eq!(v["data"]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(std::fs::read(&out).unwrap(), [0xff, 0xfe, 0, 1]);
}

#[test]
fn missing_env_names_exact_variables_and_profile_is_normalized() {
    let rig = rig();
    let s = strava(None);
    let cfg = vec![(
        "STRAVA_CONFIG_DIR".to_string(),
        rig.dir.join("cfg").display().to_string(),
    )];
    let (c, v, _) = rig.json(
        &cfg,
        &[
            "--robot-mode",
            "--profile",
            "my-main",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (1, Some("config")));
    let m = v["error"]["message"].as_str().unwrap();
    assert!(
        m.contains("STRAVA_CLIENT_ID_MY_MAIN") && m.contains("STRAVA_CLIENT_SECRET_MY_MAIN"),
        "{m}"
    );
    assert!(v["error"]["hint"].as_str().is_some());

    // generic un-namespaced variables are never read
    let mut env = cfg.clone();
    env.push(("CLIENT_ID".into(), "12345".into()));
    env.push(("CLIENT_SECRET".into(), CSECRET.into()));
    env.push(("STRAVA_CLIENT_ID".into(), "12345".into()));
    assert_eq!(
        rig.json(
            &env,
            &[
                "--robot-mode",
                "--profile",
                "my-main",
                "api",
                "getLoggedInAthlete"
            ],
            ""
        )
        .0,
        1
    );

    // normalized names work end to end, and no tokens -> auth error naming login
    let env = rig.env(&s.mock.origin, "MY_MAIN");
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "my-main",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("auth")));
    assert!(v["error"]["hint"]
        .as_str()
        .unwrap()
        .contains("auth login my-main"));
    plant(&rig, &s.mock.origin, "MY_MAIN", "AT-0", "RT-0", 3600);
    assert_eq!(
        rig.json(
            &env,
            &[
                "--robot-mode",
                "--profile",
                "my-main",
                "api",
                "getLoggedInAthlete"
            ],
            ""
        )
        .0,
        0
    );
    // no profile at all
    assert_eq!(
        rig.json(&env, &["--robot-mode", "api", "getLoggedInAthlete"], "")
            .0,
        1
    );
}

#[test]
fn profile_normalization_collision_is_rejected() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "MY_MAIN");
    std::fs::create_dir_all(rig.dir.join("cfg")).unwrap();
    std::fs::write(
        rig.dir.join("cfg/profiles.json"),
        r#"{"profiles":{"my-main":{"client_id":"1","scopes":["read"]},"my_main":{"client_id":"2","scopes":["read"]}}}"#,
    )
    .unwrap();
    let (c, v, _) = rig.json(
        &env,
        &["--robot-mode", "--profile", "my-main", "auth", "status"],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (1, Some("config")));
    assert!(v["error"]["message"].as_str().unwrap().contains("MY_MAIN"));
    // flag vs STRAVA_PROFILE collide too
    let _ = std::fs::remove_file(rig.dir.join("cfg/profiles.json"));
    let mut env2 = env.clone();
    env2.push(("STRAVA_PROFILE".into(), "my_main".into()));
    assert_eq!(
        rig.json(
            &env2,
            &["--robot-mode", "--profile", "my-main", "auth", "status"],
            ""
        )
        .0,
        1
    );
    // default profile from config is honoured otherwise
    std::fs::write(
        rig.dir.join("cfg/profiles.json"),
        r#"{"default":"my-main","profiles":{}}"#,
    )
    .unwrap();
    assert_eq!(rig.json(&env, &["--robot-mode", "auth", "status"], "").0, 0);
}

#[test]
fn origin_is_validated_and_cross_origin_redirect_refused() {
    let rig = rig();
    for bad in [
        "https://evil.example.com",
        "http://example.com",
        "https://www.strava.com/x",
        "http://127.0.0.1:1/x",
    ] {
        let env = rig.env(bad, "P");
        let (c, v, o) = rig.json(
            &env,
            &[
                "--robot-mode",
                "--profile",
                "p",
                "api",
                "getLoggedInAthlete",
            ],
            "",
        );
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (10, Some("config")),
            "{bad}"
        );
        no_secrets(&o);
    }
    let other = Mock::start(|_| Reply::json("{}"));
    let target = other.origin.clone();
    let s = Mock::start(move |_| Reply::redirect(302, &format!("{target}/steal")));
    let env = rig.env(&s.origin, "P");
    plant(&rig, &s.origin, "P", "AT-0", "RT-0", 3600);
    let (c, v, _) = rig.json(
        &env,
        &[
            "--robot-mode",
            "--profile",
            "p",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (10, Some("transport")));
    assert!(other.requests().is_empty());
}

#[test]
fn loose_or_foreign_state_files_are_refused() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "P");
    plant(&rig, &s.mock.origin, "P", "AT-0", "RT-0", 3600);
    for m in [0o640, 0o604, 0o666] {
        std::fs::set_permissions(rig.state_file("P"), std::fs::Permissions::from_mode(m)).unwrap();
        let (c, v, o) = rig.json(
            &env,
            &[
                "--robot-mode",
                "--profile",
                "p",
                "api",
                "getLoggedInAthlete",
            ],
            "",
        );
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (1, Some("config")),
            "{m:o}"
        );
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("group/world"));
        no_secrets(&o);
        assert_eq!(
            rig.json(
                &env,
                &["--robot-mode", "--profile", "p", "auth", "status"],
                ""
            )
            .0,
            1
        );
    }
    // symlink refused
    std::fs::set_permissions(rig.state_file("P"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = rig.dir.join("state/q.json");
    std::os::unix::fs::symlink(rig.state_file("P"), &link).unwrap();
    let env_q = rig.env(&s.mock.origin, "Q");
    let (c, _, _) = rig.json(
        &env_q,
        &[
            "--robot-mode",
            "--profile",
            "q",
            "api",
            "getLoggedInAthlete",
        ],
        "",
    );
    assert_eq!(c, 1);
    // garbage and mismatched-client state
    std::fs::write(rig.state_file("P"), "garbage").unwrap();
    assert_eq!(
        rig.json(
            &env,
            &[
                "--robot-mode",
                "--profile",
                "p",
                "api",
                "getLoggedInAthlete"
            ],
            ""
        )
        .0,
        1
    );
    plant(&rig, "http://127.0.0.1:1", "P", "AT-0", "RT-0", 3600);
    assert_eq!(
        rig.json(
            &env,
            &[
                "--robot-mode",
                "--profile",
                "p",
                "api",
                "getLoggedInAthlete"
            ],
            ""
        )
        .0,
        1
    );
}

#[test]
fn robot_mode_refuses_keyring_commands_and_never_prompts() {
    let rig = rig();
    let s = strava(None);
    let env = rig.env(&s.mock.origin, "P");
    for args in [
        vec!["auth", "create", "p", "--client-id", "1"],
        vec!["auth", "list"],
        vec!["auth", "logout", "p"],
        vec!["auth", "default", "p"],
    ] {
        let mut a = vec!["--robot-mode"];
        a.extend(args);
        let (c, v, _) = rig.json(&env, &a, "");
        assert_eq!((c, v["error"]["kind"].as_str()), (1, Some("config")));
    }
    // login with missing creds: config error naming variables, no prompt, no browser
    let cfg = vec![(
        "STRAVA_CONFIG_DIR".to_string(),
        rig.dir.join("cfg").display().to_string(),
    )];
    let (c, v, _) = rig.json(&cfg, &["--robot-mode", "auth", "login", "p"], "");
    assert_eq!(c, 1);
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("STRAVA_CLIENT_ID_P"));
    // bad redirect port
    let mut e = env.clone();
    e.push(("STRAVA_REDIRECT_PORT_P".into(), "abc".into()));
    assert_eq!(
        rig.json(
            &e,
            &["--robot-mode", "auth", "login", "p", "--no-listen"],
            ""
        )
        .0,
        1
    );
    e.push(("STRAVA_SCOPES_P".into(), "bogus scope!".into()));
    assert_eq!(
        rig.json(
            &e[..],
            &["--robot-mode", "auth", "login", "p", "--no-listen"],
            ""
        )
        .0,
        1
    );
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn api_list_describe_and_parse_errors_are_envelopes() {
    let rig = rig();
    let env = vec![(
        "STRAVA_CONFIG_DIR".to_string(),
        rig.dir.join("cfg").display().to_string(),
    )];
    let (c, v, _) = rig.json(&env, &["--robot-mode", "api", "list"], "");
    assert_eq!((c, v["ok"].as_bool()), (0, Some(true)));
    assert_eq!(v["data"].as_array().unwrap().len(), 31);
    let (c, v, _) = rig.json(
        &env,
        &["--robot-mode", "api", "describe", "getActivityById"],
        "",
    );
    assert_eq!((c, v["data"]["id"].as_str()), (0, Some("getActivityById")));
    assert_eq!(
        rig.json(&env, &["--robot-mode", "api", "describe"], "").0,
        2
    );
    assert_eq!(
        rig.json(&env, &["--robot-mode", "api", "describe", "nope"], "")
            .0,
        2
    );
    assert_eq!(rig.json(&env, &["--robot-mode", "api"], "").0, 2);
    let (c, v, _) = rig.json(&env, &["--robot-mode", "--bogus-flag", "api", "list"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    let (c, v, _) = rig.json(&env, &["--robot-mode", "--help"], "");
    assert_eq!((c, v["ok"].as_bool()), (0, Some(true)));
    // --json body from stdin and invalid request still produce envelopes
    assert_eq!(
        rig.json(&env, &["--robot-mode", "request", "BAD METHOD", "/x"], "")
            .0,
        2
    );
}

#[test]
fn status_reports_missing_env_and_never_secrets() {
    let rig = rig();
    let cfg = vec![
        (
            "STRAVA_CONFIG_DIR".to_string(),
            rig.dir.join("cfg").display().to_string(),
        ),
        (
            "STRAVA_STATE_DIR_P".to_string(),
            rig.dir.join("state").display().to_string(),
        ),
        ("STRAVA_CLIENT_SECRET_P".to_string(), CSECRET.to_string()),
    ];
    let (c, v, o) = rig.json(
        &cfg,
        &["--robot-mode", "--profile", "p", "auth", "status"],
        "",
    );
    assert_eq!(c, 0);
    assert_eq!(v["data"]["state"], "not-authorized");
    assert_eq!(
        v["data"]["missing_env"],
        serde_json::json!(["STRAVA_CLIENT_ID_P"])
    );
    no_secrets(&o);
}

#[test]
fn normal_mode_ignores_env_credentials() {
    let s = strava(None);
    let m = Machine::new();
    let o = m.run_with(
        &s.mock.origin,
        &["--profile", "p", "api", "getLoggedInAthlete"],
        "",
        None,
        &[
            ("STRAVA_CLIENT_ID_P", "12345"),
            ("STRAVA_CLIENT_SECRET_P", CSECRET),
            ("STRAVA_BASE_URL_P", &s.mock.origin),
        ],
    );
    assert_ne!(o.code, 0);
    assert!(!o.out().contains("\"ok\""));
    assert!(s.mock.requests().is_empty());
    // flag only: env alone cannot enable robot mode
    let o = m.run_with(
        &s.mock.origin,
        &["auth", "list"],
        "",
        None,
        &[("STRAVA_ROBOT_MODE", "1")],
    );
    assert_eq!(o.out().trim(), "[]");
    // normal-mode-only guards
    assert_eq!(
        m.run(
            &s.mock.origin,
            &["auth", "complete", "p", "--redirect-url-stdin"]
        )
        .code,
        2
    );
    assert_eq!(
        m.run(&s.mock.origin, &["auth", "login", "p", "--no-listen"])
            .code,
        2
    );
}
