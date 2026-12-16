//! Error-path coverage: transport redirects, failing credential store, refresh failures,
//! profile file handling, config precedence and the real binary entry point.
mod common;
use common::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use strava_cli::credstore::{CredentialStore, Kind, MemStore, OsStore, Secret};
use strava_cli::oauth::{now, TokenBlob};
use strava_cli::profile::{config_dir, config_path, validate_name, Config, Profile};
use strava_cli::refresh::Refresher;
use strava_cli::transport::{self, Error, Prepared};
use url::Url;

fn prepared(method: &str, target: &str, body: &[u8]) -> Prepared {
    Prepared {
        method: method.into(),
        target: target.into(),
        content_type: Some("application/json".into()),
        body: body.to_vec(),
    }
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

// ---------- transport ----------

#[test]
fn redirect_limit_is_enforced() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let mock = Mock::start(move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        Reply::redirect(302, "/api/v3/loop")
    });
    let e = transport::execute(&url(&mock.origin), &prepared("GET", "/api/v3/x", b""), "T")
        .unwrap_err();
    assert!(matches!(e, Error::Redirect(_)), "{e}");
    assert!(e.to_string().contains("redirects"));
    assert_eq!(hits.load(Ordering::SeqCst), transport::MAX_REDIRECTS + 1);
}

#[test]
fn redirect_without_location_is_refused() {
    let mock = Mock::start(|_| Reply {
        status: 302,
        headers: vec![],
        body: vec![],
    });
    let e = transport::execute(&url(&mock.origin), &prepared("GET", "/api/v3/x", b""), "T")
        .unwrap_err();
    assert!(
        matches!(&e, Error::Redirect(m) if m.contains("without Location")),
        "{e}"
    );
}

#[test]
fn cross_origin_redirect_is_refused_with_origin_named() {
    let mock = Mock::start(|_| Reply::redirect(307, "http://127.0.0.1:1/steal"));
    let e = transport::execute(&url(&mock.origin), &prepared("GET", "/api/v3/x", b""), "T")
        .unwrap_err();
    assert!(
        matches!(&e, Error::Redirect(m) if m.contains("cross-origin")),
        "{e}"
    );
}

#[test]
fn same_origin_redirects_followed_and_post_downgrades_on_303() {
    let mock = Mock::start(|r| match r.target.as_str() {
        "/api/v3/a" => Reply::redirect(303, "/api/v3/b"),
        "/api/v3/b" => Reply::json("{\"ok\":true}"),
        _ => Reply::status(404, ""),
    });
    let r = transport::execute(
        &url(&mock.origin),
        &prepared("POST", "/api/v3/a", b"{\"x\":1}"),
        "TOK",
    )
    .unwrap();
    assert_eq!(r.status, 200);
    let reqs = mock.requests();
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[1].method, "GET");
    assert!(reqs[1].body.is_empty());
    assert_eq!(reqs[1].header("authorization"), Some("Bearer TOK"));
}

#[test]
fn head_and_307_keep_method() {
    let mock = Mock::start(|r| match r.target.as_str() {
        "/api/v3/a" => Reply::redirect(301, "/api/v3/b"),
        _ => Reply::json("{}"),
    });
    transport::execute(&url(&mock.origin), &prepared("HEAD", "/api/v3/a", b""), "T").unwrap();
    assert_eq!(mock.requests()[1].method, "HEAD");
}

#[test]
fn bad_redirect_location_is_refused() {
    let mock = Mock::start(|_| Reply::redirect(302, "http://[::1"));
    let e = transport::execute(&url(&mock.origin), &prepared("GET", "/api/v3/x", b""), "T")
        .unwrap_err();
    assert!(
        matches!(&e, Error::Redirect(m) if m.contains("bad redirect")),
        "{e}"
    );
}

#[test]
fn execute_rejects_foreign_origin_and_escaping_target() {
    let e = transport::execute(
        &url("https://evil.example"),
        &prepared("GET", "/x", b""),
        "T",
    )
    .unwrap_err();
    assert!(matches!(e, Error::Usage(_)));
    let mock = Mock::start(|_| Reply::json("{}"));
    let e = transport::execute(
        &url(&mock.origin),
        &prepared("GET", "http://127.0.0.1:9/x", b""),
        "T",
    )
    .unwrap_err();
    assert!(e.to_string().contains("leaves the Strava origin"));
    assert!(mock.requests().is_empty());
}

#[test]
fn origin_validation() {
    assert!(transport::validate_origin("https://www.strava.com").is_ok());
    assert!(transport::validate_origin("http://127.0.0.1:8080").is_ok());
    assert!(transport::validate_origin("http://localhost:8080").is_ok());
    assert!(transport::validate_origin("http://[::1]:8080").is_ok());
    for bad in [
        "not a url",
        "http://www.strava.com",
        "https://www.strava.com:8443",
        "https://www.strava.com/path",
        "https://user@www.strava.com",
        "https://evil.example",
        "http://example.com",
    ] {
        assert!(transport::validate_origin(bad).is_err(), "{bad}");
    }
    let o = transport::origin_from_env(|_| None).unwrap();
    assert_eq!(transport::normalize(&o), transport::STRAVA_ORIGIN);
    let o =
        transport::origin_from_env(|k| (k == "STRAVA_ORIGIN").then(|| "http://127.0.0.1:1".into()))
            .unwrap();
    assert_eq!(transport::normalize(&o), "http://127.0.0.1:1");
    assert!(transport::origin_from_env(|_| Some("https://evil.example".into())).is_err());
    assert!(!transport::is_loopback(&url("https://example.com")));
}

#[test]
fn send_once_transport_error_and_bad_method() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let u = url(&format!(
        "http://127.0.0.1:{}/x",
        l.local_addr().unwrap().port()
    ));
    drop(l);
    let e = transport::send_once(&u, "GET", &[], vec![]).unwrap_err();
    assert!(matches!(e, Error::Transport(_)), "{e}");
    let e = transport::send_once(&u, "BAD METHOD", &[], vec![]).unwrap_err();
    assert!(matches!(e, Error::Usage(_) | Error::Transport(_)), "{e}");
}

// ---------- credstore ----------

#[test]
fn secret_redaction_and_debug() {
    let s = Secret::new("abc");
    assert_eq!(s.redact("xabcx abc"), "x[REDACTED]x [REDACTED]");
    assert_eq!(Secret::new("").redact("keep"), "keep");
    assert_eq!(format!("{s:?}"), "Secret([REDACTED])");
    assert_eq!(s.expose(), "abc");
}

#[test]
fn memstore_roundtrip_and_isolation() {
    let m = MemStore::default();
    assert!(m.is_empty());
    m.put(Kind::Tokens, "o", "p", &Secret::new("t")).unwrap();
    m.put(Kind::ClientSecret, "o", "p", &Secret::new("c"))
        .unwrap();
    assert_eq!(m.len(), 2);
    assert_eq!(
        m.fetch(Kind::Tokens, "o", "p").unwrap().unwrap().expose(),
        "t"
    );
    assert!(m.fetch(Kind::Tokens, "other", "p").unwrap().is_none());
    assert!(m.fetch(Kind::Tokens, "o", "q").unwrap().is_none());
    assert!(m.remove(Kind::Tokens, "o", "p").unwrap());
    assert!(!m.remove(Kind::Tokens, "o", "p").unwrap());
}

#[test]
fn os_store_missing_entry_or_unavailable_never_panics() {
    // Reads/deletes of a random, never-written account: no data is created on any machine.
    let p = format!("cov-probe-{}", std::process::id());
    match OsStore.fetch(Kind::Tokens, "http://probe.invalid", &p) {
        Ok(v) => assert!(v.is_none()),
        Err(e) => assert!(e.contains("credential store"), "{e}"),
    }
    match OsStore.remove(Kind::ClientSecret, "http://probe.invalid", &p) {
        Ok(existed) => assert!(!existed),
        Err(e) => assert!(e.contains("credential store"), "{e}"),
    }
}

/// Keyring that is down: every operation fails.
struct DownStore;
impl CredentialStore for DownStore {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        Err("OS credential store unavailable: down".into())
    }
    fn fetch(&self, _: Kind, _: &str, _: &str) -> Result<Option<Secret>, String> {
        Err("OS credential store unavailable: down".into())
    }
    fn remove(&self, _: Kind, _: &str, _: &str) -> Result<bool, String> {
        Err("OS credential store unavailable: down".into())
    }
}

/// Reads work (backed by a MemStore); writes of tokens fail.
struct ReadOnlyStore(MemStore);
impl CredentialStore for ReadOnlyStore {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        Err("OS credential store: cannot save secret: denied".into())
    }
    fn fetch(&self, k: Kind, o: &str, p: &str) -> Result<Option<Secret>, String> {
        self.0.fetch(k, o, p)
    }
    fn remove(&self, k: Kind, o: &str, p: &str) -> Result<bool, String> {
        self.0.remove(k, o, p)
    }
}

fn run_store(
    store: &dyn CredentialStore,
    dir: &std::path::Path,
    origin: &str,
    stdin: &str,
    args: &[&str],
) -> Output {
    let mut env: HashMap<String, String> = HashMap::new();
    env.insert("STRAVA_CONFIG_DIR".into(), dir.display().to_string());
    env.insert("STRAVA_ORIGIN".into(), origin.into());
    let mut input = stdin.as_bytes();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut argv: Vec<std::ffi::OsString> = vec!["strava".into()];
    argv.extend(args.iter().map(Into::into));
    let code = {
        let mut ctx = strava_cli::cli::Ctx {
            env,
            store,
            interactive: false,
            browser: None,
            stdin: &mut input,
            out: &mut out,
            err: &mut err,
        };
        strava_cli::cli::run(argv, &mut ctx)
    };
    Output {
        code,
        stdout: out,
        stderr: err,
    }
}

#[test]
fn keyring_down_fails_closed_without_leaking() {
    let mock = Mock::start(|_| Reply::json("{}"));
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "TOKEN-P", "RP", 7200, &["read"]);
    let o = run_store(
        &DownStore,
        &m.dir,
        &mock.origin,
        "",
        &["--profile", "p", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 3, "{}", o.err());
    assert!(o.err().contains("credential store"), "{}", o.err());
    assert!(mock.requests().is_empty());
    let o = run_store(
        &DownStore,
        &m.dir,
        &mock.origin,
        "",
        &["--profile", "p", "auth", "status"],
    );
    assert_ne!(o.code, 0, "{}", o.err());
    let o = run_store(
        &DownStore,
        &m.dir,
        &mock.origin,
        "sekret\n",
        &["--profile", "p", "auth", "login", "--no-browser"],
    );
    assert_ne!(o.code, 0, "{}", o.err());
    assert!(!o.err().contains("sekret"));
    let o = run_store(
        &DownStore,
        &m.dir,
        &mock.origin,
        "",
        &["--profile", "p", "auth", "logout"],
    );
    assert!(!o.err().contains("TOKEN-P"));
}

// ---------- refresh ----------

fn refresher<'a>(
    store: &'a dyn CredentialStore,
    origin: &str,
    dir: &std::path::Path,
) -> Refresher<'a> {
    Refresher {
        store,
        origin: url(origin),
        name: "p".into(),
        client_id: "12345".into(),
        lock_dir: dir.join("locks"),
    }
}

fn blob(origin: &str, client: &str, expires_in: i64) -> TokenBlob {
    TokenBlob {
        access_token: "A0".into(),
        refresh_token: "R0".into(),
        expires_at: (now() as i64 + expires_in) as u64,
        athlete_id: Some(1),
        scope: vec!["read".into()],
        client_id: client.into(),
        origin: origin.into(),
    }
}

fn put_blob(s: &dyn CredentialStore, origin: &str, b: &TokenBlob) {
    s.put(
        Kind::Tokens,
        origin,
        "p",
        &Secret::new(serde_json::to_string(b).unwrap()),
    )
    .unwrap();
}

#[test]
fn refresher_load_errors() {
    let m = Machine::new();
    let origin = "http://127.0.0.1:9";
    let r = refresher(&*m.store, origin, &m.dir);
    assert!(r.load().unwrap_err().contains("not logged in"));
    m.store
        .put(Kind::Tokens, origin, "p", &Secret::new("{garbage"))
        .unwrap();
    assert!(r.load().unwrap_err().contains("unreadable"));
    put_blob(&*m.store, origin, &blob("http://other", "12345", 7200));
    assert!(r.load().unwrap_err().contains("another origin or client"));
    put_blob(&*m.store, origin, &blob(origin, "99999", 7200));
    assert!(r.load().unwrap_err().contains("another origin or client"));
    let d = refresher(&DownStore, origin, &m.dir);
    assert!(d.load().unwrap_err().contains("unavailable"));
    put_blob(&*m.store, origin, &blob(origin, "12345", 7200));
    assert_eq!(r.access_token().unwrap(), "A0");
    assert!(r.access_token_lock_for_logout().is_some());
}

#[test]
fn refresh_without_client_secret_is_fatal() {
    let m = Machine::new();
    let origin = "http://127.0.0.1:9";
    put_blob(&*m.store, origin, &blob(origin, "12345", 10));
    let e = refresher(&*m.store, origin, &m.dir)
        .access_token()
        .unwrap_err();
    assert!(e.contains("client secret missing"), "{e}");
}

#[test]
fn refresh_transient_failure_with_expired_token_errors_and_redacts() {
    let mock = Mock::start(|_| Reply::status(500, "boom R0 sekret"));
    let m = Machine::new();
    put_blob(&*m.store, &mock.origin, &blob(&mock.origin, "12345", -10));
    m.store
        .put(
            Kind::ClientSecret,
            &mock.origin,
            "p",
            &Secret::new("sekret"),
        )
        .unwrap();
    let e = refresher(&*m.store, &mock.origin, &m.dir)
        .access_token()
        .unwrap_err();
    assert!(!e.contains("sekret") && !e.contains("R0"), "{e}");
    // tokens kept: a transient failure must not discard the refresh token
    assert!(m
        .store
        .fetch(Kind::Tokens, &mock.origin, "p")
        .unwrap()
        .is_some());
}

#[test]
fn refresh_when_keyring_write_fails_reports_spent_token() {
    let mock = Mock::start(|_| {
        Reply::json(&format!(
            r#"{{"token_type":"Bearer","access_token":"A1","refresh_token":"R1","expires_at":{},"expires_in":21600}}"#,
            now() + 21600
        ))
    });
    let inner = MemStore::default();
    put_blob(&inner, &mock.origin, &blob(&mock.origin, "12345", 10));
    inner
        .put(
            Kind::ClientSecret,
            &mock.origin,
            "p",
            &Secret::new("sekret"),
        )
        .unwrap();
    let store = ReadOnlyStore(inner);
    let dir = std::env::temp_dir().join(format!("strava-ro-{}", std::process::id()));
    let e = refresher(&store, &mock.origin, &dir)
        .access_token()
        .unwrap_err();
    assert!(e.contains("may now be spent"), "{e}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn refresh_keeps_old_refresh_token_when_response_omits_it() {
    let mock = Mock::start(|_| {
        Reply::json(&format!(
            r#"{{"token_type":"Bearer","access_token":"A1","expires_at":{},"expires_in":21600}}"#,
            now() + 21600
        ))
    });
    let m = Machine::new();
    put_blob(&*m.store, &mock.origin, &blob(&mock.origin, "12345", 10));
    m.store
        .put(
            Kind::ClientSecret,
            &mock.origin,
            "p",
            &Secret::new("sekret"),
        )
        .unwrap();
    let r = refresher(&*m.store, &mock.origin, &m.dir);
    assert_eq!(r.access_token().unwrap(), "A1");
    assert_eq!(r.load().unwrap().refresh_token, "R0");
}

#[test]
fn force_refresh_uses_token_renewed_by_another_process() {
    let m = Machine::new();
    let origin = "http://127.0.0.1:9";
    put_blob(&*m.store, origin, &blob(origin, "12345", 7200));
    let r = refresher(&*m.store, origin, &m.dir);
    assert_eq!(r.force_refresh("OLD-STALE").unwrap(), "A0");
}

#[test]
fn refresh_lock_dir_unusable() {
    let m = Machine::new();
    let origin = "http://127.0.0.1:9";
    put_blob(&*m.store, origin, &blob(origin, "12345", 10));
    let file = m.dir.join("afile");
    std::fs::write(&file, b"x").unwrap();
    let mut r = refresher(&*m.store, origin, &m.dir);
    r.lock_dir = file.join("sub");
    assert!(r.access_token().unwrap_err().contains("cannot lock"));
    assert!(r.access_token_lock_for_logout().is_none());
}

// ---------- profile ----------

#[test]
fn config_dir_precedence() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(a, _)| *a == k)
                .map(|(_, v)| v.to_string())
        }
    };
    let d = config_dir(env(&[
        ("STRAVA_CONFIG_DIR", "/a"),
        ("XDG_CONFIG_HOME", "/b"),
        ("HOME", "/c"),
    ]))
    .unwrap();
    assert_eq!(d, std::path::PathBuf::from("/a"));
    let d = config_dir(env(&[("XDG_CONFIG_HOME", "/b"), ("HOME", "/c")])).unwrap();
    assert_eq!(d, std::path::PathBuf::from("/b/strava-cli"));
    let d = config_dir(env(&[
        ("STRAVA_CONFIG_DIR", ""),
        ("XDG_CONFIG_HOME", ""),
        ("HOME", "/c"),
    ]))
    .unwrap();
    assert_eq!(d, std::path::PathBuf::from("/c/.config/strava-cli"));
    assert!(config_dir(env(&[("HOME", "")])).is_err());
    assert_eq!(
        config_path(std::path::Path::new("/d")),
        std::path::PathBuf::from("/d/profiles.json")
    );
}

#[test]
fn profile_names_validated() {
    assert!(validate_name("ok-1_a.b").is_ok());
    for bad in ["", "a b", "a/b", "é", &"x".repeat(65)] {
        assert!(validate_name(bad).is_err(), "{bad}");
    }
}

#[test]
fn config_load_save_resolve_and_errors() {
    let m = Machine::new();
    let path = config_path(&m.dir.join("nested"));
    assert!(Config::load(&path).unwrap().profiles.is_empty());
    let mut c = Config::default();
    c.profiles.insert(
        "a".into(),
        Profile {
            client_id: "1".into(),
            scopes: vec!["read".into()],
            redirect_port: Some(8123),
        },
    );
    c.default = Some("a".into());
    c.save(&path).unwrap();
    let back = Config::load(&path).unwrap();
    assert_eq!(back.profiles["a"].redirect_port, Some(8123));
    assert_eq!(back.resolve(None, None).unwrap().0, "a");
    assert_eq!(back.resolve(Some("a"), Some("zzz")).unwrap().0, "a");
    assert_eq!(back.resolve(Some(""), Some("a")).unwrap().0, "a");
    assert!(back
        .resolve(Some("nope"), None)
        .unwrap_err()
        .contains("unknown profile"));
    assert!(Config::default()
        .resolve(None, None)
        .unwrap_err()
        .contains("no profile selected"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // corrupt + unknown fields
    std::fs::write(&path, b"{not json").unwrap();
    assert!(Config::load(&path)
        .unwrap_err()
        .contains("corrupt profile file"));
    std::fs::write(&path, br#"{"profiles":{},"extra":1}"#).unwrap();
    assert!(Config::load(&path).is_err());
    // unreadable (a directory) and unwritable
    assert!(Config::load(&m.dir).unwrap_err().contains("cannot read"));
    assert!(back
        .save(
            &m.dir
                .join("nested")
                .join("profiles.json")
                .join("x")
                .join("y")
        )
        .is_err());
}

#[test]
fn corrupt_profile_file_is_reported_by_cli() {
    let m = Machine::new();
    std::fs::write(config_path(&m.dir), b"][").unwrap();
    let o = m.run("http://127.0.0.1:9", &["auth", "list"]);
    assert_ne!(o.code, 0);
    assert!(o.err().contains("corrupt profile file"), "{}", o.err());
}

#[test]
fn config_dir_env_selects_location_via_cli() {
    let m = Machine::new();
    let o = m.run(
        "http://127.0.0.1:9",
        &[
            "auth",
            "create",
            "zed",
            "--client-id",
            "7",
            "--scopes",
            "read",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert!(config_path(&m.dir).exists());
}

// ---------- binary entry point ----------

#[test]
fn binary_runs_and_exits_with_cli_code() {
    let dir = std::env::temp_dir().join(format!("strava-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = env!("CARGO_BIN_EXE_strava");
    let ok = std::process::Command::new(bin)
        .args(["auth", "list"])
        .env("STRAVA_CONFIG_DIR", &dir)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let bad = std::process::Command::new(bin)
        .args(["--profile", "ghost", "api", "getLoggedInAthlete"])
        .env("STRAVA_CONFIG_DIR", &dir)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let _ = std::fs::remove_dir_all(dir);
}
