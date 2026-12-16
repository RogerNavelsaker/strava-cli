mod common;
use common::*;
use std::sync::{Arc, Mutex};
use strava_cli::credstore::{CredentialStore, Kind};

fn token_json(access: &str, refresh: &str) -> String {
    format!(
        r#"{{"token_type":"Bearer","expires_at":{},"expires_in":21600,"refresh_token":"{refresh}","access_token":"{access}","athlete":{{"id":42}}}}"#,
        strava_cli::oauth::now() + 21600
    )
}

fn oauth_mock() -> Mock {
    Mock::start(|r| {
        if r.target.starts_with("/oauth/token") {
            Reply::json(&token_json("ACCESS-NEW", "REFRESH-NEW"))
        } else if r.target.starts_with("/oauth/revoke") {
            Reply::status(200, "")
        } else {
            Reply::json("{}")
        }
    })
}

fn create(m: &Machine, o: &str, name: &str, scopes: &str) {
    let out = m.run(
        o,
        &[
            "auth",
            "create",
            name,
            "--client-id",
            "12345",
            "--scopes",
            scopes,
        ],
    );
    assert_eq!(out.code, 0, "{}", out.err());
}

#[test]
fn login_builds_url_exchanges_code_and_stores_secrets() {
    let mock = oauth_mock();
    let m = Machine::new();
    create(&m, &mock.origin, "me", "read,activity:read_all");
    let seen = Arc::new(Mutex::new(String::new()));
    let seen2 = seen.clone();
    let inner = auto_browser("read,activity:read_all", None);
    let browser = move |u: &str| {
        *seen2.lock().unwrap() = u.to_string();
        inner(u)
    };
    let o = m.run_with(
        &mock.origin,
        &["auth", "login", "me"],
        &format!("{SECRET}\n"),
        Some(&browser),
        &[],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let url = seen.lock().unwrap().clone();
    assert!(
        url.starts_with(&format!("{}/oauth/authorize?", mock.origin)),
        "{url}"
    );
    assert_eq!(query_param(&url, "client_id").unwrap(), "12345");
    assert_eq!(query_param(&url, "response_type").unwrap(), "code");
    assert_eq!(query_param(&url, "approval_prompt").unwrap(), "auto");
    assert_eq!(
        query_param(&url, "scope").unwrap(),
        "read,activity:read_all"
    );
    assert!(query_param(&url, "state").unwrap().len() >= 32);
    assert!(query_param(&url, "redirect_uri")
        .unwrap()
        .starts_with("http://localhost:"));
    assert!(!url.contains(SECRET) && !url.contains("client_secret"));
    // code exchange
    let reqs = mock.requests();
    let ex = reqs.iter().find(|r| r.target == "/oauth/token").unwrap();
    assert_eq!(ex.method, "POST");
    let f = form(&ex.body);
    let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(get("grant_type"), Some("authorization_code"));
    assert_eq!(get("code"), Some("AUTHCODE"));
    assert_eq!(get("client_id"), Some("12345"));
    assert_eq!(get("client_secret"), Some(SECRET));
    // stored, bound to profile, and nothing leaks
    let blob = stored(&m, &mock.origin, "me").unwrap();
    assert_eq!(blob.access_token, "ACCESS-NEW");
    assert_eq!(blob.refresh_token, "REFRESH-NEW");
    assert_eq!(blob.athlete_id, Some(42));
    assert_eq!(blob.scope, vec!["read", "activity:read_all"]);
    let all = format!("{}{}", o.out(), o.err());
    for s in ["ACCESS-NEW", "REFRESH-NEW", SECRET, "AUTHCODE"] {
        assert!(!all.contains(s), "leaked {s}");
    }
    let cfg = std::fs::read_to_string(m.dir.join("profiles.json")).unwrap();
    assert!(!cfg.contains(SECRET) && !cfg.contains("ACCESS-NEW"));
    assert!(!format!("{blob:?}").contains("ACCESS-NEW"));
    // second login reuses the stored secret (stdin empty), force flag sets approval_prompt
    let b2 = auto_browser("read,activity:read_all", None);
    let o = m.run_with(
        &mock.origin,
        &["auth", "login", "me", "--force-approval"],
        "",
        Some(&b2),
        &[],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    // status never prints secrets
    let o = m.run(&mock.origin, &["--profile", "me", "auth", "status"]);
    assert_eq!(o.code, 0);
    assert!(o.out().contains("\"logged-in\"") && o.out().contains("granted_scopes"));
    assert!(!o.out().contains("ACCESS-NEW"));
}

#[test]
fn state_mismatch_aborts_without_token_request() {
    let mock = oauth_mock();
    let m = Machine::new();
    create(&m, &mock.origin, "me", "read");
    let b = auto_browser("read", Some("forged"));
    let o = m.run_with(
        &mock.origin,
        &["auth", "login", "me"],
        &format!("{SECRET}\n"),
        Some(&b),
        &[],
    );
    assert_eq!(o.code, 3);
    assert!(o.err().contains("state"));
    assert!(mock.requests().is_empty());
    assert!(m.store.is_empty());
}

#[test]
fn user_denial_is_reported() {
    let mock = oauth_mock();
    let m = Machine::new();
    create(&m, &mock.origin, "me", "read");
    let b = |u: &str| {
        let cb = format!(
            "{}?state={}&error=access_denied",
            query_param(u, "redirect_uri").unwrap(),
            query_param(u, "state").unwrap()
        );
        std::thread::spawn(move || {
            let _ = ureq::get(&cb).call();
        });
        Ok(())
    };
    let o = m.run_with(
        &mock.origin,
        &["auth", "login", "me"],
        &format!("{SECRET}\n"),
        Some(&b),
        &[],
    );
    assert_eq!(o.code, 3);
    assert!(o.err().contains("access_denied"));
    assert!(m.store.is_empty());
}

#[test]
fn unticked_scopes_are_reported() {
    let mock = oauth_mock();
    let m = Machine::new();
    create(
        &m,
        &mock.origin,
        "me",
        "read,activity:read_all,profile:read_all",
    );
    let b = auto_browser("read", None);
    let o = m.run_with(
        &mock.origin,
        &["auth", "login", "me"],
        &format!("{SECRET}\n"),
        Some(&b),
        &[],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert!(o.out().contains("missing_scopes"));
    assert!(o.err().contains("activity:read_all") && o.err().contains("profile:read_all"));
    assert_eq!(stored(&m, &mock.origin, "me").unwrap().scope, vec!["read"]);
}

#[test]
fn bad_scope_and_client_id_rejected() {
    let m = Machine::new();
    let o = "http://127.0.0.1:9";
    assert_eq!(
        m.run(
            o,
            &[
                "auth",
                "create",
                "x",
                "--client-id",
                "1",
                "--scopes",
                "admin"
            ]
        )
        .code,
        2
    );
    assert_eq!(
        m.run(o, &["auth", "create", "x", "--client-id", "abc"])
            .code,
        2
    );
    assert_eq!(
        m.run(o, &["auth", "create", "../x", "--client-id", "1"])
            .code,
        2
    );
}

#[test]
fn profile_precedence_and_isolation() {
    let mock = Mock::start(|_| Reply::json("{}"));
    let m = Machine::new();
    seed(&m, &mock.origin, "a", "TOKEN-A", "RA", 7200, &["read"]);
    seed(&m, &mock.origin, "b", "TOKEN-B", "RB", 7200, &["read"]);
    let tok = |args: &[&str], env: &[(&str, &str)]| {
        let before = mock.requests().len();
        let o = m.run_with(&mock.origin, args, "", None, env);
        (
            o.code,
            mock.requests()
                .get(before)
                .and_then(|r| r.header("authorization").map(String::from)),
        )
    };
    // no profile selected
    assert_eq!(tok(&["api", "getLoggedInAthlete"], &[]).0, 2);
    assert_eq!(m.run(&mock.origin, &["auth", "default", "a"]).code, 0);
    assert_eq!(
        tok(&["api", "getLoggedInAthlete"], &[]).1.unwrap(),
        "Bearer TOKEN-A"
    );
    assert_eq!(
        tok(&["api", "getLoggedInAthlete"], &[("STRAVA_PROFILE", "b")])
            .1
            .unwrap(),
        "Bearer TOKEN-B"
    );
    assert_eq!(
        tok(
            &["--profile", "a", "api", "getLoggedInAthlete"],
            &[("STRAVA_PROFILE", "b")]
        )
        .1
        .unwrap(),
        "Bearer TOKEN-A"
    );
    // unknown fails, never falls back
    let (code, sent) = tok(&["--profile", "nope", "api", "getLoggedInAthlete"], &[]);
    assert_eq!((code, sent), (2, None));
    // tokens are bound to origin: same profile, other origin => not logged in
    let other = Mock::start(|_| Reply::json("{}"));
    let o = m.run(
        &other.origin,
        &["--profile", "a", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 3);
    assert!(other.requests().is_empty());
    // listing never shows tokens
    let o = m.run(&mock.origin, &["auth", "list"]);
    assert!(o.out().contains("\"default\": true") && !o.out().contains("TOKEN-"));
}

#[test]
fn foreign_origin_is_refused() {
    let m = Machine::new();
    for bad in [
        "https://evil.example",
        "http://evil.example",
        "https://www.strava.com.evil.example",
        "https://www.strava.com:8443",
        "https://www.strava.com/x",
    ] {
        let o = m.run(bad, &["auth", "list"]);
        assert_eq!(o.code, 10, "{bad}: {}", o.err());
    }
}

#[test]
fn cross_origin_redirect_never_receives_token() {
    let other = Mock::start(|_| Reply::json("{}"));
    let target = other.origin.clone();
    let mock = Mock::start(move |_| Reply::redirect(302, &format!("{target}/steal")));
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "TOKEN-P", "RP", 7200, &["read"]);
    let o = m.run(
        &mock.origin,
        &["--profile", "p", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 10, "{}", o.err());
    assert!(other.requests().is_empty());
    assert!(!o.err().contains("TOKEN-P"));
}

#[test]
fn raw_request_paths_are_confined() {
    let mock = Mock::start(|_| Reply::json("{}"));
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "T", "R", 7200, &["read"]);
    for bad in [
        "athlete",
        "//evil.example/x",
        "http://evil.example/",
        "/a/../b",
    ] {
        assert_eq!(
            m.run(&mock.origin, &["--profile", "p", "request", "GET", bad])
                .code,
            2,
            "{bad}"
        );
    }
    assert!(mock.requests().is_empty());
    let o = m.run(
        &mock.origin,
        &[
            "--profile",
            "p",
            "request",
            "get",
            "/athlete",
            "--query",
            "a=b c",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(mock.requests()[0].target, "/api/v3/athlete?a=b%20c");
}

#[test]
fn logout_revokes_and_clears() {
    let mock = oauth_mock();
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "TOKEN-P", "RP", 7200, &["read"]);
    let o = m.run(&mock.origin, &["auth", "logout", "p"]);
    assert_eq!(o.code, 0, "{}", o.err());
    let r = mock.requests();
    let rev = r.iter().find(|r| r.target == "/oauth/revoke").unwrap();
    assert!(rev.header("authorization").unwrap().starts_with("Basic "));
    assert!(form(&rev.body)
        .iter()
        .any(|(k, v)| k == "token" && v == "TOKEN-P"));
    assert!(m.store.is_empty());
    assert!(m
        .store
        .fetch(Kind::Tokens, &mock.origin, "p")
        .unwrap()
        .is_none());
    // profile config remains so the user can log in again
    assert_eq!(
        m.run(&mock.origin, &["--profile", "p", "auth", "status"])
            .code,
        0
    );
}

#[test]
fn logout_still_clears_when_remote_fails() {
    let mock = Mock::start(|_| Reply::status(500, "boom"));
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "TOKEN-P", "RP", 7200, &["read"]);
    let o = m.run(&mock.origin, &["auth", "logout", "p"]);
    assert_eq!(o.code, 0);
    assert!(o.err().contains("warning"));
    assert!(m.store.is_empty());
}
