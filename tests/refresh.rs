mod common;
use common::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Strava-like server: refresh tokens rotate and are single use; API accepts the newest access
/// token (and optionally the previous one).
struct Server {
    refresh_calls: Arc<AtomicUsize>,
    mock: Mock,
}

fn server(accept_old_access: bool, expires_in: i64) -> Server {
    let state = Arc::new(Mutex::new((
        0usize,
        "REFRESH-0".to_string(),
        "ACCESS-0".to_string(),
    )));
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = calls.clone();
    let mock = Mock::start(move |r| {
        let mut s = state.lock().unwrap();
        if r.target == "/oauth/token" {
            let f = form(&r.body);
            let rt = f
                .iter()
                .find(|(k, _)| k == "refresh_token")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            if f.iter()
                .any(|(k, v)| k == "grant_type" && v == "refresh_token")
                && rt == s.1
                && f.iter().any(|(k, v)| k == "client_secret" && v == SECRET)
            {
                c2.fetch_add(1, Ordering::SeqCst);
                s.0 += 1;
                let (new_rt, new_at) = (format!("REFRESH-{}", s.0), format!("ACCESS-{}", s.0));
                if accept_old_access {
                    // keep old access valid; nothing to do
                }
                s.1 = new_rt.clone();
                s.2 = new_at.clone();
                let at = strava_cli::oauth::now() as i64 + expires_in;
                return Reply::json(&format!(
                    r#"{{"token_type":"Bearer","access_token":"{new_at}","refresh_token":"{new_rt}","expires_at":{at},"expires_in":{expires_in}}}"#
                ));
            }
            return Reply::status(
                400,
                r#"{"message":"Bad Request","errors":[{"resource":"RefreshToken","field":"refresh_token","code":"invalid"}]}"#,
            );
        }
        let ok = r.header("authorization") == Some(&format!("Bearer {}", s.2))
            || (accept_old_access && r.header("authorization") == Some("Bearer ACCESS-0"));
        if ok {
            Reply::json("{\"id\":1}")
        } else {
            Reply::status(401, r#"{"message":"Authorization Error"}"#)
        }
    });
    Server {
        refresh_calls: calls,
        mock,
    }
}

#[test]
fn expiring_token_is_refreshed_and_rotation_persisted_first() {
    let s = server(false, 21600);
    let m = Machine::new();
    seed(
        &m,
        &s.mock.origin,
        "p",
        "ACCESS-0",
        "REFRESH-0",
        60,
        &["read"],
    );
    let o = m.run(
        &s.mock.origin,
        &["--profile", "p", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(s.refresh_calls.load(Ordering::SeqCst), 1);
    let b = stored(&m, &s.mock.origin, "p").unwrap();
    assert_eq!(
        (b.access_token.as_str(), b.refresh_token.as_str()),
        ("ACCESS-1", "REFRESH-1")
    );
    assert_eq!(b.scope, vec!["read"]);
    assert_eq!(b.athlete_id, Some(42));
    let reqs = s.mock.requests();
    assert_eq!(
        reqs.last().unwrap().header("authorization"),
        Some("Bearer ACCESS-1")
    );
    // fresh token: no further refresh
    assert_eq!(
        m.run(
            &s.mock.origin,
            &["--profile", "p", "api", "getLoggedInAthlete"]
        )
        .code,
        0
    );
    assert_eq!(s.refresh_calls.load(Ordering::SeqCst), 1);
    let all = format!("{}{}", o.out(), o.err());
    assert!(!all.contains("REFRESH-") && !all.contains(SECRET));
}

#[test]
fn rotated_refresh_token_is_used_next_time() {
    // tokens always expire within the skew, so every call refreshes with the latest token
    let s = server(false, 30);
    let m = Machine::new();
    seed(
        &m,
        &s.mock.origin,
        "p",
        "ACCESS-0",
        "REFRESH-0",
        10,
        &["read"],
    );
    for i in 1..=3 {
        let o = m.run(
            &s.mock.origin,
            &["--profile", "p", "api", "getLoggedInAthlete"],
        );
        assert_eq!(o.code, 0, "round {i}: {}", o.err());
        assert_eq!(
            stored(&m, &s.mock.origin, "p").unwrap().refresh_token,
            format!("REFRESH-{i}")
        );
    }
    assert_eq!(s.refresh_calls.load(Ordering::SeqCst), 3);
}

#[test]
fn concurrent_invocations_refresh_exactly_once() {
    let s = server(false, 21600);
    let m = Arc::new(Machine::new());
    seed(
        &m,
        &s.mock.origin,
        "p",
        "ACCESS-0",
        "REFRESH-0",
        30,
        &["read"],
    );
    let origin = s.mock.origin.clone();
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let (m, o) = (m.clone(), origin.clone());
            std::thread::spawn(move || {
                m.run(&o, &["--profile", "p", "api", "getLoggedInAthlete"])
                    .code
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), 0);
    }
    assert_eq!(
        s.refresh_calls.load(Ordering::SeqCst),
        1,
        "single-use refresh token must not be replayed"
    );
    assert_eq!(stored(&m, &origin, "p").unwrap().refresh_token, "REFRESH-1");
}

#[test]
fn unauthorized_triggers_one_refresh_and_retry() {
    let s = server(false, 21600);
    let m = Machine::new();
    // token looks valid locally but the server already rotated it away
    seed(
        &m,
        &s.mock.origin,
        "p",
        "STALE",
        "REFRESH-0",
        7200,
        &["read"],
    );
    let o = m.run(
        &s.mock.origin,
        &["--profile", "p", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(s.refresh_calls.load(Ordering::SeqCst), 1);
    let reqs = s.mock.requests();
    let api: Vec<_> = reqs
        .iter()
        .filter(|r| r.target.starts_with("/api"))
        .collect();
    assert_eq!(api.len(), 2);
    assert_eq!(api[0].header("authorization"), Some("Bearer STALE"));
    assert_eq!(api[1].header("authorization"), Some("Bearer ACCESS-1"));
}

#[test]
fn rejected_refresh_token_clears_tokens_and_asks_for_login() {
    let s = server(false, 21600);
    let m = Machine::new();
    seed(&m, &s.mock.origin, "p", "ACCESS-0", "WRONG", 30, &["read"]);
    let o = m.run(
        &s.mock.origin,
        &["--profile", "p", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 3);
    assert!(o.err().contains("strava auth login p"));
    assert!(!o.err().contains("WRONG") && !o.err().contains(SECRET));
    assert!(stored(&m, &s.mock.origin, "p").is_none());
}

#[test]
fn transient_refresh_failure_keeps_still_valid_token() {
    let mock = Mock::start(|r| {
        if r.target == "/oauth/token" {
            Reply::status(503, "")
        } else {
            Reply::json("{}")
        }
    });
    let m = Machine::new();
    seed(&m, &mock.origin, "p", "ACCESS-0", "R0", 120, &["read"]);
    let o = m.run(
        &mock.origin,
        &["--profile", "p", "api", "getLoggedInAthlete"],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(stored(&m, &mock.origin, "p").unwrap().refresh_token, "R0");
}
