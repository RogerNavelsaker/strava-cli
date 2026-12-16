//! The real `strava` binary as an MCP network server: startup, auth, audit file, SIGTERM.
mod common;
use common::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn post(port: u16, token: &str, body: &Value, method: &str, name: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let b = body.to_string();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: {method}\r\n"
    );
    if let Some(n) = name {
        req.push_str(&format!("Mcp-Name: {n}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{b}", b.len()));
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = s.read_to_string(&mut raw);
    let status = raw
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (
        status,
        raw.split_once("\r\n\r\n")
            .map(|x| x.1)
            .unwrap_or("")
            .to_string(),
    )
}

#[test]
fn binary_serves_http_and_shuts_down_gracefully() {
    let mock = Mock::start(|r| {
        if r.target.starts_with("/api/v3/athlete") {
            Reply::json(r#"{"id":42,"firstname":"Ada"}"#)
        } else {
            Reply::status(404, "{}")
        }
    });
    let dir = std::env::temp_dir().join(format!("strava-mcp-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let state = json!({"tokens": {"access_token":"ACCESS-PROC","refresh_token":"REFRESH-PROC",
        "expires_at": strava_cli::oauth::now() + 3600, "athlete_id": 42, "scope": ["read"],
        "client_id": "12345", "origin": mock.origin}});
    let sf = dir.join("state").join("proc.json");
    std::fs::write(&sf, state.to_string()).unwrap();
    std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o600)).unwrap();

    let bin = env!("CARGO_BIN_EXE_strava");
    let cfg = dir.join("cfg");
    let token = {
        let o = Command::new(bin)
            .args(["mcp", "token", "create", "agent"])
            .env("STRAVA_CONFIG_DIR", &cfg)
            .output()
            .unwrap();
        assert!(o.status.success());
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let audit = dir.join("audit.jsonl");
    let mut child = Command::new(bin)
        .args([
            "--robot-mode",
            "--profile",
            "proc",
            "mcp",
            "serve",
            "--listen",
        ])
        .arg(format!("127.0.0.1:{port}"))
        .arg("--audit-file")
        .arg(&audit)
        .env("STRAVA_CONFIG_DIR", &cfg)
        .env("STRAVA_CLIENT_ID_PROC", "12345")
        .env("STRAVA_CLIENT_SECRET_PROC", SECRET)
        .env("STRAVA_BASE_URL_PROC", &mock.origin)
        .env("STRAVA_STATE_DIR_PROC", dir.join("state"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"getLoggedInAthlete","arguments":{},
        "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}});
    let (status, body) = post(
        port,
        &token,
        &call,
        "tools/call",
        Some("getLoggedInAthlete"),
    );
    if status != 200 {
        let _ = child.kill();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        panic!("status {status}: {body}\n{err}");
    }
    assert!(body.contains("Ada"));
    assert_eq!(
        post(
            port,
            "wrong",
            &call,
            "tools/call",
            Some("getLoggedInAthlete")
        )
        .0,
        401
    );

    // SIGTERM: in-flight work finishes, state is flushed, exit status 0
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = child.wait().unwrap();
    assert!(status.success(), "{status:?}");
    let (mut out, mut err) = (String::new(), String::new());
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(out.is_empty(), "stdout is reserved: {out}");
    assert!(err.contains("listening on http://127.0.0.1"), "{err}");
    for secret in [&token, "ACCESS-PROC", "REFRESH-PROC", SECRET] {
        assert!(!err.contains(secret), "secret leaked to stderr");
    }
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"tool\":\"getLoggedInAthlete\"") && log.contains("auth_failed"));
    assert!(!log.contains(&token));
    assert_eq!(
        std::fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let tokens = std::fs::read_to_string(cfg.join("mcp-tokens.json")).unwrap();
    assert!(!tokens.contains(&token));
    let v: Value = serde_json::from_str(&tokens).unwrap();
    assert!(
        v["tokens"][0]["last_used"].is_number(),
        "last_used flushed on shutdown"
    );
}
