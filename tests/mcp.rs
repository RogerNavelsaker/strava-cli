//! MCP server: protocol, tool mapping, security and concurrency, against a mock Strava.
mod common;
use common::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use strava_cli::mcp::audit::Audit;
use strava_cli::mcp::core::{Config, Core};
use strava_cli::mcp::http::{self, HttpConfig, Server, Sessions};
use strava_cli::mcp::tokens::{ct_eq, Grant, TokenStore};
use strava_cli::mcp::upstream::KeyringUpstream;
use strava_cli::refresh::Refresher;

// ---------------- mock Strava ----------------

fn path_of(r: &Recorded) -> &str {
    r.target.split('?').next().unwrap_or("")
}

/// Plain Strava: JSON for the common reads, status by activity id for error tests.
fn strava(r: &Recorded) -> Reply {
    let rl = |mut rep: Reply| {
        rep.headers
            .push(("X-ReadRateLimit-Limit".into(), "100,1000".into()));
        rep.headers
            .push(("X-ReadRateLimit-Usage".into(), "3,10".into()));
        rep
    };
    match (r.method.as_str(), path_of(r)) {
        ("GET", "/api/v3/athlete") => rl(Reply::json(r#"{"id":42,"firstname":"Ada"}"#)),
        ("GET", "/api/v3/athlete/activities") => rl(Reply::json(r#"[{"id":1},{"id":2}]"#)),
        ("GET", "/api/v3/activities/403") => Reply::status(403, r#"{"message":"Forbidden"}"#),
        ("GET", "/api/v3/activities/404") => {
            Reply::status(404, r#"{"message":"Record Not Found"}"#)
        }
        ("GET", "/api/v3/activities/500") => Reply::status(500, "boom"),
        ("GET", "/api/v3/activities/401") => {
            Reply::status(401, r#"{"message":"Authorization Error"}"#)
        }
        ("GET", "/api/v3/activities/429") => {
            let mut rep = Reply::status(429, r#"{"message":"Rate Limit Exceeded"}"#);
            rep.headers
                .push(("X-ReadRateLimit-Limit".into(), "100,1000".into()));
            rep.headers
                .push(("X-ReadRateLimit-Usage".into(), "101,200".into()));
            rep
        }
        ("GET", p) if p.starts_with("/api/v3/activities/") => {
            Reply::json(&format!(r#"{{"id":{}}}"#, p.rsplit('/').next().unwrap()))
        }
        ("GET", "/api/v3/routes/7/export_gpx") => Reply::binary("application/gpx+xml", b"<gpx/>"),
        ("GET", "/api/v3/routes/8/export_gpx") => {
            Reply::binary("application/gpx+xml", &[0xff, 0xfe, 0x00])
        }
        ("POST", "/api/v3/activities") => Reply::json(r#"{"id":99}"#),
        ("POST", "/api/v3/uploads") => Reply::json(r#"{"id":5,"status":"queued"}"#),
        ("POST", "/oauth/token") | ("GET", "/oauth/token") => {
            let at = strava_cli::oauth::now() + 21600;
            Reply::json(&format!(
                r#"{{"token_type":"Bearer","access_token":"ACCESS-R","refresh_token":"REFRESH-R","expires_at":{at},"expires_in":21600}}"#
            ))
        }
        _ => Reply::status(404, r#"{"message":"nope"}"#),
    }
}

// ---------------- rig ----------------

struct Rig {
    m: Machine,
    mock: Mock,
    tokens: TokenStore,
}

fn rig_with(handler: impl Fn(&Recorded) -> Reply + Send + 'static, expires_in: i64) -> Rig {
    let mock = Mock::start(handler);
    let m = Machine::new();
    seed(
        &m,
        &mock.origin,
        "p",
        "ACCESS-0",
        "REFRESH-0",
        expires_in,
        &["read", "activity:read_all"],
    );
    let tokens = TokenStore::new(m.dir.join("tok.json"));
    Rig { m, mock, tokens }
}

fn rig() -> Rig {
    rig_with(strava, 3600)
}

struct Env<'a> {
    addr: SocketAddr,
    core: &'a Core<'a>,
    sessions: &'a Sessions,
}

struct Stop<'a>(&'a AtomicBool);
impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Rig {
    fn upstream(&self) -> KeyringUpstream<'_> {
        KeyringUpstream::new(Refresher {
            store: &*self.m.store,
            origin: url::Url::parse(&self.mock.origin).unwrap(),
            name: "p".into(),
            client_id: "12345".into(),
            lock_dir: self.m.dir.clone(),
        })
    }

    fn serve<R>(
        &self,
        cfg: Config,
        tweak: impl FnOnce(&mut HttpConfig),
        f: impl FnOnce(&Env) -> R,
    ) -> R {
        let up = self.upstream();
        let (idle, max) = (cfg.session_idle, cfg.max_clients);
        let core = Core::new(&up, cfg, Audit::captured(), Some(&self.tokens));
        let (listener, addr) = http::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut hc = HttpConfig::new(addr, vec![], vec![], max);
        tweak(&mut hc);
        let shutdown = AtomicBool::new(false);
        let server = Server {
            core: &core,
            tokens: &self.tokens,
            cfg: hc,
            sessions: Sessions::new(idle, max),
            shutdown: &shutdown,
        };
        std::thread::scope(|s| {
            s.spawn(|| server.run(&listener, None).unwrap());
            let _stop = Stop(&shutdown);
            f(&Env {
                addr,
                core: &core,
                sessions: &server.sessions,
            })
        })
    }

    fn token(&self, name: &str, grant: Grant) -> String {
        self.tokens.create(name, grant, None).unwrap()
    }
}

fn cfg() -> Config {
    Config::default()
}
fn cfg_write() -> Config {
    Config {
        allow_write: true,
        ..Config::default()
    }
}

// ---------------- raw HTTP client ----------------

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

fn parse_resp(raw: &[u8]) -> Resp {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap_or("")
        .split(' ')
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Resp {
        status,
        headers,
        body: body.to_string(),
    }
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
) -> Resp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    }
    req.push_str("\r\n");
    req.push_str(body.unwrap_or(""));
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = s.read(&mut chunk) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    parse_resp(&raw)
}

fn bearer(tok: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {tok}"))
}

const META: &str = "io.modelcontextprotocol/protocolVersion";

fn modern_params(mut params: Value) -> Value {
    params["_meta"] = json!({META: "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}});
    params
}

/// Modern (2026-07-28) request with its mirrored headers.
fn modern(addr: SocketAddr, tok: &str, method: &str, params: Value) -> Resp {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string);
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": modern_params(params)});
    let mut h = vec![
        bearer(tok),
        ("Content-Type", "application/json".to_string()),
        ("Accept", "application/json, text/event-stream".to_string()),
        ("MCP-Protocol-Version", "2026-07-28".to_string()),
        ("Mcp-Method", method.to_string()),
    ];
    if let Some(n) = name {
        h.push(("Mcp-Name", n));
    }
    http_req(addr, "POST", "/mcp", &h, Some(&msg.to_string()))
}

fn tool(addr: SocketAddr, tok: &str, name: &str, args: Value) -> Value {
    let r = modern(
        addr,
        tok,
        "tools/call",
        json!({"name": name, "arguments": args}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    r.json()
}

fn result(v: &Value) -> &Value {
    v.get("result").unwrap_or_else(|| panic!("no result: {v}"))
}

fn error_kind(v: &Value) -> String {
    let r = result(v);
    assert_eq!(r["isError"], json!(true), "{v}");
    r["structuredContent"]["error"]["kind"]
        .as_str()
        .unwrap()
        .to_string()
}

fn legacy_post(addr: SocketAddr, tok: &str, sid: Option<&str>, msg: &Value) -> Resp {
    let mut h = vec![
        bearer(tok),
        ("Content-Type", "application/json".to_string()),
    ];
    if let Some(s) = sid {
        h.push(("Mcp-Session-Id", s.to_string()));
    }
    http_req(addr, "POST", "/mcp", &h, Some(&msg.to_string()))
}

fn init_msg() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",
        "capabilities":{},"clientInfo":{"name":"t","version":"1"}}})
}

fn legacy_session(addr: SocketAddr, tok: &str) -> String {
    let r = legacy_post(addr, tok, None, &init_msg());
    assert_eq!(r.status, 200, "{}", r.body);
    r.header("Mcp-Session-Id").expect("session id").to_string()
}

/// Avoid straddling a 15-minute budget window boundary mid-test.
fn steady_window() {
    let left = 900 - strava_cli::oauth::now() % 900;
    if left < 8 {
        std::thread::sleep(Duration::from_secs(left + 1));
    }
}

// ---------------- stdio ----------------

fn stdio(rig: &Rig, extra: &[&str], lines: &[Value]) -> (Output, Vec<Value>) {
    let input = lines
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let mut args = vec!["--profile", "p", "mcp", "serve"];
    args.extend_from_slice(extra);
    let o = rig.m.run_with(&rig.mock.origin, &args, &input, None, &[]);
    // stdout carries JSON-RPC and nothing else
    let msgs: Vec<Value> = o
        .out()
        .lines()
        .map(|l| {
            let v: Value =
                serde_json::from_str(l).unwrap_or_else(|e| panic!("stdout line {l}: {e}"));
            assert_eq!(v["jsonrpc"], "2.0", "{l}");
            v
        })
        .collect();
    (o, msgs)
}

fn req(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn call(id: u64, name: &str, args: Value) -> Value {
    req(id, "tools/call", json!({"name": name, "arguments": args}))
}

#[test]
fn stdio_legacy_handshake_lists_all_operations() {
    let r = rig();
    let (o, msgs) = stdio(
        &r,
        &["--allow-write"],
        &[
            req(
                1,
                "initialize",
                json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
            ),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            req(2, "tools/list", json!({})),
            req(3, "ping", json!({})),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    // the notification produced no output
    assert_eq!(msgs.len(), 3);
    assert_eq!(result(&msgs[0])["protocolVersion"], "2025-11-25");
    assert!(result(&msgs[0])["capabilities"]["tools"].is_object());
    let tools = result(&msgs[1])["tools"].as_array().unwrap();
    let reg = strava_cli::registry::load();
    assert_eq!(reg.operations.len(), 31);
    assert_eq!(tools.len(), 32, "31 operations + server_info");
    for op in &reg.operations {
        let t = tools
            .iter()
            .find(|t| t["name"] == op.id.as_str())
            .unwrap_or_else(|| panic!("{}", op.id));
        assert_eq!(t["inputSchema"]["type"], "object");
        assert!(t["description"].as_str().unwrap().contains(&op.path));
        let a = &t["annotations"];
        assert_eq!(a["readOnlyHint"], json!(op.method == "GET"), "{}", op.id);
        assert_eq!(
            a["idempotentHint"],
            json!(matches!(op.method.as_str(), "GET" | "PUT" | "DELETE"))
        );
        for (_, p) in op.params() {
            assert!(
                t["inputSchema"]["properties"][&p.name].is_object(),
                "{} {}",
                op.id,
                p.name
            );
            assert_eq!(
                t["inputSchema"]["required"]
                    .as_array()
                    .is_some_and(|r| r.contains(&json!(p.name))),
                p.required
            );
        }
    }
    assert!(tools.iter().any(|t| t["name"] == "server_info"));
    assert_eq!(result(&msgs[2]), &json!({}));
}

#[test]
fn stdio_is_read_only_by_default() {
    let r = rig();
    let (_, msgs) = stdio(
        &r,
        &[],
        &[
            req(1, "initialize", json!({"protocolVersion":"2025-06-18"})),
            req(2, "tools/list", json!({})),
            call(
                3,
                "createActivity",
                json!({"name":"x","sport_type":"Run","start_date_local":"2024-01-01T00:00:00Z","elapsed_time":60}),
            ),
        ],
    );
    let tools = result(&msgs[1])["tools"].as_array().unwrap();
    let reads = strava_cli::registry::load()
        .operations
        .iter()
        .filter(|o| o.method == "GET")
        .count();
    assert_eq!(tools.len(), reads + 1);
    assert!(tools
        .iter()
        .all(|t| t["annotations"]["readOnlyHint"] == json!(true)));
    assert_eq!(error_kind(&msgs[2]), "forbidden");
    assert!(
        r.mock.requests().iter().all(|q| q.method != "POST"),
        "write must never reach Strava"
    );
}

#[test]
fn stdio_modern_is_stateless_and_discoverable() {
    let r = rig();
    let (_, msgs) = stdio(
        &r,
        &[],
        &[
            req(1, "server/discover", modern_params(json!({}))),
            req(
                2,
                "tools/call",
                modern_params(json!({"name":"getLoggedInAthlete","arguments":{}})),
            ),
            req(3, "tools/list", json!({"_meta": {META: "1900-01-01"}})),
            req(4, "no/such", modern_params(json!({}))),
        ],
    );
    let d = result(&msgs[0]);
    assert_eq!(d["supportedVersions"][0], "2026-07-28");
    assert_eq!(d["resultType"], "complete");
    let c = result(&msgs[1]);
    assert_eq!(c["isError"], json!(false));
    assert_eq!(c["resultType"], "complete");
    assert_eq!(c["structuredContent"]["firstname"], "Ada");
    let text: Value = serde_json::from_str(c["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text["id"], 42);
    assert_eq!(c["_meta"]["strava"]["http_status"], 200);
    assert_eq!(msgs[2]["error"]["code"], -32022);
    assert!(msgs[2]["error"]["data"]["supported"].is_array());
    assert_eq!(msgs[3]["error"]["code"], -32601);
}

#[test]
fn stdio_rejects_requests_without_session_or_meta() {
    let r = rig();
    let (_, msgs) = stdio(&r, &[], &[req(1, "tools/list", json!({}))]);
    assert_eq!(msgs[0]["error"]["code"], -32600);
    assert!(msgs[0]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("2026-07-28"));
}

#[test]
fn stdio_tool_calls_forward_only_the_server_credentials() {
    let r = rig();
    let (o, msgs) = stdio(
        &r,
        &[],
        &[
            req(1, "initialize", json!({})),
            call(
                2,
                "getLoggedInAthleteActivities",
                json!({"page": 2, "per_page": 5}),
            ),
            call(
                3,
                "getActivityById",
                json!({"id": 123, "include_all_efforts": true}),
            ),
        ],
    );
    assert_eq!(
        result(&msgs[1])["structuredContent"]["result"][0]["id"],
        1,
        "arrays are wrapped"
    );
    assert_eq!(result(&msgs[2])["structuredContent"]["id"], 123);
    let reqs = r.mock.requests();
    let q = reqs
        .iter()
        .find(|q| path_of(q) == "/api/v3/athlete/activities")
        .unwrap();
    assert!(
        q.target.contains("page=2") && q.target.contains("per_page=5"),
        "{}",
        q.target
    );
    assert_eq!(q.header("authorization"), Some("Bearer ACCESS-0"));
    let err = o.err();
    assert!(!err.contains("ACCESS-0") && !err.contains("REFRESH-0") && !err.contains(SECRET));
}

#[test]
fn stdio_argument_errors_are_tool_errors() {
    let r = rig();
    let (_, msgs) = stdio(
        &r,
        &[],
        &[
            req(1, "initialize", json!({})),
            call(2, "getActivityById", json!({})),
            call(3, "getActivityById", json!({"id": "abc"})),
            call(4, "getActivityById", json!({"id": 1, "bogus": 1})),
            call(5, "getActivityById", json!({"id": ".."})),
            call(6, "nope", json!({})),
            req(7, "tools/call", json!({"arguments": {}})),
            req(8, "tools/call", json!({"name": "ping", "arguments": 5})),
            call(9, "getActivityById", json!({"id": [1, {"a": 1}]})),
        ],
    );
    for i in [1, 2, 3, 4, 8] {
        assert_eq!(error_kind(&msgs[i]), "usage", "{}", msgs[i]);
    }
    assert_eq!(msgs[5]["error"]["code"], -32602);
    assert_eq!(msgs[6]["error"]["code"], -32602);
    assert_eq!(msgs[7]["error"]["code"], -32602);
    assert!(r
        .mock
        .requests()
        .iter()
        .all(|q| !q.target.contains("/activities/")));
}

#[test]
fn stdio_survives_garbage_and_oversized_lines() {
    let r = rig();
    let input = "not json\n[1,2]\n\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n".to_string()
        + &"x".repeat(2000)
        + "\n"
        + &req(2, "ping", modern_params(json!({}))).to_string()
        + "\n";
    let o = r.m.run_with(
        &r.mock.origin,
        &["--profile", "p", "mcp", "serve", "--max-body-bytes", "1000"],
        &input,
        None,
        &[],
    );
    let msgs: Vec<Value> = o
        .out()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(msgs[0]["error"]["code"], -32700);
    assert_eq!(msgs[1]["error"]["code"], -32600);
    assert_eq!(msgs[2]["error"]["message"], "message too large");
    assert_eq!(msgs[3]["id"], 2);
    assert_eq!(msgs.len(), 4);
}

#[test]
fn stdio_maps_every_error_kind() {
    let r = rig();
    let (_, msgs) = stdio(
        &r,
        &[],
        &[
            req(1, "initialize", json!({})),
            call(2, "getActivityById", json!({"id": 403})),
            call(3, "getActivityById", json!({"id": 404})),
            call(4, "getActivityById", json!({"id": 500})),
            call(5, "getActivityById", json!({"id": 401})),
            call(6, "getActivityById", json!({"id": 429})),
        ],
    );
    let kinds: Vec<String> = msgs[1..].iter().map(error_kind).collect();
    assert_eq!(
        kinds,
        ["scope", "not_found", "server", "auth", "rate_limit"]
    );
    let e = |i: usize| result(&msgs[i])["structuredContent"]["error"].clone();
    assert_eq!(e(1)["retryable"], false);
    assert_eq!(e(3)["retryable"], true);
    assert_eq!(e(3)["http_status"], 500);
    assert_eq!(e(5)["retryable"], true);
    assert!(e(5)["retry_after_seconds"].as_u64().unwrap() <= 900);
    let text = format!("{msgs:?}");
    assert!(!text.contains("ACCESS-0") && !text.contains("ACCESS-R") && !text.contains("REFRESH"));
}

#[test]
fn stdio_transport_error_is_typed_and_retryable() {
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    };
    let m = Machine::new();
    seed(&m, &dead, "p", "ACCESS-0", "REFRESH-0", 3600, &["read"]);
    let input = [
        req(1, "initialize", json!({})),
        call(2, "getLoggedInAthlete", json!({})),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    let o = m.run_with(
        &dead,
        &["--profile", "p", "mcp", "serve"],
        &input,
        None,
        &[],
    );
    let v: Value = serde_json::from_str(o.out().lines().nth(1).unwrap()).unwrap();
    assert_eq!(error_kind(&v), "transport");
    assert_eq!(result(&v)["structuredContent"]["error"]["retryable"], true);
}

#[test]
fn stdio_not_logged_in_fails_fast() {
    let r = rig();
    let o =
        r.m.run(&r.mock.origin, &["--profile", "ghost", "mcp", "serve"]);
    assert_ne!(o.code, 0);
    assert!(o.out().is_empty(), "stdout stays protocol-only");
    assert!(o.err().contains("ghost"));
}

#[test]
fn stdio_server_info_has_scopes_and_no_secrets() {
    let r = rig();
    let (o, msgs) = stdio(
        &r,
        &[],
        &[
            req(1, "initialize", json!({})),
            call(2, "server_info", json!({})),
        ],
    );
    let s = &result(&msgs[1])["structuredContent"];
    assert_eq!(s["profile"], "p");
    assert_eq!(s["granted_scopes"], json!(["read", "activity:read_all"]));
    assert_eq!(s["server"]["read_only"], true);
    assert_eq!(s["budget"]["15min"]["limit"], 100);
    let all = format!("{}{}", o.out(), o.err());
    assert!(!all.contains("ACCESS-0") && !all.contains("REFRESH-0") && !all.contains(SECRET));
}

#[test]
fn stdio_writes_work_with_allow_write_and_upload_takes_inline_base64() {
    let r = rig();
    let (_, msgs) = stdio(
        &r,
        &["--allow-write"],
        &[
            req(1, "initialize", json!({})),
            call(
                2,
                "createActivity",
                json!({"name":"Run","sport_type":"Run","start_date_local":"2024-01-01T00:00:00Z","elapsed_time":60}),
            ),
            call(
                3,
                "createUpload",
                json!({"file":"R1BYREFUQQ==","data_type":"gpx","name":"x"}),
            ),
            call(4, "createUpload", json!({"file":"!!!"})),
            call(5, "getRouteAsGPX", json!({"id": 7})),
            call(6, "getRouteAsGPX", json!({"id": 8})),
        ],
    );
    assert_eq!(result(&msgs[1])["structuredContent"]["id"], 99);
    assert_eq!(result(&msgs[2])["structuredContent"]["status"], "queued");
    assert_eq!(error_kind(&msgs[3]), "usage");
    assert_eq!(result(&msgs[4])["content"][0]["text"], "<gpx/>");
    assert_eq!(error_kind(&msgs[5]), "unsupported");
    let reqs = r.mock.requests();
    let post = reqs
        .iter()
        .find(|q| q.method == "POST" && path_of(q) == "/api/v3/activities")
        .unwrap();
    assert!(String::from_utf8_lossy(&post.body).contains("sport_type=Run"));
    let up = reqs
        .iter()
        .find(|q| path_of(q) == "/api/v3/uploads")
        .unwrap();
    let body = String::from_utf8_lossy(&up.body);
    assert!(up
        .header("content-type")
        .unwrap()
        .starts_with("multipart/form-data"));
    assert!(
        body.contains("GPXDATA") && body.contains("data_type"),
        "{body}"
    );
}

#[test]
fn stdio_refuses_flag_combinations() {
    let r = rig();
    for args in [
        vec!["mcp", "serve", "--read-only", "--allow-write"],
        vec!["mcp", "serve", "--tls-cert", "a"],
        vec!["mcp", "serve", "--listen", "nonsense"],
        vec![
            "mcp",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--max-clients",
            "0",
        ],
    ] {
        let mut a = vec!["--profile", "p"];
        a.extend(args);
        assert_eq!(r.m.run(&r.mock.origin, &a).code, 2, "{a:?}");
    }
}

#[test]
fn robot_mode_serves_from_env_credentials() {
    let mock = Mock::start(strava);
    let dir = std::env::temp_dir().join(format!("strava-mcp-robot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let state = json!({"tokens": {"access_token":"ACCESS-0","refresh_token":"REFRESH-0",
        "expires_at": strava_cli::oauth::now() + 3600, "athlete_id": 42, "scope": ["read"],
        "client_id": "12345", "origin": mock.origin}});
    let f = dir.join("state").join("bot.json");
    std::fs::write(&f, state.to_string()).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    let env: std::collections::HashMap<String, String> = [
        ("STRAVA_CONFIG_DIR", dir.join("cfg").display().to_string()),
        ("STRAVA_CLIENT_ID_BOT", "12345".into()),
        ("STRAVA_CLIENT_SECRET_BOT", SECRET.into()),
        ("STRAVA_BASE_URL_BOT", mock.origin.clone()),
        (
            "STRAVA_STATE_DIR_BOT",
            dir.join("state").display().to_string(),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let input = [
        req(1, "initialize", json!({})),
        call(2, "getLoggedInAthlete", json!({})),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let store = strava_cli::credstore::MemStore::default();
    let mut stdin = input.as_bytes();
    let code = {
        let mut ctx = strava_cli::cli::Ctx {
            env,
            store: &store,
            interactive: false,
            browser: None,
            stdin: &mut stdin,
            out: &mut out,
            err: &mut err,
        };
        strava_cli::cli::run(
            ["strava", "--robot-mode", "--profile", "bot", "mcp", "serve"]
                .map(Into::into)
                .to_vec(),
            &mut ctx,
        )
    };
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert!(store.is_empty(), "robot mode never touches the keyring");
    let line = String::from_utf8(out).unwrap();
    let v: Value = serde_json::from_str(line.lines().nth(1).unwrap()).unwrap();
    assert_eq!(result(&v)["structuredContent"]["firstname"], "Ada");
    // robot-mode failures are one JSON line on stderr, stdout untouched
    let mut env2 = std::collections::HashMap::new();
    env2.insert(
        "STRAVA_CONFIG_DIR".to_string(),
        dir.join("cfg").display().to_string(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut ctx = strava_cli::cli::Ctx {
            env: env2,
            store: &store,
            interactive: false,
            browser: None,
            stdin: &mut std::io::empty(),
            out: &mut out,
            err: &mut err,
        };
        strava_cli::cli::run(
            ["strava", "--robot-mode", "--profile", "bot", "mcp", "serve"]
                .map(Into::into)
                .to_vec(),
            &mut ctx,
        )
    };
    assert_ne!(code, 0);
    assert!(out.is_empty());
    let e: Value = serde_json::from_slice(&err).unwrap();
    assert_eq!(e["ok"], false);
    assert!(!String::from_utf8_lossy(&err).contains(SECRET));
}

// ---------------- HTTP: authentication ----------------

#[test]
fn http_requires_a_valid_token_on_every_request() {
    let r = rig();
    let good = r.token("alice", Grant::Read);
    r.serve(
        cfg(),
        |_| {},
        |e| {
            let msg =
                json!({"jsonrpc":"2.0","id":1,"method":"ping","params":modern_params(json!({}))})
                    .to_string();
            let hdr = |extra: Option<(&'static str, String)>| {
                let mut h = vec![
                    ("MCP-Protocol-Version", "2026-07-28".to_string()),
                    ("Mcp-Method", "ping".to_string()),
                ];
                h.extend(extra);
                http_req(e.addr, "POST", "/mcp", &h, Some(&msg))
            };
            let none = hdr(None);
            assert_eq!(none.status, 401);
            assert!(none
                .header("www-authenticate")
                .unwrap()
                .starts_with("Bearer"));
            assert_eq!(hdr(Some(bearer("wrong"))).status, 401);
            assert_eq!(hdr(Some(("Authorization", "Basic abc".into()))).status, 401);
            assert_eq!(
                hdr(Some(("Authorization", format!("Bearer {}x", good)))).status,
                401
            );
            // tokens in the query string are never accepted
            let q = http_req(
                e.addr,
                "POST",
                &format!("/mcp?access_token={good}&token={good}"),
                &[
                    ("MCP-Protocol-Version", "2026-07-28".into()),
                    ("Mcp-Method", "ping".into()),
                ],
                Some(&msg),
            );
            assert_eq!(q.status, 401);
            assert_eq!(hdr(Some(bearer(&good))).status, 200);
            // lower-case scheme is fine
            assert_eq!(
                hdr(Some(("authorization", format!("bearer {good}")))).status,
                200
            );
            let log = e.core.audit.lines().join("\n");
            assert!(log.contains("auth_failed") && !log.contains(&good));
        },
    );
}

#[test]
fn http_expired_and_revoked_tokens_are_rejected() {
    let r = rig();
    let expiring = r.tokens.create("soon", Grant::Read, Some(3600)).unwrap();
    let revoked = r.token("gone", Grant::Read);
    let kept = r.token("kept", Grant::Read);
    r.serve(
        cfg(),
        |_| {},
        |e| {
            let ping = |t: &str| modern(e.addr, t, "ping", json!({})).status;
            assert_eq!(ping(&expiring), 200);
            assert_eq!(ping(&revoked), 200);
            // age one token in the file, revoke another: both take effect without a restart
            let path = r.tokens.path().to_path_buf();
            let mut v: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            for t in v["tokens"].as_array_mut().unwrap() {
                if t["name"] == "soon" {
                    t["expires_at"] = json!(strava_cli::oauth::now() - 5);
                }
            }
            std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
            assert_eq!(ping(&expiring), 401);
            assert!(r.tokens.revoke("gone").unwrap());
            assert_eq!(ping(&revoked), 401);
            assert_eq!(ping(&kept), 200);
        },
    );
}

#[test]
fn token_file_never_holds_plaintext_and_is_private() {
    let r = rig();
    let t = r.token("alice", Grant::Read);
    let path = r.tokens.path();
    let text = std::fs::read_to_string(path).unwrap();
    assert!(!text.contains(&t));
    assert!(text.contains(&strava_cli::mcp::tokens::hash_token(&t)));
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // a loosened file is refused rather than trusted
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(r.tokens.list().unwrap_err().contains("chmod 600"));
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // duplicate names and bad names
    assert!(r.tokens.create("alice", Grant::Read, None).is_err());
    assert!(r.tokens.create("bad name", Grant::Read, None).is_err());
    assert!(
        !t.contains(['+', '/', '=']) && t.len() == 43,
        "256-bit base64url: {}",
        t.len()
    );
}

#[test]
fn http_token_scope_limits_tools_and_cannot_exceed_the_server() {
    let r = rig();
    let reader = r.token("reader", Grant::Read);
    let writer = r.token("writer", Grant::All);
    let one = r.token("one", Grant::Ops(vec!["getLoggedInAthlete".into()]));
    let write_args = json!({"name":"x","sport_type":"Run","start_date_local":"2024-01-01T00:00:00Z","elapsed_time":1});
    // server read-only: even the all-powerful token cannot write
    r.serve(
        cfg(),
        |_| {},
        |e| {
            let list = modern(e.addr, &writer, "tools/list", json!({})).json();
            assert!(result(&list)["tools"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t["annotations"]["readOnlyHint"] == true));
            assert_eq!(
                error_kind(&tool(e.addr, &writer, "createActivity", write_args.clone())),
                "forbidden"
            );
        },
    );
    // server allows writes: only tokens that grant them may
    r.serve(
        cfg_write(),
        |_| {},
        |e| {
            let n = |t: &str| {
                result(&modern(e.addr, t, "tools/list", json!({})).json())["tools"]
                    .as_array()
                    .unwrap()
                    .len()
            };
            assert_eq!((n(&writer), n(&one)), (32, 2));
            assert!(n(&reader) < 32);
            assert_eq!(
                error_kind(&tool(e.addr, &reader, "createActivity", write_args.clone())),
                "forbidden"
            );
            assert_eq!(
                error_kind(&tool(e.addr, &one, "getActivityById", json!({"id": 1}))),
                "forbidden"
            );
            assert_eq!(
                result(&tool(e.addr, &one, "getLoggedInAthlete", json!({})))["isError"],
                false
            );
            assert_eq!(
                result(&tool(e.addr, &writer, "createActivity", write_args.clone()))["isError"],
                false
            );
            // server_info is always available and says who is asking
            assert_eq!(
                result(&tool(e.addr, &one, "server_info", json!({})))["structuredContent"]
                    ["client"],
                "one"
            );
        },
    );
}

#[test]
fn http_rejects_foreign_origin_and_host() {
    let r = rig();
    let t = r.token("alice", Grant::Read);
    r.serve(cfg(), |h| h.allow_origins.push("https://app.example".into()), |e| {
        let go = |extra: Vec<(&str, String)>| {
            let mut h = vec![bearer(&t), ("MCP-Protocol-Version", "2026-07-28".to_string()), ("Mcp-Method", "ping".to_string())];
            h.extend(extra);
            let msg = json!({"jsonrpc":"2.0","id":1,"method":"ping","params":modern_params(json!({}))});
            http_req(e.addr, "POST", "/mcp", &h, Some(&msg.to_string()))
        };
        assert_eq!(go(vec![]).status, 200, "no Origin = non-browser client");
        assert_eq!(go(vec![("Origin", "https://evil.example".into())]).status, 403);
        assert_eq!(go(vec![("Origin", "null".into())]).status, 403);
        assert_eq!(go(vec![("Origin", format!("http://{}", e.addr))]).status, 403);
        assert_eq!(go(vec![("Origin", "https://app.example".into())]).status, 200);
        assert_eq!(go(vec![("Origin", "https://APP.example/".into())]).status, 200);
        assert_eq!(go(vec![("Host", "evil.example".into())]).status, 403);
        assert_eq!(go(vec![("Host", "evil.example:80".into())]).status, 403);
        assert_eq!(go(vec![("Host", "localhost:9".into())]).status, 200);
        assert_eq!(go(vec![("Host", "[::1]:9".into())]).status, 200);
        // rejected before authentication, even without a token
        let h = http_req(e.addr, "GET", "/healthz", &[("Host", "evil.example".into())], None);
        assert_eq!(h.status, 403);
    });
}

#[test]
fn http_framing_limits() {
    let r = rig();
    let t = r.token("alice", Grant::Read);
    let c = Config {
        max_body: 200,
        ..cfg()
    };
    r.serve(
        c,
        |_| {},
        |e| {
            let big = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"ping","pad":"{}"}}"#,
                "a".repeat(400)
            );
            assert_eq!(
                http_req(e.addr, "POST", "/mcp", &[bearer(&t)], Some(&big)).status,
                413
            );
            // an anonymous caller is turned away before the body is read
            assert_eq!(
                http_req(e.addr, "POST", "/mcp", &[], Some(&big)).status,
                401
            );
            let chunked = http_req(
                e.addr,
                "POST",
                "/mcp",
                &[bearer(&t), ("Transfer-Encoding", "chunked".into())],
                Some("0\r\n\r\n"),
            );
            assert_eq!(chunked.status, 411);
            assert_eq!(
                http_req(
                    e.addr,
                    "POST",
                    "/mcp",
                    &[bearer(&t), ("Content-Length", "x".into())],
                    Some("{}")
                )
                .status,
                400
            );
            assert_eq!(
                http_req(e.addr, "POST", "/mcp", &[bearer(&t)], Some("{not json")).status,
                400
            );
            assert_eq!(
                http_req(e.addr, "POST", "/mcp", &[bearer(&t)], Some("[1]")).status,
                400
            );
            let dup = http_req(
                e.addr,
                "POST",
                "/mcp",
                &[bearer(&t), bearer(&t)],
                Some("{}"),
            );
            assert_eq!(dup.status, 400);
            assert_eq!(
                http_req(e.addr, "GET", "/mcp", &[bearer(&t)], None).status,
                405
            );
            assert_eq!(
                http_req(e.addr, "PUT", "/mcp", &[bearer(&t)], None).status,
                405
            );
            assert_eq!(
                http_req(e.addr, "GET", "/elsewhere", &[bearer(&t)], None).status,
                404
            );
            let h = http_req(e.addr, "GET", "/healthz", &[], None);
            assert_eq!((h.status, h.json()["status"].clone()), (200, json!("ok")));
            // oversized header block
            let long = "a".repeat(20_000);
            assert_eq!(
                http_req(e.addr, "GET", "/healthz", &[("X-Junk", long)], None).status,
                400
            );
            // garbage that is not HTTP at all
            let mut s = TcpStream::connect(e.addr).unwrap();
            s.write_all(b"\x16\x03\x01 not http\r\n\r\n").unwrap();
            let mut sink = Vec::new();
            let _ = s.read_to_end(&mut sink);
            assert!(String::from_utf8_lossy(&sink).contains("400"));
        },
    );
}

// ---------------- HTTP: protocol ----------------

#[test]
fn http_modern_requests_validate_mirrored_headers() {
    let r = rig();
    let t = r.token("alice", Grant::Read);
    r.serve(cfg(), |_| {}, |e| {
        let list = modern(e.addr, &t, "tools/list", json!({}));
        assert_eq!(list.status, 200);
        assert_eq!(result(&list.json())["cacheScope"], "private");
        let disc = modern(e.addr, &t, "server/discover", json!({}));
        assert_eq!(result(&disc.json())["supportedVersions"][0], "2026-07-28");
        assert!(disc.header("mcp-session-id").is_none(), "modern era has no sessions");
        let msg = json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
            "params": modern_params(json!({"name":"getLoggedInAthlete","arguments":{}}))}).to_string();
        let go = |h: Vec<(&str, String)>| {
            let mut hh = vec![bearer(&t)];
            hh.extend(h);
            http_req(e.addr, "POST", "/mcp", &hh, Some(&msg))
        };
        let full = || vec![("MCP-Protocol-Version", "2026-07-28".to_string()), ("Mcp-Method", "tools/call".to_string()), ("Mcp-Name", "getLoggedInAthlete".to_string())];
        assert_eq!(go(full()).status, 200);
        let bad_name = go(vec![("MCP-Protocol-Version", "2026-07-28".into()), ("Mcp-Method", "tools/call".into()), ("Mcp-Name", "other".into())]);
        assert_eq!((bad_name.status, bad_name.json()["error"]["code"].clone()), (400, json!(-32020)));
        assert_eq!(go(vec![("MCP-Protocol-Version", "2026-07-28".into()), ("Mcp-Method", "ping".into()), ("Mcp-Name", "getLoggedInAthlete".into())]).status, 400);
        assert_eq!(go(vec![("Mcp-Method", "tools/call".into()), ("Mcp-Name", "getLoggedInAthlete".into())]).status, 400);
        // body says 2026-07-28 but the header names an older one
        assert_eq!(go(vec![("MCP-Protocol-Version", "2025-06-18".into()), ("Mcp-Method", "tools/call".into()), ("Mcp-Name", "getLoggedInAthlete".into())]).status, 400);
        // unknown version in the body
        let old = json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{META:"1900-01-01"}}});
        let u = http_req(e.addr, "POST", "/mcp", &[bearer(&t), ("MCP-Protocol-Version", "1900-01-01".into())], Some(&old.to_string()));
        assert_eq!((u.status, u.json()["error"]["code"].clone()), (400, json!(-32022)));
        assert_eq!(u.json()["error"]["data"]["requested"], "1900-01-01");
        // unknown method => 404 with a JSON-RPC body
        let nm = modern(e.addr, &t, "resources/list", json!({}));
        assert_eq!((nm.status, nm.json()["error"]["code"].clone()), (404, json!(-32601)));
        // a stray session header is ignored in the modern era
        let mut h = vec![bearer(&t), ("Mcp-Session-Id", "bogus".to_string())];
        h.extend(full());
        assert_eq!(http_req(e.addr, "POST", "/mcp", &h, Some(&msg)).status, 200);
    });
}

#[test]
fn http_legacy_session_flow_binds_sessions_to_the_token() {
    let r = rig();
    let a = r.token("alice", Grant::Read);
    let b = r.token("bob", Grant::Read);
    r.serve(
        cfg(),
        |_| {},
        |e| {
            // no session and no _meta: refused with guidance
            let early = legacy_post(e.addr, &a, None, &req(1, "tools/list", json!({})));
            assert_eq!(early.status, 400);
            let sid = legacy_session(e.addr, &a);
            let note = legacy_post(
                e.addr,
                &a,
                Some(&sid),
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            );
            assert_eq!((note.status, note.body.as_str()), (202, ""));
            let list = legacy_post(e.addr, &a, Some(&sid), &req(2, "tools/list", json!({})));
            assert_eq!(list.status, 200);
            assert!(result(&list.json())["tools"].as_array().unwrap().len() > 5);
            assert!(
                result(&list.json()).get("resultType").is_none(),
                "legacy results stay legacy"
            );
            // bob cannot use alice's session, nor close it
            let steal = legacy_post(e.addr, &b, Some(&sid), &req(3, "tools/list", json!({})));
            assert_eq!(steal.status, 404);
            let del = http_req(
                e.addr,
                "DELETE",
                "/mcp",
                &[bearer(&b), ("Mcp-Session-Id", sid.clone())],
                None,
            );
            assert_eq!(del.status, 404);
            // an unknown id is the same 404
            assert_eq!(
                legacy_post(e.addr, &a, Some("nope"), &req(4, "ping", json!({}))).status,
                404
            );
            // legacy protocol header must be one we know
            let h = http_req(
                e.addr,
                "POST",
                "/mcp",
                &[
                    bearer(&a),
                    ("Mcp-Session-Id", sid.clone()),
                    ("MCP-Protocol-Version", "1999-01-01".into()),
                ],
                Some(&req(5, "ping", json!({})).to_string()),
            );
            assert_eq!(h.status, 400);
            // alice ends her session; it is gone
            assert_eq!(
                http_req(
                    e.addr,
                    "DELETE",
                    "/mcp",
                    &[bearer(&a), ("Mcp-Session-Id", sid.clone())],
                    None
                )
                .status,
                200
            );
            assert_eq!(
                legacy_post(e.addr, &a, Some(&sid), &req(6, "ping", json!({}))).status,
                404
            );
            assert_eq!(
                http_req(e.addr, "DELETE", "/mcp", &[bearer(&a)], None).status,
                405
            );
            // a re-created token with the same name does not inherit sessions
            let sid2 = legacy_session(e.addr, &a);
            assert!(r.tokens.revoke("alice").unwrap());
            let a2 = r.token("alice", Grant::Read);
            assert_eq!(
                legacy_post(e.addr, &a2, Some(&sid2), &req(7, "ping", json!({}))).status,
                404
            );
            assert!(!e.sessions.is_empty());
        },
    );
}

#[test]
fn http_session_cap_and_idle_timeout() {
    let r = rig();
    let a = r.token("alice", Grant::Read);
    let b = r.token("bob", Grant::Read);
    let c = Config {
        max_clients: 2,
        session_idle: Duration::from_millis(400),
        ..cfg()
    };
    r.serve(
        c,
        |_| {},
        |e| {
            let _a1 = legacy_session(e.addr, &a);
            let _a2 = legacy_session(e.addr, &a);
            // at the cap a client replaces its own oldest session ...
            let a3 = legacy_session(e.addr, &a);
            assert!(e.sessions.len() <= 2);
            // ... but a third client is refused
            let r3 = legacy_post(e.addr, &b, None, &init_msg());
            assert_eq!(r3.status, 503);
            std::thread::sleep(Duration::from_millis(600));
            assert_eq!(
                legacy_post(e.addr, &a, Some(&a3), &req(1, "ping", json!({}))).status,
                404,
                "idle sessions expire"
            );
            assert_eq!(legacy_post(e.addr, &b, None, &init_msg()).status, 200);
        },
    );
}

// ---------------- HTTP: Strava protection ----------------

#[test]
fn http_cache_serves_identical_gets_and_clears_on_write() {
    let r = rig();
    let t = r.token("alice", Grant::All);
    r.serve(cfg_write(), |_| {}, |e| {
        let hits = || r.mock.requests().iter().filter(|q| path_of(q) == "/api/v3/athlete").count();
        let first = tool(e.addr, &t, "getLoggedInAthlete", json!({}));
        let second = tool(e.addr, &t, "getLoggedInAthlete", json!({}));
        assert_eq!(result(&first)["_meta"]["strava"]["cached"], false);
        assert_eq!(result(&second)["_meta"]["strava"]["cached"], true);
        assert_eq!(hits(), 1);
        tool(e.addr, &t, "createActivity", json!({"name":"x","sport_type":"Run","start_date_local":"2024-01-01T00:00:00Z","elapsed_time":1}));
        tool(e.addr, &t, "getLoggedInAthlete", json!({}));
        assert_eq!(hits(), 2, "a write invalidates the cache");
        // different query => different entry
        tool(e.addr, &t, "getLoggedInAthleteActivities", json!({"page": 1}));
        tool(e.addr, &t, "getLoggedInAthleteActivities", json!({"page": 2}));
        let pages = r.mock.requests().iter().filter(|q| path_of(q) == "/api/v3/athlete/activities").count();
        assert_eq!(pages, 2);
    });
    // ttl 0 disables caching
    let r = rig();
    let t = r.token("alice", Grant::Read);
    r.serve(
        Config {
            cache_ttl: Duration::ZERO,
            ..cfg()
        },
        |_| {},
        |e| {
            tool(e.addr, &t, "getLoggedInAthlete", json!({}));
            tool(e.addr, &t, "getLoggedInAthlete", json!({}));
            assert_eq!(
                r.mock
                    .requests()
                    .iter()
                    .filter(|q| path_of(q) == "/api/v3/athlete")
                    .count(),
                2
            );
        },
    );
}

#[test]
fn http_single_flight_coalesces_identical_in_flight_gets() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    let r = rig_with(
        move |q| {
            if path_of(q) == "/api/v3/athlete" {
                h2.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(400));
            }
            strava(q)
        },
        3600,
    );
    let t1 = r.token("alice", Grant::Read);
    let t2 = r.token("bob", Grant::Read);
    r.serve(
        Config {
            cache_ttl: Duration::ZERO,
            ..cfg()
        },
        |_| {},
        |e| {
            let results: Vec<Value> = std::thread::scope(|s| {
                let hs: Vec<_> = (0..6)
                    .map(|i| {
                        let t = if i % 2 == 0 { &t1 } else { &t2 };
                        s.spawn(move || tool(e.addr, t, "getLoggedInAthlete", json!({})))
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert!(results
                .iter()
                .all(|v| result(v)["structuredContent"]["firstname"] == "Ada"));
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "one upstream request for six callers"
            );
            let log = e.core.audit.lines().join("\n");
            assert!(log.contains("coalesced") && log.contains("\"miss\""));
        },
    );
}

#[test]
fn http_concurrent_clients_with_expired_token_refresh_exactly_once() {
    let state = Arc::new(Mutex::new((
        "REFRESH-0".to_string(),
        "ACCESS-0".to_string(),
        0usize,
    )));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let (s2, r2) = (state.clone(), refreshes.clone());
    let r = rig_with(
        move |q| {
            let mut s = s2.lock().unwrap();
            if q.target == "/oauth/token" {
                let f = form(&q.body);
                let get = |k: &str| {
                    f.iter()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                if get("refresh_token") != s.0 || get("client_secret") != SECRET {
                    return Reply::status(400, r#"{"message":"Bad Request"}"#);
                }
                std::thread::sleep(Duration::from_millis(200));
                r2.fetch_add(1, Ordering::SeqCst);
                s.2 += 1;
                s.0 = format!("REFRESH-{}", s.2);
                s.1 = format!("ACCESS-{}", s.2);
                let at = strava_cli::oauth::now() + 21600;
                return Reply::json(&format!(
                    r#"{{"token_type":"Bearer","access_token":"{}","refresh_token":"{}","expires_at":{at},"expires_in":21600}}"#,
                    s.1, s.0
                ));
            }
            if q.header("authorization") == Some(&format!("Bearer {}", s.1)) {
                Reply::json(&format!(r#"{{"path":"{}"}}"#, path_of(q)))
            } else {
                Reply::status(401, r#"{"message":"Authorization Error"}"#)
            }
        },
        30, // inside the refresh skew: every first caller sees an "expired" token
    );
    let t1 = r.token("alice", Grant::Read);
    let t2 = r.token("bob", Grant::Read);
    r.serve(
        cfg(),
        |_| {},
        |e| {
            std::thread::scope(|s| {
                let hs: Vec<_> = (0..8u32)
                    .map(|i| {
                        let t = if i % 2 == 0 { &t1 } else { &t2 };
                        s.spawn(move || tool(e.addr, t, "getActivityById", json!({"id": 1000 + i})))
                    })
                    .collect();
                for h in hs {
                    let v = h.join().unwrap();
                    assert_eq!(result(&v)["isError"], false, "{v}");
                }
            });
            assert_eq!(
                refreshes.load(Ordering::SeqCst),
                1,
                "one refresh for eight concurrent callers"
            );
            let blob = stored(&r.m, &r.mock.origin, "p").unwrap();
            assert_eq!(blob.refresh_token, "REFRESH-1");
            let all = e.core.audit.lines().join("\n");
            assert!(!all.contains("ACCESS-") && !all.contains("REFRESH-"));
        },
    );
}

#[test]
fn http_rate_budget_is_shared_fairly() {
    steady_window();
    let r = rig();
    let a = r.token("alice", Grant::Read);
    let b = r.token("bob", Grant::Read);
    let c = Config {
        limit_15min: 4,
        cache_ttl: Duration::ZERO,
        ..cfg()
    };
    r.serve(
        c,
        |_| {},
        |e| {
            let get = |t: &str, id: u32| tool(e.addr, t, "getActivityById", json!({"id": id}));
            // alice is greedy: she gets her fair share (2 of 4) and no more, while bob's is reserved
            assert_eq!(result(&get(&a, 1))["isError"], false);
            assert_eq!(result(&get(&a, 2))["isError"], false);
            let denied = get(&a, 3);
            assert_eq!(error_kind(&denied), "rate_limit");
            let err = &result(&denied)["structuredContent"]["error"];
            assert_eq!(err["retryable"], true);
            assert!(err["retry_after_seconds"].as_u64().unwrap() >= 1);
            assert_eq!(result(&get(&b, 4))["isError"], false);
            assert_eq!(result(&get(&b, 5))["isError"], false);
            assert_eq!(error_kind(&get(&b, 6)), "rate_limit");
            assert_eq!(
                r.mock
                    .requests()
                    .iter()
                    .filter(|q| q.target.contains("/activities/"))
                    .count(),
                4
            );
            let info = tool(e.addr, &a, "server_info", json!({}));
            assert_eq!(
                result(&info)["structuredContent"]["budget"]["15min"]["used"],
                4
            );
        },
    );
    // a lone client may use the whole budget
    steady_window();
    let r = rig();
    let a = r.token("solo", Grant::Read);
    r.serve(
        Config {
            limit_15min: 3,
            cache_ttl: Duration::ZERO,
            ..cfg()
        },
        |_| {},
        |e| {
            for i in 1..=3 {
                assert_eq!(
                    result(&tool(e.addr, &a, "getActivityById", json!({"id": i})))["isError"],
                    false
                );
            }
            assert_eq!(
                error_kind(&tool(e.addr, &a, "getActivityById", json!({"id": 9}))),
                "rate_limit"
            );
        },
    );
}

#[test]
fn http_upstream_429_blocks_further_requests_locally() {
    steady_window();
    let r = rig();
    let a = r.token("alice", Grant::Read);
    r.serve(
        Config {
            cache_ttl: Duration::ZERO,
            ..cfg()
        },
        |_| {},
        |e| {
            let first = tool(e.addr, &a, "getActivityById", json!({"id": 429}));
            assert_eq!(error_kind(&first), "rate_limit");
            assert_eq!(
                result(&first)["structuredContent"]["error"]["http_status"],
                429
            );
            let before = r.mock.requests().len();
            let second = tool(e.addr, &a, "getActivityById", json!({"id": 1}));
            assert_eq!(error_kind(&second), "rate_limit");
            assert_eq!(
                r.mock.requests().len(),
                before,
                "no request reaches Strava while blocked"
            );
            let info = tool(e.addr, &a, "server_info", json!({}));
            assert!(
                result(&info)["structuredContent"]["budget"]["blocked_for_seconds"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
        },
    );
}

#[test]
fn http_audit_log_has_no_secrets_or_arguments() {
    let r = rig();
    let t = r.token("alice", Grant::Read);
    r.serve(
        cfg(),
        |_| {},
        |e| {
            tool(e.addr, &t, "getActivityById", json!({"id": 777}));
            tool(e.addr, &t, "getActivityById", json!({"id": 404}));
            let lines = e.core.audit.lines();
            let calls: Vec<Value> = lines
                .iter()
                .map(|l| serde_json::from_str(l).unwrap())
                .filter(|v: &Value| v["event"] == "tool_call")
                .collect();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0]["client"], "alice");
            assert_eq!(calls[0]["tool"], "getActivityById");
            assert_eq!(calls[0]["status"], "ok");
            assert_eq!(calls[1]["status"], "not_found");
            let all = lines.join("\n");
            assert!(!all.contains(&t) && !all.contains("777") && !all.contains("ACCESS"));
        },
    );
}

// ---------------- token CLI, bind policy, TLS ----------------

#[test]
fn token_commands_create_list_revoke() {
    let m = Machine::new();
    let o = m.run(
        "http://127.0.0.1:1",
        &[
            "mcp",
            "token",
            "create",
            "agent-1",
            "--tools",
            "getLoggedInAthlete,getActivityById",
            "--expires",
            "30d",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let token = o.out().trim().to_string();
    assert_eq!(token.len(), 43);
    assert!(o.err().contains("only time"));
    let file = m.dir.join("mcp-tokens.json");
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&token));
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let l = m.run("http://127.0.0.1:1", &["mcp", "token", "list"]);
    assert!(l.out().contains("agent-1") && l.out().contains("getLoggedInAthlete,getActivityById"));
    assert!(!l.out().contains(&token));
    assert_ne!(
        m.run("http://127.0.0.1:1", &["mcp", "token", "create", "agent-1"])
            .code,
        0,
        "duplicate"
    );
    assert_eq!(
        m.run(
            "http://127.0.0.1:1",
            &["mcp", "token", "create", "x", "--tools", "bogus"]
        )
        .code,
        2
    );
    assert_eq!(
        m.run(
            "http://127.0.0.1:1",
            &["mcp", "token", "create", "x", "--expires", "soon"]
        )
        .code,
        2
    );
    // robot mode: one JSON envelope
    let ro = m.run(
        "http://127.0.0.1:1",
        &[
            "--robot-mode",
            "mcp",
            "token",
            "create",
            "bot",
            "--tools",
            "all",
            "--expires",
            "12h",
        ],
    );
    let v: Value = serde_json::from_str(ro.out().trim()).unwrap();
    assert_eq!(
        (v["ok"].clone(), v["data"]["name"].clone()),
        (json!(true), json!("bot"))
    );
    assert_eq!(v["data"]["token"].as_str().unwrap().len(), 43);
    let rv = m.run("http://127.0.0.1:1", &["mcp", "token", "revoke", "agent-1"]);
    assert_eq!(rv.code, 0);
    assert_eq!(
        m.run("http://127.0.0.1:1", &["mcp", "token", "revoke", "agent-1"])
            .code,
        5
    );
    assert!(!m
        .run("http://127.0.0.1:1", &["mcp", "token", "list"])
        .out()
        .contains("agent-1"));
    // a custom --token-file is honoured
    let custom = m.dir.join("elsewhere.json");
    let c = m.run(
        "http://127.0.0.1:1",
        &[
            "mcp",
            "token",
            "create",
            "c",
            "--token-file",
            custom.to_str().unwrap(),
        ],
    );
    assert_eq!(c.code, 0);
    assert!(custom.exists());
}

#[test]
fn non_loopback_bind_is_refused_without_tls() {
    let r = rig();
    let o = r.m.run(
        &r.mock.origin,
        &["--profile", "p", "mcp", "serve", "--listen", "0.0.0.0:0"],
    );
    assert_ne!(o.code, 0);
    assert!(
        o.err().contains("refusing") && o.err().contains("--tls-cert"),
        "{}",
        o.err()
    );
    assert!(o.out().is_empty());
    let o = r.m.run(
        &r.mock.origin,
        &["--profile", "p", "mcp", "serve", "--listen", "[::]:0"],
    );
    assert_ne!(o.code, 0);
    let lo: SocketAddr = "127.0.0.1:8787".parse().unwrap();
    let wild: SocketAddr = "192.0.2.1:8787".parse().unwrap();
    assert!(http::check_bind(lo, false, false).is_ok());
    assert!(http::check_bind("[::1]:1".parse().unwrap(), false, false).is_ok());
    assert!(http::check_bind(wild, false, false).is_err());
    assert!(http::check_bind(wild, true, false).is_ok());
    assert!(
        http::check_bind(wild, false, true).is_ok(),
        "explicit plaintext opt-in"
    );
    assert!(http::parse_listen("127.0.0.1:99").is_ok());
    assert!(http::parse_listen("127.0.0.1").is_ok());
    assert!(http::parse_listen("bad").is_err());
}

#[test]
fn constant_time_compare_helper() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(ct_eq(b"", b""));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"abcd"));
    assert!(!ct_eq(b"abc", b""));
    assert_eq!(
        strava_cli::mcp::tokens::parse_duration("30d").unwrap(),
        30 * 86_400
    );
    assert_eq!(strava_cli::mcp::tokens::parse_duration("90").unwrap(), 90);
    assert!(strava_cli::mcp::tokens::parse_duration("0d").is_err());
    assert!(strava_cli::mcp::tokens::parse_duration("").is_err());
}

#[test]
fn tls_listener_serves_authenticated_requests() {
    use rustls::pki_types::ServerName;
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let r = rig();
    let cert = r.m.dir.join("cert.pem");
    let key = r.m.dir.join("key.pem");
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    assert!(http::tls_config(&cert, &key).is_ok());
    assert!(http::tls_config(&cert, &r.m.dir.join("missing.pem")).is_err());
    assert!(http::tls_config(&r.m.dir.join("missing.pem"), &key).is_err());
    let empty = r.m.dir.join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    assert!(http::tls_config(&empty, &key).is_err());
    let tok = r.token("alice", Grant::Read);

    let up = r.upstream();
    let core = Core::new(&up, cfg(), Audit::captured(), Some(&r.tokens));
    let (listener, addr) = http::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let shutdown = AtomicBool::new(false);
    let server = Server {
        core: &core,
        tokens: &r.tokens,
        cfg: HttpConfig::new(addr, vec![], vec![], 4),
        sessions: Sessions::new(Duration::from_secs(60), 4),
        shutdown: &shutdown,
    };
    let tls = http::tls_config(&cert, &key).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| server.run(&listener, Some(tls)).unwrap());
        let _stop = Stop(&shutdown);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cc = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let go = |path: &str, auth: Option<&str>| {
            let conn = rustls::ClientConnection::new(
                cc.clone(),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let tcp = TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params": modern_params(json!({"name":"getLoggedInAthlete","arguments":{}}))}).to_string();
            let mut req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: getLoggedInAthlete\r\n");
            if let Some(a) = auth {
                req.push_str(&format!("Authorization: Bearer {a}\r\n"));
            }
            req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
            tls.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = tls.read_to_end(&mut raw);
            parse_resp(&raw)
        };
        let ok = go("/mcp", Some(&tok));
        assert_eq!(ok.status, 200, "{}", ok.body);
        assert_eq!(result(&ok.json())["structuredContent"]["firstname"], "Ada");
        assert_eq!(go("/mcp", None).status, 401);
        // plaintext against the TLS port gets nothing usable
        let plain = http_req(addr, "GET", "/healthz", &[], None);
        assert_ne!(plain.status, 200);
    });
}
