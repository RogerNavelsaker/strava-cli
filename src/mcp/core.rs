//! Protocol and tool logic, independent of the transport. Serves both MCP eras: the 2026-07-28
//! revision (stateless, per-request `_meta`) and the earlier `initialize` + session flow.

use super::audit::Audit;
use super::limits::{Budget, Cache, Joined, SingleFlight};
use super::schema;
use super::tokens::{is_write, Grant, TokenStore};
use super::upstream::{seconds_to_next_window, ToolErr, UpOk, UpOutcome, Upstream};
use crate::oauth;
use crate::ratelimit::RateLimit;
use crate::registry::{self, Operation, Registry};
use crate::request::{self, OpArgs};
use crate::transport::{self, Error as TError, Prepared};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MODERN: &str = "2026-07-28";
pub const LEGACY: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const MAX_TEXT_RESULT: usize = 1 << 20;
const FLIGHT_WAIT: Duration = Duration::from_secs(90);

pub fn supported_versions() -> Vec<&'static str> {
    std::iter::once(MODERN).chain(LEGACY).collect()
}

pub struct Config {
    pub allow_write: bool,
    pub cache_ttl: Duration,
    pub limit_15min: u64,
    pub limit_day: u64,
    pub max_body: usize,
    pub session_idle: Duration,
    pub max_clients: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            allow_write: false,
            cache_ttl: Duration::from_secs(5),
            limit_15min: 100,
            limit_day: 1000,
            max_body: 8 << 20,
            session_idle: Duration::from_secs(1800),
            max_clients: 16,
        }
    }
}

/// Who is calling (`stdio` = the process that launched us).
#[derive(Clone, Debug)]
pub struct Caller {
    pub name: String,
    pub grant: Grant,
}

/// Standard request headers mirrored from the body (Streamable HTTP, 2026-07-28).
#[derive(Default, Debug)]
pub struct HttpMeta {
    pub protocol: Option<String>,
    pub method: Option<String>,
    pub name: Option<String>,
}

pub struct Rpc {
    pub status: u16,
    pub body: Option<Value>,
    /// A successful `initialize`: the HTTP layer opens a session.
    pub initialized: bool,
}

impl Rpc {
    fn ok(id: Value, result: Value) -> Rpc {
        Rpc {
            status: 200,
            body: Some(json!({"jsonrpc": "2.0", "id": id, "result": result})),
            initialized: false,
        }
    }
    pub fn err(status: u16, id: Value, code: i64, message: &str, data: Option<Value>) -> Rpc {
        let mut e = json!({"code": code, "message": message});
        if let Some(d) = data {
            e["data"] = d;
        }
        Rpc {
            status,
            body: Some(json!({"jsonrpc": "2.0", "id": id, "error": e})),
            initialized: false,
        }
    }
    fn accepted() -> Rpc {
        Rpc {
            status: 202,
            body: None,
            initialized: false,
        }
    }
}

pub struct Core<'a> {
    pub up: &'a dyn Upstream,
    pub reg: Registry,
    pub cfg: Config,
    pub audit: Audit,
    pub tokens: Option<&'a TokenStore>,
    budget: Budget,
    cache: Cache,
    flights: SingleFlight,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    Modern,
    Legacy,
}

impl<'a> Core<'a> {
    pub fn new(
        up: &'a dyn Upstream,
        cfg: Config,
        audit: Audit,
        tokens: Option<&'a TokenStore>,
    ) -> Self {
        Core {
            budget: Budget::new(cfg.limit_15min, cfg.limit_day),
            cache: Cache::new(cfg.cache_ttl),
            flights: SingleFlight::default(),
            reg: registry::load(),
            up,
            cfg,
            audit,
            tokens,
        }
    }

    fn allowed(&self, caller: &Caller, op: &Operation) -> bool {
        (!is_write(op) || self.cfg.allow_write) && caller.grant.permits(op)
    }

    /// Handle one JSON-RPC message. `legacy_session`: a legacy session context exists for it
    /// (HTTP: a valid `Mcp-Session-Id`; stdio: `initialize` already answered).
    pub fn handle(
        &self,
        caller: &Caller,
        msg: &Value,
        legacy_session: bool,
        http: Option<&HttpMeta>,
    ) -> Rpc {
        let Some(obj) = msg.as_object() else {
            return Rpc::err(
                400,
                Value::Null,
                -32600,
                "request must be a JSON object",
                None,
            );
        };
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // a response to something we never asked, or garbage
            return if id.is_some() && (obj.contains_key("result") || obj.contains_key("error")) {
                Rpc::accepted()
            } else {
                Rpc::err(400, Value::Null, -32600, "missing `method`", None)
            };
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        let rid = id.clone().unwrap_or(Value::Null);
        if method == "initialize" {
            return match id {
                Some(id) => self.initialize(id, &params),
                None => Rpc::err(400, Value::Null, -32600, "initialize needs an id", None),
            };
        }
        let meta_version = params
            .get("_meta")
            .and_then(|m| m.get(META_VERSION))
            .and_then(Value::as_str);
        let era = match meta_version {
            Some(MODERN) => Era::Modern,
            Some(other) => {
                return Rpc::err(
                    400,
                    rid,
                    -32022,
                    "Unsupported protocol version",
                    Some(json!({"supported": supported_versions(), "requested": other})),
                )
            }
            None if legacy_session => Era::Legacy,
            None => {
                return Rpc::err(
                    400,
                    rid,
                    -32600,
                    &format!(
                        "no session: send `initialize` first, or include _meta[\"{META_VERSION}\"] \
                         (supported protocol versions: {})",
                        supported_versions().join(", ")
                    ),
                    None,
                )
            }
        };
        if let Some(h) = http {
            if let Some(e) = Self::check_headers(era, h, method, &params, &rid) {
                return e;
            }
        }
        let Some(id) = id else {
            return Rpc::accepted(); // notifications are accepted and ignored
        };
        match (method, era) {
            ("ping", _) => Rpc::ok(id, Self::complete(era, json!({}))),
            ("server/discover", Era::Modern) => Rpc::ok(id, self.discover()),
            ("tools/list", _) => Rpc::ok(id, self.list(caller, era)),
            ("tools/call", _) => self.call(caller, id, &params, era),
            _ => Rpc::err(
                if era == Era::Modern { 404 } else { 200 },
                id,
                -32601,
                &format!("method not found: {method}"),
                None,
            ),
        }
    }

    fn check_headers(
        era: Era,
        h: &HttpMeta,
        method: &str,
        params: &Value,
        id: &Value,
    ) -> Option<Rpc> {
        let mismatch = |m: String| Rpc::err(400, id.clone(), -32020, &m, None);
        if era == Era::Legacy {
            // a legacy session may carry the negotiated version header; reject unknown ones
            return h
                .protocol
                .as_deref()
                .filter(|p| !supported_versions().contains(p))
                .map(|p| {
                    Rpc::err(
                        400,
                        id.clone(),
                        -32022,
                        "Unsupported protocol version",
                        Some(json!({"supported": supported_versions(), "requested": p})),
                    )
                });
        }
        if h.protocol.as_deref() != Some(MODERN) {
            return Some(mismatch(
                "Header mismatch: MCP-Protocol-Version missing or different from _meta".into(),
            ));
        }
        if h.method.as_deref() != Some(method) {
            return Some(mismatch(format!(
                "Header mismatch: Mcp-Method must be `{method}`"
            )));
        }
        if method == "tools/call" {
            let want = params.get("name").and_then(Value::as_str);
            if h.name.as_deref() != want {
                return Some(mismatch(
                    "Header mismatch: Mcp-Name must equal params.name".into(),
                ));
            }
        }
        None
    }

    fn complete(era: Era, mut result: Value) -> Value {
        if era == Era::Modern {
            result["resultType"] = json!("complete");
        }
        result
    }

    fn instructions(&self) -> String {
        format!(
            "Strava API for profile `{}`. Tools are named by Strava operationId; arguments are \
             the operation's path/query parameters, plus `body` for JSON bodies. {} Call \
             `server_info` for scopes and rate-limit status.",
            self.up.profile(),
            if self.cfg.allow_write {
                "Write operations are enabled for clients whose token allows them."
            } else {
                "This server is read-only."
            }
        )
    }

    fn server_identity() -> Value {
        json!({"name": "strava-cli", "title": "Strava", "version": env!("CARGO_PKG_VERSION")})
    }

    fn initialize(&self, id: Value, params: &Value) -> Rpc {
        let want = params.get("protocolVersion").and_then(Value::as_str);
        let version = want.filter(|v| LEGACY.contains(v)).unwrap_or(LEGACY[0]);
        let mut r = Rpc::ok(
            id,
            json!({"protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": Self::server_identity(),
                "instructions": self.instructions()}),
        );
        r.initialized = true;
        r
    }

    fn discover(&self) -> Value {
        json!({"resultType": "complete", "supportedVersions": supported_versions(),
            "capabilities": {"tools": {}},
            "_meta": {"io.modelcontextprotocol/serverInfo": Self::server_identity()},
            "instructions": self.instructions(), "ttlMs": 60_000, "cacheScope": "private"})
    }

    pub fn visible_tools(&self, caller: &Caller) -> Vec<Value> {
        self.reg
            .operations
            .iter()
            .filter(|o| self.allowed(caller, o))
            .map(schema::tool)
            .chain(std::iter::once(schema::server_info_tool()))
            .collect()
    }

    fn list(&self, caller: &Caller, era: Era) -> Value {
        let mut r = json!({"tools": self.visible_tools(caller)});
        if era == Era::Modern {
            r["resultType"] = json!("complete");
            r["ttlMs"] = json!(60_000);
            r["cacheScope"] = json!("private");
        }
        r
    }

    fn tool_result(era: Era, structured: Value, text: String, meta: Option<Value>) -> Value {
        let mut r = json!({"content": [{"type": "text", "text": text}],
            "structuredContent": structured, "isError": false});
        if let Some(m) = meta {
            r["_meta"] = m;
        }
        Self::complete(era, r)
    }

    fn tool_error(era: Era, e: &ToolErr) -> Value {
        let body = e.to_json();
        Self::complete(
            era,
            json!({"content": [{"type": "text", "text": body.to_string()}],
                "structuredContent": body, "isError": true}),
        )
    }

    fn call(&self, caller: &Caller, id: Value, params: &Value, era: Era) -> Rpc {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return Rpc::err(200, id, -32602, "tools/call needs a string `name`", None);
        };
        let args = match params.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => {
                return Rpc::err(200, id, -32602, "`arguments` must be an object", None);
            }
        };
        let started = Instant::now();
        let mut cache = "none";
        let outcome: Result<(Value, Value, Option<Value>), ToolErr> = if name == schema::SERVER_INFO
        {
            let v = self.server_info(caller);
            Ok((v.clone(), v, None))
        } else {
            let Some(op) = registry::find(&self.reg, name) else {
                return Rpc::err(200, id, -32602, &format!("unknown tool: {name}"), None);
            };
            if !self.allowed(caller, op) {
                let why = if is_write(op) && !self.cfg.allow_write {
                    "this server is read-only (started without --allow-write)"
                } else {
                    "this client token does not grant that tool"
                };
                let e = ToolErr::new("forbidden", format!("`{name}` is not permitted: {why}"));
                self.audit.tool_call(&caller.name, name, e.kind, 0, cache);
                return Rpc::ok(id, Self::tool_error(era, &e));
            }
            self.run_op(caller, op, &args, &mut cache)
        };
        let ms = started.elapsed().as_millis();
        match outcome {
            Ok((structured, text, meta)) => {
                self.audit.tool_call(&caller.name, name, "ok", ms, cache);
                let text = match &text {
                    Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                Rpc::ok(id, Self::tool_result(era, structured, text, meta))
            }
            Err(e) => {
                self.audit.tool_call(&caller.name, name, e.kind, ms, cache);
                Rpc::ok(id, Self::tool_error(era, &e))
            }
        }
    }

    fn server_info(&self, caller: &Caller) -> Value {
        let g = self.up.grant_info();
        let tools = self.visible_tools(caller).len() - 1;
        let mut v = json!({
            "server": {"name": "strava-cli", "version": env!("CARGO_PKG_VERSION"),
                "read_only": !self.cfg.allow_write,
                "protocol_versions": supported_versions()},
            "profile": self.up.profile(), "athlete_id": g.athlete_id,
            "granted_scopes": g.scopes, "client": caller.name, "tools_available": tools,
        });
        let b = self.budget.status(&caller.name, oauth::now());
        if let (Some(o), Some(b)) = (v.as_object_mut(), b.as_object()) {
            o.extend(b.clone());
        }
        v
    }

    // ---------------- tool execution ----------------

    fn scalar(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn to_args(op: &Operation, args: &Map<String, Value>) -> Result<OpArgs, ToolErr> {
        let usage = |m: String| ToolErr::new("usage", m);
        let mut out = OpArgs::default();
        for (k, v) in args {
            if v.is_null() {
                continue;
            }
            if k == "body" && op.body.is_some() {
                if !v.is_object() {
                    return Err(usage("`body` must be a JSON object".into()));
                }
                out.json = Some(v.to_string());
                continue;
            }
            if !op.params().any(|(_, p)| &p.name == k) {
                let known: Vec<&str> = op.params().map(|(_, p)| p.name.as_str()).collect();
                return Err(usage(format!(
                    "`{}` has no argument `{k}` (known: {}{})",
                    op.id,
                    known.join(", "),
                    if op.body.is_some() { ", body" } else { "" }
                )));
            }
            let s = match v {
                Value::Array(a) => a
                    .iter()
                    .map(Self::scalar)
                    .collect::<Option<Vec<_>>>()
                    .map(|x| x.join(",")),
                other => Self::scalar(other),
            }
            .ok_or_else(|| {
                usage(format!(
                    "argument `{k}` must be a string, number, boolean or array of those"
                ))
            })?;
            if op.path_params.iter().any(|p| &p.name == k) && matches!(s.as_str(), "." | "..") {
                return Err(usage(format!("argument `{k}` is not a valid path segment")));
            }
            out.params.insert(k.clone(), s);
        }
        for (_, p) in op.params() {
            if p.required && !out.params.contains_key(&p.name) {
                return Err(usage(format!("missing required argument `{}`", p.name)));
            }
        }
        if op.body.as_ref().is_some_and(|b| b.required) && out.json.is_none() {
            return Err(usage("missing required argument `body`".into()));
        }
        Ok(out)
    }

    fn prepare(op: &Operation, args: &Map<String, Value>) -> Result<Prepared, ToolErr> {
        let a = Self::to_args(op, args)?;
        let read = |v: &str| -> Result<(String, Vec<u8>), String> {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(v.trim())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(v.trim()))
                .map_err(|_| "file arguments must be base64 encoded".to_string())?;
            Ok(("upload".to_string(), bytes))
        };
        request::build_with(op, &a, &read).map_err(|m| ToolErr::new("usage", m))
    }

    #[allow(clippy::type_complexity)]
    fn run_op(
        &self,
        caller: &Caller,
        op: &Operation,
        args: &Map<String, Value>,
        cache: &mut &'static str,
    ) -> Result<(Value, Value, Option<Value>), ToolErr> {
        let prepared = Self::prepare(op, args)?;
        let (ok, how) = if op.method == "GET" {
            self.get_shared(&caller.name, &prepared)
        } else {
            let r = self.upstream(&caller.name, &prepared);
            if r.is_ok() {
                self.cache.clear();
            }
            (Arc::new(r), "none")
        };
        *cache = how;
        let ok = ok.as_ref().clone()?;
        self.shape(op, &ok, how == "hit")
    }

    /// GET with cache + single-flight.
    fn get_shared(&self, client: &str, req: &Prepared) -> (Arc<UpOutcome>, &'static str) {
        let key = req.target.clone();
        if let Some(v) = self.cache.get(&key) {
            return (v, "hit");
        }
        match self.flights.join(&key, FLIGHT_WAIT) {
            Joined::Follower(v) => (v, "coalesced"),
            Joined::TimedOut => (
                Arc::new(Err(ToolErr::new(
                    "transport",
                    "timed out waiting for an identical in-flight request",
                ))),
                "miss",
            ),
            Joined::Leader => {
                // a result may have landed between our cache miss and becoming leader
                let v = self.cache.get(&key).unwrap_or_else(|| {
                    let v = Arc::new(self.upstream(client, req));
                    self.cache.put(&key, &v);
                    v
                });
                self.flights.finish(&key, &v);
                (v, "miss")
            }
        }
    }

    fn send(&self, req: &Prepared, token: &str) -> Result<crate::transport::Response, ToolErr> {
        transport::execute(self.up.origin(), req, token).map_err(|e| match e {
            TError::Transport(m) => ToolErr::new("transport", self.scrub(&m, token)),
            TError::Redirect(m) | TError::Usage(m) => ToolErr::new("config", self.scrub(&m, token)),
        })
    }

    fn scrub(&self, text: &str, token: &str) -> String {
        let t = if token.is_empty() {
            text.to_string()
        } else {
            text.replace(token, "[REDACTED]")
        };
        self.up.scrub(&t)
    }

    /// One budgeted upstream request (with a single refresh-and-retry on 401).
    fn upstream(&self, client: &str, req: &Prepared) -> UpOutcome {
        let known = self
            .tokens
            .map(|t| t.active_clients(oauth::now()))
            .unwrap_or_default();
        if let Err(secs) = self.budget.acquire(client, &known, oauth::now()) {
            let mut e = ToolErr::new(
                "rate_limit",
                format!("Strava request budget exhausted; retry in {secs}s"),
            );
            e.retry_after = Some(secs);
            return Err(e);
        }
        let mut token = self.up.access_token()?;
        let mut resp = self.send(req, &token)?;
        if resp.status == 401 {
            token = self.up.force_refresh(&token)?;
            resp = self.send(req, &token)?;
        }
        let rl = RateLimit::from_headers(&resp.headers);
        self.budget.observe(&rl, resp.status, oauth::now());
        if (200..300).contains(&resp.status) {
            return Ok(UpOk {
                status: resp.status,
                content_type: resp.content_type,
                body: resp.body,
                rate_limit: rl,
            });
        }
        let detail = self.scrub(&crate::cli::server_message(&resp), &token);
        let mut e = match resp.status {
            401 => ToolErr::new("auth", "Strava rejected the access token even after a refresh; the server operator must run `strava auth login`"),
            403 => ToolErr::new("scope", format!("403 Forbidden: the Strava grant lacks a required scope, or the resource is not accessible. {detail}")),
            404 => ToolErr::new("not_found", format!("404 Not Found (or not visible to this grant). {detail}")),
            429 => {
                let secs = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                    .and_then(|(_, v)| v.trim().parse::<u64>().ok())
                    .unwrap_or_else(seconds_to_next_window);
                let mut e = ToolErr::new("rate_limit", format!("429 Too Many Requests from Strava; retry in {secs}s. {}", rl.summary()));
                e.retry_after = Some(secs);
                e
            }
            500..=599 => ToolErr::new("server", format!("{} server error from Strava. {detail}", resp.status)),
            s => ToolErr::new("usage", format!("HTTP {s} from Strava. {detail}")),
        };
        e.http_status = Some(resp.status);
        Err(e)
    }

    #[allow(clippy::type_complexity)]
    fn shape(
        &self,
        op: &Operation,
        ok: &UpOk,
        cached: bool,
    ) -> Result<(Value, Value, Option<Value>), ToolErr> {
        let meta = json!({"strava": {"http_status": ok.status,
            "rate_limit": ok.rate_limit.to_json(), "cached": cached}});
        if ok.body.is_empty() {
            let v = json!({"status": ok.status});
            return Ok((v.clone(), v, Some(meta)));
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&ok.body) {
            let structured = if v.is_object() {
                v.clone()
            } else {
                json!({"result": v})
            };
            return Ok((structured, Value::String(v.to_string()), Some(meta)));
        }
        match std::str::from_utf8(&ok.body) {
            Ok(s) if s.len() <= MAX_TEXT_RESULT => {
                Ok((json!({"text": s}), Value::String(s.to_string()), Some(meta)))
            }
            _ => Err(ToolErr::new(
                "unsupported",
                format!(
                    "`{}` returned binary or oversized content ({} bytes); the MCP server only returns JSON and UTF-8 text up to 1 MiB",
                    op.id,
                    ok.body.len()
                ),
            )),
        }
    }
}
