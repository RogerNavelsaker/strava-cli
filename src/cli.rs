//! Command-line front end. Everything environmental (env, keyring, browser, stdio) is injected
//! through `Ctx` so tests can drive the real code paths against a mock server.

use crate::credstore::{CredentialStore, Kind, Secret};
use crate::oauth::{self, TokenBlob};
use crate::profile::{self, Config, Profile};
use crate::ratelimit::RateLimit;
use crate::refresh::Refresher;
use crate::registry::{self, Operation};
use crate::request;
use crate::robot::{self, RobotErr, Scrubber};
use crate::transport::{self, Error as TError, Prepared, Response};
mod mcp_cmd;

use clap::{Parser, Subcommand, ValueEnum};
use mcp_cmd::McpCmd;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use url::Url;

/// Distinct process exit statuses.
pub mod exit {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    /// Not logged in, or 401 (token rejected / refresh failed).
    pub const AUTH: u8 = 3;
    /// 403: token lacks a required scope (or app access).
    pub const SCOPE: u8 = 4;
    pub const NOT_FOUND: u8 = 5;
    pub const RATE_LIMITED: u8 = 6;
    pub const SERVER: u8 = 7;
    pub const TRANSPORT: u8 = 8;
    /// Other 4xx (400, 404 excluded, 422, ...).
    pub const CLIENT: u8 = 9;
    /// Refused for safety: foreign origin or cross-origin redirect.
    pub const REFUSED: u8 = 10;
}

pub type Browser<'a> = &'a dyn Fn(&str) -> Result<(), String>;

pub struct Ctx<'a> {
    pub env: HashMap<String, String>,
    pub store: &'a dyn CredentialStore,
    pub interactive: bool,
    /// Opens the authorization URL; `None` = system browser.
    pub browser: Option<Browser<'a>>,
    pub stdin: &'a mut dyn Read,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

#[derive(Debug)]
struct Fail(u8, String);
type Res<T> = Result<T, Fail>;

fn fail<T>(code: u8, m: impl Into<String>) -> Res<T> {
    Err(Fail(code, m.into()))
}
fn gen<E: std::fmt::Display>(e: E) -> Fail {
    Fail(exit::FAILURE, e.to_string())
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Output {
    /// Response body bytes, verbatim.
    Body,
    /// JSON envelope: status, rate limits, body.
    Json,
}

#[derive(Parser)]
#[command(name = "strava", version, about = "Strava API v3 CLI (OAuth profiles)")]
struct Cli {
    /// Profile to use (else $STRAVA_PROFILE, else the default profile)
    #[arg(long, global = true)]
    profile: Option<String>,
    #[arg(long, global = true, value_enum, default_value = "body")]
    output: Output,
    /// Write the response body to this file instead of stdout
    #[arg(long = "out-file", visible_alias = "output-file", global = true)]
    out_file: Option<PathBuf>,
    /// Always print rate-limit usage to stderr
    #[arg(short, long, global = true)]
    verbose: bool,
    /// Machine mode: one JSON envelope on stdout, no prompts, credentials from namespaced
    /// STRAVA_*_<PROFILE> env vars, rotating token in a state file (never the keyring)
    #[arg(long, global = true)]
    robot_mode: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage OAuth profiles and credentials
    #[command(subcommand)]
    Auth(AuthCmd),
    /// `list`, `describe <operation-id>`, or `<operation-id> [--param value ...] [--json @file]`
    Api {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// MCP server exposing the Strava operations to agents; manage its client tokens
    #[command(subcommand)]
    Mcp(McpCmd),
    /// Raw request relative to /api/v3
    Request {
        method: String,
        path: String,
        #[arg(long = "query")]
        query: Vec<String>,
        #[arg(long = "form")]
        form: Vec<String>,
        #[arg(long = "file")]
        file: Vec<String>,
        /// JSON body: literal, `@file`, or `-` for stdin
        #[arg(long)]
        json: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuthCmd {
    /// Create a profile for your own registered Strava app (no secret is stored here)
    Create {
        profile: String,
        #[arg(long)]
        client_id: String,
        /// Comma-separated scopes
        #[arg(long, default_value = "read,activity:read_all,profile:read_all")]
        scopes: String,
        /// Fixed loopback callback port (default: any free port)
        #[arg(long)]
        redirect_port: Option<u16>,
    },
    /// Authorize in the browser; reads the client secret from a hidden prompt or stdin
    Login {
        profile: String,
        /// Always show Strava's consent screen
        #[arg(long)]
        force_approval: bool,
        /// Prompt for the client secret even if one is stored
        #[arg(long)]
        replace_secret: bool,
        /// Seconds to wait for the browser callback
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Robot mode: print the authorize URL and exit; finish with `auth complete`
        #[arg(long)]
        no_listen: bool,
    },
    /// Robot mode: finish a `login --no-listen` from the redirect URL (read from a file or stdin)
    Complete {
        profile: String,
        #[arg(long, conflicts_with = "redirect_url_stdin")]
        redirect_url_file: Option<PathBuf>,
        #[arg(long)]
        redirect_url_stdin: bool,
    },
    /// List profiles
    List,
    /// Show login state for the selected profile (never prints secrets)
    Status,
    /// Deauthorize (best effort) and clear stored credentials
    Logout { profile: String },
    /// Set the explicit default profile
    Default { profile: String },
}

pub fn run(args: Vec<std::ffi::OsString>, ctx: &mut Ctx) -> u8 {
    let robot = args.iter().any(|a| a == "--robot-mode");
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) if robot => return robot_parse_result(&e, ctx),
        Err(e) => {
            let code = if e.use_stderr() {
                exit::USAGE
            } else {
                exit::OK
            };
            let text = e.to_string();
            let w: &mut dyn Write = if e.use_stderr() { ctx.err } else { ctx.out };
            let _ = w.write_all(text.as_bytes());
            return code;
        }
    };
    if matches!(cli.cmd, Cmd::Mcp(McpCmd::Serve(_))) {
        return mcp_cmd::serve(&cli, ctx);
    }
    if cli.robot_mode {
        return robot_run(&cli, ctx);
    }
    match dispatch(&cli, ctx) {
        Ok(()) => exit::OK,
        Err(Fail(code, m)) => {
            let _ = writeln!(ctx.err, "error: {m}");
            code
        }
    }
}

fn dispatch(cli: &Cli, ctx: &mut Ctx) -> Res<()> {
    let get = |k: &str| ctx.env.get(k).cloned();
    let dir = profile::config_dir(get).map_err(gen)?;
    let path = profile::config_path(&dir);
    match &cli.cmd {
        Cmd::Auth(a) => auth(cli, a, ctx, &dir, &path),
        Cmd::Api { args } => api(cli, args, ctx, &dir, &path),
        Cmd::Mcp(McpCmd::Token(t)) => {
            let (_, text) = mcp_cmd::token(t, &dir, ctx)?;
            let _ = writeln!(ctx.out, "{text}");
            Ok(())
        }
        Cmd::Mcp(McpCmd::Serve(_)) => unreachable!("handled in run"),
        Cmd::Request {
            method,
            path: p,
            query,
            form,
            file,
            json,
        } => {
            let j = json
                .as_deref()
                .map(|s| read_json(s, ctx.stdin))
                .transpose()
                .map_err(usage)?;
            let prepared =
                request::build_raw(method, p, query, j.as_deref(), form, file).map_err(usage)?;
            call(cli, ctx, &dir, &path, prepared, None)
        }
    }
}

fn usage(m: String) -> Fail {
    Fail(exit::USAGE, m)
}

fn origin(ctx: &Ctx) -> Res<Url> {
    transport::origin_from_env(|k| ctx.env.get(k).cloned()).map_err(|e| match e {
        TError::Usage(m) => Fail(exit::REFUSED, m),
        other => gen(other),
    })
}

fn read_json(s: &str, stdin: &mut dyn Read) -> Result<String, String> {
    if s == "-" {
        let mut b = String::new();
        stdin
            .read_to_string(&mut b)
            .map_err(|e| format!("reading stdin: {e}"))?;
        Ok(b)
    } else if let Some(f) = s.strip_prefix('@') {
        std::fs::read_to_string(f).map_err(|e| format!("cannot read {f}: {e}"))
    } else {
        Ok(s.to_string())
    }
}

// ---------------- auth ----------------

fn auth(
    cli: &Cli,
    cmd: &AuthCmd,
    ctx: &mut Ctx,
    dir: &std::path::Path,
    path: &std::path::Path,
) -> Res<()> {
    let mut cfg = Config::load(path).map_err(gen)?;
    match cmd {
        AuthCmd::Create {
            profile,
            client_id,
            scopes,
            redirect_port,
        } => {
            profile::validate_name(profile).map_err(usage)?;
            oauth::validate_client_id(client_id).map_err(usage)?;
            let scopes = oauth::parse_scopes(scopes).map_err(usage)?;
            cfg.profiles.insert(
                profile.clone(),
                Profile {
                    client_id: client_id.clone(),
                    scopes,
                    redirect_port: *redirect_port,
                },
            );
            cfg.save(path).map_err(gen)?;
            let _ = writeln!(
                ctx.out,
                "created profile `{profile}`. Register your own app at https://www.strava.com/settings/api with Authorization Callback Domain `localhost`, then run `strava auth login {profile}`."
            );
            Ok(())
        }
        AuthCmd::Default { profile } => {
            if !cfg.profiles.contains_key(profile) {
                return fail(exit::USAGE, format!("unknown profile `{profile}`"));
            }
            cfg.default = Some(profile.clone());
            cfg.save(path).map_err(gen)?;
            let _ = writeln!(ctx.out, "default profile: {profile}");
            Ok(())
        }
        AuthCmd::List => {
            let origin = transport::normalize(&origin(ctx)?);
            let mut rows = Vec::new();
            for (n, p) in &cfg.profiles {
                let state = token_state(ctx, &origin, n)?;
                rows.push(
                    json!({"profile": n, "default": cfg.default.as_deref() == Some(n),
                    "client_id": p.client_id, "scopes": p.scopes, "state": state.0}),
                );
            }
            let _ = writeln!(
                ctx.out,
                "{}",
                serde_json::to_string_pretty(&rows).map_err(gen)?
            );
            Ok(())
        }
        AuthCmd::Status => {
            let (name, p) = select(cli, ctx, &cfg)?;
            let origin = transport::normalize(&origin(ctx)?);
            let (state, blob) = token_state(ctx, &origin, &name)?;
            let has_secret = ctx
                .store
                .fetch(Kind::ClientSecret, &origin, &name)
                .map_err(gen)?
                .is_some();
            let mut v = json!({"profile": name, "state": state, "client_id": p.client_id,
                "requested_scopes": p.scopes, "client_secret_stored": has_secret});
            if let Some(b) = blob {
                v["athlete_id"] = json!(b.athlete_id);
                v["granted_scopes"] = json!(b.scope);
                v["access_token_expires_at"] = json!(b.expires_at);
                v["access_token_expires_in"] = json!(b.expires_at as i64 - oauth::now() as i64);
                let missing: Vec<&String> =
                    p.scopes.iter().filter(|s| !b.scope.contains(s)).collect();
                v["missing_scopes"] = json!(missing);
            }
            let _ = writeln!(
                ctx.out,
                "{}",
                serde_json::to_string_pretty(&v).map_err(gen)?
            );
            Ok(())
        }
        AuthCmd::Logout { profile } => {
            let p = cfg
                .profiles
                .get(profile)
                .ok_or_else(|| Fail(exit::USAGE, format!("unknown profile `{profile}`")))?;
            let o = origin(ctx)?;
            let on = transport::normalize(&o);
            let tokens = load_blob(ctx, &on, profile);
            let secret = ctx
                .store
                .fetch(Kind::ClientSecret, &on, profile)
                .map_err(gen)?;
            // Hold the refresh lock so a concurrent refresh cannot resurrect tokens.
            let r = Refresher {
                store: ctx.store,
                origin: o.clone(),
                name: profile.clone(),
                client_id: p.client_id.clone(),
                lock_dir: dir.to_path_buf(),
            };
            let _lock = r.access_token_lock_for_logout();
            match (&tokens, &secret) {
                (Some(t), Some(s)) => match oauth::revoke(&o, &p.client_id, s, &t.access_token) {
                    Ok(ep) => {
                        let _ = writeln!(ctx.out, "deauthorized at Strava via {ep}");
                    }
                    Err(m) => {
                        let _ = writeln!(
                            ctx.err,
                            "warning: {}; clearing local credentials anyway",
                            s.redact(&m)
                        );
                    }
                },
                _ => {
                    let _ = writeln!(
                        ctx.err,
                        "warning: nothing to deauthorize remotely (no stored token and secret)"
                    );
                }
            }
            ctx.store.remove(Kind::Tokens, &on, profile).map_err(gen)?;
            ctx.store
                .remove(Kind::ClientSecret, &on, profile)
                .map_err(gen)?;
            let _ = writeln!(ctx.out, "logged out `{profile}`; local credentials cleared");
            Ok(())
        }
        AuthCmd::Complete { .. } => fail(
            exit::USAGE,
            "`auth complete` is only available with --robot-mode",
        ),
        AuthCmd::Login {
            profile,
            force_approval,
            replace_secret,
            timeout,
            no_listen,
        } => {
            if *no_listen {
                return fail(
                    exit::USAGE,
                    "--no-listen is only available with --robot-mode",
                );
            }
            let p = cfg
                .profiles
                .get(profile)
                .ok_or_else(|| Fail(exit::USAGE, format!("unknown profile `{profile}`")))?
                .clone();
            login(ctx, profile, &p, *force_approval, *replace_secret, *timeout)
        }
    }
}

fn load_blob(ctx: &Ctx, origin: &str, name: &str) -> Option<TokenBlob> {
    ctx.store
        .fetch(Kind::Tokens, origin, name)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(s.expose()).ok())
}

fn token_state(ctx: &Ctx, origin: &str, name: &str) -> Res<(&'static str, Option<TokenBlob>)> {
    match ctx.store.fetch(Kind::Tokens, origin, name).map_err(gen)? {
        None => Ok(("logged-out", None)),
        Some(s) => match serde_json::from_str::<TokenBlob>(s.expose()) {
            Ok(b) => Ok((
                if oauth::now() >= b.expires_at {
                    "access-token-expired"
                } else {
                    "logged-in"
                },
                Some(b),
            )),
            Err(_) => Ok(("unreadable", None)),
        },
    }
}

fn select(cli: &Cli, ctx: &Ctx, cfg: &Config) -> Res<(String, Profile)> {
    cfg.resolve(
        cli.profile.as_deref(),
        ctx.env.get("STRAVA_PROFILE").map(String::as_str),
    )
    .map(|(n, p)| (n.to_string(), p.clone()))
    .map_err(usage)
}

fn read_secret(ctx: &mut Ctx) -> Res<Secret> {
    let s = if ctx.interactive {
        rpassword::prompt_password("Strava client secret (hidden): ").map_err(gen)?
    } else {
        let mut line = String::new();
        let mut byte = [0u8; 1];
        while ctx.stdin.read(&mut byte).map_err(gen)? == 1 && byte[0] != b'\n' {
            line.push(byte[0] as char);
        }
        line
    };
    let s = s.trim().to_string();
    if s.is_empty() {
        return fail(exit::USAGE, "empty client secret");
    }
    Ok(Secret::new(s))
}

fn open_browser(ctx: &Ctx, url: &str) -> Result<(), String> {
    if let Some(b) = ctx.browser {
        return b(url);
    }
    let (prog, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else if cfg!(windows) {
        ("rundll32", vec!["url.dll,FileProtocolHandler", url])
    } else {
        ("xdg-open", vec![url])
    };
    std::process::Command::new(prog)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot launch {prog}: {e}"))
}

fn login(
    ctx: &mut Ctx,
    name: &str,
    p: &Profile,
    force: bool,
    replace: bool,
    timeout: u64,
) -> Res<()> {
    let o = origin(ctx)?;
    let on = transport::normalize(&o);
    let secret = match ctx
        .store
        .fetch(Kind::ClientSecret, &on, name)
        .map_err(gen)?
    {
        Some(s) if !replace => s,
        _ => read_secret(ctx)?,
    };
    let listener = oauth::bind_callback(p.redirect_port.unwrap_or(0)).map_err(gen)?;
    let redirect = format!("http://localhost:{}/callback", listener.port);
    let state = oauth::random_token().map_err(gen)?;
    let url = oauth::authorization_url(&o, &p.client_id, &redirect, &p.scopes, &state, force);
    let _ = writeln!(
        ctx.err,
        "Opening browser. If it does not open, visit:\n{url}"
    );
    if let Err(m) = open_browser(ctx, url.as_str()) {
        let _ = writeln!(ctx.err, "warning: {m}; open the URL above manually");
    }
    let cb = listener
        .wait(&state, Instant::now() + Duration::from_secs(timeout))
        .map_err(|m| Fail(exit::AUTH, m))?;
    let tokens = match oauth::exchange(&o, &p.client_id, &secret, &cb.code) {
        Ok(t) => t,
        Err(m) => {
            cb.finish(false);
            return fail(exit::AUTH, cb_redact(&m, &secret));
        }
    };
    let granted = oauth::parse_scopes(cb.scope.as_deref().unwrap_or("")).unwrap_or_default();
    let blob = TokenBlob {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token.unwrap_or_default(),
        expires_at: tokens.expires_at,
        athlete_id: tokens.athlete_id,
        scope: granted.clone(),
        client_id: p.client_id.clone(),
        origin: on.clone(),
    };
    ctx.store
        .put(Kind::ClientSecret, &on, name, &secret)
        .map_err(gen)?;
    ctx.store
        .put(
            Kind::Tokens,
            &on,
            name,
            &Secret::new(serde_json::to_string(&blob).map_err(gen)?),
        )
        .map_err(gen)?;
    cb.finish(true);
    let missing: Vec<&String> = p.scopes.iter().filter(|s| !granted.contains(s)).collect();
    let _ = writeln!(
        ctx.out,
        "{}",
        serde_json::to_string_pretty(&json!({
            "profile": name, "athlete_id": blob.athlete_id,
            "granted_scopes": granted, "missing_scopes": missing,
            "access_token_expires_at": blob.expires_at,
        }))
        .map_err(gen)?
    );
    if !missing.is_empty() {
        let _ = writeln!(
            ctx.err,
            "warning: you did not grant: {}. Operations needing them will fail with exit status {} (403).",
            missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            exit::SCOPE
        );
    }
    Ok(())
}

fn cb_redact(m: &str, s: &Secret) -> String {
    s.redact(m)
}

// ---------------- api ----------------

fn api(
    cli: &Cli,
    args: &[String],
    ctx: &mut Ctx,
    dir: &std::path::Path,
    path: &std::path::Path,
) -> Res<()> {
    let reg = registry::load();
    let Some(first) = args.first() else {
        return fail(
            exit::USAGE,
            "usage: strava api list | describe <operation-id> | <operation-id> [--param value ...]",
        );
    };
    match first.as_str() {
        "list" => {
            let _ = writeln!(
                ctx.out,
                "{}",
                serde_json::to_string_pretty(&list_json(&reg)).map_err(gen)?
            );
            Ok(())
        }
        "describe" => {
            let id = args
                .get(1)
                .ok_or_else(|| usage("usage: strava api describe <operation-id>".into()))?;
            let v = describe_json(&reg, find(&reg, id)?);
            let _ = writeln!(
                ctx.out,
                "{}",
                serde_json::to_string_pretty(&v).map_err(gen)?
            );
            Ok(())
        }
        id => {
            let (op, prepared) = prepare_op(&reg, id, &args[1..], ctx.stdin)?;
            call(cli, ctx, dir, path, prepared, Some(op))
        }
    }
}

fn list_json(reg: &registry::Registry) -> Value {
    Value::Array(
        reg.operations
            .iter()
            .map(|o| {
                json!({"id": o.id, "method": o.method, "path": o.path, "tag": o.tag,
                "summary": o.summary, "scopes": o.scopes})
            })
            .collect(),
    )
}

fn describe_json(reg: &registry::Registry, op: &Operation) -> Value {
    let params: Vec<Value> = op
        .params()
        .map(|(loc, p)| {
            json!({"name": p.name, "in": loc, "type": p.ty, "required": p.required,
            "file": p.file, "description": p.description})
        })
        .collect();
    json!({"id": op.id, "method": op.method, "path": format!("{}{}", reg.base_path, op.path),
        "summary": op.summary, "description": op.description, "parameters": params,
        "json_body": op.body.as_ref().map(|b| json!({"required": b.required})),
        "body_kind": op.body_kind, "required_scopes_any_of": op.scopes,
        "binary_response": op.binary_response, "spec_quirks": op.quirks})
}

fn prepare_op<'a>(
    reg: &'a registry::Registry,
    id: &str,
    args: &[String],
    stdin: &mut dyn Read,
) -> Res<(&'a Operation, Prepared)> {
    let op = find(reg, id)?;
    let mut stdin_json = |s: &str| read_json(s, stdin);
    let parsed = request::parse_args(op, args, &mut stdin_json).map_err(usage)?;
    let prepared = request::build(op, &parsed).map_err(usage)?;
    Ok((op, prepared))
}

fn find<'a>(reg: &'a registry::Registry, id: &str) -> Res<&'a Operation> {
    registry::find(reg, id).ok_or_else(|| {
        Fail(
            exit::USAGE,
            format!("unknown operation `{id}` (see `strava api list`)"),
        )
    })
}

// ---------------- authenticated call ----------------

fn call(
    cli: &Cli,
    ctx: &mut Ctx,
    dir: &std::path::Path,
    path: &std::path::Path,
    req: Prepared,
    op: Option<&Operation>,
) -> Res<()> {
    let cfg = Config::load(path).map_err(gen)?;
    let (name, p) = select(cli, ctx, &cfg)?;
    let o = origin(ctx)?;
    let r = Refresher {
        store: ctx.store,
        origin: o.clone(),
        name: name.clone(),
        client_id: p.client_id.clone(),
        lock_dir: dir.to_path_buf(),
    };
    let mut token = r.access_token().map_err(|m| Fail(exit::AUTH, m))?;
    let granted = r.load().map(|b| b.scope).unwrap_or_default();
    if let Some(op) = op {
        if !op
            .scopes
            .iter()
            .any(|s| oauth::scope_satisfies(&granted, s))
        {
            let _ = writeln!(ctx.err, "warning: profile `{name}` has not been granted {} (needed by {}); the request may fail with 403", any_of(&op.scopes), op.id);
        }
    }
    let mut resp = send(&o, &req, &token)?;
    if resp.status == 401 {
        token = r.force_refresh(&token).map_err(|m| Fail(exit::AUTH, m))?;
        resp = send(&o, &req, &token)?;
    }
    let rl = RateLimit::from_headers(&resp.headers);
    if !rl.is_empty() && (cli.verbose || resp.status == 429 || rl.near_limit()) {
        let _ = writeln!(ctx.err, "rate-limit: {}", rl.summary());
    }
    if (200..300).contains(&resp.status) {
        return emit(cli, ctx, &resp, &rl);
    }
    let detail = redact(&server_message(&resp), &[&token]);
    let (code, msg) = match resp.status {
        401 => (exit::AUTH, format!("401 Unauthorized: access token rejected even after refresh; run `strava auth login {name}`. {detail}")),
        403 => (exit::SCOPE, forbidden(op, &granted, &detail)),
        404 => (exit::NOT_FOUND, format!("404 Not Found (or not visible to this token): {detail}")),
        429 => (exit::RATE_LIMITED, format!("429 Too Many Requests: rate limit exceeded (15-minute limits reset at :00/:15/:30/:45, daily at 00:00 UTC). {}", rl.summary())),
        500..=599 => (exit::SERVER, format!("{} server error from Strava: {detail}", resp.status)),
        s => (exit::CLIENT, format!("HTTP {s}: {detail}")),
    };
    fail(code, msg)
}

fn any_of(scopes: &[String]) -> String {
    scopes.join(" or ")
}

fn forbidden(op: Option<&Operation>, granted: &[String], detail: &str) -> String {
    let g = if granted.is_empty() {
        "none recorded".into()
    } else {
        granted.join(",")
    };
    match op {
        Some(op) if !op.scopes.iter().any(|s| oauth::scope_satisfies(granted, s)) => format!(
            "403 Forbidden: missing scope. `{}` requires {} (granted: {g}). Re-run `strava auth create` with that scope and `strava auth login --force-approval`. {detail}",
            op.id, any_of(&op.scopes)
        ),
        Some(op) => format!(
            "403 Forbidden although scope {} is granted ({g}): the resource may be private, need `_all` access, a subscription, or an app access tier. {detail}",
            any_of(&op.scopes)
        ),
        None => format!("403 Forbidden: the token lacks a required scope (granted: {g}); check the endpoint's scope in the Strava docs. {detail}"),
    }
}

fn send(o: &Url, req: &Prepared, token: &str) -> Res<Response> {
    transport::execute(o, req, token).map_err(|e| match e {
        TError::Transport(m) => Fail(exit::TRANSPORT, redact(&m, &[token])),
        TError::Redirect(m) | TError::Usage(m) => Fail(exit::REFUSED, redact(&m, &[token])),
    })
}

fn redact(s: &str, secrets: &[&str]) -> String {
    secrets
        .iter()
        .filter(|x| !x.is_empty())
        .fold(s.to_string(), |a, x| a.replace(x, "[REDACTED]"))
}

pub(crate) fn server_message(r: &Response) -> String {
    match serde_json::from_slice::<Value>(&r.body) {
        Ok(v) => {
            let msg = v.get("message").and_then(Value::as_str).unwrap_or("");
            let errs: Vec<String> = v
                .get("errors")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|e| {
                            format!(
                                "{}.{}:{}",
                                e.get("resource").and_then(Value::as_str).unwrap_or("?"),
                                e.get("field").and_then(Value::as_str).unwrap_or("?"),
                                e.get("code").and_then(Value::as_str).unwrap_or("?")
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            oauth::sanitize(&format!("{msg} {}", errs.join(";")))
                .trim()
                .to_string()
        }
        Err(_) => String::new(),
    }
}

fn emit(cli: &Cli, ctx: &mut Ctx, r: &Response, rl: &RateLimit) -> Res<()> {
    let bytes: Vec<u8> = match cli.output {
        Output::Body => r.body.clone(),
        Output::Json => {
            use base64::Engine;
            let (body, enc) = match serde_json::from_slice::<Value>(&r.body) {
                Ok(v) => (v, "json"),
                Err(_) => match std::str::from_utf8(&r.body) {
                    Ok(s) => (json!(s), "text"),
                    Err(_) => (
                        json!(base64::engine::general_purpose::STANDARD.encode(&r.body)),
                        "base64",
                    ),
                },
            };
            let v = json!({"status": r.status, "content_type": r.content_type, "rate_limit": rl.to_json(),
                "body_encoding": enc, "body": body});
            let mut s = serde_json::to_vec_pretty(&v).map_err(gen)?;
            s.push(b'\n');
            s
        }
    };
    match &cli.out_file {
        Some(f) => {
            std::fs::write(f, &bytes).map_err(|e| gen(format!("cannot write {}: {e}", f.display())))
        }
        None => {
            ctx.out.write_all(&bytes).map_err(gen)?;
            if cli.output == Output::Body
                && !bytes.ends_with(b"\n")
                && !bytes.is_empty()
                && ctx.interactive
            {
                let _ = ctx.out.write_all(b"\n");
            }
            Ok(())
        }
    }
}

// ---------------- robot mode ----------------

type RobotOk = (Value, Value);

fn robot_fail(e: Fail) -> RobotErr {
    let kind = match e.0 {
        exit::USAGE | exit::CLIENT => "usage",
        exit::AUTH => "auth",
        exit::SCOPE => "scope",
        exit::NOT_FOUND => "not_found",
        exit::RATE_LIMITED => "rate_limit",
        exit::SERVER => "server",
        exit::TRANSPORT | exit::REFUSED => "transport",
        _ => "config",
    };
    let hint = match kind {
        "usage" => "see `strava --help` and `strava api describe <operation-id>`",
        "auth" => "check the refresh token seed and client credentials",
        "transport" => "retry; origin and redirects are restricted to the configured origin",
        _ => "see the message",
    };
    RobotErr::new(kind, e.0, e.1, hint)
}

fn robot_parse_result(e: &clap::Error, ctx: &mut Ctx) -> u8 {
    let text = e.to_string();
    let (v, code) = if e.use_stderr() {
        let err = RobotErr::new("usage", exit::USAGE, text.trim(), "see `strava --help`");
        (envelope_err(&err), exit::USAGE)
    } else {
        (
            json!({"ok": true, "data": {"text": text}, "meta": {}}),
            exit::OK,
        )
    };
    let _ = writeln!(ctx.out, "{v}");
    code
}

fn envelope_err(e: &RobotErr) -> Value {
    json!({"ok": false, "error": {"kind": e.kind, "message": e.message,
        "http_status": e.http_status, "exit_code": e.code,
        "retryable": e.retryable(), "hint": e.hint}})
}

fn robot_run(cli: &Cli, ctx: &mut Ctx) -> u8 {
    let sc = Scrubber::default();
    let (v, code) = match robot_exec(cli, ctx, &sc) {
        Ok((data, meta)) => (json!({"ok": true, "data": data, "meta": meta}), exit::OK),
        Err(e) => (envelope_err(&e), e.code),
    };
    let _ = writeln!(ctx.out, "{}", sc.apply(&v.to_string()));
    code
}

fn robot_exec(cli: &Cli, ctx: &mut Ctx, sc: &Scrubber) -> Result<RobotOk, RobotErr> {
    match &cli.cmd {
        Cmd::Auth(AuthCmd::Status) => robot_status(cli, ctx, sc),
        Cmd::Auth(AuthCmd::Login {
            profile,
            force_approval,
            timeout,
            no_listen,
            ..
        }) => robot_login(cli, ctx, sc, profile, *force_approval, *timeout, *no_listen),
        Cmd::Auth(AuthCmd::Complete {
            profile,
            redirect_url_file,
            redirect_url_stdin,
        }) => robot_complete(
            cli,
            ctx,
            sc,
            profile,
            redirect_url_file.as_deref(),
            *redirect_url_stdin,
        ),
        Cmd::Mcp(McpCmd::Token(t)) => {
            let dir = profile::config_dir(|k| ctx.env.get(k).cloned())
                .map_err(|m| RobotErr::config(m, "set STRAVA_CONFIG_DIR"))?;
            let (data, _) = mcp_cmd::token(t, &dir, ctx).map_err(robot_fail)?;
            Ok((data, json!({"operation": "mcp token"})))
        }
        Cmd::Mcp(McpCmd::Serve(_)) => unreachable!("handled in run"),
        Cmd::Auth(_) => Err(RobotErr::config(
            "this auth command manages the keyring/config and is not available in robot mode",
            "run it without --robot-mode; robot mode only supports `auth status`",
        )),
        Cmd::Api { args } => {
            let reg = registry::load();
            let first = args.first().ok_or_else(|| {
                RobotErr::new(
                    "usage",
                    exit::USAGE,
                    "missing api subcommand or operation id",
                    "use `api list`",
                )
            })?;
            match first.as_str() {
                "list" => Ok((list_json(&reg), json!({"operation": "api list"}))),
                "describe" => {
                    let id = args.get(1).ok_or_else(|| {
                        robot_fail(usage("usage: strava api describe <operation-id>".into()))
                    })?;
                    let op = find(&reg, id).map_err(robot_fail)?;
                    Ok((
                        describe_json(&reg, op),
                        json!({"operation": "api describe"}),
                    ))
                }
                id => {
                    let (op, prepared) =
                        prepare_op(&reg, id, &args[1..], ctx.stdin).map_err(robot_fail)?;
                    robot_call(cli, ctx, sc, prepared, Some(op))
                }
            }
        }
        Cmd::Request {
            method,
            path,
            query,
            form,
            file,
            json,
        } => {
            let j = json
                .as_deref()
                .map(|s| read_json(s, ctx.stdin))
                .transpose()
                .map_err(|m| robot_fail(usage(m)))?;
            let prepared = request::build_raw(method, path, query, j.as_deref(), form, file)
                .map_err(|m| robot_fail(usage(m)))?;
            robot_call(cli, ctx, sc, prepared, None)
        }
    }
}

/// Selected profile name, with the collision check across every name we know of.
fn robot_profile(cli: &Cli, ctx: &Ctx, positional: Option<&str>) -> Result<String, RobotErr> {
    let cfg = match profile::config_dir(|k| ctx.env.get(k).cloned()) {
        Ok(d) => Config::load(&profile::config_path(&d)).map_err(|m| {
            RobotErr::config(
                m,
                "fix or remove the profile file; robot mode does not need one",
            )
        })?,
        Err(_) => Config::default(),
    };
    let env_profile = ctx.env.get("STRAVA_PROFILE").map(String::as_str);
    let name = positional
        .or(cli.profile.as_deref())
        .filter(|s| !s.is_empty())
        .or(env_profile.filter(|s| !s.is_empty()))
        .or(cfg.default.as_deref())
        .ok_or_else(|| {
            RobotErr::config(
                "no profile selected",
                "pass --profile <name> or set STRAVA_PROFILE",
            )
        })?;
    profile::validate_name(name)
        .map_err(|m| RobotErr::new("usage", exit::USAGE, m, "use --profile"))?;
    let known = cfg
        .profiles
        .keys()
        .map(String::as_str)
        .chain(positional)
        .chain(cli.profile.as_deref())
        .chain(env_profile)
        .chain(cfg.default.as_deref());
    robot::check_collision(name, known)?;
    Ok(name.to_string())
}

fn robot_status(cli: &Cli, ctx: &mut Ctx, sc: &Scrubber) -> Result<RobotOk, RobotErr> {
    let name = robot_profile(cli, ctx, None)?;
    let suffix = robot::normalize_profile(&name);
    let var = |f: &str| robot::var_name(f, &suffix);
    let set = |f: &str| ctx.env.get(&var(f)).is_some_and(|v| !v.trim().is_empty());
    if let Some(v) = ctx.env.get(&var("CLIENT_SECRET")) {
        sc.add(v.trim());
    }
    let origin = robot::origin(&ctx.env, &suffix)?;
    let path = robot::state_path(&ctx.env, &suffix)?;
    let st = robot::read_state(&path)?.unwrap_or_default();
    let (tokens, pending) = (st.tokens, st.pending);
    let blob = &tokens;
    let missing: Vec<String> = ["CLIENT_ID", "CLIENT_SECRET"]
        .into_iter()
        .filter(|f| !set(f))
        .map(var)
        .collect();
    let state = match &blob {
        Some(b) if oauth::now() >= b.expires_at => "access-token-expired",
        Some(_) => "logged-in",
        None if pending.is_some() => "pending-authorization",
        None => "not-authorized",
    };
    let mut data = json!({
        "profile": name, "credential_source": "env", "state": state,
        "origin": transport::normalize(&origin),
        "client_id": ctx.env.get(&var("CLIENT_ID")).map(|s| s.trim()),
        "state_file": path.display().to_string(), "state_file_exists": path.exists(),
        "missing_env": missing,
    });
    if let Some(p) = &pending {
        data["pending_authorization_expires_in"] = json!(p.expires_at as i64 - oauth::now() as i64);
    }
    if let Some(b) = tokens {
        data["granted_scopes"] = json!(b.scope);
        data["athlete_id"] = json!(b.athlete_id);
        data["access_token_expires_at"] = json!(b.expires_at);
        data["access_token_expires_in"] = json!(b.expires_at as i64 - oauth::now() as i64);
    }
    Ok((data, json!({"operation": "auth status"})))
}

fn robot_call(
    cli: &Cli,
    ctx: &mut Ctx,
    sc: &Scrubber,
    req: Prepared,
    op: Option<&Operation>,
) -> Result<RobotOk, RobotErr> {
    let name = robot_profile(cli, ctx, None)?;
    let creds = robot::Creds::load(&ctx.env, &name, sc)?;
    let r = robot::RobotRefresher::new(&creds, &ctx.env, sc)?;
    let mut token = r.access_token()?;
    let mut resp = send(&creds.origin, &req, &token).map_err(robot_fail)?;
    if resp.status == 401 {
        token = r.force_refresh(&token)?;
        resp = send(&creds.origin, &req, &token).map_err(robot_fail)?;
    }
    let rl = RateLimit::from_headers(&resp.headers);
    if cli.verbose && !rl.is_empty() {
        let _ = writeln!(ctx.err, "rate-limit: {}", rl.summary());
    }
    let mut meta = json!({"operation": op.map_or("request", |o| o.id.as_str()),
        "profile": name, "http_status": resp.status, "rate_limit": rl.to_json()});
    if let Ok(u) = Url::parse(&format!("http://x{}", req.target)) {
        let q = |k: &str| {
            u.query_pairs()
                .find(|(a, _)| a == k)
                .map(|(_, v)| v.into_owned())
        };
        if q("page").is_some() || q("per_page").is_some() {
            meta["pagination"] = json!({"page": q("page"), "per_page": q("per_page")});
        }
    }
    if (200..300).contains(&resp.status) {
        return Ok((robot_data(cli, &resp, op)?, meta));
    }
    let detail = server_message(&resp);
    let (kind, code, msg, hint) = match resp.status {
        401 => ("auth", exit::AUTH, "401 Unauthorized: access token rejected even after refresh".to_string(), "re-seed the refresh token"),
        403 => ("scope", exit::SCOPE, format!("403 Forbidden: the grant lacks a required scope ({}) or the resource is not accessible. {detail}", op.map_or("see Strava docs".into(), |o| any_of(&o.scopes))), "re-authorize the app with the needed scope, then re-seed"),
        404 => ("not_found", exit::NOT_FOUND, format!("404 Not Found (or not visible to this token): {detail}"), "check the ids"),
        429 => ("rate_limit", exit::RATE_LIMITED, format!("429 Too Many Requests. {}", rl.summary()), "15-minute limits reset at :00/:15/:30/:45, daily at 00:00 UTC"),
        500..=599 => ("server", exit::SERVER, format!("{} server error from Strava: {detail}", resp.status), "retry with backoff"),
        s => ("usage", exit::CLIENT, format!("HTTP {s}: {detail}"), "fix the request parameters"),
    };
    let mut e = RobotErr::new(kind, code, msg, hint);
    e.http_status = Some(resp.status);
    Err(e)
}

fn robot_data(cli: &Cli, r: &Response, op: Option<&Operation>) -> Result<Value, RobotErr> {
    use sha2::{Digest, Sha256};
    if let Some(f) = &cli.out_file {
        std::fs::write(f, &r.body).map_err(|e| {
            RobotErr::config(
                format!("cannot write {}: {e}", f.display()),
                "check the path",
            )
        })?;
        let sha: String = Sha256::digest(&r.body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        return Ok(
            json!({"path": f.display().to_string(), "size": r.body.len(),
            "sha256": sha, "content_type": r.content_type}),
        );
    }
    if r.body.is_empty() {
        return Ok(Value::Null);
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
        return Ok(v);
    }
    match std::str::from_utf8(&r.body) {
        Ok(s) if !op.is_some_and(|o| o.binary_response) => Ok(json!(s)),
        _ => Err(RobotErr::new(
            "usage",
            exit::USAGE,
            "response is binary",
            "pass --output-file <path> to save it",
        )),
    }
}

fn read_url(
    ctx: &mut Ctx,
    file: Option<&std::path::Path>,
    stdin: bool,
) -> Result<String, RobotErr> {
    let bad = |m: String| {
        RobotErr::new(
            "usage",
            exit::USAGE,
            m,
            "use --redirect-url-file <path> or --redirect-url-stdin",
        )
    };
    match (file, stdin) {
        (Some(f), false) => {
            std::fs::read_to_string(f).map_err(|e| bad(format!("cannot read {}: {e}", f.display())))
        }
        (None, true) => {
            let mut b = String::new();
            ctx.stdin
                .read_to_string(&mut b)
                .map_err(|e| bad(format!("reading stdin: {e}")))?;
            Ok(b)
        }
        _ => Err(bad(
            "give exactly one of --redirect-url-file or --redirect-url-stdin".into(),
        )),
    }
}

fn token_summary(b: &TokenBlob, name: &str) -> Value {
    json!({"authenticated": true, "profile": name, "athlete_id": b.athlete_id,
        "granted_scopes": b.scope, "access_token_expires_at": b.expires_at})
}

/// `auth login`: persist a pending attempt, print the authorize URL. Without `--no-listen`, also
/// bind the loopback callback and finish the exchange. Listen mode prints the URL to stderr
/// (diagnostic) and ONE final envelope on stdout; `--no-listen` prints one envelope and exits.
fn robot_login(
    cli: &Cli,
    ctx: &mut Ctx,
    sc: &Scrubber,
    profile: &str,
    force: bool,
    timeout: u64,
    no_listen: bool,
) -> Result<RobotOk, RobotErr> {
    let name = robot_profile(cli, ctx, Some(profile))?;
    let creds = robot::Creds::load(&ctx.env, &name, sc)?;
    let path = robot::state_path(&ctx.env, &creds.suffix)?;
    let redirect = robot::redirect_uri(&ctx.env, &creds.suffix)?;
    let scopes = robot::scopes(&ctx.env, &creds.suffix)?;
    let pending = robot::begin(&path, &creds, &redirect, timeout)?;
    let url = oauth::authorization_url(
        &creds.origin,
        &creds.client_id,
        &redirect,
        &scopes,
        &pending.state,
        force,
    );
    let mut data = json!({"authorize_url": url.as_str(), "redirect_uri": redirect,
        "expires_in": timeout, "mode": if no_listen { "manual" } else { "listen" }});
    let meta = json!({"operation": "auth login", "profile": name});
    if no_listen {
        data["next"] = json!(format!("open authorize_url, approve, then pass the final redirect URL to `strava auth complete {name} --robot-mode --redirect-url-file <path>` (or --redirect-url-stdin)"));
        return Ok((data, meta));
    }
    let port = Url::parse(&redirect)
        .ok()
        .and_then(|u| u.port())
        .unwrap_or(robot::DEFAULT_REDIRECT_PORT);
    let listener = oauth::bind_callback(port).map_err(|m| {
        RobotErr::config(
            m,
            "free the redirect port, set STRAVA_REDIRECT_PORT_<PROFILE>, or use --no-listen",
        )
    })?;
    let _ = writeln!(ctx.err, "authorize_url: {url}");
    let cb = listener
        .wait(
            &pending.state,
            Instant::now() + Duration::from_secs(timeout),
        )
        .map_err(|m| RobotErr::new("auth", exit::AUTH, m, "run `auth login` again"));
    let cb = match cb {
        Ok(c) => c,
        Err(e) => {
            let _ = robot::take_pending(&path, &creds);
            return Err(e);
        }
    };
    sc.add(cb.code.expose());
    let res = robot::take_pending(&path, &creds)
        .and_then(|_| robot::finish(&path, &creds, &cb.code, cb.scope.as_deref()));
    let ok = res.is_ok();
    cb.finish(ok);
    let b = res?;
    sc.add(&b.access_token);
    sc.add(&b.refresh_token);
    let mut d = token_summary(&b, &name);
    d["authorize_url"] = data["authorize_url"].clone();
    d["redirect_uri"] = data["redirect_uri"].clone();
    d["mode"] = data["mode"].clone();
    Ok((d, meta))
}

fn robot_complete(
    cli: &Cli,
    ctx: &mut Ctx,
    sc: &Scrubber,
    profile: &str,
    file: Option<&std::path::Path>,
    stdin: bool,
) -> Result<RobotOk, RobotErr> {
    let name = robot_profile(cli, ctx, Some(profile))?;
    let raw = read_url(ctx, file, stdin)?;
    let creds = robot::Creds::load(&ctx.env, &name, sc)?;
    let path = robot::state_path(&ctx.env, &creds.suffix)?;
    let _l = robot::lock(&path)?;
    let pending = robot::read_state(&path)?.and_then(|s| s.pending);
    // Validate the URL before consuming the attempt, so a typo does not burn it.
    let (code, scope) = match &pending {
        Some(p) => match robot::parse_redirect(&raw, p, sc) {
            Ok(v) => v,
            Err(e) if e.kind == "usage" => return Err(e),
            Err(e) => {
                let _ = robot::take_pending(&path, &creds);
                return Err(e);
            }
        },
        None => {
            return Err(robot::take_pending(&path, &creds)
                .err()
                .unwrap_or_else(|| RobotErr::config("no pending attempt", "run `auth login`")))
        }
    };
    robot::take_pending(&path, &creds)?;
    let b = robot::finish(&path, &creds, &code, scope.as_deref())?;
    sc.add(&b.access_token);
    sc.add(&b.refresh_token);
    Ok((
        token_summary(&b, &name),
        json!({"operation": "auth complete", "profile": name}),
    ))
}
