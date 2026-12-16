//! Command-line front end. Everything environmental (env, keyring, browser, stdio) is injected
//! through `Ctx` so tests can drive the real code paths against a mock server.

use crate::credstore::{CredentialStore, Kind, Secret};
use crate::oauth::{self, TokenBlob};
use crate::profile::{self, Config, Profile};
use crate::ratelimit::RateLimit;
use crate::refresh::Refresher;
use crate::registry::{self, Operation};
use crate::request;
use crate::transport::{self, Error as TError, Prepared, Response};
use clap::{Parser, Subcommand, ValueEnum};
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
    #[arg(long = "out-file", global = true)]
    out_file: Option<PathBuf>,
    /// Always print rate-limit usage to stderr
    #[arg(short, long, global = true)]
    verbose: bool,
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
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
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
        AuthCmd::Login {
            profile,
            force_approval,
            replace_secret,
            timeout,
        } => {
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
            let rows: Vec<Value> = reg
                .operations
                .iter()
                .map(|o| {
                    json!({
                "id": o.id, "method": o.method, "path": o.path, "tag": o.tag,
                "summary": o.summary, "scopes": o.scopes})
                })
                .collect();
            let _ = writeln!(
                ctx.out,
                "{}",
                serde_json::to_string_pretty(&rows).map_err(gen)?
            );
            Ok(())
        }
        "describe" => {
            let id = args
                .get(1)
                .ok_or_else(|| usage("usage: strava api describe <operation-id>".into()))?;
            let op = find(&reg, id)?;
            let params: Vec<Value> = op
                .params()
                .map(|(loc, p)| {
                    json!({
                "name": p.name, "in": loc, "type": p.ty, "required": p.required,
                "file": p.file, "description": p.description})
                })
                .collect();
            let v = json!({"id": op.id, "method": op.method, "path": format!("{}{}", reg.base_path, op.path),
                "summary": op.summary, "description": op.description, "parameters": params,
                "json_body": op.body.as_ref().map(|b| json!({"required": b.required})),
                "body_kind": op.body_kind, "required_scopes_any_of": op.scopes,
                "binary_response": op.binary_response, "spec_quirks": op.quirks});
            let _ = writeln!(
                ctx.out,
                "{}",
                serde_json::to_string_pretty(&v).map_err(gen)?
            );
            Ok(())
        }
        id => {
            let op = find(&reg, id)?;
            let mut stdin_json = |s: &str| read_json(s, ctx.stdin);
            let parsed = request::parse_args(op, &args[1..], &mut stdin_json).map_err(usage)?;
            let prepared = request::build(op, &parsed).map_err(usage)?;
            call(cli, ctx, dir, path, prepared, Some(op))
        }
    }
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

fn server_message(r: &Response) -> String {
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
