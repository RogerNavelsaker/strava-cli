//! `strava mcp serve` and `strava mcp token ...`.

use super::{exit, gen, robot_profile, select, usage, Cli, Cmd, Ctx, Fail, Res};
use crate::mcp::tokens::{self, Grant, TokenStore};
use crate::mcp::upstream::{KeyringUpstream, RobotUpstream};
use crate::mcp::{self, http, ServeOpts};
use crate::profile::{self, Config};
use crate::refresh::Refresher;
use crate::registry;
use crate::robot::{self, Scrubber};
use crate::transport;
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Subcommand)]
pub(super) enum McpCmd {
    /// Serve the Strava operations as MCP tools (stdio by default, `--listen` for HTTP)
    Serve(ServeArgs),
    /// Manage client tokens for the HTTP transport
    #[command(subcommand)]
    Token(TokenCmd),
}

#[derive(Args)]
pub(super) struct ServeArgs {
    /// Expose read operations only (the default)
    #[arg(long, conflicts_with = "allow_write")]
    read_only: bool,
    /// Also expose write operations (PUT/POST/DELETE) to clients whose token grants them
    #[arg(long)]
    allow_write: bool,
    /// Serve Streamable HTTP on this address instead of stdio, e.g. 127.0.0.1:8787
    #[arg(long)]
    listen: Option<String>,
    #[arg(long, requires = "tls_key", requires = "listen")]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert", requires = "listen")]
    tls_key: Option<PathBuf>,
    /// Allow a non-loopback bind without TLS (only behind a trusted reverse proxy or tailnet)
    #[arg(long, requires = "listen")]
    insecure_allow_plaintext: bool,
    /// Maximum concurrent client sessions
    #[arg(long, default_value_t = 16)]
    max_clients: usize,
    /// Browser origin allowed to call the server (repeatable; none by default)
    #[arg(long = "allow-origin")]
    allow_origin: Vec<String>,
    /// Extra Host header name to accept, e.g. a reverse-proxy domain (repeatable)
    #[arg(long = "allow-host")]
    allow_host: Vec<String>,
    /// Client token file (default: <config dir>/mcp-tokens.json)
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Also append the JSON-lines audit log to this file (0600)
    #[arg(long)]
    audit_file: Option<PathBuf>,
    /// Cache identical GET results this long (0 disables)
    #[arg(long, default_value_t = 5)]
    cache_ttl_secs: u64,
    /// Local budget of Strava requests per 15-minute window, shared fairly by all clients
    #[arg(long, default_value_t = 100)]
    rate_limit_15min: u64,
    /// Local budget of Strava requests per day
    #[arg(long, default_value_t = 1000)]
    rate_limit_day: u64,
    /// Largest accepted request body in bytes
    #[arg(long, default_value_t = 8 * 1024 * 1024)]
    max_body_bytes: usize,
    /// Drop idle sessions after this many seconds
    #[arg(long, default_value_t = 1800)]
    session_idle_secs: u64,
}

#[derive(Subcommand)]
pub(super) enum TokenCmd {
    /// Create a client token; it is printed once and only its hash is stored
    Create {
        name: String,
        /// `read`, `all`, or comma-separated operation ids
        #[arg(long, default_value = "read")]
        tools: String,
        /// Lifetime such as 30d, 12h (default: no expiry)
        #[arg(long)]
        expires: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// List tokens (names, grants, expiry; never the secrets)
    List {
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Revoke a token (a running server notices on the next request)
    Revoke {
        name: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
}

fn token_path(over: Option<&PathBuf>, dir: &Path) -> PathBuf {
    over.cloned().unwrap_or_else(|| tokens::default_path(dir))
}

/// Returns (machine data, human text).
pub(super) fn token(t: &TokenCmd, dir: &Path, ctx: &mut Ctx) -> Res<(Value, String)> {
    match t {
        TokenCmd::Create {
            name,
            tools,
            expires,
            token_file,
        } => {
            let grant = Grant::parse(tools, &registry::load()).map_err(usage)?;
            let ttl = expires
                .as_deref()
                .map(tokens::parse_duration)
                .transpose()
                .map_err(usage)?;
            let store = TokenStore::new(token_path(token_file.as_ref(), dir));
            let secret = store.create(name, grant.clone(), ttl).map_err(gen)?;
            let _ = writeln!(
                ctx.err,
                "token `{name}` created (tools: {}). This is the only time it is shown; store it in your agent's secret store.",
                grant.describe()
            );
            let data = json!({"name": name, "tools": grant.describe(), "expires_in": ttl,
                "token": secret, "token_file": store.path().display().to_string()});
            Ok((data, secret))
        }
        TokenCmd::List { token_file } => {
            let store = TokenStore::new(token_path(token_file.as_ref(), dir));
            let entries = store.list().map_err(gen)?;
            let text = entries
                .iter()
                .map(|e| {
                    format!(
                        "{}\ttools={}\tcreated={}\texpires={}\tlast_used={}",
                        e.name,
                        e.tools.describe(),
                        e.created_at,
                        e.expires_at.map_or("never".into(), |x| x.to_string()),
                        e.last_used.map_or("never".into(), |x| x.to_string())
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            let data = Value::Array(
                entries
                    .iter()
                    .map(|e| {
                        json!({"name": e.name, "tools": e.tools.describe(),
                            "created_at": e.created_at, "expires_at": e.expires_at,
                            "last_used": e.last_used})
                    })
                    .collect(),
            );
            Ok((data, text))
        }
        TokenCmd::Revoke { name, token_file } => {
            let store = TokenStore::new(token_path(token_file.as_ref(), dir));
            if store.revoke(name).map_err(gen)? {
                Ok((json!({"revoked": name}), format!("revoked `{name}`")))
            } else {
                Err(Fail(exit::NOT_FOUND, format!("no token named `{name}`")))
            }
        }
    }
}

fn opts(a: &ServeArgs, dir: &Path) -> Res<ServeOpts> {
    let listen = a
        .listen
        .as_deref()
        .map(http::parse_listen)
        .transpose()
        .map_err(usage)?;
    if a.max_clients == 0 {
        return Err(usage("--max-clients must be at least 1".into()));
    }
    Ok(ServeOpts {
        allow_write: a.allow_write,
        listen,
        tls: a.tls_cert.clone().zip(a.tls_key.clone()),
        insecure_plaintext: a.insecure_allow_plaintext,
        max_clients: a.max_clients,
        allow_origins: a.allow_origin.clone(),
        allow_hosts: a.allow_host.clone(),
        token_file: token_path(a.token_file.as_ref(), dir),
        audit_file: a.audit_file.clone(),
        cache_ttl: Duration::from_secs(a.cache_ttl_secs),
        limit_15min: a.rate_limit_15min,
        limit_day: a.rate_limit_day,
        max_body: a.max_body_bytes,
        session_idle: Duration::from_secs(a.session_idle_secs),
    })
}

/// stdout belongs to the protocol in stdio mode, so failures go to stderr (as one JSON line in
/// robot mode) and the exit status carries the class.
pub(super) fn serve(cli: &Cli, ctx: &mut Ctx) -> u8 {
    let Cmd::Mcp(McpCmd::Serve(a)) = &cli.cmd else {
        return exit::FAILURE;
    };
    match serve_inner(cli, a, ctx) {
        Ok(()) => exit::OK,
        Err(Fail(code, m)) => {
            if cli.robot_mode {
                let e = json!({"ok": false, "error": {"kind": "config", "message": m,
                    "exit_code": code, "retryable": false}});
                let _ = writeln!(ctx.err, "{e}");
            } else {
                let _ = writeln!(ctx.err, "error: {m}");
            }
            code
        }
    }
}

fn serve_inner(cli: &Cli, a: &ServeArgs, ctx: &mut Ctx) -> Res<()> {
    let get = |k: &str| ctx.env.get(k).cloned();
    let dir = profile::config_dir(get).map_err(gen)?;
    let o = opts(a, &dir)?;
    let store = ctx.store;
    if cli.robot_mode {
        let sc = Scrubber::default();
        let fail = |e: robot::RobotErr| Fail(e.code, format!("{} ({})", e.message, e.hint));
        let name = {
            // same profile resolution and collision check as the other robot commands
            let c = Ctx {
                env: ctx.env.clone(),
                store,
                interactive: false,
                browser: None,
                stdin: &mut std::io::empty(),
                out: &mut std::io::sink(),
                err: &mut std::io::sink(),
            };
            robot_profile(cli, &c, None).map_err(fail)?
        };
        let creds = robot::Creds::load(&ctx.env, &name, &sc).map_err(fail)?;
        let refresher = robot::RobotRefresher::new(&creds, &ctx.env, &sc).map_err(fail)?;
        let up = RobotUpstream::new(&creds, refresher, &sc);
        return run(&up, &o, &mut *ctx.stdin, &mut *ctx.out, &mut *ctx.err);
    }
    let cfg = Config::load(&profile::config_path(&dir)).map_err(gen)?;
    let (name, p) = select(cli, ctx, &cfg)?;
    let origin = super::origin(ctx)?;
    transport::validate_origin(origin.as_str()).map_err(gen)?;
    let r = Refresher {
        store,
        origin,
        name,
        client_id: p.client_id,
        lock_dir: dir,
    };
    let up = KeyringUpstream::new(r);
    run(&up, &o, &mut *ctx.stdin, &mut *ctx.out, &mut *ctx.err)
}

fn run(
    up: &dyn mcp::upstream::Upstream,
    o: &ServeOpts,
    stdin: &mut dyn std::io::Read,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> Res<()> {
    // fail fast: not logged in / unusable credentials
    up.access_token().map_err(|e| Fail(exit::AUTH, e.message))?;
    mcp::serve(up, o, stdin, out, err).map_err(|m| Fail(exit::REFUSED, m))
}
