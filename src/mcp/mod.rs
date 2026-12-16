//! `strava mcp`: an MCP server holding the single Strava grant so agents never see credentials.

pub mod audit;
pub mod core;
pub mod http;
pub mod limits;
pub mod schema;
pub mod tokens;
pub mod upstream;

use self::core::{Caller, Config, Core};
use self::tokens::{Grant, TokenStore};
use self::upstream::Upstream;
use serde_json::Value;
use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Set by SIGINT/SIGTERM; the HTTP accept loop and the stdio loop both stop on it.
pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    // SAFETY: the handler only performs an atomic store, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
}

/// Options resolved from the command line.
pub struct ServeOpts {
    pub allow_write: bool,
    pub listen: Option<SocketAddr>,
    pub tls: Option<(PathBuf, PathBuf)>,
    pub insecure_plaintext: bool,
    pub max_clients: usize,
    pub allow_origins: Vec<String>,
    pub allow_hosts: Vec<String>,
    pub token_file: PathBuf,
    pub audit_file: Option<PathBuf>,
    pub cache_ttl: Duration,
    pub limit_15min: u64,
    pub limit_day: u64,
    pub max_body: usize,
    pub session_idle: Duration,
}

impl ServeOpts {
    fn core_config(&self) -> Config {
        Config {
            allow_write: self.allow_write,
            cache_ttl: self.cache_ttl,
            limit_15min: self.limit_15min,
            limit_day: self.limit_day,
            max_body: self.max_body,
            session_idle: self.session_idle,
            max_clients: self.max_clients,
        }
    }
}

/// stdio transport: newline-delimited JSON-RPC on `input`/`output`, nothing else on `output`.
pub fn serve_stdio(
    core: &Core,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), String> {
    let caller = Caller {
        name: "stdio".into(),
        grant: Grant::All,
    };
    let max = core.cfg.max_body;
    let mut reader = std::io::BufReader::new(input);
    let mut legacy = false;
    let mut emit = |v: &Value| -> Result<(), String> {
        writeln!(output, "{v}")
            .and_then(|()| output.flush())
            .map_err(|e| format!("cannot write to stdout: {e}"))
    };
    loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut line = Vec::new();
        let n = (&mut reader)
            .take(max as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        if n == 0 {
            return Ok(()); // EOF: the client is done
        }
        if line.len() > max && !line.ends_with(b"\n") {
            // oversized: discard the remainder of the line, then report
            let mut sink = Vec::new();
            loop {
                sink.clear();
                let n = (&mut reader)
                    .take(64 * 1024)
                    .read_until(b'\n', &mut sink)
                    .map_err(|e| e.to_string())?;
                if n == 0 || sink.ends_with(b"\n") {
                    break;
                }
            }
            emit(&error_line(-32600, "message too large"))?;
            continue;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let msg: Value = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(_) => {
                emit(&error_line(-32700, "parse error"))?;
                continue;
            }
        };
        let rpc = core.handle(&caller, &msg, legacy, None);
        if rpc.initialized {
            legacy = true;
        }
        if let Some(b) = rpc.body {
            emit(&b)?;
        }
    }
}

fn error_line(code: i64, msg: &str) -> Value {
    serde_json::json!({"jsonrpc": "2.0", "id": null, "error": {"code": code, "message": msg}})
}

/// Run the server on stdio or HTTP until EOF / signal.
pub fn serve(
    up: &dyn Upstream,
    opts: &ServeOpts,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<(), String> {
    let audit = audit::Audit::new(true, opts.audit_file.as_deref())?;
    let Some(addr) = opts.listen else {
        let core = Core::new(up, opts.core_config(), audit, None);
        let _ = writeln!(
            stderr,
            "strava mcp: stdio server for profile `{}` ({})",
            up.profile(),
            if opts.allow_write {
                "writes enabled"
            } else {
                "read-only"
            }
        );
        return serve_stdio(&core, stdin, stdout);
    };
    http::check_bind(addr, opts.tls.is_some(), opts.insecure_plaintext)?;
    let tls = opts
        .tls
        .as_ref()
        .map(|(c, k)| http::tls_config(c, k))
        .transpose()?;
    let tokens = TokenStore::new(opts.token_file.clone());
    if tokens.list()?.is_empty() {
        let _ = writeln!(
            stderr,
            "warning: no client tokens in {}; create one with `strava mcp token create <name>`",
            tokens.path().display()
        );
    }
    let core = Core::new(up, opts.core_config(), audit, Some(&tokens));
    let (listener, bound) = http::bind(addr)?;
    let cfg = http::HttpConfig::new(
        bound,
        opts.allow_origins.clone(),
        opts.allow_hosts.clone(),
        opts.max_clients,
    );
    let server = http::Server {
        core: &core,
        tokens: &tokens,
        cfg,
        sessions: http::Sessions::new(opts.session_idle, opts.max_clients),
        shutdown: &SHUTDOWN,
    };
    let _ = writeln!(
        stderr,
        "strava mcp: listening on {}://{bound}/mcp for profile `{}` ({})",
        if tls.is_some() { "https" } else { "http" },
        up.profile(),
        if opts.allow_write {
            "writes enabled"
        } else {
            "read-only"
        }
    );
    install_signal_handlers();
    server.run(&listener, tls)
}
