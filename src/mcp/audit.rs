//! JSON-lines audit log: who called what, outcome, duration. Never request bodies, tokens or
//! athlete data.

use crate::oauth;
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

pub struct Audit {
    stderr: bool,
    file: Option<Mutex<std::fs::File>>,
    capture: Option<Mutex<Vec<String>>>,
}

impl Audit {
    pub fn new(stderr: bool, file: Option<&Path>) -> Result<Audit, String> {
        let file = match file {
            Some(p) => {
                let mut o = std::fs::OpenOptions::new();
                o.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                Some(Mutex::new(o.open(p).map_err(|e| {
                    format!("cannot open audit file {}: {e}", p.display())
                })?))
            }
            None => None,
        };
        Ok(Audit {
            stderr,
            file,
            capture: None,
        })
    }

    /// In-memory sink for tests.
    pub fn captured() -> Audit {
        Audit {
            stderr: false,
            file: None,
            capture: Some(Mutex::new(Vec::new())),
        }
    }

    pub fn lines(&self) -> Vec<String> {
        self.capture
            .as_ref()
            .map(|c| c.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .unwrap_or_default()
    }

    fn emit(&self, mut v: Value) {
        v["ts"] = json!(oauth::now());
        let line = v.to_string();
        if self.stderr {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
        if let Some(f) = &self.file {
            let _ = writeln!(f.lock().unwrap_or_else(|e| e.into_inner()), "{line}");
        }
        if let Some(c) = &self.capture {
            c.lock().unwrap_or_else(|e| e.into_inner()).push(line);
        }
    }

    pub fn tool_call(&self, client: &str, tool: &str, status: &str, ms: u128, cache: &str) {
        self.emit(json!({"event": "tool_call", "client": client, "tool": tool,
            "operation": tool, "status": status, "duration_ms": ms as u64, "cache": cache}));
    }

    /// Transport-level events: `auth_failed`, `session_open`, `session_close`, `rejected`.
    pub fn event(&self, event: &str, client: Option<&str>, detail: &str) {
        self.emit(json!({"event": event, "client": client, "detail": detail}));
    }
}
