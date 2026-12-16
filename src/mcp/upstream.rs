//! The server's single Strava grant, plus the typed error every tool failure maps to.

use crate::oauth;
use crate::ratelimit::RateLimit;
use crate::refresh::Refresher;
use crate::robot::{self, RobotErr, RobotRefresher, Scrubber};
use serde_json::{json, Value};
use std::sync::Mutex;
use url::Url;

/// Typed tool failure: `auth`, `scope`, `not_found`, `rate_limit`, `server`, `transport`
/// (plus `usage`, `forbidden`, `unsupported`, `config` raised by the server itself).
#[derive(Clone, Debug)]
pub struct ToolErr {
    pub kind: &'static str,
    pub message: String,
    pub http_status: Option<u16>,
    pub retry_after: Option<u64>,
}

impl ToolErr {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        ToolErr {
            kind,
            message: message.into(),
            http_status: None,
            retry_after: None,
        }
    }
    pub fn retryable(&self) -> bool {
        matches!(self.kind, "rate_limit" | "server" | "transport")
    }
    pub fn to_json(&self) -> Value {
        let mut e = json!({"kind": self.kind, "message": self.message,
            "retryable": self.retryable(), "http_status": self.http_status});
        if let Some(s) = self.retry_after {
            e["retry_after_seconds"] = json!(s);
        }
        json!({"error": e})
    }
}

impl From<RobotErr> for ToolErr {
    fn from(e: RobotErr) -> Self {
        ToolErr {
            kind: e.kind,
            message: if e.hint.is_empty() {
                e.message
            } else {
                format!("{} ({})", e.message, e.hint)
            },
            http_status: e.http_status,
            retry_after: None,
        }
    }
}

/// What the server knows about the grant (never the tokens).
#[derive(Clone, Debug, Default)]
pub struct GrantInfo {
    pub scopes: Vec<String>,
    pub athlete_id: Option<u64>,
}

pub trait Upstream: Sync {
    fn profile(&self) -> &str;
    fn origin(&self) -> &Url;
    fn grant_info(&self) -> GrantInfo;
    /// A valid access token, renewed if needed. At most one renewal runs at a time.
    fn access_token(&self) -> Result<String, ToolErr>;
    /// After a 401 for `stale`: reuse a token somebody else already renewed, else renew.
    fn force_refresh(&self, stale: &str) -> Result<String, ToolErr>;
    fn scrub(&self, text: &str) -> String;
}

fn string_err(m: String) -> ToolErr {
    if m.starts_with("another strava process") || m.starts_with("cannot lock") {
        ToolErr::new("transport", m)
    } else {
        ToolErr::new("auth", m)
    }
}

/// Keyring profile. The in-process gate makes concurrent clients queue behind one renewal; the
/// refresher's file lock covers other processes.
pub struct KeyringUpstream<'a> {
    pub refresher: Refresher<'a>,
    gate: Mutex<()>,
}

impl<'a> KeyringUpstream<'a> {
    pub fn new(refresher: Refresher<'a>) -> Self {
        KeyringUpstream {
            refresher,
            gate: Mutex::new(()),
        }
    }
}

impl Upstream for KeyringUpstream<'_> {
    fn profile(&self) -> &str {
        &self.refresher.name
    }
    fn origin(&self) -> &Url {
        &self.refresher.origin
    }
    fn grant_info(&self) -> GrantInfo {
        self.refresher
            .load()
            .map(|b| GrantInfo {
                scopes: b.scope,
                athlete_id: b.athlete_id,
            })
            .unwrap_or_default()
    }
    fn access_token(&self) -> Result<String, ToolErr> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.refresher.access_token().map_err(string_err)
    }
    fn force_refresh(&self, stale: &str) -> Result<String, ToolErr> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.refresher.force_refresh(stale).map_err(string_err)
    }
    fn scrub(&self, text: &str) -> String {
        text.to_string()
    }
}

/// `--robot-mode`: namespaced env credentials and the file-backed state.
pub struct RobotUpstream<'a> {
    refresher: RobotRefresher<'a>,
    creds: &'a robot::Creds,
    sc: &'a Scrubber,
    gate: Mutex<()>,
}

impl<'a> RobotUpstream<'a> {
    pub fn new(creds: &'a robot::Creds, refresher: RobotRefresher<'a>, sc: &'a Scrubber) -> Self {
        RobotUpstream {
            refresher,
            creds,
            sc,
            gate: Mutex::new(()),
        }
    }
}

impl Upstream for RobotUpstream<'_> {
    fn profile(&self) -> &str {
        &self.creds.name
    }
    fn origin(&self) -> &url::Url {
        &self.creds.origin
    }
    fn grant_info(&self) -> GrantInfo {
        robot::read_state(&self.refresher.path)
            .ok()
            .flatten()
            .and_then(|s| s.tokens)
            .map(|b| GrantInfo {
                scopes: b.scope,
                athlete_id: b.athlete_id,
            })
            .unwrap_or_default()
    }
    fn access_token(&self) -> Result<String, ToolErr> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.refresher.access_token().map_err(Into::into)
    }
    fn force_refresh(&self, stale: &str) -> Result<String, ToolErr> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.refresher.force_refresh(stale).map_err(Into::into)
    }
    fn scrub(&self, text: &str) -> String {
        self.sc.apply(text)
    }
}

/// 15-minute limits reset at :00/:15/:30/:45 UTC.
pub fn seconds_to_next_window() -> u64 {
    900 - oauth::now() % 900
}

#[derive(Clone, Debug)]
pub struct UpOk {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub rate_limit: RateLimit,
}

pub type UpOutcome = Result<UpOk, ToolErr>;
