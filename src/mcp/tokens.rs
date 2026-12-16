//! Client tokens for the network transport. A token is 256 random bits (base64url); only its
//! SHA-256 digest is ever stored. The file is 0600, rewritten atomically under an exclusive lock
//! so `strava mcp token ...` and a running server can both edit it.

use crate::oauth;
use crate::registry::{Operation, Registry};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

/// Persist `last_used` at most this often per server (seconds).
const FLUSH_EVERY: u64 = 60;

/// Which tools a client token may call (always intersected with the server's own policy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    Read,
    All,
    Ops(Vec<String>),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum GrantRepr {
    Word(String),
    Ops(Vec<String>),
}

impl Serialize for Grant {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Grant::Read => GrantRepr::Word("read".into()),
            Grant::All => GrantRepr::Word("all".into()),
            Grant::Ops(v) => GrantRepr::Ops(v.clone()),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for Grant {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match GrantRepr::deserialize(d)? {
            GrantRepr::Word(w) if w == "read" => Ok(Grant::Read),
            GrantRepr::Word(w) if w == "all" => Ok(Grant::All),
            GrantRepr::Word(w) => Err(serde::de::Error::custom(format!("bad tool grant `{w}`"))),
            GrantRepr::Ops(v) => Ok(Grant::Ops(v)),
        }
    }
}

pub fn is_write(op: &Operation) -> bool {
    op.method != "GET"
}

impl Grant {
    /// `read`, `all`, or a comma-separated list of operation ids (validated against `reg`).
    pub fn parse(spec: &str, reg: &Registry) -> Result<Grant, String> {
        match spec.trim() {
            "read" => Ok(Grant::Read),
            "all" => Ok(Grant::All),
            list => {
                let ids: Vec<String> = list
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if ids.is_empty() {
                    return Err("--tools needs `read`, `all` or operation ids".into());
                }
                if let Some(bad) = ids
                    .iter()
                    .find(|i| !reg.operations.iter().any(|o| &o.id == *i))
                {
                    return Err(format!(
                        "unknown operation `{bad}` in --tools (see `strava api list`)"
                    ));
                }
                Ok(Grant::Ops(ids))
            }
        }
    }

    pub fn permits(&self, op: &Operation) -> bool {
        match self {
            Grant::Read => !is_write(op),
            Grant::All => true,
            Grant::Ops(v) => v.iter().any(|i| i == &op.id),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Grant::Read => "read".into(),
            Grant::All => "all".into(),
            Grant::Ops(v) => v.join(","),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    /// Lowercase hex SHA-256 of the token.
    pub hash: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub tools: Grant,
    pub last_used: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    tokens: Vec<Entry>,
}

/// An authenticated client.
#[derive(Clone, Debug)]
pub struct Client {
    pub name: String,
    pub grant: Grant,
    /// Binds sessions to this exact token (not just the name).
    pub fingerprint: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    Invalid,
    Expired,
}

/// Constant-time equality (no early exit on the first differing byte).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `30d`, `12h`, `45m`, `90s` or a bare number of seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('d') => (&s[..s.len() - 1], 86_400),
        Some('h') => (&s[..s.len() - 1], 3_600),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('s') => (&s[..s.len() - 1], 1),
        _ => (s, 1),
    };
    num.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("invalid duration `{s}` (use e.g. 30d, 12h, 45m)"))
}

pub fn default_path(dir: &Path) -> PathBuf {
    dir.join("mcp-tokens.json")
}

struct Cached {
    stamp: Option<(SystemTime, u64)>,
    entries: Vec<Entry>,
    pending: HashMap<String, u64>,
    last_flush: u64,
}

pub struct TokenStore {
    path: PathBuf,
    cache: Mutex<Cached>,
}

fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

impl TokenStore {
    pub fn new(path: PathBuf) -> Self {
        TokenStore {
            path,
            cache: Mutex::new(Cached {
                stamp: None,
                entries: Vec::new(),
                pending: HashMap::new(),
                last_flush: oauth::now(),
            }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_file(&self) -> Result<FileData, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FileData::default()),
            Err(e) => return Err(format!("cannot read {}: {e}", self.path.display())),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "refusing {}: mode {:o} lets other users read it; run `chmod 600`",
                    self.path.display(),
                    mode & 0o777
                ));
            }
        }
        serde_json::from_str(&text)
            .map_err(|e| format!("{} is not valid: {e}", self.path.display()))
    }

    fn write_file(&self, data: &FileData) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        let body = serde_json::to_vec_pretty(data).map_err(|e| e.to_string())?;
        f.write_all(&body)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| format!("cannot replace {}: {e}", self.path.display()))
    }

    /// Exclusive lock around read-modify-write (a sibling `.lock` file).
    fn locked<T>(&self, f: impl FnOnce(&mut FileData) -> Result<T, String>) -> Result<T, String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path.with_extension("json.lock"))
            .map_err(|e| format!("cannot lock token file: {e}"))?;
        lock.lock()
            .map_err(|e| format!("cannot lock token file: {e}"))?;
        let mut data = self.read_file()?;
        let out = f(&mut data)?;
        self.write_file(&data)?;
        Ok(out)
    }

    /// Create a token; returns the plaintext, which is never stored.
    pub fn create(
        &self,
        name: &str,
        grant: Grant,
        expires_in: Option<u64>,
    ) -> Result<String, String> {
        crate::profile::validate_name(name)
            .map_err(|_| format!("invalid client name `{name}`: use 1-64 of A-Z a-z 0-9 . _ -"))?;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| format!("no secure randomness: {e}"))?;
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let now = oauth::now();
        let entry = Entry {
            name: name.to_string(),
            hash: hash_token(&token),
            created_at: now,
            expires_at: expires_in.map(|s| now.saturating_add(s)),
            tools: grant,
            last_used: None,
        };
        self.locked(|d| {
            if d.tokens.iter().any(|t| t.name == name) {
                return Err(format!(
                    "a token named `{name}` already exists; revoke it first"
                ));
            }
            d.version = 1;
            d.tokens.push(entry);
            Ok(())
        })?;
        Ok(token)
    }

    pub fn revoke(&self, name: &str) -> Result<bool, String> {
        self.locked(|d| {
            let before = d.tokens.len();
            d.tokens.retain(|t| t.name != name);
            Ok(d.tokens.len() != before)
        })
    }

    pub fn list(&self) -> Result<Vec<Entry>, String> {
        Ok(self.read_file()?.tokens)
    }

    fn refresh(&self, c: &mut Cached) -> Result<(), String> {
        let st = stamp(&self.path);
        if c.stamp.is_none() || st != c.stamp {
            c.entries = self.read_file()?.tokens;
            c.stamp = st;
        }
        Ok(())
    }

    /// Names of clients whose tokens are currently valid.
    pub fn active_clients(&self, now: u64) -> Vec<String> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if self.refresh(&mut c).is_err() {
            return Vec::new();
        }
        c.entries
            .iter()
            .filter(|e| e.expires_at.is_none_or(|x| x > now))
            .map(|e| e.name.clone())
            .collect()
    }

    pub fn authenticate(&self, presented: Option<&str>, now: u64) -> Result<Client, AuthError> {
        let token = presented
            .filter(|t| !t.is_empty())
            .ok_or(AuthError::Missing)?;
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut c).map_err(|_| AuthError::Invalid)?;
        let h = hash_token(token);
        // compare against every stored hash; never stop at the first match
        let mut found: Option<usize> = None;
        for (i, e) in c.entries.iter().enumerate() {
            if ct_eq(h.as_bytes(), e.hash.as_bytes()) {
                found = Some(i);
            }
        }
        let e = &c.entries[found.ok_or(AuthError::Invalid)?];
        if e.expires_at.is_some_and(|x| x <= now) {
            return Err(AuthError::Expired);
        }
        let client = Client {
            name: e.name.clone(),
            grant: e.tools.clone(),
            fingerprint: e.hash[..16].to_string(),
        };
        c.pending.insert(client.name.clone(), now);
        if now.saturating_sub(c.last_flush) >= FLUSH_EVERY {
            drop(c);
            self.flush_last_used();
        }
        Ok(client)
    }

    /// Persist pending `last_used` stamps (best effort; also called on shutdown).
    pub fn flush_last_used(&self) {
        let pending = {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            c.last_flush = oauth::now();
            std::mem::take(&mut c.pending)
        };
        if pending.is_empty() {
            return;
        }
        let _ = self.locked(|d| {
            for t in &mut d.tokens {
                if let Some(ts) = pending.get(&t.name) {
                    t.last_used = Some(*ts);
                }
            }
            Ok(())
        });
    }
}
