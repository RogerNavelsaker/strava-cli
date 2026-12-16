//! Access-token supply. Strava access tokens last ~6h and every refresh returns a NEW,
//! single-use refresh token (the old one is invalidated immediately). Renewals are therefore
//! serialized per origin+profile with an exclusive file lock; a process that waited re-reads the
//! keyring and uses what the winner stored. The rotated refresh token and the new access token are
//! written in ONE keyring entry before the new access token is used.

use crate::credstore::{CredentialStore, Kind, Secret};
use crate::oauth::{self, RefreshError, TokenBlob};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use url::Url;

/// Renew when less than this many seconds remain.
pub const SKEW_SECS: u64 = 600;
const LOCK_WAIT: Duration = Duration::from_secs(30);

pub struct Refresher<'a> {
    pub store: &'a dyn CredentialStore,
    pub origin: Url,
    pub name: String,
    pub client_id: String,
    /// Directory for the lock file (no secrets are written there).
    pub lock_dir: PathBuf,
}

enum Renew {
    Transient(String),
    Fatal(String),
}

impl Refresher<'_> {
    fn origin_str(&self) -> String {
        crate::transport::normalize(&self.origin)
    }

    fn relogin(&self) -> String {
        format!("run `strava auth login {}`", self.name)
    }

    pub fn load(&self) -> Result<TokenBlob, String> {
        let t: TokenBlob = self
            .store
            .fetch(Kind::Tokens, &self.origin_str(), &self.name)?
            .map(|s| {
                serde_json::from_str(s.expose()).map_err(|_| {
                    format!(
                        "stored tokens for `{}` are unreadable; {}",
                        self.name,
                        self.relogin()
                    )
                })
            })
            .transpose()?
            .ok_or_else(|| {
                format!(
                    "profile `{}` is not logged in; {}",
                    self.name,
                    self.relogin()
                )
            })?;
        if t.origin != self.origin_str() || t.client_id != self.client_id {
            return Err(format!(
                "stored tokens for `{}` belong to another origin or client; {}",
                self.name,
                self.relogin()
            ));
        }
        Ok(t)
    }

    fn needs_refresh(t: &TokenBlob) -> bool {
        oauth::now().saturating_add(SKEW_SECS) >= t.expires_at
    }

    /// A valid access token, renewed first if it expires within `SKEW_SECS`.
    pub fn access_token(&self) -> Result<String, String> {
        let t = self.load()?;
        if !Self::needs_refresh(&t) {
            return Ok(t.access_token);
        }
        self.renew_locked(None)
    }

    /// After a 401 for `stale`: use a token another process already renewed, else renew now.
    pub fn force_refresh(&self, stale: &str) -> Result<String, String> {
        self.renew_locked(Some(stale))
    }

    fn renew_locked(&self, stale: Option<&str>) -> Result<String, String> {
        let _lock = self.lock()?;
        let t = self.load()?;
        match stale {
            Some(s) if t.access_token != s => return Ok(t.access_token),
            None if !Self::needs_refresh(&t) => return Ok(t.access_token),
            _ => {}
        }
        match self.renew(&t) {
            Ok(a) => Ok(a),
            // A transient failure must not break a token that is still valid (proactive case).
            Err(Renew::Transient(_)) if stale.is_none() && oauth::now() < t.expires_at => {
                Ok(t.access_token)
            }
            Err(Renew::Transient(m) | Renew::Fatal(m)) => Err(m),
        }
    }

    fn lock(&self) -> Result<std::fs::File, String> {
        let fail = |e: &dyn std::fmt::Display| format!("cannot lock token refresh: {e}");
        std::fs::create_dir_all(&self.lock_dir).map_err(|e| fail(&e))?;
        let id: String = Sha256::digest(format!("{}|{}", self.origin_str(), self.name).as_bytes())
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.lock_dir.join(format!("oauth-{}.lock", &id[..24])))
            .map_err(|e| fail(&e))?;
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(format!(
                        "another strava process is refreshing the token for `{}`; retry shortly",
                        self.name
                    ))
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(fail(&e)),
            }
        }
    }

    fn renew(&self, cur: &TokenBlob) -> Result<String, Renew> {
        use Renew::{Fatal, Transient};
        let secret = self
            .store
            .fetch(Kind::ClientSecret, &self.origin_str(), &self.name)
            .map_err(Fatal)?
            .ok_or_else(|| Fatal(format!("client secret missing; {}", self.relogin())))?;
        let rt = Secret::new(cur.refresh_token.clone());
        match oauth::refresh(&self.origin, &self.client_id, &secret, rt.expose()) {
            Ok(r) => {
                let mut next = cur.clone();
                next.access_token = r.access_token;
                next.expires_at = r.expires_at;
                if let Some(new_rt) = r.refresh_token {
                    next.refresh_token = new_rt;
                }
                let json = serde_json::to_string(&next).map_err(|e| Fatal(e.to_string()))?;
                self.store
                    .put(
                        Kind::Tokens,
                        &self.origin_str(),
                        &self.name,
                        &Secret::new(json),
                    )
                    .map_err(|e| {
                        Fatal(format!(
                            "{e}; the old refresh token may now be spent; {}",
                            self.relogin()
                        ))
                    })?;
                Ok(next.access_token)
            }
            Err(RefreshError::InvalidGrant) => {
                let _ = self
                    .store
                    .remove(Kind::Tokens, &self.origin_str(), &self.name);
                Err(Fatal(format!("refresh token rejected; {}", self.relogin())))
            }
            Err(RefreshError::Other(m)) => Err(Transient(secret.redact(&rt.redact(&m)))),
        }
    }
}

impl Refresher<'_> {
    /// Take the refresh lock around logout so a concurrent renewal cannot re-store tokens.
    pub fn access_token_lock_for_logout(&self) -> Option<std::fs::File> {
        self.lock().ok()
    }
}
