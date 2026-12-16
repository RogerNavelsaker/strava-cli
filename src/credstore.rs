//! Secret storage. Secrets live only in the OS credential store; there is no file fallback.

use std::collections::HashMap;
use std::sync::Mutex;

/// A secret value. `Debug`/`Display` never reveal it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    /// Replace every occurrence of the secret in `text`.
    pub fn redact(&self, text: &str) -> String {
        if self.0.is_empty() {
            text.to_string()
        } else {
            text.replace(&self.0, "[REDACTED]")
        }
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// What a stored secret is. Each kind has its own keyring account per origin and profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Strava application client secret (entered once at `auth login`).
    ClientSecret,
    /// JSON `TokenBlob`: access token, rotating refresh token, expiry, athlete id, scopes.
    /// One entry, so a rotated refresh token and its access token are persisted atomically.
    Tokens,
}

pub trait CredentialStore: Sync {
    // Every credential is bound to a normalized `origin` AND a `profile` name (and a `kind`),
    // so a secret can never be read for a different server than the one it was saved for.
    fn put(&self, kind: Kind, origin: &str, profile: &str, secret: &Secret) -> Result<(), String>;
    fn fetch(&self, kind: Kind, origin: &str, profile: &str) -> Result<Option<Secret>, String>;
    /// Returns whether a credential existed.
    fn remove(&self, kind: Kind, origin: &str, profile: &str) -> Result<bool, String>;
}

const SERVICE: &str = "strava-cli";

/// Native OS store (Secret Service / Keychain / Credential Manager). Errors if unavailable.
pub struct OsStore;

/// Account name of a bound credential (origin + profile + kind).
fn account(kind: Kind, origin: &str, profile: &str) -> String {
    match kind {
        Kind::ClientSecret => format!("v1|client-secret|{origin}|{profile}"),
        Kind::Tokens => format!("v1|tokens|{origin}|{profile}"),
    }
}

fn entry(kind: Kind, origin: &str, profile: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, &account(kind, origin, profile))
        .map_err(|e| format!("OS credential store unavailable: {e}"))
}

impl CredentialStore for OsStore {
    fn put(&self, kind: Kind, origin: &str, profile: &str, secret: &Secret) -> Result<(), String> {
        entry(kind, origin, profile)?
            .set_password(secret.expose())
            .map_err(|e| format!("OS credential store: cannot save secret: {e}"))
    }
    fn fetch(&self, kind: Kind, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        match entry(kind, origin, profile)?.get_password() {
            Ok(p) => Ok(Some(Secret::new(p))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("OS credential store: cannot read secret: {e}")),
        }
    }
    fn remove(&self, kind: Kind, origin: &str, profile: &str) -> Result<bool, String> {
        match entry(kind, origin, profile)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(format!("OS credential store: cannot delete secret: {e}")),
        }
    }
}

/// In-memory store for tests and mocks. Never persisted.
#[derive(Default)]
pub struct MemStore(Mutex<HashMap<String, Secret>>);

impl MemStore {
    /// Number of stored secrets of every kind (tests).
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl CredentialStore for MemStore {
    fn put(&self, kind: Kind, origin: &str, profile: &str, secret: &Secret) -> Result<(), String> {
        let k = account(kind, origin, profile);
        self.0.lock().unwrap().insert(k, secret.clone());
        Ok(())
    }
    fn fetch(&self, kind: Kind, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&account(kind, origin, profile))
            .cloned())
    }
    fn remove(&self, kind: Kind, origin: &str, profile: &str) -> Result<bool, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .remove(&account(kind, origin, profile))
            .is_some())
    }
}
