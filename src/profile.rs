//! Non-secret profile metadata. Tokens and client secrets live only in the OS credential store.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    pub client_id: String,
    pub scopes: Vec<String>,
    /// Fixed loopback callback port; absent = pick a free port at login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_port: Option<u16>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid profile name `{name}`: use 1-64 of A-Z a-z 0-9 . _ -"
        ))
    }
}

/// `$STRAVA_CONFIG_DIR`, else `$XDG_CONFIG_HOME/strava-cli`, else `$HOME/.config/strava-cli`.
pub fn config_dir(get: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    if let Some(d) = get("STRAVA_CONFIG_DIR").filter(|s| !s.is_empty()) {
        Ok(PathBuf::from(d))
    } else if let Some(x) = get("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        Ok(PathBuf::from(x).join("strava-cli"))
    } else if let Some(h) = get("HOME").filter(|s| !s.is_empty()) {
        Ok(PathBuf::from(h).join(".config").join("strava-cli"))
    } else {
        Err("cannot locate config dir; set STRAVA_CONFIG_DIR".into())
    }
}

pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("profiles.json")
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| format!("corrupt profile file {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap()).map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(err)?;
        }
        std::fs::rename(&tmp, path).map_err(err)
    }

    /// Profile precedence: `--profile`, `STRAVA_PROFILE`, explicit default. Unknown fails.
    pub fn resolve<'a>(
        &'a self,
        flag: Option<&str>,
        env: Option<&str>,
    ) -> Result<(&'a str, &'a Profile), String> {
        let name = flag
            .filter(|s| !s.is_empty())
            .or(env.filter(|s| !s.is_empty()))
            .or(self.default.as_deref())
            .ok_or("no profile selected: use --profile, STRAVA_PROFILE, or `strava auth default <profile>`")?;
        self.profiles
            .get_key_value(name)
            .map(|(k, v)| (k.as_str(), v))
            .ok_or_else(|| format!("unknown profile `{name}` (see `strava auth list`)"))
    }
}
