//! Strava rate-limit headers: `X-RateLimit-*` (overall) and `X-ReadRateLimit-*` (read).
//! Each is `15-minute,daily`.

use serde_json::{json, Value};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RateLimit {
    pub limit: Option<(u64, u64)>,
    pub usage: Option<(u64, u64)>,
    pub read_limit: Option<(u64, u64)>,
    pub read_usage: Option<(u64, u64)>,
}

fn pair(headers: &[(String, String)], name: &str) -> Option<(u64, u64)> {
    let v = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))?
        .1
        .as_str();
    let (a, b) = v.split_once(',')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

impl RateLimit {
    pub fn from_headers(h: &[(String, String)]) -> RateLimit {
        RateLimit {
            limit: pair(h, "x-ratelimit-limit"),
            usage: pair(h, "x-ratelimit-usage"),
            read_limit: pair(h, "x-readratelimit-limit"),
            read_usage: pair(h, "x-readratelimit-usage"),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == RateLimit::default()
    }

    /// True once any 15-minute or daily usage reaches 80% of its limit.
    pub fn near_limit(&self) -> bool {
        let hot = |u: Option<(u64, u64)>, l: Option<(u64, u64)>| match (u, l) {
            (Some(u), Some(l)) => u.0 * 5 >= l.0 * 4 || u.1 * 5 >= l.1 * 4,
            _ => false,
        };
        hot(self.usage, self.limit) || hot(self.read_usage, self.read_limit)
    }

    pub fn to_json(&self) -> Value {
        let p = |v: Option<(u64, u64)>| v.map(|(a, b)| json!({"15min": a, "day": b}));
        json!({
            "limit": p(self.limit), "usage": p(self.usage),
            "read_limit": p(self.read_limit), "read_usage": p(self.read_usage),
        })
    }

    pub fn summary(&self) -> String {
        let f = |name: &str, u: Option<(u64, u64)>, l: Option<(u64, u64)>| match (u, l) {
            (Some(u), Some(l)) => format!("{name} 15min {}/{} day {}/{}", u.0, l.0, u.1, l.1),
            _ => String::new(),
        };
        [
            f("overall", self.usage, self.limit),
            f("read", self.read_usage, self.read_limit),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
    }
}
