//! Shared protection of the one Strava grant: a fair rate budget, a short GET cache and
//! single-flight for identical in-flight GETs.

use super::upstream::UpOutcome;
use crate::ratelimit::RateLimit;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct Window {
    start: u64,
    len: u64,
    limit: u64,
    used: u64,
    per: HashMap<String, u64>,
}

impl Window {
    fn new(len: u64, limit: u64) -> Self {
        Window {
            start: 0,
            len,
            limit,
            used: 0,
            per: HashMap::new(),
        }
    }
    fn roll(&mut self, now: u64) {
        let start = now - now % self.len;
        if start != self.start {
            self.start = start;
            self.used = 0;
            self.per.clear();
        }
    }
    fn resets_in(&self, now: u64) -> u64 {
        (self.start + self.len).saturating_sub(now).max(1)
    }
    /// Fair share: a client may always use `limit / clients`; beyond that only what other
    /// known clients have not yet claimed of their own share.
    fn admits(&self, client: &str, known: &[String]) -> bool {
        if self.used >= self.limit {
            return false;
        }
        let n = known.len().max(1) as u64;
        let share = (self.limit / n).max(1);
        let mine = self.per.get(client).copied().unwrap_or(0);
        if mine < share {
            return true;
        }
        let reserved: u64 = known
            .iter()
            .filter(|k| k.as_str() != client)
            .map(|k| share.saturating_sub(self.per.get(k).copied().unwrap_or(0)))
            .sum();
        self.used + reserved < self.limit
    }
    fn charge(&mut self, client: &str) {
        self.used += 1;
        *self.per.entry(client.to_string()).or_default() += 1;
    }
}

struct BInner {
    w15: Window,
    day: Window,
    /// Strava said stop (429 or usage at the limit): nothing goes upstream until then.
    blocked_until: u64,
    last: RateLimit,
}

pub struct Budget(Mutex<BInner>);

impl Budget {
    pub fn new(limit_15min: u64, limit_day: u64) -> Self {
        Budget(Mutex::new(BInner {
            w15: Window::new(900, limit_15min),
            day: Window::new(86_400, limit_day),
            blocked_until: 0,
            last: RateLimit::default(),
        }))
    }

    /// Reserve one upstream request for `client`, or `Err(seconds until it may retry)`.
    pub fn acquire(&self, client: &str, known: &[String], now: u64) -> Result<(), u64> {
        let mut b = self.0.lock().unwrap_or_else(|e| e.into_inner());
        b.w15.roll(now);
        b.day.roll(now);
        if now < b.blocked_until {
            return Err(b.blocked_until - now);
        }
        let mut known: Vec<String> = known.to_vec();
        if !known.iter().any(|k| k == client) {
            known.push(client.to_string());
        }
        if !b.w15.admits(client, &known) {
            return Err(b.w15.resets_in(now));
        }
        if !b.day.admits(client, &known) {
            return Err(b.day.resets_in(now));
        }
        b.w15.charge(client);
        b.day.charge(client);
        Ok(())
    }

    /// Fold in what Strava itself reports (other consumers of the same app count too).
    pub fn observe(&self, rl: &RateLimit, status: u16, now: u64) {
        if rl.is_empty() && status != 429 {
            return;
        }
        let mut b = self.0.lock().unwrap_or_else(|e| e.into_inner());
        b.w15.roll(now);
        b.day.roll(now);
        if !rl.is_empty() {
            b.last = rl.clone();
        }
        let pairs = [(rl.read_usage, rl.read_limit), (rl.usage, rl.limit)];
        for (u, l) in pairs {
            if let (Some(u), Some(l)) = (u, l) {
                b.w15.used = b.w15.used.max(u.0);
                b.day.used = b.day.used.max(u.1);
                if u.0 >= l.0 {
                    b.blocked_until = b.blocked_until.max(b.w15.start + b.w15.len);
                }
                if u.1 >= l.1 {
                    b.blocked_until = b.blocked_until.max(b.day.start + b.day.len);
                }
            }
        }
        if status == 429 {
            b.blocked_until = b.blocked_until.max(b.w15.start + b.w15.len);
        }
    }

    pub fn status(&self, client: &str, now: u64) -> serde_json::Value {
        let mut b = self.0.lock().unwrap_or_else(|e| e.into_inner());
        b.w15.roll(now);
        b.day.roll(now);
        serde_json::json!({
            "budget": {
                "15min": {"limit": b.w15.limit, "used": b.w15.used,
                    "used_by_you": b.w15.per.get(client).copied().unwrap_or(0)},
                "day": {"limit": b.day.limit, "used": b.day.used,
                    "used_by_you": b.day.per.get(client).copied().unwrap_or(0)},
                "blocked_for_seconds": b.blocked_until.saturating_sub(now),
            },
            "strava_reported": b.last.to_json(),
        })
    }
}

/// Short-lived result cache for identical GETs.
pub struct Cache {
    ttl: Duration,
    map: Mutex<HashMap<String, (Instant, Arc<UpOutcome>)>>,
}

const MAX_ENTRIES: usize = 256;
const MAX_ENTRY_BYTES: usize = 1 << 20;

impl Cache {
    pub fn new(ttl: Duration) -> Self {
        Cache {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }
    pub fn get(&self, key: &str) -> Option<Arc<UpOutcome>> {
        if self.ttl.is_zero() {
            return None;
        }
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(key) {
            Some((at, v)) if at.elapsed() < self.ttl => Some(v.clone()),
            Some(_) => {
                m.remove(key);
                None
            }
            None => None,
        }
    }
    pub fn put(&self, key: &str, v: &Arc<UpOutcome>) {
        let cacheable = matches!(v.as_ref(), Ok(ok) if ok.body.len() <= MAX_ENTRY_BYTES);
        if self.ttl.is_zero() || !cacheable {
            return;
        }
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_ENTRIES {
            let ttl = self.ttl;
            m.retain(|_, (at, _)| at.elapsed() < ttl);
            if m.len() >= MAX_ENTRIES {
                m.clear();
            }
        }
        m.insert(key.to_string(), (Instant::now(), v.clone()));
    }
    /// After a successful write nothing cached is trustworthy.
    pub fn clear(&self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

struct Flight {
    done: Mutex<Option<Arc<UpOutcome>>>,
    cv: Condvar,
}

/// Identical in-flight GETs share one upstream request.
#[derive(Default)]
pub struct SingleFlight(Mutex<HashMap<String, Arc<Flight>>>);

pub enum Joined {
    /// This caller performs the request and must call `finish`.
    Leader,
    /// Another caller did; here is its result.
    Follower(Arc<UpOutcome>),
    /// The leader did not answer in time.
    TimedOut,
}

impl SingleFlight {
    pub fn join(&self, key: &str, wait: Duration) -> Joined {
        let flight = {
            let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
            match m.get(key) {
                Some(f) => f.clone(),
                None => {
                    m.insert(
                        key.to_string(),
                        Arc::new(Flight {
                            done: Mutex::new(None),
                            cv: Condvar::new(),
                        }),
                    );
                    return Joined::Leader;
                }
            }
        };
        let deadline = Instant::now() + wait;
        let mut d = flight.done.lock().unwrap_or_else(|e| e.into_inner());
        while d.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Joined::TimedOut;
            }
            d = flight
                .cv
                .wait_timeout(d, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        Joined::Follower(d.clone().unwrap_or_else(|| unreachable!()))
    }

    pub fn finish(&self, key: &str, v: &Arc<UpOutcome>) {
        let flight = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
        if let Some(f) = flight {
            *f.done.lock().unwrap_or_else(|e| e.into_inner()) = Some(v.clone());
            f.cv.notify_all();
        }
    }
}
