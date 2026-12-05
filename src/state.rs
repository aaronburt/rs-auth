use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEFAULT_MAX_REVOKED_JTIS: usize = 100_000;
const DEFAULT_MAX_UNKNOWN_USERS: usize = 10_000;

#[derive(Debug)]
pub struct RevocationCache {
    inner: Mutex<HashMap<String, Instant>>,
    max_entries: usize,
}

impl RevocationCache {
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_MAX_REVOKED_JTIS)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    pub fn revoke(&self, jti: String, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp > now);
        if !map.contains_key(&jti)
            && map.len() >= self.max_entries
            && let Some(earliest_key) = map
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(k, _)| k.clone())
        {
            map.remove(&earliest_key);
        }
        map.insert(jti, expires_at);
    }

    pub fn is_revoked(&self, jti: &str) -> bool {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(jti).copied() {
            Some(exp) if exp > now => true,
            Some(_) => {
                map.remove(jti);
                false
            }
            None => false,
        }
    }
}

impl Default for RevocationCache {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default)]
struct LockoutState {
    known_users: HashMap<String, VecDeque<Instant>>,
    unknown_users: HashMap<String, VecDeque<Instant>>,
}

#[derive(Debug)]
pub struct LockoutTracker {
    state: Mutex<LockoutState>,
    max_attempts: usize,
    window: Duration,
    max_unknown_users: usize,
}

impl LockoutTracker {
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self::with_max_unknown_users(max_attempts, window, DEFAULT_MAX_UNKNOWN_USERS)
    }

    pub fn with_max_unknown_users(
        max_attempts: u32,
        window: Duration,
        max_unknown_users: usize,
    ) -> Self {
        Self {
            state: Mutex::new(LockoutState::default()),
            max_attempts: usize::try_from(max_attempts).unwrap_or(usize::MAX),
            window,
            max_unknown_users: max_unknown_users.max(1),
        }
    }

    pub fn is_locked_now(&self, username: &str, is_known: bool) -> bool {
        self.is_locked(username, is_known, Instant::now())
    }

    pub fn record_failure_now(&self, username: &str, is_known: bool) {
        self.record_failure(username, is_known, Instant::now());
    }

    pub fn is_locked(&self, username: &str, is_known: bool, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let map = if is_known {
            &mut state.known_users
        } else {
            &mut state.unknown_users
        };
        if let Some(attempts) = map.get_mut(username) {
            prune_expired(attempts, now, self.window);
            let locked = attempts.len() >= self.max_attempts;
            if attempts.is_empty() {
                map.remove(username);
            }
            locked
        } else {
            false
        }
    }

    pub fn record_failure(&self, username: &str, is_known: bool, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if is_known {
            let attempts = state.known_users.entry(username.to_string()).or_default();
            prune_expired(attempts, now, self.window);
            attempts.push_back(now);
            return;
        }

        if !state.unknown_users.contains_key(username)
            && state.unknown_users.len() >= self.max_unknown_users
        {
            state.unknown_users.retain(|_, attempts| {
                prune_expired(attempts, now, self.window);
                !attempts.is_empty()
            });
            if state.unknown_users.len() >= self.max_unknown_users
                && let Some(oldest_key) = state
                    .unknown_users
                    .iter()
                    .min_by_key(|(_, attempts)| attempts.back().copied())
                    .map(|(k, _)| k.clone())
            {
                state.unknown_users.remove(&oldest_key);
            }
        }

        let attempts = state.unknown_users.entry(username.to_string()).or_default();
        prune_expired(attempts, now, self.window);
        attempts.push_back(now);
    }

    pub fn clear(&self, username: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.known_users.remove(username);
        state.unknown_users.remove(username);
    }
}

fn prune_expired(attempts: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&oldest) = attempts.front() {
        if now.saturating_duration_since(oldest) >= window {
            attempts.pop_front();
        } else {
            break;
        }
    }
}

#[derive(Debug, Default)]
pub struct TotpReplayCache {
    last_steps: Mutex<HashMap<String, u64>>,
}

impl TotpReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(&self, username: &str, step: u64) -> bool {
        let mut map = self.last_steps.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&last_step) = map.get(username)
            && last_step >= step
        {
            return false;
        }
        map.insert(username.to_string(), step);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_cache_revokes_and_evicts_earliest() {
        let cache = RevocationCache::with_max_entries(2);
        cache.revoke("jti-1".to_string(), Duration::from_secs(60));
        cache.revoke("jti-2".to_string(), Duration::from_secs(120));
        assert!(cache.is_revoked("jti-1"));
        assert!(cache.is_revoked("jti-2"));

        cache.revoke("jti-3".to_string(), Duration::from_secs(180));
        assert!(!cache.is_revoked("jti-1"));
        assert!(cache.is_revoked("jti-2"));
        assert!(cache.is_revoked("jti-3"));
    }

    #[test]
    fn revocation_cache_ignores_zero_ttl() {
        let cache = RevocationCache::new();
        cache.revoke("expired".to_string(), Duration::ZERO);
        assert!(!cache.is_revoked("expired"));
    }

    #[test]
    fn lockout_slides_and_clears() {
        let tracker = LockoutTracker::new(3, Duration::from_secs(300));
        let start = Instant::now();

        tracker.record_failure("alice", true, start);
        tracker.record_failure("alice", true, start + Duration::from_secs(10));
        assert!(!tracker.is_locked("alice", true, start + Duration::from_secs(20)));

        tracker.record_failure("alice", true, start + Duration::from_secs(20));
        assert!(tracker.is_locked("alice", true, start + Duration::from_secs(25)));

        assert!(!tracker.is_locked("alice", true, start + Duration::from_secs(300)));

        tracker.record_failure("alice", true, start + Duration::from_secs(305));
        assert!(tracker.is_locked("alice", true, start + Duration::from_secs(306)));
        assert!(!tracker.is_locked("alice", true, start + Duration::from_secs(310)));

        tracker.record_failure("alice", true, start + Duration::from_secs(315));
        assert!(tracker.is_locked("alice", true, start + Duration::from_secs(316)));

        tracker.clear("alice");
        assert!(!tracker.is_locked("alice", true, start + Duration::from_secs(316)));
    }

    #[test]
    fn unknown_username_flood_cannot_evict_known_user() {
        let tracker = LockoutTracker::with_max_unknown_users(2, Duration::from_secs(300), 3);
        let now = Instant::now();

        tracker.record_failure("alice", true, now);
        tracker.record_failure("alice", true, now + Duration::from_secs(1));
        assert!(tracker.is_locked("alice", true, now + Duration::from_secs(2)));

        for i in 0..20 {
            let unknown = format!("stranger-{i}");
            tracker.record_failure(&unknown, false, now + Duration::from_secs(3));
            tracker.record_failure(&unknown, false, now + Duration::from_secs(4));
        }

        assert!(tracker.is_locked("alice", true, now + Duration::from_secs(5)));
    }

    #[test]
    fn totp_replay_rejects_same_or_older_step() {
        let cache = TotpReplayCache::new();
        assert!(cache.check_and_record("alice", 100));
        assert!(!cache.check_and_record("alice", 100));
        assert!(!cache.check_and_record("alice", 99));
        assert!(cache.check_and_record("alice", 101));
    }
}
