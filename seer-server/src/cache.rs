//! The response cache: serialized success bodies, reused for a short time.
//!
//! One cache serves every route, because the value is the response body
//! itself. Only successes are stored, so an error response is never
//! replayed. (A lookup that *succeeds* in reporting a problem — a DNS
//! SERVFAIL, a status report with a failed part — is a success and is
//! reused like any other.) With a TTL of zero there is no cache and
//! successes are marked `no-store`.
//!
//! A keyed caller's success is marked `private`: this cache serves both
//! tiers (the gate runs first), but a shared cache in front must not store
//! what only keyed callers may have.
//!
//! Memory is bounded by entries times body size: at most `CAPACITY`
//! bodies of at most `MAX_BODY` bytes each. A larger body is served but
//! not kept, so what a caller's own zone or registry returns cannot set
//! this server's memory use.

use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::HeaderValue;
use seer_core::TtlCache;

use crate::tier::Caller;

/// Most responses kept at once. Past it, expired entries are purged and
/// then the oldest evicted (`TtlCache`'s policy).
const CAPACITY: usize = 2_048;

/// Largest body kept. Ordinary lookup, WHOIS, RDAP and DNS answers are a
/// few kilobytes; with `CAPACITY` this caps the cache at 128 MiB.
const MAX_BODY: usize = 64 * 1024;

// Checked at compile time: raising either constant past a quarter of a
// gigabyte in total has to be a deliberate edit here.
const _: () = assert!(MAX_BODY * CAPACITY <= 256 * 1024 * 1024);

/// Separates a route from its parts, and parts from each other, in a key.
/// A control character, so it cannot occur in a normalized name.
const SEPARATOR: char = '\u{1f}';

/// Serialized success bodies by request key, each with when it was stored.
pub struct ResponseCache {
    /// `None` when the cache is disabled (a TTL of zero).
    entries: Option<TtlCache<String, (Instant, Bytes)>>,
    /// How long an entry lives.
    ttl: Duration,
}

impl ResponseCache {
    /// A cache whose entries live for `ttl`; zero disables it.
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: (!ttl.is_zero()).then(|| TtlCache::with_max_capacity(ttl, CAPACITY)),
            ttl,
        }
    }

    /// The stored body for `key` and how long ago it was stored, if there
    /// is one and it has not expired.
    pub fn get(&self, key: &str) -> Option<(Bytes, Duration)> {
        let (stored, body) = self.entries.as_ref()?.get(&key.to_string())?;
        Some((body, stored.elapsed()))
    }

    /// Stores a success body. Does nothing when the cache is disabled or
    /// the body is larger than `MAX_BODY`.
    pub fn put(&self, key: String, body: Bytes) {
        if body.len() > MAX_BODY {
            return;
        }
        if let Some(entries) = &self.entries {
            entries.insert(key, (Instant::now(), body));
        }
    }

    /// The `Cache-Control` value for a success sent to `caller`, `age`
    /// after this server stored it (zero for a fresh answer). `max-age` is
    /// what is left of the entry's lifetime, so whoever may reuse the
    /// response reuses it no longer than this server would. An anonymous
    /// caller's may be stored by a proxy or CDN in front; a keyed caller's
    /// only by that caller (`private`), because it may be an answer
    /// anonymous callers are not allowed. `no-store` when the cache is
    /// disabled.
    pub fn cache_control(&self, caller: Caller, age: Duration) -> HeaderValue {
        let no_store = || HeaderValue::from_static("no-store");
        if self.entries.is_none() {
            return no_store();
        }
        // Whole seconds, as `Age` counts them: a hit within the first
        // second still says the full lifetime.
        let secs = self.ttl.as_secs().saturating_sub(age.as_secs());
        let value = match caller {
            Caller::Anonymous => format!("max-age={secs}"),
            Caller::Keyed => format!("private, max-age={secs}"),
        };
        // Digits always form a valid header value; the fallback exists
        // only because library code may not `unwrap`.
        HeaderValue::from_str(&value).unwrap_or_else(|_| no_store())
    }
}

/// The cache key for a request: its route pattern and the normalized
/// values that select the answer.
pub fn key(route: &str, parts: &[&str]) -> String {
    let mut key = String::from(route);
    for part in parts {
        key.push(SEPARATOR);
        key.push_str(part);
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_body_is_returned_until_replaced() {
        let cache = ResponseCache::new(Duration::from_secs(60));
        assert_eq!(cache.get("k"), None);
        cache.put("k".to_string(), Bytes::from_static(b"{\"a\":1}"));
        assert_eq!(
            cache.get("k").map(|(body, _)| body),
            Some(Bytes::from_static(b"{\"a\":1}"))
        );
        assert_eq!(cache.get("other"), None);
        assert_eq!(
            cache.cache_control(Caller::Anonymous, Duration::ZERO),
            "max-age=60"
        );
    }

    #[test]
    fn a_zero_ttl_disables_the_cache() {
        let cache = ResponseCache::new(Duration::ZERO);
        cache.put("k".to_string(), Bytes::from_static(b"1"));
        assert_eq!(cache.get("k"), None);
        assert_eq!(
            cache.cache_control(Caller::Anonymous, Duration::ZERO),
            "no-store"
        );
    }

    #[test]
    fn a_keyed_callers_answer_is_private() {
        let cache = ResponseCache::new(Duration::from_secs(60));
        assert_eq!(
            cache.cache_control(Caller::Anonymous, Duration::ZERO),
            "max-age=60"
        );
        assert_eq!(
            cache.cache_control(Caller::Keyed, Duration::ZERO),
            "private, max-age=60"
        );
        // Disabled: nobody stores anything.
        let off = ResponseCache::new(Duration::ZERO);
        assert_eq!(off.cache_control(Caller::Keyed, Duration::ZERO), "no-store");
    }

    #[test]
    fn a_cached_answer_is_sent_with_what_is_left_of_its_lifetime() {
        // Re-sending the full `max-age` would let a proxy in front keep a
        // hit for up to twice the TTL.
        let cache = ResponseCache::new(Duration::from_secs(60));
        let aged = Duration::from_secs(45);
        assert_eq!(cache.cache_control(Caller::Anonymous, aged), "max-age=15");
        assert_eq!(
            cache.cache_control(Caller::Keyed, aged),
            "private, max-age=15"
        );
        // Past its lifetime (an entry about to expire): nothing to reuse.
        let late = Duration::from_secs(61);
        assert_eq!(cache.cache_control(Caller::Anonymous, late), "max-age=0");
        // A stored entry reports its age.
        cache.put("k".to_string(), Bytes::from_static(b"1"));
        let (_, age) = cache.get("k").unwrap();
        assert!(age < Duration::from_secs(5));
    }

    #[test]
    fn keys_separate_routes_and_parts() {
        assert_eq!(key("/a/{x}", &["one"]), key("/a/{x}", &["one"]));
        assert_ne!(key("/a/{x}", &["one"]), key("/b/{x}", &["one"]));
        assert_ne!(key("/a/{x}", &["one"]), key("/a/{x}", &["two"]));
        // Parts cannot run together into another request's key.
        assert_ne!(key("/a", &["ab", "c"]), key("/a", &["a", "bc"]));
        assert_ne!(key("/a", &["ab", ""]), key("/a", &["a", "b"]));
    }
    #[test]
    fn an_oversized_body_is_not_stored() {
        // The cache is bounded in bytes as well as entries: what a caller's
        // own zone or registry returns must not set its memory use.
        let cache = ResponseCache::new(Duration::from_secs(60));
        cache.put("fits".to_string(), Bytes::from(vec![b'x'; MAX_BODY]));
        cache.put("too-big".to_string(), Bytes::from(vec![b'x'; MAX_BODY + 1]));
        assert!(cache.get("fits").is_some());
        assert_eq!(cache.get("too-big"), None);
    }
}
