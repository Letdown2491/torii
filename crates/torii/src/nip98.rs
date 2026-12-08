//! NIP-98 HTTP auth, as the dashboard sign-in and the NIP-86 management API
//! both use it: one verifier, one set of event ids already used, and one
//! throttle on failures per client address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nostr::prelude::*;
use sha2::{Digest, Sha256};

/// How far an auth event's time may be from torii's clock.
pub const WINDOW_SECS: u64 = 60;
/// Failures one client address (IPv6 by /64) may have in a minute before
/// only known keys are checked.
const FAILURES_MAX: u32 = 20;
const FAILURES_WINDOW: Duration = Duration::from_secs(60);

/// What a request must match.
pub struct Expect<'a> {
    /// The request path; a trailing slash doesn't matter.
    pub path: &'a str,
    pub method: &'a str,
    /// The body, when the event must carry its SHA-256 as `payload`.
    pub payload: Option<&'a [u8]>,
}

#[derive(Default)]
pub struct Nip98 {
    /// Event ids accepted lately, so a captured one can't be replayed.
    seen: Mutex<HashMap<EventId, Instant>>,
    /// Failures per client address: window start and count.
    failures: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Nip98 {
    /// Check `ev` for this request: kind, age, `u` naming one of torii's own
    /// addresses (never the Host header, which the caller chooses) and this
    /// path, method, payload hash, signature, and that it wasn't used
    /// before. `known` is asked before the signature is checked: when it
    /// says no (the caller's address is throttled and the key isn't one
    /// torii knows), the event is refused without the work of verifying it.
    pub fn verify(
        &self,
        own: &crate::own::OwnHosts,
        ev: &Event,
        want: &Expect,
        known: impl FnOnce(&PublicKey) -> bool,
    ) -> Result<PublicKey, &'static str> {
        if ev.kind != Kind::HttpAuth {
            return Err("not a NIP-98 auth event (kind 27235)");
        }
        if !known(&ev.pubkey) {
            return Err("too many failed attempts, wait a minute");
        }
        if ev.verify().is_err() {
            return Err("invalid signature");
        }
        if ev.created_at.as_secs().abs_diff(Timestamp::now().as_secs()) > WINDOW_SECS {
            return Err("auth event is stale, check your clock and retry");
        }
        let tag = |name: &str| {
            ev.tags
                .iter()
                .find(|t| t.as_slice().first().is_some_and(|k| k == name))
                .and_then(|t| t.content())
                .map(str::to_string)
        };
        if !tag("method").is_some_and(|m| m.eq_ignore_ascii_case(want.method)) {
            return Err("auth event method mismatch");
        }
        let u = tag("u").ok_or("auth event missing u tag")?;
        let same_path = url::Url::parse(&u)
            .is_ok_and(|p| p.path().trim_end_matches('/') == want.path.trim_end_matches('/'));
        if !own.is_own_url(&u) || !same_path {
            return Err("auth event was signed for a different endpoint");
        }
        if let Some(body) = want.payload
            && tag("payload") != Some(hex::encode(Sha256::digest(body)))
        {
            return Err("auth event payload hash mismatch");
        }
        if !self.mark_fresh(ev.id) {
            return Err("auth event already used");
        }
        Ok(ev.pubkey)
    }

    /// Record an accepted event id; false if it was already used.
    fn mark_fresh(&self, id: EventId) -> bool {
        let mut seen = self.seen.lock().unwrap();
        let now = Instant::now();
        seen.retain(|_, t| now.duration_since(*t) <= Duration::from_secs(2 * WINDOW_SECS));
        if seen.contains_key(&id) {
            return false;
        }
        seen.insert(id, now);
        true
    }

    /// Has this client address (IPv6 by /64) failed too often lately? Only
    /// failures count, so a stranger's junk can't use up a member's
    /// attempts; and past the limit a known key is still checked, so one
    /// shared address, like the Tor sidecar's, can't be locked out by one
    /// visitor.
    pub fn throttled(&self, ip: IpAddr) -> bool {
        let mut f = self.failures.lock().unwrap();
        let now = Instant::now();
        f.retain(|_, (start, _)| now.duration_since(*start) <= FAILURES_WINDOW);
        f.get(&crate::serve::bucket(ip))
            .is_some_and(|w| w.1 >= FAILURES_MAX)
    }

    pub fn failed(&self, ip: IpAddr) {
        let mut f = self.failures.lock().unwrap();
        let w = f
            .entry(crate::serve::bucket(ip))
            .or_insert((Instant::now(), 0));
        w.1 += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own() -> crate::own::OwnHosts {
        let mut cfg: crate::config::Config = toml::from_str("").unwrap();
        cfg.service_url = "wss://relay.example".into();
        crate::own::OwnHosts::new(&cfg)
    }

    fn auth(keys: &Keys, u: &str, method: &str, body: Option<&[u8]>) -> Event {
        let mut tags = vec![
            Tag::parse(["u", u]).unwrap(),
            Tag::parse(["method", method]).unwrap(),
        ];
        if let Some(b) = body {
            tags.push(Tag::parse(["payload", &hex::encode(Sha256::digest(b))]).unwrap());
        }
        EventBuilder::new(Kind::HttpAuth, "")
            .tags(tags)
            .finalize(keys)
            .unwrap()
    }

    #[test]
    fn one_verifier_for_both_endpoints() {
        let (n, own, keys) = (Nip98::default(), own(), Keys::generate());
        let body = br#"{"method":"listallowedpubkeys"}"#;
        let want = Expect {
            path: "/",
            method: "POST",
            payload: Some(body),
        };
        let ev = auth(&keys, "https://relay.example/", "POST", Some(body));
        assert_eq!(n.verify(&own, &ev, &want, |_| true), Ok(keys.public_key()));
        // A replay is refused, on either endpoint.
        assert_eq!(
            n.verify(&own, &ev, &want, |_| true),
            Err("auth event already used")
        );
        let ev = auth(&keys, "https://evil.example/", "POST", Some(body));
        assert!(
            n.verify(&own, &ev, &want, |_| true).is_err(),
            "another host"
        );
        let ev = auth(&keys, "https://relay.example/", "POST", Some(b"other"));
        assert!(
            n.verify(&own, &ev, &want, |_| true).is_err(),
            "another body"
        );
        let ev = auth(&keys, "https://relay.example/", "GET", Some(body));
        assert!(
            n.verify(&own, &ev, &want, |_| true).is_err(),
            "another method"
        );
        let ev = auth(&keys, "https://relay.example/", "POST", Some(body));
        assert!(
            n.verify(&own, &ev, &want, |_| false).is_err(),
            "an unknown key while throttled"
        );
    }

    #[test]
    fn only_failures_throttle() {
        let n = Nip98::default();
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        for _ in 0..FAILURES_MAX {
            assert!(!n.throttled(ip));
            n.failed(ip);
        }
        assert!(n.throttled(ip));
        // The same /64.
        assert!(n.throttled("2001:db8::2".parse().unwrap()));
        assert!(!n.throttled("2001:db8:1::1".parse().unwrap()));
    }
}
