//! Per-[`Client`](super::Client) caches: the LRU of IP-pinned pooled `reqwest` clients and the short-lived DNS answer
//! cache.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{MAX_POOLED_CLIENTS, PoolKey};

/// The most `(host, port)` names one [`DnsCache`] holds; past it, expired entries go first, then the oldest.
const DNS_CACHE_MAX_ENTRIES: usize = 256;
/// Bounded LRU cache of IP-pinned `reqwest::Client` instances (most recently used at the back).
#[derive(Default)]
pub(super) struct ClientPool {
    entries: Mutex<Vec<(PoolKey, reqwest::Client)>>,
}

impl ClientPool {
    /// Return the most recently used pooled client whose pinned IP is among `admitted`, promoting it to MRU.
    pub(super) fn get_matching(
        &self,
        connect: Duration,
        scheme: &str,
        host_lower: &str,
        port: u16,
        admitted: &[SocketAddr],
    ) -> Option<reqwest::Client> {
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let idx = entries.iter().rposition(|(key, _)| {
            key.connect == connect
                && key.port == port
                && key.scheme == scheme
                && key.host == host_lower
                && admitted.iter().any(|address| address.ip() == key.ip)
        })?;
        let last = entries.len() - 1;
        if idx != last {
            let entry = entries.remove(idx);
            entries.push(entry);
        }
        Some(entries.last().expect("pool entry exists").1.clone())
    }

    /// Insert `client` for `key`, or return the already-cached client if a concurrent send inserted one first.
    pub(super) fn get_or_insert(&self, key: PoolKey, client: reqwest::Client) -> reqwest::Client {
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(idx) = entries.iter().position(|(existing, _)| *existing == key) {
            let last = entries.len() - 1;
            if idx != last {
                let entry = entries.remove(idx);
                entries.push(entry);
            }
            return entries.last().expect("pool entry exists").1.clone();
        }
        if entries.len() >= MAX_POOLED_CLIENTS {
            entries.remove(0);
        }
        entries.push((key, client.clone()));
        client
    }

    /// Publish a multi-address cold client once its connected IP is verified and pinned, unless another send
    /// already cached a client for `key`.
    pub(super) fn insert_if_absent(&self, key: PoolKey, client: reqwest::Client) {
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.iter().any(|(existing, _)| *existing == key) {
            return;
        }
        if entries.len() >= MAX_POOLED_CLIENTS {
            entries.remove(0);
        }
        entries.push((key, client));
    }
}

/// One cached answer: when the name was resolved, and the addresses it resolved to.
type Resolved = (Instant, Vec<SocketAddr>);

/// Short-lived cache of what a name resolved to, keyed by `(host_lower, port)`, shared by every clone of one
/// [`Client`](super::Client). It holds the resolver's raw answer, never an admission: a hit is handed to the caller
/// as `Event::Resolved` exactly like a fresh lookup, so [`deliver`](super::deliver) runs `admit` over every cached
/// address under the send's own [`Records`](super::Records) rule, and a deny-list change applies on the very next
/// send. A zero `ttl` disables it.
pub(super) struct DnsCache {
    ttl: Duration,
    entries: Mutex<HashMap<(String, u16), Resolved>>,
}

impl DnsCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self { ttl, entries: Mutex::default() }
    }

    /// The addresses `host_lower` resolved to at `port` less than `ttl` ago, if any.
    pub(super) fn get(&self, host_lower: &str, port: u16) -> Option<Vec<SocketAddr>> {
        if self.ttl.is_zero() {
            return None;
        }
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (host_lower.to_owned(), port);
        match entries.get(&key) {
            Some((at, addresses)) if at.elapsed() < self.ttl => Some(addresses.clone()),
            Some(_) => {
                entries.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Remember `addresses` for `(host_lower, port)`, evicting expired entries, then the oldest, when full.
    pub(super) fn insert(&self, host_lower: String, port: u16, addresses: &[SocketAddr]) {
        if self.ttl.is_zero() || addresses.is_empty() {
            return;
        }
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (host_lower, port);
        if entries.len() >= DNS_CACHE_MAX_ENTRIES && !entries.contains_key(&key) {
            entries.retain(|_, (at, _)| at.elapsed() < self.ttl);
            if entries.len() >= DNS_CACHE_MAX_ENTRIES
                && let Some(oldest) = entries.iter().min_by_key(|(_, (at, _))| *at).map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(key, (Instant::now(), addresses.to_vec()));
    }
}
