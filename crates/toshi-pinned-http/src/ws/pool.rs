//! Open sockets kept between turns. A socket is taken out of the pool for the whole of a turn, so no two turns
//! ever share it at once, and it goes back only after a turn that ended cleanly. Each entry is keyed by its
//! caller, URL, header fingerprint and pool key, and is reused only while the address it connected to is still
//! one the new send admits.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::handshake::WsStream;

/// The longest a socket is kept from its upgrade, whatever its use: 55 minutes, under the hour after which servers
/// commonly end a socket themselves.
pub(crate) const MAX_WS_AGE: Duration = Duration::from_secs(55 * 60);

/// The longest a socket waits idle in the pool: five minutes.
pub(crate) const MAX_WS_IDLE: Duration = Duration::from_secs(5 * 60);

/// The most sockets one pool keeps; past it the one idle longest is closed.
pub(crate) const MAX_POOLED_SOCKETS: usize = 32;

/// Which turns may share a socket: the same caller, the same URL (scheme and host lowercased, no fragment), the same
/// headers by their fingerprint, and the same caller-chosen pool key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WsPoolKey {
    pub(crate) caller: String,
    pub(crate) url: String,
    pub(crate) auth_hash: [u8; 32],
    pub(crate) opaque_pool_key: String,
}

/// One open socket and what the pool knows of it.
pub(crate) struct PooledWs {
    pub(crate) stream: WsStream,
    /// The address the socket connected to; `None` when the client couldn't tell, and such a socket is never pooled.
    pub(crate) remote_ip: Option<IpAddr>,
    /// Which upgrade opened it: one number per fresh socket, rising, so a caller can tell a socket reused from one
    /// opened again.
    pub(crate) generation: u64,
    pub(crate) created_at: Instant,
    pub(crate) last_used_at: Instant,
}

impl PooledWs {
    pub(crate) fn new(stream: WsStream, remote_ip: Option<IpAddr>, generation: u64, now: Instant) -> Self {
        Self { stream, remote_ip, generation, created_at: now, last_used_at: now }
    }
}

/// A client's open sockets, most recently used last.
pub(crate) struct WsPool {
    entries: Mutex<Vec<(WsPoolKey, PooledWs)>>,
    next_gen: AtomicU64,
    max_age: Duration,
    max_idle: Duration,
}

impl Default for WsPool {
    fn default() -> Self {
        Self::with_limits(MAX_WS_AGE, MAX_WS_IDLE)
    }
}

impl WsPool {
    /// A pool whose sockets live at most `max_age` from their upgrade and `max_idle` between turns.
    pub(crate) fn with_limits(max_age: Duration, max_idle: Duration) -> Self {
        Self { entries: Mutex::default(), next_gen: AtomicU64::new(1), max_age, max_idle }
    }

    /// The generation of the next fresh socket.
    pub(crate) fn next_generation(&self) -> u64 {
        self.next_gen.fetch_add(1, Ordering::Relaxed)
    }

    /// Whether `conn` has outlived the pool's bounds at `now`.
    fn expired(&self, conn: &PooledWs, now: Instant) -> bool {
        now.saturating_duration_since(conn.created_at) >= self.max_age
            || now.saturating_duration_since(conn.last_used_at) >= self.max_idle
    }

    /// Move each expired entry out of `entries` into `evicted`, to be closed once the lock is released.
    fn prune(&self, entries: &mut Vec<(WsPoolKey, PooledWs)>, evicted: &mut Vec<PooledWs>, now: Instant) {
        evicted.extend(entries.extract_if(.., |(_, conn)| self.expired(conn, now)).map(|(_, conn)| conn));
    }

    /// Take the most recently used socket under `key` whose address is among `admitted`, out of the pool for the
    /// caller's turn alone. Expired sockets are closed on the way, outside the lock.
    pub(crate) fn checkout(&self, key: &WsPoolKey, admitted: &[SocketAddr], now: Instant) -> Option<PooledWs> {
        let mut evicted = Vec::new();
        let taken = {
            let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.prune(&mut entries, &mut evicted, now);
            entries
                .iter()
                .rposition(|(held, conn)| {
                    held == key && conn.remote_ip.is_some_and(|ip| admitted.iter().any(|address| address.ip() == ip))
                })
                .map(|at| entries.remove(at).1)
        };
        drop(evicted);
        taken
    }

    /// Put `conn` back under `key` after a turn that ended cleanly, unless it is past its age or its address is
    /// unknown. Past [`MAX_POOLED_SOCKETS`] the socket idle longest is closed, outside the lock.
    pub(crate) fn checkin(&self, key: WsPoolKey, mut conn: PooledWs, now: Instant) {
        if conn.remote_ip.is_none() || now.saturating_duration_since(conn.created_at) >= self.max_age {
            return;
        }
        conn.last_used_at = now;
        let mut evicted = Vec::new();
        {
            let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.prune(&mut entries, &mut evicted, now);
            entries.push((key, conn));
            while entries.len() > MAX_POOLED_SOCKETS {
                evicted.push(entries.remove(0).1);
            }
        }
        drop(evicted);
    }
}
