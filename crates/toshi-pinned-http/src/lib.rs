#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::oneshot;

mod dns;
mod tls;
mod ws;

mod exchange;

use dns::{ClientPool, DnsCache};
pub use ws::{WsControlHeaders, WsOptions};

use exchange::{Attempt, build_pooled, exchange};
pub(crate) use exchange::{Cancel, Event, Waited, authority, deliver, described, first, hand, prepare, until};

/// How often a send that waits on the network looks at whether its caller stopped it, or its bound passed.
pub(crate) const TICK: Duration = Duration::from_millis(50);

/// How many parts of a reply wait for the caller before the client stops reading: the reply's back-pressure.
pub(crate) const AHEAD: usize = 16;

/// The default bound on the wait for a reply's head: five minutes.
const HEADER: Duration = Duration::from_secs(300);

/// The default bound between two body chunks: fifteen minutes.
const CHUNK: Duration = Duration::from_secs(900);

/// The default bound on opening a connection, its TCP connect and its TLS handshake: thirty seconds, well inside
/// [`HEADER`], which still bounds the whole wait for the head.
const CONNECT: Duration = Duration::from_secs(30);

/// How many idle connections each IP-pinned pooled client keeps per origin.
pub(crate) const POOL_MAX_IDLE_PER_HOST: usize = 8;

/// How long an idle pooled connection stays open before eviction.
pub(crate) const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// How long a TCP socket sits idle before OS keep-alive probes check whether the peer is still reachable
/// (explicitly pinning reqwest's 15-second probe interval against future upstream default changes).
pub(crate) const TCP_KEEPALIVE: Duration = Duration::from_secs(15);

/// How often an HTTP/2 connection, idle or not, pings its peer to detect dead links and keep NAT and load-balancer
/// state warm between sends.
pub(crate) const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Default bound an HTTP/2 keep-alive ping waits for a pong before closing a dead connection.
pub(crate) const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// The most IP-pinned pooled clients kept per [`Client`] in LRU order; evicting the oldest closes its idle
/// connections and bounds file descriptors and memory across many distinct origins.
const MAX_POOLED_CLIENTS: usize = 32;

/// How long [`Client::new`] and [`Client::with_handle`] reuse a name's resolved addresses before resolving it again.
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// How long a send waits before handing a part again, while [`AHEAD`] parts already wait for its caller.
pub(crate) const FULL: Duration = Duration::from_millis(5);

/// The most name lookups one [`Client`] and its clones may have in flight at once: 64, the ceiling on the resolver
/// threads they may spend. A lookup can outlive the send that started it, which is why this counts lookups and not
/// sends.
const MAX_LOOKUPS: usize = 64;

/// The most name lookups one caller may have in flight at once: 8, an eighth of [`MAX_LOOKUPS`], so no one caller can
/// hold the client's ceiling. A caller at its full share still leaves every other caller its own, and eight callers
/// can each sit at their share before the ceiling binds. Both counts apply to one lookup: it holds its caller's place
/// and a place in the client, so a caller that rotated names to dodge its share would only meet the client's ceiling
/// instead. A caller leaves the table when its last lookup returns, so the table holds only callers with lookups
/// running. A send that needs a lookup and names no caller is refused rather than pooled, since an empty name would
/// be one bucket shared by every send that forgot to name one; a send to an IP literal needs no lookup, so it takes
/// no place and is not refused.
const MAX_LOOKUPS_PER_CALLER: usize = 8;

/// Set `count` to what `next` makes of its value, trying again whenever another thread changed it first: the value it
/// replaced, or the value `next` declined to replace.
pub(crate) fn update(count: &AtomicUsize, next: impl Fn(usize) -> Option<usize>) -> Result<usize, usize> {
    let mut held = count.load(Ordering::Acquire);
    while let Some(value) = next(held) {
        match count.compare_exchange_weak(held, value, Ordering::AcqRel, Ordering::Acquire) {
            Ok(replaced) => return Ok(replaced),
            Err(changed) => held = changed,
        }
    }
    Err(held)
}

/// The lookup budget of one [`Client`]: how many lookups are running across every send on it, and how many each
/// caller holds, so each is held to [`MAX_LOOKUPS_PER_CALLER`] and the client to [`MAX_LOOKUPS`]. A caller leaves
/// the map when its last lookup returns.
#[derive(Default)]
pub(crate) struct LookupBudget {
    lookups: AtomicUsize,
    shares: Mutex<BTreeMap<String, usize>>,
}

/// One lookup's place under its caller's [`MAX_LOOKUPS_PER_CALLER`] and its client's [`MAX_LOOKUPS`]. The blocking
/// thread that resolves a name holds it and drops it when the resolver returns, so a lookup a send stopped waiting
/// for still counts for as long as it runs.
pub(crate) struct Slot {
    budget: Arc<LookupBudget>,
    caller: String,
}

impl Slot {
    /// A place for `caller` under `budget`, or why there is none: no caller is named, its share is full, or the
    /// client's ceiling is.
    pub(crate) fn take(budget: &Arc<LookupBudget>, caller: &str) -> Result<Self, String> {
        if caller.is_empty() {
            return Err("a send names no caller; name lookups are budgeted per caller".into());
        }
        let mut shares = budget.shares.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let held = shares.get(caller).copied().unwrap_or(0);
        if held >= MAX_LOOKUPS_PER_CALLER {
            return Err(format!(
                "{caller} has {held} name lookups in flight; one caller may have {MAX_LOOKUPS_PER_CALLER}"
            ));
        }
        match update(&budget.lookups, |live| (live < MAX_LOOKUPS).then_some(live + 1)) {
            Ok(_) => {
                shares.insert(caller.to_owned(), held + 1);
                Ok(Self { budget: Arc::clone(budget), caller: caller.to_owned() })
            }
            Err(live) => Err(format!("{live} name lookups are in flight; the process cap is {MAX_LOOKUPS}")),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.budget.lookups.fetch_sub(1, Ordering::AcqRel);
        let mut shares = self.budget.shares.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(held) = shares.get_mut(&self.caller) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                shares.remove(&self.caller);
            }
        }
    }
}

/// The bounds one send carries, per stage: the wait for the head (the lookup, the connect, TLS and the reply's
/// status and headers are all in it), the wait between two body chunks, and the whole reply. [`Timeouts::default`]
/// is thirty seconds to connect, five minutes to the head, fifteen minutes between chunks and no bound on the whole. A
/// bound too long for the clock to reach, such as `Duration::MAX`, is no bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// The longest the connection may take to open, its TCP connect and its TLS handshake, once the caller has
    /// admitted an address. It runs inside [`header`](Self::header), which still bounds the whole wait for the head.
    pub connect: Duration,
    /// The longest the head may take, the host's lookup and the connection in it.
    pub header: Duration,
    /// The longest the next body chunk may take after the previous part.
    pub chunk: Duration,
    /// The longest the whole reply may take, `None` for no bound of its own.
    pub total: Option<Duration>,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { connect: CONNECT, header: HEADER, chunk: CHUNK, total: None }
    }
}

/// The stage of a send that passed its bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The opening of the connection: the TCP connect and the TLS handshake.
    Connect,
    /// The wait for the reply's head: the lookup, the connect, TLS, the status and headers.
    Header,
    /// The wait for the next body chunk.
    Chunk,
    /// The whole reply.
    Total,
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Stage::Connect => "connect",
            Stage::Header => "header",
            Stage::Chunk => "chunk",
            Stage::Total => "total",
        })
    }
}

/// How a send turns the URL's host and port into addresses. [`Client::new`] uses the operating system's; a test
/// hands its own through [`Client::with_resolver`], so a lookup it holds open shows a stop or a bound reaching it.
pub trait Resolver: Send + Sync + fmt::Debug {
    /// The addresses `host` resolves to, at `port`.
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// The operating system's resolver.
#[derive(Debug)]
struct System;

impl Resolver for System {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        (host, port).to_socket_addrs().map(|addresses| addresses.collect())
    }
}

/// Identifies one IP-pinned connection pool: a pooled `reqwest::Client` serves only one
/// `(connect, scheme, host, port, ip)` tuple, so an idle HTTP/1.1 or HTTP/2 connection opened under one send's
/// admission can never be reused by a send whose fresh DNS resolution or `admit` predicate did not admit that
/// exact IP address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolKey {
    pub(crate) connect: Duration,
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) ip: IpAddr,
}

/// Resolver bound to one pooled `reqwest::Client`. Starts with the admitted addresses of the cold send that built
/// the client; before the client is published into [`ClientPool`] for a multi-address cold send, [`pin`](Self::pin)
/// narrows it permanently to the single verified `SocketAddr` that connected. Any lookup for another host fails.
#[derive(Debug)]
pub(crate) struct PinnedPoolResolver {
    host: String,
    addresses: Mutex<Vec<SocketAddr>>,
}

impl PinnedPoolResolver {
    pub(crate) fn new(host: String, addresses: Vec<SocketAddr>) -> Self {
        Self { host, addresses: Mutex::new(addresses) }
    }

    pub(crate) fn pin(&self, address: SocketAddr) {
        let mut guard = self.addresses.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = vec![address];
    }
}

impl Resolve for PinnedPoolResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let requested = name.as_str().to_owned();
        let expected = self.host.clone();
        let addresses = self.addresses.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
        Box::pin(async move {
            if !expected.eq_ignore_ascii_case(&requested) {
                return Err(format!("{requested} is not the host this send admitted").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// Shared fallback Tokio runtime when a caller constructs a [`Client`] outside an existing runtime.
fn shared_runtime() -> Result<tokio::runtime::Handle, BuildError> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return Ok(handle);
    }
    static RUNTIME: std::sync::OnceLock<Result<tokio::runtime::Handle, String>> = std::sync::OnceLock::new();
    match RUNTIME.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("pinned-http".into())
            .spawn(move || {
                #[tokio::main(flavor = "current_thread")]
                async fn drive(tx: std::sync::mpsc::SyncSender<tokio::runtime::Handle>) {
                    let _ = tx.send(tokio::runtime::Handle::current());
                    std::future::pending::<()>().await;
                }
                drive(tx);
            })
            .map_err(|e| e.to_string())?;
        rx.recv().map_err(|e| e.to_string())
    }) {
        Ok(handle) => Ok(handle.clone()),
        Err(error) => Err(BuildError(format!("the client's runtime: {error}"))),
    }
}

/// Verifies once per process that the TLS backend and OS root certificates initialize cleanly. It also loads those
/// roots before any send starts, so no send's bounds pay for it.
fn verify_tls_once() -> Result<(), BuildError> {
    static VERIFIED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    match VERIFIED.get_or_init(|| {
        build_pooled(
            CONNECT,
            HTTP2_KEEP_ALIVE_TIMEOUT,
            false,
            None,
            Arc::new(PinnedPoolResolver::new(String::new(), Vec::new())),
        )
        .map(|_| ())
        .map_err(|error| error.0)
    }) {
        Ok(()) => Ok(()),
        Err(error) => Err(BuildError(error.clone())),
    }
}

/// An HTTP and WebSocket client that connects only to addresses its caller admitted, configured one way for every
/// send: TLS runs on rustls and trusts the operating system's root certificates, read once per process when the first
/// client is built; HTTP/2 multiplexing, `gzip`/`zstd` decompression and IP-pinned connection pooling keep warm
/// connections keyed by `(connect, scheme, host, port, ip)` so a send only ever reuses a connection to an IP its own
/// caller admitted. A redirect is never followed, so a `3xx` is a reply like any other and the caller decides on the
/// next host. No proxy is used, since a proxy would connect to addresses the caller never checked. Nothing is retried,
/// so a `429` or a refused stream reaches the caller as it came.
#[derive(Clone)]
pub struct Client {
    resolver: Arc<dyn Resolver>,
    /// The runtime every send runs on: the one it was built on, or the crate's own shared one.
    runtime: tokio::runtime::Handle,
    /// Bounded LRU cache of IP-pinned pooled `reqwest::Client` instances.
    pools: Arc<ClientPool>,
    /// The lookup budget shared by every clone of this client.
    lookups: Arc<LookupBudget>,
    /// What names resolved to, reused for [`DNS_CACHE_TTL`] by the operating system's resolver and off otherwise.
    dns: Arc<DnsCache>,
    /// Open WebSocket connections kept between turns, shared by every clone of this client.
    ws_pool: Arc<ws::WsPool>,
    /// The names of the headers that steer a WebSocket turn and describe its reply.
    ws_control: Arc<WsControlHeaders>,
    /// How long an HTTP/2 keep-alive ping waits for a pong before closing the connection.
    http2_keep_alive_timeout: Duration,
    /// Whether HTTP sends bypass connection pooling and force a fresh HTTP/1.1 connection per attempt.
    fresh_http1: bool,
    /// TLS session-ticket store shared across this client's clones, pooled origins, and reconnects.
    tls_sessions: Arc<dyn rustls::client::ClientSessionStore>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("resolver", &self.resolver).finish_non_exhaustive()
    }
}

impl Client {
    /// The client, with its one configuration. It fails only when the TLS backend or its runtime can't
    /// be set up.
    /// Names resolve through the operating system and are reused for thirty seconds.
    pub fn new() -> Result<Self, BuildError> {
        Ok(Self::with_resolver(Arc::new(System))?.with_dns_cache_ttl(DNS_CACHE_TTL))
    }

    /// The client pinned to an explicit Tokio runtime handle. Names are reused for thirty seconds, as with [`new`].
    ///
    /// [`new`]: Self::new
    pub fn with_handle(runtime: tokio::runtime::Handle) -> Result<Self, BuildError> {
        Ok(Self::with_resolver_and_handle(Arc::new(System), runtime)?.with_dns_cache_ttl(DNS_CACHE_TTL))
    }

    /// The client with `resolver` in place of the operating system's, so a test can hold a lookup open and watch a
    /// stop or a bound reach it. Every send asks `resolver` again unless [`with_dns_cache_ttl`] turns caching on.
    ///
    /// [`with_dns_cache_ttl`]: Self::with_dns_cache_ttl
    pub fn with_resolver(resolver: Arc<dyn Resolver>) -> Result<Self, BuildError> {
        let runtime = shared_runtime()?;
        Self::with_resolver_and_handle(resolver, runtime)
    }

    /// The client with a custom `resolver` and an explicit Tokio runtime `handle`.
    pub fn with_resolver_and_handle(
        resolver: Arc<dyn Resolver>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, BuildError> {
        // Verify the TLS backend and OS roots initialize cleanly once per process.
        verify_tls_once()?;
        Ok(Self {
            resolver,
            runtime,
            pools: Arc::default(),
            lookups: Arc::default(),
            dns: Arc::new(DnsCache::new(Duration::ZERO)),
            ws_pool: Arc::default(),
            ws_control: Arc::default(),
            http2_keep_alive_timeout: HTTP2_KEEP_ALIVE_TIMEOUT,
            fresh_http1: false,
            tls_sessions: tls::session_store(),
        })
    }

    /// This client with a fresh cache that reuses what a name resolved to for `ttl`; `Duration::ZERO` turns it off.
    /// A reused answer is still judged by each send's `admit`, address by address, before anything connects.
    #[must_use]
    pub fn with_dns_cache_ttl(mut self, ttl: Duration) -> Self {
        self.dns = Arc::new(DnsCache::new(ttl));
        self
    }

    /// This client with an explicit HTTP/2 keep-alive ping pong timeout (default: 5 seconds). A zero duration
    /// resets to the 5-second default so idle HTTP/2 connections are never torn down before a pong can return.
    /// Starts with a fresh connection pool only when the effective timeout changes, so existing pooled clones keep
    /// their previous timeout.
    #[must_use]
    pub fn with_http2_keep_alive_timeout(mut self, timeout: Duration) -> Self {
        let effective = if timeout.is_zero() { HTTP2_KEEP_ALIVE_TIMEOUT } else { timeout };
        if self.http2_keep_alive_timeout != effective {
            self.http2_keep_alive_timeout = effective;
            self.pools = Arc::default();
        }
        self
    }

    /// This client configured to open a fresh, pool-less HTTP/1.1 connection (`pool_max_idle_per_host(0)`, ALPN
    /// `http/1.1`) for every HTTP send while preserving IP-pinned SSRF admission and shared TLS session tickets.
    /// Intended for fast retry lanes escaping a wedged or broken pooled HTTP/2 connection.
    #[must_use]
    pub fn with_fresh_http1(mut self) -> Self {
        self.fresh_http1 = true;
        self.pools = Arc::default();
        self
    }

    /// Send `request` and hand its reply to `received` part by part: the head once, then the body in chunks,
    /// in the order they came. The host is resolved inside the send, after the caller's stop is read, and the
    /// client connects only to the addresses `admit` passes, so a name is never resolved again behind the check.
    /// Stop when `received` breaks or `stopped` answers `true`; either ends the send with `Ok`, and drops the
    /// connection. A stage past its [`Timeouts`] bound fails the send with [`SendError::TimedOut`]. `caller` names
    /// who sends, such as a tenant or a component; take it from a source the request's author doesn't control. One
    /// caller may have eight name lookups in flight, and a client and its clones sixty-four, so no one caller can hold
    /// every lookup; a send that needs a lookup and names no caller is refused. A send to an IP literal needs no
    /// lookup, so it is neither held nor refused.
    pub fn send<R>(
        &self,
        caller: &str,
        request: &Request<'_>,
        admit: &dyn Fn(IpAddr) -> Result<(), R>,
        stopped: &(dyn Fn() -> bool + Sync),
        received: &mut dyn FnMut(Part) -> ControlFlow<()>,
    ) -> Result<(), SendError<R>> {
        self.sent(caller, request, Records::Each, admit, stopped, received)
    }

    /// [`Client::send`], except that every address the host resolves to must pass `admit`: one that fails refuses
    /// the whole name with its refusal, and the client connects to none, where [`Client::send`] drops it and
    /// connects to the rest. A name that mixes public and local records is the shape a rebinding takes, so a send
    /// with no endpoint of its own to hold its addresses to is held to all of them.
    pub fn send_all_or_none<R>(
        &self,
        caller: &str,
        request: &Request<'_>,
        admit: &dyn Fn(IpAddr) -> Result<(), R>,
        stopped: &(dyn Fn() -> bool + Sync),
        received: &mut dyn FnMut(Part) -> ControlFlow<()>,
    ) -> Result<(), SendError<R>> {
        self.sent(caller, request, Records::Every, admit, stopped, received)
    }

    /// The send behind [`Client::send`] and [`Client::send_all_or_none`]: `records` says which of the resolved
    /// addresses must pass.
    fn sent<R>(
        &self,
        caller: &str,
        request: &Request<'_>,
        records: Records,
        admit: &dyn Fn(IpAddr) -> Result<(), R>,
        stopped: &(dyn Fn() -> bool + Sync),
        received: &mut dyn FnMut(Part) -> ControlFlow<()>,
    ) -> Result<(), SendError<R>> {
        if stopped() {
            return Ok(());
        }
        let started = Instant::now();
        let url = Url::parse(request.url).map_err(|error| SendError::Unreachable(format!("the URL: {error}")))?;
        if matches!(url.scheme(), "ws" | "wss") {
            return ws::send(
                self,
                caller,
                request,
                url,
                WsOptions::default(),
                ws::Gate { records, admit, stopped, received },
            );
        }
        let prepared = prepare(request, url.clone()).map_err(SendError::InvalidRequest)?;
        let (parts, events) = mpsc::sync_channel(AHEAD);
        let (gate, permit) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let attempt = Attempt {
            caller: caller.to_owned(),
            url,
            request: prepared,
            started,
            timeouts: request.timeouts,
            pools: Arc::clone(&self.pools),
            resolver: Arc::clone(&self.resolver),
            lookups: Arc::clone(&self.lookups),
            dns: Arc::clone(&self.dns),
            http2_keep_alive_timeout: self.http2_keep_alive_timeout,
            fresh_http1: self.fresh_http1,
            tls_sessions: Arc::clone(&self.tls_sessions),
        };
        // The send's task stops at its next look once the caller is done with it, however `deliver` ended.
        let _cancel = Cancel(Arc::clone(&cancelled));
        let _task = self.runtime.spawn(exchange(attempt, parts, permit, cancelled));
        deliver(events, gate, records, admit, stopped, received)
    }
}

/// The most chars of a header's name an error about it shows.
pub(crate) const NAMED: usize = 64;

/// A request to send. The client builds the authority from the URL; a `Host` among the headers is the caller's
/// to leave out.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The method, an HTTP token.
    pub method: &'a str,
    /// The URL, `http`, `https`, `ws` or `wss` with a host.
    pub url: &'a str,
    /// The headers, in the order they go out.
    pub headers: &'a [(String, String)],
    /// The body; an empty one sends none.
    pub body: &'a [u8],
    /// The bounds this send carries, per stage.
    pub timeouts: Timeouts,
}

/// One part of a reply: the head once, then the body in chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// The status and headers.
    Head {
        /// The status code.
        status: u16,
        /// The headers, as the reply named them.
        headers: Vec<(String, String)>,
    },
    /// The next chunk of the body.
    Body(Vec<u8>),
}

/// Which of the addresses a host resolves to must pass the caller's `admit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Records {
    /// Each one is judged alone: the ones that pass are connected to, the rest dropped, and the send is refused
    /// only when none passes.
    Each,
    /// Every one must pass, or the send is refused whole.
    Every,
}

/// Why a send gave no whole reply. `R` is the caller's refusal, from its `admit`.
#[derive(Debug)]
pub enum SendError<R> {
    /// Every address the host resolved to failed `admit` (the first refusal): the client connected to none and
    /// sent nothing.
    Refused(R),
    /// The request couldn't be built, the host resolved to nothing, or the client reached no address or the
    /// connection broke before the head.
    Unreachable(String),
    /// The connection broke after the head.
    Disconnected(String),
    /// The request itself is one the HTTP client refuses: a method, a header name or a header value it can't send.
    InvalidRequest(String),
    /// The reply passed its bound at `stage`.
    TimedOut(Stage),
}

/// Why a [`Client`] couldn't be built or configured.
#[derive(Debug)]
pub struct BuildError(String);

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the HTTP client: {}", self.0)
    }
}

impl Error for BuildError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_builds_on_rustls_with_the_operating_systems_roots() {
        Client::new().expect("the client builds");
    }

    #[test]
    fn tls_session_store_is_shared_per_client_and_isolated_across_clients() {
        let first = Client::new().expect("first client");
        let second = Client::new().expect("second client");
        assert!(
            !Arc::ptr_eq(&first.tls_sessions, &second.tls_sessions),
            "distinct Client::new instances must not share TLS session tickets"
        );
        let cloned = first.clone();
        assert!(Arc::ptr_eq(&first.tls_sessions, &cloned.tls_sessions));
        let fresh = first.clone().with_fresh_http1();
        assert!(Arc::ptr_eq(&first.tls_sessions, &fresh.tls_sessions));
        assert!(fresh.fresh_http1);
        let same_timeout = first.clone().with_http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
        assert!(Arc::ptr_eq(&first.pools, &same_timeout.pools));
        let zero_timeout = first.clone().with_http2_keep_alive_timeout(Duration::ZERO);
        assert_eq!(zero_timeout.http2_keep_alive_timeout, HTTP2_KEEP_ALIVE_TIMEOUT);
        assert!(Arc::ptr_eq(&first.pools, &zero_timeout.pools));
        let custom_timeout = first.clone().with_http2_keep_alive_timeout(Duration::from_secs(7));
        assert_eq!(custom_timeout.http2_keep_alive_timeout, Duration::from_secs(7));
        assert!(Arc::ptr_eq(&first.tls_sessions, &custom_timeout.tls_sessions));
        assert!(!Arc::ptr_eq(&first.pools, &custom_timeout.pools));
        let reset_zero = custom_timeout.clone().with_http2_keep_alive_timeout(Duration::ZERO);
        assert_eq!(reset_zero.http2_keep_alive_timeout, HTTP2_KEEP_ALIVE_TIMEOUT);
        assert!(!Arc::ptr_eq(&custom_timeout.pools, &reset_zero.pools));
    }

    /// A header the client can't build is named by its place and a short, escaped head of its name, never a
    /// 70,000-byte name whole and never its value; its twin, a header it can build, is prepared.
    #[test]
    fn a_header_that_cant_be_built_is_named_short_by_its_place_and_its_twin_is_prepared() {
        let url = Url::parse("https://a.example/").unwrap();
        let long = format!("{}\u{1}", "x".repeat(70_000));
        for headers in [
            vec![("ok".to_string(), "1".to_string()), (long, "1".to_string())],
            vec![("ok".to_string(), "1".to_string()), ("x-a".to_string(), "SECRET\u{1}".to_string())],
        ] {
            let request = Request {
                method: "GET",
                url: "https://a.example/",
                headers: &headers,
                body: b"",
                timeouts: Timeouts::default(),
            };
            let error = prepare(&request, url.clone()).unwrap_err();
            assert!(
                error.starts_with("headers[1] \"") && error.len() < 200 && !error.contains("SECRET"),
                "{}",
                &error[..error.len().min(200)]
            );
        }
        let headers = vec![("x-secret".to_string(), "SECRET".to_string())];
        let request = Request {
            method: "GET",
            url: "https://a.example/",
            headers: &headers,
            body: b"",
            timeouts: Timeouts::default(),
        };
        assert!(prepare(&request, url).is_ok());
    }
}
