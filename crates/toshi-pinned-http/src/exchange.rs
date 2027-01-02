//! HTTP exchange execution, timeout polling, reqwest client construction, and response delivery.

use std::error::Error;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::task::Poll;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Method, Url};
use tokio::sync::oneshot;

use super::{
    BuildError, ClientPool, DnsCache, FULL, HTTP2_KEEP_ALIVE_INTERVAL, LookupBudget, NAMED, POOL_IDLE_TIMEOUT,
    POOL_MAX_IDLE_PER_HOST, Part, PinnedPoolResolver, PoolKey, Records, Request, Resolver, SendError, Slot, Stage,
    TCP_KEEPALIVE, TICK, Timeouts, tls,
};

/// Sets the send's flag when the caller is done with it, so its task stops at its next look.
pub(crate) struct Cancel(pub(crate) Arc<AtomicBool>);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The send itself, a task on the client's runtime: the lookup, the caller's admission, the connect, the head, then
/// each chunk, until the reply ends, the caller is done with it, or a stage passes its bound.
pub(super) async fn exchange(
    attempt: Attempt,
    parts: SyncSender<Event>,
    permit: oneshot::Receiver<Vec<SocketAddr>>,
    cancelled: Arc<AtomicBool>,
) {
    let Attempt {
        caller,
        url,
        request,
        started,
        timeouts,
        pools,
        resolver,
        lookups,
        dns,
        http2_keep_alive_timeout,
        fresh_http1,
        tls_sessions,
    } = attempt;
    let quit = || cancelled.load(Ordering::Relaxed);
    let quit: &(dyn Fn() -> bool + Sync) = &quit;
    let total = timeouts.total.and_then(|total| started.checked_add(total)).map(|at| (at, Stage::Total));
    let head = started.checked_add(timeouts.header).map(|at| (at, Stage::Header));
    let Some((host, port)) = authority(&url) else {
        hand(&parts, Event::Unreachable("the URL names no host or port".into()), quit).await;
        return;
    };
    let host_lower = host.to_ascii_lowercase();
    // A cached answer skips only the lookup: it is handed on as `Resolved` below, so `admit` still judges it.
    let known = match host.parse::<IpAddr>() {
        Ok(address) => Some(vec![SocketAddr::new(address, port)]),
        Err(_) => dns.get(&host_lower, port),
    };
    let resolved = match known {
        Some(addresses) => Ok(addresses),
        None => {
            let slot = match Slot::take(&lookups, &caller) {
                Ok(slot) => slot,
                Err(why) => {
                    hand(&parts, Event::Unreachable(why), quit).await;
                    return;
                }
            };
            let (name, port) = (host.clone(), port);
            let lookup = tokio::task::spawn_blocking(move || {
                let _held = slot;
                resolver.resolve(&name, port)
            });
            match until(lookup, quit, first(head, total)).await {
                Waited::Stopped => return,
                Waited::TimedOut(stage) => {
                    hand(&parts, Event::TimedOut(stage), quit).await;
                    return;
                }
                Waited::Done(Ok(Ok(addresses))) => {
                    dns.insert(host_lower.clone(), port, &addresses);
                    Ok(addresses)
                }
                Waited::Done(Ok(Err(error))) => Err(format!("{host} resolves to no address: {error}")),
                Waited::Done(Err(error)) => Err(format!("the resolver's thread: {error}")),
            }
        }
    };
    let addresses = match resolved {
        Ok(addresses) => addresses,
        Err(why) => {
            hand(&parts, Event::Unreachable(why), quit).await;
            return;
        }
    };
    if !hand(&parts, Event::Resolved(addresses), quit).await {
        return;
    }
    let admitted = match until(permit, quit, first(head, total)).await {
        Waited::Stopped | Waited::Done(Err(_)) => return,
        Waited::TimedOut(stage) => {
            hand(&parts, Event::TimedOut(stage), quit).await;
            return;
        }
        Waited::Done(Ok(addresses)) => addresses,
    };
    let scheme = url.scheme().to_ascii_lowercase();
    // Sticky warm IP: when any admitted address already has a pooled client, the most recently used one wins over
    // the resolver's order, so a CDN rotating its records keeps reusing the warm connection. Fresh HTTP/1.1 escape
    // sends skip the pool entirely so they never reuse a wedged connection.
    let cached =
        if fresh_http1 { None } else { pools.get_matching(timeouts.connect, &scheme, &host_lower, port, &admitted) };
    let (http, deferred_pin) = match cached {
        Some(cached) => (cached, None),
        None => {
            let pin_resolver = Arc::new(PinnedPoolResolver::new(host.clone(), admitted.clone()));
            let build_resolver = Arc::clone(&pin_resolver);
            let connect = timeouts.connect;
            let sessions = Some(Arc::clone(&tls_sessions));
            let build_task = tokio::task::spawn_blocking(move || {
                build_pooled(connect, http2_keep_alive_timeout, fresh_http1, sessions, build_resolver)
            });
            let built = match until(build_task, quit, first(head, total)).await {
                Waited::Stopped => return,
                Waited::TimedOut(stage) => {
                    hand(&parts, Event::TimedOut(stage), quit).await;
                    return;
                }
                Waited::Done(Ok(Ok(client))) => client,
                Waited::Done(Ok(Err(error))) => {
                    hand(&parts, Event::Unreachable(error.to_string()), quit).await;
                    return;
                }
                Waited::Done(Err(error)) => {
                    hand(&parts, Event::Unreachable(format!("the client builder's thread: {error}")), quit).await;
                    return;
                }
            };
            if fresh_http1 {
                (built, None)
            } else if admitted.len() == 1 {
                let key = PoolKey { connect: timeouts.connect, scheme, host: host_lower, port, ip: admitted[0].ip() };
                (pools.get_or_insert(key, built), None)
            } else {
                (built, Some((pin_resolver, scheme, host_lower)))
            }
        }
    };
    let mut response = match until(http.execute(request), quit, first(head, total)).await {
        Waited::Stopped => return,
        Waited::TimedOut(stage) => {
            hand(&parts, Event::TimedOut(stage), quit).await;
            return;
        }
        Waited::Done(Ok(response)) => response,
        // The configuration bounds nothing but the connect, so a timeout reqwest reports is the connect's.
        Waited::Done(Err(error)) if error.is_timeout() => {
            hand(&parts, Event::TimedOut(Stage::Connect), quit).await;
            return;
        }
        Waited::Done(Err(error)) => {
            hand(&parts, Event::Unreachable(described(&error.without_url())), quit).await;
            return;
        }
    };
    if let Some((pin_resolver, scheme, host_lower)) = deferred_pin
        && let Some(remote) = response.remote_addr()
        && admitted.iter().any(|address| address.ip() == remote.ip())
    {
        pin_resolver.pin(SocketAddr::new(remote.ip(), port));
        pools.insert_if_absent(
            PoolKey { connect: timeouts.connect, scheme, host: host_lower, port, ip: remote.ip() },
            http,
        );
    }
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
        .collect();
    if !hand(&parts, Event::Part(Part::Head { status: response.status().as_u16(), headers }), quit).await {
        return;
    }
    loop {
        let chunk = Instant::now().checked_add(timeouts.chunk).map(|at| (at, Stage::Chunk));
        let event = match until(response.chunk(), quit, first(chunk, total)).await {
            Waited::Stopped | Waited::Done(Ok(None)) => return,
            Waited::TimedOut(stage) => {
                hand(&parts, Event::TimedOut(stage), quit).await;
                return;
            }
            Waited::Done(Ok(Some(chunk))) => Event::Part(Part::Body(chunk.to_vec())),
            Waited::Done(Err(error)) => Event::Disconnected(described(&error.without_url())),
        };
        let broke = matches!(event, Event::Disconnected(_));
        if !hand(&parts, event, quit).await || broke {
            return;
        }
    }
}

/// Hand `event` to the caller, waiting while [`AHEAD`] parts already wait for it, without holding the runtime's
/// thread that every other send shares. `false` when the caller is done with the send.
pub(super) async fn hand(parts: &SyncSender<Event>, mut event: Event, quit: &(dyn Fn() -> bool + Sync)) -> bool {
    loop {
        match parts.try_send(event) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(back)) => {
                if quit() {
                    return false;
                }
                event = back;
                tokio::time::sleep(FULL).await;
            }
        }
    }
}

/// One send's own inputs: who sends, what to fetch, from when its bounds run, the bounds, the IP-pinned pool cache
/// and the resolver.
pub(super) struct Attempt {
    pub(super) caller: String,
    pub(super) url: Url,
    pub(super) request: reqwest::Request,
    pub(super) started: Instant,
    pub(super) timeouts: Timeouts,
    pub(super) pools: Arc<ClientPool>,
    pub(super) resolver: Arc<dyn Resolver>,
    pub(super) lookups: Arc<LookupBudget>,
    pub(super) dns: Arc<DnsCache>,
    pub(super) http2_keep_alive_timeout: Duration,
    pub(super) fresh_http1: bool,
    pub(super) tls_sessions: Arc<dyn rustls::client::ClientSessionStore>,
}

/// The client's configuration, its connect bound by `connect`: rustls as `tls` configures it, `TCP_NODELAY`,
/// TCP keep-alive probes, automatic `gzip`/`zstd` decompression, no redirect, proxy, or retry, and either bounded
/// HTTP/2+HTTP/1.1 pooling or a fresh pool-less HTTP/1.1 connection when `fresh_http1` is set.
fn configured(
    connect: Duration,
    http2_keep_alive_timeout: Duration,
    fresh_http1: bool,
    tls: rustls::ClientConfig,
) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .retry(reqwest::retry::never())
        .gzip(true)
        .zstd(true)
        .tcp_nodelay(true)
        .tcp_keepalive(TCP_KEEPALIVE)
        .connect_timeout(connect);
    if fresh_http1 {
        builder.http1_only().pool_max_idle_per_host(0)
    } else {
        builder
            .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
            .pool_idle_timeout(POOL_IDLE_TIMEOUT)
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(http2_keep_alive_timeout)
            .http2_keep_alive_while_idle(true)
    }
}

/// Build an IP-pinned client with `resolver`, which replays only addresses the send admitted.
pub(super) fn build_pooled(
    connect: Duration,
    http2_keep_alive_timeout: Duration,
    fresh_http1: bool,
    tls_sessions: Option<Arc<dyn rustls::client::ClientSessionStore>>,
    resolver: Arc<PinnedPoolResolver>,
) -> Result<reqwest::Client, BuildError> {
    let protocols: &[&str] = if fresh_http1 { &["http/1.1"] } else { &["h2", "http/1.1"] };
    let tls = tls::config(protocols, tls_sessions).map_err(BuildError)?;
    configured(connect, http2_keep_alive_timeout, fresh_http1, tls)
        .dns_resolver(resolver)
        .build()
        .map_err(|error| BuildError(described(&error)))
}

/// `error` and each of its sources, so a connection failure says why.
pub(super) fn described(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// `request` as reqwest sends it to `url`.
pub(super) fn prepare(request: &Request<'_>, url: Url) -> Result<reqwest::Request, String> {
    let method = Method::from_bytes(request.method.as_bytes()).map_err(|error| format!("the method: {error}"))?;
    let mut prepared = reqwest::Request::new(method, url);
    // A header is named by its place and at most the first NAMED chars of its name, escaped; never by its value.
    for (i, (name, value)) in request.headers.iter().enumerate() {
        let named = || format!("headers[{i}] {:?}", name.chars().take(NAMED).collect::<String>());
        let header = HeaderName::from_bytes(name.as_bytes()).map_err(|error| format!("{}: {error}", named()))?;
        let value = HeaderValue::from_str(value).map_err(|error| format!("{}'s value: {error}", named()))?;
        prepared.headers_mut().append(header, value);
    }
    if !request.body.is_empty() {
        *prepared.body_mut() = Some(request.body.to_vec().into());
    }
    Ok(prepared)
}

/// The URL's host, without its brackets, and its port.
pub(super) fn authority(url: &Url) -> Option<(String, u16)> {
    let host = url.host_str()?;
    let host = host.strip_prefix('[').and_then(|inner| inner.strip_suffix(']')).unwrap_or(host);
    Some((host.to_owned(), url.port_or_known_default()?))
}

/// What the client's thread hands the caller: the addresses to admit, a part, or why the send broke. The
/// channel's end is the reply's.
pub(super) enum Event {
    Resolved(Vec<SocketAddr>),
    Part(Part),
    Unreachable(String),
    Disconnected(String),
    TimedOut(Stage),
}

/// What a wait returned: `work`'s output, the caller's stop, or the bound it passed.
pub(super) enum Waited<T> {
    Done(T),
    Stopped,
    TimedOut(Stage),
}

/// `work`'s output, or the caller's stop, or `bound`, whichever comes first; `quit` and the bound are asked every
/// [`TICK`] while `work` waits.
pub(super) async fn until<F: Future>(
    work: F,
    quit: &(dyn Fn() -> bool + Sync),
    bound: Option<(Instant, Stage)>,
) -> Waited<F::Output> {
    let mut work = pin!(work);
    let mut tick = pin!(tokio::time::sleep(until_tick(bound)));
    poll_fn(|cx| {
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Waited::Done(done));
        }
        while tick.as_mut().poll(cx).is_ready() {
            if quit() {
                return Poll::Ready(Waited::Stopped);
            }
            if let Some(stage) = bound.and_then(|(at, stage)| (Instant::now() >= at).then_some(stage)) {
                return Poll::Ready(Waited::TimedOut(stage));
            }
            tick.as_mut().reset(tokio::time::Instant::now() + until_tick(bound));
        }
        Poll::Pending
    })
    .await
}

/// How long the next look at the stop and the bound may wait: never more than the bound has left.
fn until_tick(bound: Option<(Instant, Stage)>) -> Duration {
    match bound {
        Some((at, _)) => TICK.min(at.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))),
        None => TICK,
    }
}

/// The earlier of two bounds, with the stage it belongs to.
pub(super) fn first(a: Option<(Instant, Stage)>, b: Option<(Instant, Stage)>) -> Option<(Instant, Stage)> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// Hand each part from the client's thread to `received`, on the caller's thread, until the reply ends, it
/// breaks, `received` breaks or `stopped` answers `true`. The addresses the client resolved come here first, so
/// the caller's `admit` runs where its refusal lives, over the ones `records` names.
pub(super) fn deliver<R>(
    events: Receiver<Event>,
    gate: oneshot::Sender<Vec<SocketAddr>>,
    records: Records,
    admit: &dyn Fn(IpAddr) -> Result<(), R>,
    stopped: &dyn Fn() -> bool,
    received: &mut dyn FnMut(Part) -> ControlFlow<()>,
) -> Result<(), SendError<R>> {
    let mut gate = Some(gate);
    loop {
        if stopped() {
            return Ok(());
        }
        match events.recv_timeout(TICK) {
            Ok(Event::Resolved(addresses)) => {
                let mut admitted = Vec::new();
                let mut refused = None;
                for address in addresses {
                    match admit(address.ip()) {
                        Ok(()) => admitted.push(address),
                        Err(refusal) => {
                            refused.get_or_insert(refusal);
                        }
                    }
                }
                match (admitted.is_empty(), refused) {
                    (_, Some(refusal)) if records == Records::Every => return Err(SendError::Refused(refusal)),
                    (false, _) => {
                        if let Some(gate) = gate.take() {
                            let _ = gate.send(admitted);
                        }
                    }
                    (true, Some(refusal)) => return Err(SendError::Refused(refusal)),
                    (true, None) => return Err(SendError::Unreachable("the host resolves to no address".into())),
                }
            }
            Ok(Event::Part(part)) => {
                if received(part).is_break() {
                    return Ok(());
                }
            }
            Ok(Event::Unreachable(why)) => return Err(SendError::Unreachable(why)),
            Ok(Event::Disconnected(why)) => return Err(SendError::Disconnected(why)),
            Ok(Event::TimedOut(stage)) => return Err(SendError::TimedOut(stage)),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}
