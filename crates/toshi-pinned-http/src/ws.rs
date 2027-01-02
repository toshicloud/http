//! Outbound WebSocket (RFC 6455) turns on the crate's HTTP client. A `ws` or `wss` URL upgrades an HTTP/1.1
//! connection to an address the caller admitted, sends the request's body as one text message, and hands each
//! text message on as one line of the body. A pool key keeps the socket open for the next turn of the same caller,
//! URL and headers. The control headers that steer this, named by [`WsControlHeaders`], are read here and never sent.

mod control;
mod frame;
mod handshake;
mod hash;
mod pool;

use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

use reqwest::Url;
use reqwest::header::HeaderName;
use tokio::sync::{Notify, oneshot};

use crate::dns::DnsCache;
use crate::{
    AHEAD, BuildError, Cancel, Client, Event, LookupBudget, Part, Records, Request, Resolver, SendError, Slot, Stage,
    Timeouts, Waited, authority, deliver, described, first, hand, prepare, until, update,
};
pub use control::WsControlHeaders;
use frame::{FrameError, MAX_FRAME_BYTES, WsIncoming};
use handshake::ConnectOutcome;
use hash::auth_fingerprint;
pub(crate) use pool::WsPool;
use pool::{PooledWs, WsPoolKey};

/// Headers the upgrade sets itself, or that describe a body the upgrade no longer carries: a caller's copy is
/// dropped, so a caller can't forge the handshake or frame a body the server would wait for.
const OWNED: [&str; 9] = [
    "host",
    "connection",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "content-length",
    "transfer-encoding",
];

/// The most message bytes a turn holds handed on but not yet taken by the caller; the next message is read only
/// once the caller has taken enough to bring them under this.
const MAX_QUEUED_WS_BYTES: usize = MAX_FRAME_BYTES;

/// What the caller's side of a turn tells the turn's task: the bytes handed on and not yet taken, how many parts
/// the caller took and went on from, and whether it is done with the turn (a break, its stop, or its return).
#[derive(Default)]
struct WsDelivery {
    queued_bytes: AtomicUsize,
    delivered_parts: AtomicU64,
    aborted: AtomicBool,
    notify: Notify,
}

impl WsDelivery {
    /// The caller is done with the turn: its socket is never pooled.
    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Whether the caller is done with the turn, or the turn's task was told to quit.
    fn ended(&self, quit: &(dyn Fn() -> bool + Sync)) -> bool {
        self.aborted.load(Ordering::Acquire) || quit()
    }

    /// Resolves once `ready` holds or the turn has ended. The wake is armed before each look, so one that comes
    /// between the look and the wait is never lost.
    async fn settled(&self, ready: impl Fn() -> bool, quit: &(dyn Fn() -> bool + Sync)) {
        loop {
            let mut notified = pin!(self.notify.notified());
            notified.as_mut().enable();
            if ready() || self.ended(quit) {
                return;
            }
            notified.await;
        }
    }
}

/// Marks the turn ended when the caller's side returns, however it returns, so the turn's task never waits on it.
struct AbortOnDrop(Arc<WsDelivery>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How a WebSocket send keeps its socket, named directly rather than in [`WsControlHeaders`]. A send with no
/// pool key opens a socket for its one turn and closes it after.
#[derive(Clone, Copy, Debug, Default)]
pub struct WsOptions<'a> {
    /// The key a later turn names to reuse this turn's socket; `None` or blank keeps the socket for this turn only.
    pub pool_key: Option<&'a str>,
    /// The top-level JSON `"type"` values whose message ends a turn and returns its socket to the pool.
    pub end_types: &'a [String],
}

/// The caller's side of a send: which records must pass `admit`, its stop, and where the parts go.
pub(crate) struct Gate<'g, R> {
    pub(crate) records: Records,
    pub(crate) admit: &'g dyn Fn(IpAddr) -> Result<(), R>,
    pub(crate) stopped: &'g (dyn Fn() -> bool + Sync),
    pub(crate) received: &'g mut dyn FnMut(Part) -> ControlFlow<()>,
}

impl Client {
    /// [`Client::send`] to a `ws` or `wss` URL with `options` named directly; a control header among the request's
    /// (see [`WsControlHeaders`]) is still read, `options` winning for the pool key and the end types of both
    /// counting, and never sent. The reply's head is a synthetic `200` with the
    /// [`generation`](WsControlHeaders::generation) and [`reused`](WsControlHeaders::reused) headers; each text
    /// message follows as one body part ending in `\n`. A turn ends cleanly on a message whose JSON `type` is one of
    /// the end types, and its socket goes back to the pool; a close, a stop, a break or an error closes it instead. A
    /// pooled socket found dead before its first message is replaced once by a fresh one.
    pub fn send_ws<R>(
        &self,
        caller: &str,
        request: &Request<'_>,
        options: WsOptions<'_>,
        admit: &dyn Fn(IpAddr) -> Result<(), R>,
        stopped: &(dyn Fn() -> bool + Sync),
        received: &mut dyn FnMut(Part) -> ControlFlow<()>,
    ) -> Result<(), SendError<R>> {
        self.ws_sent(caller, request, options, Gate { records: Records::Each, admit, stopped, received })
    }

    /// [`Client::send_ws`], held to every address the host resolves to, as [`Client::send_all_or_none`] is.
    pub fn send_ws_all_or_none<R>(
        &self,
        caller: &str,
        request: &Request<'_>,
        options: WsOptions<'_>,
        admit: &dyn Fn(IpAddr) -> Result<(), R>,
        stopped: &(dyn Fn() -> bool + Sync),
        received: &mut dyn FnMut(Part) -> ControlFlow<()>,
    ) -> Result<(), SendError<R>> {
        self.ws_sent(caller, request, options, Gate { records: Records::Every, admit, stopped, received })
    }

    /// This client with a fresh socket pool whose sockets live at most `max_age` from their upgrade and `max_idle`
    /// between turns, in place of 55 minutes and 5 minutes.
    #[must_use]
    pub fn with_ws_pool_limits(mut self, max_age: Duration, max_idle: Duration) -> Self {
        self.ws_pool = Arc::new(WsPool::with_limits(max_age, max_idle));
        self
    }

    /// This client with `headers` as the names it reads WebSocket control headers by and writes on a turn's synthetic
    /// head, in place of [`WsControlHeaders::default`]. It fails when a name or the prefix isn't one HTTP allows, or
    /// when two of the names are the same.
    pub fn with_ws_control_headers(mut self, headers: WsControlHeaders) -> Result<Self, BuildError> {
        self.ws_control = Arc::new(headers.checked().map_err(BuildError)?);
        Ok(self)
    }

    fn ws_sent<R>(
        &self,
        caller: &str,
        request: &Request<'_>,
        options: WsOptions<'_>,
        gate: Gate<'_, R>,
    ) -> Result<(), SendError<R>> {
        if (gate.stopped)() {
            return Ok(());
        }
        let url = Url::parse(request.url).map_err(|error| SendError::Unreachable(format!("the URL: {error}")))?;
        send(self, caller, request, url, options, gate)
    }
}

impl<R> SendError<R> {
    /// The status code of the WebSocket close that ended the send, when one did: an early close is
    /// [`SendError::Unreachable`] and a close mid-turn [`SendError::Disconnected`], each named `ws_close_<code>`.
    pub fn ws_close_code(&self) -> Option<u16> {
        let (Self::Unreachable(why) | Self::Disconnected(why)) = self else {
            return None;
        };
        let digits = why.strip_prefix("ws_close_")?;
        digits[..digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len())].parse().ok()
    }
}

/// The send behind [`Client::send`] for a `ws`/`wss` URL and behind [`Client::send_ws`]: the request is checked
/// here, on the caller's thread, and the turn runs on the client's runtime through the same admission and delivery
/// as an HTTP send.
pub(crate) fn send<R>(
    client: &Client,
    caller: &str,
    request: &Request<'_>,
    url: Url,
    options: WsOptions<'_>,
    gate: Gate<'_, R>,
) -> Result<(), SendError<R>> {
    let turn = Turn::new(client, caller, request, url, options).map_err(SendError::InvalidRequest)?;
    let delivery = Arc::clone(&turn.delivery);
    let (parts, events) = mpsc::sync_channel(AHEAD);
    let (admission, permit) = oneshot::channel();
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = Cancel(Arc::clone(&cancelled));
    let _aborted = AbortOnDrop(Arc::clone(&delivery));
    let _task = client.runtime.spawn(exchange_ws(turn, parts, permit, cancelled));
    let Gate { records, admit, stopped, received } = gate;
    let mut counted = |part: Part| {
        if let Part::Body(chunk) = &part {
            // Saturating: a reply relayed as HTTP hands on chunks the turn never counted.
            let len = chunk.len();
            let _ = update(&delivery.queued_bytes, |held| Some(held.saturating_sub(len)));
            delivery.notify.notify_waiters();
        }
        let flow = received(part);
        if flow.is_break() || stopped() {
            delivery.abort();
        } else {
            delivery.delivered_parts.fetch_add(1, Ordering::AcqRel);
            delivery.notify.notify_waiters();
        }
        flow
    };
    deliver(events, admission, records, admit, stopped, &mut counted)
}

/// One turn's own inputs.
struct Turn {
    caller: String,
    url: Url,
    /// The upgrade's `GET`, with the caller's headers less the ones it must not carry.
    upgrade: reqwest::Request,
    /// The first text message, the request's body; an empty one sends none.
    body: Vec<u8>,
    end_types: Vec<String>,
    /// The pool entry the socket belongs to; `None` for a socket of this one turn.
    key: Option<WsPoolKey>,
    started: Instant,
    timeouts: Timeouts,
    pool: Arc<WsPool>,
    resolver: Arc<dyn Resolver>,
    lookups: Arc<LookupBudget>,
    dns: Arc<DnsCache>,
    /// What the caller's side says of the parts handed on.
    delivery: Arc<WsDelivery>,
    /// The names the turn's control headers go by.
    control: Arc<WsControlHeaders>,
    /// Shared TLS session-ticket store from the owning client.
    tls_sessions: Arc<dyn rustls::client::ClientSessionStore>,
}

impl Turn {
    /// The turn for `request` to `url`, or why the request can't go: not a `ws`/`wss` URL, a header the client
    /// can't send, or a body that isn't one UTF-8 text message within [`MAX_FRAME_BYTES`].
    fn new(
        client: &Client,
        caller: &str,
        request: &Request<'_>,
        url: Url,
        options: WsOptions<'_>,
    ) -> Result<Self, String> {
        let control = &client.ws_control;
        let upgraded_scheme = match url.scheme() {
            "ws" => "http",
            "wss" => "https",
            other => return Err(format!("a WebSocket send needs a ws or wss URL, not {other}")),
        };
        if request.body.len() > MAX_FRAME_BYTES || std::str::from_utf8(request.body).is_err() {
            return Err(format!("the body must be UTF-8 text of at most {MAX_FRAME_BYTES} bytes"));
        }
        let mut target = url.clone();
        target.set_fragment(None);
        let mut upgrade_url = target.clone();
        upgrade_url.set_scheme(upgraded_scheme).map_err(|()| "the URL can't be upgraded".to_owned())?;
        let mut upgrade = prepare(&Request { method: "GET", body: b"", ..*request }, upgrade_url)?;
        let dropped: Vec<HeaderName> = upgrade
            .headers()
            .keys()
            .filter(|name| control.covers(name.as_str()) || OWNED.contains(&name.as_str()))
            .cloned()
            .collect();
        for name in &dropped {
            upgrade.headers_mut().remove(name);
        }
        let pool_key = options
            .pool_key
            .or_else(|| named(request.headers, &control.pool_key).next())
            .map(str::trim)
            .filter(|key| !key.is_empty());
        let end_types = options
            .end_types
            .iter()
            .map(String::as_str)
            .chain(named(request.headers, &control.end_types).flat_map(|value| value.split(',')))
            .map(str::trim)
            .filter(|kind| !kind.is_empty())
            .map(str::to_owned)
            .collect();
        let wire: Vec<(String, String)> = upgrade
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect();
        let key = pool_key.map(|opaque| WsPoolKey {
            caller: caller.to_owned(),
            url: target.to_string(),
            auth_hash: auth_fingerprint(&wire),
            opaque_pool_key: opaque.to_owned(),
        });
        Ok(Self {
            caller: caller.to_owned(),
            url,
            upgrade,
            body: request.body.to_vec(),
            end_types,
            key,
            started: Instant::now(),
            timeouts: request.timeouts,
            pool: Arc::clone(&client.ws_pool),
            resolver: Arc::clone(&client.resolver),
            lookups: Arc::clone(&client.lookups),
            dns: Arc::clone(&client.dns),
            delivery: Arc::default(),
            control: Arc::clone(control),
            tls_sessions: Arc::clone(&client.tls_sessions),
        })
    }

    /// The whole turn's bound, if it has one.
    fn total(&self) -> Option<(Instant, Stage)> {
        self.timeouts.total.and_then(|total| self.started.checked_add(total)).map(|at| (at, Stage::Total))
    }

    /// The bound up to the first message: the head's, or the whole turn's if that comes first.
    fn head(&self) -> Option<(Instant, Stage)> {
        first(self.started.checked_add(self.timeouts.header).map(|at| (at, Stage::Header)), self.total())
    }

    /// The bound on the next message after one just handed on.
    fn chunk(&self) -> Option<(Instant, Stage)> {
        first(Instant::now().checked_add(self.timeouts.chunk).map(|at| (at, Stage::Chunk)), self.total())
    }
}

/// The values of the headers called `wanted`, in any case, in the order they were given.
fn named<'h>(headers: &'h [(String, String)], wanted: &'h str) -> impl Iterator<Item = &'h str> {
    headers.iter().filter(move |(name, _)| name.eq_ignore_ascii_case(wanted)).map(|(_, value)| value.as_str())
}

/// The turn itself, a task on the client's runtime: the lookup and admission, the socket, then each message until
/// the turn ends, the caller is done with it, or a stage passes its bound.
async fn exchange_ws(
    turn: Turn,
    parts: SyncSender<Event>,
    permit: oneshot::Receiver<Vec<SocketAddr>>,
    cancelled: Arc<AtomicBool>,
) {
    let quit = || cancelled.load(Ordering::Relaxed);
    let quit: &(dyn Fn() -> bool + Sync) = &quit;
    let Some((host, port)) = authority(&turn.url) else {
        hand(&parts, Event::Unreachable("the URL names no host or port".into()), quit).await;
        return;
    };
    let Some(admitted) = admitted(&turn, &host, port, &parts, permit, quit).await else {
        return;
    };
    let Some((conn, reused, opening)) = opened(&turn, &host, &admitted, &parts, quit).await else {
        return;
    };
    streamed(turn, conn, reused, opening, &parts, quit).await;
}

/// Hand `event` on as the turn's end.
async fn failed<T>(parts: &SyncSender<Event>, event: Event, quit: &(dyn Fn() -> bool + Sync)) -> Option<T> {
    hand(parts, event, quit).await;
    None
}

/// The addresses the caller admitted for `host`, resolved, cached, budgeted and admitted exactly as an HTTP send's
/// are; `None` once the turn has ended here.
async fn admitted(
    turn: &Turn,
    host: &str,
    port: u16,
    parts: &SyncSender<Event>,
    permit: oneshot::Receiver<Vec<SocketAddr>>,
    quit: &(dyn Fn() -> bool + Sync),
) -> Option<Vec<SocketAddr>> {
    let host_lower = host.to_ascii_lowercase();
    // A cached answer skips only the lookup: it is handed on as `Resolved` below, so `admit` still judges it.
    let known = match host.parse::<IpAddr>() {
        Ok(address) => Some(vec![SocketAddr::new(address, port)]),
        Err(_) => turn.dns.get(&host_lower, port),
    };
    let resolved = match known {
        Some(addresses) => Ok(addresses),
        None => match Slot::take(&turn.lookups, &turn.caller) {
            Err(why) => Err(why),
            Ok(slot) => {
                let (name, resolver) = (host.to_owned(), Arc::clone(&turn.resolver));
                let lookup = tokio::task::spawn_blocking(move || {
                    let _held = slot;
                    resolver.resolve(&name, port)
                });
                match until(lookup, quit, turn.head()).await {
                    Waited::Stopped => return None,
                    Waited::TimedOut(stage) => return failed(parts, Event::TimedOut(stage), quit).await,
                    Waited::Done(Ok(Ok(addresses))) => {
                        turn.dns.insert(host_lower, port, &addresses);
                        Ok(addresses)
                    }
                    Waited::Done(Ok(Err(error))) => Err(format!("{host} resolves to no address: {error}")),
                    Waited::Done(Err(error)) => Err(format!("the resolver's thread: {error}")),
                }
            }
        },
    };
    let addresses = match resolved {
        Ok(addresses) => addresses,
        Err(why) => return failed(parts, Event::Unreachable(why), quit).await,
    };
    if !hand(parts, Event::Resolved(addresses), quit).await {
        return None;
    }
    match until(permit, quit, turn.head()).await {
        Waited::Stopped | Waited::Done(Err(_)) => None,
        Waited::TimedOut(stage) => failed(parts, Event::TimedOut(stage), quit).await,
        Waited::Done(Ok(addresses)) => Some(addresses),
    }
}

/// The turn's socket, whether it was reused, and its first text message. A pooled socket under the turn's key
/// whose address is still admitted comes first; one found dead before its first message (a failed write, the
/// stream's end, or a plain close) is replaced once by a fresh socket. A refusing close, such as `1009`, is never
/// tried again. A server that answers the upgrade with a reply of its own has it handed on as it came. `None` once
/// the turn has ended here.
async fn opened(
    turn: &Turn,
    host: &str,
    admitted: &[SocketAddr],
    parts: &SyncSender<Event>,
    quit: &(dyn Fn() -> bool + Sync),
) -> Option<(PooledWs, bool, Vec<u8>)> {
    let bound = turn.head();
    let mut pooled = turn.key.as_ref().and_then(|key| turn.pool.checkout(key, admitted, Instant::now()));
    loop {
        // Only the first attempt can hold a pooled socket, so a dead one is replaced at most once.
        let reused = pooled.is_some();
        let mut conn = match pooled.take() {
            Some(conn) => conn,
            None => {
                match handshake::connect_ws(
                    &turn.upgrade,
                    host,
                    admitted,
                    turn.timeouts.connect,
                    Arc::clone(&turn.tls_sessions),
                    quit,
                    bound,
                )
                .await
                {
                    Waited::Done(Ok(ConnectOutcome::Upgraded { stream, remote_ip })) => {
                        PooledWs::new(stream, remote_ip, turn.pool.next_generation(), Instant::now())
                    }
                    Waited::Done(Ok(ConnectOutcome::HttpReply(response))) => {
                        relayed(response, turn, parts, quit).await;
                        return None;
                    }
                    Waited::Done(Err(why)) => return failed(parts, Event::Unreachable(why), quit).await,
                    Waited::Stopped => return None,
                    Waited::TimedOut(stage) => return failed(parts, Event::TimedOut(stage), quit).await,
                }
            }
        };
        if !turn.body.is_empty() {
            match until(frame::write_text_frame(&mut conn.stream, &turn.body), quit, bound).await {
                Waited::Done(Ok(())) => {}
                Waited::Done(Err(_)) if reused => continue,
                Waited::Done(Err(error)) => return failed(parts, Event::Unreachable(error.to_string()), quit).await,
                Waited::Stopped => return None,
                Waited::TimedOut(stage) => return failed(parts, Event::TimedOut(stage), quit).await,
            }
        }
        match until(frame::read_message(&mut conn.stream, MAX_FRAME_BYTES), quit, bound).await {
            Waited::Done(Ok(WsIncoming::Text(message))) => return Some((conn, reused, message)),
            Waited::Done(
                Err(FrameError::Io(_) | FrameError::Eof) | Ok(WsIncoming::Close { code: None | Some(1000 | 1001), .. }),
            ) if reused => continue,
            Waited::Done(Ok(WsIncoming::Close { code: Some(1000), .. })) if turn.end_types.is_empty() => {
                return failed(parts, Event::Part(ws_head(&turn.control, conn.generation, reused, Some(1000))), quit)
                    .await;
            }
            Waited::Done(Ok(WsIncoming::Close { code, reason })) => {
                return failed(parts, Event::Unreachable(close_message(code, &reason)), quit).await;
            }
            Waited::Done(Err(error)) => return failed(parts, Event::Unreachable(error.to_string()), quit).await,
            Waited::Stopped => return None,
            Waited::TimedOut(stage) => return failed(parts, Event::TimedOut(stage), quit).await,
        }
    }
}

/// Hand on the synthetic head, then `opening` and each text message after it, one body part each ending in `\n`.
/// The next message is read only once the caller holds fewer than [`MAX_QUEUED_WS_BYTES`] not yet taken. An
/// end-type message ends the turn, and its socket goes back to the pool once the caller has taken every part and
/// gone on from each; anything else that ends the turn, a break or a stop on any part included, closes it.
async fn streamed(
    turn: Turn,
    mut conn: PooledWs,
    reused: bool,
    opening: Vec<u8>,
    parts: &SyncSender<Event>,
    quit: &(dyn Fn() -> bool + Sync),
) {
    if !hand(parts, Event::Part(ws_head(&turn.control, conn.generation, reused, None)), quit).await {
        return;
    }
    let delivery = &*turn.delivery;
    let mut sent_parts: u64 = 1;
    let mut message = opening;
    loop {
        let done = is_end_frame(&message, &turn.end_types);
        message.push(b'\n');
        delivery.queued_bytes.fetch_add(message.len(), Ordering::AcqRel);
        if !hand(parts, Event::Part(Part::Body(message)), quit).await {
            return;
        }
        sent_parts += 1;
        if done {
            let total = turn.total();
            let acked = || delivery.delivered_parts.load(Ordering::Acquire) >= sent_parts;
            if let Some(key) = turn.key
                && let Waited::Done(()) = until(delivery.settled(acked, quit), quit, total).await
                && acked()
                && !delivery.ended(quit)
            {
                turn.pool.checkin(key, conn, Instant::now());
            }
            return;
        }
        let room = || delivery.queued_bytes.load(Ordering::Acquire) < MAX_QUEUED_WS_BYTES;
        match until(delivery.settled(room, quit), quit, turn.chunk()).await {
            Waited::Done(()) if !delivery.ended(quit) => {}
            Waited::TimedOut(stage) => {
                hand(parts, Event::TimedOut(stage), quit).await;
                return;
            }
            Waited::Done(()) | Waited::Stopped => return,
        }
        message = match until(frame::read_message(&mut conn.stream, MAX_FRAME_BYTES), quit, turn.chunk()).await {
            Waited::Done(Ok(WsIncoming::Text(next))) => next,
            Waited::Done(Ok(WsIncoming::Close { code: None | Some(1000), .. })) if turn.end_types.is_empty() => return,
            Waited::Done(Ok(WsIncoming::Close { code, reason })) => {
                hand(parts, Event::Disconnected(close_message(code, &reason)), quit).await;
                return;
            }
            Waited::Done(Err(error)) => {
                hand(parts, Event::Disconnected(error.to_string()), quit).await;
                return;
            }
            Waited::Stopped => return,
            Waited::TimedOut(stage) => {
                hand(parts, Event::TimedOut(stage), quit).await;
                return;
            }
        };
    }
}

/// Hand on a reply the server gave instead of switching protocols, head then body chunks, as an HTTP send does.
async fn relayed(
    mut response: reqwest::Response,
    turn: &Turn,
    parts: &SyncSender<Event>,
    quit: &(dyn Fn() -> bool + Sync),
) {
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
        .collect();
    if !hand(parts, Event::Part(Part::Head { status: response.status().as_u16(), headers }), quit).await {
        return;
    }
    loop {
        let event = match until(response.chunk(), quit, turn.chunk()).await {
            Waited::Stopped | Waited::Done(Ok(None)) => return,
            Waited::TimedOut(stage) => Event::TimedOut(stage),
            Waited::Done(Ok(Some(chunk))) => Event::Part(Part::Body(chunk.to_vec())),
            Waited::Done(Err(error)) => Event::Disconnected(described(&error.without_url())),
        };
        let more = matches!(event, Event::Part(_));
        if !hand(parts, event, quit).await || !more {
            return;
        }
    }
}

/// The synthetic head of a turn: which upgrade opened its socket, whether it was reused, and the close code when
/// the server closed cleanly before any message.
fn ws_head(control: &WsControlHeaders, generation: u64, reused: bool, close: Option<u16>) -> Part {
    let mut headers =
        vec![(control.generation.clone(), generation.to_string()), (control.reused.clone(), reused.to_string())];
    headers.extend(close.map(|code| (control.close_code.clone(), code.to_string())));
    Part::Head { status: 200, headers }
}

/// Whether `message` is a JSON object whose top-level `type` is one of `end_types`.
fn is_end_frame(message: &[u8], end_types: &[String]) -> bool {
    !end_types.is_empty()
        && serde_json::from_slice::<serde_json::Value>(message).is_ok_and(|value| {
            value.get("type").and_then(|kind| kind.as_str()).is_some_and(|kind| end_types.iter().any(|end| end == kind))
        })
}

/// A close as the send's error: `ws_close_<code>`, then its reason if it gave one.
fn close_message(code: Option<u16>, reason: &str) -> String {
    match (code, reason.is_empty()) {
        (Some(code), true) => format!("ws_close_{code}"),
        (Some(code), false) => format!("ws_close_{code}: {reason}"),
        (None, true) => "ws_close".to_owned(),
        (None, false) => format!("ws_close: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_close_code_is_read_back_from_the_error_and_only_from_a_close() {
        let closed = SendError::<()>::Unreachable(close_message(Some(1009), "message too big"));
        assert_eq!(closed.ws_close_code(), Some(1009));
        assert_eq!(SendError::<()>::Disconnected(close_message(Some(1011), "")).ws_close_code(), Some(1011));
        assert_eq!(SendError::<()>::Unreachable(close_message(None, "gone")).ws_close_code(), None);
        assert_eq!(SendError::<()>::Unreachable("refused".into()).ws_close_code(), None);
        assert_eq!(SendError::<()>::InvalidRequest("ws_close_1009".into()).ws_close_code(), None);
    }

    #[test]
    fn an_end_frame_is_a_json_object_whose_type_is_listed() {
        let ends = vec!["done".to_owned()];
        assert!(is_end_frame(br#"{"type":"done","x":1}"#, &ends));
        assert!(!is_end_frame(br#"{"type":"delta"}"#, &ends));
        assert!(!is_end_frame(br#"{"inner":{"type":"done"}}"#, &ends));
        assert!(!is_end_frame(b"done", &ends));
        assert!(!is_end_frame(br#"{"type":"done"}"#, &[]));
    }
}
