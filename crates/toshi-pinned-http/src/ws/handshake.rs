//! The HTTP/1.1 upgrade that opens a socket (RFC 6455 section 4.1), on a client of its own pinned to the addresses the
//! send admitted: no redirect, proxy, retry or pooled connection, so the socket's peer is one the caller judged.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::StatusCode;
use reqwest::header::{
    CONNECTION, HeaderMap, HeaderName, HeaderValue, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};

use super::hash::ws_accept_key;
use crate::{PinnedPoolResolver, Stage, Waited, described, tls, until};

/// An open socket: the upgraded connection, read through a buffer so a frame's bytes come a few at a time
/// without a read each.
pub(crate) type WsStream = tokio::io::BufReader<reqwest::Upgraded>;

/// What an upgrade request came back with.
pub(crate) enum ConnectOutcome {
    /// The server switched protocols: the socket, and the address it connected to, when the client can tell it.
    Upgraded { stream: WsStream, remote_ip: Option<IpAddr> },
    /// The server answered with a reply of its own, such as a `401` or a `429`, which is handed on as it came.
    HttpReply(reqwest::Response),
}

/// The upgrade's own client: HTTP/1.1 only, pinned to `pin`'s admitted addresses, its connect bound by `connect`.
fn dialer(
    connect: Duration,
    tls_sessions: Arc<dyn rustls::client::ClientSessionStore>,
    pin: Arc<PinnedPoolResolver>,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .use_preconfigured_tls(tls::config(&["http/1.1"], Some(tls_sessions))?)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .retry(reqwest::retry::never())
        .tcp_nodelay(true)
        .tcp_keepalive(crate::TCP_KEEPALIVE)
        .pool_max_idle_per_host(0)
        .connect_timeout(connect)
        .dns_resolver(pin)
        .build()
        .map_err(|error| described(&error))
}

/// A wait's stop or bound, passed on from a wait of another type.
fn passed<T, U>(waited: Waited<T>) -> Waited<U> {
    match waited {
        Waited::TimedOut(stage) => Waited::TimedOut(stage),
        Waited::Stopped | Waited::Done(_) => Waited::Stopped,
    }
}

/// Open a socket with `upgrade`, an `http`/`https` `GET` that carries the caller's headers, to `host` at one of
/// `admitted`. It adds a fresh key and the upgrade's own headers, then checks the server's `101`: `Upgrade:
/// websocket`, `Connection: upgrade`, one `Sec-WebSocket-Accept` that answers the key, and no extension, since
/// none was asked for. Any other status comes back as the reply it is. The whole wait runs under `bound` and
/// `quit`; a timeout reqwest reports is the connect's.
pub(crate) async fn connect_ws(
    upgrade: &reqwest::Request,
    host: &str,
    admitted: &[SocketAddr],
    connect: Duration,
    tls_sessions: Arc<dyn rustls::client::ClientSessionStore>,
    quit: &(dyn Fn() -> bool + Sync),
    bound: Option<(Instant, Stage)>,
) -> Waited<Result<ConnectOutcome, String>> {
    let pin = Arc::new(PinnedPoolResolver::new(host.to_owned(), admitted.to_vec()));
    let client = match until(tokio::task::spawn_blocking(move || dialer(connect, tls_sessions, pin)), quit, bound).await
    {
        Waited::Done(Ok(Ok(client))) => client,
        Waited::Done(Ok(Err(error))) => return Waited::Done(Err(error)),
        Waited::Done(Err(error)) => return Waited::Done(Err(format!("the client builder's thread: {error}"))),
        waited => return passed(waited),
    };
    let Some(mut request) = upgrade.try_clone() else {
        return Waited::Done(Err("the upgrade request can't be copied".into()));
    };
    let mut raw = [0u8; 16];
    if let Err(error) = getrandom::fill(&mut raw) {
        return Waited::Done(Err(format!("the WebSocket key: {error}")));
    }
    let key = STANDARD.encode(raw);
    let Ok(key_value) = HeaderValue::from_str(&key) else {
        return Waited::Done(Err("the WebSocket key isn't a header value".into()));
    };
    let headers = request.headers_mut();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
    headers.insert(SEC_WEBSOCKET_KEY, key_value);
    let response = match until(client.execute(request), quit, bound).await {
        Waited::Done(Ok(response)) => response,
        Waited::Done(Err(error)) if error.is_timeout() => return Waited::TimedOut(Stage::Connect),
        Waited::Done(Err(error)) => return Waited::Done(Err(described(&error.without_url()))),
        waited => return passed(waited),
    };
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Waited::Done(Ok(ConnectOutcome::HttpReply(response)));
    }
    if let Err(why) = verified(response.headers(), &key) {
        return Waited::Done(Err(why));
    }
    let remote_ip = match response.remote_addr() {
        Some(remote) if admitted.iter().any(|address| address.ip() == remote.ip()) => Some(remote.ip()),
        Some(remote) => {
            return Waited::Done(Err(format!("the upgrade reached {}, an address the send didn't admit", remote.ip())));
        }
        None if admitted.len() == 1 => Some(admitted[0].ip()),
        None => None,
    };
    match until(response.upgrade(), quit, bound).await {
        Waited::Done(Ok(upgraded)) => {
            Waited::Done(Ok(ConnectOutcome::Upgraded { stream: WsStream::new(upgraded), remote_ip }))
        }
        Waited::Done(Err(error)) => Waited::Done(Err(format!("the upgrade: {}", described(&error.without_url())))),
        waited => passed(waited),
    }
}

/// Whether `headers`, a `101`'s, name `token` among the comma-separated values of `name`, in any case.
fn names_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|value| value.split(',').any(|named| named.trim().eq_ignore_ascii_case(token)))
    })
}

/// Why a `101`'s `headers` don't complete the handshake `key` opened (RFC 6455 section 4.1), if they don't.
fn verified(headers: &HeaderMap, key: &str) -> Result<(), String> {
    if !names_token(headers, &UPGRADE, "websocket") {
        return Err("the upgrade reply doesn't name `Upgrade: websocket`".into());
    }
    if !names_token(headers, &CONNECTION, "upgrade") {
        return Err("the upgrade reply doesn't name `Connection: upgrade`".into());
    }
    let expected = ws_accept_key(key);
    let accepts: Vec<&HeaderValue> = headers.get_all(SEC_WEBSOCKET_ACCEPT).iter().collect();
    if !matches!(accepts.as_slice(), [one] if one.as_bytes() == expected.as_bytes()) {
        return Err("the upgrade reply's Sec-WebSocket-Accept doesn't answer its key".into());
    }
    if headers.contains_key(SEC_WEBSOCKET_EXTENSIONS) {
        return Err("the upgrade reply names an extension the client never asked for".into());
    }
    Ok(())
}
