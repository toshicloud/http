//! Outbound WebSocket turns against a loopback RFC 6455 server on port 0: the upgrade and its checks, masked
//! frames out and unmasked frames in, pings answered between fragments, a non-`101` reply handed on as HTTP, and
//! the socket pool: reused across turns of one key, never across headers, never after a stop, a close or an
//! address the caller no longer admits, and replaced once when found dead before its first message.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use toshi_pinned_http::{Client, Part, Request, Resolver, SendError, Timeouts, WsControlHeaders, WsOptions};

use super::{anywhere, listener, read_request, reply, serve, status_and_header, waiting};

const GO: &[u8] = br#"{"type":"go"}"#;
const DELTA: &str = r#"{"type":"delta"}"#;
const DONE: &str = r#"{"type":"done"}"#;

fn ws_url(listener: &TcpListener, path: &str) -> String {
    format!("ws://127.0.0.1:{}{path}", listener.local_addr().unwrap().port())
}

/// SHA-1 written out again, so the server checks the client's key with code of its own.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];
    for block in message.as_chunks::<64>().0 {
        let mut w: Vec<u32> = block.as_chunks::<4>().0.iter().map(|bytes| u32::from_be_bytes(*bytes)).collect();
        for t in 16..80 {
            let next = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
            w.push(next);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (t, word) in w.iter().enumerate() {
            let (f, k) = match t / 20 {
                0 => ((b & c) | (!b & d), 0x5a82_7999),
                1 => (b ^ c ^ d, 0x6ed9_eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
        }
        for (held, add) in state.iter_mut().zip([a, b, c, d, e]) {
            *held = held.wrapping_add(add);
        }
    }
    let mut out = [0u8; 20];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    out
}

fn accept_for(key: &str) -> String {
    STANDARD.encode(sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()))
}

fn header<'h>(head: &'h str, name: &str) -> Option<&'h str> {
    head.lines().find_map(|line| {
        let (named, value) = line.split_once(':')?;
        named.trim().eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn answer(stream: &mut TcpStream, accept: &str) {
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).unwrap();
}

/// Read the upgrade request on `stream` and switch protocols with the right accept key; the request's head.
fn upgrade(stream: &mut TcpStream) -> String {
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = read_request(stream);
    let key = header(&head, "sec-websocket-key").expect("a Sec-WebSocket-Key").to_owned();
    answer(stream, &accept_for(&key));
    head
}

struct Frame {
    fin: bool,
    opcode: u8,
    masked: bool,
    payload: Vec<u8>,
}

fn read_frame(stream: &mut TcpStream) -> Frame {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).unwrap();
    let masked = head[1] & 0x80 != 0;
    let len = match head[1] & 0x7F {
        126 => {
            let mut bytes = [0u8; 2];
            stream.read_exact(&mut bytes).unwrap();
            usize::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0u8; 8];
            stream.read_exact(&mut bytes).unwrap();
            usize::try_from(u64::from_be_bytes(bytes)).unwrap()
        }
        len => usize::from(len),
    };
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).unwrap();
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).unwrap();
    for (byte, key) in payload.iter_mut().zip(mask.iter().cycle()) {
        *byte ^= key;
    }
    Frame { fin: head[0] & 0x80 != 0, opcode: head[0] & 0x0F, masked, payload }
}

/// Write one frame, unmasked as a server's are, unless `mask` names a key.
fn write_frame(stream: &mut TcpStream, fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) {
    let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    assert!(payload.len() < 126, "the test server writes short frames only");
    out.push(mask_bit | payload.len() as u8);
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().zip(key.iter().cycle()).map(|(byte, key)| byte ^ key));
        }
        None => out.extend_from_slice(payload),
    }
    stream.write_all(&out).unwrap();
}

fn text(stream: &mut TcpStream, message: &str) {
    write_frame(stream, true, 0x1, message.as_bytes(), None);
}

/// The client's next text message, which must come masked in one frame.
fn client_text(stream: &mut TcpStream) -> String {
    let frame = read_frame(stream);
    assert!(frame.fin && frame.opcode == 0x1 && frame.masked, "a masked text frame, not opcode {:#x}", frame.opcode);
    String::from_utf8(frame.payload).unwrap()
}

/// One step of a scripted server; connections are numbered in the order they are accepted.
enum Step {
    /// Accept the next connection and switch protocols.
    Accept,
    /// On connection `n`, read one text message and answer it with each reply, a text frame each.
    Turn(usize, &'static [&'static str]),
    /// On connection `n`, read one text message, close with `code` and `reason`, and read the client's close.
    CloseAfterText(usize, u16, &'static str),
    /// Close connection `n` with no close frame.
    Drop(usize),
    /// Read connection `n` until the client closes it.
    Eof(usize),
}

#[derive(Default)]
struct Seen {
    heads: Vec<String>,
    texts: Vec<String>,
}

fn script(listener: &TcpListener, steps: Vec<Step>) -> JoinHandle<Seen> {
    let listener = listener.try_clone().unwrap();
    thread::spawn(move || {
        let mut seen = Seen::default();
        let mut conns: Vec<Option<TcpStream>> = Vec::new();
        for step in steps {
            match step {
                Step::Accept => {
                    let (mut stream, _) = listener.accept().unwrap();
                    seen.heads.push(upgrade(&mut stream));
                    conns.push(Some(stream));
                }
                Step::Turn(n, replies) => {
                    let stream = conns[n].as_mut().unwrap();
                    seen.texts.push(client_text(stream));
                    for message in replies {
                        text(stream, message);
                    }
                }
                Step::CloseAfterText(n, code, reason) => {
                    let stream = conns[n].as_mut().unwrap();
                    seen.texts.push(client_text(stream));
                    write_frame(stream, true, 0x8, &[&code.to_be_bytes()[..], reason.as_bytes()].concat(), None);
                    let echoed = read_frame(stream);
                    assert_eq!(
                        (echoed.opcode, echoed.payload),
                        (0x8, code.to_be_bytes().to_vec()),
                        "the close is answered"
                    );
                }
                Step::Drop(n) => drop(conns[n].take()),
                Step::Eof(n) => {
                    let stream = conns[n].as_mut().unwrap();
                    let mut sink = [0u8; 64];
                    loop {
                        match stream.read(&mut sink) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(error) => {
                                assert!(
                                    !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
                                    "{error}"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
        seen
    })
}

/// Accept one connection and run `serve` on it.
fn on_one<T: Send + 'static>(
    listener: &TcpListener,
    serve: impl FnOnce(&mut TcpStream) -> T + Send + 'static,
) -> JoinHandle<T> {
    let listener = listener.try_clone().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        serve(&mut stream)
    })
}

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
}

/// The control headers of a pooled turn under `key` that ends on `done`, then `extra`.
fn pooled(key: &str, extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut all = headers(&[("x-ws-pool-key", key), ("x-ws-end-types", "done")]);
    all.extend(headers(extra));
    all
}

fn request<'r>(url: &'r str, headers: &'r [(String, String)]) -> Request<'r> {
    let timeouts = Timeouts { connect: Duration::from_secs(2), header: Duration::from_secs(20), ..Timeouts::default() };
    Request { method: "GET", url, headers, body: GO, timeouts }
}

type Ended = Result<(), SendError<&'static str>>;

fn turn_on(
    client: &Client,
    url: &str,
    headers: &[(String, String)],
    admit: &dyn Fn(IpAddr) -> Result<(), &'static str>,
) -> (Ended, Vec<Part>) {
    let mut parts = Vec::new();
    let ended = client.send("test", &request(url, headers), admit, &|| false, &mut |part| {
        parts.push(part);
        ControlFlow::Continue(())
    });
    (ended, parts)
}

fn turn(client: &Client, url: &str, headers: &[(String, String)]) -> (Ended, Vec<Part>) {
    turn_on(client, url, headers, &anywhere)
}

fn ws_header(parts: &[Part], name: &str) -> Option<String> {
    match parts.first() {
        Some(Part::Head { status: 200, headers }) => {
            headers.iter().find(|(named, _)| named == name).map(|(_, value)| value.clone())
        }
        _ => None,
    }
}

fn generation(parts: &[Part]) -> u64 {
    ws_header(parts, "x-ws-generation").expect("a generation").parse().unwrap()
}

fn reused(parts: &[Part]) -> bool {
    ws_header(parts, "x-ws-reused").expect("x-ws-reused") == "true"
}

fn lines(parts: &[Part]) -> String {
    parts
        .iter()
        .filter_map(|part| match part {
            Part::Body(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            Part::Head { .. } => None,
        })
        .collect()
}

#[test]
fn the_upgrade_is_rfc_6455_and_a_wrong_accept_or_a_masked_server_frame_fails() {
    assert_eq!(accept_for("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "the server's own SHA-1");
    let origin = listener();
    let served = on_one(&origin, |stream| {
        let head = upgrade(stream);
        let sent = read_frame(stream);
        text(stream, DONE);
        write_frame(stream, true, 0x8, &1000u16.to_be_bytes(), None);
        (head, sent, read_frame(stream))
    });
    let (ended, parts) = turn(&Client::new().unwrap(), &ws_url(&origin, "/socket?x=1"), &[]);
    ended.unwrap();
    let (head, sent, closed) = served.join().unwrap();
    assert!(head.starts_with("GET /socket?x=1 HTTP/1.1\r\n"), "{head}");
    assert!(header(&head, "upgrade").is_some_and(|value| value.eq_ignore_ascii_case("websocket")), "{head}");
    assert!(header(&head, "connection").is_some_and(|value| value.eq_ignore_ascii_case("upgrade")), "{head}");
    assert_eq!(header(&head, "sec-websocket-version"), Some("13"));
    let key = STANDARD.decode(header(&head, "sec-websocket-key").unwrap()).unwrap();
    assert_eq!(key.len(), 16, "a 16-byte nonce");
    assert!(
        sent.masked && sent.fin && sent.opcode == 0x1 && sent.payload == GO,
        "the body goes as one masked text frame"
    );
    assert!(closed.masked && closed.opcode == 0x8 && closed.payload == 1000u16.to_be_bytes(), "the close is answered");
    assert_eq!((generation(&parts), reused(&parts)), (1, false));
    assert_eq!(lines(&parts), format!("{DONE}\n"));

    let origin = listener();
    let served = on_one(&origin, |stream| {
        read_request(stream);
        answer(stream, &accept_for("not the key the client sent"));
    });
    let (ended, parts) = turn(&Client::new().unwrap(), &ws_url(&origin, "/"), &[]);
    served.join().unwrap();
    assert!(matches!(&ended, Err(SendError::Unreachable(why)) if why.contains("Sec-WebSocket-Accept")), "{ended:?}");
    assert!(parts.is_empty(), "{parts:?}");

    let origin = listener();
    let served = on_one(&origin, |stream| {
        upgrade(stream);
        client_text(stream);
        write_frame(stream, true, 0x1, DONE.as_bytes(), Some([1, 2, 3, 4]));
    });
    let (ended, parts) = turn(&Client::new().unwrap(), &ws_url(&origin, "/"), &[]);
    served.join().unwrap();
    assert!(matches!(&ended, Err(SendError::Unreachable(why)) if why.contains("masked")), "{ended:?}");
    assert!(parts.is_empty(), "{parts:?}");
}

#[test]
fn each_text_message_is_one_line_through_pings_and_fragments() {
    let origin = listener();
    let served = on_one(&origin, |stream| {
        upgrade(stream);
        client_text(stream);
        write_frame(stream, true, 0x9, b"p1", None);
        let first_pong = read_frame(stream);
        text(stream, "a");
        write_frame(stream, false, 0x1, b"hel", None);
        write_frame(stream, true, 0x9, b"p2", None);
        write_frame(stream, true, 0x0, b"lo", None);
        let second_pong = read_frame(stream);
        write_frame(stream, false, 0x1, br#"{"type":"#, None);
        write_frame(stream, true, 0x0, br#""done"}"#, None);
        [first_pong, second_pong]
    });
    let (ended, parts) = turn(&Client::new().unwrap(), &ws_url(&origin, "/"), &headers(&[("x-ws-end-types", "done")]));
    ended.unwrap();
    for (pong, payload) in served.join().unwrap().iter().zip([b"p1", b"p2"]) {
        assert!(
            pong.masked && pong.fin && pong.opcode == 0xA && pong.payload == payload,
            "a masked pong echoing the ping"
        );
    }
    assert_eq!(parts.len(), 4, "the head and three messages: {parts:?}");
    assert_eq!(lines(&parts), format!("a\nhello\n{DONE}\n"));
}

#[test]
fn a_reply_that_is_not_101_reaches_the_caller_as_http() {
    for (status, code, name, value) in
        [("401 Unauthorized", 401, "www-authenticate", "Bearer"), ("429 Too Many Requests", 429, "retry-after", "7")]
    {
        let origin = listener();
        let served = serve(&origin, vec![reply(status, &[(name, value)], "nope")]);
        let (ended, parts) = turn(&Client::new().unwrap(), &ws_url(&origin, "/"), &pooled("k", &[]));
        ended.unwrap();
        assert!(served.join().unwrap().to_ascii_lowercase().contains("upgrade: websocket"));
        assert_eq!(status_and_header(&parts[0], name), (code, Some(value.to_owned())));
        assert_eq!(parts[1..], [Part::Body(b"nope".to_vec())]);
        assert_eq!(waiting(&origin), 0, "no second try");
    }
}

#[test]
fn a_pooled_socket_carries_two_turns_on_one_connection() {
    let origin = listener();
    let served = script(&origin, vec![Step::Accept, Step::Turn(0, &[DELTA, DONE]), Step::Turn(0, &[DONE])]);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/socket");
    let (first, first_parts) = turn(&client, &url, &pooled("k", &[]));
    first.unwrap();
    let (second, second_parts) = turn(&client, &url, &pooled("k", &[]));
    second.unwrap();
    let seen = served.join().unwrap();
    assert_eq!((seen.heads.len(), seen.texts.len()), (1, 2), "one upgrade, two text frames");
    assert_eq!(waiting(&origin), 0);
    assert_eq!(lines(&first_parts), format!("{DELTA}\n{DONE}\n"));
    assert!(!reused(&first_parts) && reused(&second_parts));
    assert_eq!(generation(&first_parts), generation(&second_parts));
}

#[test]
fn sockets_opened_with_different_credentials_are_never_shared() {
    let origin = listener();
    let steps =
        vec![Step::Accept, Step::Turn(0, &[DONE]), Step::Accept, Step::Turn(1, &[DONE]), Step::Turn(0, &[DONE])];
    let served = script(&origin, steps);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/");
    let (ended, a) = turn(&client, &url, &pooled("k", &[("authorization", "Bearer a")]));
    ended.unwrap();
    let (ended, b) = turn(&client, &url, &pooled("k", &[("authorization", "Bearer b")]));
    ended.unwrap();
    // Twin: the first credentials again find their own socket.
    let (ended, a_again) = turn(&client, &url, &pooled("k", &[("authorization", "Bearer a")]));
    ended.unwrap();
    let seen = served.join().unwrap();
    assert_eq!(seen.heads.len(), 2, "two upgrades");
    assert_eq!(header(&seen.heads[0], "authorization"), Some("Bearer a"));
    assert_eq!(header(&seen.heads[1], "authorization"), Some("Bearer b"));
    assert!(!reused(&b) && generation(&a) != generation(&b));
    assert!(reused(&a_again) && generation(&a_again) == generation(&a));
    assert_eq!(waiting(&origin), 0);
}

#[test]
fn a_turn_its_caller_stops_closes_its_socket_and_the_next_turn_opens_a_fresh_one() {
    let origin = listener();
    let steps = vec![Step::Accept, Step::Turn(0, &[DELTA]), Step::Eof(0), Step::Accept, Step::Turn(1, &[DONE])];
    let served = script(&origin, steps);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/");
    let headers = pooled("k", &[]);
    let mut first = Vec::new();
    let ended = client.send("test", &request(&url, &headers), &anywhere, &|| false, &mut |part| {
        let body = matches!(part, Part::Body(_));
        first.push(part);
        if body { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    });
    ended.unwrap();
    let (ended, second) = turn(&client, &url, &headers);
    ended.unwrap();
    let seen = served.join().unwrap();
    assert_eq!(seen.heads.len(), 2, "the stopped socket was closed, not pooled");
    assert_eq!(lines(&first), format!("{DELTA}\n"));
    assert!(!reused(&second) && generation(&second) != generation(&first));
}

/// A caller that breaks on a message while the turn's end-type message already waits behind it never sees that
/// end, so the socket is closed, not pooled: the next turn on the key opens a fresh one.
#[test]
fn a_break_before_the_caller_takes_the_queued_end_closes_the_socket_and_the_next_turn_opens_a_fresh_one() {
    let origin = listener();
    let steps = vec![Step::Accept, Step::Turn(0, &[DELTA, DONE]), Step::Eof(0), Step::Accept, Step::Turn(1, &[DONE])];
    let served = script(&origin, steps);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/");
    let headers = pooled("k", &[]);
    let mut first = Vec::new();
    let ended = client.send("test", &request(&url, &headers), &anywhere, &|| false, &mut |part| {
        let body = matches!(part, Part::Body(_));
        first.push(part);
        if !body {
            return ControlFlow::Continue(());
        }
        // Long enough for the turn to read the end-type message behind this one and hand it on.
        thread::sleep(Duration::from_millis(50));
        ControlFlow::Break(())
    });
    ended.unwrap();
    let (ended, second) = turn(&client, &url, &headers);
    ended.unwrap();
    let seen = served.join().unwrap();
    assert_eq!(seen.heads.len(), 2, "the socket the caller broke on was closed, not pooled");
    assert_eq!(lines(&first), format!("{DELTA}\n"));
    assert!(!reused(&second) && generation(&second) > generation(&first));
    assert_eq!(waiting(&origin), 0);
}

#[test]
fn a_dead_pooled_socket_is_replaced_once_before_its_first_message_and_never_after() {
    let origin = listener();
    let steps = vec![
        Step::Accept,
        Step::Turn(0, &[DONE]),
        Step::Drop(0),
        Step::Accept,
        Step::Turn(1, &[DONE]),
        Step::Turn(1, &[DELTA]),
        Step::Drop(1),
    ];
    let served = script(&origin, steps);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/");
    let (ended, first) = turn(&client, &url, &pooled("k", &[]));
    ended.unwrap();
    let (ended, second) = turn(&client, &url, &pooled("k", &[]));
    ended.unwrap();
    assert!(!reused(&second) && generation(&second) == generation(&first) + 1, "a fresh socket, its next generation");
    let (ended, third) = turn(&client, &url, &pooled("k", &[]));
    assert!(matches!(ended, Err(SendError::Disconnected(_))), "{ended:?}");
    assert!(reused(&third) && generation(&third) == generation(&second));
    assert_eq!(lines(&third), format!("{DELTA}\n"));
    let seen = served.join().unwrap();
    assert_eq!(seen.heads.len(), 2, "no retry after the first message");
    assert_eq!(waiting(&origin), 0);
}

#[test]
fn an_early_close_1009_is_the_sends_error_and_is_neither_retried_nor_pooled() {
    let origin = listener();
    let steps = vec![
        Step::Accept,
        Step::Turn(0, &[DONE]),
        Step::CloseAfterText(0, 1009, "message too big"),
        Step::Accept,
        Step::Turn(1, &[DONE]),
    ];
    let served = script(&origin, steps);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/");
    let (ended, first) = turn(&client, &url, &pooled("k", &[]));
    ended.unwrap();
    let (ended, closed) = turn(&client, &url, &pooled("k", &[]));
    assert!(matches!(&ended, Err(SendError::Unreachable(why)) if why == "ws_close_1009: message too big"), "{ended:?}");
    assert_eq!(ended.as_ref().unwrap_err().ws_close_code(), Some(1009));
    assert!(closed.is_empty(), "{closed:?}");
    let (ended, third) = turn(&client, &url, &pooled("k", &[]));
    ended.unwrap();
    assert!(!reused(&third), "the closed socket was not pooled");
    assert_eq!(generation(&third), generation(&first) + 1, "no fresh socket was opened to retry the close");
    let seen = served.join().unwrap();
    assert_eq!((seen.heads.len(), seen.texts.len()), (2, 3));
    assert_eq!(waiting(&origin), 0);
}

#[test]
fn control_headers_and_forged_handshake_headers_never_reach_the_wire() {
    let origin = listener();
    let served = script(&origin, vec![Step::Accept, Step::Turn(0, &[DONE]), Step::Turn(0, &[DONE])]);
    let client = Client::new().unwrap();
    let url = ws_url(&origin, "/");
    let sent = headers(&[
        ("x-ws-pool-key", "k"),
        ("X-WS-End-Types", "done"),
        ("x-ws-other", "secret"),
        ("x-custom", "kept"),
        ("Sec-WebSocket-Key", "forged"),
        ("connection", "close"),
        ("host", "elsewhere.example"),
    ]);
    let (ended, first) = turn(&client, &url, &sent);
    ended.unwrap();
    // Twin: the same turn with its options named directly, and only the header that reaches the wire, reuses it.
    let mut second = Vec::new();
    let custom = headers(&[("x-custom", "kept")]);
    let options = WsOptions { pool_key: Some("k"), end_types: &["done".to_owned()] };
    let ended = client.send_ws("test", &request(&url, &custom), options, &anywhere, &|| false, &mut |part| {
        second.push(part);
        ControlFlow::Continue(())
    });
    ended.unwrap();
    let seen = served.join().unwrap();
    let head = seen.heads[0].to_ascii_lowercase();
    assert!(!head.contains("x-ws") && !head.contains("secret"), "{head}");
    assert!(
        !head.contains("forged") && !head.contains("elsewhere.example") && !head.contains("connection: close"),
        "{head}"
    );
    assert_eq!(head.matches("sec-websocket-key:").count(), 1, "{head}");
    assert_eq!(header(&head, "x-custom"), Some("kept"), "the caller's own header goes out");
    assert!(!reused(&first) && reused(&second) && generation(&first) == generation(&second));
    assert_eq!(seen.heads.len(), 1);
}

#[test]
fn an_idle_or_old_pooled_socket_is_closed_and_the_next_turn_opens_a_fresh_one() {
    for (max_age, max_idle, pause) in [
        (Duration::from_secs(3600), Duration::from_millis(100), Duration::from_millis(300)),
        (Duration::ZERO, Duration::from_secs(3600), Duration::ZERO),
    ] {
        let origin = listener();
        let served = script(&origin, vec![Step::Accept, Step::Turn(0, &[DONE]), Step::Accept, Step::Turn(1, &[DONE])]);
        let client = Client::new().unwrap().with_ws_pool_limits(max_age, max_idle);
        let url = ws_url(&origin, "/");
        let (ended, first) = turn(&client, &url, &pooled("k", &[]));
        ended.unwrap();
        thread::sleep(pause);
        let (ended, second) = turn(&client, &url, &pooled("k", &[]));
        ended.unwrap();
        assert!(
            !reused(&second) && generation(&second) == generation(&first) + 1,
            "age {max_age:?}, idle {max_idle:?}"
        );
        assert_eq!(served.join().unwrap().heads.len(), 2);
    }
}

#[derive(Debug)]
struct Fixed(Vec<SocketAddr>);

impl Resolver for Fixed {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(self.0.clone())
    }
}

#[test]
fn a_pooled_socket_is_never_reused_once_its_address_is_no_longer_admitted() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let (here, elsewhere) = (SocketAddr::from(([127, 0, 0, 1], port)), SocketAddr::from(([127, 0, 0, 2], port)));
    let served = script(&origin, vec![Step::Accept, Step::Turn(0, &[DONE]), Step::Turn(0, &[DONE])]);
    let client = Client::with_resolver(Arc::new(Fixed(vec![here, elsewhere]))).unwrap();
    let url = format!("ws://ws.test:{port}/");
    let only = |allowed: SocketAddr| move |ip: IpAddr| if ip == allowed.ip() { Ok(()) } else { Err("not admitted") };
    let (ended, first) = turn_on(&client, &url, &pooled("k", &[]), &only(here));
    ended.unwrap();
    let (ended, moved) = turn_on(&client, &url, &pooled("k", &[]), &only(elsewhere));
    assert!(ended.is_err() && moved.is_empty(), "only the newly admitted address is dialed: {ended:?} {moved:?}");
    // Twin: once its address is admitted again, the pooled socket is reused, untouched by the refused turn.
    let (ended, back) = turn_on(&client, &url, &pooled("k", &[]), &only(here));
    ended.unwrap();
    assert!(reused(&back) && generation(&back) == generation(&first));
    let seen = served.join().unwrap();
    assert_eq!((seen.heads.len(), seen.texts.len()), (1, 2));
    assert_eq!(waiting(&origin), 0);
}

/// A client told its own control header names reads and writes only those: the turn's options come from them, in any
/// case, the head carries them, none reaches the wire, and a header under the default prefix is an ordinary one.
#[test]
fn a_client_with_its_own_control_header_names_reads_writes_and_drops_those_alone() {
    let origin = listener();
    let served = script(&origin, vec![Step::Accept, Step::Turn(0, &[DELTA, DONE]), Step::Turn(0, &[DONE])]);
    let names = WsControlHeaders { pool_key: "X-Session".into(), ..WsControlHeaders::with_prefix("X-Acme-WS-") };
    let client = Client::new().unwrap().with_ws_control_headers(names).unwrap();
    let url = ws_url(&origin, "/");
    let sent = headers(&[
        ("x-session", "k"),
        ("X-ACME-ws-end-types", "done"),
        ("x-acme-ws-other", "secret"),
        ("x-ws-pool-key", "ordinary"),
    ]);
    let (ended, first) = turn(&client, &url, &sent);
    ended.unwrap();
    let (ended, second) = turn(&client, &url, &sent);
    ended.unwrap();
    let seen = served.join().unwrap();
    assert_eq!((seen.heads.len(), seen.texts.len()), (1, 2), "the renamed pool key and end types kept one socket");
    let head = seen.heads[0].to_ascii_lowercase();
    assert!(!head.contains("x-acme-ws") && !head.contains("x-session") && !head.contains("secret"), "{head}");
    assert_eq!(header(&head, "x-ws-pool-key"), Some("ordinary"), "the default name is no control header here");
    assert_eq!(lines(&first), format!("{DELTA}\n{DONE}\n"));
    for (parts, reused) in [(&first, "false"), (&second, "true")] {
        assert_eq!(ws_header(parts, "x-acme-ws-generation").as_deref(), Some("1"));
        assert_eq!(ws_header(parts, "x-acme-ws-reused").as_deref(), Some(reused));
        assert_eq!(ws_header(parts, "x-ws-generation"), None, "{parts:?}");
    }
}

/// A clean close before any message is a head alone that carries the close code, under the default name and under a
/// client's own.
#[test]
fn a_clean_close_before_any_message_carries_its_code_under_the_configured_name() {
    for (names, wanted) in [
        (WsControlHeaders::default(), "x-ws-close-code"),
        (WsControlHeaders { close_code: "x-closed".into(), ..WsControlHeaders::default() }, "x-closed"),
    ] {
        let origin = listener();
        let served = script(&origin, vec![Step::Accept, Step::CloseAfterText(0, 1000, "bye")]);
        let client = Client::new().unwrap().with_ws_control_headers(names).unwrap();
        let (ended, parts) = turn(&client, &ws_url(&origin, "/"), &[]);
        ended.unwrap();
        served.join().unwrap();
        assert_eq!(parts.len(), 1, "{parts:?}");
        assert_eq!(ws_header(&parts, wanted).as_deref(), Some("1000"), "{parts:?}");
    }
}

#[test]
fn control_header_names_a_client_cannot_use_are_refused_when_it_is_configured() {
    for bad in [
        WsControlHeaders::with_prefix(""),
        WsControlHeaders::with_prefix("x acme "),
        WsControlHeaders { reused: "x-ws-generation".into(), ..WsControlHeaders::default() },
    ] {
        let refused = Client::new().unwrap().with_ws_control_headers(bad.clone());
        assert!(refused.is_err_and(|error| error.to_string().contains("control headers")), "{bad:?}");
    }
}
