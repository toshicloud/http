//! The client against loopback listeners: a reply's head and chunks reach the caller in order and as
//! they came (a `429` with its `retry-after`, tried once), a redirect is handed on and never followed, no proxy is
//! used even when the environment names one, and an address the caller refuses is never connected to. Each case
//! that shows the client leaving something out has a twin that shows the listener would have seen it.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::ops::ControlFlow;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use toshi_pinned_http::{Client, Part, Request, Resolver, SendError, Stage, Timeouts};

mod roots;
mod ws;

/// A loopback listener that nothing has connected to yet.
fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").expect("a loopback port")
}

fn url(listener: &TcpListener, path: &str) -> String {
    format!("http://127.0.0.1:{}{path}", listener.local_addr().unwrap().port())
}

/// The longest a test's server waits for a connection, or for the next bytes on one. A client may give up before it
/// connects, so an unbounded wait here would hang the whole run.
const PATIENCE: Duration = Duration::from_secs(30);

/// The next connection on `listener`, its reads bounded by [`PATIENCE`]. Panics when none comes in that time.
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + PATIENCE;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // macOS hands the listener's non-blocking mode on to the connection.
                stream.set_nonblocking(false).unwrap();
                // macOS refuses this on a connection its peer already closed, where no read waits anyway.
                let _ = stream.set_read_timeout(Some(PATIENCE));
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "no connection came in {PATIENCE:?}");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

/// How many connections wait on `listener`, never accepted. Call it once its server thread, if any, is done.
fn waiting(listener: &TcpListener) -> usize {
    listener.set_nonblocking(true).unwrap();
    let mut count = 0;
    while listener.accept().is_ok() {
        count += 1;
    }
    count
}

/// Accept one connection on `listener`, read its request, write `pieces` 50 ms apart, then close it. The thread
/// answers the request it read.
fn serve(listener: &TcpListener, pieces: Vec<String>) -> JoinHandle<String> {
    let listener = listener.try_clone().unwrap();
    thread::spawn(move || {
        let mut stream = accept(&listener);
        let request = read_request(&mut stream);
        for (index, piece) in pieces.iter().enumerate() {
            if index > 0 {
                thread::sleep(Duration::from_millis(50));
            }
            stream.write_all(piece.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
        request
    })
}

/// The request's head and its `content-length` body, as text.
fn read_request(stream: &mut TcpStream) -> String {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap() == 0 {
            break;
        }
        seen.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&seen).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let line = line.to_ascii_lowercase();
            line.strip_prefix("content-length:").and_then(|value| value.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    head + &String::from_utf8_lossy(&body)
}

/// A whole reply with `status`, `headers` and a `content-length` body.
fn reply(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut text = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str(&format!("content-length: {}\r\n\r\n{body}", body.len()));
    text
}

fn get(url: &str) -> Request<'_> {
    Request { method: "GET", url, headers: &[], body: &[], timeouts: Timeouts::default() }
}

fn anywhere(_address: IpAddr) -> Result<(), &'static str> {
    Ok(())
}

/// `request` through a new client under `admit`: how the send ended, and each part it handed on.
fn send(
    request: &Request<'_>,
    admit: &dyn Fn(IpAddr) -> Result<(), &'static str>,
) -> (Result<(), SendError<&'static str>>, Vec<Part>) {
    let mut parts = Vec::new();
    let ended = Client::new().unwrap().send("test", request, admit, &|| false, &mut |part| {
        parts.push(part);
        ControlFlow::Continue(())
    });
    (ended, parts)
}

fn status_and_header(part: &Part, name: &str) -> (u16, Option<String>) {
    match part {
        Part::Head { status, headers } => {
            (*status, headers.iter().find(|(named, _)| named == name).map(|(_, value)| value.clone()))
        }
        Part::Body(_) => panic!("a body before the head"),
    }
}

#[test]
fn a_send_hands_on_the_status_the_headers_and_each_chunk_in_order() {
    let origin = listener();
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nx-order: 1\r\ntransfer-encoding: chunked\r\n\r\n";
    let served = serve(
        &origin,
        vec![head.into(), "3\r\none\r\n".into(), "3\r\ntwo\r\n".into(), "5\r\nthree\r\n0\r\n\r\n".into()],
    );
    let target = url(&origin, "/v1?k=1");
    let headers = [("x-a".to_owned(), "1".to_owned())];
    let request =
        Request { method: "POST", url: &target, headers: &headers, body: b"hi", timeouts: Timeouts::default() };
    let (ended, parts) = send(&request, &anywhere);
    ended.unwrap();
    let request = served.join().unwrap();
    assert!(request.starts_with("POST /v1?k=1 HTTP/1.1\r\n"), "{request}");
    assert!(request.contains("x-a: 1\r\n") && request.ends_with("\r\n\r\nhi"), "{request}");
    assert_eq!(parts.len(), 4, "{parts:?}");
    assert_eq!(status_and_header(&parts[0], "x-order"), (200, Some("1".into())));
    assert_eq!(parts[1..], [Part::Body(b"one".to_vec()), Part::Body(b"two".to_vec()), Part::Body(b"three".to_vec())]);
}

#[test]
fn a_429_and_its_retry_after_reach_the_caller_as_they_came_and_are_tried_once() {
    let origin = listener();
    let served = serve(&origin, vec![reply("429 Too Many Requests", &[("retry-after", "7")], "slow")]);
    let (ended, parts) = send(&get(&url(&origin, "/")), &anywhere);
    ended.unwrap();
    served.join().unwrap();
    assert_eq!(status_and_header(&parts[0], "retry-after"), (429, Some("7".into())));
    assert_eq!(parts[1..], [Part::Body(b"slow".to_vec())]);
    assert_eq!(waiting(&origin), 0, "no second try");
    // Twin: a second connection to the origin is one the count sees.
    let origin = listener();
    let _second = TcpStream::connect(origin.local_addr().unwrap()).unwrap();
    assert_eq!(waiting(&origin), 1);
}

#[test]
fn a_redirect_is_handed_on_and_never_followed() {
    let next = listener();
    let origin = listener();
    let location = url(&next, "/next");
    let served = serve(&origin, vec![reply("302 Found", &[("location", &location)], "")]);
    let (ended, parts) = send(&get(&url(&origin, "/")), &anywhere);
    ended.unwrap();
    served.join().unwrap();
    assert_eq!(parts.len(), 1, "{parts:?}");
    assert_eq!(status_and_header(&parts[0], "location"), (302, Some(location.clone())));
    assert_eq!(waiting(&next), 0, "the redirect's target is never reached");
    // Twin: the same target, asked for directly, is reached.
    let next = listener();
    let served = serve(&next, vec![reply("200 OK", &[], "there")]);
    let (ended, parts) = send(&get(&url(&next, "/next")), &anywhere);
    ended.unwrap();
    assert!(served.join().unwrap().starts_with("GET /next HTTP/1.1\r\n"));
    assert_eq!(status_and_header(&parts[0], "location"), (200, None));
}

#[test]
fn an_address_the_caller_refuses_is_never_connected_to() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let refused = |_address: IpAddr| -> Result<(), &'static str> { Err("loopback") };
    for target in [format!("http://127.0.0.1:{port}/"), format!("http://localhost:{port}/")] {
        let (ended, parts) = send(&get(&target), &refused);
        assert!(matches!(ended, Err(SendError::Refused("loopback"))), "{target}: {ended:?}");
        assert!(parts.is_empty());
    }
    assert_eq!(waiting(&origin), 0, "nothing connected");
    // Twin: a name whose IPv4 loopback address the caller passes is reached at that address.
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let served = serve(&origin, vec![reply("200 OK", &[], "")]);
    let ipv4_loopback = |address: IpAddr| -> Result<(), &'static str> {
        if address == IpAddr::from([127, 0, 0, 1]) { Ok(()) } else { Err("not it") }
    };
    let (ended, parts) = send(&get(&format!("http://localhost:{port}/")), &ipv4_loopback);
    ended.unwrap();
    assert!(served.join().unwrap().starts_with("GET / HTTP/1.1\r\n"));
    assert_eq!(status_and_header(&parts[0], "x-none"), (200, None));
}

/// The cases a child process runs with a proxy in its environment, which a test can't set in its own process
/// safely. Each is ignored, and does nothing unless its outer test set `ORIGIN`.
mod proxy {
    use std::process::Command;

    use super::*;

    /// The URL the child sends to.
    pub const ORIGIN: &str = "PINNED_HTTP_TEST_ORIGIN";

    /// Run the ignored case `case` in a child whose environment names `proxy` as every proxy.
    fn child(case: &str, proxy: &TcpListener, origin: &str) {
        let proxy = format!("http://{}", proxy.local_addr().unwrap());
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", case, "--ignored", "--test-threads=1", "--nocapture"])
            .env("HTTP_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("ALL_PROXY", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("REQUEST_METHOD")
            .env(ORIGIN, origin)
            .status()
            .unwrap();
        assert!(status.success(), "{case}: {status}");
    }

    #[test]
    fn no_proxy_is_used_even_when_the_environment_names_one() {
        let proxy = listener();
        let origin = listener();
        let served = serve(&origin, vec![reply("200 OK", &[], "direct")]);
        child("proxy::the_client_goes_to_the_origin", &proxy, &url(&origin, "/"));
        assert!(served.join().unwrap().starts_with("GET / HTTP/1.1\r\n"));
        assert_eq!(waiting(&proxy), 0, "the proxy is never reached");
    }

    #[test]
    fn twin_a_client_that_reads_the_environment_goes_to_its_proxy() {
        let proxy = listener();
        let origin = listener();
        child("proxy::a_client_that_reads_the_environment_sends", &proxy, &url(&origin, "/"));
        assert_eq!(waiting(&proxy), 1, "the proxy is reached");
        assert_eq!(waiting(&origin), 0);
    }

    #[test]
    #[ignore = "its outer test runs it in a child with a proxy in the environment"]
    fn the_client_goes_to_the_origin() {
        let Ok(origin) = std::env::var(ORIGIN) else { return };
        let (ended, parts) = send(&get(&origin), &anywhere);
        ended.unwrap();
        assert_eq!(
            parts,
            [
                Part::Head { status: 200, headers: vec![("content-length".into(), "6".into())] },
                Part::Body(b"direct".to_vec())
            ]
        );
    }

    #[tokio::test]
    #[ignore = "its outer test runs it in a child with a proxy in the environment"]
    async fn a_client_that_reads_the_environment_sends() {
        let Ok(origin) = std::env::var(ORIGIN) else { return };
        let client = reqwest::Client::builder().build().unwrap();
        // The proxy accepts and never answers: the send waits until the timeout.
        let _ = tokio::time::timeout(Duration::from_millis(500), client.get(origin.as_str()).send()).await;
    }
}

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

/// Accept one connection, read its request, then write each piece after its own pause, 50 ms apart within one
/// piece's writes. A write the client has stopped reading fails and is dropped: the case is the client's.
fn serve_timed(listener: &TcpListener, pieces: Vec<(Duration, String)>) -> JoinHandle<String> {
    let listener = listener.try_clone().unwrap();
    thread::spawn(move || {
        let mut stream = accept(&listener);
        let request = read_request(&mut stream);
        for (pause, piece) in pieces {
            thread::sleep(pause);
            let _ = stream.write_all(piece.as_bytes());
            let _ = stream.flush();
        }
        request
    })
}

/// A resolver whose lookup takes `pause` and counts its calls.
#[derive(Debug)]
struct Slow {
    pause: Duration,
    calls: Arc<AtomicUsize>,
}

impl Resolver for Slow {
    fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        thread::sleep(self.pause);
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    }
}

/// `request` through `client`, under `admit` and `stopped`: how the send ended, and each part it handed on.
fn send_with<R>(
    client: &Client,
    request: &Request<'_>,
    admit: &dyn Fn(IpAddr) -> Result<(), R>,
    stopped: &(dyn Fn() -> bool + Sync),
) -> (Result<(), SendError<R>>, Vec<Part>) {
    let mut parts = Vec::new();
    let ended = client.send("test", request, admit, stopped, &mut |part| {
        parts.push(part);
        ControlFlow::Continue(())
    });
    (ended, parts)
}

#[test]
fn a_reply_that_misses_its_header_bound_fails_at_the_header() {
    let origin = listener();
    let served = serve_timed(&origin, vec![(Duration::from_millis(800), reply("200 OK", &[], "late"))]);
    let target = url(&origin, "/v1");
    let fast = Timeouts { header: Duration::from_millis(100), ..Timeouts::default() };
    let request = Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: fast };
    let client = Client::new().unwrap();
    let started = Instant::now();
    let (ended, parts) = send_with(&client, &request, &anywhere, &|| false);
    let elapsed = started.elapsed();
    match ended {
        Err(SendError::TimedOut(Stage::Header)) => {}
        other => panic!("expected a header bound, got {other:?}"),
    }
    assert!(elapsed < Duration::from_millis(700), "a bound of 100 ms took {elapsed:?}");
    assert!(parts.is_empty(), "a send that passed its bound hands on no part");
    let _ = served.join();
}

#[test]
fn a_body_that_misses_its_chunk_bound_fails_at_the_chunk() {
    let origin = listener();
    let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
    let served = serve_timed(
        &origin,
        vec![(Duration::ZERO, head.into()), (Duration::from_millis(800), "3\r\none\r\n0\r\n\r\n".into())],
    );
    let target = url(&origin, "/v1");
    let fast = Timeouts { chunk: Duration::from_millis(100), ..Timeouts::default() };
    let request = Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: fast };
    let client = Client::new().unwrap();
    let started = Instant::now();
    let (ended, _) = send_with(&client, &request, &anywhere, &|| false);
    let elapsed = started.elapsed();
    match ended {
        Err(SendError::TimedOut(Stage::Chunk)) => {}
        other => panic!("expected a chunk bound, got {other:?}"),
    }
    assert!(elapsed < Duration::from_millis(700), "a bound of 100 ms took {elapsed:?}");
    let _ = served.join();
}

#[test]
fn a_reply_that_misses_its_total_bound_fails_at_the_total() {
    let origin = listener();
    let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
    let mut pieces = vec![(Duration::ZERO, head.into())];
    for _ in 0..8 {
        pieces.push((Duration::from_millis(100), "3\r\none\r\n".into()));
    }
    pieces.push((Duration::from_millis(100), "0\r\n\r\n".into()));
    let served = serve_timed(&origin, pieces);
    let target = url(&origin, "/v1");
    let bounded =
        Timeouts { chunk: Duration::from_secs(5), total: Some(Duration::from_millis(250)), ..Timeouts::default() };
    let request = Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: bounded };
    let client = Client::new().unwrap();
    let started = Instant::now();
    let (ended, _) = send_with(&client, &request, &anywhere, &|| false);
    let elapsed = started.elapsed();
    match ended {
        Err(SendError::TimedOut(Stage::Total)) => {}
        other => panic!("expected the whole reply's bound, got {other:?}"),
    }
    assert!(elapsed < Duration::from_millis(600), "a bound of 250 ms took {elapsed:?}");
    let _ = served.join();
}

#[test]
fn a_send_that_is_stopped_before_it_starts_resolves_nothing() {
    let calls = Arc::new(AtomicUsize::new(0));
    let client = Client::with_resolver(Arc::new(Slow { pause: Duration::ZERO, calls: Arc::clone(&calls) })).unwrap();
    let request = Request {
        method: "GET",
        url: "http://slow.invalid:9/v1",
        headers: &[],
        body: &[],
        timeouts: Timeouts::default(),
    };
    let (ended, parts) = send_with(&client, &request, &anywhere, &|| true);
    ended.expect("a stopped send ends with Ok");
    assert!(parts.is_empty(), "a stopped send hands on no part");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a stopped send resolves no name");
}

#[test]
fn a_lookup_that_misses_the_header_bound_fails_at_the_header() {
    let calls = Arc::new(AtomicUsize::new(0));
    let client =
        Client::with_resolver(Arc::new(Slow { pause: Duration::from_millis(800), calls: Arc::clone(&calls) })).unwrap();
    let fast = Timeouts { header: Duration::from_millis(100), ..Timeouts::default() };
    let request = Request { method: "GET", url: "http://slow.invalid:9/v1", headers: &[], body: &[], timeouts: fast };
    let started = Instant::now();
    let (ended, _) = send_with(&client, &request, &anywhere, &|| false);
    let elapsed = started.elapsed();
    match ended {
        Err(SendError::TimedOut(Stage::Header)) => {}
        other => panic!("expected a header bound over the lookup, got {other:?}"),
    }
    assert!(elapsed < Duration::from_millis(700), "a bound of 100 ms took {elapsed:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the lookup is the bound's first stage");
}

#[test]
fn a_header_the_http_client_cannot_send_is_a_request_error() {
    let value = [("x-a".to_owned(), "a\u{1}b".to_owned())];
    let request = Request {
        method: "GET",
        url: "http://127.0.0.1:9/v1",
        headers: &value,
        body: &[],
        timeouts: Timeouts::default(),
    };
    let (ended, _) = send_with(&Client::new().unwrap(), &request, &anywhere, &|| false);
    match ended {
        Err(SendError::InvalidRequest(why)) => assert!(why.contains("x-a"), "{why}"),
        other => panic!("expected a request error, got {other:?}"),
    }
}

#[test]
fn a_header_name_past_the_http_clients_limit_is_a_request_error() {
    let long = "x".repeat(70_000);
    let name = [(long, "1".to_owned())];
    let request = Request {
        method: "GET",
        url: "http://127.0.0.1:9/v1",
        headers: &name,
        body: &[],
        timeouts: Timeouts::default(),
    };
    let (ended, _) = send_with(&Client::new().unwrap(), &request, &anywhere, &|| false);
    assert!(
        matches!(ended, Err(SendError::InvalidRequest(_))),
        "a name past the client's 65,535 byte limit is a request error"
    );
    // Twin: a header the client can send is not a request error; nothing listens, so the send is unreachable.
    let short = [("x-a".to_owned(), "a b".to_owned())];
    let request = Request {
        method: "GET",
        url: "http://127.0.0.1:9/v1",
        headers: &short,
        body: &[],
        timeouts: Timeouts::default(),
    };
    let (ended, _) = send_with(&Client::new().unwrap(), &request, &anywhere, &|| false);
    assert!(matches!(ended, Err(SendError::Unreachable(_))), "a valid header reaches the network: {ended:?}");
}

/// A resolver whose lookups wait on one gate, counting those it holds.
struct Held {
    holding: AtomicUsize,
    open: Mutex<bool>,
    gate: Condvar,
}

impl fmt::Debug for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Held").field("holding", &self.holding.load(Ordering::SeqCst)).finish_non_exhaustive()
    }
}

impl Held {
    fn new() -> Self {
        Self { holding: AtomicUsize::new(0), open: Mutex::new(false), gate: Condvar::new() }
    }

    fn holding(&self) -> usize {
        self.holding.load(Ordering::SeqCst)
    }

    /// Let every lookup waiting here, and every later one, return.
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.gate.notify_all();
    }
}

impl Resolver for Held {
    fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.holding.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.gate.wait(open).unwrap();
        }
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    }
}

#[test]
fn a_send_past_the_lookups_in_flight_is_refused_and_one_under_them_is_not() {
    let resolver = Arc::new(Held::new());
    let client = Client::with_resolver(resolver.clone()).unwrap();
    let (done, results) = mpsc::channel();
    let mut held = Vec::new();
    // Each send holds its lookup open, so a send that comes back at once is the one past the cap; this is how the
    // cap is found without the case naming the number the library picks.
    let refusal = loop {
        let client = client.clone();
        let sender = done.clone();
        let caller = format!("caller-{}", held.len());
        held.push(thread::spawn(move || {
            let request = Request {
                method: "GET",
                url: "http://held.invalid:9/v1",
                headers: &[],
                body: &[],
                timeouts: Timeouts::default(),
            };
            let mut parts = Vec::new();
            let ended = client.send(&caller, &request, &anywhere, &|| false, &mut |part| {
                parts.push(part);
                ControlFlow::Continue(())
            });
            let _ = sender.send(ended.map(|()| parts));
        }));
        assert!(held.len() < 512, "no refusal after {} lookups in flight", held.len() - 1);
        let deadline = Instant::now() + Duration::from_secs(10);
        let outcome = loop {
            if let Ok(outcome) = results.try_recv() {
                break Some(outcome);
            }
            if resolver.holding() == held.len() {
                break None;
            }
            assert!(Instant::now() < deadline, "a send neither held its lookup nor refused");
            thread::sleep(Duration::from_millis(1));
        };
        if let Some(ended) = outcome {
            break ended;
        }
    };
    match refusal {
        Err(SendError::Unreachable(why)) => assert!(why.contains("process cap"), "{why}"),
        other => panic!("expected a refusal past the process's lookups in flight, got {other:?}"),
    }
    // Twin: once the held lookups return, the same client resolves a name and completes a send again.
    resolver.release();
    for handle in held {
        let _ = handle.join();
    }
    let origin = listener();
    let served = serve(&origin, vec![reply("200 OK", &[], "fine")]);
    let target = format!("http://held.invalid:{}/v1", origin.local_addr().unwrap().port());
    let request = Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: Timeouts::default() };
    let mut parts = Vec::new();
    client
        .send("under-the-cap", &request, &anywhere, &|| false, &mut |part| {
            parts.push(part);
            ControlFlow::Continue(())
        })
        .expect("a send under the cap resolves and completes");
    assert!(matches!(parts.first(), Some(Part::Head { status: 200, .. })), "{parts:?}");
    let _ = served.join();
}

#[test]
fn one_callers_share_is_refused_while_another_callers_send_still_goes_through() {
    let resolver = Arc::new(Held::new());
    let client = Client::with_resolver(resolver.clone()).unwrap();
    let (done, results) = mpsc::channel();
    let mut held = Vec::new();
    // Caller "one" fills its own share of the lookups; the send that comes back at once is the one past it.
    let refusal = loop {
        let client = client.clone();
        let sender = done.clone();
        held.push(thread::spawn(move || {
            let request = Request {
                method: "GET",
                url: "http://held.invalid:9/v1",
                headers: &[],
                body: &[],
                timeouts: Timeouts::default(),
            };
            let mut parts = Vec::new();
            let ended = client.send("one", &request, &anywhere, &|| false, &mut |part| {
                parts.push(part);
                ControlFlow::Continue(())
            });
            let _ = sender.send(ended.map(|()| parts));
        }));
        assert!(held.len() < 512, "no refusal after {} lookups in flight", held.len() - 1);
        let deadline = Instant::now() + Duration::from_secs(10);
        let outcome = loop {
            if let Ok(outcome) = results.try_recv() {
                break Some(outcome);
            }
            if resolver.holding() == held.len() {
                break None;
            }
            assert!(Instant::now() < deadline, "a send neither held its lookup nor refused");
            thread::sleep(Duration::from_millis(1));
        };
        if let Some(ended) = outcome {
            break ended;
        }
    };
    match refusal {
        Err(SendError::Unreachable(why)) => assert!(why.contains("one caller may have"), "{why}"),
        other => panic!("expected a refusal past one caller's share, got {other:?}"),
    }
    // A send that names no caller is refused: one bucket would otherwise hold every send that forgot to stamp one.
    let blank = Request {
        method: "GET",
        url: "http://held.invalid:9/v1",
        headers: &[],
        body: &[],
        timeouts: Timeouts::default(),
    };
    let mut parts = Vec::new();
    let refused = client.send("", &blank, &anywhere, &|| false, &mut |part| {
        parts.push(part);
        ControlFlow::Continue(())
    });
    match refused {
        Err(SendError::Unreachable(why)) => assert!(why.contains("names no caller"), "{why}"),
        other => panic!("expected a send with no caller to be refused, got {other:?}"),
    }
    // Twin: another caller, under the same client and process, still gets its lookup and its reply.
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let served = serve(&origin, vec![reply("200 OK", &[], "fine")]);
    let target = format!("http://held.invalid:{port}/v1");
    let (done_two, results_two) = mpsc::channel();
    let waiting = resolver.holding();
    let second = {
        let client = client.clone();
        thread::spawn(move || {
            let request =
                Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: Timeouts::default() };
            let mut parts = Vec::new();
            let ended = client.send("two", &request, &anywhere, &|| false, &mut |part| {
                parts.push(part);
                ControlFlow::Continue(())
            });
            let _ = done_two.send(ended.map(|()| parts));
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while resolver.holding() != waiting + 1 {
        assert!(Instant::now() < deadline, "the second caller's send never reached its lookup");
        thread::sleep(Duration::from_millis(1));
    }
    resolver.release();
    for handle in held {
        let _ = handle.join();
    }
    second.join().unwrap();
    let second = results_two.recv().expect("the second caller's send ends");
    let parts = second.expect("a send from another caller goes through");
    assert!(matches!(parts.first(), Some(Part::Head { status: 200, .. })), "{parts:?}");
    let _ = served.join();
}

#[test]
fn a_tls_handshake_that_never_answers_fails_at_the_connect_bound_and_its_twin_at_the_header() {
    // The port takes the connection (the backlog accepts it) and never answers the TLS hello.
    let origin = listener();
    let target = format!("https://127.0.0.1:{}/v1", origin.local_addr().unwrap().port());
    let tight = Timeouts { connect: Duration::from_millis(150), header: Duration::from_secs(5), ..Timeouts::default() };
    let request = Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: tight };
    let client = Client::new().unwrap();
    let started = Instant::now();
    let (ended, parts) = send_with(&client, &request, &anywhere, &|| false);
    let elapsed = started.elapsed();
    match ended {
        Err(SendError::TimedOut(Stage::Connect)) => {}
        other => panic!("expected the connect bound, got {other:?}"),
    }
    assert!(elapsed < Duration::from_secs(3), "a 150 ms connect bound took {elapsed:?}");
    assert!(parts.is_empty());
    // Twin: a header bound inside the connect bound still bounds the whole wait for the head.
    let loose = Timeouts { connect: Duration::from_secs(5), header: Duration::from_millis(150), ..Timeouts::default() };
    let request = Request { timeouts: loose, ..request };
    match send_with(&client, &request, &anywhere, &|| false).0 {
        Err(SendError::TimedOut(Stage::Header)) => {}
        other => panic!("expected the header bound, got {other:?}"),
    }
}

/// A resolver that answers every name with `addresses`, at the port asked, in that order.
#[derive(Debug)]
struct Fixed(Vec<IpAddr>);

impl Resolver for Fixed {
    fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(self.0.iter().map(|address| SocketAddr::new(*address, port)).collect())
    }
}

/// The two records of a mixed name: `PUBLIC` stands for a public address, which the caller passes, and `LOCAL`
/// for a local one, which it refuses by naming it.
const PUBLIC: [u8; 4] = [127, 0, 0, 1];
const LOCAL: [u8; 4] = [127, 0, 0, 2];

fn public_only(address: IpAddr) -> Result<(), IpAddr> {
    if address == IpAddr::from(PUBLIC) { Ok(()) } else { Err(address) }
}

/// `request` through `client`'s all-or-none send under `admit`: how the send ended, and each part it handed on.
fn send_all_or_none(
    client: &Client,
    request: &Request<'_>,
    admit: &dyn Fn(IpAddr) -> Result<(), IpAddr>,
) -> (Result<(), SendError<IpAddr>>, Vec<Part>) {
    let mut parts = Vec::new();
    let ended = client.send_all_or_none("test", request, admit, &|| false, &mut |part| {
        parts.push(part);
        ControlFlow::Continue(())
    });
    (ended, parts)
}

/// When every record must pass, a name with a public and a local record is refused whole,
/// naming the local record, and nothing is connected to; its twin, a name whose records all pass, is reached.
#[test]
fn a_name_with_one_refused_record_is_refused_whole_when_every_record_must_pass() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let target = format!("http://mixed.example:{port}/");
    let client = Client::with_resolver(Arc::new(Fixed(vec![PUBLIC.into(), LOCAL.into()]))).unwrap();
    let (ended, parts) = send_all_or_none(&client, &get(&target), &public_only);
    assert!(matches!(ended, Err(SendError::Refused(address)) if address == IpAddr::from(LOCAL)), "{ended:?}");
    assert!(parts.is_empty());
    assert_eq!(waiting(&origin), 0, "nothing connected");
    // Twin: a name whose every record passes is reached.
    let origin = listener();
    let target = format!("http://mixed.example:{}/", origin.local_addr().unwrap().port());
    let served = serve(&origin, vec![reply("200 OK", &[], "")]);
    let client = Client::with_resolver(Arc::new(Fixed(vec![PUBLIC.into(), PUBLIC.into()]))).unwrap();
    let (ended, parts) = send_all_or_none(&client, &get(&target), &public_only);
    ended.unwrap();
    assert!(served.join().unwrap().starts_with("GET / HTTP/1.1\r\n"));
    assert_eq!(status_and_header(&parts[0], "x-none"), (200, None));
}

/// The plain send judges each record alone: of a name with a
/// public and a local record, it drops the refused one and reaches the other.
#[test]
fn a_plain_send_to_a_name_with_one_refused_record_still_reaches_the_rest() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let served = serve(&origin, vec![reply("200 OK", &[], "")]);
    let client = Client::with_resolver(Arc::new(Fixed(vec![LOCAL.into(), PUBLIC.into()]))).unwrap();
    let (ended, parts) = send_with(&client, &get(&format!("http://mixed.example:{port}/")), &public_only, &|| false);
    ended.unwrap();
    assert!(served.join().unwrap().starts_with("GET / HTTP/1.1\r\n"));
    assert_eq!(status_and_header(&parts[0], "x-none"), (200, None));
}

/// A resolver whose answers can be switched between sends to exercise DNS rebinding against a warm pool.
#[derive(Debug)]
struct Switchable(Mutex<Vec<IpAddr>>);

impl Switchable {
    fn new(addresses: Vec<IpAddr>) -> Self {
        Self(Mutex::new(addresses))
    }

    fn set(&self, addresses: Vec<IpAddr>) {
        *self.0.lock().unwrap() = addresses;
    }
}

impl Resolver for Switchable {
    fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(self.0.lock().unwrap().iter().map(|address| SocketAddr::new(*address, port)).collect())
    }
}

/// Serve keep-alive HTTP/1.1 requests on `listener`, spawning a handler thread per accepted TCP connection
/// so idle pooled connections do not block subsequent accepts, and counting accepted TCP connections and
/// handled requests until `stop` is raised.
fn serve_keepalive(
    listener: &TcpListener,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = listener.try_clone().unwrap();
    listener.set_nonblocking(true).unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let accepts_out = Arc::clone(&accepts);
    let requests_out = Arc::clone(&requests);
    let handle = thread::spawn(move || {
        let mut conns = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepts.fetch_add(1, Ordering::SeqCst);
                    let stop = Arc::clone(&stop);
                    let requests = Arc::clone(&requests);
                    conns.push(thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        while !stop.load(Ordering::Relaxed) {
                            let mut seen = Vec::new();
                            let mut byte = [0u8; 1];
                            let mut eof = false;
                            while !seen.ends_with(b"\r\n\r\n") {
                                match stream.read(&mut byte) {
                                    Ok(0) => {
                                        eof = true;
                                        break;
                                    }
                                    Ok(_) => seen.push(byte[0]),
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        if stop.load(Ordering::Relaxed) {
                                            eof = true;
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        eof = true;
                                        break;
                                    }
                                }
                            }
                            if eof || seen.is_empty() {
                                break;
                            }
                            let n = requests.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = format!("req-{n}");
                            let response = reply("200 OK", &[("connection", "keep-alive")], &body);
                            if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for conn in conns {
            let _ = conn.join();
        }
    });
    (accepts_out, requests_out, handle)
}

#[test]
fn sends_to_the_same_admitted_ip_reuse_the_pooled_connection_while_rebinding_does_not() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (accepts, requests, server) = serve_keepalive(&origin, Arc::clone(&stop));

    let resolver = Arc::new(Switchable::new(vec![PUBLIC.into()]));
    let client = Client::with_resolver(Arc::clone(&resolver) as Arc<dyn Resolver>).unwrap();
    let target_one = format!("http://pooled.example:{port}/one");
    let target_two = format!("http://pooled.example:{port}/two");

    let (ended, parts) = send_with(&client, &get(&target_one), &public_only, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-1".to_vec())]);

    let (ended, parts) = send_with(&client, &get(&target_two), &public_only, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-2".to_vec())]);
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "second send reused the warm pooled TCP connection");
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    // SSRF guard: refusing the previously pooled IP blocks the send before touching the warm pool.
    let deny_all = |address: IpAddr| -> Result<(), IpAddr> { Err(address) };
    let (ended, parts) = send_with(&client, &get(&target_one), &deny_all, &|| false);
    assert!(matches!(ended, Err(SendError::Refused(ip)) if ip == IpAddr::from(PUBLIC)), "{ended:?}");
    assert!(parts.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 2, "refused send did not use the pooled connection");

    // DNS rebinding guard: when the same hostname now resolves to a different IP (admitted by the caller,
    // while the previously pooled IP is NOT admitted), the warm 127.0.0.1 pool must not be reused.
    resolver.set(vec![LOCAL.into()]);
    let local_only =
        |address: IpAddr| -> Result<(), IpAddr> { if address == IpAddr::from(LOCAL) { Ok(()) } else { Err(address) } };
    // Use the exact same connect timeout as requests 1 and 2 so only the pinned IP differs in PoolKey.
    let fast = Timeouts { header: Duration::from_millis(400), ..Timeouts::default() };
    let rebound_req = Request { method: "GET", url: &target_one, headers: &[], body: &[], timeouts: fast };
    let (ended, parts) = send_with(&client, &rebound_req, &local_only, &|| false);
    assert!(ended.is_err(), "rebound IP must not reuse the pooled 127.0.0.1 connection: {ended:?}, {parts:?}");
    assert_eq!(requests.load(Ordering::SeqCst), 2, "rebound send never hit the previously pooled origin");

    // Multi-record cold path: a cold send with multiple admitted addresses pins to the connected IP and reuses it.
    let multi_client = Client::with_resolver(Arc::new(Fixed(vec![PUBLIC.into(), PUBLIC.into()]))).unwrap();
    let (ended, parts) = send_with(&multi_client, &get(&target_one), &public_only, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-3".to_vec())]);
    let (ended, parts) = send_with(&multi_client, &get(&target_two), &public_only, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-4".to_vec())]);
    assert_eq!(accepts.load(Ordering::SeqCst), 2, "multi-record client pinned connected IP and reused its socket");
    assert_eq!(requests.load(Ordering::SeqCst), 4);

    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

/// Sticky warm IP: a CDN that rotates its records from `[A, B]` to `[B, A]` keeps reusing the warm pooled client
/// for `A` instead of building a cold one that dials `B` first. `B` (`LOCAL`) has no listener, so a cold client
/// would fail over to `A` on a second TCP connection.
#[test]
fn a_rotated_record_order_reuses_the_warm_pooled_ip_instead_of_dialing_the_new_first_record() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (accepts, requests, server) = serve_keepalive(&origin, Arc::clone(&stop));
    let resolver = Arc::new(Switchable::new(vec![PUBLIC.into(), LOCAL.into()]));
    let client = Client::with_resolver(Arc::clone(&resolver) as Arc<dyn Resolver>).unwrap();
    let both = |_address: IpAddr| -> Result<(), IpAddr> { Ok(()) };
    let target = format!("http://rotating.example:{port}/");

    let (ended, parts) = send_with(&client, &get(&target), &both, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-1".to_vec())]);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    resolver.set(vec![LOCAL.into(), PUBLIC.into()]);
    let (ended, parts) = send_with(&client, &get(&target), &both, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-2".to_vec())]);
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "the rotated answer reused the warm connection to A");
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

/// A resolver that answers every name with `addresses` and counts its calls.
#[derive(Debug)]
struct Counted {
    addresses: Vec<IpAddr>,
    calls: AtomicUsize,
}

impl Resolver for Counted {
    fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.addresses.iter().map(|address| SocketAddr::new(*address, port)).collect())
    }
}

/// Egress admission on a DNS cache hit: a cached answer skips the lookup but never `admit`. A send whose caller now
/// refuses the cached address is refused without touching the warm pool, an all-or-none send is refused by a cached
/// record the caller denies, and the twin send that admits the address is served, all from one lookup.
#[test]
fn a_cached_name_is_still_judged_by_admit_on_every_send() {
    let origin = listener();
    let port = origin.local_addr().unwrap().port();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (accepts, requests, server) = serve_keepalive(&origin, Arc::clone(&stop));
    let resolver = Arc::new(Counted { addresses: vec![PUBLIC.into(), LOCAL.into()], calls: AtomicUsize::new(0) });
    let client = Client::with_resolver(Arc::clone(&resolver) as Arc<dyn Resolver>)
        .unwrap()
        .with_dns_cache_ttl(Duration::from_secs(30));
    let target = format!("http://cached.example:{port}/");

    let (ended, parts) = send_with(&client, &get(&target), &public_only, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-1".to_vec())]);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    let deny_all = |address: IpAddr| -> Result<(), IpAddr> { Err(address) };
    let (ended, parts) = send_with(&client, &get(&target), &deny_all, &|| false);
    assert!(matches!(ended, Err(SendError::Refused(ip)) if ip == IpAddr::from(PUBLIC)), "{ended:?}");
    assert!(parts.is_empty());

    let (ended, parts) = send_all_or_none(&client, &get(&target), &public_only);
    assert!(matches!(ended, Err(SendError::Refused(ip)) if ip == IpAddr::from(LOCAL)), "{ended:?}");
    assert!(parts.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 1, "no refused send reached the origin");

    // Twin: the admitted address is still served from the cached answer and the warm connection.
    let (ended, parts) = send_with(&client, &get(&target), &public_only, &|| false);
    ended.unwrap();
    assert_eq!(parts[1..], [Part::Body(b"req-2".to_vec())]);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1, "every later send was a cache hit");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

/// Accept one connection, read its request, write raw response bytes, and close.
fn serve_raw(listener: &TcpListener, raw: Vec<u8>) -> JoinHandle<String> {
    let listener = listener.try_clone().unwrap();
    thread::spawn(move || {
        let mut stream = accept(&listener);
        let request = read_request(&mut stream);
        stream.write_all(&raw).unwrap();
        stream.flush().unwrap();
        request
    })
}

#[test]
fn gzip_and_zstd_compressed_replies_are_advertised_and_decompressed() {
    // Precomputed gzip("hello compressed world") and zstd("hello zstd world").
    const GZIP_BODY: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 72, 206, 207, 45, 40, 74, 45, 46, 78, 77, 81,
        40, 207, 47, 202, 73, 1, 0, 161, 45, 148, 83, 22, 0, 0, 0,
    ];
    const ZSTD_BODY: &[u8] = &[
        40, 181, 47, 253, 4, 88, 129, 0, 0, 104, 101, 108, 108, 111, 32, 122, 115, 116, 100, 32, 119, 111, 114, 108,
        100, 127, 129, 104, 96,
    ];

    for (encoding, compressed, expected) in
        [("gzip", GZIP_BODY, b"hello compressed world".as_slice()), ("zstd", ZSTD_BODY, b"hello zstd world".as_slice())]
    {
        let origin = listener();
        let mut raw =
            format!("HTTP/1.1 200 OK\r\ncontent-encoding: {encoding}\r\ncontent-length: {}\r\n\r\n", compressed.len())
                .into_bytes();
        raw.extend_from_slice(compressed);
        let served = serve_raw(&origin, raw);

        let (ended, parts) = send(&get(&url(&origin, "/compressed")), &anywhere);
        ended.unwrap();
        let incoming = served.join().unwrap().to_ascii_lowercase();
        let accept_encoding = incoming
            .lines()
            .find(|line| line.starts_with("accept-encoding:"))
            .unwrap_or_else(|| panic!("missing accept-encoding header in:\n{incoming}"));
        assert!(
            accept_encoding.contains("gzip") && accept_encoding.contains("zstd"),
            "expected gzip and zstd in {accept_encoding}"
        );

        let body: Vec<u8> = parts
            .into_iter()
            .filter_map(|part| match part {
                Part::Body(chunk) => Some(chunk),
                Part::Head { status, .. } => {
                    assert_eq!(status, 200);
                    None
                }
            })
            .flatten()
            .collect();
        assert_eq!(body, expected, "{encoding} reply was not decompressed");
    }
}

#[test]
fn fresh_http1_opens_new_connection_per_send_and_still_enforces_admission() {
    let origin = listener();
    let accept_origin = origin.try_clone().unwrap();
    let served = thread::spawn(move || {
        let mut peer_ports = Vec::new();
        for _ in 0..2 {
            let mut stream = accept(&accept_origin);
            peer_ports.push(stream.peer_addr().unwrap().port());
            let request = read_request(&mut stream);
            assert!(request.starts_with("GET /fresh HTTP/1.1\r\n"), "expected HTTP/1.1 request, got:\n{request}");
            stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\ncontent-length: 2\r\n\r\nok").unwrap();
            stream.flush().unwrap();
        }
        peer_ports
    });

    let client = Client::new().expect("client").with_fresh_http1();
    let target = url(&origin, "/fresh");
    for _ in 0..2 {
        let mut parts = Vec::new();
        client
            .send("fresh-test", &get(&target), &anywhere, &|| false, &mut |part| {
                parts.push(part);
                ControlFlow::Continue(())
            })
            .expect("fresh http1 send succeeds");
        assert!(matches!(parts.first(), Some(Part::Head { status: 200, .. })));
    }
    let peer_ports = served.join().unwrap();
    assert_ne!(peer_ports[0], peer_ports[1], "with_fresh_http1 must open a new TCP connection per send");

    let refused =
        client.send("fresh-test", &get(&target), &|_| Err("blocked"), &|| false, &mut |_| ControlFlow::Continue(()));
    assert!(matches!(refused, Err(SendError::Refused("blocked"))));
}

#[test]
fn with_http2_keep_alive_timeout_builds_and_isolates_cloned_pools() {
    let origin = listener();
    let accept_origin = origin.try_clone().unwrap();
    let served = thread::spawn(move || {
        let mut peer_ports = Vec::new();
        for _ in 0..2 {
            let mut stream = accept(&accept_origin);
            peer_ports.push(stream.peer_addr().unwrap().port());
            let _ = read_request(&mut stream);
            stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\ncontent-length: 2\r\n\r\nok").unwrap();
            stream.flush().unwrap();
        }
        peer_ports
    });
    let base = Client::new().expect("client");
    let custom = base.clone().with_http2_keep_alive_timeout(Duration::from_secs(7));
    let target = url(&origin, "/ping");
    for client in [&base, &custom] {
        let mut parts = Vec::new();
        client
            .send("h2-timeout", &get(&target), &anywhere, &|| false, &mut |part| {
                parts.push(part);
                ControlFlow::Continue(())
            })
            .expect("send succeeds");
        assert!(matches!(parts.first(), Some(Part::Head { status: 200, .. })));
    }
    let peer_ports = served.join().unwrap();
    assert_ne!(peer_ports[0], peer_ports[1], "custom HTTP/2 keep-alive timeout must not reuse base client's pool");
}
