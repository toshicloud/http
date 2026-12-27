# toshi-pinned-http

An HTTP and WebSocket client for requests whose URL you don't fully trust. It resolves the host once, hands every
address to a check you write, and connects only to the addresses that pass. The name is never resolved again behind
the check, so a DNS answer that changes in between (DNS rebinding) can't move the connection.

## Features

- **Pinned addresses.** Each connection goes to an address your `admit` function passed for that send.
- **Streaming replies.** The head, then each body chunk, reaches a callback as it arrives; returning
  `ControlFlow::Break` ends the send and drops the connection.
- **Per-stage timeouts.** Separate bounds on the connect, the head, the gap between chunks and the whole reply.
- **Warm connections.** HTTP/1.1 and HTTP/2 connections are pooled per scheme, host, port and address.
- **WebSocket turns.** A `ws` or `wss` send writes one text message and streams the replies, and can keep its socket for
  the next turn.
- **rustls** with the operating system's root certificates, read once per process when the first client is built, and
  `gzip` and `zstd` decompression.

## Refusing an address

`admit` sees each address the host resolved to. A URL that names an address directly goes through it too.

```rust
use std::net::IpAddr;
use std::ops::ControlFlow;
use toshi_pinned_http::{Client, Request, SendError, Timeouts};

/// An example policy, not a complete one: extend it with the ranges your network treats as internal.
fn public_only(address: IpAddr) -> Result<(), String> {
    let internal = match address.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_unspecified()
        }
    };
    if internal { Err(format!("{address} is internal")) } else { Ok(()) }
}

let client = Client::new()?;
let request = Request {
    method: "GET",
    url: "http://169.254.169.254/latest/meta-data/",
    headers: &[],
    body: b"",
    timeouts: Timeouts::default(),
};
let ended = client.send("docs", &request, &public_only, &|| false, &mut |_part| ControlFlow::Continue(()));
assert!(matches!(ended, Err(SendError::Refused(why)) if why.contains("internal")));
# Ok::<(), toshi_pinned_http::BuildError>(())
```

`send` drops the addresses that fail and connects to the rest. `send_all_or_none` refuses the whole name when any of
its addresses fails, which suits a name you don't expect to mix public and internal records.

## Reading a reply and following redirects

A redirect is never followed: the `3xx` reaches you like any other reply. To follow one, send again, and the next
host is resolved and checked like the first.

```rust,no_run
use std::net::IpAddr;
use std::ops::ControlFlow;
use toshi_pinned_http::{Client, Part, Request, SendError, Timeouts};

# fn public_only(_address: IpAddr) -> Result<(), String> { Ok(()) }
/// The reply's status, its `location` and its body, cut off past `limit` bytes.
fn fetch(client: &Client, url: &str, limit: usize) -> Result<(u16, Option<String>, Vec<u8>), SendError<String>> {
    let request = Request { method: "GET", url, headers: &[], body: b"", timeouts: Timeouts::default() };
    let (mut code, mut location, mut body) = (0, None, Vec::new());
    client.send("docs", &request, &public_only, &|| false, &mut |part| {
        match part {
            Part::Head { status, headers } => {
                code = status;
                location = headers.into_iter().find(|(name, _)| name == "location").map(|(_, value)| value);
            }
            Part::Body(chunk) => body.extend(chunk),
        }
        if body.len() > limit { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    })?;
    body.truncate(limit);
    Ok((code, location, body))
}

let client = Client::new()?;
let (status, location, body) = fetch(&client, "https://example.com/", 1 << 20).expect("a reply");
# let _ = (status, location, body);
# Ok::<(), toshi_pinned_http::BuildError>(())
```

`send` blocks the calling thread while the exchange runs on a Tokio runtime: the current one if there is one when the
client is built, or one the crate shares across the process. From async code, call it inside `spawn_blocking`.

## WebSocket turns

The request's body goes out as one text message, and each text message back is one `Part::Body` that ends in `\n`. A
turn ends at a message whose top-level JSON `type` is one of `end_types`; with a `pool_key`, its socket then waits for
the next turn of the same caller, URL, headers and key.

```rust,no_run
use std::net::IpAddr;
use std::ops::ControlFlow;
use toshi_pinned_http::{Client, Part, Request, Timeouts, WsOptions};

# fn public_only(_address: IpAddr) -> Result<(), String> { Ok(()) }
let client = Client::new()?;
let request = Request {
    method: "GET",
    url: "wss://example.com/socket",
    headers: &[],
    body: br#"{"type":"start"}"#,
    timeouts: Timeouts::default(),
};
let options = WsOptions { pool_key: Some("session-1"), end_types: &["done".to_owned()] };
let ended = client.send_ws("docs", &request, options, &public_only, &|| false, &mut |part| {
    if let Part::Body(line) = part {
        print!("{}", String::from_utf8_lossy(&line));
    }
    ControlFlow::Continue(())
});
# let _ = ended;
# Ok::<(), toshi_pinned_http::BuildError>(())
```

The same options can travel as request headers, for a caller that only passes headers through: `x-ws-pool-key` and
`x-ws-end-types`. The reply's head carries `x-ws-generation`, `x-ws-reused` and, when the server closed cleanly before
any message, `x-ws-close-code`. `WsControlHeaders` renames them:

```rust
use toshi_pinned_http::{Client, WsControlHeaders};

let client = Client::new()?.with_ws_control_headers(WsControlHeaders::with_prefix("x-acme-ws-"))?;
# let _ = client;
# Ok::<(), toshi_pinned_http::BuildError>(())
```

Headers under the prefix are never sent to the server.

## Guarantees

- A send connects only to an address its own `admit` passed. That holds for a cached DNS answer, a pooled connection
  and a pooled WebSocket too: each is used only if this send admits its address.
- Redirects are never followed, proxy settings in the environment are ignored, and nothing is retried. The one
  exception is a pooled WebSocket found dead before its first message, which is replaced once.
- WebSockets opened with different headers, credentials included, never share a pool entry.
- A caller can't forge the WebSocket handshake: its own copies of the handshake's headers are dropped, and the server's
  `Sec-WebSocket-Accept` is checked.
- One caller may have 8 name lookups in flight and one client 64, so a slow resolver can't take every thread.

## Limits

- The policy is yours. The crate ships no list of internal ranges; `admit` decides alone.
- An HTTP body has no size limit of its own. Count bytes in the callback and break, as `fetch` does above. The count is
  of decompressed bytes. A WebSocket message is limited to 32 MiB in each direction.
- WebSocket messages are text only. A binary message ends the turn with an error.
- A send to an `http` or `https` URL doesn't read the WebSocket control headers and sends them on like any other.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
