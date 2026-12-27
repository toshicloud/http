//! RFC 6455 framing for the client end of a socket: every frame this end writes is masked with a fresh random key,
//! and every frame it reads is checked before its payload is read or held, so a server can't make this end
//! allocate past [`MAX_FRAME_BYTES`] or accept a frame the protocol forbids.

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The largest text message this end reads or writes: 32 MiB, assembled across fragments.
pub(crate) const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// The largest payload a control frame may carry (RFC 6455 section 5.5).
pub(crate) const MAX_CONTROL_PAYLOAD: usize = 125;

const CONTINUATION: u8 = 0x0;
const TEXT: u8 = 0x1;
const CLOSE: u8 = 0x8;
const PING: u8 = 0x9;
const PONG: u8 = 0xA;

/// What reading a socket yields: one whole text message, or the server's close.
#[derive(Debug)]
pub(crate) enum WsIncoming {
    /// A whole text message, its fragments joined, checked to be UTF-8.
    Text(Vec<u8>),
    /// The server's close frame: its status code, if it named one, and its reason.
    Close { code: Option<u16>, reason: String },
}

/// Why a frame couldn't be read or written.
#[derive(Debug)]
pub(crate) enum FrameError {
    /// The connection itself failed.
    Io(io::Error),
    /// The stream ended where a new frame would start, with no close frame.
    Eof,
    /// The server broke the protocol.
    Protocol(String),
    /// A message is larger than this end holds.
    TooLarge(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "the WebSocket connection: {error}"),
            Self::Eof => f.write_str("the WebSocket connection ended without a close frame"),
            Self::Protocol(why) => write!(f, "the WebSocket protocol: {why}"),
            Self::TooLarge(why) => write!(f, "a WebSocket message too large: {why}"),
        }
    }
}

fn protocol(why: &str) -> FrameError {
    FrameError::Protocol(why.to_owned())
}

/// Write one final frame of `opcode` carrying `payload`, masked with a fresh random key, and flush it.
async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, opcode: u8, payload: &[u8]) -> Result<(), FrameError> {
    let mut mask = [0u8; 4];
    getrandom::fill(&mut mask).map_err(|error| FrameError::Io(io::Error::other(error.to_string())))?;
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    match payload.len() {
        len if len <= MAX_CONTROL_PAYLOAD => out.push(0x80 | len as u8),
        len if len <= usize::from(u16::MAX) => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(byte, key)| byte ^ key));
    w.write_all(&out).await.map_err(FrameError::Io)?;
    w.flush().await.map_err(FrameError::Io)
}

/// Write `payload` as one masked text frame.
pub(crate) async fn write_text_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(format!("{} bytes to send; the most is {MAX_FRAME_BYTES}", payload.len())));
    }
    write_frame(w, TEXT, payload).await
}

/// Answer a ping with a masked pong carrying its payload.
pub(crate) async fn write_pong_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_CONTROL_PAYLOAD {
        return Err(protocol("a pong payload longer than 125 bytes"));
    }
    write_frame(w, PONG, payload).await
}

/// Write a masked close frame, with `code` as its status if there is one.
pub(crate) async fn write_close_frame<W: AsyncWrite + Unpin>(w: &mut W, code: Option<u16>) -> Result<(), FrameError> {
    let payload = code.map(u16::to_be_bytes);
    write_frame(w, CLOSE, payload.as_ref().map_or(&[][..], |bytes| &bytes[..])).await
}

/// Fill `buf`; the stream ending first is a frame cut short.
async fn fill<S: AsyncRead + Unpin>(s: &mut S, buf: &mut [u8]) -> Result<(), FrameError> {
    match s.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(protocol("unexpected EOF mid-frame")),
        Err(error) => Err(FrameError::Io(error)),
    }
}

/// Read frames from `s` until a whole text message or a close frame arrives. A ping is answered with a pong and an
/// unsolicited pong passed over, between fragments too (RFC 6455 section 5.4). Each frame's header is checked before
/// its payload is read: no reserved bit, no mask from the server (section 5.1), no 64-bit length with its top bit
/// set, no fragmented or long control frame, no text frame inside a fragmented message or continuation outside one,
/// and no message past `max_bytes`. A text message and a close reason must be UTF-8. A close is answered with a close
/// carrying the same code, best effort.
pub(crate) async fn read_message<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    max_bytes: usize,
) -> Result<WsIncoming, FrameError> {
    let mut assembled: Option<Vec<u8>> = None;
    loop {
        let mut head = [0u8; 2];
        if s.read(&mut head[..1]).await.map_err(FrameError::Io)? == 0 {
            return Err(if assembled.is_some() { protocol("unexpected EOF mid-frame") } else { FrameError::Eof });
        }
        fill(s, &mut head[1..]).await?;
        let (fin, opcode) = (head[0] & 0x80 != 0, head[0] & 0x0F);
        if head[0] & 0x70 != 0 {
            return Err(protocol("a frame sets a reserved bit"));
        }
        if head[1] & 0x80 != 0 {
            return Err(protocol("server sent masked frame"));
        }
        let len = match head[1] & 0x7F {
            126 => {
                let mut bytes = [0u8; 2];
                fill(s, &mut bytes).await?;
                u64::from(u16::from_be_bytes(bytes))
            }
            127 => {
                let mut bytes = [0u8; 8];
                fill(s, &mut bytes).await?;
                let len = u64::from_be_bytes(bytes);
                if len > i64::MAX as u64 {
                    return Err(protocol("a 64-bit length with its most significant bit set"));
                }
                len
            }
            len => u64::from(len),
        };
        if opcode >= CLOSE && (!fin || len > MAX_CONTROL_PAYLOAD as u64) {
            return Err(protocol("a fragmented control frame or one longer than 125 bytes"));
        }
        match opcode {
            TEXT if assembled.is_some() => return Err(protocol("a text frame inside a fragmented message")),
            CONTINUATION if assembled.is_none() => {
                return Err(protocol("a continuation frame outside a fragmented message"));
            }
            TEXT | CONTINUATION | CLOSE | PING | PONG => {}
            other => return Err(FrameError::Protocol(format!("unsupported opcode {other:#x}"))),
        }
        let held = assembled.as_ref().map_or(0, Vec::len) as u64;
        if len > max_bytes as u64 || held + len > max_bytes as u64 {
            return Err(FrameError::TooLarge(format!("more than {max_bytes} bytes in one message")));
        }
        let len = usize::try_from(len).map_err(|_| FrameError::TooLarge(format!("{len} bytes in one frame")))?;
        let mut payload = vec![0u8; len];
        fill(s, &mut payload).await?;
        match opcode {
            PING => write_pong_frame(s, &payload).await?,
            PONG => {}
            CLOSE => return closed(s, &payload).await,
            _ => {
                let message = match assembled.take() {
                    Some(mut joined) => {
                        joined.extend_from_slice(&payload);
                        joined
                    }
                    None => payload,
                };
                if !fin {
                    assembled = Some(message);
                    continue;
                }
                if std::str::from_utf8(&message).is_err() {
                    return Err(protocol("a text message that is not UTF-8"));
                }
                return Ok(WsIncoming::Text(message));
            }
        }
    }
}

/// The server's close frame, from its `payload`, after answering it with a close of the same code, best effort.
async fn closed<S: AsyncWrite + Unpin>(s: &mut S, payload: &[u8]) -> Result<WsIncoming, FrameError> {
    let (code, reason) = match payload {
        [] => (None, String::new()),
        [_] => return Err(protocol("a close frame with a one-byte body")),
        [high, low, reason @ ..] => {
            let reason = std::str::from_utf8(reason).map_err(|_| protocol("a close reason that is not UTF-8"))?;
            (Some(u16::from_be_bytes([*high, *low])), reason.to_owned())
        }
    };
    let _ = write_close_frame(s, code).await;
    Ok(WsIncoming::Close { code, reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `bytes` read as one message over an in-memory duplex, with what this end wrote back.
    async fn read(bytes: &[u8], max: usize) -> (Result<WsIncoming, FrameError>, Vec<u8>) {
        let (mut ours, mut theirs) = tokio::io::duplex(1 << 16);
        theirs.write_all(bytes).await.unwrap();
        theirs.shutdown().await.unwrap();
        let read = read_message(&mut ours, max).await;
        drop(ours);
        let mut back = Vec::new();
        theirs.read_to_end(&mut back).await.unwrap();
        (read, back)
    }

    fn block<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(future)
    }

    #[test]
    fn a_masked_or_reserved_or_oversized_frame_is_refused_before_its_payload() {
        block(async {
            let (masked, _) = read(&[0x81, 0x81, 1, 2, 3, 4, b'a'], 1024).await;
            assert!(matches!(masked, Err(FrameError::Protocol(why)) if why.contains("masked")));
            let (reserved, _) = read(&[0xC1, 0x01, b'a'], 1024).await;
            assert!(matches!(reserved, Err(FrameError::Protocol(_))));
            let (huge, _) = read(&[0x81, 127, 0x80, 0, 0, 0, 0, 0, 0, 0], 1024).await;
            assert!(matches!(huge, Err(FrameError::Protocol(_))));
            let (big, _) = read(&[0x81, 126, 0x04, 0x01], 1024).await;
            assert!(matches!(big, Err(FrameError::TooLarge(_))), "1025 bytes is refused before it is read");
            let (long_ping, _) = read(&[0x89, 126, 0, 126], 1024).await;
            assert!(matches!(long_ping, Err(FrameError::Protocol(_))));
            let (binary, _) = read(&[0x82, 0x01, 0], 1024).await;
            assert!(matches!(binary, Err(FrameError::Protocol(_))));
            let (bad_text, _) = read(&[0x81, 0x01, 0xFF], 1024).await;
            assert!(matches!(bad_text, Err(FrameError::Protocol(_))));
            // Twin: the same text, unmasked and within bounds, is read.
            let (ok, _) = read(&[0x81, 0x01, b'a'], 1024).await;
            assert!(matches!(ok, Ok(WsIncoming::Text(text)) if text == b"a"));
        });
    }

    #[test]
    fn fragments_join_around_a_ping_that_is_answered_and_eof_is_told_apart() {
        block(async {
            let frames = [&[0x01, 0x02, b'h', b'e'][..], &[0x89, 0x01, b'p'], &[0x80, 0x01, b'y']].concat();
            let (read_back, back) = read(&frames, 1024).await;
            assert!(matches!(read_back, Ok(WsIncoming::Text(text)) if text == b"hey"));
            assert_eq!(back[0], 0x8A, "a final pong");
            assert_eq!(back[1], 0x81, "masked, one byte");
            assert_eq!(back[6] ^ back[2], b'p');
            let (eof, _) = read(&[], 1024).await;
            assert!(matches!(eof, Err(FrameError::Eof)));
            let (cut, _) = read(&[0x01, 0x01, b'h'], 1024).await;
            assert!(matches!(cut, Err(FrameError::Protocol(_))), "EOF inside a fragmented message");
            let (stray, _) = read(&[0x80, 0x01, b'y'], 1024).await;
            assert!(matches!(stray, Err(FrameError::Protocol(_))));
            let (over, _) = read(&[0x01, 0x02, b'h', b'e', 0x80, 0x02, b'y', b'o'], 3).await;
            assert!(matches!(over, Err(FrameError::TooLarge(_))), "the joined message passes the bound");
        });
    }

    #[test]
    fn a_close_is_answered_with_its_code() {
        block(async {
            let (closed, back) = read(&[0x88, 0x04, 0x03, 0xF1, b'b', b'y'], 1024).await;
            assert!(matches!(closed, Ok(WsIncoming::Close { code: Some(1009), reason }) if reason == "by"));
            assert_eq!(&back[..2], &[0x88, 0x82]);
            assert_eq!([back[6] ^ back[2], back[7] ^ back[3]], 1009u16.to_be_bytes());
            let (short, _) = read(&[0x88, 0x01, 0x03], 1024).await;
            assert!(matches!(short, Err(FrameError::Protocol(_))));
        });
    }
}
