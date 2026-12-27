//! The names of the headers that steer a WebSocket turn and of the ones that describe its reply.

use reqwest::header::HeaderName;

/// The names of the control headers of a WebSocket turn. Two are read from a request, [`pool_key`](Self::pool_key) and
/// [`end_types`](Self::end_types); three are written on the synthetic head of its reply,
/// [`generation`](Self::generation), [`reused`](Self::reused) and [`close_code`](Self::close_code). Names match in any
/// case and are written in lowercase.
///
/// No control header goes out on the upgrade: every header that starts with [`prefix`](Self::prefix) is dropped, known
/// or not, and so is every header with one of the five names. A send to an `http` or `https` URL reads none of them
/// and sends its headers as they are.
///
/// [`Default`] is the prefix `x-ws-`. [`with_prefix`](Self::with_prefix) moves all five names to another one, and each
/// field can be set by itself. [`Client::with_ws_control_headers`](crate::Client::with_ws_control_headers) puts them
/// to use.
///
/// ```
/// use toshi_pinned_http::{Client, WsControlHeaders};
///
/// let headers = WsControlHeaders::with_prefix("x-acme-ws-");
/// assert_eq!(headers.pool_key, "x-acme-ws-pool-key");
///
/// // One name of its own, the rest as they were.
/// let headers = WsControlHeaders { pool_key: "x-acme-session".into(), ..headers };
/// let client = Client::new()?.with_ws_control_headers(headers)?;
/// # let _ = client;
/// # Ok::<(), toshi_pinned_http::BuildError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsControlHeaders {
    /// The start of every header name kept off the upgrade, whether or not it is one of the names below.
    pub prefix: String,
    /// Read: the key a later turn names to reuse this turn's socket.
    pub pool_key: String,
    /// Read: the JSON `type` values, comma-separated, whose message ends a turn.
    pub end_types: String,
    /// Written: which upgrade opened the turn's socket, a number that rises with each fresh one.
    pub generation: String,
    /// Written: `true` when the turn's socket came from the pool, `false` when it was opened for it.
    pub reused: String,
    /// Written: the server's close code, when it closed cleanly before any message.
    pub close_code: String,
}

impl Default for WsControlHeaders {
    fn default() -> Self {
        Self::with_prefix("x-ws-")
    }
}

impl WsControlHeaders {
    /// The names `<prefix>pool-key`, `<prefix>end-types`, `<prefix>generation`, `<prefix>reused` and
    /// `<prefix>close-code`. The prefix is used as given, so it carries its own trailing `-`.
    pub fn with_prefix(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
            pool_key: format!("{prefix}pool-key"),
            end_types: format!("{prefix}end-types"),
            generation: format!("{prefix}generation"),
            reused: format!("{prefix}reused"),
            close_code: format!("{prefix}close-code"),
        }
    }

    /// The five names, without the prefix.
    fn names(&self) -> [&str; 5] {
        [&self.pool_key, &self.end_types, &self.generation, &self.reused, &self.close_code]
    }

    /// These names in lowercase, or why they can't be used: one isn't a header name, the prefix is blank or couldn't
    /// start one, or two are the same. A blank prefix would match, and drop, every header a caller sends.
    pub(super) fn checked(&self) -> Result<Self, String> {
        let lower = |what: &str, name: &str| {
            HeaderName::from_bytes(name.as_bytes())
                .map(|name| name.as_str().to_owned())
                .map_err(|error| format!("the WebSocket control headers' {what} {name:?}: {error}"))
        };
        let checked = Self {
            prefix: lower("prefix", &self.prefix)?,
            pool_key: lower("pool_key", &self.pool_key)?,
            end_types: lower("end_types", &self.end_types)?,
            generation: lower("generation", &self.generation)?,
            reused: lower("reused", &self.reused)?,
            close_code: lower("close_code", &self.close_code)?,
        };
        let names = checked.names();
        match names.iter().enumerate().find(|(at, name)| names[..*at].contains(name)) {
            Some((_, twice)) => Err(format!("the WebSocket control headers name {twice:?} twice")),
            None => Ok(checked),
        }
    }

    /// Whether the header `name`, in lowercase, is one the upgrade must not carry.
    pub(super) fn covers(&self, name: &str) -> bool {
        name.starts_with(&self.prefix) || self.names().contains(&name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_names_share_a_generic_prefix_and_another_prefix_moves_all_five() {
        let names = |headers: &WsControlHeaders| headers.names().map(str::to_owned);
        assert_eq!(
            names(&WsControlHeaders::default()),
            ["x-ws-pool-key", "x-ws-end-types", "x-ws-generation", "x-ws-reused", "x-ws-close-code"]
        );
        assert_eq!(
            names(&WsControlHeaders::with_prefix("x-acme-")),
            ["x-acme-pool-key", "x-acme-end-types", "x-acme-generation", "x-acme-reused", "x-acme-close-code"]
        );
    }

    #[test]
    fn a_name_http_forbids_a_blank_prefix_or_a_repeated_name_is_refused_and_a_mixed_case_twin_is_lowercased() {
        let good = WsControlHeaders::default;
        for (bad, why) in [
            (WsControlHeaders { prefix: String::new(), ..good() }, "prefix"),
            (WsControlHeaders { prefix: "x ws".into(), ..good() }, "prefix"),
            (WsControlHeaders { pool_key: String::new(), ..good() }, "pool_key"),
            (WsControlHeaders { close_code: "x-ws\r\nclose".into(), ..good() }, "close_code"),
            (WsControlHeaders { reused: "X-WS-Generation".into(), ..good() }, "twice"),
        ] {
            let error = bad.checked().unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        // Twin: the same names in another case are the same names.
        assert_eq!(WsControlHeaders::with_prefix("X-WS-").checked(), Ok(good()));
    }

    #[test]
    fn the_upgrade_drops_the_whole_prefix_and_each_name_outside_it() {
        let headers = WsControlHeaders { pool_key: "x-session".into(), ..WsControlHeaders::default() };
        assert!(headers.covers("x-ws-anything") && headers.covers("x-session") && headers.covers("x-ws-reused"));
        assert!(!headers.covers("x-session-id") && !headers.covers("x-w") && !headers.covers("authorization"));
    }
}
