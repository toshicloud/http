//! The process's TLS configuration: rustls over the operating system's root certificates, read once. Reading them can
//! take seconds on macOS, where each certificate is a call into the Security framework, and reqwest reads them again for
//! every client it builds, which here is inside a send and its bounds. So the first [`Client`](super::Client) reads
//! them as it is built, and every connection's client after it starts from that copy.

use std::sync::{Arc, OnceLock};

use rustls::client::Resumption;
use rustls::crypto::{CryptoProvider, ring};
use rustls::{ClientConfig, RootCertStore};

/// The TLS configuration of one new client that offers `protocols`, most preferred first. It shares the process's roots
/// and keeps its own session tickets, so no client resumes a session another one opened.
pub(crate) fn config(protocols: &[&str]) -> Result<ClientConfig, String> {
    static LOADED: OnceLock<Result<ClientConfig, String>> = OnceLock::new();
    let mut config = LOADED.get_or_init(load).clone()?;
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.as_bytes().to_vec()).collect();
    config.resumption = Resumption::default();
    Ok(config)
}

/// Read the operating system's roots into a configuration on the process's default crypto provider, or ring when it has
/// none. A root rustls can't parse is skipped, as system stores often hold a few; it fails when none of them parses.
fn load() -> Result<ClientConfig, String> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (valid, invalid) = roots.add_parsable_certificates(found.certs);
    if valid == 0 && invalid > 0 {
        let errors: String = found.errors.iter().map(|error| format!("; {error}")).collect();
        return Err(format!("none of the operating system's {invalid} root certificates parses{errors}"));
    }
    // rustls deprecates ring for having no post-quantum key exchange; it is still reqwest's own fallback, and a process
    // that wants another provider installs it as the default.
    #[allow(deprecated)]
    let provider = CryptoProvider::get_default().cloned().unwrap_or_else(|| Arc::new(ring::default_provider()));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("the TLS versions: {error}"))?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}
