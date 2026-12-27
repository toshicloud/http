//! The operating system's roots are read when the first client is built and never inside a send, whose bounds would pay
//! for it. Each case runs in a child process whose `SSL_CERT_FILE` names a file of its own, which every platform reads in
//! place of the system's store.

use std::path::Path;
use std::process::Command;

use super::*;

/// The child's root file, which its case may rewrite.
const ROOTS: &str = "SSL_CERT_FILE";
/// Set only by the outer test, so a case run on its own does nothing.
const CHILD: &str = "PINNED_HTTP_TEST_ROOTS";
/// A PEM certificate whose DER no parser takes: a client that reads it as its only root can't be built.
const BROKEN: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

/// Run the ignored case `case` in a child whose root file starts as `roots`.
fn child(case: &str, roots: &str) {
    let file =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}-{}.pem", case.replace("::", "-"), std::process::id()));
    std::fs::write(&file, roots).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", case, "--ignored", "--test-threads=1", "--nocapture"])
        .env(ROOTS, &file)
        .env_remove("SSL_CERT_DIR")
        .env(CHILD, "1")
        .status();
    let _ = std::fs::remove_file(&file);
    let status = status.unwrap();
    assert!(status.success(), "{case}: {status}");
}

#[test]
fn a_send_never_reads_the_roots_again() {
    child("roots::sends_go_through_after_the_roots_break", "");
}

#[test]
fn twin_a_client_built_on_broken_roots_is_refused() {
    child("roots::the_first_client_reads_the_roots", BROKEN);
}

#[test]
#[ignore = "its outer test runs it in a child with a root file of its own"]
fn sends_go_through_after_the_roots_break() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let client = Client::new().unwrap();
    std::fs::write(std::env::var_os(ROOTS).unwrap(), BROKEN).unwrap();
    // An HTTP send and a WebSocket turn each build a client of their own; the `401` answers both.
    for scheme in ["http", "ws"] {
        let origin = listener();
        let served = serve(&origin, vec![reply("401 Unauthorized", &[], "")]);
        let target = format!("{scheme}://{}/", origin.local_addr().unwrap());
        let (ended, parts) = send_with(&client, &get(&target), &anywhere, &|| false);
        ended.unwrap();
        served.join().unwrap();
        assert_eq!(status_and_header(&parts[0], "x-none"), (401, None), "{scheme}");
    }
}

#[test]
#[ignore = "its outer test runs it in a child with a root file of its own"]
fn the_first_client_reads_the_roots() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let error = Client::new().expect_err("no root parses").to_string();
    assert!(error.contains("root certificates"), "{error}");
}
