//! How many threads the client's sends run on. The count is of the whole process, so this case has a test binary, and
//! with it a process, to itself: beside other cases, their sends and lookups would be counted too.
#![cfg(target_os = "linux")]

use std::net::{IpAddr, TcpListener};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use toshi_pinned_http::{Client, Request, SendError, Timeouts};

fn anywhere(_address: IpAddr) -> Result<(), &'static str> {
    Ok(())
}

/// How many of this process's threads are named `pinned-http`: one for the process, and none per
/// client or send.
fn client_threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .map(|tasks| {
            tasks
                .filter_map(Result::ok)
                .filter(|task| {
                    std::fs::read_to_string(task.path().join("comm")).is_ok_and(|name| name.trim() == "pinned-http")
                })
                .count()
        })
        .unwrap_or(0)
}

#[test]
fn sends_in_flight_on_one_client_share_one_thread_and_a_second_client_shares_it_too() {
    let before = client_threads();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/v1", origin.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let held = |client: &Client| {
        let (client, target, stop) = (client.clone(), target.clone(), Arc::clone(&stop));
        thread::spawn(move || -> Result<(), SendError<&'static str>> {
            let request =
                Request { method: "GET", url: &target, headers: &[], body: &[], timeouts: Timeouts::default() };
            client
                .send("test", &request, &anywhere, &|| stop.load(Ordering::Relaxed), &mut |_| ControlFlow::Continue(()))
        })
    };
    let one = Client::new().unwrap();
    let sends: Vec<_> = (0..3).map(|_| held(&one)).collect();
    // The origin never answers, so each send waits on its head; give all three time to reach the network.
    thread::sleep(Duration::from_millis(300));
    let shared = client_threads() - before;
    // Twin: a second client reuses the same shared runtime thread rather than spawning a second runtime.
    let two = Client::new().unwrap();
    let more = held(&two);
    thread::sleep(Duration::from_millis(100));
    let separate = client_threads() - before;
    stop.store(true, Ordering::Relaxed);
    for send in sends.into_iter().chain([more]) {
        assert!(matches!(send.join().unwrap(), Ok(())), "a stopped send ends with Ok");
    }
    assert_eq!(shared, 1, "three sends on one client ran on {shared} threads named pinned-http");
    assert_eq!(separate, 1, "two clients share the single runtime thread named pinned-http, got {separate}");
}
