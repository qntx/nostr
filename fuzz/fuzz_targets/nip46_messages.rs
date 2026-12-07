#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use core::str::FromStr;

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip46::{BunkerUri, NostrConnectUri, Request, Response};

fuzz_target!(|data: &str| {
    let mut lines = data.split('\n');
    if let Some(uri) = lines.next() {
        drop(BunkerUri::from_str(uri));
        drop(NostrConnectUri::from_str(uri));
    }
    for line in lines {
        if let Ok(request) = Request::from_json(line) {
            let wire = request.to_json();
            assert!(Request::from_json(&wire).is_ok());
        }
        if let Ok(response) = Response::from_json(line) {
            let wire = response.to_json();
            assert!(Response::from_json(&wire).is_ok());
        }
    }
});
