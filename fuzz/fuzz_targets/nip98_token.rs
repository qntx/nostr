#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::Timestamp;
use nk_core::nips::nip98::{unpack_token, validate};

fuzz_target!(|data: &str| {
    if let Ok(event) = unpack_token(data) {
        drop(validate(
            &event,
            "https://api.example.com/upload?x=1",
            "POST",
            None,
            Timestamp::from_secs(1_700_000_000),
            60,
        ));
    }
});
