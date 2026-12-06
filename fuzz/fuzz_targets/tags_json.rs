#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::Tags;

fuzz_target!(|data: &str| {
    drop(Tags::from_json(data));
});
