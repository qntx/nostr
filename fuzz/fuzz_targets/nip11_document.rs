#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip11::RelayInformation;

fuzz_target!(|data: &str| {
    drop(RelayInformation::from_json(data));
});
