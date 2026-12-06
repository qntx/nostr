#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip05::Nip05Document;

fuzz_target!(|data: &str| {
    drop(Nip05Document::from_json(data));
});
