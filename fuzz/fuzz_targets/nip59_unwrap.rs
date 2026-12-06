#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip59::Rumor;
use nk_core::{Event, Keys, SecretKey};

fuzz_target!(|data: &str| {
    let Ok(secret) =
        SecretKey::from_hex("e108399bd8424357a710b606ae0c13166d853d327e47a6e5e038197346bdbf45")
    else {
        return;
    };
    let recipient = Keys::new(secret);
    for line in data.split('\n') {
        if let Ok(gift_wrap) = Event::from_json(line) {
            drop(Rumor::from_gift_wrap(&gift_wrap, &recipient));
        }
    }
});
