#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use core::str::FromStr;

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip57::{Bolt11, validate_zap_receipt};
use nk_core::{Event, PublicKey};

fuzz_target!(|data: &str| {
    let mut lines = data.split('\n');
    if let Some(invoice) = lines.next() {
        drop(Bolt11::from_str(invoice));
    }
    let Ok(nostr_pubkey) =
        PublicKey::from_hex("6aa3da9b5c1d61956076cb3014ffdaa0996bacdae29ba4b89e39b4088f86ec78")
    else {
        return;
    };
    for line in lines {
        if let Ok(receipt) = Event::from_json(line) {
            drop(validate_zap_receipt(&receipt, &nostr_pubkey, None));
        }
    }
});
