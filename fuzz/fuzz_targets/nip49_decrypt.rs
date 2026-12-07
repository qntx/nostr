#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip49::EncryptedSecretKey;

fuzz_target!(|data: &str| {
    // Decode first; the explicit max_log_n keeps scrypt work bounded before
    // any attacker-controlled work factor can run.
    if let Ok(encrypted) = data.parse::<EncryptedSecretKey>() {
        drop(encrypted.decrypt("hunter2", 4));
    }
});
