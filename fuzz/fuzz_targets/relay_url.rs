#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::RelayUrl;

fuzz_target!(|data: &str| {
    if let Ok(url) = RelayUrl::parse(data) {
        let normalized = url.as_str();
        let reparsed = RelayUrl::parse(normalized);
        assert!(reparsed.is_ok(), "normalized relay URL must re-parse");
        assert!(
            reparsed.ok().as_ref().map(RelayUrl::as_str) == Some(normalized),
            "relay URL normalization must be a fixed point"
        );
    }
});
