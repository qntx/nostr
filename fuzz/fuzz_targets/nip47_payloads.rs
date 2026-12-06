#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use core::str::FromStr;

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip47::{Method, NwcUri, parse_notification_payload, parse_response_payload};

const METHODS: [Method; 7] = [
    Method::PayInvoice,
    Method::MakeInvoice,
    Method::LookupInvoice,
    Method::GetBalance,
    Method::GetInfo,
    Method::ListTransactions,
    Method::GetBudget,
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    if let Some(uri) = lines.next() {
        drop(NwcUri::from_str(uri));
    }
    for line in lines {
        for method in METHODS {
            drop(parse_response_payload(method, line));
        }
        drop(parse_notification_payload(line));
    }
});
