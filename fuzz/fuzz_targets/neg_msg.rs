#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;

const ITEMS: [(u64, [u8; 32]); 4] = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32]), (4, [4; 32])];

fuzz_target!(|data: &str| {
    let frames: Vec<&str> = data.split('\n').collect();
    nk::fuzz::neg_round(&ITEMS, &frames);
});
