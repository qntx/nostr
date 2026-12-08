//! Peak-heap bound for deep-input parsing: `Event::from_json` at the frame
//! cap's maximum depth must allocate a small constant multiple of the input
//! bytes — a parser that materializes the nesting (one frame or node per
//! level) would sit far above the factor.
//!
//! A separate binary because only one `#[global_allocator]` may exist per
//! process.

#![allow(unsafe_code, reason = "a global allocator is inherently unsafe")]
#![allow(
    unused_crate_dependencies,
    reason = "an integration-test binary links the lib target's dependencies but exercises only the public API"
)]
#![allow(
    clippy::tests_outside_test_module,
    clippy::print_stderr,
    reason = "an integration-test binary is a test module by construction; measurements are the evidence output"
)]
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::missing_assert_message,
    clippy::disallowed_methods,
    reason = "a malformed fixture must fail the test loudly"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use nk_core::Event;

thread_local! {
    static CURRENT: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

#[allow(
    clippy::missing_inline_in_public_items,
    reason = "allocator shims are never inlined usefully"
)]
// SAFETY: the impl only forwards to `System` and accounts sizes in
// thread-locals; it never aliases or reinterprets memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `System.alloc` is sound for any layout passed through.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            CURRENT.with(|current| {
                let now = current.get() + layout.size();
                current.set(now);
                PEAK.with(|peak| peak.set(peak.get().max(now)));
            });
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.with(|current| current.set(current.get().saturating_sub(layout.size())));
        // SAFETY: the pointer and layout come from this allocator's `alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

const FRAME_CAP: usize = 1024 * 1024;

/// `vectors/core/event-sign.json` case 0 — a valid wire event (parsing does
/// not verify the signature).
const EVENT: &str = "{\"id\":\"791e76a4715f1514309947f51c1d20a6f80698833ecc97b7b3a9c56cc3063113\",\"pubkey\":\"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\",\"created_at\":1700000000,\"kind\":1,\"tags\":[[\"t\",\"hi\"]],\"content\":\"gm\",\"sig\":\"35931bdb21989c9049272418de0df733b0ebede3bcb45c54161511d8633cab516d6b25cd808ddb8cbba7600940678e3ba3fe655a830abbe631e640e9fc460ff1\"}";

fn spliced(base: &str, deep: &str) -> String {
    let head = base.strip_suffix('}').expect("object");
    let mut out = String::with_capacity(base.len() + deep.len() + 8);
    out.push_str(head);
    out.push_str(",\"zz\":");
    out.push_str(deep);
    out.push('}');
    out
}

fn deep_array(d: usize) -> String {
    let mut out = "[".repeat(d);
    out.push_str(&"]".repeat(d));
    out
}

fn deep_object(d: usize) -> String {
    let mut out = "{\"a\":".repeat(d);
    out.push('1');
    out.push_str(&"}".repeat(d));
    out
}

fn deep_mixed(d: usize) -> String {
    let mut out = "[{\"a\":".repeat(d);
    out.push('1');
    out.push_str(&"}]".repeat(d));
    out
}

const fn fit(envelope_len: usize, per_level: usize) -> usize {
    (FRAME_CAP - envelope_len - 64) / per_level
}

fn measure(input: &str) -> usize {
    // Warm up allocator structures, then measure only this parse.
    drop(Event::from_json(input));
    CURRENT.with(|current| current.set(0));
    PEAK.with(|peak| peak.set(0));
    let event = Event::from_json(input).expect("input must parse");
    let peak = PEAK.with(Cell::get);
    drop(event);
    peak
}

fn check(name: &str, input: &str) {
    let bytes = input.len();
    let peak = measure(input);
    let ratio = peak as f64 / bytes as f64;
    eprintln!("{name}: input {bytes} bytes, peak heap {peak} bytes, ratio {ratio:.2}x");
    assert!(
        peak <= 16 * bytes,
        "{name}: peak heap {peak} exceeds 16x input {bytes}"
    );
}

#[test]
fn parse_peak_heap_is_input_proportional() {
    let envelope = EVENT.len() + 8;
    check("deep array", &spliced(EVENT, &deep_array(fit(envelope, 2))));
    check(
        "deep object",
        &spliced(EVENT, &deep_object(fit(envelope, 6))),
    );
    check("deep mixed", &spliced(EVENT, &deep_mixed(fit(envelope, 8))));
    // A max-width flat unknown object: the unique-key bookkeeping must not
    // blow up either.
    let mut wide = String::new();
    let mut count = 0usize;
    while wide.len() + envelope + 16 < FRAME_CAP {
        use std::fmt::Write as _;
        write!(wide, "\"k{count}\":0,").expect("write");
        count += 1;
    }
    wide.pop();
    check("wide flat object", &spliced(EVENT, &format!("{{{wide}}}")));
}
