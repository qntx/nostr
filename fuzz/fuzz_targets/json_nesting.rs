#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::nips::nip46::{Request as Nip46Request, Response as Nip46Response};
use nk_core::nips::nip47::{Method, parse_notification_payload, parse_response_payload};
use nk_core::nips::nip59::Rumor;
use nk_core::nips::{blossom::BlobDescriptor, nip05::Nip05Document, nip11::RelayInformation};
use nk_core::{ClientMessage, Event, Filter, RelayMessage, Tags, UnsignedEvent};

// Every parse runs on a thread with a fixed 512 KiB stack so recursion
// depth bugs overflow regardless of the host `ulimit`. 512 KiB is the
// smallest power of two that survives the legitimate worst case under
// ASan: a NIP-47 `serde_json::Value` document nested to the 127-level
// recursion limit — object nesting is the worst shape, two frames per
// level (measured: 256 KiB overflows, 512 KiB passes).
const STACK_SIZE: usize = 512 * 1024;

const BUDGET: usize = 1_000_000;

// Four-key alphabet; the magic RawValue key exercises the pre-fix
// serde_json `raw_value` capture path.
const KEYS: [&str; 4] = ["a", "b", "c", "$serde_json::private::RawValue"];

enum Frame {
    Array {
        count: usize,
    },
    Object {
        keys: Vec<usize>,
        expect_value: bool,
    },
}

struct Builder {
    out: String,
    stack: Vec<Frame>,
    root_done: bool,
    max_depth: usize,
    depth: usize,
    has_dup: bool,
    has_out_of_range: bool,
}

impl Builder {
    fn new() -> Self {
        Self {
            out: String::new(),
            stack: Vec::new(),
            root_done: false,
            max_depth: 0,
            depth: 0,
            has_dup: false,
            has_out_of_range: false,
        }
    }

    // A value position exists inside an array (comma-separated), in an
    // object expecting a value, or at the root once. Object frames that
    // do not expect a value auto-open a fresh sibling key.
    fn value_start(&mut self) -> bool {
        if self.out.len() > BUDGET {
            return false;
        }
        match self.stack.last_mut() {
            None => {
                if self.root_done {
                    return false;
                }
                self.root_done = true;
            }
            Some(Frame::Array { count }) => {
                if *count > 0 {
                    self.out.push(',');
                }
                *count += 1;
            }
            Some(Frame::Object { keys, expect_value }) => {
                if *expect_value {
                    *expect_value = false;
                } else {
                    let index = keys.len() % KEYS.len();
                    if keys.contains(&index) {
                        self.has_dup = true;
                    }
                    keys.push(index);
                    self.out.push_str(",\"");
                    self.out.push_str(KEYS[index]);
                    self.out.push_str("\":");
                }
            }
        }
        true
    }

    fn open_array(&mut self, n: usize) {
        for _ in 0..n {
            if self.out.len() > BUDGET || !self.value_start() {
                return;
            }
            self.out.push('[');
            self.depth += 1;
            self.max_depth = self.max_depth.max(self.depth);
            self.stack.push(Frame::Array { count: 0 });
        }
    }

    fn open_object(&mut self, n: usize, seed: u8) {
        for level in 0..n {
            if self.out.len() > BUDGET || !self.value_start() {
                return;
            }
            let index = (usize::from(seed) + level) % KEYS.len();
            self.out.push_str("{\"");
            self.out.push_str(KEYS[index]);
            self.out.push_str("\":");
            self.depth += 1;
            self.max_depth = self.max_depth.max(self.depth);
            self.stack.push(Frame::Object {
                keys: vec![index],
                expect_value: true,
            });
        }
    }

    fn scalar(&mut self, which: u8) {
        if !self.value_start() {
            return;
        }
        if which % 7 == 2 {
            // `1e400` overflows f64: skipped lexically by `IgnoredAny`,
            // but a number-out-of-range error for `serde_json::Value`.
            self.has_out_of_range = true;
        }
        self.out.push_str(match which % 7 {
            0 => "0",
            1 => "-0",
            2 => "1e400",
            3 => "1.5",
            4 => "true",
            5 => "null",
            _ => "\"\\ud83d\\ude00\"",
        });
    }

    fn bracket_string(&mut self, arg: u8) {
        if !self.value_start() {
            return;
        }
        let piece: &str = match arg % 4 {
            0 => "[]{}",
            1 => "{\"a\":",
            2 => "\"\\",
            _ => ",:,",
        };
        self.out.push('"');
        for _ in 0..(u32::from(arg) % 32 + 1) {
            if self.out.len() > BUDGET {
                break;
            }
            for byte in piece.bytes() {
                if matches!(byte, b'"' | b'\\') {
                    self.out.push('\\');
                }
                self.out.push(char::from(byte));
            }
        }
        self.out.push('"');
    }

    fn duplicate_key(&mut self) {
        if let Some(Frame::Object { keys, expect_value }) = self.stack.last_mut() {
            if *expect_value {
                // Complete the pending value first so the document stays valid.
                self.out.push('0');
                *expect_value = false;
            }
            if let Some(&last) = keys.last() {
                self.out.push_str(",\"");
                self.out.push_str(KEYS[last]);
                self.out.push_str("\":");
                keys.push(last);
                self.has_dup = true;
                if let Some(Frame::Object { expect_value, .. }) = self.stack.last_mut() {
                    *expect_value = true;
                }
            }
        }
    }

    fn close(&mut self, n: usize) {
        for _ in 0..n {
            match self.stack.last_mut() {
                Some(Frame::Object { expect_value, .. }) if *expect_value => {
                    self.out.push('0');
                    *expect_value = false;
                }
                _ => {}
            }
            match self.stack.pop() {
                Some(Frame::Array { .. }) => self.out.push(']'),
                Some(Frame::Object { .. }) => self.out.push('}'),
                None => return,
            }
            self.depth = self.depth.saturating_sub(1);
        }
    }

    fn finish(mut self, leave_unbalanced: bool) -> (String, bool, usize, bool, bool) {
        if !self.root_done {
            self.out.push('0');
            self.root_done = true;
        }
        // Complete pending object values even when unbalanced: the only
        // malformation the flag introduces is missing closers.
        if !leave_unbalanced {
            let depth = self.stack.len();
            self.close(depth);
        }
        let balanced = self.stack.is_empty();
        (
            self.out,
            balanced,
            self.max_depth,
            self.has_dup,
            self.has_out_of_range,
        )
    }
}

fn build(data: &[u8]) -> (u8, bool, String, bool, usize, bool, bool) {
    let entry = data.first().copied().unwrap_or(0);
    let flags = data.get(1).copied().unwrap_or(0);
    let mut builder = Builder::new();
    for pair in data.get(2..).unwrap_or(&[]).chunks_exact(2) {
        if builder.out.len() > BUDGET {
            break;
        }
        let (op, arg) = (pair[0], pair[1]);
        match op % 8 {
            0 => {
                let n = 1usize << (arg % 20).min(19);
                builder.open_array(n);
            }
            1 => {
                let n = 1usize << (arg % 20).min(19);
                builder.open_object(n, arg);
            }
            2 => builder.duplicate_key(),
            3 => {
                // Sibling comma: arrays separate automatically, so this
                // only opens a fresh key inside an object.
                if matches!(builder.stack.last(), Some(Frame::Object { .. })) {
                    builder.scalar(0);
                }
            }
            4 => builder.bracket_string(arg),
            5 => builder.scalar(arg),
            6 => {
                let n = 1usize << (arg % 8);
                builder.close(n);
            }
            _ => {}
        }
    }
    let leave_unbalanced = flags & 1 != 0;
    let (value, balanced, max_depth, has_dup, has_out_of_range) = builder.finish(leave_unbalanced);
    (
        entry,
        leave_unbalanced,
        value,
        balanced,
        max_depth,
        has_dup,
        has_out_of_range,
    )
}

const HEX64: &str = "6aa3da9b5c1d61956076cb3014ffdaa0996bacdae29ba4b89e39b4088f86ec78";
const SIG128: &str = "35931bdb21989c9049272418de0df733b0ebede3bcb45c54161511d8633cab516d6b25cd808ddb8cbba7600940678e3ba3fe655a830abbe631e640e9fc460ff1";

fn event_json(x: &str) -> String {
    format!(
        "{{\"id\":\"{HEX64}\",\"pubkey\":\"{HEX64}\",\"created_at\":1700000000,\"kind\":1,\"tags\":[],\"content\":\"\",\"sig\":\"{SIG128}\",\"x\":{x}}}"
    )
}

fn unsigned_json(x: &str) -> String {
    format!(
        "{{\"pubkey\":\"{HEX64}\",\"created_at\":1700000000,\"kind\":1,\"tags\":[],\"content\":\"\",\"x\":{x}}}"
    )
}

fn run(data: &[u8]) {
    let (entry, _flags, value, balanced, max_depth, has_dup, has_out_of_range) = build(data);
    // Strict entries: accepted exactly when the document is balanced and
    // no object repeats a key.
    let strict = |doc: String, accepted: bool, what: &str| {
        assert_eq!(
            accepted,
            balanced && !has_dup,
            "{what}: accepted={accepted} balanced={balanced} dup={has_dup} doc={:.200}",
            doc
        );
    };
    match entry % 17 {
        0 => {
            let doc = event_json(&value);
            strict(doc.clone(), Event::from_json(&doc).is_ok(), "event");
        }
        1 => {
            let doc = unsigned_json(&value);
            strict(
                doc.clone(),
                UnsignedEvent::from_json(&doc).is_ok(),
                "unsigned",
            );
        }
        2 => {
            let doc = format!("{{\"x\":{value}}}");
            strict(doc.clone(), Filter::from_json(&doc).is_ok(), "filter");
        }
        3 => {
            let doc = format!("[\"REQ\",\"s\",{{\"x\":{value}}}]");
            strict(
                doc.clone(),
                ClientMessage::from_json(&doc).is_ok(),
                "client-req",
            );
        }
        4 => {
            let doc = format!("[\"EVENT\",\"s\",{}]", event_json(&value));
            strict(
                doc.clone(),
                RelayMessage::from_json(&doc).is_ok(),
                "relay-event",
            );
        }
        5 => {
            let doc = format!("[\"OK\",\"{HEX64}\",true,\"\",{value}]");
            strict(
                doc.clone(),
                RelayMessage::from_json(&doc).is_ok(),
                "relay-ok",
            );
        }
        6 => {
            let doc = format!("[\"EOSE\",\"s\",{value}]");
            strict(
                doc.clone(),
                RelayMessage::from_json(&doc).is_ok(),
                "relay-eose",
            );
        }
        7 => {
            let doc = format!("[\"EVENT\",\"s\",{},{}]", event_json("null"), value);
            strict(
                doc.clone(),
                RelayMessage::from_json(&doc).is_ok(),
                "relay-trailing",
            );
        }
        // Document entries: a balanced unknown member never breaks the
        // document, however deep, except NIP-47's `serde_json::Value`,
        // which is bounded by the 127-level recursion limit. `max_depth`
        // counts the value's own containers; the envelope adds levels on
        // top (see per-entry offsets).
        8 => {
            let doc = format!("{{\"x\":{value}}}");
            if balanced && !has_out_of_range {
                assert!(
                    RelayInformation::from_json(&doc).is_ok(),
                    "nip11 rejected balanced doc: {:.200}",
                    doc
                );
            }
        }
        9 => {
            let doc = format!("{{\"names\":{{\"u\":\"{HEX64}\"}},\"x\":{value}}}");
            if balanced && !has_out_of_range {
                assert!(
                    Nip05Document::from_json(&doc).is_ok(),
                    "nip05 rejected balanced doc: {:.200}",
                    doc
                );
            }
        }
        10 => {
            let doc = format!(
                "{{\"url\":\"https://cdn.example/b\",\"sha256\":\"{HEX64}\",\"size\":1,\"x\":{value}}}"
            );
            if balanced && !has_out_of_range {
                assert!(
                    BlobDescriptor::from_json(&doc).is_ok(),
                    "blossom rejected balanced doc: {:.200}",
                    doc
                );
            }
        }
        11 => {
            let doc = format!(
                "[{{\"url\":\"https://cdn.example/b\",\"sha256\":\"{HEX64}\",\"size\":1,\"x\":{value}}}]"
            );
            if balanced && !has_out_of_range {
                assert!(
                    BlobDescriptor::list_from_json(&doc).is_ok(),
                    "blossom list rejected balanced doc: {:.200}",
                    doc
                );
            }
        }
        12 => {
            let doc = format!(
                "{{\"result_type\":\"get_balance\",\"result\":{{\"balance\":1}},\"x\":{value}}}"
            );
            if balanced {
                // Path to the member: top object, then the value's own
                // containers. serde_json accepts total depth <= 127.
                let total = 1 + max_depth;
                let accepted = parse_response_payload(Method::GetBalance, &doc).is_ok();
                assert_eq!(
                    accepted,
                    total <= 127 && !has_out_of_range,
                    "nip47 response: accepted={accepted} depth={total} oor={has_out_of_range} doc={:.200}",
                    doc
                );
            }
        }
        13 => {
            let doc = format!("{{\"notification_type\":\"other\",\"x\":{value}}}");
            if balanced {
                let total = 1 + max_depth;
                let accepted = parse_notification_payload(&doc).is_ok();
                assert_eq!(
                    accepted,
                    total <= 127 && !has_out_of_range,
                    "nip47 notification: accepted={accepted} depth={total} oor={has_out_of_range} doc={:.200}",
                    doc
                );
            }
        }
        14 => {
            let doc = unsigned_json(&value);
            if balanced && !has_out_of_range {
                assert!(
                    Rumor::from_json(&doc).is_ok(),
                    "rumor rejected balanced doc: {:.200}",
                    doc
                );
            }
        }
        15 => {
            let doc = format!("{{\"id\":\"1\",\"method\":\"ping\",\"params\":[],\"x\":{value}}}");
            if balanced {
                assert!(
                    Nip46Request::from_json(&doc).is_ok(),
                    "nip46 request rejected balanced doc: {:.200}",
                    doc
                );
            }
            let doc = format!("{{\"id\":\"1\",\"result\":\"ok\",\"x\":{value}}}");
            if balanced {
                assert!(
                    Nip46Response::from_json(&doc).is_ok(),
                    "nip46 response rejected balanced doc: {:.200}",
                    doc
                );
            }
        }
        _ => {
            // Tags are positional (no ignored members): exercise only.
            let doc = format!("[[\"t\",\"a\"],{value}]");
            drop(Tags::from_json(&doc));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let owned = data.to_vec();
    let worker = std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(move || run(&owned));
    match worker {
        Ok(handle) => {
            if handle.join().is_err() {
                panic!("json_nesting worker thread panicked");
            }
        }
        Err(_) => run(data),
    }
});
