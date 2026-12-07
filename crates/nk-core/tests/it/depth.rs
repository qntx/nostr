#![allow(
    clippy::print_stderr,
    reason = "depth and ratio measurements are the test's evidence output"
)]

//! Depth-independence of every public JSON entry point: deep nesting must
//! neither overflow the stack nor change the documented accept set. Parses
//! run on bounded thread stacks — 64 KiB is far below any runtime default
//! (tokio workers use 2 MiB) — so a recursive parser aborts instead of
//! passing. Inputs are sized to the frame cap they would arrive under.

use std::time::Instant;

use nk_core::nips::blossom::BlobDescriptor;
use nk_core::nips::nip05::Nip05Document;
use nk_core::nips::nip11::RelayInformation;
use nk_core::nips::nip46::{self, Request, Response};
use nk_core::nips::nip47::{self, Error as Nip47Error, Metadata, Method};
use nk_core::{ClientMessage, Event, Filter, JsonErrorKind, RelayMessage, Tags, UnsignedEvent};

use crate::common::AuxRng;

const SMALL: usize = 64 * 1024;
const TOKIO: usize = 2 * 1024 * 1024;

/// The largest frame any transport layer hands these entries: nk's
/// `RelayOptions::default().max_message_size` (1 MiB), nk
/// `http::MAX_DOCUMENT_SIZE` (1 MiB) and nip47 `MAX_PAYLOAD_CHARS`
/// (1 048 576) all cap at the same size.
const FRAME_CAP: usize = 1024 * 1024;

fn on_stack<R: Send + 'static>(stack_bytes: usize, f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::Builder::new()
        .stack_size(stack_bytes)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("join")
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

/// A deep object whose innermost object carries a duplicate key.
fn deep_object_dup(d: usize) -> String {
    let mut out = "{\"a\":".repeat(d - 1);
    out.push_str("{\"a\":1,\"a\":2}");
    out.push_str(&"}".repeat(d - 1));
    out
}

fn deep_mixed(d: usize) -> String {
    let mut out = "[{\"a\":".repeat(d);
    out.push('1');
    out.push_str(&"}]".repeat(d));
    out
}

/// The deepest nesting of a shape costing `per_level` bytes per level that
/// keeps envelope + shape inside the frame cap, with slack for the scalar
/// leaf and separators.
fn fit(envelope_len: usize, per_level: usize) -> usize {
    (FRAME_CAP - envelope_len - 64) / per_level
}

fn report(d: usize, len: usize, shape: &str) {
    assert!(len <= FRAME_CAP, "{shape} depth {d}: {len} over cap");
    eprintln!("{shape}: depth {d}, input {len} bytes");
}

fn shapes(envelope_len: usize) -> [(String, usize, &'static str); 3] {
    let da = fit(envelope_len, 2);
    let dob = fit(envelope_len, 6);
    let dm = fit(envelope_len, 8);
    [
        (deep_array(da), da, "array"),
        (deep_object(dob), dob, "object"),
        (deep_mixed(dm), dm, "mixed"),
    ]
}

/// `vectors/core/event-sign.json` case 0 — a valid wire event (parsing does
/// not verify the signature).
const EVENT: &str = "{\"id\":\"791e76a4715f1514309947f51c1d20a6f80698833ecc97b7b3a9c56cc3063113\",\"pubkey\":\"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\",\"created_at\":1700000000,\"kind\":1,\"tags\":[[\"t\",\"hi\"]],\"content\":\"gm\",\"sig\":\"35931bdb21989c9049272418de0df733b0ebede3bcb45c54161511d8633cab516d6b25cd808ddb8cbba7600940678e3ba3fe655a830abbe631e640e9fc460ff1\"}";

const UNSIGNED: &str = "{\"pubkey\":\"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\",\"created_at\":1700000000,\"kind\":1,\"tags\":[[\"t\",\"hi\"]],\"content\":\"gm\"}";

const EVENT_ID: &str = "791e76a4715f1514309947f51c1d20a6f80698833ecc97b7b3a9c56cc3063113";

/// `base` with `,"zz":<deep>` spliced before the closing brace.
fn spliced(base: &str, deep: &str) -> String {
    let head = base.strip_suffix('}').expect("object");
    let mut out = String::with_capacity(base.len() + deep.len() + 8);
    out.push_str(head);
    out.push_str(",\"zz\":");
    out.push_str(deep);
    out.push('}');
    out
}

#[test]
fn strict_event_deep_unknown_member() {
    on_stack(SMALL, || {
        for (deep, d, shape) in shapes(EVENT.len() + 8) {
            report(d, EVENT.len() + 8 + deep.len(), shape);
            let input = spliced(EVENT, &deep);
            assert!(
                Event::from_json(&input).is_ok(),
                "{shape} depth {d} must parse"
            );
        }
        // A duplicate key at the deepest object is a data error.
        let input = spliced(EVENT, &deep_object_dup(fit(EVENT.len() + 8, 6)));
        assert_eq!(
            Event::from_json(&input).unwrap_err().kind(),
            JsonErrorKind::Data,
            "duplicate at depth"
        );
        // Deep nesting inside the typed `tags` field is rejected, never an
        // abort.
        let deep = deep_array(fit(EVENT.len() + 8, 2));
        let head = EVENT.strip_suffix('}').expect("object");
        let mut input = String::from(head);
        input.push_str(",\"tags\":");
        input.push_str(&deep);
        input.push('}');
        assert!(Event::from_json(&input).is_err(), "deep typed tags");
        // Brackets and object text inside strings are not structure.
        let noise = r#"[{\"a\":"#.repeat(10_000);
        let mut input = String::from(head);
        input.push_str(",\"zz\":\"");
        input.push_str(&noise);
        input.push_str("\"}");
        assert!(Event::from_json(&input).is_ok(), "brackets inside strings");
    });
}

#[test]
fn strict_unsigned_event_deep_unknown_member() {
    on_stack(SMALL, || {
        for (deep, d, shape) in shapes(UNSIGNED.len() + 8) {
            report(d, UNSIGNED.len() + 8 + deep.len(), shape);
            let input = spliced(UNSIGNED, &deep);
            assert!(
                UnsignedEvent::from_json(&input).is_ok(),
                "{shape} depth {d} must parse"
            );
        }
        let input = spliced(UNSIGNED, &deep_object_dup(fit(UNSIGNED.len() + 8, 6)));
        assert_eq!(
            UnsignedEvent::from_json(&input).unwrap_err().kind(),
            JsonErrorKind::Data
        );
    });
}

#[test]
fn strict_filter_deep_unknown_member() {
    on_stack(SMALL, || {
        let base = "{\"kinds\":[1]";
        for (deep, d, shape) in shapes(base.len() + 8) {
            report(d, base.len() + 8 + deep.len(), shape);
            let input = format!("{base},\"zz\":{deep}}}");
            assert!(
                Filter::from_json(&input).is_ok(),
                "{shape} depth {d} must parse"
            );
        }
        let deep = deep_object_dup(fit(base.len() + 8, 6));
        let input = format!("{base},\"zz\":{deep}}}");
        assert_eq!(
            Filter::from_json(&input).unwrap_err().kind(),
            JsonErrorKind::Data
        );
    });
}

#[test]
fn strict_client_message_deep() {
    on_stack(SMALL, || {
        // REQ with a deep unknown member in the filter.
        let base = "[\"REQ\",\"s\",{\"kinds\":[1]";
        for (deep, d, shape) in shapes(base.len() + 16) {
            report(d, base.len() + 16 + deep.len(), shape);
            let input = format!("{base},\"zz\":{deep}}}]");
            assert!(
                ClientMessage::from_json(&input).is_ok(),
                "REQ {shape} depth {d}"
            );
        }
        // EVENT with a deep unknown member in the event.
        for (deep, d, shape) in shapes(EVENT.len() + 16) {
            report(d, EVENT.len() + 16 + deep.len(), shape);
            let event = spliced(EVENT, &deep);
            let input = format!("[\"EVENT\",{event}]");
            assert!(
                ClientMessage::from_json(&input).is_ok(),
                "EVENT {shape} depth {d}"
            );
        }
    });
}

#[test]
fn strict_relay_message_deep() {
    on_stack(SMALL, || {
        // EVENT frame with a deep unknown member in the event.
        for (deep, d, shape) in shapes(EVENT.len() + 24) {
            report(d, EVENT.len() + 24 + deep.len(), shape);
            let event = spliced(EVENT, &deep);
            let input = format!("[\"EVENT\",\"s\",{event}]");
            assert!(
                RelayMessage::from_json(&input).is_ok(),
                "EVENT {shape} depth {d}"
            );
        }
        for (deep, d, shape) in shapes(64) {
            report(d, 64 + deep.len(), shape);
            // OK with a deep trailing element beyond `<params>`: ignored,
            // frame accepted, params read.
            let input = format!("[\"OK\",\"{EVENT_ID}\",true,\"x\",\"p\",{deep}]");
            match RelayMessage::from_json(&input) {
                Ok(RelayMessage::Ok {
                    params: Some(_), ..
                }) => {}
                _other => panic!("OK deep trailing {shape} {d}: wrong outcome"),
            }
            // OK with a deep `<params>` element: not a string, params None.
            let input = format!("[\"OK\",\"{EVENT_ID}\",true,\"x\",{deep}]");
            match RelayMessage::from_json(&input) {
                Ok(RelayMessage::Ok { params: None, .. }) => {}
                _other => panic!("OK deep params {shape} {d}: wrong outcome"),
            }
            // EOSE with a deep hints element: not an all-string array.
            let input = format!("[\"EOSE\",\"s\",{deep}]");
            match RelayMessage::from_json(&input) {
                Ok(RelayMessage::Eose { hints: None, .. }) => {}
                _other => panic!("EOSE deep hints {shape} {d}: wrong outcome"),
            }
            // COUNT with a deep unknown member in the result object.
            let input = format!("[\"COUNT\",\"s\",{{\"count\":7,\"zz\":{deep}}}]");
            match RelayMessage::from_json(&input) {
                Ok(RelayMessage::Count { result, .. }) if result.count == 7 => {}
                _other => panic!("COUNT deep member {shape} {d}: wrong outcome"),
            }
        }
    });
}

#[test]
fn doc_nip11_deep() {
    for stack in [SMALL, TOKIO] {
        on_stack(stack, || {
            // Deep unknown member: ignored, document accepted.
            for (deep, d, shape) in shapes(16) {
                report(d, 16 + deep.len(), shape);
                let input = format!("{{\"name\":\"r\",\"zz\":{deep}}}");
                let info = RelayInformation::from_json(&input)
                    .unwrap_or_else(|e| panic!("{shape} depth {d}: {e}"));
                assert_eq!(info.name.as_deref(), Some("r"));
            }
            // Deep value in an inspected string field: wrong type, the
            // field drops leniently.
            let deep = deep_array(fit(32, 2));
            let input = format!("{{\"name\":{deep}}}");
            let info = RelayInformation::from_json(&input).expect("lenient drop");
            assert_eq!(info.name, None);
        });
    }
}

#[test]
fn doc_nip05_deep() {
    for stack in [SMALL, TOKIO] {
        on_stack(stack, || {
            let pk = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
            for (deep, d, shape) in shapes(64) {
                report(d, 64 + deep.len(), shape);
                let input = format!("{{\"names\":{{\"alice\":\"{pk}\"}},\"zz\":{deep}}}");
                let doc = Nip05Document::from_json(&input)
                    .unwrap_or_else(|e| panic!("{shape} depth {d}: {e}"));
                assert!(doc.names().contains_key("alice"));
            }
        });
    }
}

#[test]
fn doc_blossom_deep() {
    for stack in [SMALL, TOKIO] {
        on_stack(stack, || {
            let hash = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
            let head =
                format!("{{\"url\":\"https://x.example/b\",\"sha256\":\"{hash}\",\"size\":3");
            for (deep, d, shape) in shapes(head.len() + 8) {
                report(d, head.len() + 8 + deep.len(), shape);
                let input = format!("{head},\"zz\":{deep}}}");
                let descriptor = BlobDescriptor::from_json(&input)
                    .unwrap_or_else(|e| panic!("from_json {shape} depth {d}: {e}"));
                assert_eq!(descriptor.size, 3);
                let list = format!("[{input}]");
                let items = BlobDescriptor::list_from_json(&list)
                    .unwrap_or_else(|e| panic!("list_from_json {shape} depth {d}: {e}"));
                assert_eq!(items.len(), 1);
            }
        });
    }
}

#[cfg(feature = "nip44")]
#[test]
fn doc_rumor_deep() {
    use nk_core::nips::nip59::Rumor;
    for stack in [SMALL, TOKIO] {
        on_stack(stack, || {
            for (deep, d, shape) in shapes(UNSIGNED.len() + 8) {
                report(d, UNSIGNED.len() + 8 + deep.len(), shape);
                let input = spliced(UNSIGNED, &deep);
                assert!(
                    Rumor::from_json(&input).is_ok(),
                    "{shape} depth {d} must parse"
                );
            }
        });
    }
}

/// base64url-unpadded encoding (RFC 4648 §5), enough for a NIP-98 token.
fn base64url(data: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ABC[(n >> 18) as usize & 63] as char);
        out.push(ABC[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ABC[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ABC[n as usize & 63] as char);
        }
    }
    out
}

#[test]
fn misc_entries_deep() {
    on_stack(SMALL, || {
        for (deep, d, shape) in shapes(64) {
            report(d, 64 + deep.len(), shape);
            // NIP-46 derive types: deep unknown member is ignored.
            let input =
                format!("{{\"id\":\"1\",\"method\":\"connect\",\"params\":[],\"zz\":{deep}}}");
            assert!(
                Request::from_json(&input).is_ok(),
                "Request {shape} depth {d}"
            );
            let input = format!("{{\"id\":\"1\",\"result\":\"x\",\"zz\":{deep}}}");
            assert!(
                Response::from_json(&input).is_ok(),
                "Response {shape} depth {d}"
            );
            // switch_relays expects a string list; deep content is a normal
            // error, never an abort.
            let input = format!("[{deep}]");
            assert!(
                nip46::parse_switch_relays(&input).is_err(),
                "switch_relays {shape} depth {d}"
            );
            // Tags are typed: deep nesting is a normal error.
            assert!(Tags::from_json(&deep).is_err(), "Tags {shape} depth {d}");
            // NIP-98: a deep unknown member inside the token's event is
            // ignored.
            let event = spliced(EVENT, &deep);
            let token = base64url(event.as_bytes());
            assert!(
                nk_core::nips::nip98::unpack_token(&token).is_ok(),
                "nip98 {shape} depth {d}"
            );
        }
    });
}

#[test]
fn zap_request_deep() {
    on_stack(SMALL, || {
        use nk_core::{Keys, Kind, SecretKey, Tag, Timestamp};
        let keys = Keys::new(SecretKey::from_bytes([3; 32]).expect("scalar"));
        let unsigned = UnsignedEvent::new(
            keys.public_key(),
            Timestamp::from_secs(1_700_000_000),
            Kind::ZAP_REQUEST,
            Tags::new(),
            "zap",
        );
        let request = keys
            .sign_event(unsigned, &mut AuxRng([1; 32]))
            .expect("sign");
        for (deep, d, shape) in shapes(1024) {
            report(d, 1024 + deep.len(), shape);
            let inner = spliced(&request.to_json(), &deep);
            let receipt_unsigned = UnsignedEvent::new(
                keys.public_key(),
                Timestamp::from_secs(1_700_000_100),
                Kind::ZAP,
                core::iter::once(Tag::custom("description", [inner.as_str()])).collect(),
                "",
            );
            let receipt = keys
                .sign_event(receipt_unsigned, &mut AuxRng([2; 32]))
                .expect("sign");
            assert!(
                nk_core::nips::nip57::zap_request_from_receipt(&receipt).is_some(),
                "zap {shape} depth {d}: unknown member must not invalidate"
            );
        }
    });
}

/// A NIP-47 payload with `depth` array levels nested inside the free-form
/// `result` value of a `get_balance` response.
fn nip47_payload(depth: usize) -> String {
    format!(
        "{{\"result_type\":\"get_balance\",\"result\":{{\"balance\":1,\"deep\":{}}}}}",
        deep_array(depth)
    )
}

#[test]
fn nip47_deep_rejected() {
    on_stack(TOKIO, || {
        // Past serde_json's 128-level bound the free-form `Value` entries
        // fail cleanly — never an abort, at any depth.
        let deep = nip47_payload(4_000);
        assert_eq!(
            nip47::parse_response_payload(Method::GetBalance, &deep),
            Err(Nip47Error::Payload)
        );
        let notification = format!(
            "{{\"notification_type\":\"payment_received\",\"notification\":{}}}",
            deep_array(4_000)
        );
        assert_eq!(
            nip47::parse_notification_payload(&notification),
            Err(Nip47Error::Payload)
        );
        let metadata = format!("{{\"deep\":{}}}", deep_array(4_000));
        assert_eq!(Metadata::parse(&metadata), Err(Nip47Error::Metadata));
    });
}

/// The small-stack budget a bounded (≤128 levels) `serde_json::Value` parse
/// needs, with 2x margin over the measured minimum — see
/// `measure_nip47_stack` for the measurement. Measured minimum at depth 120
/// (probe resolution 1 KiB):
///
/// - aarch64-apple-darwin: 17 304 bytes debug, 17 304 release — macOS
///   rounds thread stacks to 16 KiB pages, so identical figures are
///   expected.
/// - x86_64-unknown-linux-gnu: 34 576 bytes debug, 37 624 release — glibc
///   honors stack sizes at or above its ~24 KiB floor exactly, and x86_64
///   frames cost about twice the aarch64 ones per recursion level.
/// - aarch64-unknown-linux-gnu: not measurable — glibc clamps every thread
///   stack to a 137 216-byte minimum, so any requested size passes.
///
/// 2x margin over the worst measurement (37 624), rounded up to a 4 KiB
/// multiple: 76 KiB.
fn nip47_small_stack() -> usize {
    76 * 1024
}

#[test]
fn nip47_bounded_depth_passes_on_small_stack() {
    let stack = nip47_small_stack();
    on_stack(stack, move || {
        // Just inside the 128-level bound the parse succeeds.
        let ok = nip47_payload(120);
        assert!(
            nip47::parse_response_payload(Method::GetBalance, &ok).is_ok(),
            "depth-120 payload must parse on a {stack}-byte stack"
        );
    });
}

/// Worker for [`measure_nip47_stack`]: parses the depth-120 payload on a
/// thread whose stack is `PROBE_STACK` bytes. A too-small stack aborts the
/// process — which is exactly the signal the driver measures, so the probe
/// must run as its own subprocess, never in-process.
#[test]
#[ignore = "measurement probe worker, driven by measure_nip47_stack"]
fn measure_nip47_stack_probe() {
    let stack: usize = std::env::var("PROBE_STACK")
        .expect("PROBE_STACK")
        .parse()
        .expect("usize");
    let payload = nip47_payload(120);
    on_stack(stack, move || {
        assert!(nip47::parse_response_payload(Method::GetBalance, &payload).is_ok());
    });
}

/// Binary-searches the minimum thread stack that parses a depth-120 NIP-47
/// payload; run explicitly (`-- --ignored measure_nip47_stack --exact
/// --nocapture`) to re-measure the `nip47_small_stack` budget. Each probe
/// runs in a subprocess of this test binary because an overflowing thread
/// aborts the whole process.
#[test]
#[ignore = "measurement probe, not a regression test"]
fn measure_nip47_stack() {
    fn passes(stack: usize) -> bool {
        std::process::Command::new(std::env::current_exe().expect("exe"))
            .args([
                "depth::measure_nip47_stack_probe",
                "--exact",
                "--ignored",
                "--test-threads",
                "1",
            ])
            .env("PROBE_STACK", stack.to_string())
            .env("RUST_BACKTRACE", "0")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    let mut lo = 4 * 1024usize;
    let mut hi = 512 * 1024usize;
    assert!(passes(hi), "512 KiB must suffice even in debug builds");
    while lo + 1024 < hi {
        let mid = lo.midpoint(hi);
        if passes(mid) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    eprintln!(
        "minimum passing stack at depth 120: {hi} bytes (debug_assertions={})",
        cfg!(debug_assertions)
    );
}

/// The RUSTSEC-2026-0650 advisory payload generator, verbatim.
fn advisory(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// The largest layer count whose document plus `envelope_len` bytes of
/// enclosing JSON fits `cap`.
fn advisory_fitting(cap: usize, envelope_len: usize) -> (String, usize) {
    let mut best = advisory(1);
    assert!(
        best.len() + envelope_len <= cap,
        "one advisory layer must fit the cap"
    );
    let mut layers = 1;
    loop {
        let next = advisory(layers + 1);
        if next.len() + envelope_len > cap {
            break;
        }
        layers += 1;
        best = next;
    }
    eprintln!(
        "advisory: {layers} layers, {} bytes, envelope {envelope_len}, cap {cap}",
        best.len()
    );
    (best, layers)
}

/// The largest layer count whose document fits the frame cap.
fn advisory_at_cap() -> (String, usize) {
    advisory_fitting(FRAME_CAP, 512)
}

#[test]
fn advisory_strict_entries() {
    let (doc, layers) = advisory_at_cap();
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            // As an unknown member of every strict entry: ignored, accepted.
            let input = spliced(EVENT, &doc);
            assert!(
                Event::from_json(&input).is_ok(),
                "event member {layers} layers"
            );
            let input = spliced(UNSIGNED, &doc);
            assert!(UnsignedEvent::from_json(&input).is_ok(), "unsigned member");
            let input = format!("{{\"kinds\":[1],\"zz\":{doc}}}");
            assert!(Filter::from_json(&input).is_ok(), "filter member");
            let input = format!("[\"REQ\",\"s\",{{\"kinds\":[1],\"zz\":{doc}}}]");
            assert!(ClientMessage::from_json(&input).is_ok(), "client member");
            let input = format!("[\"COUNT\",\"s\",{{\"count\":7,\"zz\":{doc}}}]");
            assert!(RelayMessage::from_json(&input).is_ok(), "relay member");
            // As the whole document: not the strict shape, a normal error.
            assert!(Event::from_json(&doc).is_err(), "event whole");
            assert!(UnsignedEvent::from_json(&doc).is_err(), "unsigned whole");
            assert!(ClientMessage::from_json(&doc).is_err(), "client whole");
            assert!(RelayMessage::from_json(&doc).is_err(), "relay whole");
        });
    }
}

#[test]
fn advisory_nip11_member() {
    let envelope_len = "{\"name\":\"r\",\"zz\":}".len();
    let (doc, layers) = advisory_fitting(FRAME_CAP, envelope_len);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let input = format!("{{\"name\":\"r\",\"zz\":{doc}}}");
            assert!(input.len() <= FRAME_CAP);
            let info = RelayInformation::from_json(&input).expect("nip11 member");
            assert_eq!(info.name.as_deref(), Some("r"), "nip11 member {layers}");
        });
    }
}

#[test]
fn advisory_nip05_member() {
    let pk = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
    let envelope_len = format!("{{\"names\":{{\"alice\":\"{pk}\"}},\"zz\":}}").len();
    let (doc, _layers) = advisory_fitting(FRAME_CAP, envelope_len);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let input = format!("{{\"names\":{{\"alice\":\"{pk}\"}},\"zz\":{doc}}}");
            assert!(input.len() <= FRAME_CAP);
            let parsed = Nip05Document::from_json(&input).expect("nip05 member");
            assert!(parsed.names().contains_key("alice"));
        });
    }
}

#[test]
fn advisory_blossom_member() {
    let hash = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
    let head = format!("{{\"url\":\"https://x.example/b\",\"sha256\":\"{hash}\",\"size\":3");
    let envelope_len = format!("{head},\"zz\":}}]").len();
    let (doc, _layers) = advisory_fitting(FRAME_CAP, envelope_len);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        let head = head.clone();
        on_stack(stack, move || {
            let input = format!("{head},\"zz\":{doc}}}");
            assert!(input.len() + 2 <= FRAME_CAP);
            let descriptor = BlobDescriptor::from_json(&input).expect("blossom member");
            assert_eq!(descriptor.size, 3);
            let list = format!("[{input}]");
            let items = BlobDescriptor::list_from_json(&list).expect("blossom list member");
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].size, 3);
        });
    }
}

#[cfg(feature = "nip44")]
#[test]
fn advisory_rumor_member() {
    use nk_core::nips::nip59::Rumor;
    let (doc, _layers) = advisory_fitting(FRAME_CAP, UNSIGNED.len() + 6);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let input = spliced(UNSIGNED, &doc);
            assert!(input.len() <= FRAME_CAP);
            assert!(Rumor::from_json(&input).is_ok(), "rumor member");
        });
    }
}

#[test]
fn advisory_nip46_entries() {
    let request_len = "{\"id\":\"1\",\"method\":\"connect\",\"params\":[],\"zz\":}".len();
    let (doc, _layers) = advisory_fitting(FRAME_CAP, request_len);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let input =
                format!("{{\"id\":\"1\",\"method\":\"connect\",\"params\":[],\"zz\":{doc}}}");
            assert!(input.len() <= FRAME_CAP);
            let request = Request::from_json(&input).expect("request member");
            assert_eq!(request.id, "1");
            let input = format!("{{\"id\":\"1\",\"result\":\"x\",\"zz\":{doc}}}");
            let response = Response::from_json(&input).expect("response member");
            assert_eq!(response.result.as_deref(), Some("x"));
            assert!(Request::from_json(&doc).is_err(), "request whole");
            assert!(Response::from_json(&doc).is_err(), "response whole");
        });
    }
}

#[test]
fn advisory_tags_and_switch_relays_whole() {
    let (doc, _layers) = advisory_fitting(FRAME_CAP, 0);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            assert!(Tags::from_json(&doc).is_err(), "tags whole");
            assert!(
                nip46::parse_switch_relays(&doc).is_err(),
                "switch_relays whole"
            );
        });
    }
}

#[test]
fn advisory_nip47_notification_member() {
    const NIP47_CAP: usize = 1_048_576;
    let valid = "{\"notification_type\":\"payment_received\",\"notification\":{\"type\":\"incoming\",\"payment_hash\":\"h\",\"amount\":1,\"created_at\":2},\"zz\":}";
    let (doc, _layers) = advisory_fitting(NIP47_CAP, valid.len());
    for stack in [TOKIO, nip47_small_stack()] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let input = format!(
                "{{\"notification_type\":\"payment_received\",\"notification\":{{\"type\":\"incoming\",\"payment_hash\":\"h\",\"amount\":1,\"created_at\":2}},\"zz\":{doc}}}"
            );
            assert!(input.len() <= NIP47_CAP);
            match nip47::parse_notification_payload(&input) {
                Ok(Some(nip47::Notification::PaymentReceived(transaction))) => {
                    assert_eq!(transaction.payment_hash, "h");
                    assert_eq!(transaction.amount, 1);
                }
                other => panic!("notification member: wrong outcome {other:?}"),
            }
        });
    }
}

#[test]
fn advisory_nip47_metadata_member_and_whole() {
    const NIP47_CAP: usize = 1_048_576;
    let envelope_len = "{\"a\":1,\"zz\":}".len();
    let (doc, _layers) = advisory_fitting(NIP47_CAP, envelope_len);
    for stack in [TOKIO, nip47_small_stack()] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let input = format!("{{\"a\":1,\"zz\":{doc}}}");
            assert!(input.len() <= NIP47_CAP);
            assert!(Metadata::parse(&input).is_ok(), "metadata member");
            assert!(Metadata::parse(&doc).is_ok(), "metadata whole");
        });
    }
}

#[test]
fn advisory_nip98_member() {
    let (doc, _layers) = advisory_fitting(FRAME_CAP, EVENT.len() + 6);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            let event = spliced(EVENT, &doc);
            assert!(event.len() <= FRAME_CAP);
            let token = base64url(event.as_bytes());
            assert!(
                nk_core::nips::nip98::unpack_token(&token).is_ok(),
                "nip98 member"
            );
        });
    }
}

#[test]
fn advisory_zap_member() {
    use nk_core::{Keys, Kind, SecretKey, Tag, Timestamp};
    let keys = Keys::new(SecretKey::from_bytes([3; 32]).expect("scalar"));
    let unsigned = UnsignedEvent::new(
        keys.public_key(),
        Timestamp::from_secs(1_700_000_000),
        Kind::ZAP_REQUEST,
        Tags::new(),
        "zap",
    );
    let request = keys
        .sign_event(unsigned, &mut AuxRng([1; 32]))
        .expect("sign");
    let request_json = request.to_json();
    let (doc, _layers) = advisory_fitting(FRAME_CAP, request_json.len() + 6);
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        let request_json = request_json.clone();
        let keys = keys.clone();
        on_stack(stack, move || {
            let inner = spliced(&request_json, &doc);
            assert!(inner.len() <= FRAME_CAP);
            let receipt_unsigned = UnsignedEvent::new(
                keys.public_key(),
                Timestamp::from_secs(1_700_000_100),
                Kind::ZAP,
                core::iter::once(Tag::custom("description", [inner.as_str()])).collect(),
                "",
            );
            let receipt = keys
                .sign_event(receipt_unsigned, &mut AuxRng([2; 32]))
                .expect("sign");
            assert!(
                nk_core::nips::nip57::zap_request_from_receipt(&receipt).is_some(),
                "zap member"
            );
        });
    }
}

#[test]
fn advisory_documents() {
    let (doc, _layers) = advisory_at_cap();
    for stack in [SMALL, TOKIO] {
        let doc = doc.clone();
        on_stack(stack, move || {
            // The magic key is an ordinary unknown member: NIP-11 ignores it
            // and returns the default document.
            let info = RelayInformation::from_json(&doc).expect("nip11 whole");
            assert_eq!(info, RelayInformation::default(), "nip11 all fields none");
            // NIP-05 lacks `names`; Blossom lacks the required fields; the
            // rumor lacks the event shape. All are normal errors.
            assert!(Nip05Document::from_json(&doc).is_err(), "nip05 whole");
            assert!(BlobDescriptor::from_json(&doc).is_err(), "blossom whole");
            let list = format!("[{doc}]");
            assert!(
                BlobDescriptor::list_from_json(&list).is_err(),
                "blossom list"
            );
            #[cfg(feature = "nip44")]
            assert!(
                nk_core::nips::nip59::Rumor::from_json(&doc).is_err(),
                "rumor whole"
            );
        });
    }
}

#[test]
fn advisory_nip47() {
    let (doc, _) = advisory_at_cap();
    for stack in [TOKIO, nip47_small_stack()] {
        let doc = doc.clone();
        on_stack(stack, move || {
            assert_eq!(
                nip47::parse_response_payload(Method::GetBalance, &doc),
                Err(Nip47Error::Payload),
                "nip47 response whole"
            );
            // Without the raw_value feature the advisory document is inert:
            // a shallow object whose giant string is never re-parsed. It
            // carries no notification_type, which the codec reads as an
            // unknown notification — `None`, not a payload error.
            assert_eq!(
                nip47::parse_notification_payload(&doc),
                Ok(None),
                "nip47 notification whole"
            );
            // As an unknown member inside a valid payload: the result type
            // mismatch or free-form content decides, never the stack.
            let input = format!(
                "{{\"result_type\":\"get_balance\",\"result\":{{\"balance\":1,\"zz\":{doc}}}}}"
            );
            assert!(
                nip47::parse_response_payload(Method::GetBalance, &input).is_ok(),
                "nip47 member"
            );
        });
    }
}

/// Regression: parsing deep unknown members must stay linear in the input
/// size — the same best-of-nine measurement as
/// `duplicate_key_detection_scales_linearly` in core.rs.
#[test]
fn deep_parse_scales_linearly() {
    fn input(d: usize, object: bool) -> String {
        let deep = if object {
            deep_object(d)
        } else {
            deep_array(d)
        };
        spliced(EVENT, &deep)
    }

    fn best_of_nine(d: usize, object: bool) -> core::time::Duration {
        let warm = input(1_000, object);
        for _ in 0..3 {
            drop(Event::from_json(&warm));
        }
        let text = input(d, object);
        let mut best = core::time::Duration::MAX;
        for _ in 0..9 {
            let start = Instant::now();
            drop(Event::from_json(&text));
            best = best.min(start.elapsed());
        }
        best
    }

    for object in [false, true] {
        let small = best_of_nine(4_000, object);
        let large = best_of_nine(32_000, object);
        let shape = if object { "object" } else { "array" };
        eprintln!("{shape} depth 4k: {small:?}, 32k: {large:?}");
        assert!(
            large.as_secs_f64() < 24.0 * small.as_secs_f64(),
            "{shape}: 8x the depth took {large:?} vs {small:?} (quadratic would be ~64x)",
        );
    }
}
