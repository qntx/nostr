//! F2 regression: errors raised while decoding or parsing never echo the
//! input — not in `Display`, not in `Debug`, not in the `source()` chain.

use core::fmt::Write as _;

use nk_core::RelayUrl;
use nk_core::event::{Event, UnsignedEvent};
use nk_core::filter::Filter;
use nk_core::message::{ClientMessage, RelayMessage};
use nk_core::nips::nip19::Entity;
use nk_core::nips::nip47::Metadata;
use nk_core::nips::nip98::unpack_token;

/// Renders the error, its `Debug`, and every `source()` in the chain in
/// both formats into one string.
fn render(err: &(dyn core::error::Error + 'static)) -> String {
    let mut out = format!("{err}\n{err:?}\n");
    let mut source = err.source();
    while let Some(inner) = source {
        write!(out, "{inner}\n{inner:?}\n").expect("write to String");
        source = inner.source();
    }
    out
}

fn assert_no_leak(name: &str, err: &(dyn core::error::Error + 'static), secrets: &[&str]) {
    let rendered = render(err);
    for secret in secrets {
        assert!(
            !rendered.contains(secret),
            "{name}: error output contains input fragment {secret:?}:\n{rendered}"
        );
    }
}

const MARKER: &str = "SECRETMARKER123";

#[test]
fn errors_never_echo_input() {
    // Event JSON with a wrongly-typed secret-looking content string.
    let wrong_type = r#"["EVENT","s",{"kind":1,"content":XX}]"#.replace("XX", MARKER);
    {
        let e = RelayMessage::from_json(&wrong_type).expect_err("must fail");
        assert_no_leak("relay wrong-type", &e, &[MARKER]);
    }
    let event_json = format!(
        r#"{{"id":"{}","pubkey":"{}","created_at":1,"kind":1,"tags":[],"content":"{MARKER}","sig":"{}"}}"#,
        "00".repeat(32),
        "00".repeat(32),
        "00".repeat(64)
    );
    // Wrongly-typed id carrying the marker inside a number-less string.
    let bad_event = event_json.replace(&"00".repeat(32)[..], "x");
    {
        let e = Event::from_json(&bad_event).expect_err("must fail");
        assert_no_leak("event bad hex", &e, &[MARKER]);
    }
    {
        let e = UnsignedEvent::from_json(&bad_event).expect_err("must fail");
        assert_no_leak("unsigned bad hex", &e, &[MARKER]);
    }
    let bad_filter = format!(r#"{{"kinds":[1],"search":"{MARKER}","since":"x"}}"#);
    {
        let e = Filter::from_json(&bad_filter).expect_err("must fail");
        assert_no_leak("filter", &e, &[MARKER]);
    }
    // Unknown message type.
    {
        let e =
            ClientMessage::from_json(r#"["SECRETTYPE","SECRETMARKER123"]"#).expect_err("must fail");
        assert_no_leak("unknown client type", &e, &[MARKER, "SECRETTYPE"]);
    }
    {
        let e =
            RelayMessage::from_json(r#"["SECRETTYPE","SECRETMARKER123"]"#).expect_err("must fail");
        assert_no_leak("unknown relay type", &e, &[MARKER, "SECRETTYPE"]);
    }

    // bech32: corrupted nsec (one changed char) and truncated checksum.
    let nsec = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
    let typo = format!("{}q", &nsec[..nsec.len() - 1]);
    {
        let e = Entity::from_bech32(&typo).expect_err("must fail");
        assert_no_leak("corrupted nsec", &e, &[&nsec[5..40], &typo[5..]]);
    }
    let trunc = &nsec[..nsec.len() - 8];
    {
        let e = Entity::from_bech32(trunc).expect_err("must fail");
        assert_no_leak("truncated nsec", &e, &[&trunc[5..]]);
    }
    // Unknown prefix carrying the marker in the data part.
    {
        let e = Entity::from_bech32(&format!(
            "{MARKER}1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        ))
        .expect_err("must fail");
        assert_no_leak("unknown prefix", &e, &[MARKER]);
    }

    // Nostr URI.
    {
        let e = format!("nostr:npub1{MARKER}zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")
            .parse::<nk_core::nips::nip21::NostrUri>()
            .expect_err("must fail");
        assert_no_leak("nostr uri", &e, &[MARKER]);
    }

    // Relay URL with a marker scheme.
    {
        let e =
            RelayUrl::parse(&format!("{MARKER}lowercase://relay.example")).expect_err("must fail");
        assert_no_leak("relay url scheme", &e, &[MARKER]);
    }
    {
        let e = RelayUrl::parse(format!("wss://{MARKER} example").as_str()).expect_err("must fail");
        assert_no_leak("relay url invalid", &e, &[MARKER]);
    }

    // nip98 token: bad base64 and bad JSON carrying the marker.
    {
        let e = unpack_token(&format!("Nostr !!!{MARKER}!!!")).expect_err("must fail");
        assert_no_leak("nip98 base64", &e, &[MARKER]);
    }
    let bad_json = "bm90IGpzb24gU0VDUkVUTUFSS0VSMTIz"; // "not json SECRETMARKER123"
    {
        let e = unpack_token(&format!("Nostr {bad_json}")).expect_err("must fail");
        assert_no_leak("nip98 json", &e, &[MARKER]);
    }

    // NWC metadata: trailing text after an object carrying the marker.
    {
        let e = Metadata::parse(&format!(r#"{{"a":"{MARKER}"}} trailing"#)).expect_err("must fail");
        assert_no_leak("nwc metadata", &e, &[MARKER]);
    }
}
