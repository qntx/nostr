//! Untrusted relay-url admission through the public gossip API.

use nk::gossip::{Gossip, GossipOptions};
use nk_core::{Event, EventBuilder, Kind, Tag, Timestamp};

const CASES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/core/untrusted-relay-url.json"
));

fn options(allow_insecure: bool, allow_private_hosts: bool) -> GossipOptions {
    let mut options = GossipOptions::default();
    options.allow_insecure = allow_insecure;
    options.allow_private_hosts = allow_private_hosts;
    options
}

fn hint_event(hint: &str) -> Event {
    let keys = crate::keys();
    keys.sign_event(
        EventBuilder::new(Kind::new(1), "post")
            .tags([Tag::custom("e", ["01".repeat(32), hint.to_owned()])])
            .build_at(keys.public_key(), Timestamp::from_secs(1_700_000_000)),
        &mut nk_core::rand_core::UnwrapErr(nk_core::SysRng),
    )
    .expect("sign")
}

#[test]
fn untrusted_relay_url_cases_through_public_gossip_api() {
    let value: serde_json::Value = serde_json::from_str(CASES).expect("cases json");
    assert_eq!(
        value.get("capability").expect("capability"),
        "core.untrusted-relay-url"
    );
    let cases = value["cases"].as_array().expect("cases array");
    for case in cases {
        let input = case["url"].as_str().expect("case url");
        let admitted = case["admitted"].as_object().expect("admitted object");
        if input
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("wss://"))
        {
            assert_eq!(
                case["private"].as_bool().expect("private flag"),
                admitted["allowBoth"].as_str().is_some()
                    && admitted["allowInsecure"].as_str().is_none(),
                "{input} private classification formula"
            );
        }
        for (name, allow_insecure, allow_private_hosts) in [
            ("default", false, false),
            ("allowInsecure", true, false),
            ("allowPrivateHosts", false, true),
            ("allowBoth", true, true),
        ] {
            let mut gossip = Gossip::new(options(allow_insecure, allow_private_hosts));
            let event = hint_event(input);
            let relays = gossip.publish_relays(&event);
            let got: Vec<&str> = relays
                .relays
                .iter()
                .map(nk_core::RelayUrl::as_str)
                .collect();
            let want: Vec<&str> = admitted[name].as_str().into_iter().collect();
            assert_eq!(got, want, "{input} under {name}");
        }
    }
}

const ROUTE_CAP_CASES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/gossip/route-cap.json"
));

fn relay_list_event(route: &serde_json::Value) -> Event {
    let pubkey = route["pubkey"].as_str().expect("route pubkey");
    let mut tags = Vec::new();
    for (marker, field) in [("write", "write"), ("read", "read")] {
        for url in route[field].as_array().expect("route urls") {
            tags.push(serde_json::json!(["r", url.as_str().expect("url"), marker]));
        }
    }
    serde_json::from_value(serde_json::json!({
        "id": "00".repeat(32),
        "pubkey": pubkey,
        "created_at": 1_700_000_000u64,
        "kind": 10002,
        "tags": tags,
        "content": "",
        "sig": "00".repeat(64),
    }))
    .expect("relay list event")
}

fn filters(value: &serde_json::Value) -> Vec<nk_core::Filter> {
    value
        .as_array()
        .expect("filters array")
        .iter()
        .cloned()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .expect("filters")
}

#[test]
fn route_cap_vectors() {
    let value: serde_json::Value = serde_json::from_str(ROUTE_CAP_CASES).expect("route-cap json");
    assert_eq!(
        value.get("capability").expect("capability"),
        "gossip.route-cap"
    );
    for case in value["cases"].as_array().expect("cases array") {
        let mut gossip = Gossip::new(GossipOptions::default());
        let set_name = case["routes"].as_str().expect("route set name");
        for route in value["routeSets"][set_name].as_array().expect("route set") {
            assert!(gossip.ingest(&relay_list_event(route)));
        }
        let input = filters(&case["filters"]);
        let got = gossip.route(&input);

        let mut want_per_relay = std::collections::BTreeMap::new();
        for (url, filters) in case["perRelay"].as_object().expect("perRelay object") {
            let url = nk_core::RelayUrl::parse(url).expect("expected relay url");
            let filters = filters
                .as_array()
                .expect("relay filters")
                .iter()
                .cloned()
                .map(serde_json::from_value)
                .collect::<Result<Vec<nk_core::Filter>, _>>()
                .expect("relay filters parse");
            want_per_relay.insert(url, filters);
        }
        assert_eq!(got.per_relay, want_per_relay, "{}", case["name"]);
        assert_eq!(
            got.remainder,
            filters(&case["remainder"]),
            "{}",
            case["name"]
        );
        let want_skipped: Vec<nk_core::RelayUrl> = case["skipped"]
            .as_array()
            .expect("skipped array")
            .iter()
            .map(|url| nk_core::RelayUrl::parse(url.as_str().expect("url")).expect("url"))
            .collect();
        assert_eq!(got.skipped, want_skipped, "{}", case["name"]);
    }
}
