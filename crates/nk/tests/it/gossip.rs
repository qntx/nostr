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
            let got: Vec<&str> = relays.iter().map(nk_core::RelayUrl::as_str).collect();
            let want: Vec<&str> = admitted[name].as_str().into_iter().collect();
            assert_eq!(got, want, "{input} under {name}");
        }
    }
}
