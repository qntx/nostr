//! Shared implementation-limit vector.

use nk_core::limits::MAX_PEER_MESSAGE_CHARS;

const LIMITS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/core/shared-limits.json"
));

#[test]
fn shared_limits_match_the_rust_constants() {
    let value: serde_json::Value = serde_json::from_str(LIMITS).expect("limits json");
    assert_eq!(value["capability"], "core.shared-limits");
    let limits = value["limits"].as_object().expect("limits object");
    let base_cases = vec![
        (
            "authSignaturesPerConnection",
            u64::from(nk::relay::AUTH_SIGNATURE_BUDGET),
        ),
        (
            "stableConnectionMs",
            u64::try_from(nk::relay::STABLE_CONNECTION.as_millis()).expect("small duration"),
        ),
        ("syncMaxNeedPerRelay", nk::client::MAX_SYNC_DOWNLOAD as u64),
        (
            "relayHintsPerSource",
            nk::gossip::MAX_HINTS_PER_EVENT as u64,
        ),
        (
            "maxRoutedRelaysPerOperation",
            nk::gossip::MAX_ROUTED_RELAYS_PER_OPERATION as u64,
        ),
        ("maxFetchEvents", nk::relay::DEFAULT_MAX_FETCH_EVENTS as u64),
        (
            "maxPendingDeletions",
            nk::store::MAX_PENDING_DELETIONS as u64,
        ),
        ("maxTombstones", nk::store::MAX_TOMBSTONES as u64),
        ("maxFilterPlans", nk::store::MAX_FILTER_PLANS as u64),
        ("maxPeerMessageChars", MAX_PEER_MESSAGE_CHARS as u64),
        ("negentropyFrameSizeLimit", nk::relay::FRAME_SIZE_LIMIT),
    ];
    #[cfg(feature = "http")]
    let cases = {
        let mut cases = base_cases;
        cases.extend([
            ("maxJsonDocumentBytes", nk::http::MAX_DOCUMENT_SIZE as u64),
            ("maxBlobBytes", nk::http::MAX_BLOB_SIZE as u64),
        ]);
        cases
    };
    #[cfg(not(feature = "http"))]
    let cases = base_cases;
    for (name, want) in cases {
        assert_eq!(
            limits.get(name).and_then(serde_json::Value::as_u64),
            Some(want),
            "{name}"
        );
    }
    assert_eq!(limits.len(), 13);
}
