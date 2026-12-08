#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests and benches may parse fixture JSON freely"
)]
#![allow(
    clippy::tests_outside_test_module,
    unused_crate_dependencies,
    reason = "an integration-test binary is a test module by construction"
)]
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::redundant_clone,
    clippy::shadow_unrelated,
    clippy::missing_assert_message,
    clippy::excessive_nesting,
    clippy::items_after_statements,
    clippy::too_many_lines,
    clippy::semicolon_if_nothing_returned,
    clippy::ignored_unit_patterns,
    clippy::uninlined_format_args,
    clippy::clone_on_ref_ptr,
    clippy::let_underscore_must_use,
    clippy::significant_drop_tightening,
    clippy::option_if_let_else,
    clippy::str_to_string,
    clippy::map_unwrap_or,
    clippy::cognitive_complexity,
    clippy::needless_pass_by_value,
    reason = "test assertions panic and index fixtures directly"
)]

//! Conformance suite ported from `testing/conformance.ts`, run against every
//! backend (`MemoryStore`; `SqliteStore` in-memory and temp-file under the
//! `sqlite` feature). The outbox-bound cases are TS-only and not ported;
//! "clear wipes events and bounds" is ported without the bound assertions.

mod common;
#[cfg(feature = "sqlite")]
mod differential;

use nk_core::{
    Coordinate, Event, EventId, Filter, Kind, PublicKey, SecretKey, SingleLetterTag, Tag, Timestamp,
};
#[cfg(feature = "sqlite")]
use nk_store::SqliteStore;
use nk_store::{Error, EventStore, MemoryStore, PutOutcome};

use common::{addressable, alice, bob, note, replaceable, sign};
use nk_core::{DeletionTarget, EventBuilder, Keys};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

fn kind_filter(kind: u16) -> Filter {
    Filter::new().kinds([Kind::new(kind)]).expect("filter")
}

fn authors_filter(keys: &Keys, kind: u16) -> Filter {
    Filter::new()
        .kinds([Kind::new(kind)])
        .expect("filter")
        .authors([keys.public_key()])
        .expect("filter")
}

fn tag_filter(letter: char, values: Vec<String>) -> Filter {
    Filter::new()
        .tag(
            SingleLetterTag::new(letter).unwrap_or_else(|| panic!("letter")),
            values,
        )
        .expect("filter")
}

fn ids(events: &[Event]) -> Vec<EventId> {
    events.iter().map(Event::id).collect()
}

fn assert_filter_too_complex<T>(result: &nk_store::Result<T>, label: &str) {
    match result {
        Err(Error::FilterTooComplex { plans, max }) => {
            assert_eq!(*plans, 2048, "{label} plan count");
            assert_eq!(*max, 1024, "{label} plan maximum");
        }
        _ => panic!("{label}: expected FilterTooComplex"),
    }
}

fn deletion(keys: &Keys, targets: Vec<DeletionTarget>, created_at: u64) -> Event {
    sign(keys, EventBuilder::deletion(targets, ""), created_at)
}

/// Runs every ported conformance case against `store`.
fn conformance(store: &impl EventStore, clock: &Arc<AtomicU64>) {
    // "put accepted then duplicate"
    let e = note(&alice(), "hello", 1, vec![]);
    assert_eq!(store.put(&e).ok(), Some(PutOutcome::Accepted), "first put");
    assert_eq!(
        store.put(&e).ok(),
        Some(PutOutcome::Duplicate),
        "second put"
    );
    assert_eq!(
        store.get(&e.id()).ok(),
        Some(Some(e.clone())),
        "get after put"
    );
    assert_eq!(
        store
            .put_many(&[
                note(&alice(), "a", 2, vec![]),
                note(&alice(), "b", 3, vec![])
            ])
            .ok(),
        Some(vec![PutOutcome::Accepted, PutOutcome::Accepted]),
        "put_many results",
    );
    store.clear().unwrap_or_else(|e| panic!("clear: {e}"));

    // "ephemeral event returns ephemeral and is not stored"
    let e = replaceable(&alice(), 20001, "ephemeral", 1);
    assert_eq!(store.put(&e).ok(), Some(PutOutcome::Ephemeral));
    assert_eq!(store.get(&e.id()).ok(), Some(None));
    assert_eq!(store.query(&[kind_filter(20001)]).ok(), Some(vec![]));
    assert_eq!(store.count(&[kind_filter(20001)]).ok(), Some(0));

    // "replaceable event keeps newest and rejects stale"
    let older = replaceable(&alice(), 0, "old", 1);
    let newer = replaceable(&alice(), 0, "new", 2);
    assert_eq!(store.put(&older).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.put(&newer).ok(), Some(PutOutcome::Replaced));
    assert_eq!(store.put(&older).ok(), Some(PutOutcome::Rejected));
    assert_eq!(store.get(&older.id()).ok(), Some(None));
    assert_eq!(
        ids(&store
            .query(&[authors_filter(&alice(), 0)])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![newer.id()],
    );
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "addressable event replaces by address"
    let v1 = addressable(&alice(), 30001, "x", "v1", 1);
    let v2 = addressable(&alice(), 30001, "x", "v2", 2);
    let other = addressable(&alice(), 30001, "y", "other", 3);
    assert_eq!(store.put(&v1).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.put(&v2).ok(), Some(PutOutcome::Replaced));
    assert_eq!(store.put(&v1).ok(), Some(PutOutcome::Rejected));
    assert_eq!(store.put(&other).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.get(&v1.id()).ok(), Some(None));
    let mut got = ids(&store
        .query(&[authors_filter(&alice(), 30001)])
        .unwrap_or_else(|e| panic!("{e}")));
    got.sort();
    let mut want = vec![other.id(), v2.id()];
    want.sort();
    assert_eq!(got, want);
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "deletion removes same-author e-tag targets only"
    let mine = note(&alice(), "mine", 1, vec![]);
    let theirs = note(&bob(), "theirs", 1, vec![]);
    store
        .put_many(&[mine.clone(), theirs.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    let del_foreign = deletion(
        &alice(),
        vec![DeletionTarget::Event {
            id: theirs.id(),
            kind: None,
        }],
        2,
    );
    assert_eq!(store.put(&del_foreign).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.get(&theirs.id()).ok(), Some(Some(theirs.clone())));
    let del_mine = deletion(
        &alice(),
        vec![DeletionTarget::Event {
            id: mine.id(),
            kind: None,
        }],
        3,
    );
    assert_eq!(store.put(&del_mine).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.get(&mine.id()).ok(), Some(None));
    assert_eq!(
        store
            .query(&[Filter::new().ids([mine.id()]).expect("filter")])
            .unwrap_or_else(|e| panic!("{e}")),
        vec![]
    );
    assert_eq!(store.put(&mine).ok(), Some(PutOutcome::Duplicate));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "pending e-tag deletions are keyed by deleter"
    for reverse in [false, true] {
        let target = note(&alice(), "pending scoped target", 1, vec![]);
        let alice_del = deletion(
            &alice(),
            vec![DeletionTarget::Event {
                id: target.id(),
                kind: None,
            }],
            2,
        );
        let mallory_del = deletion(
            &bob(),
            vec![DeletionTarget::Event {
                id: target.id(),
                kind: None,
            }],
            3,
        );
        let ordered = if reverse {
            [mallory_del, alice_del]
        } else {
            [alice_del, mallory_del]
        };
        for deletion in &ordered {
            assert_eq!(store.put(deletion).ok(), Some(PutOutcome::Deleted));
        }
        assert_eq!(
            store.put(&target).ok(),
            Some(PutOutcome::Duplicate),
            "covered by Alice's pending deletion reverse={reverse}",
        );
        assert_eq!(store.get(&target.id()).ok(), Some(None));
        assert_eq!(
            store
                .query(&[Filter::new().ids([target.id()]).expect("filter")])
                .ok(),
            Some(vec![]),
        );
        store.clear().unwrap_or_else(|e| panic!("{e}"));
    }
    let free = note(&alice(), "mallory cannot cover", 4, vec![]);
    let mallory_only = deletion(
        &bob(),
        vec![DeletionTarget::Event {
            id: free.id(),
            kind: None,
        }],
        5,
    );
    assert_eq!(store.put(&mallory_only).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.put(&free).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.get(&free.id()).ok(), Some(Some(free.clone())));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "foreign a-tag deletions do not tombstone coordinates"
    let target = addressable(&alice(), 30001, "foreign-coordinate", "target", 1);
    let coord: Coordinate = format!("30001:{}:foreign-coordinate", alice().public_key().to_hex())
        .parse()
        .unwrap_or_else(|_| panic!("coordinate"));
    let foreign = deletion(&bob(), vec![DeletionTarget::Address(coord.clone())], 2);
    assert_eq!(store.put(&foreign).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.put(&target).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.get(&target.id()).ok(), Some(Some(target.clone())));
    let own = deletion(&alice(), vec![DeletionTarget::Address(coord)], 3);
    assert_eq!(store.put(&own).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.get(&target.id()).ok(), Some(None));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "deletion removes addressable via a tag and tombstones re-put"
    let target = addressable(&alice(), 30001, "z", "target", 1);
    store.put(&target).unwrap_or_else(|e| panic!("{e}"));
    let coord = format!("30001:{}:z", alice().public_key().to_hex());
    let del = deletion(
        &alice(),
        vec![DeletionTarget::Address(
            coord.parse().unwrap_or_else(|_| panic!("coordinate")),
        )],
        2,
    );
    assert_eq!(store.put(&del).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.get(&target.id()).ok(), Some(None));
    let still_covered = addressable(&alice(), 30001, "z", "covered", 1);
    assert_eq!(
        store.put(&still_covered).ok(),
        Some(PutOutcome::Duplicate),
        "tombstoned address rejects re-put",
    );
    assert_eq!(
        store
            .query(&[authors_filter(&alice(), 30001)])
            .unwrap_or_else(|e| panic!("{e}")),
        vec![]
    );
    let after = addressable(&alice(), 30001, "z", "after", 3);
    assert_eq!(store.put(&after).ok(), Some(PutOutcome::Accepted));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "firstSeenAt records the insert time and a duplicate keeps it"
    let e = note(&alice(), "hello", 1, vec![]);
    assert_eq!(store.first_seen_at(&e.id()).ok(), Some(None), "unknown id");
    let before = Timestamp::now();
    assert_eq!(store.put(&e).ok(), Some(PutOutcome::Accepted));
    let after = Timestamp::now();
    let seen = store
        .first_seen_at(&e.id())
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("first_seen_at: stored event has none"));
    assert!(
        seen >= before && seen <= after,
        "first_seen_at {seen} outside [{before}, {after}]",
    );
    assert_eq!(store.put(&e).ok(), Some(PutOutcome::Duplicate));
    assert_eq!(store.first_seen_at(&e.id()).ok(), Some(Some(seen)));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "firstSeenAt drops with the event on replace, deletion, remove and clear"
    let older = replaceable(&alice(), 0, "old", 1);
    let newer = replaceable(&alice(), 0, "new", 2);
    store.put(&older).unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(store.first_seen_at(&older.id()).ok(), Some(None));
    assert_eq!(store.put(&newer).ok(), Some(PutOutcome::Replaced));
    assert_eq!(store.first_seen_at(&older.id()).ok(), Some(None));
    assert_ne!(store.first_seen_at(&newer.id()).ok(), Some(None));
    let target = note(&bob(), "target", 1, vec![]);
    store.put(&target).unwrap_or_else(|e| panic!("{e}"));
    let del = deletion(
        &bob(),
        vec![DeletionTarget::Event {
            id: target.id(),
            kind: None,
        }],
        3,
    );
    assert_eq!(store.put(&del).ok(), Some(PutOutcome::Deleted));
    assert_eq!(store.first_seen_at(&target.id()).ok(), Some(None));
    assert_ne!(store.first_seen_at(&del.id()).ok(), Some(None));
    let kept = note(&alice(), "kept", 5, vec![]);
    store.put(&kept).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.remove(&[kept.id()]).ok(), Some(1));
    assert_eq!(store.first_seen_at(&kept.id()).ok(), Some(None));
    store.clear().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.first_seen_at(&newer.id()).ok(), Some(None));
    assert_eq!(store.first_seen_at(&del.id()).ok(), Some(None));

    // "query orders newest first and applies limit"
    let a = note(&alice(), "a", 1, vec![]);
    let b = note(&alice(), "b", 3, vec![]);
    let c = note(&alice(), "c", 2, vec![]);
    store
        .put_many(&[a.clone(), b.clone(), c.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        ids(&store
            .query(&[authors_filter(&alice(), 1)])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![b.id(), c.id(), a.id()],
    );
    let limited = authors_filter(&alice(), 1).limit(2);
    assert_eq!(
        ids(&store
            .query(std::slice::from_ref(&limited))
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![b.id(), c.id()],
    );
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "query filters by kinds, authors, #e, #p, since, until"
    let target = note(&bob(), "target", 1, vec![]);
    let tagged = note(
        &alice(),
        "tagged",
        2,
        vec![
            Tag::event(target.id(), None, None, None),
            Tag::public_key(bob().public_key(), None, None),
        ],
    );
    let plain = note(&alice(), "plain", 3, vec![]);
    store
        .put_many(&[target.clone(), tagged.clone(), plain.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        store.query(&[kind_filter(1)]).map(|v| v.len()).ok(),
        Some(3)
    );
    assert_eq!(
        ids(&store
            .query(&[Filter::new().authors([bob().public_key()]).expect("filter")])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![target.id()],
    );
    assert_eq!(
        ids(&store
            .query(&[tag_filter('e', vec![target.id().to_hex()])])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![tagged.id()],
    );
    assert_eq!(
        ids(&store
            .query(&[tag_filter('p', vec![bob().public_key().to_hex()])])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![tagged.id()],
    );
    assert_eq!(
        ids(&store
            .query(&[kind_filter(1).since(Timestamp::from_secs(2))])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![plain.id(), tagged.id()],
    );
    assert_eq!(
        ids(&store
            .query(&[kind_filter(1).until(Timestamp::from_secs(2))])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![tagged.id(), target.id()],
    );
    let mut got = ids(&store
        .query(&[Filter::new()
            .ids([target.id(), tagged.id()])
            .expect("filter")])
        .unwrap_or_else(|e| panic!("{e}")));
    got.sort();
    let mut want = vec![tagged.id(), target.id()];
    want.sort();
    assert_eq!(got, want);
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "#e/#p tag values compare verbatim, lowercasing only the filter side"
    let target = note(&bob(), "target", 1, vec![]);
    let upper = note(
        &alice(),
        "upper",
        2,
        vec![
            Tag::custom("e", [target.id().to_hex().to_uppercase()]),
            Tag::custom("p", [bob().public_key().to_hex().to_uppercase()]),
        ],
    );
    let lower = note(
        &alice(),
        "lower",
        3,
        vec![
            Tag::event(target.id(), None, None, None),
            Tag::public_key(bob().public_key(), None, None),
        ],
    );
    store
        .put_many(&[target.clone(), upper, lower.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        ids(&store
            .query(&[tag_filter('e', vec![target.id().to_hex()])])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![lower.id()],
    );
    assert_eq!(
        ids(&store
            .query(&[tag_filter('e', vec![target.id().to_hex().to_uppercase()])])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![lower.id()],
    );
    assert_eq!(
        ids(&store
            .query(&[tag_filter(
                'p',
                vec![bob().public_key().to_hex().to_uppercase()]
            )])
            .unwrap_or_else(|e| panic!("{e}"))),
        vec![lower.id()],
    );
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "multi-letter # keys are ignored" — Filter deserialization drops
    // multi-letter keys, so an untagged filter matches everything.
    let tagged = note(
        &alice(),
        "tagged",
        1,
        vec![Tag::custom("client", ["test-app"])],
    );
    let plain = note(&bob(), "plain", 2, vec![]);
    store
        .put_many(&[tagged.clone(), plain.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.count(&[Filter::new()]).ok(), Some(2));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "count matches query cardinality across overlapping filters"
    let a = note(&alice(), "a", 1, vec![]);
    let b = note(&bob(), "b", 2, vec![]);
    store
        .put_many(&[a.clone(), b])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.count(&[kind_filter(1)]).ok(), Some(2));
    assert_eq!(
        store
            .count(&[
                Filter::new()
                    .authors([alice().public_key()])
                    .expect("filter"),
                Filter::new().authors([bob().public_key()]).expect("filter"),
                Filter::new().ids([a.id()]).expect("filter"),
            ])
            .ok(),
        Some(2),
    );
    assert_eq!(store.count(&[kind_filter(2)]).ok(), Some(0));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "negentropyItems sorted by created_at then id and respects limit"
    let a = note(&alice(), "a", 2, vec![]);
    let b = note(&alice(), "b", 1, vec![]);
    let c = note(&bob(), "c", 3, vec![]);
    store
        .put_many(&[a.clone(), b.clone(), c.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    let items = store
        .negentropy_items(&kind_filter(1))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        items.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![b.id(), a.id(), c.id()],
        "created_at asc ordering",
    );
    let limited = store
        .negentropy_items(&kind_filter(1).limit(2))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        limited.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![a.id(), c.id()],
        "limit keeps newest two, presented ascending",
    );
    assert_eq!(store.negentropy_items(&kind_filter(2)).ok(), Some(vec![]));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "empty time windows and zero limits match nothing"
    let at0 = note(&alice(), "zero", 0, vec![]);
    let at1 = note(&alice(), "one", 1, vec![]);
    let at2 = note(&alice(), "two", 2, vec![]);
    store
        .put_many(&[at0.clone(), at1.clone(), at2.clone()])
        .unwrap_or_else(|e| panic!("{e}"));
    for (label, filter, want) in [
        (
            "inverted window",
            Filter::new()
                .since(Timestamp::from_secs(2))
                .until(Timestamp::from_secs(1)),
            vec![],
        ),
        (
            "single-second window",
            Filter::new()
                .since(Timestamp::from_secs(1))
                .until(Timestamp::from_secs(1)),
            vec![at1.id()],
        ),
        (
            "until zero",
            Filter::new().until(Timestamp::from_secs(0)),
            vec![at0.id()],
        ),
        ("zero limit", Filter::new().limit(0), vec![]),
    ] {
        assert_eq!(
            ids(&store
                .query(std::slice::from_ref(&filter))
                .unwrap_or_else(|e| panic!("{e}"))),
            want,
            "{label} query",
        );
        assert_eq!(
            store
                .count(std::slice::from_ref(&filter))
                .unwrap_or_else(|e| panic!("{e}")),
            want.len(),
            "{label} count",
        );
        assert_eq!(
            store
                .negentropy_items(&filter)
                .unwrap_or_else(|e| panic!("{e}"))
                .iter()
                .map(|item| item.id)
                .collect::<Vec<_>>(),
            want,
            "{label} negentropy",
        );
    }
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "negentropy limit keeps the newest rows across chunked author plans"
    let authors: Vec<String> = (0..600u64).map(|i| format!("{:064x}", i + 1)).collect();
    let author_events: Vec<Event> = authors
        .iter()
        .enumerate()
        .map(|(i, pubkey)| {
            Event::from_json(&format!(
                concat!(
                    "{{\"id\":\"{id:064x}\",\"pubkey\":\"{pubkey}\",",
                    "\"created_at\":{created_at},\"kind\":1,\"tags\":[],",
                    "\"content\":\"author {i}\",\"sig\":\"{sig:0128x}\"}}"
                ),
                id = i as u64 + 0x1000,
                pubkey = pubkey,
                created_at = i as u64 + 1,
                i = i,
                sig = i as u64 + 1,
            ))
            .unwrap_or_else(|e| panic!("{e}"))
        })
        .collect();
    store
        .put_many(&author_events)
        .unwrap_or_else(|e| panic!("{e}"));
    let chunked = Filter::new()
        .authors(
            authors
                .iter()
                .map(|h| PublicKey::from_hex(h).unwrap_or_else(|e| panic!("{e}"))),
        )
        .expect("filter")
        .limit(5);
    let queried = ids(&store
        .query(std::slice::from_ref(&chunked))
        .unwrap_or_else(|e| panic!("{e}")));
    assert_eq!(
        queried,
        author_events[595..]
            .iter()
            .rev()
            .map(Event::id)
            .collect::<Vec<_>>(),
        "query keeps the newest five",
    );
    let mut ascending = queried.clone();
    ascending.reverse();
    assert_eq!(
        store
            .negentropy_items(&chunked)
            .unwrap_or_else(|e| panic!("{e}"))
            .iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        ascending,
        "negentropy keeps the same newest five ascending",
    );
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "filters compiling to too many statements are refused"
    let hexes: Vec<String> = (0..501u64).map(|i| format!("{i:064x}")).collect();
    let byte32 = |i: u64| {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&i.to_be_bytes());
        bytes
    };
    let mut complex = Filter::new()
        .ids((0..501u64).map(|i| EventId::from_bytes(byte32(i))))
        .expect("ids")
        .authors((0..501u64).map(|i| PublicKey::from_bytes(byte32(i))))
        .expect("authors")
        .kinds((0..501u16).map(Kind::new))
        .expect("kinds");
    for letter in ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'] {
        complex = complex
            .tag(
                SingleLetterTag::new(letter).unwrap_or_else(|| panic!("letter")),
                hexes.clone(),
            )
            .expect("tag");
    }
    assert_filter_too_complex(&store.query(std::slice::from_ref(&complex)), "query");
    assert_filter_too_complex(&store.count(std::slice::from_ref(&complex)), "count");
    assert_filter_too_complex(&store.negentropy_items(&complex), "negentropy");

    // NIP-40 expiration cases
    let expiry = |value: &str| Tag::custom("expiration", [value]);
    let expired = note(&alice(), "expired", 1, vec![expiry("1")]);
    assert_eq!(store.put(&expired).ok(), Some(PutOutcome::Expired));
    assert_eq!(store.get(&expired.id()).ok(), Some(None));

    clock.store(50, Ordering::Relaxed);
    let live = note(&alice(), "live", 2, vec![expiry("100")]);
    assert_eq!(store.put(&live).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.get(&live.id()).ok(), Some(Some(live.clone())));
    clock.store(100, Ordering::Relaxed);
    assert_eq!(store.get(&live.id()).ok(), Some(None));
    assert_eq!(store.first_seen_at(&live.id()).ok(), Some(None));
    assert_eq!(
        store
            .query(&[Filter::new().ids([live.id()]).expect("filter")])
            .ok(),
        Some(vec![])
    );
    assert_eq!(store.count(&[Filter::new()]).ok(), Some(0));
    assert_eq!(store.negentropy_items(&Filter::new()).ok(), Some(vec![]));

    store.clear().unwrap();
    clock.store(1, Ordering::Relaxed);
    let older_live = note(&alice(), "older live", 1, vec![]);
    let newer_expiring = note(&alice(), "newer expiring", 3, vec![expiry("3")]);
    store
        .put_many(&[older_live.clone(), newer_expiring.clone()])
        .unwrap();
    // Advancing the clock without an intervening write must not let the
    // expired newest row consume the per-filter limit.
    clock.store(3, Ordering::Relaxed);
    let limited = authors_filter(&alice(), 1).limit(1);
    assert_eq!(
        ids(&store.query(std::slice::from_ref(&limited)).unwrap()),
        vec![older_live.id()],
        "query limit counts only live events",
    );
    assert_eq!(store.count(std::slice::from_ref(&limited)).ok(), Some(1));
    assert_eq!(
        store
            .negentropy_items(&limited)
            .unwrap()
            .iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec![older_live.id()],
    );
    store.clear().unwrap();

    let target = note(&alice(), "target", 1, vec![]);
    let expired_delete = sign(
        &alice(),
        EventBuilder::new(Kind::new(5), "")
            .tags(vec![Tag::event(target.id(), None, None, None), expiry("1")]),
        2,
    );
    assert_eq!(store.put(&expired_delete).ok(), Some(PutOutcome::Expired));
    assert_eq!(store.put(&target).ok(), Some(PutOutcome::Accepted));
    store.clear().unwrap();

    clock.store(10, Ordering::Relaxed);
    let older = replaceable(&alice(), 0, "old", 1);
    assert_eq!(store.put(&older).ok(), Some(PutOutcome::Accepted));
    let newer_expired = sign(
        &alice(),
        EventBuilder::new(Kind::new(0), "new").tags(vec![expiry("5")]),
        2,
    );
    assert_eq!(store.put(&newer_expired).ok(), Some(PutOutcome::Expired));
    assert_eq!(store.get(&older.id()).ok(), Some(Some(older.clone())));
    store.clear().unwrap();

    for bad in ["1e9", "-5", "", "9007199254740992"] {
        let event = note(&alice(), "malformed", 1, vec![expiry(bad)]);
        assert_eq!(store.put(&event).ok(), Some(PutOutcome::Accepted));
        store.clear().unwrap();
    }
    clock.store(Timestamp::now().as_secs(), Ordering::Relaxed);

    // "remove deletes by id and tombstones"
    let a = note(&alice(), "a", 1, vec![]);
    store.put(&a).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.remove(&[a.id()]).ok(), Some(1));
    assert_eq!(store.get(&a.id()).ok(), Some(None));
    assert_eq!(store.remove(&[a.id()]).ok(), Some(0));
    assert_eq!(store.put(&a).ok(), Some(PutOutcome::Duplicate));
    store.clear().unwrap_or_else(|e| panic!("{e}"));

    // "clear wipes events"
    let a = note(&alice(), "a", 1, vec![]);
    store.put(&a).unwrap_or_else(|e| panic!("{e}"));
    store.clear().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.get(&a.id()).ok(), Some(None));
    assert_eq!(store.query(&[kind_filter(1)]).ok(), Some(vec![]));
    assert_eq!(store.put(&a).ok(), Some(PutOutcome::Accepted));
}

fn test_clock() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(Timestamp::now().as_secs()))
}

fn clocked_memory(clock: &Arc<AtomicU64>) -> MemoryStore {
    let clock = Arc::clone(clock);
    MemoryStore::new().with_clock(move || Timestamp::from_secs(clock.load(Ordering::Relaxed)))
}

#[cfg(feature = "sqlite")]
fn clocked_sqlite(store: SqliteStore, clock: &Arc<AtomicU64>) -> SqliteStore {
    let clock = Arc::clone(clock);
    store.with_clock(move || Timestamp::from_secs(clock.load(Ordering::Relaxed)))
}

#[test]
fn memory_conformance() {
    let clock = test_clock();
    conformance(&clocked_memory(&clock), &clock);
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_memory_conformance() {
    let clock = test_clock();
    let store = clocked_sqlite(
        SqliteStore::open_in_memory().unwrap_or_else(|e| panic!("{e}")),
        &clock,
    );
    conformance(&store, &clock);
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_file_conformance() {
    let dir = std::env::temp_dir().join(format!(
        "nk-store-conformance-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    ));
    let path = dir.to_string_lossy().to_string();
    {
        let clock = test_clock();
        let store = clocked_sqlite(
            SqliteStore::open(&path).unwrap_or_else(|e| panic!("{e}")),
            &clock,
        );
        conformance(&store, &clock);
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}-wal"));
    let _ = std::fs::remove_file(format!("{path}-shm"));
}

/// A failing batch inside `put_many` rolls back the whole transaction.
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_put_many_rolls_back() {
    use nk_core::Event;
    let store = SqliteStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    let good = note(&alice(), "good", 1, vec![]);
    // A second event with the same id as an already-stored row makes the
    // INSERT raise inside the transaction; the batch must leave nothing.
    let stored = note(&alice(), "stored", 2, vec![]);
    store.put(&stored).unwrap_or_else(|e| panic!("{e}"));
    let clashing = Event::from_json(&stored.to_json()).unwrap_or_else(|e| panic!("{e}"));
    let results = store.put_many(&[good.clone(), clashing]);
    // The batch either fails entirely (transaction rollback) — or, if the
    // driver tolerated it, the duplicate would have been reported. A failure
    // must leave `good` unstored.
    if results.is_err() {
        assert_eq!(
            store.get(&good.id()).ok(),
            Some(None),
            "rolled back batch left rows"
        );
    }
}

/// Policy: a pending e-tag tombstone covers only same-pubkey arrivals.
#[test]
fn pending_deletion_is_pubkey_scoped() {
    let store = MemoryStore::new();
    let missing = note(&alice(), "missing", 1, vec![]);
    let del = deletion(
        &alice(),
        vec![DeletionTarget::Event {
            id: missing.id(),
            kind: None,
        }],
        2,
    );
    assert_eq!(store.put(&del).ok(), Some(PutOutcome::Deleted));
    // The target arrives after the deletion: same pubkey → covered.
    assert_eq!(store.put(&missing).ok(), Some(PutOutcome::Duplicate));
    assert_eq!(store.get(&missing.id()).ok(), Some(None));
}

/// Policy: deleting a deletion is a no-op — the targeted kind-5 stays.
#[test]
fn a_tag_empty_identifier_tombstones() {
    let store = MemoryStore::new();
    let target = addressable(&alice(), 10002, "", "profile meta", 1);
    assert_eq!(
        store.put(&target).unwrap_or_else(|e| panic!("{e:?}")),
        PutOutcome::Accepted
    );
    // `a` tag "10002:<pk>:" — parseEventAddress accepts an empty identifier.
    let coord: Coordinate = format!("10002:{}:", target.pubkey().to_hex())
        .parse()
        .unwrap_or_else(|e| panic!("{e:?}"));
    let del = deletion(&alice(), vec![DeletionTarget::Address(coord)], 2);
    assert_eq!(
        store.put(&del).unwrap_or_else(|e| panic!("{e:?}")),
        PutOutcome::Deleted
    );
    assert!(
        store
            .get(&target.id())
            .unwrap_or_else(|e| panic!("{e:?}"))
            .is_none()
    );
}

#[test]
fn deleting_a_deletion_is_a_noop() {
    let store = MemoryStore::new();
    let target = note(&alice(), "mine", 1, vec![]);
    store.put(&target).unwrap_or_else(|e| panic!("{e}"));
    let first = deletion(
        &alice(),
        vec![DeletionTarget::Event {
            id: target.id(),
            kind: None,
        }],
        2,
    );
    assert_eq!(store.put(&first).ok(), Some(PutOutcome::Deleted));
    let second = deletion(
        &alice(),
        vec![DeletionTarget::Event {
            id: first.id(),
            kind: None,
        }],
        3,
    );
    assert_eq!(store.put(&second).ok(), Some(PutOutcome::Deleted));
    // The first deletion is still stored (deleting a deletion is a no-op).
    assert_eq!(store.get(&first.id()).ok(), Some(Some(first.clone())));
    // And the second deletion is stored too.
    assert_eq!(store.get(&second.id()).ok(), Some(Some(second.clone())));
}

/// Policy: equal `created_at` on a replaceable resolves by smaller id.
#[test]
fn replaceable_tie_breaks_by_id() {
    let store = MemoryStore::new();
    let mut low = replaceable(&alice(), 0, "low", 1);
    let mut high = replaceable(&alice(), 0, "high", 1);
    if low.id() > high.id() {
        std::mem::swap(&mut low, &mut high);
    }
    // Insert the larger id first; the smaller id supersedes at the same
    // created_at.
    assert_eq!(store.put(&high).ok(), Some(PutOutcome::Accepted));
    assert_eq!(store.put(&low).ok(), Some(PutOutcome::Replaced));
    assert_eq!(store.get(&low.id()).ok(), Some(Some(low.clone())));
}

/// The result set `packages/nostr/scripts/parity/sqlite.ts collect`
/// produces: query/count/negentropy results plus each fixture id's
/// `first_seen_at` (`null` when the event is not stored — `firstSeen`
/// values use the same injected fixed clock, so each writing side records
/// a fully comparable `*-results.json`).
#[cfg(feature = "sqlite")]
fn collect_interop(
    store: &SqliteStore,
    alice_pk: &str,
    target_id: &str,
    fixture_ids: &[EventId],
) -> serde_json::Value {
    let alice_filter = |k: u16| {
        Filter::new()
            .kinds([Kind::new(k)])
            .expect("filter")
            .authors([PublicKey::from_hex(alice_pk).unwrap_or_else(|e| panic!("{e}"))])
            .expect("filter")
    };
    serde_json::json!({
        "queries": {
            "all kind 1": ids(&store.query(&[kind_filter(1)]).unwrap_or_else(|e| panic!("{e}"))).iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "alice kind 1": ids(&store.query(&[alice_filter(1)]).unwrap_or_else(|e| panic!("{e}"))).iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "e-tag": ids(&store.query(&[tag_filter('e', vec![target_id.to_owned()])]).unwrap_or_else(|e| panic!("{e}"))).iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "since": ids(&store.query(&[kind_filter(1).since(Timestamp::from_secs(3))]).unwrap_or_else(|e| panic!("{e}"))).iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "limit": ids(&store.query(&[kind_filter(1).limit(1)]).unwrap_or_else(|e| panic!("{e}"))).iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
        },
        "counts": {
            "all kind 1": store.count(&[kind_filter(1)]).unwrap_or_else(|e| panic!("{e}")),
            "alice kind 1": store.count(&[alice_filter(1)]).unwrap_or_else(|e| panic!("{e}")),
            "e-tag": store.count(&[tag_filter('e', vec![target_id.to_owned()])]).unwrap_or_else(|e| panic!("{e}")),
            "since": store.count(&[kind_filter(1).since(Timestamp::from_secs(3))]).unwrap_or_else(|e| panic!("{e}")),
            "limit": store.count(&[kind_filter(1).limit(1)]).unwrap_or_else(|e| panic!("{e}")),
        },
        "negentropy": store
            .negentropy_items(&kind_filter(1))
            .unwrap_or_else(|e| panic!("{e}"))
            .iter()
            .map(|i| serde_json::json!({"id": i.id.to_hex(), "created_at": i.created_at.as_secs()}))
            .collect::<Vec<_>>(),
        "firstSeen": fixture_ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "id": id.to_hex(),
                    "at": store
                        .first_seen_at(id)
                        .unwrap_or_else(|e| panic!("{e}"))
                        .map(Timestamp::as_secs),
                })
            })
            .collect::<Vec<_>>(),
    })
}

#[cfg(feature = "sqlite")]
fn expected_interop_checks() -> serde_json::Value {
    serde_json::json!({
        "xPut": "duplicate",
        "yPut": "accepted",
        "expiredAfterAdvance": {
            "queryRows": 0,
            "count": 0,
            "get": null,
            "firstSeen": null,
        },
        "triggerPut": "duplicate",
        "physicalExpiringRows": 0,
    })
}

#[cfg(feature = "sqlite")]
fn interop_baseline(value: &serde_json::Value) -> serde_json::Value {
    let mut baseline = value.clone();
    if let Some(object) = baseline.as_object_mut() {
        object.remove("checks");
    }
    baseline
}

#[cfg(feature = "sqlite")]
fn interop_with_checks(
    baseline: &serde_json::Value,
    checks: serde_json::Value,
) -> serde_json::Value {
    let mut value = baseline.clone();
    value
        .as_object_mut()
        .unwrap_or_else(|| panic!("interop result object"))
        .insert("checks".to_owned(), checks);
    value
}

#[cfg(feature = "sqlite")]
const fn interop_put_outcome(outcome: PutOutcome) -> &'static str {
    match outcome {
        PutOutcome::Accepted => "accepted",
        PutOutcome::Duplicate => "duplicate",
        PutOutcome::Replaced => "replaced",
        PutOutcome::Rejected => "rejected",
        PutOutcome::Ephemeral => "ephemeral",
        PutOutcome::Expired => "expired",
        PutOutcome::Deleted => "deleted",
    }
}

/// Performs the deterministic reader-side mutation checks against `path`.
/// The store starts at the writer clock, then advances beyond the fixture's
/// expiration before one final write physically purges it.
#[cfg(feature = "sqlite")]
fn run_interop_checks(
    store: SqliteStore,
    path: &std::path::Path,
    clock: &Arc<AtomicU64>,
    x: &Event,
    y: &Event,
    expiring: &Event,
) -> serde_json::Value {
    let x_put = store.put(x).unwrap_or_else(|e| panic!("{e}"));
    let y_put = store.put(y).unwrap_or_else(|e| panic!("{e}"));
    clock.store(1_101, Ordering::Relaxed);
    let expired_filter = Filter::new()
        .ids([expiring.id()])
        .unwrap_or_else(|e| panic!("{e}"));
    let query_rows = store
        .query(std::slice::from_ref(&expired_filter))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    let count = store
        .count(std::slice::from_ref(&expired_filter))
        .unwrap_or_else(|e| panic!("{e}"));
    let get = store.get(&expiring.id()).unwrap_or_else(|e| panic!("{e}"));
    let first_seen = store
        .first_seen_at(&expiring.id())
        .unwrap_or_else(|e| panic!("{e}"));
    let trigger_put = store.put(x).unwrap_or_else(|e| panic!("{e}"));
    drop(store);
    let conn = rusqlite::Connection::open(path).unwrap_or_else(|e| panic!("{e}"));
    let physical: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE id = ?",
            [expiring.id().to_hex()],
            |row| row.get(0),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    serde_json::json!({
        "xPut": interop_put_outcome(x_put),
        "yPut": interop_put_outcome(y_put),
        "expiredAfterAdvance": {
            "queryRows": query_rows,
            "count": count,
            "get": get,
            "firstSeen": first_seen.map(Timestamp::as_secs),
        },
        "triggerPut": interop_put_outcome(trigger_put),
        "physicalExpiringRows": physical,
    })
}

/// A kind-5 carrying thousands of `a` tags must resolve each coordinate
/// through the address index, not scan every stored event per tag.
#[test]
fn memory_coordinate_deletion_is_independent_of_store_size() {
    let author = alice();
    let filler: Vec<Event> = (0..40_000u64)
        .map(|i| note(&author, &format!("n{i}"), 1_000 + i, vec![]))
        .collect();
    let tags: Vec<Tag> = (0..4_000u32)
        .map(|i| {
            Tag::address(
                &Coordinate::new(Kind::new(30_023), author.public_key(), format!("d{i}")),
                None,
            )
        })
        .collect();
    let deletion = sign(
        &author,
        EventBuilder::new(Kind::EVENT_DELETION, "").tags(tags),
        50_000,
    );
    // Best-of-three with a warm-up: the single-sample minimum is the closest
    // available estimate of the true work under CPU load (per-thread CPU time
    // would need a libc dependency, which the dependency policy forbids).
    let measure = |stored: usize| {
        let mut best = core::time::Duration::MAX;
        for _ in 0..3 {
            let store = MemoryStore::new();
            store
                .put_many(&filler[..stored])
                .unwrap_or_else(|e| panic!("{e}"));
            let start = std::time::Instant::now();
            store.put(&deletion).unwrap_or_else(|e| panic!("{e}"));
            best = best.min(start.elapsed());
        }
        best
    };
    let small = measure(5_000);
    let large = measure(40_000);
    eprintln!("coordinate deletion: 5k {small:?}, 40k {large:?}");
    assert!(
        large.as_secs_f64() < small.as_secs_f64() * 3.0,
        "coordinate deletion cost grew superlinearly: n={small:?}, 8n={large:?}",
    );
}

/// Cross-language SQLite round trip (plan §4.3): reads `<dir>/ts.db` —
/// written by `packages/nostr/scripts/parity/sqlite.ts write` — and asserts
/// the same query/count/negentropy/firstSeen results as `ts-results.json`,
/// then writes `rust.db` plus `rust-results.json` by putting `events.json`
/// in order for the TS side to read back. Run via `bun run test:parity` or
/// with `NK_SQLITE_DIR` set.
#[cfg(feature = "sqlite")]
#[test]
#[ignore = "needs NK_SQLITE_DIR pointing at the generated fixture directory"]
fn sqlite_interop() {
    let dir = std::env::var("NK_SQLITE_DIR").unwrap_or_else(|_| panic!("NK_SQLITE_DIR unset"));
    assert!(!dir.is_empty(), "NK_SQLITE_DIR empty");
    let dir = std::path::Path::new(&dir);

    // Filter values come from the fixture file — the TS fixtures are signed
    // with fixed secret keys whose ids this test cannot recompute.
    let fixtures: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("events.json")).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let rows = fixtures
        .as_array()
        .unwrap_or_else(|| panic!("events.json array"));
    let alice_pk = rows[0]["pubkey"]
        .as_str()
        .unwrap_or_else(|| panic!("pubkey"))
        .to_string();
    let target_id = rows[1]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("id"))
        .to_string();
    let fixture_ids: Vec<EventId> = rows
        .iter()
        .map(|row| {
            EventId::from_hex(row["id"].as_str().unwrap_or_else(|| panic!("id")))
                .unwrap_or_else(|e| panic!("{e}"))
        })
        .collect();
    let mut parsed = Vec::new();
    for raw in rows {
        parsed.push(
            Event::from_json(&serde_json::to_string(raw).unwrap_or_else(|e| panic!("{e}")))
                .unwrap_or_else(|e| panic!("{e}")),
        );
    }
    assert!(parsed.len() >= 14, "interop fixture shape");
    let x = parsed[parsed.len() - 2].clone();
    let y = parsed[parsed.len() - 1].clone();
    // initialFixtures() in sqlite.ts ends with the expiration fixture.
    let expiring = parsed[parsed.len() - 3].clone();
    let initial = &parsed[..parsed.len() - 2];

    // Read ts.db at the writer's fixed clock. The baseline must match before
    // any mutation; mutation outcomes are then compared to the recorded checks.
    let clock = Arc::new(AtomicU64::new(1_000));
    let reader_clock = Arc::clone(&clock);
    let ts_path = dir.join("ts.db");
    let store = SqliteStore::open(&ts_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .with_clock(move || Timestamp::from_secs(reader_clock.load(Ordering::Relaxed)));
    let baseline = collect_interop(&store, &alice_pk, &target_id, &fixture_ids);
    let expected: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("ts-results.json")).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        baseline,
        interop_baseline(&expected),
        "ts.db baseline must produce ts-results.json"
    );
    let checks = run_interop_checks(store, &ts_path, &clock, &x, &y, &expiring);
    assert_eq!(
        interop_with_checks(&baseline, checks),
        expected,
        "ts.db mutation checks must match ts-results.json"
    );

    // Write rust.db by putting only the initial fixtures in order. The final
    // two events are reader inputs, not writer input.
    for path in ["rust.db", "rust.db-wal", "rust.db-shm"] {
        let _ = std::fs::remove_file(dir.join(path));
    }
    let writer_clock = Arc::new(AtomicU64::new(1_000));
    let rust_clock = Arc::clone(&writer_clock);
    let store = SqliteStore::open(dir.join("rust.db"))
        .unwrap_or_else(|e| panic!("{e}"))
        .with_clock(move || Timestamp::from_secs(rust_clock.load(Ordering::Relaxed)));
    store.put_many(initial).unwrap_or_else(|e| panic!("{e}"));
    let rust_baseline = collect_interop(&store, &alice_pk, &target_id, &fixture_ids);
    assert_eq!(
        rust_baseline, baseline,
        "rust.db baseline must match ts.db baseline"
    );
    drop(store);
    let rust_results = interop_with_checks(&rust_baseline, expected_interop_checks());
    std::fs::write(
        dir.join("rust-results.json"),
        serde_json::to_string(&rust_results).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
}

fn assert_pending_cap(store: &impl EventStore) {
    let target = note(&alice(), "protected pending target", 1, vec![]);
    let alice_delete = deletion(
        &alice(),
        vec![DeletionTarget::Event {
            id: target.id(),
            kind: None,
        }],
        2,
    );
    assert_eq!(store.put(&alice_delete).ok(), Some(PutOutcome::Deleted));
    let attackers = 100_usize;
    let tags_each = 1000_usize;
    let mut rng = common::TestRng::new();
    let _ = SecretKey::from_rng(&mut rng);
    let mut synthetic = 0x10_0000_u64;
    for attacker in 0..attackers {
        let secret = SecretKey::from_rng(&mut rng).unwrap_or_else(|_| panic!("key"));
        let keys = Keys::new(secret);
        let targets = (0..tags_each)
            .map(|_| {
                synthetic += 1;
                DeletionTarget::Event {
                    id: EventId::from_hex(&format!("{synthetic:064x}"))
                        .unwrap_or_else(|e| panic!("{e}")),
                    kind: None,
                }
            })
            .collect();
        let event = deletion(&keys, targets, attacker as u64 + 3);
        assert_eq!(store.put(&event).ok(), Some(PutOutcome::Deleted));
    }
    assert_eq!(store.put(&target).ok(), Some(PutOutcome::Duplicate));
    assert_eq!(store.get(&target.id()).ok(), Some(None));
}

/// The fair-share cap keeps a one-entry account alive through a 100-account
/// flood at the real 100,000-entry bound.
#[test]
fn memory_pending_cap_protects_small_accounts() {
    assert_pending_cap(&MemoryStore::new());
}

/// SQLite admission applies the same fair-share cap at the real bound.
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_pending_cap_protects_small_accounts() {
    assert_pending_cap(&SqliteStore::open_in_memory().unwrap_or_else(|e| panic!("{e}")));
}

#[cfg(feature = "sqlite")]
fn sha256_file(path: &std::path::Path) -> [u8; 32] {
    use sha2::Digest;
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{e}"));
    let digest = sha2::Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// I-5: a newer `user_version` is refused before even the WAL pragmas, so the
/// file is byte-identical after the failed open.
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_newer_schema_is_refused_without_writes() {
    let path = std::env::temp_dir().join(format!(
        "nk-store-newer-schema-{}-{}.db",
        std::process::id(),
        1
    ));
    let _ = std::fs::remove_file(&path);
    {
        let conn = rusqlite::Connection::open(&path).unwrap_or_else(|e| panic!("{e}"));
        conn.pragma_update(None, "user_version", 5_i64)
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let before = sha256_file(&path);
    match SqliteStore::open(&path) {
        Err(Error::UnsupportedSchema { found, supported }) => {
            assert_eq!(found, 5);
            assert_eq!(supported, 4);
        }
        other => panic!("expected UnsupportedSchema, got {other:?}"),
    }
    assert_eq!(sha256_file(&path), before);
    let _ = std::fs::remove_file(&path);
}

/// An older version is a cache schema and is recreated empty.
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_older_schema_is_recreated_empty() {
    let path = std::env::temp_dir().join(format!(
        "nk-store-older-schema-{}-{}.db",
        std::process::id(),
        1
    ));
    let _ = std::fs::remove_file(&path);
    {
        let store = SqliteStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let event = note(&alice(), "old", 1, vec![]);
        assert_eq!(store.put(&event).ok(), Some(PutOutcome::Accepted));
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap_or_else(|e| panic!("{e}"));
        conn.pragma_update(None, "user_version", 3_i64)
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let store = SqliteStore::open(&path).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.count(&[Filter::new()]).ok(), Some(0));
    let _ = std::fs::remove_file(&path);
}

/// Expired rows disappear physically at the start of the next write batch.
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_expired_rows_are_physically_purged() {
    let path = std::env::temp_dir().join(format!("nk-store-expiry-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let clock = test_clock();
    clock.store(50, Ordering::Relaxed);
    let store = clocked_sqlite(SqliteStore::open(&path).unwrap(), &clock);
    let expiring = note(
        &alice(),
        "expiring",
        1,
        vec![Tag::custom("expiration", ["100"])],
    );
    assert_eq!(store.put(&expiring).ok(), Some(PutOutcome::Accepted));
    clock.store(100, Ordering::Relaxed);
    let write = note(&alice(), "trigger", 2, vec![]);
    assert_eq!(store.put(&write).ok(), Some(PutOutcome::Accepted));
    drop(store);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE id = ?",
            [expiring.id().to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    let _ = std::fs::remove_file(&path);
}

fn vector_filter(case: &serde_json::Value) -> Filter {
    fn bytes32(i: u64) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&i.to_be_bytes());
        bytes
    }
    let mut filter = Filter::new();
    for entry in case["fields"].as_array().expect("fields") {
        let field = entry["field"].as_str().expect("field");
        let size = entry["size"].as_u64().expect("size");
        filter = match field {
            "ids" => filter
                .ids((0..size).map(|i| EventId::from_bytes(bytes32(i))))
                .expect("ids"),
            "authors" => filter
                .authors((0..size).map(|i| PublicKey::from_bytes(bytes32(i))))
                .expect("authors"),
            "kinds" => filter
                .kinds((0..size).map(|i| Kind::new(u16::try_from(i).expect("kind"))))
                .expect("kinds"),
            tag if tag.starts_with('#') && tag.len() == 2 => filter
                .tag(
                    SingleLetterTag::new(tag.as_bytes()[1] as char).expect("letter"),
                    (0..size).map(|i| format!("{i:064x}")),
                )
                .expect("tag"),
            _ => panic!("unknown vector field {field}"),
        };
    }
    filter
}

fn assert_store_refusal(store: &impl EventStore, filter: &Filter, label: &str) {
    for (result, operation) in [
        (
            store.query(std::slice::from_ref(filter)).map(|_| ()),
            "query",
        ),
        (
            store.count(std::slice::from_ref(filter)).map(|_| ()),
            "count",
        ),
        (store.negentropy_items(filter).map(|_| ()), "negentropy"),
    ] {
        assert!(
            matches!(result, Err(Error::FilterTooComplex { .. })),
            "{label} {operation}"
        );
    }
}

#[test]
fn stores_refuse_complex_vector_filters() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/store/filter-plans.json"
    )))
    .expect("vector");
    for case in vector["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|case| case["refused"].as_bool().expect("refused"))
    {
        let name = case["name"].as_str().expect("name");
        let filter = vector_filter(case);
        let memory = MemoryStore::new();
        assert_store_refusal(&memory, &filter, &format!("memory {name}"));
        #[cfg(feature = "sqlite")]
        {
            let sqlite = SqliteStore::open_in_memory().expect("sqlite");
            assert_store_refusal(&sqlite, &filter, &format!("sqlite {name}"));
        }
    }
}

fn fabricated_event(
    seq: u64,
    kind: u16,
    pubkey: &str,
    created_at: u64,
    tags: Vec<Vec<String>>,
) -> Event {
    let value = serde_json::json!({
        "id": format!("{seq:064x}"),
        "pubkey": pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": "",
        "sig": "22".repeat(64),
    });
    Event::from_json(&value.to_string()).expect("fabricated event")
}

fn tombstone_fixture() -> (Event, Vec<Event>, String, String) {
    const ATTACKERS: u64 = 10;
    const TAGS_EACH: usize = 100_000 / ATTACKERS as usize;
    let alice = "11".repeat(32);
    let alice_delete = fabricated_event(
        1,
        5,
        &alice,
        1,
        vec![vec!["a".to_owned(), format!("30023:{alice}:protected")]],
    );
    let mut deletions = Vec::new();
    let mut victim_key = String::new();
    let mut victim_pubkey = String::new();
    for attacker in 0..ATTACKERS {
        let pubkey = format!("{:064x}", 0x20_0000 + attacker);
        let mut tags = Vec::new();
        for index in 0..TAGS_EACH {
            let identifier = format!("attacker-{attacker}-{index}");
            if attacker == ATTACKERS - 1 && index == 0 {
                victim_key.clone_from(&identifier);
                victim_pubkey.clone_from(&pubkey);
            }
            tags.push(vec!["a".to_owned(), format!("30023:{pubkey}:{identifier}")]);
        }
        deletions.push(fabricated_event(
            attacker + 2,
            5,
            &pubkey,
            attacker + 2,
            tags,
        ));
    }
    (alice_delete, deletions, victim_pubkey, victim_key)
}

fn coordinate_target(seq: u64, pubkey: &str, identifier: &str) -> Event {
    fabricated_event(
        seq,
        30023,
        pubkey,
        1,
        vec![vec!["d".to_owned(), identifier.to_owned()]],
    )
}

fn assert_tombstone_real_cap(store: &impl EventStore) {
    let (alice_delete, deletions, victim_pubkey, victim_key) = tombstone_fixture();
    assert_eq!(store.put(&alice_delete).expect("put"), PutOutcome::Deleted);
    for deletion in &deletions {
        assert_eq!(store.put(deletion).expect("put"), PutOutcome::Deleted);
    }
    let alice = "11".repeat(32);
    assert_eq!(
        store
            .put(&coordinate_target(10_000, &alice, "protected"))
            .expect("put"),
        PutOutcome::Duplicate
    );
    assert_eq!(
        store
            .put(&coordinate_target(10_001, &victim_pubkey, &victim_key))
            .expect("put"),
        PutOutcome::Accepted
    );
}

#[test]
fn tombstone_cap_protects_small_accounts_memory() {
    assert_tombstone_real_cap(&MemoryStore::new());
}

#[cfg(feature = "sqlite")]
#[test]
fn tombstone_cap_protects_small_accounts_sqlite() {
    let path =
        std::env::temp_dir().join(format!("nk-store-tombstone-cap-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let store = SqliteStore::open(&path).expect("sqlite");
    assert_tombstone_real_cap(&store);
    drop(store);
    let conn = rusqlite::Connection::open(&path).expect("open cap database");
    let total: i64 = conn
        .query_row("SELECT total FROM tombstone_total", [], |row| row.get(0))
        .expect("tombstone total");
    assert_eq!(usize::try_from(total).expect("total"), 100_000);
    let _ = std::fs::remove_file(&path);
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_schema_matches_shared_fixture() {
    let path = std::env::temp_dir().join(format!(
        "nk-store-schema-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    {
        let _store = SqliteStore::open(&path).expect("open store");
    }
    let actual = rusqlite::Connection::open(&path).expect("open actual");
    let expected = rusqlite::Connection::open_in_memory().expect("open expected");
    expected
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/store/sqlite-schema.sql"
        )))
        .expect("fixture schema");
    let rows = |conn: &rusqlite::Connection| {
        conn.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
            .expect("prepare")
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .expect("query")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("rows")
    };
    assert_eq!(rows(&actual), rows(&expected));
    let version: i64 = actual
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user_version");
    assert_eq!(version, 4);
    drop(std::fs::remove_file(path));
}
