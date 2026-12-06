//! Differential MemoryStore-vs-SqliteStore runs over deterministic adversarial
//! event and filter streams. The loop is also a bounded no-panic property
//! test: every generated filter, including empty and inverted windows, must be
//! handled identically by both backends without panicking.

use nk_core::rand_core::TryRng;
use nk_core::{
    Coordinate, DeletionTarget, Event, EventBuilder, EventId, Filter, Keys, Kind, PublicKey,
    SecretKey, SingleLetterTag, Tag, Timestamp,
};
use nk_store::{EventStore, MemoryStore, SqliteStore};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common::{TestRng, addressable, note, sign};

const SEEDS: [u64; 8] = [3, 11, 42, 97, 1_001, 4_242, 65_537, 999_983];
const EVENTS_PER_SEED: usize = 150;
const FILTERS_PER_SEED: usize = 200;
const START_CLOCK: u64 = 1_000;

fn rng_for(seed: u64) -> TestRng {
    let mut rng = TestRng::new();
    for _ in 0..seed {
        let _ = rng.try_next_u32();
    }
    rng
}

fn next(rng: &mut TestRng, modulo: u64) -> u64 {
    rng.try_next_u64().unwrap_or_else(|_| panic!("rng")) % modulo
}

fn keys_pool(rng: &mut TestRng) -> Vec<Keys> {
    (0..5)
        .map(|_| {
            Keys::new(SecretKey::from_rng(rng).unwrap_or_else(|_| panic!("SecretKey::from_rng")))
        })
        .collect()
}

fn absent_id(n: u64) -> EventId {
    let mut bytes = [0xff_u8; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    EventId::from_bytes(bytes)
}

fn absent_key(n: u64) -> PublicKey {
    let mut bytes = [0xee_u8; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    PublicKey::from_bytes(bytes)
}

const fn deletion_target(id: EventId) -> DeletionTarget {
    DeletionTarget::Event { id, kind: None }
}

fn generate_events(seed: u64, rng: &mut TestRng, keys: &[Keys]) -> Vec<Event> {
    let mut events = Vec::new();
    let mut serial = 0_u64;
    let mut take_serial = || {
        serial += 1;
        serial
    };
    for i in 0..EVENTS_PER_SEED {
        let author = &keys[(i + seed as usize) % keys.len()];
        let at = 10 + i as u64;
        match i % 15 {
            0 => {
                let target = note(author, &format!("seed{seed}-target{i}"), at, vec![]);
                let by_author = sign(
                    author,
                    EventBuilder::deletion(vec![deletion_target(target.id())], ""),
                    at + 1,
                );
                let third = &keys[(i + 2) % keys.len()];
                let by_third = sign(
                    third,
                    EventBuilder::deletion(vec![deletion_target(target.id())], ""),
                    at + 1,
                );
                events.push(by_author);
                events.push(by_third);
                events.push(target);
            }
            1 => {
                let d = format!("d{}", (i / 15) % 6);
                let target = addressable(author, 30_023, &d, "address target", at);
                let coordinate = Coordinate::new(Kind::new(30_023), author.public_key(), d.clone());
                let by_author = sign(
                    author,
                    EventBuilder::deletion(vec![DeletionTarget::Address(coordinate.clone())], ""),
                    at + 1,
                );
                let third = &keys[(i + 3) % keys.len()];
                let by_third = sign(
                    third,
                    EventBuilder::deletion(vec![DeletionTarget::Address(coordinate)], ""),
                    at + 1,
                );
                events.push(by_author);
                events.push(by_third);
                events.push(target);
            }
            2 => {
                let replacement = sign(
                    author,
                    EventBuilder::new(Kind::new(0), format!("profile-{seed}-{i}")),
                    at,
                );
                events.push(replacement);
            }
            3 => {
                let newer = sign(
                    author,
                    EventBuilder::new(Kind::new(0), format!("profile-new-{seed}-{i}")),
                    at + 2,
                );
                events.push(newer);
            }
            _ => {
                let n = take_serial();
                let mut tags = vec![
                    Tag::custom("t", [format!("t{}", n % 6)]),
                    Tag::custom(
                        "p",
                        [keys[(n as usize + 1) % keys.len()].public_key().to_hex()],
                    ),
                ];
                if n % 2 == 0 {
                    tags.push(Tag::custom("e", [absent_id(n).to_hex()]));
                }
                if n % 3 == 0 {
                    let expiration = match n % 4 {
                        0 => "500".to_owned(),                       // already expired at START_CLOCK
                        1 => (START_CLOCK + 5 + n % 60).to_string(), // expires during the run
                        2 => (START_CLOCK + 500 + n % 100).to_string(), // stays live
                        _ => match n % 3 {
                            0 => "1e9".to_owned(),
                            1 => "-5".to_owned(),
                            _ => String::new(),
                        },
                    };
                    tags.push(Tag::custom("expiration", [expiration]));
                }
                events.push(note(
                    author,
                    &format!("seed{seed}-note{i}-{}", next(rng, 1_000_000)),
                    at,
                    tags,
                ));
            }
        }
    }
    events
}

fn values_for_filter(rng: &mut TestRng, base: Vec<String>, absent_prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    for value in base {
        if next(rng, 2) == 0 {
            out.push(value);
        }
    }
    if out.is_empty() {
        out.push(format!("{absent_prefix}-{}", next(rng, 10_000)));
    }
    if next(rng, 12) == 0 {
        while out.len() < 501 {
            out.push(format!("{absent_prefix}-pad-{}", out.len()));
        }
    }
    out
}

fn event_id_list(rng: &mut TestRng, fixtures: &[Event]) -> Vec<EventId> {
    let mut out = Vec::new();
    for _ in 0..=next(rng, 4) {
        if next(rng, 4) == 0 {
            out.push(absent_id(next(rng, 100_000)));
        } else {
            out.push(fixtures[next(rng, fixtures.len() as u64) as usize].id());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn complex_filter() -> Filter {
    let hexes: Vec<String> = (0..501_u64).map(|i| format!("{i:064x}")).collect();
    let byte32 = |i: u64| {
        let mut bytes = [0_u8; 32];
        bytes[24..].copy_from_slice(&i.to_be_bytes());
        bytes
    };
    let mut filter = Filter::new()
        .ids((0..501_u64).map(|i| EventId::from_bytes(byte32(i))))
        .expect("ids")
        .authors((0..501_u64).map(|i| PublicKey::from_bytes(byte32(i))))
        .expect("authors")
        .kinds((0..501_u16).map(Kind::new))
        .expect("kinds");
    for letter in ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'] {
        filter = filter
            .tag(SingleLetterTag::new(letter).expect("letter"), hexes.clone())
            .expect("tag");
    }
    filter
}

fn generate_filters(rng: &mut TestRng, keys: &[Keys], fixtures: &[Event]) -> Vec<Filter> {
    let mut filters = Vec::new();
    for index in 0..FILTERS_PER_SEED {
        if index % 50 == 49 {
            filters.push(complex_filter());
            continue;
        }
        let mut filter = Filter::new();
        if next(rng, 3) == 0 {
            filter = filter.ids(event_id_list(rng, fixtures)).expect("ids");
        }
        if next(rng, 3) == 0 {
            let mut authors: Vec<PublicKey> = keys
                .iter()
                .filter(|_| next(rng, 2) == 0)
                .map(Keys::public_key)
                .collect();
            if authors.is_empty() || next(rng, 5) == 0 {
                authors.push(absent_key(next(rng, 100_000)));
            }
            if next(rng, 15) == 0 {
                while authors.len() < 501 {
                    authors.push(absent_key(200_000 + authors.len() as u64));
                }
            }
            filter = filter.authors(authors).expect("authors");
        }
        if next(rng, 3) == 0 {
            let choices = [1_u16, 0, 5, 30_023, 4, 200];
            let count = 1 + next(rng, 3) as usize;
            let mut kinds = Vec::new();
            for _ in 0..count {
                kinds.push(Kind::new(choices[next(rng, choices.len() as u64) as usize]));
            }
            kinds.sort();
            kinds.dedup();
            filter = filter.kinds(kinds).expect("kinds");
        }
        let tag_bases: [(char, Vec<String>); 4] = [
            (
                'e',
                fixtures
                    .iter()
                    .step_by(11)
                    .map(|event| event.id().to_hex())
                    .collect(),
            ),
            (
                'p',
                keys.iter().map(|key| key.public_key().to_hex()).collect(),
            ),
            ('t', (0..6).map(|i| format!("t{i}")).collect()),
            ('d', (0..6).map(|i| format!("d{i}")).collect()),
        ];
        for (letter, base) in tag_bases {
            if next(rng, 4) == 0 {
                let values = values_for_filter(rng, base, &format!("absent-{letter}"));
                let values = if letter == 'e' || letter == 'p' {
                    values
                        .into_iter()
                        .map(|value| {
                            if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                                value
                            } else {
                                absent_id(next(rng, 500_000)).to_hex()
                            }
                        })
                        .collect()
                } else {
                    values
                };
                filter = filter
                    .tag(SingleLetterTag::new(letter).expect("letter"), values)
                    .expect("tag");
            }
        }
        match next(rng, 8) {
            0 => {
                let since = 5 + next(rng, 180);
                let until = since + 1 + next(rng, 30);
                filter = filter
                    .since(Timestamp::from_secs(since))
                    .until(Timestamp::from_secs(until));
            }
            1 => {
                // Inverted window: must be empty, never panic.
                let since = 50 + next(rng, 100);
                filter = filter
                    .since(Timestamp::from_secs(since))
                    .until(Timestamp::from_secs(since - 1));
            }
            2 => {
                let at = 5 + next(rng, 180);
                filter = filter
                    .since(Timestamp::from_secs(at))
                    .until(Timestamp::from_secs(at));
            }
            3 => filter = filter.until(Timestamp::from_secs(0)),
            4 => filter = filter.until(Timestamp::from_secs(u64::MAX)),
            5 => filter = filter.until(Timestamp::from_secs((1_u64 << 53) - 1)),
            _ => {}
        }
        match next(rng, 10) {
            0 => filter = filter.limit(0),
            1 => filter = filter.limit(1),
            2 | 3 => filter = filter.limit(1 + next(rng, 10)),
            4 => filter = filter.limit(u64::MAX),
            _ => {}
        }
        filters.push(filter);
    }
    filters
}

fn assert_same<T: PartialEq + core::fmt::Debug>(
    memory: nk_store::Result<T>,
    sqlite: nk_store::Result<T>,
    label: &str,
) {
    assert_eq!(
        memory.map_err(|e| e.to_string()),
        sqlite.map_err(|e| e.to_string()),
        "{label}"
    );
}

fn compare_stores(
    memory: &impl EventStore,
    sqlite: &impl EventStore,
    filters: &[Filter],
    fixtures: &[Event],
    batch: usize,
) {
    for (index, filter) in filters.iter().enumerate() {
        let label = format!("batch {batch} filter {index}: {filter:?}");
        let one = std::slice::from_ref(filter);
        assert_same(
            memory.query(one),
            sqlite.query(one),
            &format!("query {label}"),
        );
        assert_same(
            memory.count(one),
            sqlite.count(one),
            &format!("count {label}"),
        );
        assert_same(
            memory.negentropy_items(filter),
            sqlite.negentropy_items(filter),
            &format!("negentropy {label}"),
        );
    }
    for event in fixtures {
        assert_same(
            memory.get(&event.id()),
            sqlite.get(&event.id()),
            &format!("get {} batch {batch}", event.id()),
        );
        assert_same(
            memory.first_seen_at(&event.id()),
            sqlite.first_seen_at(&event.id()),
            &format!("first_seen {} batch {batch}", event.id()),
        );
    }
}

/// Runs every fixed seed through both backends, batching identically and
/// comparing every read surface after each batch.
#[test]
fn memory_and_sqlite_are_indistinguishable() {
    for &seed in &SEEDS {
        let mut rng = rng_for(seed);
        let keys = keys_pool(&mut rng);
        let events = generate_events(seed, &mut rng, &keys);
        let filters = generate_filters(&mut rng, &keys, &events);
        let clock = Arc::new(AtomicU64::new(START_CLOCK));
        let memory_clock = Arc::clone(&clock);
        let sqlite_clock = Arc::clone(&clock);
        let memory = MemoryStore::new()
            .with_clock(move || Timestamp::from_secs(memory_clock.load(Ordering::Relaxed)));
        let sqlite = SqliteStore::open_in_memory()
            .unwrap_or_else(|e| panic!("{e}"))
            .with_clock(move || Timestamp::from_secs(sqlite_clock.load(Ordering::Relaxed)));

        let mut position = 0_usize;
        let mut batch = 0_usize;
        while position < events.len() {
            let size = 1 + (next(&mut rng, 7) as usize);
            let end = (position + size).min(events.len());
            let slice = &events[position..end];
            if slice.len() == 1 {
                assert_eq!(
                    memory.put(&slice[0]).map_err(|e| e.to_string()),
                    sqlite.put(&slice[0]).map_err(|e| e.to_string()),
                    "single put outcome seed {seed} batch {batch}",
                );
            } else {
                assert_eq!(
                    memory.put_many(slice).map_err(|e| e.to_string()),
                    sqlite.put_many(slice).map_err(|e| e.to_string()),
                    "batch put outcome seed {seed} batch {batch}",
                );
            }
            compare_stores(&memory, &sqlite, &filters, &events, batch);
            position = end;
            batch += 1;
            clock.fetch_add(7, Ordering::Relaxed);
        }

        // Fixture ids include refused and deleted events, so checking every id
        // above covers the negative space as well as stored rows.
        assert_eq!(events.iter().map(Event::id).count(), events.len());
    }
}
