#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests and benches may parse fixture JSON freely"
)]
//! `MemoryStore` planner benchmarks: 10k mixed events, three query shapes.

#![expect(
    unused_crate_dependencies,
    reason = "the bench target links the crate's dev-dependencies but uses only criterion"
)]
#![expect(
    clippy::unwrap_used,
    reason = "a bench setup failure must abort the benchmark"
)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use nk_core::rand_core::{TryCryptoRng, TryRng};
use nk_core::{
    Event, EventBuilder, Filter, Keys, Kind, SecretKey, SingleLetterTag, Tag, Timestamp,
};
use nk_store::{EventStore, MemoryStore};

/// A deterministic RNG — the signatures only need to be reproducible.
struct BenchRng(u64);

impl TryRng for BenchRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        Ok((self.0 >> 33) as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let n = self.try_next_u64()?;
            for (dst, src) in chunk.iter_mut().zip(n.to_be_bytes()) {
                *dst = src;
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for BenchRng {}

fn key(i: u64) -> Keys {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&(i + 1).to_be_bytes());
    Keys::new(SecretKey::from_bytes(bytes).unwrap())
}

fn event(i: u64) -> Event {
    let kind: u16 = match i % 4 {
        0 => 1,
        1 => 3,
        2 => 30023,
        _ => 7,
    };
    let mut builder = EventBuilder::new(Kind::new(kind), format!("content {i}"));
    if kind == 30023 {
        builder = builder.tag(Tag::identifier(format!("d{i}")));
    }
    if i.is_multiple_of(3) {
        builder = builder.tag(Tag::hashtag(format!("t{}", i % 10)));
    }
    let keys = key(i % 100);
    let unsigned = builder.build_at(keys.public_key(), Timestamp::from_secs(1_700_000_000 + i));
    keys.sign_event(unsigned, &mut BenchRng(i)).unwrap()
}

fn store() -> MemoryStore {
    let store = MemoryStore::new();
    let events: Vec<_> = (0..10_000).map(event).collect();
    store.put_many(&events).unwrap();
    store
}

fn query_authors_kinds(c: &mut Criterion) {
    let store = store();
    let filter = Filter::new()
        .kinds([Kind::new(1)])
        .unwrap()
        .authors([key(3).public_key(), key(7).public_key()])
        .unwrap();
    c.bench_function("memory/authors+kinds", |b| {
        b.iter(|| {
            store
                .query(black_box(std::slice::from_ref(&filter)))
                .unwrap()
        });
    });
}

fn query_tag(c: &mut Criterion) {
    let store = store();
    let letter = SingleLetterTag::new('t').unwrap();
    let filter = Filter::new().tag(letter, ["t5"]).unwrap();
    c.bench_function("memory/#t", |b| {
        b.iter(|| {
            store
                .query(black_box(std::slice::from_ref(&filter)))
                .unwrap()
        });
    });
}

fn query_since_limit(c: &mut Criterion) {
    let store = store();
    let filter = Filter::new()
        .since(Timestamp::from_secs(1_700_002_000))
        .until(Timestamp::from_secs(1_700_008_000))
        .limit(50);
    c.bench_function("memory/since+until+limit", |b| {
        b.iter(|| {
            store
                .query(black_box(std::slice::from_ref(&filter)))
                .unwrap()
        });
    });
}

fn coordinate_deletion(c: &mut Criterion) {
    let store = store();
    let author = key(3);
    let mut sequence = 0u64;
    c.bench_function("memory/coordinate_deletion", |b| {
        b.iter_batched(
            || {
                sequence += 1;
                let tags: Vec<_> = (0..4_000u32)
                    .map(|i| {
                        Tag::address(
                            &nk_core::Coordinate::new(
                                Kind::new(30_023),
                                author.public_key(),
                                format!("d{i}"),
                            ),
                            None,
                        )
                    })
                    .collect();
                let unsigned = EventBuilder::new(Kind::EVENT_DELETION, "")
                    .tags(tags)
                    .build_at(author.public_key(), Timestamp::from_secs(50_000 + sequence));
                author
                    .sign_event(unsigned, &mut BenchRng(sequence))
                    .unwrap()
            },
            |deletion| store.put(black_box(&deletion)).unwrap(),
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(
    benches,
    query_authors_kinds,
    query_tag,
    query_since_limit,
    coordinate_deletion
);
criterion_main!(benches);
