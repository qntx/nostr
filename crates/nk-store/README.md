# nk-store

The event-storage crate of the `nk-*` workspace: a synchronous, object-safe
[`EventStore`] trait plus two backends that share one insertion/deletion
policy so put semantics cannot drift.

- [`MemoryStore`] — `RwLock` + `Arc`-shared events in ordered buckets
  (all / pubkey / kind / kind+pubkey / single-letter tag `name:value`), with a
  per-filter planner choosing the smallest usable index.
- `SqliteStore` (feature `sqlite`) — a `Mutex<Connection>` backend whose
  schema is byte-identical to `@qntx/nostr`'s SQLite store: the files are
  interchangeable across languages, `put_many` is one transaction, and
  deletion tombstones persist.

## Deletion and the pending-deletion bound

Both stores implement the same NIP-09 semantics through the shared `policy`
module: author-scoped `e` and `a` targets, pending tombstones for unknown ids,
and coordinate coverage up to the deletion's `created_at`. A deletion event
that passes validation is itself stored; NIP-09 says relays should continue to
publish deletion requests indefinitely, so the deletion must remain available
for relaying even though the targets are removed.

Pending id tombstones are keyed by `(target id, deleter pubkey)` and capped at
100,000 entries per store. When the cap is exceeded the account with the most
entries — ties going to the account whose oldest entry is newest — loses its
oldest entry, so a flooding deleter displaces itself first. In the worst case,
to cut another deleter down to k retained entries an attacker needs about
100,000 / k distinct deleter keys, each with a signed kind-5 event; a deletion
arriving while the set is saturated by older equal-size accounts evicts itself
(the deletion event itself is still stored). SQLite persists the same ledger
in schema version 4.

## Expiration

Both stores enforce NIP-40 expiration. Expired events are refused without
side effects, reads never surface them, and each write batch physically purges
rows reached by the store clock. Relay-layer delivery of expired events is out
of scope; the stores are the policy point. Tombstones produced by a deletion
outlive the deletion event's own expiry.

## Filter limits

Filters whose IN lists compile to more than `MAX_FILTER_PLANS` SQL statements
are rejected before query planning. Because chunking is multiplicative across
lists, this bound prevents a small filter from becoming an unbounded Cartesian
product of SQLite statements while still admitting ordinary broad filters.

## Schema versions

SQLite schema versions are cache formats: version 0 creates the schema, an
older version is dropped and recreated empty, and a newer schema version is
refused with `Error::UnsupportedSchema` before any write so a downgraded
binary cannot rewrite a newer database.

## Trust boundary

Rows read back from SQLite are not re-verified. The database file is trusted
local state; integrity, authentication, and access control of that file are
the embedding application's responsibility.

```
use nk_core::Event;
use nk_store::{EventStore, MemoryStore, PutOutcome};

// A signed NIP-01 text note (kind 1), as received on the wire.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let event = Event::from_json(
        r#"{"id":"791e76a4715f1514309947f51c1d20a6f80698833ecc97b7b3a9c56cc3063113","pubkey":"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9","created_at":1700000000,"kind":1,"tags":[["t","hi"]],"content":"gm","sig":"35931bdb21989c9049272418de0df733b0ebede3bcb45c54161511d8633cab516d6b25cd808ddb8cbba7600940678e3ba3fe655a830abbe631e640e9fc460ff1"}"#,
    )?;
    let store = MemoryStore::new();
    assert_eq!(store.put(&event)?, PutOutcome::Accepted);
    assert_eq!(store.put(&event)?, PutOutcome::Duplicate);
    Ok(())
}
```

## Features

| feature  | default | effect                                         |
| -------- | ------- | ---------------------------------------------- |
| `sqlite` | no      | `SqliteStore` over `rusqlite` (bundled SQLite) |

## Migrating from 0.18

Compact examples for the breaking API changes in 0.19.0.

### Schema versions

```rust
# #[cfg(feature = "sqlite")]
# fn demo() -> Result<(), Box<dyn std::error::Error>> {
use nk_store::SqliteStore;

fn open() -> Result<SqliteStore, nk_store::Error> {
    match SqliteStore::open("cache.db") {
        Ok(store) => Ok(store),
        Err(error @ nk_store::Error::UnsupportedSchema { .. }) => {
            eprintln!("the cache database was written by a newer version: {error}");
            Err(error)
        }
        Err(error) => Err(error),
    }
}
# Ok(())
# }
# #[cfg(feature = "sqlite")]
# fn main() { demo().unwrap() }
# #[cfg(not(feature = "sqlite"))]
# fn main() {}
```
