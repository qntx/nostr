//! Shared insertion/deletion policy — the single source both backends call
//! so put semantics cannot drift. A port of `decidePut` / `planDeletion` /
//! `DeletionState.covers` / `coordinateRemovals` minus the winner-watermark
//! bookkeeping, which has no Rust consumer.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::ops::Bound;
use std::str::FromStr;

use nk_core::{Coordinate, Event, EventId, Filter, Kind, PublicKey, Timestamp};

use crate::{Error, PutOutcome, Result};

/// The addressable coordinate of a replaceable/addressable event; `None`
/// for regular and ephemeral kinds.
pub(crate) fn coordinate_of(event: &Event) -> Option<Coordinate> {
    event.address()
}

/// The event metadata a put decision needs — never the owned event.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stored {
    /// The stored event's author.
    pub(crate) pubkey: PublicKey,
    /// The stored event's kind.
    pub(crate) kind: Kind,
}

impl Stored {
    /// Projects a stored event to its decision-relevant fields.
    pub(crate) const fn of(event: &Event) -> Self {
        Self {
            pubkey: event.pubkey(),
            kind: event.kind(),
        }
    }
}

/// A kind-5 deletion plan.
#[derive(Debug)]
pub(crate) struct DeletionPlan {
    /// Stored, same-pubkey, non-kind-5 target ids to remove immediately.
    pub(crate) remove_ids: Vec<EventId>,
    /// Referenced ids not in the store — remembered with the deleting
    /// event's pubkey until the target arrives (`id → deletion pubkey`).
    pub(crate) pending_ids: Vec<(EventId, PublicKey)>,
    /// Coordinates tombstoned up to `until` (the deletion's `created_at`).
    pub(crate) coordinates: Vec<(Coordinate, Timestamp)>,
}

/// Plans a kind-5 event per NIP-09:
/// `e` tags remove only stored, same-pubkey, non-kind-5 targets; unknown
/// targets become pending keyed by the deletion's pubkey; `a` tags tombstone
/// coordinates only when the coordinate pubkey equals the deletion's pubkey;
/// a deletion targeting a deletion is a no-op.
pub(crate) fn plan_deletion(
    deletion: &Event,
    stored: &impl Fn(&EventId) -> Option<Stored>,
) -> DeletionPlan {
    let mut plan = DeletionPlan {
        remove_ids: Vec::new(),
        pending_ids: Vec::new(),
        coordinates: Vec::new(),
    };
    let mut seen_ids: HashSet<EventId> = HashSet::new();
    let mut seen_coords: HashSet<Coordinate> = HashSet::new();
    for tag in deletion.tags() {
        let Some(value) = tag.value() else {
            continue;
        };
        if tag.name() == "e" {
            let Ok(id) = EventId::from_hex(value) else {
                continue;
            };
            if !seen_ids.insert(id) {
                continue;
            }
            match stored(&id) {
                None => plan.pending_ids.push((id, deletion.pubkey())),
                Some(existing)
                    if existing.kind.as_u16() == 5 || existing.pubkey != deletion.pubkey() => {}
                Some(_) => plan.remove_ids.push(id),
            }
            continue;
        }
        if tag.name() == "a" {
            let Ok(coordinate) = Coordinate::from_str(value) else {
                continue;
            };
            if coordinate.pubkey() != deletion.pubkey() {
                continue;
            }
            if seen_coords.insert(coordinate.clone()) {
                plan.coordinates.push((coordinate, deletion.created_at()));
            }
        }
    }
    plan
}

/// Values bound per SQLite `IN (...)` list; below every supported host's
/// variable limit.
pub(crate) const IN_CHUNK: usize = 500;

/// Maximum compiled statements admitted for one filter. Chunking is
/// multiplicative: `k` lists of 501 values compile to `2^k` statements and
/// lists of 1001 to `3^k`; 729 statements measured 1.4 s in TypeScript and
/// 5.1 s in Rust. 1024 admits 32×32 chunks (two lists of 16 000 values)
/// while refusing eleven 501-value lists.
pub(crate) const MAX_FILTER_PLANS: usize = 1024;

fn chunk_factor<T: Eq + Hash>(values: &[T]) -> usize {
    values
        .iter()
        .collect::<HashSet<_>>()
        .len()
        .div_ceil(IN_CHUNK)
}

/// The saturating number of SQLite statements one filter compiles to: the
/// product of the 500-value chunk counts of every present list field.
pub(crate) fn filter_plan_count(filter: &Filter) -> usize {
    let mut plans = 1usize;
    let mut multiply = |factor: usize| {
        plans = plans.saturating_mul(factor);
    };
    if let Some(ids) = filter.get_ids() {
        multiply(chunk_factor(ids));
    }
    if let Some(authors) = filter.get_authors() {
        multiply(chunk_factor(authors));
    }
    if let Some(kinds) = filter.get_kinds() {
        multiply(chunk_factor(kinds));
    }
    for letter in filter.tag_letters() {
        if let Some(values) = filter.tag_values(letter) {
            multiply(chunk_factor(values));
        }
    }
    plans
}

/// Admits a filter whose compiled statement count is bounded. This check
/// precedes the empty-window check and every backend operation.
pub(crate) fn admit_filter(filter: &Filter) -> Result<()> {
    let plans = filter_plan_count(filter);
    if plans > MAX_FILTER_PLANS {
        return Err(Error::FilterTooComplex {
            plans,
            max: MAX_FILTER_PLANS,
        });
    }
    Ok(())
}

type BucketKey = (Reverse<Timestamp>, EventId);
type BucketRange = (Bound<BucketKey>, Bound<BucketKey>);

/// A validated non-empty time window. The constructor is the only way to
/// obtain one, so range users cannot build an inverted `BTreeMap` range.
pub(crate) struct TimeWindow {
    since: Option<Timestamp>,
    until: Option<Timestamp>,
}

impl TimeWindow {
    /// Bounds for a newest-first `(Reverse<created_at>, id)` bucket. The
    /// id sentinels include every event sharing either boundary timestamp.
    pub(crate) fn bucket_range(&self) -> BucketRange {
        let lower = self
            .until
            .map(|t| (Reverse(t), EventId::from_bytes([0; 32])));
        let upper = self
            .since
            .map(|t| (Reverse(t), EventId::from_bytes([0xff; 32])));
        (
            lower.map_or(Bound::Unbounded, Bound::Included),
            upper.map_or(Bound::Unbounded, Bound::Included),
        )
    }
}

/// The filter's time window when it can match at least one instant; `None`
/// for `limit: 0` or an inverted inclusive `since`/`until` pair.
pub(crate) fn non_empty_window(filter: &Filter) -> Option<TimeWindow> {
    if filter.get_limit() == Some(0) {
        return None;
    }
    let since = filter.get_since();
    let until = filter.get_until();
    if since.zip(until).is_some_and(|(since, until)| since > until) {
        return None;
    }
    Some(TimeWindow { since, until })
}

/// In-memory NIP-09 tombstones, shared with the memory backend.
#[derive(Debug, Default)]
pub(crate) struct DeletionState {
    /// Directly deleted event ids.
    pub(crate) ids: BTreeSet<EventId>,
    /// `id → deleting pubkey`: pending tombstones (cover only same-pubkey
    /// arrivals).
    pub(crate) pending: HashMap<EventId, PublicKey>,
    /// `coordinate → max until`.
    pub(crate) coordinates: BTreeMap<Coordinate, Timestamp>,
}

impl DeletionState {
    /// Whether `event` is covered by a tombstone.
    pub(crate) fn covers(&self, event: &Event) -> bool {
        if self.ids.contains(&event.id()) {
            return true;
        }
        if event.kind().as_u16() == 5 {
            return false;
        }
        if self
            .pending
            .get(&event.id())
            .is_some_and(|pk| *pk == event.pubkey())
        {
            return true;
        }
        let Some(coordinate) = coordinate_of(event) else {
            return false;
        };
        self.coordinates
            .get(&coordinate)
            .is_some_and(|until| event.created_at() <= *until)
    }

    /// Folds a deletion plan into the state: covered ids become direct
    /// tombstones, unknown ones pending, coordinates keep the max `until`.
    pub(crate) fn absorb(&mut self, plan: &DeletionPlan) {
        for id in &plan.remove_ids {
            self.ids.insert(*id);
            self.pending.remove(id);
        }
        for (id, pubkey) in &plan.pending_ids {
            if !self.ids.contains(id) {
                self.pending.insert(*id, *pubkey);
            }
        }
        for (key, until) in &plan.coordinates {
            let prev = self
                .coordinates
                .get(key)
                .copied()
                .unwrap_or_else(|| Timestamp::from_secs(0));
            self.coordinates.insert(key.clone(), prev.max(*until));
        }
    }
}

/// What a backend looks up to decide one put — metadata only, never an
/// owned event.
pub(crate) trait Lookup {
    /// Tombstone state.
    fn deletion(&self) -> &DeletionState;
    /// The stored event's decision fields, by id.
    fn stored(&self, id: &EventId) -> Option<Stored>;
    /// The current replaceable/addressable winner for `coordinate` as
    /// `(created_at, id)`, if any.
    fn replaceable(&self, coordinate: &Coordinate) -> Option<(Timestamp, EventId)>;
}

/// The decided outcome of one put.
#[derive(Debug)]
pub(crate) enum PutDecision {
    /// Report the outcome without inserting.
    Skip(PutOutcome),
    /// Tombstone `id` and report the outcome (a re-put of a covered event).
    Tombstone(PutOutcome),
    /// Process a kind-5: absorb the plan, remove ids, store the deletion.
    Delete { plan: DeletionPlan },
    /// Insert the event, replacing `replace_id` when given.
    Insert {
        /// The outcome to report.
        outcome: PutOutcome,
        /// The stored incumbent to remove before inserting.
        replace_id: Option<EventId>,
    },
}

/// Decides one put — the shared policy, applied in the reference order:
/// duplicate → kind-5 → covered → ephemeral → replaceable → insert.
pub(crate) fn decide_put(event: &Event, lookup: &impl Lookup) -> PutDecision {
    if lookup.deletion().ids.contains(&event.id()) || lookup.stored(&event.id()).is_some() {
        return PutDecision::Skip(PutOutcome::Duplicate);
    }
    if event.kind().as_u16() == 5 {
        let plan = plan_deletion(event, &|id| lookup.stored(id));
        return PutDecision::Delete { plan };
    }
    if lookup.deletion().covers(event) {
        return PutDecision::Tombstone(PutOutcome::Duplicate);
    }
    if event.kind().is_ephemeral() {
        return PutDecision::Skip(PutOutcome::Ephemeral);
    }
    if let Some(coordinate) = coordinate_of(event)
        && let Some((prev_created_at, prev_id)) = lookup.replaceable(&coordinate)
    {
        // `supersedes` order: newer created_at, then smaller id — without
        // materializing the stored event.
        let supersedes = event.created_at() > prev_created_at
            || (event.created_at() == prev_created_at && event.id() < prev_id);
        if prev_id != event.id() && !supersedes {
            return PutDecision::Skip(PutOutcome::Rejected);
        }
        return PutDecision::Insert {
            outcome: PutOutcome::Replaced,
            replace_id: Some(prev_id),
        };
    }
    PutDecision::Insert {
        outcome: PutOutcome::Accepted,
        replace_id: None,
    }
}

/// The current stored winner for each tombstoned coordinate whose
/// `created_at` is not newer than `until` — ids to remove now.
pub(crate) fn coordinate_removals(
    coordinates: &[(Coordinate, Timestamp)],
    replaceable: &impl Fn(&Coordinate) -> Option<(Timestamp, EventId)>,
) -> Vec<EventId> {
    coordinates
        .iter()
        .filter_map(|(key, until)| {
            replaceable(key).and_then(|(created_at, id)| (created_at <= *until).then_some(id))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::missing_assert_message,
        clippy::too_many_lines,
        clippy::cognitive_complexity,
        reason = "vector assertions build synthetic filters directly"
    )]

    use nk_core::{EventId, Kind, PublicKey, SingleLetterTag};

    use super::{Filter, MAX_FILTER_PLANS, filter_plan_count};
    use crate::{Error, EventStore, MemoryStore};

    fn bytes32(i: u64) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&i.to_be_bytes());
        bytes
    }

    fn hex(i: u64) -> String {
        format!("{i:064x}")
    }

    fn vector_filter(case: &serde_json::Value) -> Filter {
        let mut filter = Filter::new();
        for entry in case["fields"].as_array().unwrap() {
            let field = entry["field"].as_str().unwrap();
            let size = entry["size"].as_u64().unwrap();
            filter = match field {
                "ids" => filter
                    .ids((0..size).map(|i| EventId::from_bytes(bytes32(i))))
                    .unwrap(),
                "authors" => filter
                    .authors((0..size).map(|i| PublicKey::from_bytes(bytes32(i))))
                    .unwrap(),
                "kinds" => filter
                    .kinds((0..size).map(|i| Kind::new(u16::try_from(i).unwrap())))
                    .unwrap(),
                tag if tag.starts_with('#') && tag.len() == 2 => filter
                    .tag(
                        SingleLetterTag::new(tag.as_bytes()[1] as char).unwrap(),
                        (0..size).map(hex),
                    )
                    .unwrap(),
                _ => panic!("unknown vector field {field}"),
            };
        }
        filter
    }

    fn vector_cases() -> Vec<serde_json::Value> {
        serde_json::from_str::<serde_json::Value>(include_str!(
            "../../../vectors/store/filter-plans.json"
        ))
        .unwrap()["cases"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn assert_refused<T>(result: &crate::Result<T>, plans: usize, label: &str) {
        match result {
            Err(Error::FilterTooComplex {
                plans: got,
                max: MAX_FILTER_PLANS,
            }) => assert_eq!(*got, plans, "{label}"),
            _ => panic!("{label}: expected FilterTooComplex"),
        }
    }

    fn assert_store_refusal(store: &impl EventStore, filter: &Filter, plans: usize, label: &str) {
        assert_refused(
            &store.query(std::slice::from_ref(filter)),
            plans,
            &format!("{label} query"),
        );
        assert_refused(
            &store.count(std::slice::from_ref(filter)),
            plans,
            &format!("{label} count"),
        );
        assert_refused(
            &store.negentropy_items(filter),
            plans,
            &format!("{label} negentropy"),
        );
    }

    #[test]
    fn filter_plan_count_vectors() {
        for case in vector_cases() {
            let name = case["name"].as_str().unwrap();
            let got = filter_plan_count(&vector_filter(&case));
            match &case["plans"] {
                serde_json::Value::Number(want) => {
                    assert_eq!(got, want.as_u64().unwrap() as usize, "{name}");
                }
                serde_json::Value::String(saturated) if saturated == "saturated" => {
                    assert_eq!(got, usize::MAX, "{name}");
                }
                other => panic!("unexpected plans expectation {other}"),
            }
            assert_eq!(
                got > MAX_FILTER_PLANS,
                case["refused"].as_bool().unwrap(),
                "{name} refused",
            );
        }
    }

    #[test]
    fn stores_refuse_complex_vector_filters() {
        for case in vector_cases()
            .into_iter()
            .filter(|case| case["refused"].as_bool().unwrap())
        {
            let name = case["name"].as_str().unwrap();
            let filter = vector_filter(&case);
            let plans = filter_plan_count(&filter);
            let memory = MemoryStore::new();
            assert_store_refusal(&memory, &filter, plans, &format!("memory {name}"));
            #[cfg(feature = "sqlite")]
            {
                let sqlite = crate::SqliteStore::open_in_memory().unwrap();
                assert_store_refusal(&sqlite, &filter, plans, &format!("sqlite {name}"));
            }
        }
    }
}
