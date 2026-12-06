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

/// Parses the first NIP-40 `expiration` tag: ASCII digits only, at most
/// 2^53-1; a malformed first tag means no expiration.
pub(crate) fn expiration(event: &Event) -> Option<Timestamp> {
    for tag in event.tags() {
        if tag.name() != "expiration" {
            continue;
        }
        let Some(value) = tag.value() else {
            continue;
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return value
            .parse::<u64>()
            .ok()
            .filter(|value| *value <= 9_007_199_254_740_991)
            .map(Timestamp::from_secs);
    }
    None
}

/// Expiry is inclusive: `expiration <= now`.
pub(crate) fn is_expired(event: &Event, now: Timestamp) -> bool {
    expiration(event).is_some_and(|at| at <= now)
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

/// Bound on pending `(target id, deleter pubkey)` NIP-09 entries per store.
/// The fair-share victim is the account with the most entries, ties going to
/// the account whose oldest entry is newest; that account loses its oldest
/// entry. A flooding deleter therefore displaces itself first. Worst case,
/// cutting another deleter down to `k` retained entries requires about
/// `MAX / k` distinct signed deleter keys (about 100 000 signed events for a
/// single-entry deleter).
pub(crate) const MAX_PENDING_DELETIONS: usize = 100_000;

#[derive(Debug, Default)]
struct PendingAccount {
    /// `seq → target id`; the first entry is the account's oldest.
    entries: BTreeMap<u64, EventId>,
    oldest_seq: u64,
}

/// Bounded pending-deletion ledger keyed by `(target id, deleter pubkey)`.
/// Duplicate inserts keep the original sequence.
#[derive(Debug)]
pub(crate) struct PendingDeletions {
    cap: usize,
    next_seq: u64,
    size: usize,
    by_id: HashMap<EventId, BTreeMap<PublicKey, u64>>,
    accounts: HashMap<PublicKey, PendingAccount>,
    /// `(count, oldest_seq, pubkey)`; the last tuple is the eviction victim.
    rank: BTreeSet<(usize, u64, PublicKey)>,
}

impl PendingDeletions {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            next_seq: 1,
            size: 0,
            by_id: HashMap::new(),
            accounts: HashMap::new(),
            rank: BTreeSet::new(),
        }
    }

    pub(crate) fn has(&self, id: &EventId, pubkey: &PublicKey) -> bool {
        self.by_id
            .get(id)
            .is_some_and(|rows| rows.contains_key(pubkey))
    }

    /// Insert one entry; returns the evicted pair when the cap victimizes one.
    pub(crate) fn insert(
        &mut self,
        id: EventId,
        pubkey: PublicKey,
    ) -> Option<(EventId, PublicKey)> {
        if self.has(&id, &pubkey) {
            return None;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.put(id, pubkey, seq);
        if self.size <= self.cap {
            return None;
        }
        let (_, _, victim) = *self.rank.iter().next_back()?;
        let oldest_seq = self.accounts.get(&victim)?.entries.keys().next().copied()?;
        let oldest_id = self
            .accounts
            .get(&victim)?
            .entries
            .get(&oldest_seq)
            .copied()?;
        self.remove(oldest_id, victim);
        Some((oldest_id, victim))
    }

    /// Remove every pending entry for one consumed target id; returns deleters sorted by key.
    pub(crate) fn remove_id(&mut self, id: &EventId) -> Vec<PublicKey> {
        let Some(rows) = self.by_id.get(id).cloned() else {
            return Vec::new();
        };
        let pubkeys: Vec<PublicKey> = rows.into_keys().collect();
        for pubkey in &pubkeys {
            self.remove(*id, *pubkey);
        }
        pubkeys
    }

    fn put(&mut self, id: EventId, pubkey: PublicKey, seq: u64) {
        self.by_id.entry(id).or_default().insert(pubkey, seq);
        self.remove_rank(pubkey);
        let account = self
            .accounts
            .entry(pubkey)
            .or_insert_with(|| PendingAccount {
                entries: BTreeMap::new(),
                oldest_seq: seq,
            });
        account.entries.insert(seq, id);
        self.size += 1;
        self.insert_rank(pubkey);
    }

    fn remove(&mut self, id: EventId, pubkey: PublicKey) {
        let mut empty_id = false;
        let mut seq = None;
        if let Some(rows) = self.by_id.get_mut(&id) {
            seq = rows.remove(&pubkey);
            empty_id = rows.is_empty();
        }
        let Some(seq) = seq else {
            return;
        };
        if empty_id {
            self.by_id.remove(&id);
        }
        self.size -= 1;
        self.remove_rank(pubkey);
        let mut remove_account = false;
        if let Some(account) = self.accounts.get_mut(&pubkey) {
            account.entries.remove(&seq);
            remove_account = account.entries.is_empty();
            if !remove_account && let Some((oldest, _)) = account.entries.iter().next() {
                account.oldest_seq = *oldest;
            }
        }
        if remove_account {
            self.accounts.remove(&pubkey);
        } else {
            self.insert_rank(pubkey);
        }
    }

    fn insert_rank(&mut self, pubkey: PublicKey) {
        if let Some(account) = self.accounts.get(&pubkey) {
            self.rank
                .insert((account.entries.len(), account.oldest_seq, pubkey));
        }
    }

    fn remove_rank(&mut self, pubkey: PublicKey) {
        if let Some(account) = self.accounts.get(&pubkey) {
            self.rank
                .remove(&(account.entries.len(), account.oldest_seq, pubkey));
        }
    }
}

/// In-memory NIP-09 tombstones, shared with the memory backend.
#[derive(Debug)]
pub(crate) struct DeletionState {
    /// Directly deleted event ids.
    pub(crate) ids: BTreeSet<EventId>,
    /// Pending tombstones keyed by `(target id, deleter pubkey)`.
    pub(crate) pending: PendingDeletions,
    /// `coordinate → max until`.
    pub(crate) coordinates: BTreeMap<Coordinate, Timestamp>,
}

impl Default for DeletionState {
    fn default() -> Self {
        Self {
            ids: BTreeSet::new(),
            pending: PendingDeletions::new(MAX_PENDING_DELETIONS),
            coordinates: BTreeMap::new(),
        }
    }
}

impl DeletionState {
    /// Folds a deletion plan into the state: covered ids become direct
    /// tombstones, unknown ones pending, coordinates keep the max `until`.
    pub(crate) fn absorb(&mut self, plan: &DeletionPlan) {
        for id in &plan.remove_ids {
            self.ids.insert(*id);
            self.pending.remove_id(id);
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
    /// Whether an id tombstone covers `id`.
    fn is_deleted(&self, id: &EventId) -> bool;
    /// Whether this exact `(target id, deleter pubkey)` pending entry exists.
    fn is_pending(&self, id: &EventId, pubkey: &PublicKey) -> bool;
    /// Maximum coordinate tombstone timestamp for `coordinate`.
    fn coordinate_until(&self, coordinate: &Coordinate) -> Option<Timestamp>;
    /// The stored event's decision fields, by id.
    fn stored(&self, id: &EventId) -> Option<Stored>;
    /// The current replaceable/addressable winner for `coordinate` as
    /// `(created_at, id)`, if any.
    fn replaceable(&self, coordinate: &Coordinate) -> Option<(Timestamp, EventId)>;
}

fn covers(event: &Event, lookup: &impl Lookup) -> bool {
    if lookup.is_deleted(&event.id()) {
        return true;
    }
    if event.kind().as_u16() == 5 {
        return false;
    }
    if lookup.is_pending(&event.id(), &event.pubkey()) {
        return true;
    }
    let Some(coordinate) = coordinate_of(event) else {
        return false;
    };
    lookup
        .coordinate_until(&coordinate)
        .is_some_and(|until| event.created_at() <= until)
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
pub(crate) fn decide_put(event: &Event, lookup: &impl Lookup, now: Timestamp) -> PutDecision {
    if is_expired(event, now) {
        return PutDecision::Skip(PutOutcome::Expired);
    }
    if lookup.is_deleted(&event.id()) || lookup.stored(&event.id()).is_some() {
        return PutDecision::Skip(PutOutcome::Duplicate);
    }
    if event.kind().as_u16() == 5 {
        let plan = plan_deletion(event, &|id| lookup.stored(id));
        return PutDecision::Delete { plan };
    }
    if covers(event, lookup) {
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
        clippy::excessive_nesting,
        clippy::too_many_lines,
        clippy::cognitive_complexity,
        reason = "vector assertions build synthetic filters directly"
    )]

    use nk_core::{Event, EventId, Kind, PublicKey, SingleLetterTag, Timestamp};

    use super::{Filter, MAX_FILTER_PLANS, PendingDeletions, filter_plan_count};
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

    fn pending_vector_cases() -> Vec<serde_json::Value> {
        serde_json::from_str::<serde_json::Value>(include_str!(
            "../../../vectors/store/pending-deletions.json"
        ))
        .unwrap()["cases"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn event_id(value: &serde_json::Value) -> EventId {
        EventId::from_hex(value.as_str().unwrap()).unwrap()
    }

    fn public_key(value: &serde_json::Value) -> PublicKey {
        PublicKey::from_hex(value.as_str().unwrap()).unwrap()
    }

    #[test]
    fn expiration_vectors() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../vectors/store/expiration.json")).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            let event_json = serde_json::json!({
                "id": hex(1),
                "pubkey": hex(2),
                "created_at": 1,
                "kind": 1,
                "tags": case["tags"],
                "content": "",
                "sig": format!("{}{}", hex(3), hex(4)),
            });
            let event = Event::from_json(&event_json.to_string()).unwrap();
            let got = super::expiration(&event).map(Timestamp::as_secs);
            let want = case["expiration"].as_u64();
            assert_eq!(got, want, "{}", case["name"]);
        }
    }

    #[test]
    fn pending_deletion_ledger_vectors() {
        for case in pending_vector_cases() {
            let name = case["name"].as_str().unwrap();
            let mut ledger = PendingDeletions::new(case["cap"].as_u64().unwrap() as usize);
            for op in case["ops"].as_array().unwrap() {
                match op["op"].as_str().unwrap() {
                    "insert" => {
                        let got = ledger.insert(event_id(&op["id"]), public_key(&op["pubkey"]));
                        let want = if op["evicted"].is_null() {
                            None
                        } else {
                            Some((
                                event_id(&op["evicted"]["id"]),
                                public_key(&op["evicted"]["pubkey"]),
                            ))
                        };
                        assert_eq!(got, want, "{name} insert");
                    }
                    "removeId" => {
                        let got = ledger.remove_id(&event_id(&op["id"]));
                        let want: Vec<PublicKey> = op["removed"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(public_key)
                            .collect();
                        assert_eq!(got, want, "{name} removeId");
                    }
                    other => panic!("unknown op {other}"),
                }
            }
            let mut got: Vec<(String, String)> = Vec::new();
            for (id, rows) in &ledger.by_id {
                for pubkey in rows.keys() {
                    got.push((id.to_hex(), pubkey.to_hex()));
                }
            }
            got.sort();
            let want: Vec<(String, String)> = case["final"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    (
                        entry["id"].as_str().unwrap().to_owned(),
                        entry["pubkey"].as_str().unwrap().to_owned(),
                    )
                })
                .collect();
            assert_eq!(got, want, "{name} final");
        }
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
