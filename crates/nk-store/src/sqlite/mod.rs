//! `SqliteStore` — a persistent [`EventStore`] over one `Mutex<Connection>`.
//!
//! The schema, tombstone encoding, IN-list chunking, and filter compilation
//! are the reference backend's, so a database file is interchangeable
//! between languages. Every write batch runs in one transaction; WAL and
//! `synchronous = NORMAL` apply to file databases only.

mod schema;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use nk_core::{Coordinate, Event, EventId, Filter, PublicKey, Signature, Tags, Timestamp};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, params_from_iter};

use crate::policy::{self, DeletionPlan};
use crate::{BackendError, Error, EventStore, NegentropyItem, PutOutcome, Result};
use schema::{DROP_SQL, SCHEMA_SQL, SCHEMA_VERSION};

/// `Timestamp` → the SQLite INTEGER bound value; the column is `i64`.
fn ts_to_i64(ts: Timestamp) -> i64 {
    i64::try_from(ts.as_secs()).unwrap_or(i64::MAX)
}

/// A stored INTEGER → `Timestamp`; negative rows are corrupt but clamped
/// rather than panicking.
fn ts_from_i64(value: i64) -> Timestamp {
    Timestamp::from_secs(u64::try_from(value).unwrap_or_default())
}

/// For a kind-5 event: `e` values join `id_list`, well-formed `a` values join
/// `address_list` — the same keys `plan_deletion` inspects.
fn collect_deletion_refs(event: &Event, id_list: &mut Vec<String>, address_list: &mut Vec<String>) {
    let mut seen_addresses: HashSet<String> = address_list.iter().cloned().collect();
    for tag in event.tags() {
        let Some(value) = tag.value() else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        if tag.name() == "e" {
            id_list.push(value.to_owned());
        } else if tag.name() == "a" && value.splitn(3, ':').count() == 3 {
            // The plan validates the `a` coordinate's shape; the lookup only
            // needs the literal key.
            let owned = value.to_owned();
            if seen_addresses.insert(owned.clone()) {
                address_list.push(owned);
            }
        }
    }
}

/// Decodes a stored event row — `id`/`pubkey`/`sig` hex, `kind`/`created_at`
/// integer ranges, `tags` compact JSON — into a shape-valid `Event`. A
/// failing column is `Error::Corrupt("<column>")`.
fn decode_event_row(
    id: &str,
    pubkey: &str,
    kind: i64,
    created_at: i64,
    content: &str,
    tags: &str,
    sig: &str,
) -> Result<Event> {
    let id = EventId::from_hex(id).map_err(|_| Error::Corrupt("events.id"))?;
    let pubkey = PublicKey::from_hex(pubkey).map_err(|_| Error::Corrupt("events.pubkey"))?;
    let kind = u16::try_from(kind).map_err(|_| Error::Corrupt("events.kind"))?;
    let sig = Signature::from_hex(sig).map_err(|_| Error::Corrupt("events.sig"))?;
    let tags = Tags::from_json(tags).map_err(|_| Error::Corrupt("events.tags"))?;
    Ok(Event::new(
        id,
        pubkey,
        ts_from_i64(created_at),
        nk_core::Kind::new(kind),
        tags,
        content.to_owned(),
        sig,
    ))
}

/// The `id, pubkey, kind, created_at, content, tags, sig` column order of a
/// stored event row.
type Cols = (String, String, i64, i64, String, String, String);

fn backend(error: rusqlite::Error) -> Error {
    Error::Backend(BackendError::new(error))
}

/// Splits `values` into `IN_CHUNK`-sized chunks.
fn chunk<T>(values: &[T]) -> Vec<&[T]> {
    values.chunks(policy::IN_CHUNK).collect()
}

/// `column IN (?, …)` for `count` placeholders.
fn in_clause(column: &str, count: usize) -> String {
    format!("{column} IN ({})", vec!["?"; count].join(","))
}

/// One `(wheres, params)` arm of a compiled filter — a plan is the cartesian
/// product of one arm per constrained field.
#[derive(Debug)]
struct Plan {
    wheres: Vec<String>,
    params: Vec<Value>,
}

/// Compiles `filter` like the reference `compileFilter`: the cartesian
/// product of each field's IN-chunk arms. List fields are never empty —
/// `Filter` rejects them at construction and on the wire.
fn compile_filter(filter: &Filter) -> Vec<Plan> {
    if policy::non_empty_window(filter).is_none() {
        return Vec::new();
    }
    let mut variants: Vec<Vec<Plan>> = Vec::new();
    let mut push_in = |clause: &str, values: Vec<Value>| {
        variants.push(
            chunk(&values)
                .into_iter()
                .map(|c| Plan {
                    wheres: vec![in_clause(clause, c.len())],
                    params: c.to_vec(),
                })
                .collect(),
        );
    };
    if let Some(ids) = filter.get_ids() {
        push_in(
            "id",
            ids.iter().map(|id| Value::from(id.to_hex())).collect(),
        );
    }
    if let Some(authors) = filter.get_authors() {
        push_in(
            "pubkey",
            authors.iter().map(|pk| Value::from(pk.to_hex())).collect(),
        );
    }
    if let Some(kinds) = filter.get_kinds() {
        push_in(
            "kind",
            kinds
                .iter()
                .map(|k| Value::from(i64::from(k.as_u16())))
                .collect(),
        );
    }
    if let Some(since) = filter.get_since() {
        variants.push(vec![Plan {
            wheres: vec!["created_at >= ?".to_owned()],
            params: vec![Value::from(ts_to_i64(since))],
        }]);
    }
    if let Some(until) = filter.get_until() {
        variants.push(vec![Plan {
            wheres: vec!["created_at <= ?".to_owned()],
            params: vec![Value::from(ts_to_i64(until))],
        }]);
    }
    for letter in filter.tag_letters() {
        let Some(values) = filter.tag_values(letter) else {
            continue;
        };
        let name = letter.as_char().to_string();
        variants.push(
            chunk(values)
                .into_iter()
                .map(|c| {
                    let mut params = vec![Value::from(name.clone())];
                    // `#x` values verbatim — `e`/`p` are already
                    // lowercase by construction.
                    params.extend(c.iter().map(|v| Value::from(v.to_string())));
                    Plan {
                        wheres: vec![format!(
                            "EXISTS (SELECT 1 FROM tags t WHERE t.event_id = events.id \
                             AND t.name = ? AND {})",
                            in_clause("t.value", c.len())
                        )],
                        params,
                    }
                })
                .collect(),
        );
    }
    let mut plans = vec![Plan {
        wheres: vec![],
        params: vec![],
    }];
    for field in variants {
        let mut next = Vec::with_capacity(plans.len().saturating_mul(field.len()));
        for plan in &plans {
            for variant in &field {
                let mut wheres = plan.wheres.clone();
                wheres.extend(variant.wheres.iter().cloned());
                let mut params = plan.params.clone();
                params.extend(variant.params.iter().cloned());
                next.push(Plan { wheres, params });
            }
        }
        plans = next;
    }
    plans
}

/// The put-decision lookup over transaction state.
struct SqlLookup {
    deleted_ids: HashSet<EventId>,
    pending: HashSet<(EventId, PublicKey)>,
    coordinates: HashMap<Coordinate, Timestamp>,
    by_id: HashMap<EventId, Event>,
    by_address: HashMap<String, Event>,
}

impl policy::Lookup for SqlLookup {
    fn is_deleted(&self, id: &EventId) -> bool {
        self.deleted_ids.contains(id)
    }

    fn is_pending(&self, id: &EventId, pubkey: &PublicKey) -> bool {
        self.pending.contains(&(*id, *pubkey))
    }

    fn coordinate_until(&self, coordinate: &Coordinate) -> Option<Timestamp> {
        self.coordinates.get(coordinate).copied()
    }

    fn stored(&self, id: &EventId) -> Option<policy::Stored> {
        self.by_id.get(id).map(policy::Stored::of)
    }
    fn replaceable(&self, coordinate: &Coordinate) -> Option<(Timestamp, EventId)> {
        self.by_address
            .get(&coordinate.to_string())
            .map(|e| (e.created_at(), e.id()))
    }
}

/// Admit one pending deletion row and apply the fair-share cap. Returns the evicted pair.
pub(crate) fn admit_pending_deletion(
    tx: &Transaction<'_>,
    id: &str,
    pubkey: &str,
    cap: usize,
) -> Result<Option<(String, String)>> {
    let inserted = tx
        .prepare_cached("INSERT OR IGNORE INTO pending_deletions (id, pubkey) VALUES (?, ?)")
        .map_err(backend)?
        .execute(rusqlite::params![id, pubkey])
        .map_err(backend)?;
    if inserted == 0 {
        return Ok(None);
    }
    let total: i64 = tx
        .prepare_cached("SELECT total FROM pending_total")
        .map_err(backend)?
        .query_row([], |row| row.get(0))
        .map_err(backend)?;
    if usize::try_from(total).unwrap_or(usize::MAX) <= cap {
        return Ok(None);
    }
    let victim: String = tx
        .prepare_cached(
            "SELECT pubkey FROM pending_deleters ORDER BY count DESC, oldest_seq DESC LIMIT 1",
        )
        .map_err(backend)?
        .query_row([], |row| row.get(0))
        .map_err(backend)?;
    let (oldest_id, seq): (String, i64) = tx
        .prepare_cached(
            "SELECT id, seq FROM pending_deletions WHERE pubkey = ? ORDER BY seq LIMIT 1",
        )
        .map_err(backend)?
        .query_row([&victim], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(backend)?;
    tx.prepare_cached("DELETE FROM pending_deletions WHERE seq = ?")
        .map_err(backend)?
        .execute([seq])
        .map_err(backend)?;
    Ok(Some((oldest_id, victim)))
}

/// Admit one direct tombstone row and apply the fair-share cap. Returns the evicted row.
pub(crate) fn admit_tombstone(
    tx: &Transaction<'_>,
    kind: &str,
    key: &str,
    deleter: &str,
    cap: usize,
) -> Result<Option<(String, String, String)>> {
    let inserted = tx
        .prepare_cached("INSERT OR IGNORE INTO tombstones (kind, key, deleter) VALUES (?, ?, ?)")
        .map_err(backend)?
        .execute(rusqlite::params![kind, key, deleter])
        .map_err(backend)?;
    if inserted == 0 {
        return Ok(None);
    }
    let total: i64 = tx
        .prepare_cached("SELECT total FROM tombstone_total")
        .map_err(backend)?
        .query_row([], |row| row.get(0))
        .map_err(backend)?;
    if usize::try_from(total).unwrap_or(usize::MAX) <= cap {
        return Ok(None);
    }
    let victim: String = tx
        .prepare_cached(
            "SELECT deleter FROM tombstone_deleters ORDER BY count DESC, oldest_seq DESC LIMIT 1",
        )
        .map_err(backend)?
        .query_row([], |row| row.get(0))
        .map_err(backend)?;
    let (old_kind, old_key, seq): (String, String, i64) = tx
        .prepare_cached(
            "SELECT kind, key, seq FROM tombstones WHERE deleter = ? ORDER BY seq LIMIT 1",
        )
        .map_err(backend)?
        .query_row([&victim], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(backend)?;
    tx.prepare_cached("DELETE FROM tombstones WHERE seq = ?")
        .map_err(backend)?
        .execute([seq])
        .map_err(backend)?;
    Ok(Some((old_kind, old_key, victim)))
}

/// A persistent [`EventStore`]. One `Mutex<Connection>`; `put_many` is a
/// single transaction — a failing batch leaves nothing.
///
/// Rows read back from SQLite are not re-verified: the database file is
/// trusted local state, and protecting it is the embedding application's
/// responsibility.
pub struct SqliteStore {
    conn: Mutex<Connection>,
    clock: Arc<dyn Fn() -> Timestamp + Send + Sync + 'static>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

/// Reads `user_version` and refuses a database written by a newer schema.
fn check_schema_version(conn: &Connection) -> Result<i64> {
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(backend)?;
    if version > SCHEMA_VERSION {
        return Err(Error::UnsupportedSchema {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(version)
}

impl SqliteStore {
    /// Opens (or creates) a file database at `path` with WAL and
    /// `synchronous = NORMAL`, migrating the schema.
    ///
    /// # Errors
    /// [`Error::UnsupportedSchema`] when the file was written by a newer schema
    /// (refused before any write), or [`Error::Backend`] when the database
    /// cannot be opened or migrated.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path.as_ref()).map_err(backend)?;
        let version = check_schema_version(&conn)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
            .map_err(backend)?;
        Self::new(conn, version)
    }

    /// Opens an in-memory database, migrating the schema.
    ///
    /// # Errors
    /// [`Error::Backend`] when the database cannot be opened or migrated.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(backend)?;
        let version = check_schema_version(&conn)?;
        Self::new(conn, version)
    }

    /// Runs the migration and wraps the connection.
    fn new(conn: Connection, version: i64) -> Result<Self> {
        if version != SCHEMA_VERSION {
            if version != 0 {
                conn.execute_batch(DROP_SQL).map_err(backend)?;
            }
            conn.execute_batch(SCHEMA_SQL).map_err(backend)?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(backend)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            clock: Arc::new(Timestamp::now),
        })
    }

    /// Uses `clock` for expiry decisions and `first_seen_at` stamps.
    #[must_use]
    pub fn with_clock(self, clock: impl Fn() -> Timestamp + Send + Sync + 'static) -> Self {
        Self {
            conn: self.conn,
            clock: Arc::new(clock),
        }
    }

    /// # Errors
    ///
    /// [`Error::Backend`] on a driver failure.
    /// Fetches the events the lookup needs: `ids` (the event's own id plus,
    /// for a deletion, its `e` targets) and `addresses` (its own coordinate
    /// plus `a` targets).
    fn build_lookup(tx: &Transaction<'_>, event: &Event) -> Result<SqlLookup> {
        let mut id_list = vec![event.id().to_hex()];
        let mut address_list = Vec::new();
        if let Some(own) = policy::coordinate_of(event) {
            address_list.push(own.to_string());
        }
        if event.kind().as_u16() == 5 {
            collect_deletion_refs(event, &mut id_list, &mut address_list);
        }
        let mut by_id = HashMap::new();
        let ids: Vec<Value> = id_list.iter().map(|i| Value::from(i.clone())).collect();
        for c in chunk(&ids) {
            let mut stmt = tx
                .prepare_cached(&format!(
                    "SELECT id, pubkey, kind, created_at, content, tags, sig FROM events \
                     WHERE {}",
                    in_clause("id", c.len())
                ))
                .map_err(backend)?;
            let rows = stmt
                .query_map(params_from_iter(c.iter().cloned()), Self::row_to_cols)
                .map_err(backend)?;
            for row in rows {
                let (id, pk, kind, ca, content, tags, sig) = row.map_err(backend)?;
                let stored = decode_event_row(&id, &pk, kind, ca, &content, &tags, &sig)?;
                by_id.insert(stored.id(), stored);
            }
        }
        let mut by_address = HashMap::new();
        let addresses: Vec<Value> = address_list
            .iter()
            .map(|a| Value::from(a.clone()))
            .collect();
        for c in chunk(&addresses) {
            let mut stmt = tx
                .prepare_cached(&format!(
                    "SELECT id, pubkey, kind, created_at, content, tags, sig FROM events \
                     WHERE {}",
                    in_clause("address", c.len())
                ))
                .map_err(backend)?;
            let rows = stmt
                .query_map(params_from_iter(c.iter().cloned()), Self::row_to_cols)
                .map_err(backend)?;
            for row in rows {
                let (id, pk, kind, ca, content, tags, sig) = row.map_err(backend)?;
                let stored = decode_event_row(&id, &pk, kind, ca, &content, &tags, &sig)?;
                by_address.extend(
                    policy::coordinate_of(&stored).map(|coord| (coord.to_string(), stored)),
                );
            }
        }
        let mut deleted_ids = HashSet::new();
        let id_hex = event.id().to_hex();
        let id_covered: bool = tx
            .prepare_cached("SELECT 1 AS found FROM tombstones WHERE kind = 'id' AND key = ?")
            .map_err(backend)?
            .exists([&id_hex])
            .map_err(backend)?;
        if id_covered {
            deleted_ids.insert(event.id());
        }
        let mut pending = HashSet::new();
        let is_pending: bool = tx
            .prepare_cached("SELECT 1 AS found FROM pending_deletions WHERE id = ? AND pubkey = ?")
            .map_err(backend)?
            .exists(rusqlite::params![id_hex, event.pubkey().to_hex()])
            .map_err(backend)?;
        if is_pending {
            pending.insert((event.id(), event.pubkey()));
        }
        let mut coordinates = HashMap::new();
        if let Some(coordinate) = policy::coordinate_of(event) {
            let until: Option<i64> = tx
                .prepare_cached("SELECT until FROM tombstones WHERE kind = 'coord' AND key = ?")
                .map_err(backend)?
                .query_row([coordinate.to_string()], |row| row.get(0))
                .optional()
                .map_err(backend)?;
            if let Some(until) = until {
                coordinates.insert(coordinate, ts_from_i64(until));
            }
        }
        Ok(SqlLookup {
            deleted_ids,
            pending,
            coordinates,
            by_id,
            by_address,
        })
    }

    /// Reads the raw column tuple of a stored event — decoding happens
    /// outside `query_map` so corrupt rows surface as [`Error::Corrupt`].
    fn row_to_cols(row: &rusqlite::Row<'_>) -> std::result::Result<Cols, rusqlite::Error> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
        ))
    }

    /// The outcome a decided put reports (the decision's `result` field).
    const fn outcome_of(decision: &policy::PutDecision) -> PutOutcome {
        match decision {
            policy::PutDecision::Skip(outcome) | policy::PutDecision::Tombstone(outcome) => {
                *outcome
            }
            policy::PutDecision::Delete { .. } => PutOutcome::Deleted,
            policy::PutDecision::Insert { outcome, .. } => *outcome,
        }
    }

    /// Applies one put decision inside `tx`.
    fn apply(
        tx: &Transaction<'_>,
        event: &Event,
        decision: policy::PutDecision,
        now: Timestamp,
    ) -> Result<()> {
        match decision {
            policy::PutDecision::Skip(_) => Ok(()),
            policy::PutDecision::Tombstone(_) => {
                Self::put_tombstone(tx, "id", &event.id().to_hex(), &event.pubkey().to_hex())?;
                Self::consume_pending(tx, &event.id().to_hex())
            }
            policy::PutDecision::Delete { plan } => {
                let mut coords = HashMap::new();
                for (key, _until) in &plan.coordinates {
                    coords.extend(
                        Self::by_address(tx, &key.to_string())?.map(|cur| (key.clone(), cur)),
                    );
                }
                let coord_ids = policy::coordinate_removals(&plan.coordinates, &|key| {
                    coords.get(key).map(|e| (e.created_at(), e.id()))
                });
                Self::consume_pending(tx, &event.id().to_hex())?;
                Self::persist_plan(tx, &plan, &coord_ids, &event.pubkey().to_hex())?;
                for id in plan.remove_ids.iter().chain(coord_ids.iter()) {
                    Self::delete_event(tx, &id.to_hex())?;
                }
                Self::insert_event(tx, event, now)
            }
            policy::PutDecision::Insert { replace_id, .. } => {
                if let Some(id) = replace_id {
                    Self::delete_event(tx, &id.to_hex())?;
                }
                Self::consume_pending(tx, &event.id().to_hex())?;
                Self::insert_event(tx, event, now)
            }
        }
    }

    fn purge_expired(tx: &Transaction<'_>, now: Timestamp) -> Result<()> {
        let now = ts_to_i64(now);
        tx.prepare_cached(
            "DELETE FROM tags WHERE event_id IN \
             (SELECT id FROM events WHERE expiration IS NOT NULL AND expiration <= ?)",
        )
        .map_err(backend)?
        .execute([now])
        .map_err(backend)?;
        tx.prepare_cached("DELETE FROM events WHERE expiration IS NOT NULL AND expiration <= ?")
            .map_err(backend)?
            .execute([now])
            .map_err(backend)?;
        Ok(())
    }

    /// The stored event at `coordinate`, if any.
    fn by_address(tx: &Transaction<'_>, coordinate: &str) -> Result<Option<Event>> {
        let mut stmt = tx
            .prepare_cached(
                "SELECT id, pubkey, kind, created_at, content, tags, sig FROM events \
                 WHERE address = ?",
            )
            .map_err(backend)?;
        let mut rows = stmt
            .query_map([coordinate], Self::row_to_cols)
            .map_err(backend)?;
        rows.next().map_or_else(
            || Ok(None),
            |row| {
                let (id, pk, kind, ca, content, tags, sig) = row.map_err(backend)?;
                decode_event_row(&id, &pk, kind, ca, &content, &tags, &sig).map(Some)
            },
        )
    }

    /// Persists a deletion plan's tombstones and bounded pending entries.
    fn persist_plan(
        tx: &Transaction<'_>,
        plan: &DeletionPlan,
        coord_ids: &[EventId],
        deleter: &str,
    ) -> Result<()> {
        for id in plan.remove_ids.iter().chain(coord_ids.iter()) {
            Self::put_tombstone(tx, "id", &id.to_hex(), deleter)?;
            Self::consume_pending(tx, &id.to_hex())?;
        }
        for (id, pubkey) in &plan.pending_ids {
            let covered: bool = tx
                .prepare_cached("SELECT 1 AS found FROM tombstones WHERE kind = 'id' AND key = ?")
                .map_err(backend)?
                .exists([id.to_hex()])
                .map_err(backend)?;
            if !covered {
                admit_pending_deletion(
                    tx,
                    &id.to_hex(),
                    &pubkey.to_hex(),
                    policy::MAX_PENDING_DELETIONS,
                )?;
            }
        }
        for (key, until) in &plan.coordinates {
            admit_tombstone(
                tx,
                "coord",
                &key.to_string(),
                &key.pubkey().to_hex(),
                policy::MAX_TOMBSTONES,
            )?;
            tx.prepare_cached(
                "UPDATE tombstones SET until = MAX(COALESCE(until, 0), ?) \
                 WHERE kind = 'coord' AND key = ?",
            )
            .map_err(backend)?
            .execute(params_from_iter([
                Value::from(ts_to_i64(*until)),
                Value::from(key.to_string()),
            ]))
            .map_err(backend)?;
        }
        Ok(())
    }

    fn consume_pending(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.prepare_cached("DELETE FROM pending_deletions WHERE id = ?")
            .map_err(backend)?
            .execute([id])
            .map_err(backend)?;
        Ok(())
    }

    fn put_tombstone(tx: &Transaction<'_>, kind: &str, key: &str, deleter: &str) -> Result<()> {
        admit_tombstone(tx, kind, key, deleter, policy::MAX_TOMBSTONES)?;
        Ok(())
    }

    /// Inserts one event row plus one `tags` row per single-letter tag —
    /// the `tags` column is the compact JSON form of the tag array.
    fn insert_event(tx: &Transaction<'_>, event: &Event, now: Timestamp) -> Result<()> {
        let tags_json = serde_json::to_string(event.tags())
            .map_err(|_| Error::Corrupt("event.tags serialize"))?;
        tx.prepare_cached(
            "INSERT INTO events (id, pubkey, kind, created_at, content, tags, sig, address, first_seen, expiration) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(backend)?
        .execute(params_from_iter([
            Value::from(event.id().to_hex()),
            Value::from(event.pubkey().to_hex()),
            Value::from(i64::from(event.kind().as_u16())),
            Value::from(ts_to_i64(event.created_at())),
            Value::from(event.content().to_owned()),
            Value::from(tags_json),
            Value::from(event.sig().to_hex()),
            policy::coordinate_of(event).map_or(Value::Null, |c| Value::from(c.to_string())),
            Value::from(ts_to_i64(now)),
            event.expiration().map_or(Value::Null, |at| Value::from(ts_to_i64(at))),
        ]))
        .map_err(backend)?;
        for tag in event.tags() {
            let name = tag.name();
            if name.len() != 1 {
                continue;
            }
            let Some(value) = tag.value() else {
                continue;
            };
            tx.prepare_cached(
                "INSERT INTO tags (event_id, name, value, created_at) VALUES (?, ?, ?, ?)",
            )
            .map_err(backend)?
            .execute(params_from_iter([
                Value::from(event.id().to_hex()),
                Value::from(name.to_owned()),
                Value::from(value.to_owned()),
                Value::from(ts_to_i64(event.created_at())),
            ]))
            .map_err(backend)?;
        }
        Ok(())
    }

    /// Deletes the event plus its tag rows — explicit, since a transaction
    /// may run where `ON DELETE CASCADE` never fires.
    fn delete_event(tx: &Transaction<'_>, id: &str) -> Result<usize> {
        tx.prepare_cached("DELETE FROM tags WHERE event_id = ?")
            .map_err(backend)?
            .execute([id])
            .map_err(backend)?;
        tx.prepare_cached("DELETE FROM events WHERE id = ?")
            .map_err(backend)?
            .execute([id])
            .map_err(backend)
    }

    /// Rows for every compiled plan of one filter, merged newest-first,
    /// deduplicated by id, and only then truncated to `limit`. `select` is a
    /// trusted internal column list interpreted by `read_row`, which returns
    /// the row's id, `created_at`, and payload.
    fn plan_rows<R>(
        conn: &Connection,
        filter: &Filter,
        select: &str,
        read_row: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<(String, i64, R)>,
        now: Timestamp,
    ) -> Result<Vec<(NegentropyItem, R)>> {
        let plans = compile_filter(filter);
        let limit = filter.get_limit();
        let tail = " ORDER BY created_at DESC, id ASC";
        let mut rows_all: Vec<(NegentropyItem, R)> = Vec::new();
        for plan in &plans {
            let mut wheres = plan.wheres.clone();
            wheres.push("(expiration IS NULL OR expiration > ?)".to_owned());
            let where_clause = format!(" WHERE {}", wheres.join(" AND "));
            let sql = if limit.is_some() {
                format!("SELECT {select} FROM events{where_clause}{tail} LIMIT ?")
            } else {
                format!("SELECT {select} FROM events{where_clause}{tail}")
            };
            let mut stmt = conn.prepare_cached(&sql).map_err(backend)?;
            let mut params = plan.params.clone();
            params.push(Value::from(ts_to_i64(now)));
            if let Some(l) = limit {
                params.push(Value::from(i64::try_from(l).unwrap_or(i64::MAX)));
            }
            let rows = stmt
                .query_map(params_from_iter(params), &read_row)
                .map_err(backend)?;
            for row in rows {
                let (id_hex, created_at, payload) = row.map_err(backend)?;
                let id = EventId::from_hex(&id_hex).map_err(|_| Error::Corrupt("events.id"))?;
                rows_all.push((
                    NegentropyItem {
                        created_at: ts_from_i64(created_at),
                        id,
                    },
                    payload,
                ));
            }
        }
        rows_all.sort_by(|a, b| {
            b.0.created_at
                .cmp(&a.0.created_at)
                .then_with(|| a.0.id.cmp(&b.0.id))
        });
        let mut seen: HashSet<EventId> = HashSet::new();
        let mut merged: Vec<(NegentropyItem, R)> = Vec::new();
        for row in rows_all {
            if seen.insert(row.0.id) {
                merged.push(row);
            }
        }
        if let Some(limit) = limit {
            merged.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        }
        Ok(merged)
    }

    /// One filter's rows: compiled plans merged deduped newest-first,
    /// truncated to `limit`, then decoded.
    fn filter_rows(conn: &Connection, filter: &Filter, now: Timestamp) -> Result<Vec<Event>> {
        let rows = Self::plan_rows(
            conn,
            filter,
            "id, pubkey, kind, created_at, content, tags, sig",
            |row| {
                let cols = Self::row_to_cols(row)?;
                Ok((cols.0.clone(), cols.3, cols))
            },
            now,
        )?;
        rows.into_iter()
            .map(|(_, (id, pubkey, kind, created_at, content, tags, sig))| {
                decode_event_row(&id, &pubkey, kind, created_at, &content, &tags, &sig)
            })
            .collect()
    }

    /// `(created_at, id)` items — the same selection and truncation as
    /// `filter_rows` without decoding the events.
    fn negentropy_rows(
        conn: &Connection,
        filter: &Filter,
        now: Timestamp,
    ) -> Result<Vec<NegentropyItem>> {
        let rows = Self::plan_rows(
            conn,
            filter,
            "id, created_at",
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, ())),
            now,
        )?;
        let mut items: Vec<NegentropyItem> = rows.into_iter().map(|row| row.0).collect();
        items.sort();
        Ok(items)
    }
}

#[expect(
    clippy::significant_drop_tightening,
    reason = "the lock guard must outlive the transaction or statements borrowed from it"
)]
impl EventStore for SqliteStore {
    fn put(&self, event: &Event) -> Result<PutOutcome> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = (self.clock)();
        let tx = conn.transaction().map_err(backend)?;
        Self::purge_expired(&tx, now)?;
        let lookup = Self::build_lookup(&tx, event)?;
        let decision = policy::decide_put(event, &lookup, now);
        let outcome = Self::outcome_of(&decision);
        Self::apply(&tx, event, decision, now)?;
        tx.commit().map_err(backend)?;
        Ok(outcome)
    }

    fn put_many(&self, events: &[Event]) -> Result<Vec<PutOutcome>> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = (self.clock)();
        let tx = conn.transaction().map_err(backend)?;
        Self::purge_expired(&tx, now)?;
        let mut results = Vec::with_capacity(events.len());
        for event in events {
            let lookup = Self::build_lookup(&tx, event)?;
            let decision = policy::decide_put(event, &lookup, now);
            results.push(Self::outcome_of(&decision));
            Self::apply(&tx, event, decision, now)?;
        }
        tx.commit().map_err(backend)?;
        Ok(results)
    }

    fn get(&self, id: &EventId) -> Result<Option<Event>> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, pubkey, kind, created_at, content, tags, sig FROM events \
                 WHERE id = ? AND (expiration IS NULL OR expiration > ?)",
            )
            .map_err(backend)?;
        let mut rows = stmt
            .query_map(
                params_from_iter([
                    Value::from(id.to_hex()),
                    Value::from(ts_to_i64((self.clock)())),
                ]),
                Self::row_to_cols,
            )
            .map_err(backend)?;
        rows.next().map_or_else(
            || Ok(None),
            |row| {
                let (eid, pk, kind, ca, content, tags, sig) = row.map_err(backend)?;
                decode_event_row(&eid, &pk, kind, ca, &content, &tags, &sig).map(Some)
            },
        )
    }

    fn first_seen_at(&self, id: &EventId) -> Result<Option<Timestamp>> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn
            .prepare_cached("SELECT first_seen FROM events WHERE id = ? AND (expiration IS NULL OR expiration > ?)")
            .map_err(backend)?;
        let mut rows = stmt
            .query_map(
                params_from_iter([
                    Value::from(id.to_hex()),
                    Value::from(ts_to_i64((self.clock)())),
                ]),
                |row| row.get::<_, i64>(0),
            )
            .map_err(backend)?;
        rows.next().map_or_else(
            || Ok(None),
            |row| row.map(|v| Some(ts_from_i64(v))).map_err(backend),
        )
    }

    fn query(&self, filters: &[Filter]) -> Result<Vec<Event>> {
        for filter in filters {
            policy::admit_filter(filter)?;
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut seen: HashSet<EventId> = HashSet::new();
        let mut out: Vec<Event> = Vec::new();
        for filter in filters {
            out.extend(
                Self::filter_rows(&conn, filter, (self.clock)())?
                    .into_iter()
                    .filter(|event| seen.insert(event.id())),
            );
        }
        out.sort_by(Event::cmp_newest_first);
        Ok(out)
    }

    fn count(&self, filters: &[Filter]) -> Result<usize> {
        for filter in filters {
            policy::admit_filter(filter)?;
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut seen: HashSet<EventId> = HashSet::new();
        for filter in filters {
            seen.extend(
                Self::filter_rows(&conn, filter, (self.clock)())?
                    .into_iter()
                    .map(|e| e.id()),
            );
        }
        Ok(seen.len())
    }

    fn negentropy_items(&self, filter: &Filter) -> Result<Vec<NegentropyItem>> {
        policy::admit_filter(filter)?;
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::negentropy_rows(&conn, filter, (self.clock)())
    }

    fn remove(&self, ids: &[EventId]) -> Result<usize> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction().map_err(backend)?;
        Self::purge_expired(&tx, (self.clock)())?;
        let mut removed = 0usize;
        for id in ids {
            removed += Self::delete_event(&tx, &id.to_hex())?;
            Self::put_tombstone(
                &tx,
                "id",
                &id.to_hex(),
                &PublicKey::from_bytes([0; 32]).to_hex(),
            )?;
            Self::consume_pending(&tx, &id.to_hex())?;
        }
        tx.commit().map_err(backend)?;
        Ok(removed)
    }

    fn clear(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute_batch(
            "DELETE FROM tags; DELETE FROM events; DELETE FROM tombstones; \
             DELETE FROM pending_deletions; DELETE FROM outbox_bounds;",
        )
        .map_err(backend)
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::missing_assert_message,
    clippy::excessive_nesting,
    clippy::indexing_slicing,
    reason = "vector assertions build synthetic rows directly"
)]
mod tests {
    use super::{SCHEMA_SQL, admit_pending_deletion};
    use rusqlite::Connection;

    #[test]
    fn sqlite_pending_deletion_admission_vectors() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/pending-deletions.json")).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(SCHEMA_SQL).unwrap();
            for op in case["ops"].as_array().unwrap() {
                match op["op"].as_str().unwrap() {
                    "insert" => {
                        let tx = conn.unchecked_transaction().unwrap();
                        let got = admit_pending_deletion(
                            &tx,
                            op["id"].as_str().unwrap(),
                            op["pubkey"].as_str().unwrap(),
                            case["cap"].as_u64().unwrap() as usize,
                        )
                        .unwrap();
                        tx.commit().unwrap();
                        let want = if op["evicted"].is_null() {
                            None
                        } else {
                            Some((
                                op["evicted"]["id"].as_str().unwrap().to_owned(),
                                op["evicted"]["pubkey"].as_str().unwrap().to_owned(),
                            ))
                        };
                        assert_eq!(got, want, "{name} insert");
                    }
                    "removeId" => {
                        let mut stmt = conn
                            .prepare(
                                "SELECT pubkey FROM pending_deletions WHERE id = ? ORDER BY pubkey",
                            )
                            .unwrap();
                        let got: Vec<String> = stmt
                            .query_map([op["id"].as_str().unwrap()], |row| row.get(0))
                            .unwrap()
                            .map(Result::unwrap)
                            .collect();
                        drop(stmt);
                        conn.execute(
                            "DELETE FROM pending_deletions WHERE id = ?",
                            [op["id"].as_str().unwrap()],
                        )
                        .unwrap();
                        let want: Vec<String> = op["removed"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|value| value.as_str().unwrap().to_owned())
                            .collect();
                        assert_eq!(got, want, "{name} removeId");
                    }
                    other => panic!("unknown op {other}"),
                }
            }
            let mut stmt = conn
                .prepare("SELECT id, pubkey FROM pending_deletions ORDER BY id, pubkey")
                .unwrap();
            let got: Vec<(String, String)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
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
    fn sqlite_tombstone_admission_vectors() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/tombstones.json")).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(SCHEMA_SQL).unwrap();
            for op in case["ops"].as_array().unwrap() {
                let kind = if op["op"] == "id" { "id" } else { "coord" };
                let got = {
                    let tx = conn.unchecked_transaction().unwrap();
                    let got = super::admit_tombstone(
                        &tx,
                        kind,
                        op["key"].as_str().unwrap(),
                        op["deleter"].as_str().unwrap(),
                        case["cap"].as_u64().unwrap() as usize,
                    )
                    .unwrap();
                    if kind == "coord" {
                        tx.execute(
                            "UPDATE tombstones SET until = MAX(COALESCE(until, 0), ?) \
                             WHERE kind = 'coord' AND key = ?",
                            rusqlite::params![
                                i64::try_from(op["until"].as_u64().unwrap()).unwrap(),
                                op["key"].as_str().unwrap()
                            ],
                        )
                        .unwrap();
                    }
                    tx.commit().unwrap();
                    got
                };
                let got = got.map(|(evicted_kind, key, deleter)| {
                    serde_json::json!({"kind": evicted_kind, "key": key, "deleter": deleter})
                });
                assert_eq!(
                    got.unwrap_or(serde_json::Value::Null),
                    op["evicted"],
                    "{name} eviction"
                );
            }
            let mut stmt = conn
                .prepare("SELECT kind, key, deleter, seq, until FROM tombstones ORDER BY seq")
                .unwrap();
            let got: Vec<serde_json::Value> = stmt
                .query_map([], |row| {
                    let kind: String = row.get(0)?;
                    let mut value = serde_json::json!({
                        "kind": kind,
                        "key": row.get::<_, String>(1)?,
                        "deleter": row.get::<_, String>(2)?,
                        "seq": row.get::<_, i64>(3)?,
                    });
                    if kind == "coord" {
                        value["until"] = serde_json::json!(row.get::<_, i64>(4)?);
                    }
                    Ok(value)
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(
                serde_json::Value::Array(got),
                serde_json::Value::Array(case["final"].as_array().unwrap().clone()),
                "{name} final"
            );
        }
    }
}
