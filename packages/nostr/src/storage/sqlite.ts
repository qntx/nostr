// oxlint-disable eslint/no-await-in-loop -- SqlDriver statements are issued sequentially; drivers are not required to support overlapping statements on one connection
import { compareEventsDesc, itemCompare, sortEvents } from "../core/event.ts";
import type { Event } from "../core/event.ts";
import { canonicalizeFilter, filterTagConditions } from "../core/filter.ts";
import type { Filter } from "../core/filter.ts";
import { parseJson } from "../core/json.ts";
import { Kind } from "../core/kind.ts";
import { SerialQueue } from "../core/serial.ts";
import {
  eventAddress,
  eventExpiration,
  formatEventAddress,
  parseEventAddress,
} from "../core/tag.ts";
import { nowSeconds } from "../core/util.ts";
import { MAX_PENDING_DELETIONS, MAX_TOMBSTONES } from "./deletion.ts";
import type { DeletionPlan } from "./deletion.ts";
import { StorageError, toStorageError } from "./error.ts";
import { decidePut } from "./put.ts";
import type { PutDecision, PutLookup } from "./put.ts";
import { IN_CHUNK, admitFilter, matchesNothing } from "./query.ts";
import type { EventStore, NegentropyItem, OutboxBound, PutResult } from "./types.ts";

/** Value bindable to a SQLite statement parameter. */
// oxlint-disable-next-line typescript/no-restricted-types -- SQL NULL is a first-class bind value
export type SqlValue = string | number | null | Uint8Array;

/**
 * Minimal async SQLite driver surface.
 *
 * `transaction` must serialize `fn` exclusively — no interleaved statements from other callers may
 * run while the callback transaction is active. It commits when `fn` resolves and rolls back when
 * `fn` rejects.
 *
 * The store always issues statements sequentially — a driver never sees a second `exec`/`run`/`all`
 * start before the previous one settles, inside or outside a transaction — so drivers need not
 * support overlapping statements on one connection.
 *
 * The store does not rely on per-connection PRAGMAs: tag rows are deleted explicitly, so `PRAGMA
 * foreign_keys` may be off on any connection (including transaction connections).
 *
 * `expo-sqlite` maps onto this interface without changes to query code. Note that
 * `withExclusiveTransactionAsync` resolves `void` and statements inside the exclusive transaction
 * must run on the `txn` connection passed to its callback, not on `db` — the result is captured
 * out-of-band:
 *
 * ```ts
 * const toDriver = (db: SQLiteDatabase): SqlDriver => ({
 *   exec: (sql) => db.execAsync(sql),
 *   run: async (sql, params = []) => ({
 *     changes: (await db.runAsync(sql, [...params])).changes,
 *   }),
 *   all: (sql, params = []) => db.getAllAsync(sql, [...params]),
 *   transaction: async (fn) => {
 *     let result!: Awaited<ReturnType<typeof fn>>;
 *     await db.withExclusiveTransactionAsync(async (txn) => {
 *       result = await fn(toDriver(txn));
 *     });
 *     return result;
 *   },
 * });
 * ```
 */
export type SqlDriver = {
  /** Execute SQL without parameters (DDL, PRAGMA, multi-statement batches). */
  exec: (sql: string) => Promise<void>;
  /** Run a statement; resolves with the number of changed rows. */
  run: (sql: string, params?: ReadonlyArray<SqlValue>) => Promise<{ changes: number }>;
  /** Run a query; resolves with all result rows. */
  all: <Row>(sql: string, params?: ReadonlyArray<SqlValue>) => Promise<Row[]>;
  /** Run `fn` inside an exclusive transaction; commit on resolve, roll back on reject. */
  transaction: <T>(fn: (tx: SqlDriver) => Promise<T>) => Promise<T>;
};

// Bump on any schema change: a database whose user_version does not match is
// dropped and recreated, not migrated (the stores are caches of relay data).
const SCHEMA_VERSION = 4;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  pubkey TEXT NOT NULL,
  kind INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  content TEXT NOT NULL,
  tags TEXT NOT NULL,
  sig TEXT NOT NULL,
  address TEXT,
  first_seen INTEGER NOT NULL,
  expiration INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS events_address
  ON events(address) WHERE address IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_expiration
  ON events(expiration) WHERE expiration IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_kind_created ON events(kind, created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_pubkey_kind_created
  ON events(pubkey, kind, created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_pubkey_created ON events(pubkey, created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_created ON events(created_at DESC, id);
CREATE TABLE IF NOT EXISTS tags (
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tags_name_value_created
  ON tags(name, value, created_at DESC);
CREATE INDEX IF NOT EXISTS tags_event_id ON tags(event_id);
CREATE TABLE IF NOT EXISTS tombstones (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN ('id', 'coord')),
  key TEXT NOT NULL,
  deleter TEXT NOT NULL,
  until INTEGER,
  UNIQUE(kind, key)
);
CREATE INDEX IF NOT EXISTS tombstones_deleter_seq
  ON tombstones(deleter, seq);
CREATE TABLE IF NOT EXISTS tombstone_deleters (
  deleter TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  oldest_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tombstone_deleters_rank
  ON tombstone_deleters(count, oldest_seq);
CREATE TABLE IF NOT EXISTS tombstone_total (
  total INTEGER NOT NULL
);
INSERT INTO tombstone_total (total)
  SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM tombstone_total);
CREATE TRIGGER IF NOT EXISTS tombstones_insert
  AFTER INSERT ON tombstones
BEGIN
  INSERT INTO tombstone_deleters (deleter, count, oldest_seq)
    VALUES (NEW.deleter, 1, NEW.seq)
    ON CONFLICT(deleter) DO UPDATE SET count = count + 1;
  UPDATE tombstone_total SET total = total + 1;
END;
CREATE TRIGGER IF NOT EXISTS tombstones_delete
  AFTER DELETE ON tombstones
BEGIN
  UPDATE tombstone_deleters
    SET count = count - 1,
        oldest_seq = COALESCE(
          (SELECT MIN(seq) FROM tombstones WHERE deleter = OLD.deleter),
          oldest_seq)
    WHERE deleter = OLD.deleter;
  DELETE FROM tombstone_deleters WHERE deleter = OLD.deleter AND count = 0;
  UPDATE tombstone_total SET total = total - 1;
END;
CREATE TABLE IF NOT EXISTS pending_deletions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL,
  pubkey TEXT NOT NULL,
  UNIQUE(id, pubkey)
);
CREATE INDEX IF NOT EXISTS pending_deletions_pubkey_seq
  ON pending_deletions(pubkey, seq);
CREATE TABLE IF NOT EXISTS pending_deleters (
  pubkey TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  oldest_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_deleters_rank
  ON pending_deleters(count, oldest_seq);
CREATE TABLE IF NOT EXISTS pending_total (
  total INTEGER NOT NULL
);
INSERT INTO pending_total (total)
  SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM pending_total);
CREATE TRIGGER IF NOT EXISTS pending_deletions_insert
  AFTER INSERT ON pending_deletions
BEGIN
  INSERT INTO pending_deleters (pubkey, count, oldest_seq)
    VALUES (NEW.pubkey, 1, NEW.seq)
    ON CONFLICT(pubkey) DO UPDATE SET count = count + 1;
  UPDATE pending_total SET total = total + 1;
END;
CREATE TRIGGER IF NOT EXISTS pending_deletions_delete
  AFTER DELETE ON pending_deletions
BEGIN
  UPDATE pending_deleters
    SET count = count - 1,
        oldest_seq = COALESCE(
          (SELECT MIN(seq) FROM pending_deletions WHERE pubkey = OLD.pubkey),
          oldest_seq)
    WHERE pubkey = OLD.pubkey;
  DELETE FROM pending_deleters WHERE pubkey = OLD.pubkey AND count = 0;
  UPDATE pending_total SET total = total - 1;
END;
CREATE TABLE IF NOT EXISTS outbox_bounds (
  pubkey TEXT NOT NULL,
  kind INTEGER NOT NULL,
  oldest INTEGER NOT NULL,
  newest INTEGER NOT NULL,
  PRIMARY KEY(pubkey, kind)
);
`;

// Dropping a table also drops its indexes. Child tables go before `events`
// so the drop is safe under `PRAGMA foreign_keys`.
const DROP_SQL = `
DROP TABLE IF EXISTS tags;
DROP TABLE IF EXISTS tombstones;
DROP TABLE IF EXISTS tombstone_deleters;
DROP TABLE IF EXISTS tombstone_total;
DROP TABLE IF EXISTS pending_deletions;
DROP TABLE IF EXISTS pending_deleters;
DROP TABLE IF EXISTS pending_total;
DROP TABLE IF EXISTS outbox_bounds;
DROP TABLE IF EXISTS events;
`;

type EventRow = {
  id: string;
  pubkey: string;
  kind: number;
  created_at: number;
  content: string;
  tags: string;
  sig: string;
};

type TombstoneKind = "id" | "coord";

function parseStoredTags(text: string): string[][] {
  const parsed = parseJson(text);
  if (parsed === undefined) {
    throw new SyntaxError("invalid stored event tags JSON");
  }
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the tags column is written by #insertEvent as JSON.stringify(event.tags)
  return parsed as string[][];
}

function rowToEvent(row: EventRow): Event {
  // Key order mirrors finalizeEvent's canonical construction so a round-trip
  // through the store JSON-equals the originally signed object.
  return {
    kind: row.kind,
    tags: parseStoredTags(row.tags),
    content: row.content,
    created_at: row.created_at,
    pubkey: row.pubkey,
    id: row.id,
    sig: row.sig,
  };
}

function chunkValues<T>(values: ReadonlyArray<T>): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < values.length; i += IN_CHUNK) {
    chunks.push(values.slice(i, i + IN_CHUNK));
  }
  return chunks;
}

function inClause(column: string, count: number): string {
  return `${column} IN (${Array.from({ length: count }, () => "?").join(",")})`;
}

/** Test-only export: admit one pending deletion row and apply the fair-share cap. */
export async function admitPendingDeletion(
  tx: SqlDriver,
  id: string,
  pubkey: string,
  cap: number,
): Promise<{ inserted: boolean; evicted: { id: string; pubkey: string } | undefined }> {
  const inserted = await tx.run(
    `INSERT OR IGNORE INTO pending_deletions (id, pubkey) VALUES (?, ?)`,
    [id, pubkey],
  );
  if (inserted.changes === 0) {
    return { inserted: false, evicted: undefined };
  }
  const totals = await tx.all<{ total: number }>(`SELECT total FROM pending_total`);
  if ((totals[0]?.total ?? 0) <= cap) {
    return { inserted: true, evicted: undefined };
  }
  const victims = await tx.all<{ pubkey: string }>(
    `SELECT pubkey FROM pending_deleters ORDER BY count DESC, oldest_seq DESC LIMIT 1`,
  );
  const victim = victims[0]?.pubkey;
  if (victim === undefined) {
    return { inserted: true, evicted: undefined };
  }
  const rows = await tx.all<{ id: string; seq: number }>(
    `SELECT id, seq FROM pending_deletions WHERE pubkey = ? ORDER BY seq LIMIT 1`,
    [victim],
  );
  const [oldest] = rows;
  if (oldest === undefined) {
    return { inserted: true, evicted: undefined };
  }
  await tx.run(`DELETE FROM pending_deletions WHERE seq = ?`, [oldest.seq]);
  return { inserted: true, evicted: { id: oldest.id, pubkey: victim } };
}

/** Test-only export: admit one direct tombstone row and apply the fair-share cap. */
export async function admitTombstone(
  tx: SqlDriver,
  kind: TombstoneKind,
  key: string,
  deleter: string,
  cap: number,
): Promise<{
  inserted: boolean;
  evicted: { kind: TombstoneKind; key: string; deleter: string } | undefined;
}> {
  const inserted = await tx.run(
    `INSERT OR IGNORE INTO tombstones (kind, key, deleter) VALUES (?, ?, ?)`,
    [kind, key, deleter],
  );
  if (inserted.changes === 0) {
    return { inserted: false, evicted: undefined };
  }
  const totals = await tx.all<{ total: number }>(`SELECT total FROM tombstone_total`);
  if ((totals[0]?.total ?? 0) <= cap) {
    return { inserted: true, evicted: undefined };
  }
  const victims = await tx.all<{ deleter: string }>(
    `SELECT deleter FROM tombstone_deleters ORDER BY count DESC, oldest_seq DESC LIMIT 1`,
  );
  const victim = victims[0]?.deleter;
  if (victim === undefined) {
    return { inserted: true, evicted: undefined };
  }
  const rows = await tx.all<{ kind: TombstoneKind; key: string; seq: number }>(
    `SELECT kind, key, seq FROM tombstones WHERE deleter = ? ORDER BY seq LIMIT 1`,
    [victim],
  );
  const [oldest] = rows;
  if (oldest === undefined) {
    return { inserted: true, evicted: undefined };
  }
  await tx.run(`DELETE FROM tombstones WHERE seq = ?`, [oldest.seq]);
  return { inserted: true, evicted: { kind: oldest.kind, key: oldest.key, deleter: victim } };
}

/** One query variant of a filter: WHERE terms and bound params. */
type FilterPlan = {
  wheres: string[];
  params: SqlValue[];
};

/**
 * Compile one NIP-01 filter into query variants. `IN` lists are chunked so a variant never binds
 * more than {@link IN_CHUNK} values per list; variants are the cartesian product of chunks across
 * constrained fields. Multi-letter `#` keys are not NIP-01 tag conditions and are skipped, exactly
 * like `matchFilter`. List fields are never empty — the normalizer rejects them first.
 */
function compileFilter(filter: Filter): FilterPlan[] {
  const f = canonicalizeFilter(filter);
  const variants: FilterPlan[][] = [];
  const pushIn = (values: ReadonlyArray<SqlValue>, clause: (n: number) => string) => {
    variants.push(
      chunkValues(values).map((chunk) => ({
        wheres: [clause(chunk.length)],
        params: [...chunk],
      })),
    );
  };

  if (f.ids) {
    pushIn(f.ids, (n) => inClause("id", n));
  }
  if (f.authors) {
    pushIn(f.authors, (n) => inClause("pubkey", n));
  }
  if (f.kinds) {
    pushIn(f.kinds, (n) => inClause("kind", n));
  }
  if (f.since !== undefined) {
    variants.push([{ wheres: ["created_at >= ?"], params: [f.since] }]);
  }
  if (f.until !== undefined) {
    variants.push([{ wheres: ["created_at <= ?"], params: [f.until] }]);
  }

  for (const { name, values } of filterTagConditions(f)) {
    variants.push(
      chunkValues(values).map((chunk) => ({
        wheres: [
          `EXISTS (SELECT 1 FROM tags t WHERE t.event_id = events.id ` +
            `AND t.name = ? AND ${inClause("t.value", chunk.length)})`,
        ],
        params: [name, ...chunk],
      })),
    );
  }

  const plans: FilterPlan[] = [{ wheres: [], params: [] }];
  for (const field of variants) {
    const next: FilterPlan[] = [];
    for (const plan of plans) {
      for (const variant of field) {
        next.push({
          wheres: [...plan.wheres, ...variant.wheres],
          params: [...plan.params, ...variant.params],
        });
      }
    }
    plans.length = 0;
    plans.push(...next);
  }
  return plans;
}

/** Physically delete rows whose inclusive NIP-40 expiration has passed. */
async function purgeExpiredEvents(tx: SqlDriver, now: number): Promise<void> {
  await tx.run(
    `DELETE FROM tags WHERE event_id IN (
       SELECT id FROM events WHERE expiration IS NOT NULL AND expiration <= ?
     )`,
    [now],
  );
  await tx.run(`DELETE FROM events WHERE expiration IS NOT NULL AND expiration <= ?`, [now]);
}

/** Options for {@link SqliteEventStore}. */
export type SqliteEventStoreOptions = {
  /** Store clock in unix seconds, used for NIP-40 expiry and `firstSeenAt`. Default wall clock. */
  now?: (() => number) | undefined;
};

/**
 * SQLite-backed {@link EventStore} for React Native (`expo-sqlite`, `op-sqlite`) and desktop
 * runtimes. Same semantics as {@link MemoryEventStore} and {@link IndexedDbEventStore}: identical
 * `decidePut` insertion policy, NIP-09 tombstones, and filter handling, with the database — not
 * in-memory caches — as the source of truth.
 *
 * Construct via {@link SqliteEventStore.open}; writes are serialized and run inside an exclusive
 * driver transaction.
 *
 * Rows read back from SQLite are not re-verified: the database file is trusted local state, and
 * protecting it is the embedding application's responsibility.
 */
export class SqliteEventStore implements EventStore {
  readonly #driver: SqlDriver;
  readonly #writeQueue = new SerialQueue();
  readonly #now: () => number;

  private constructor(driver: SqlDriver, now: () => number) {
    this.#driver = driver;
    this.#now = now;
  }

  /**
   * Create the schema on first use and return a ready store. A newer `user_version` rejects with
   * `StorageError` code `"unsupported-schema"` before any write; an older cache schema is dropped
   * and recreated.
   */
  static async open(driver: SqlDriver, opts?: SqliteEventStoreOptions): Promise<SqliteEventStore> {
    const store = new SqliteEventStore(driver, opts?.now ?? nowSeconds);
    await store.#migrate();
    return store;
  }

  async #migrate(): Promise<void> {
    try {
      const rows = await this.#driver.all<{ user_version: number }>("PRAGMA user_version");
      const version = rows[0]?.user_version ?? 0;
      if (version === SCHEMA_VERSION) {
        return;
      }
      if (version > SCHEMA_VERSION) {
        throw new StorageError(
          `unsupported SQLite schema version ${version}; this build supports ${SCHEMA_VERSION}`,
          { code: "unsupported-schema" },
        );
      }
      await this.#driver.transaction(async (tx) => {
        if (version !== 0) {
          await tx.exec(DROP_SQL);
        }
        await tx.exec(SCHEMA_SQL);
        await tx.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
      });
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async put(event: Event): Promise<PutResult> {
    const results = await this.putMany([event]);
    const result = results.at(0);
    if (result === undefined) {
      throw toStorageError(new Error("putMany returned no result"));
    }
    return result;
  }

  async putMany(events: ReadonlyArray<Event>): Promise<PutResult[]> {
    if (events.length === 0) {
      return [];
    }
    return this.#writeQueue.run(async () => {
      try {
        return await this.#driver.transaction(async (tx) => this.#putAllInTx(tx, events));
      } catch (error) {
        throw toStorageError(error);
      }
    });
  }

  async #putAllInTx(tx: SqlDriver, batch: ReadonlyArray<Event>): Promise<PutResult[]> {
    const now = this.#now();
    await purgeExpiredEvents(tx, now);
    const results: PutResult[] = [];
    for (const event of batch) {
      const lookup = await this.#buildLookup(tx, event);
      const decision = decidePut(event, lookup, now);
      await this.#applyDecision(tx, decision);
      results.push(decision.result);
    }
    return results;
  }

  async #buildLookup(tx: SqlDriver, event: Event): Promise<PutLookup> {
    const byId = new Map<string, Event>();
    const idList = [event.id];
    if (event.kind === Kind.EventDeletion) {
      for (const tag of event.tags) {
        if (tag[0] === "e" && tag[1] !== undefined && tag[1] !== "") {
          idList.push(tag[1].toLowerCase());
        }
      }
    }
    for (const row of await this.#eventRowsByIds(tx, idList)) {
      byId.set(row.id, row);
    }

    const byAddress = new Map<string, { id: string; created_at: number }>();
    const addressList: string[] = [];
    const seenAddresses = new Set<string>();
    const ownAddress = eventAddress(event);
    if (ownAddress !== undefined) {
      addressList.push(ownAddress);
      seenAddresses.add(ownAddress);
    }
    if (event.kind === Kind.EventDeletion) {
      for (const tag of event.tags) {
        if (tag[0] !== "a" || tag[1] === undefined || tag[1] === "") {
          continue;
        }
        const coord = parseEventAddress(tag[1]);
        if (coord === undefined) {
          continue;
        }
        const key = formatEventAddress(coord.kind, coord.pubkey, coord.identifier);
        if (!seenAddresses.has(key)) {
          seenAddresses.add(key);
          addressList.push(key);
        }
      }
    }
    const addressRows: Array<{ address: string; id: string; created_at: number }> = [];
    for (const chunk of chunkValues(addressList)) {
      addressRows.push(
        ...(await tx.all<{ address: string; id: string; created_at: number }>(
          `SELECT address, id, created_at FROM events
           WHERE ${inClause("address", chunk.length)}`,
          chunk,
        )),
      );
    }
    for (const row of addressRows) {
      byAddress.set(row.address, { id: row.id, created_at: row.created_at });
    }

    const idTombstones = await tx.all<{ found: number }>(
      `SELECT 1 AS found FROM tombstones WHERE kind = 'id' AND key = ?`,
      [event.id],
    );
    const pendingRows = await tx.all<{ found: number }>(
      `SELECT 1 AS found FROM pending_deletions WHERE id = ? AND pubkey = ?`,
      [event.id, event.pubkey],
    );
    const coordinateRows =
      ownAddress === undefined
        ? []
        : await tx.all<{ until: number }>(
            `SELECT until FROM tombstones WHERE kind = 'coord' AND key = ?`,
            [ownAddress],
          );

    return {
      isDeleted: () => idTombstones.length > 0,
      isPending: () => pendingRows.length > 0,
      coordinateUntil: () => coordinateRows[0]?.until,
      getById: (id) => byId.get(id),
      getReplaceable: (address) => byAddress.get(address),
    };
  }

  async #eventRowsByIds(tx: SqlDriver, ids: ReadonlyArray<string>): Promise<Event[]> {
    const events: Event[] = [];
    for (const chunk of chunkValues(ids)) {
      const rows = await tx.all<EventRow>(
        `SELECT id, pubkey, kind, created_at, content, tags, sig FROM events
         WHERE ${inClause("id", chunk.length)}`,
        chunk,
      );
      for (const row of rows) {
        events.push(rowToEvent(row));
      }
    }
    return events;
  }

  async #applyDecision(tx: SqlDriver, d: PutDecision): Promise<void> {
    switch (d.action) {
      case "skip":
        return;
      case "tombstone":
        await this.#putTombstone(tx, "id", d.event.id, d.event.pubkey);
        await this.#consumePending(tx, d.event.id);
        return;
      case "delete":
        await this.#consumePending(tx, d.event.id);
        await this.#persistPlan(tx, d.plan, d.coordIds, d.event.pubkey);
        for (const id of [...d.plan.removeIds, ...d.coordIds]) {
          await this.#deleteEvent(tx, id);
        }
        await this.#insertEvent(tx, d.event);
        return;
      case "insert":
        if (d.replaceId !== undefined) {
          await this.#deleteEvent(tx, d.replaceId);
        }
        await this.#consumePending(tx, d.event.id);
        await this.#insertEvent(tx, d.event);
    }
  }

  /** Persist a deletion plan's tombstones and bounded pending entries. */
  async #persistPlan(
    tx: SqlDriver,
    plan: DeletionPlan,
    coordIds: ReadonlyArray<string>,
    deleter: string,
  ): Promise<void> {
    for (const id of [...plan.removeIds, ...coordIds]) {
      await this.#putTombstone(tx, "id", id, deleter);
      await this.#consumePending(tx, id);
    }
    for (const p of plan.pendingIds) {
      const covered = await tx.all<{ found: number }>(
        `SELECT 1 AS found FROM tombstones WHERE kind = 'id' AND key = ?`,
        [p.id],
      );
      if (covered.length === 0) {
        await admitPendingDeletion(tx, p.id, p.pubkey, MAX_PENDING_DELETIONS);
      }
    }
    for (const c of plan.coordinates) {
      await admitTombstone(
        tx,
        "coord",
        c.key,
        parseEventAddress(c.key)?.pubkey ?? deleter,
        MAX_TOMBSTONES,
      );
      await tx.run(
        `UPDATE tombstones SET until = MAX(COALESCE(until, 0), ?) WHERE kind = 'coord' AND key = ?`,
        [c.until, c.key],
      );
    }
  }

  async #consumePending(tx: SqlDriver, id: string): Promise<void> {
    await tx.run(`DELETE FROM pending_deletions WHERE id = ?`, [id]);
  }

  async #putTombstone(
    tx: SqlDriver,
    kind: TombstoneKind,
    key: string,
    deleter: string,
  ): Promise<void> {
    await admitTombstone(tx, kind, key, deleter, MAX_TOMBSTONES);
  }

  async #insertEvent(tx: SqlDriver, event: Event): Promise<void> {
    await tx.run(
      `INSERT INTO events (id, pubkey, kind, created_at, content, tags, sig, address, first_seen, expiration)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        event.id,
        event.pubkey,
        event.kind,
        event.created_at,
        event.content,
        JSON.stringify(event.tags),
        event.sig,
        eventAddress(event) ?? null,
        this.#now(),
        eventExpiration(event) ?? null,
      ],
    );
    for (const tag of event.tags) {
      if (tag[0] === undefined || tag[1] === undefined || tag[0].length !== 1) {
        continue;
      }
      await tx.run(`INSERT INTO tags (event_id, name, value, created_at) VALUES (?, ?, ?, ?)`, [
        event.id,
        tag[0],
        tag[1],
        event.created_at,
      ]);
    }
  }

  async #deleteEvent(tx: SqlDriver, id: string): Promise<number> {
    // Explicit: a transaction may run on a connection where foreign_keys is off
    // (expo-sqlite's withExclusiveTransactionAsync), where ON DELETE CASCADE never fires.
    await tx.run(`DELETE FROM tags WHERE event_id = ?`, [id]);
    const result = await tx.run(`DELETE FROM events WHERE id = ?`, [id]);
    return result.changes;
  }

  async get(id: string): Promise<Event | undefined> {
    try {
      const rows = await this.#driver.all<EventRow>(
        `SELECT id, pubkey, kind, created_at, content, tags, sig FROM events
         WHERE id = ? AND (expiration IS NULL OR expiration > ?)`,
        [id.toLowerCase(), this.#now()],
      );
      const row = rows.at(0);
      return row === undefined ? undefined : rowToEvent(row);
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async firstSeenAt(id: string): Promise<number | undefined> {
    try {
      const rows = await this.#driver.all<{ first_seen: number }>(
        `SELECT first_seen FROM events WHERE id = ? AND (expiration IS NULL OR expiration > ?)`,
        [id.toLowerCase(), this.#now()],
      );
      return rows.at(0)?.first_seen;
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async query(filters: ReadonlyArray<Filter>): Promise<Event[]> {
    try {
      for (const filter of filters) {
        admitFilter(filter);
      }
      const now = this.#now();
      const perFilter: Event[][] = [];
      for (const filter of filters) {
        perFilter.push(await this.#filterRows(filter, "*", now));
      }
      const seen = new Set<string>();
      const events: Event[] = [];
      for (const rows of perFilter) {
        for (const event of rows) {
          if (seen.has(event.id)) {
            continue;
          }
          seen.add(event.id);
          events.push(event);
        }
      }
      return sortEvents(events);
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async count(filters: ReadonlyArray<Filter>): Promise<number> {
    try {
      for (const filter of filters) {
        admitFilter(filter);
      }
      const now = this.#now();
      const perFilter: NegentropyItem[][] = [];
      for (const filter of filters) {
        perFilter.push(await this.#filterRows(filter, "id, created_at", now));
      }
      const seen = new Set<string>();
      for (const rows of perFilter) {
        for (const row of rows) {
          seen.add(row.id);
        }
      }
      return seen.size;
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async negentropyItems(filter: Filter): Promise<NegentropyItem[]> {
    try {
      admitFilter(filter);
      const items = await this.#filterRows(filter, "id, created_at", this.#now());
      return [...items].sort(itemCompare);
    } catch (error) {
      throw toStorageError(error);
    }
  }

  /**
   * Rows matching one filter, deduped, newest-first, with `limit` applied. `select` is a trusted
   * column list for the projection.
   */
  async #filterRows(filter: Filter, select: "*", now: number): Promise<Event[]>;
  async #filterRows(
    filter: Filter,
    select: "id, created_at",
    now: number,
  ): Promise<NegentropyItem[]>;
  async #filterRows(
    filter: Filter,
    select: "*" | "id, created_at",
    now: number,
  ): Promise<Event[] | NegentropyItem[]> {
    if (matchesNothing(filter)) {
      return [];
    }
    const plans = compileFilter(filter);

    if (select === "*") {
      const merged = await this.#planRows<EventRow>(plans, "*", filter.limit, now);
      return merged.map(rowToEvent);
    }
    return this.#planRows<NegentropyItem>(plans, "id, created_at", filter.limit, now);
  }

  /** Rows for the compiled plans of one filter, deduped newest-first, `limit` applied. */
  async #planRows<Row extends { id: string; created_at: number }>(
    plans: ReadonlyArray<FilterPlan>,
    select: string,
    limit: number | undefined,
    now: number,
  ): Promise<Row[]> {
    const tail = ` ORDER BY created_at DESC, id ASC${limit === undefined ? "" : " LIMIT ?"}`;
    const perPlan: Row[][] = [];
    for (const plan of plans) {
      const wheres = [...plan.wheres, "(expiration IS NULL OR expiration > ?)"];
      const where = ` WHERE ${wheres.join(" AND ")}`;
      const baseParams = [...plan.params, now];
      const params = limit === undefined ? baseParams : [...baseParams, limit];
      perPlan.push(
        await this.#driver.all<Row>(`SELECT ${select} FROM events${where}${tail}`, params),
      );
    }
    const sorted = perPlan.flat().sort(compareEventsDesc);
    const seen = new Set<string>();
    const merged: Row[] = [];
    for (const row of sorted) {
      if (seen.has(row.id)) {
        continue;
      }
      seen.add(row.id);
      merged.push(row);
    }
    return limit === undefined ? merged : merged.slice(0, limit);
  }

  async getOutboxBound(pubkey: string, kind: number): Promise<OutboxBound | undefined> {
    const pk = pubkey.toLowerCase();
    try {
      const rows = await this.#driver.all<{ oldest: number; newest: number }>(
        `SELECT oldest, newest FROM outbox_bounds
         WHERE pubkey = ? AND kind = ?`,
        [pk, kind],
      );
      const row = rows.at(0);
      if (row !== undefined) {
        return { oldest: row.oldest, newest: row.newest };
      }
      const derived = await this.#driver.all<{
        // oxlint-disable-next-line typescript/no-restricted-types -- MIN() of an empty set is SQL NULL
        oldest: number | null;
        // oxlint-disable-next-line typescript/no-restricted-types -- MAX() of an empty set is SQL NULL
        newest: number | null;
      }>(
        `SELECT MIN(created_at) AS oldest, MAX(created_at) AS newest
         FROM events
         WHERE pubkey = ? AND kind = ? AND (expiration IS NULL OR expiration > ?)`,
        [pk, kind, this.#now()],
      );
      const d = derived.at(0);
      if (d === undefined || d.oldest === null || d.newest === null) {
        return undefined;
      }
      return { oldest: d.oldest, newest: d.newest };
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async setOutboxBound(pubkey: string, kind: number, bound: OutboxBound): Promise<void> {
    const pk = pubkey.toLowerCase();
    await this.#writeQueue.run(async () => {
      try {
        await this.#driver.transaction(async (tx) => {
          await tx.run(
            `INSERT OR REPLACE INTO outbox_bounds (pubkey, kind, oldest, newest)
             VALUES (?, ?, ?, ?)`,
            [pk, kind, bound.oldest, bound.newest],
          );
        });
      } catch (error) {
        throw toStorageError(error);
      }
    });
  }

  async remove(ids: ReadonlyArray<string>): Promise<number> {
    const lowered = ids.map((id) => id.toLowerCase());
    return this.#writeQueue.run(async () => {
      try {
        return await this.#driver.transaction(async (tx) => {
          await purgeExpiredEvents(tx, this.#now());
          let removed = 0;
          for (const id of lowered) {
            removed += await this.#deleteEvent(tx, id);
            await this.#putTombstone(tx, "id", id, "0".repeat(64));
            await this.#consumePending(tx, id);
          }
          return removed;
        });
      } catch (error) {
        throw toStorageError(error);
      }
    });
  }

  async clear(): Promise<void> {
    await this.#writeQueue.run(async () => {
      try {
        await this.#driver.transaction(async (tx) => {
          await tx.run("DELETE FROM tags");
          await tx.run("DELETE FROM events");
          await tx.run("DELETE FROM tombstones");
          await tx.run("DELETE FROM pending_deletions");
          await tx.run("DELETE FROM outbox_bounds");
        });
      } catch (error) {
        throw toStorageError(error);
      }
    });
  }
}
