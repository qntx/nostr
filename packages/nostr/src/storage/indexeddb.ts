// oxlint-disable unicorn/prefer-add-event-listener -- the *Like driver interfaces model only the `on*` handler surface
// oxlint-disable eslint/no-await-in-loop -- requests inside one IndexedDB transaction are issued sequentially; awaiting a no-request promise auto-commits the tx
import type { Event } from "../core/event.ts";
import { itemCompare, sortEvents, validateSignedEvent } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { canonicalizeFilter, matchFilter } from "../core/filter.ts";
import { Kind } from "../core/kind.ts";
import { SerialQueue } from "../core/serial.ts";
import { eventAddress, parseEventAddress } from "../core/tag.ts";
import { nowSeconds } from "../core/util.ts";
import { DeletionState } from "./deletion.ts";
import { StorageError, toStorageError } from "./error.ts";
import {
  applyPutIndexedDb,
  deleteStoredEvent,
  pendingTombstoneKey,
  reqOf,
  loadTombstones,
  txDone,
  walkCursor,
} from "./idb-helpers.ts";
import { prefixRange, scanFilter, upperBoundRange } from "./idb-query.ts";
import { openDb } from "./idb-schema.ts";
import {
  ADDRESSES,
  EVENTS,
  EXPIRATIONS,
  FIRST_SEEN,
  OUTBOX_BOUNDS,
  TAG_REFS,
  TOMBSTONES,
  WRITE_STORES,
} from "./idb-types.ts";
import type {
  AddressRow,
  FirstSeenRow,
  IDBCursorDirectionLike,
  IDBDatabaseLike,
  IDBFactoryLike,
  ExpirationRow,
  IDBTransactionLike,
  OutboxBoundRow,
  Tombstone,
} from "./idb-types.ts";
import { decidePut, isExpired, outboxBoundKey } from "./put.ts";
import { admitFilter } from "./query.ts";
import type { EventStore, NegentropyItem, OutboxBound, PutResult } from "./types.ts";

/** Options for {@link IndexedDbEventStore}. */
export type IndexedDbEventStoreOptions = {
  /** IndexedDB database name. */
  dbName?: string | undefined;
  /** Store clock in unix seconds, used for NIP-40 expiry and `firstSeenAt`. Default wall clock. */
  now?: (() => number) | undefined;
};

/**
 * Browser IndexedDB event store with the same replaceable / deletion semantics as
 * {@link MemoryEventStore}. Requires a DOM IndexedDB implementation.
 *
 * `open` loads every tombstone and address row into memory. Fine at 10^4 events; tens of MB at 10^5
 * addressables.
 */
export class IndexedDbEventStore implements EventStore {
  readonly #dbName: string;
  readonly #now: () => number;
  #db: IDBDatabaseLike | undefined;
  /** Shared so concurrent open()/first-use calls cannot open a second connection. */
  #opening: Promise<void> | undefined;
  /** Set when this connection closed to unblock a newer-version open; ops then fail fast. */
  #yielded = false;
  readonly #deletion = new DeletionState();
  #replaceable = new Map<string, string>();
  /** Serializes writes so abort restore cannot roll back a committed sibling tx. */
  readonly #writeQueue = new SerialQueue();

  constructor(opts: IndexedDbEventStoreOptions = {}) {
    this.#dbName = opts.dbName ?? "@qntx/nostr";
    this.#now = opts.now ?? nowSeconds;
  }

  static isAvailable(): boolean {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- reads an optional host global
    return (globalThis as { indexedDB?: IDBFactoryLike }).indexedDB !== undefined;
  }

  async open(): Promise<void> {
    if (this.#db) {
      return;
    }
    this.#opening ??= (async (): Promise<void> => {
      try {
        await this.#doOpen();
      } finally {
        this.#opening = undefined;
      }
    })();
    await this.#opening;
  }

  async #doOpen(): Promise<void> {
    if (!IndexedDbEventStore.isAvailable()) {
      throw new StorageError("IndexedDB is not available in this environment");
    }
    const db = await openDb(this.#dbName);
    const closeOnUpgrade = db.onversionchange;
    db.onversionchange = (ev) => {
      closeOnUpgrade?.(ev);
      this.#yielded = true;
    };
    this.#yielded = false;
    this.#db = db;
    try {
      await this.#loadCaches(db);
    } catch (error) {
      // Do not keep a connection whose cache mirror failed to load.
      this.#db = undefined;
      try {
        db.close();
      } catch {
        // ignore
      }
      throw error;
    }
  }

  async #ensure(): Promise<IDBDatabaseLike> {
    if (this.#yielded) {
      throw new StorageError("IndexedDB connection closed by a newer version");
    }
    await this.open();
    const db = this.#db;
    if (db === undefined) {
      throw new StorageError("IndexedDB is not available in this environment");
    }
    return db;
  }

  /** Loads every tombstone and address row into RAM. Tens of MB at 10^5 addressables. */
  async #loadCaches(db: IDBDatabaseLike): Promise<void> {
    const tx = db.transaction([TOMBSTONES, ADDRESSES], "readonly");
    const done = txDone(tx);
    this.#deletion.clear();
    this.#replaceable.clear();
    const tombs = await reqOf<unknown[]>(tx.objectStore(TOMBSTONES).getAll());
    loadTombstones(tombs ?? [], this.#deletion);
    await walkCursor(tx.objectStore(ADDRESSES), undefined, "next", (cursor) => {
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- address cursor values are the stored AddressRow rows
      const row = cursor.value as AddressRow;
      this.#replaceable.set(row.address, row.id);
      return false;
    });
    await done;
  }

  async put(event: Event): Promise<PutResult> {
    const [result] = await this.putMany([event]);
    if (result === undefined) {
      throw new StorageError("putMany returned no result");
    }
    return result;
  }

  /** One readwrite transaction; abort rejects the whole batch with no partial persist. */
  async putMany(events: ReadonlyArray<Event>): Promise<PutResult[]> {
    if (events.length === 0) {
      return [];
    }
    return this.#writeQueue.run(async () => this.#putManyLocked(events));
  }

  async #putManyLocked(events: ReadonlyArray<Event>): Promise<PutResult[]> {
    const now = this.#now();
    return this.#withWriteTx(WRITE_STORES, async (tx) => this.#putAllInTx(tx, events, now));
  }

  /**
   * Run `fn` inside a readwrite transaction, snapshotting the in-memory deletion/replaceable
   * mirrors so a transaction abort or thrown error restores them to match the rolled-back rows.
   */
  async #withWriteTx<T>(
    stores: string | string[],
    fn: (tx: IDBTransactionLike) => T | Promise<T>,
  ): Promise<T> {
    let db: IDBDatabaseLike;
    try {
      db = await this.#ensure();
    } catch (error) {
      throw toStorageError(error);
    }
    const tx = db.transaction(stores, "readwrite");
    const txSettled = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new StorageError("IndexedDB transaction failed"));
      tx.onabort = () => reject(tx.error ?? new StorageError("IndexedDB transaction aborted"));
    });
    const txOutcome = (async (): Promise<unknown> => {
      try {
        await txSettled;
        return undefined;
      } catch (error: unknown) {
        return error;
      }
    })();
    const cache = this.#snapshotCaches();
    try {
      const result = await fn(tx);
      const txErr = await txOutcome;
      if (txErr !== undefined) {
        throw toStorageError(txErr);
      }
      return result;
    } catch (error) {
      this.#restoreCaches(cache);
      try {
        tx.abort();
      } catch {
        // already aborted or complete
      }
      await txOutcome;
      throw toStorageError(error);
    }
  }

  /** Sequential awaits so the tx stays alive between events. */
  async #putAllInTx(
    tx: IDBTransactionLike,
    batch: ReadonlyArray<Event>,
    now: number,
  ): Promise<PutResult[]> {
    await this.#purgeExpired(tx, now);
    const eventsStore = tx.objectStore(EVENTS);
    const addressesStore = tx.objectStore(ADDRESSES);
    const results: PutResult[] = [];
    for (const raw of batch) {
      if (!validateSignedEvent(raw)) {
        results.push("invalid");
        continue;
      }
      const event = raw;
      const byId = new Map<string, Pick<Event, "id" | "pubkey" | "kind" | "created_at" | "tags">>();
      const existing = await reqOf<Event | undefined>(eventsStore.get(event.id));
      if (existing) {
        byId.set(existing.id, existing);
      }
      if (event.kind === Kind.EventDeletion) {
        for (const tag of event.tags) {
          if (tag[0] !== "e" || tag[1] === undefined) {
            continue;
          }
          const got = await reqOf<Event | undefined>(eventsStore.get(tag[1].toLowerCase()));
          if (got) {
            byId.set(got.id, got);
          }
        }
      }
      const addrRows = new Map<string, { id: string; created_at: number }>();
      const ownAddr = eventAddress(event);
      if (ownAddr !== undefined) {
        const row = await reqOf<AddressRow | undefined>(addressesStore.get(ownAddr));
        if (row) {
          addrRows.set(ownAddr, { id: row.id, created_at: row.created_at });
        }
      }
      if (event.kind === Kind.EventDeletion) {
        for (const tag of event.tags) {
          if (tag[0] !== "a" || tag[1] === undefined) {
            continue;
          }
          const coord = parseEventAddress(tag[1]);
          if (!coord) {
            continue;
          }
          const key = `${coord.kind}:${coord.pubkey}:${coord.identifier}`;
          if (addrRows.has(key)) {
            continue;
          }
          const row = await reqOf<AddressRow | undefined>(addressesStore.get(key));
          if (row) {
            addrRows.set(key, { id: row.id, created_at: row.created_at });
          }
        }
      }
      const d = decidePut(
        event,
        {
          isDeleted: (id) => this.#deletion.ids.has(id),
          isPending: (id, pubkey) => this.#deletion.pending.has(id, pubkey),
          coordinateUntil: (address) => this.#deletion.coordinates.get(address),
          getById: (id) => byId.get(id),
          getReplaceable: (address) => addrRows.get(address),
        },
        now,
      );
      // Await row deletes in this loop so the next events.get runs in the IDB
      // request continuation. `await` of a no-request promise auto-commits the tx.
      if (d.action === "delete") {
        const remove = new Set([...d.plan.removeIds, ...d.coordIds]);
        for (const id of remove) {
          await this.#deleteEventRows(tx, id);
        }
      } else if (d.action === "insert" && d.replaceId !== undefined) {
        await this.#deleteEventRows(tx, d.replaceId);
      }
      results.push(
        applyPutIndexedDb(
          tx,
          {
            deletion: this.#deletion,
            replaceable: this.#replaceable,
          },
          d,
          now,
        ),
      );
    }
    return results;
  }

  #snapshotCaches(): {
    replaceable: Map<string, string>;
    ids: Set<string>;
    pending: Array<{ id: string; pubkey: string; seq: number }>;
    coordinates: Map<string, number>;
  } {
    return {
      replaceable: new Map(this.#replaceable),
      ids: new Set(this.#deletion.ids),
      pending: this.#deletion.pending.entries(),
      coordinates: new Map(this.#deletion.coordinates),
    };
  }

  #restoreCaches(snap: {
    replaceable: Map<string, string>;
    ids: Set<string>;
    pending: Array<{ id: string; pubkey: string; seq: number }>;
    coordinates: Map<string, number>;
  }): void {
    this.#replaceable = snap.replaceable;
    this.#deletion.ids.clear();
    for (const id of snap.ids) {
      this.#deletion.ids.add(id);
    }
    this.#deletion.pending.clear();
    for (const row of [...snap.pending].sort((a, b) => a.seq - b.seq)) {
      this.#deletion.pending.restore(row.id, row.pubkey, row.seq);
    }
    this.#deletion.coordinates.clear();
    for (const [k, v] of snap.coordinates) {
      this.#deletion.coordinates.set(k, v);
    }
  }

  async get(id: string): Promise<Event | undefined> {
    const key = id.toLowerCase();
    if (this.#deletion.ids.has(key)) {
      return undefined;
    }
    const db = await this.#ensure();
    const tx = db.transaction(EVENTS, "readonly");
    const done = txDone(tx);
    const event = await reqOf<Event | undefined>(tx.objectStore(EVENTS).get(key));
    await done;
    return event !== undefined && isExpired(event, this.#now()) ? undefined : event;
  }

  async firstSeenAt(id: string): Promise<number | undefined> {
    const db = await this.#ensure();
    const tx = db.transaction([FIRST_SEEN, EXPIRATIONS], "readonly");
    const done = txDone(tx);
    const key = id.toLowerCase();
    const [row, expiration] = await Promise.all([
      reqOf<FirstSeenRow | undefined>(tx.objectStore(FIRST_SEEN).get(key)),
      reqOf<ExpirationRow | undefined>(tx.objectStore(EXPIRATIONS).get(key)),
    ]);
    await done;
    if (expiration !== undefined && expiration.at <= this.#now()) {
      return undefined;
    }
    return row?.at;
  }

  async query(filters: ReadonlyArray<Filter>): Promise<Event[]> {
    for (const filter of filters) {
      admitFilter(filter);
    }
    const canonical = filters.map(canonicalizeFilter);
    const db = await this.#ensure();
    const tx = db.transaction([EVENTS, TAG_REFS], "readonly");
    const done = txDone(tx);
    const seen = new Set<string>();
    const events: Event[] = [];
    for (const filter of canonical) {
      const matched = await this.#queryOne(tx, filter);
      for (const event of matched) {
        if (seen.has(event.id)) {
          continue;
        }
        seen.add(event.id);
        events.push(event);
      }
    }
    await done;
    sortEvents(events);
    return events;
  }

  async count(filters: ReadonlyArray<Filter>): Promise<number> {
    for (const filter of filters) {
      admitFilter(filter);
    }
    const canonical = filters.map(canonicalizeFilter);
    const db = await this.#ensure();
    const tx = db.transaction([EVENTS, TAG_REFS], "readonly");
    const done = txDone(tx);
    const seen = new Set<string>();
    for (const filter of canonical) {
      const local = new Set<string>();
      await this.#scan(tx, filter, (event) => {
        local.add(event.id);
        return filter.limit !== undefined && local.size >= filter.limit;
      });
      for (const id of local) {
        seen.add(id);
      }
    }
    await done;
    return seen.size;
  }

  async negentropyItems(filter: Filter): Promise<NegentropyItem[]> {
    admitFilter(filter);
    const canonical = canonicalizeFilter(filter);
    const db = await this.#ensure();
    const tx = db.transaction([EVENTS, TAG_REFS], "readonly");
    const done = txDone(tx);
    const items: NegentropyItem[] = [];
    await this.#scan(tx, canonical, (event) => {
      items.push({ id: event.id, created_at: event.created_at });
      return canonical.limit !== undefined && items.length >= canonical.limit;
    });
    await done;
    items.sort(itemCompare);
    return items;
  }

  #acceptHit(filter: Filter, event: Event, now: number): boolean {
    if (isExpired(event, now)) {
      return false;
    }
    if (this.#deletion.ids.has(event.id)) {
      return false;
    }
    if (this.#deletion.covers(event)) {
      return false;
    }
    return matchFilter(filter, event);
  }

  async #queryOne(tx: IDBTransactionLike, filter: Filter): Promise<Event[]> {
    const matched: Event[] = [];
    await this.#scan(tx, filter, (event) => {
      matched.push(event);
      return filter.limit !== undefined && matched.length >= filter.limit;
    });
    sortEvents(matched);
    return matched;
  }

  async #scan(
    tx: IDBTransactionLike,
    filter: Filter,
    take: (event: Event) => boolean,
  ): Promise<void> {
    const now = this.#now();
    return scanFilter(tx, filter, (event) => this.#acceptHit(filter, event, now), take);
  }

  async getOutboxBound(pubkey: string, kind: number): Promise<OutboxBound | undefined> {
    try {
      const db = await this.#ensure();
      const tx = db.transaction(OUTBOX_BOUNDS, "readonly");
      const done = txDone(tx);
      const row = await reqOf<OutboxBoundRow | undefined>(
        tx.objectStore(OUTBOX_BOUNDS).get(outboxBoundKey(pubkey, kind)),
      );
      await done;
      if (row && typeof row.oldest === "number" && typeof row.newest === "number") {
        return { oldest: row.oldest, newest: row.newest };
      }
      return await this.#deriveOutboxBound(pubkey, kind);
    } catch (error) {
      throw toStorageError(error);
    }
  }

  async setOutboxBound(pubkey: string, kind: number, bound: OutboxBound): Promise<void> {
    return this.#writeQueue.run(async () => this.#setOutboxBoundLocked(pubkey, kind, bound));
  }

  async #setOutboxBoundLocked(pubkey: string, kind: number, bound: OutboxBound): Promise<void> {
    await this.#withWriteTx(OUTBOX_BOUNDS, (tx) => {
      tx.objectStore(OUTBOX_BOUNDS).put({
        key: outboxBoundKey(pubkey, kind),
        oldest: bound.oldest,
        newest: bound.newest,
      } satisfies OutboxBoundRow);
    });
  }

  async remove(ids: ReadonlyArray<string>): Promise<number> {
    return this.#writeQueue.run(async () => this.#removeLocked(ids));
  }

  async #removeLocked(ids: ReadonlyArray<string>): Promise<number> {
    const now = this.#now();
    return this.#withWriteTx(WRITE_STORES, async (tx) => {
      await this.#purgeExpired(tx, now);
      const tombstones = tx.objectStore(TOMBSTONES);
      let n = 0;
      for (const raw of ids) {
        const id = raw.toLowerCase();
        if (await this.#deleteEventRows(tx, id)) {
          n += 1;
        }
        tombstones.put({ key: `id:${id}`, type: "id" } satisfies Tombstone);
        for (const pubkey of this.#deletion.consumePending(id)) {
          tombstones.delete(pendingTombstoneKey(id, pubkey));
        }
        this.#deletion.ids.add(id);
      }
      return n;
    });
  }

  async clear(): Promise<void> {
    return this.#writeQueue.run(async () => this.#clearLocked());
  }

  async #clearLocked(): Promise<void> {
    const stores = [...WRITE_STORES, OUTBOX_BOUNDS];
    await this.#withWriteTx(stores, (tx) => {
      for (const name of stores) {
        tx.objectStore(name).clear();
      }
      this.#deletion.clear();
      this.#replaceable.clear();
    });
  }

  close(): void {
    this.#db?.close();
    this.#db = undefined;
  }

  /** Collect due expiration rows, then physically delete their events inside this write tx. */
  async #purgeExpired(tx: IDBTransactionLike, now: number): Promise<void> {
    const due: string[] = [];
    await walkCursor(
      tx.objectStore(EXPIRATIONS).index("at"),
      upperBoundRange(now),
      "next",
      (cursor) => {
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- expiration rows are written by insertStoredEvent
        const row = cursor.value as ExpirationRow;
        due.push(row.id);
        return false;
      },
    );
    for (const id of due) {
      await this.#deleteEventRows(tx, id);
    }
  }

  async #deleteEventRows(tx: IDBTransactionLike, id: string): Promise<boolean> {
    const events = tx.objectStore(EVENTS);
    const event = await reqOf<Event | undefined>(events.get(id));
    if (!event) {
      return false;
    }
    const addr = eventAddress(event);
    let row: AddressRow | undefined;
    if (addr !== undefined) {
      row = await reqOf<AddressRow | undefined>(tx.objectStore(ADDRESSES).get(addr));
      if (this.#replaceable.get(addr) === event.id) {
        this.#replaceable.delete(addr);
      }
    }
    deleteStoredEvent(tx, event, row);
    return true;
  }

  async #deriveOutboxBound(pubkey: string, kind: number): Promise<OutboxBound | undefined> {
    const now = this.#now();
    const db = await this.#ensure();
    const pk = pubkey.toLowerCase();
    const tx = db.transaction(EVENTS, "readonly");
    const done = txDone(tx);
    const index = tx.objectStore(EVENTS).index("kind_pubkey_created_at");
    const range = prefixRange([kind, pk]);
    const filter: Filter = { authors: [pk], kinds: [kind] };
    let oldest: number | undefined;
    let newest: number | undefined;
    const firstLive = async (
      direction: IDBCursorDirectionLike,
      assign: (createdAt: number) => void,
    ) =>
      walkCursor(index, range, direction, (cursor) => {
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- index cursor values are stored Event rows
        const event = cursor.value as Event;
        if (!this.#acceptHit(filter, event, now)) {
          return false;
        }
        assign(event.created_at);
        return true;
      });
    await Promise.all([
      firstLive("next", (createdAt) => {
        oldest = createdAt;
      }),
      firstLive("prev", (createdAt) => {
        newest = createdAt;
      }),
    ]);
    await done;
    if (oldest === undefined || newest === undefined) {
      return undefined;
    }
    return { oldest, newest };
  }
}
