// oxlint-disable unicorn/prefer-add-event-listener -- the *Like driver interfaces model only the `on*` handler surface
import type { Event } from "../core/event.ts";
import { eventExpiration } from "../core/tag.ts";
import { isRecord } from "../core/util.ts";
import type { DeletionPlan, DeletionState } from "./deletion.ts";
import { StorageError } from "./error.ts";
import { ADDRESSES, EVENTS, EXPIRATIONS, FIRST_SEEN, TAG_REFS, TOMBSTONES } from "./idb-types.ts";
import type {
  AddressRow,
  FirstSeenRow,
  IDBCursorDirectionLike,
  IDBCursorLike,
  IDBKeyRangeLike,
  IDBObjectStoreLike,
  IDBRequestLike,
  IDBTransactionLike,
  ExpirationRow,
  TagRef,
  Tombstone,
} from "./idb-types.ts";
import type { PutDecision } from "./put.ts";
import type { PutResult } from "./types.ts";

export async function reqOf<T>(req: IDBRequestLike): Promise<T> {
  return new Promise((resolve, reject) => {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- request results are trusted as T at each call site
    req.onsuccess = () => resolve(req.result as T);
    req.onerror = () => reject(req.error ?? new StorageError("IndexedDB request failed"));
  });
}

export async function txDone(tx: IDBTransactionLike): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new StorageError("IndexedDB transaction failed"));
  });
}

export async function walkCursor(
  source: {
    openCursor: (range?: IDBKeyRangeLike, direction?: IDBCursorDirectionLike) => IDBRequestLike;
  },
  range: IDBKeyRangeLike | undefined,
  direction: IDBCursorDirectionLike,
  visit: (cursor: IDBCursorLike) => boolean,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const req = source.openCursor(range, direction);
    req.onerror = () => reject(req.error ?? new StorageError("IndexedDB cursor failed"));
    req.onsuccess = () => {
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- openCursor resolves with a cursor or null
      const cursor = (req.result ?? undefined) as IDBCursorLike | undefined;
      if (cursor === undefined) {
        resolve();
        return;
      }
      if (visit(cursor)) {
        resolve();
        return;
      }
      cursor.continue();
    };
  });
}

export function tagRefKey(name: string, value: string, id: string): string {
  return `${name}:${value}:${id}`;
}

export function pendingTombstoneKey(id: string, pubkey: string): `pending:${string}:${string}` {
  return `pending:${id}:${pubkey}`;
}

function deletePendingRows(
  store: IDBObjectStoreLike,
  id: string,
  pubkeys: ReadonlyArray<string>,
): void {
  for (const pubkey of pubkeys) {
    store.delete(pendingTombstoneKey(id, pubkey));
  }
}

export function writeTagRefs(store: IDBObjectStoreLike, event: Event): void {
  for (const tag of event.tags) {
    if ((tag[0] !== "e" && tag[0] !== "p") || tag[1] === undefined) {
      continue;
    }
    const { 1: value } = tag;
    const { id } = event;
    store.put({
      key: tagRefKey(tag[0], value, id),
      name: tag[0],
      value,
      id,
      created_at: event.created_at,
    } satisfies TagRef);
  }
}

export function deleteStoredEvent(
  tx: IDBTransactionLike,
  event: Event,
  addressRow?: AddressRow,
): void {
  const tagRefs = tx.objectStore(TAG_REFS);
  for (const tag of event.tags) {
    if ((tag[0] === "e" || tag[0] === "p") && tag[1] !== undefined) {
      tagRefs.delete(tagRefKey(tag[0], tag[1], event.id));
    }
  }
  if (addressRow?.id === event.id) {
    tx.objectStore(ADDRESSES).delete(addressRow.address);
  }
  tx.objectStore(EVENTS).delete(event.id);
  tx.objectStore(FIRST_SEEN).delete(event.id);
  tx.objectStore(EXPIRATIONS).delete(event.id);
}

function putDirectTombstone(
  store: IDBObjectStoreLike,
  deletion: DeletionState,
  type: "id" | "coord",
  key: string,
): void {
  const entry = deletion.tombstoneEntry(type, key);
  if (entry === undefined) {
    return;
  }
  if (type === "id") {
    store.put({
      key: `id:${key}`,
      type: "id",
      deleter: entry.pubkey,
      seq: entry.seq,
    } satisfies Tombstone);
    return;
  }
  store.put({
    key: `coord:${key}`,
    type: "coord",
    until: deletion.coordinates.get(key) ?? 0,
    deleter: entry.pubkey,
    seq: entry.seq,
  } satisfies Tombstone);
}

function deleteDirectTombstones(
  store: IDBObjectStoreLike,
  rows: ReadonlyArray<{ type: "id" | "coord"; key: string }>,
): void {
  for (const row of rows) {
    store.delete(`${row.type}:${row.key}`);
  }
}

export function persistPlanTombstones(
  store: IDBObjectStoreLike,
  plan: DeletionPlan,
  coordIds: ReadonlyArray<string>,
  deletion: DeletionState,
  deleter: string,
): void {
  const effects = deletion.absorb(plan, deleter);
  deleteDirectTombstones(store, effects.tombstoneEvicted);
  for (const id of plan.removeIds) {
    putDirectTombstone(store, deletion, "id", id);
  }
  for (const consumed of effects.consumed) {
    deletePendingRows(store, consumed.id, consumed.pubkeys);
  }
  for (const inserted of effects.inserted) {
    store.put({
      key: pendingTombstoneKey(inserted.id, inserted.pubkey),
      type: "pending",
      id: inserted.id,
      pubkey: inserted.pubkey,
      seq: inserted.seq,
    } satisfies Tombstone);
    if (inserted.evicted !== undefined) {
      store.delete(pendingTombstoneKey(inserted.evicted.id, inserted.evicted.pubkey));
    }
  }
  for (const id of coordIds) {
    const evicted = deletion.addIdTombstone(id, deleter);
    if (evicted !== undefined) {
      store.delete(`${evicted.type}:${evicted.key}`);
    }
    putDirectTombstone(store, deletion, "id", id);
    deletePendingRows(store, id, deletion.consumePending(id));
  }
  for (const c of plan.coordinates) {
    putDirectTombstone(store, deletion, "coord", c.key);
  }
}

/** Load persisted tombstones; pending rows replay in sequence order without applying the cap. */
export function loadTombstones(rows: unknown[], deletion: DeletionState): void {
  const pending: Array<{ id: string; pubkey: string; seq: number }> = [];
  for (const row of rows) {
    if (!isRecord(row)) {
      continue;
    }
    if (
      row["type"] === "id" &&
      typeof row["key"] === "string" &&
      row["key"].startsWith("id:") &&
      typeof row["deleter"] === "string" &&
      typeof row["seq"] === "number"
    ) {
      deletion.restoreTombstone("id", row["key"].slice(3), row["deleter"], row["seq"]);
      continue;
    }
    if (
      row["type"] === "coord" &&
      typeof row["key"] === "string" &&
      row["key"].startsWith("coord:") &&
      typeof row["until"] === "number" &&
      typeof row["deleter"] === "string" &&
      typeof row["seq"] === "number"
    ) {
      const key = row["key"].slice(6);
      deletion.restoreTombstone("coord", key, row["deleter"], row["seq"]);
      deletion.coordinates.set(key, Math.max(deletion.coordinates.get(key) ?? 0, row["until"]));
      continue;
    }
    if (
      row["type"] === "pending" &&
      typeof row["id"] === "string" &&
      typeof row["pubkey"] === "string" &&
      typeof row["seq"] === "number"
    ) {
      pending.push({ id: row["id"], pubkey: row["pubkey"], seq: row["seq"] });
    }
  }
  pending.sort((a, b) => a.seq - b.seq);
  for (const row of pending) {
    deletion.pending.restore(row.id, row.pubkey, row.seq);
  }
}

function insertStoredEvent(tx: IDBTransactionLike, event: Event, now: number): void {
  tx.objectStore(EVENTS).put(event);
  writeTagRefs(tx.objectStore(TAG_REFS), event);
  tx.objectStore(FIRST_SEEN).put({ id: event.id, at: now } satisfies FirstSeenRow);
  const expiration = eventExpiration(event);
  if (expiration !== undefined) {
    tx.objectStore(EXPIRATIONS).put({ id: event.id, at: expiration } satisfies ExpirationRow);
  }
}

export function applyPutIndexedDb(
  tx: IDBTransactionLike,
  s: {
    deletion: DeletionState;
    replaceable: Map<string, string>;
  },
  d: PutDecision,
  now: number,
): PutResult {
  const addresses = tx.objectStore(ADDRESSES);
  const tombstones = tx.objectStore(TOMBSTONES);
  if (d.action === "skip") {
    return d.result;
  }
  if (d.action === "tombstone") {
    const evicted = s.deletion.addIdTombstone(d.event.id, d.event.pubkey);
    if (evicted !== undefined) {
      tombstones.delete(`${evicted.type}:${evicted.key}`);
    }
    putDirectTombstone(tombstones, s.deletion, "id", d.event.id);
    deletePendingRows(tombstones, d.event.id, s.deletion.consumePending(d.event.id));
    return "duplicate";
  }
  if (d.action === "delete") {
    deletePendingRows(tombstones, d.event.id, s.deletion.consumePending(d.event.id));
    persistPlanTombstones(tombstones, d.plan, d.coordIds, s.deletion, d.event.pubkey);
    insertStoredEvent(tx, d.event, now);
    return "deleted";
  }
  deletePendingRows(tombstones, d.event.id, s.deletion.consumePending(d.event.id));
  insertStoredEvent(tx, d.event, now);
  if (d.address !== undefined) {
    addresses.put({
      address: d.address,
      id: d.event.id,
      created_at: d.event.created_at,
    });
    s.replaceable.set(d.address, d.event.id);
  }
  return d.result;
}
