import type { Event } from "../core/event.ts";
import { Kind } from "../core/kind.ts";
import { eventAddress, parseEventAddress } from "../core/tag.ts";
import { isHex32 } from "../core/util.ts";
import { IndexedHeap } from "./indexed-heap.ts";

/**
 * Bound on pending `(target id, deleter pubkey)` NIP-09 entries per store. The fair-share victim is
 * the account with the most entries, ties going to the account whose oldest entry is newest; that
 * account loses its oldest entry. A flooding deleter therefore displaces itself first. Worst case,
 * cutting another deleter down to `k` retained entries requires about `MAX / k` distinct signed
 * deleter keys (about 100 000 signed events for a single-entry deleter).
 */
export const MAX_PENDING_DELETIONS = 100_000;

/**
 * Bound on direct id and coordinate tombstones per store. The value matches
 * `MAX_PENDING_DELETIONS`: tombstones are small but attacker-controlled, and the same fair-share
 * victim rule makes a flooding deleter displace itself before honest deleters. An evicted id
 * tombstone can let that event be accepted again; displacing another account's entry is
 * Sybil-limited.
 */
export const MAX_TOMBSTONES = 100_000;

export type PendingDeletionEntry = {
  readonly id: string;
  readonly pubkey: string;
};

type Account = {
  /** Insertion-ordered `id → seq`; the first entry is the account's oldest. */
  readonly entries: Map<string, number>;
  oldestSeq: number;
};

function rankCompare(
  a: { count: number; oldestSeq: number },
  b: { count: number; oldestSeq: number },
): number {
  return a.count - b.count || a.oldestSeq - b.oldestSeq;
}

export type LedgerEntry = {
  readonly key: string;
  readonly pubkey: string;
  readonly seq: number;
};

type LedgerEvicted = {
  readonly key: string;
  readonly pubkey: string;
};

/**
 * Bounded fair-share ledger keyed by one opaque entry key. Duplicate inserts keep the original
 * sequence. The cap victim is the account with the most entries, ties going to the account whose
 * oldest entry is newest; that account loses its oldest entry.
 */
export class FairShareLedger {
  readonly #cap: number;
  readonly #entries = new Map<string, { pubkey: string; seq: number }>();
  readonly #accounts = new Map<string, Account>();
  readonly #rank = new IndexedHeap<string, { count: number; oldestSeq: number }>(rankCompare);
  #nextSeq = 1;

  constructor(cap: number) {
    this.#cap = cap;
  }

  get size(): number {
    return this.#entries.size;
  }

  has(key: string): boolean {
    return this.#entries.has(key);
  }

  entry(key: string): LedgerEntry | undefined {
    const row = this.#entries.get(key);
    return row === undefined ? undefined : { key, ...row };
  }

  insert(key: string, pubkey: string): LedgerEvicted | undefined {
    if (this.#entries.has(key)) {
      return undefined;
    }
    const seq = this.#nextSeq;
    this.#nextSeq += 1;
    this.#put(key, pubkey, seq);
    if (this.#entries.size <= this.#cap) {
      return undefined;
    }
    const victim = this.#rank.peek();
    if (victim === undefined) {
      return undefined;
    }
    const account = this.#accounts.get(victim);
    const oldest = account?.entries.keys().next().value;
    if (oldest === undefined) {
      return undefined;
    }
    this.#remove(oldest);
    return { key: oldest, pubkey: victim };
  }

  restore(key: string, pubkey: string, seq: number): void {
    if (this.#entries.has(key)) {
      return;
    }
    this.#put(key, pubkey, seq);
    this.#nextSeq = Math.max(this.#nextSeq, seq + 1);
  }

  removeKey(key: string): void {
    this.#remove(key);
  }

  entries(): LedgerEntry[] {
    const out: LedgerEntry[] = [];
    for (const [key, row] of this.#entries) {
      out.push({ key, pubkey: row.pubkey, seq: row.seq });
    }
    return out.sort((a, b) => a.seq - b.seq);
  }

  clear(): void {
    this.#entries.clear();
    this.#accounts.clear();
    this.#rank.clear();
  }

  #put(key: string, pubkey: string, seq: number): void {
    this.#entries.set(key, { pubkey, seq });
    let account = this.#accounts.get(pubkey);
    if (account === undefined) {
      account = { entries: new Map(), oldestSeq: seq };
      this.#accounts.set(pubkey, account);
    }
    account.entries.set(key, seq);
    this.#updateRank(pubkey);
  }

  #remove(key: string): void {
    const row = this.#entries.get(key);
    if (row === undefined) {
      return;
    }
    this.#entries.delete(key);
    const account = this.#accounts.get(row.pubkey);
    if (account === undefined) {
      return;
    }
    account.entries.delete(key);
    if (account.entries.size === 0) {
      this.#accounts.delete(row.pubkey);
      this.#rank.delete(row.pubkey);
      return;
    }
    account.oldestSeq = account.entries.values().next().value ?? account.oldestSeq;
    this.#updateRank(row.pubkey);
  }

  #updateRank(pubkey: string): void {
    const account = this.#accounts.get(pubkey);
    if (account === undefined) {
      return;
    }
    this.#rank.set(pubkey, { count: account.entries.size, oldestSeq: account.oldestSeq });
  }
}

function pendingKey(id: string, pubkey: string): string {
  return `${id}:${pubkey}`;
}

function parsePendingKey(key: string): PendingDeletionEntry {
  return { id: key.slice(0, 64), pubkey: key.slice(65) };
}

/** Bounded pending-deletion ledger keyed by `(target id, deleter pubkey)`. */
export class PendingDeletions {
  readonly #ledger: FairShareLedger;
  readonly #byId = new Map<string, Set<string>>();

  constructor(cap: number) {
    this.#ledger = new FairShareLedger(cap);
  }

  get size(): number {
    return this.#ledger.size;
  }

  has(id: string, pubkey: string): boolean {
    return this.#ledger.has(pendingKey(id, pubkey));
  }

  seqOf(id: string, pubkey: string): number | undefined {
    return this.#ledger.entry(pendingKey(id, pubkey))?.seq;
  }

  insert(id: string, pubkey: string): PendingDeletionEntry | undefined {
    const key = pendingKey(id, pubkey);
    const evicted = this.#ledger.insert(key, pubkey);
    if (this.#ledger.has(key)) {
      let keys = this.#byId.get(id);
      if (keys === undefined) {
        keys = new Set();
        this.#byId.set(id, keys);
      }
      keys.add(key);
    }
    if (evicted !== undefined) {
      const parsed = parsePendingKey(evicted.key);
      this.#untrack(parsed.id, evicted.key);
      return parsed;
    }
    return undefined;
  }

  restore(id: string, pubkey: string, seq: number): void {
    const key = pendingKey(id, pubkey);
    this.#ledger.restore(key, pubkey, seq);
    let keys = this.#byId.get(id);
    if (keys === undefined) {
      keys = new Set();
      this.#byId.set(id, keys);
    }
    keys.add(key);
  }

  removeId(id: string): string[] {
    const keys = [...(this.#byId.get(id) ?? [])];
    const pubkeys: string[] = [];
    for (const key of keys) {
      const parsed = parsePendingKey(key);
      pubkeys.push(parsed.pubkey);
      this.#ledger.removeKey(key);
    }
    this.#byId.delete(id);
    return pubkeys.sort();
  }

  entries(): Array<PendingDeletionEntry & { seq: number }> {
    const out: Array<PendingDeletionEntry & { seq: number }> = [];
    for (const row of this.#ledger.entries()) {
      const parsed = parsePendingKey(row.key);
      out.push({ id: parsed.id, pubkey: parsed.pubkey, seq: row.seq });
    }
    return out.sort((a, b) => a.id.localeCompare(b.id) || a.pubkey.localeCompare(b.pubkey));
  }

  clear(): void {
    this.#ledger.clear();
    this.#byId.clear();
  }

  #untrack(id: string, key: string): void {
    const keys = this.#byId.get(id);
    keys?.delete(key);
    if (keys?.size === 0) {
      this.#byId.delete(id);
    }
  }
}

export type DeletionPlan = {
  /** Stored events validated as same-pubkey (not kind 5) and to be removed now. */
  readonly removeIds: ReadonlyArray<string>;
  /** Referenced ids not in the store; remember deletion pubkey until the event arrives. */
  readonly pendingIds: ReadonlyArray<{ readonly id: string; readonly pubkey: string }>;
  /** Replaceable/addressable coordinates tombstoned up to `until` (deletion created_at). */
  readonly coordinates: ReadonlyArray<{ readonly key: string; readonly until: number }>;
};

/**
 * NIP-09 application plan for a kind 5 event.
 *
 * - `e` tags: delete only when the target exists, is not itself kind 5, and shares pubkey.
 * - Unknown `e` ids are pending per deleting pubkey until the event arrives.
 * - `a` tags: tombstone that coordinate up to this deletion's `created_at` when pubkey matches.
 * - Deleting a deletion request is a no-op.
 */
export function planDeletion(
  deletion: Pick<Event, "pubkey" | "created_at" | "tags">,
  getById: (id: string) => Pick<Event, "id" | "pubkey" | "kind"> | undefined,
): DeletionPlan {
  const { pubkey } = deletion;
  const removeIds: string[] = [];
  const pendingIds: Array<{ id: string; pubkey: string }> = [];
  const coordinates: Array<{ key: string; until: number }> = [];
  const seenIds = new Set<string>();
  const seenCoords = new Set<string>();

  for (const tag of deletion.tags) {
    const [, id] = tag;
    if (tag[0] === "e" && id !== undefined && isHex32(id)) {
      if (seenIds.has(id)) {
        continue;
      }
      seenIds.add(id);
      const existing = getById(id);
      if (!existing) {
        pendingIds.push({ id, pubkey });
        continue;
      }
      if (existing.kind === Kind.EventDeletion) {
        continue;
      }
      if (existing.pubkey !== pubkey) {
        continue;
      }
      removeIds.push(id);
      continue;
    }

    if (tag[0] === "a" && tag[1] !== undefined) {
      const coord = parseEventAddress(tag[1]);
      if (!coord || coord.pubkey !== pubkey) {
        continue;
      }
      const key = `${coord.kind}:${coord.pubkey}:${coord.identifier}`;
      if (seenCoords.has(key)) {
        continue;
      }
      seenCoords.add(key);
      coordinates.push({ key, until: deletion.created_at });
    }
  }

  return { removeIds, pendingIds, coordinates };
}

export type PendingInsert = PendingDeletionEntry & {
  readonly seq: number;
  readonly evicted: PendingDeletionEntry | undefined;
};

export type TombstoneRef = {
  readonly type: "id" | "coord";
  readonly key: string;
  readonly pubkey: string;
};

export type AbsorbEffects = {
  readonly inserted: ReadonlyArray<PendingInsert>;
  readonly consumed: ReadonlyArray<{
    readonly id: string;
    readonly pubkeys: ReadonlyArray<string>;
  }>;
  readonly tombstoneEvicted: ReadonlyArray<TombstoneRef>;
};

/** In-memory NIP-09 tombstones shared by MemoryEventStore and IndexedDbEventStore. */
export class DeletionState {
  readonly ids: Set<string> = new Set<string>();
  readonly pending: PendingDeletions = new PendingDeletions(MAX_PENDING_DELETIONS);
  readonly coordinates: Map<string, number> = new Map<string, number>();
  readonly tombstones: FairShareLedger;

  constructor(tombstoneCap: number = MAX_TOMBSTONES) {
    this.tombstones = new FairShareLedger(tombstoneCap);
  }

  clear(): void {
    this.ids.clear();
    this.pending.clear();
    this.coordinates.clear();
    this.tombstones.clear();
  }

  covers(event: Pick<Event, "id" | "pubkey" | "kind" | "created_at" | "tags">): boolean {
    if (this.ids.has(event.id)) {
      return true;
    }
    if (event.kind === Kind.EventDeletion) {
      return false;
    }
    if (this.pending.has(event.id, event.pubkey)) {
      return true;
    }
    const addr = eventAddress(event);
    if (addr === undefined) {
      return false;
    }
    const until = this.coordinates.get(addr);
    return until !== undefined && event.created_at <= until;
  }

  /** Consume every pending entry for one id whose fate is now settled. */
  consumePending(id: string): ReadonlyArray<string> {
    return this.pending.removeId(id);
  }

  tombstoneKey(type: "id" | "coord", key: string): string {
    return `${type}:${key}`;
  }

  tombstoneEntry(type: "id" | "coord", key: string): LedgerEntry | undefined {
    return this.tombstones.entry(this.tombstoneKey(type, key));
  }

  addIdTombstone(id: string, deleter: string): TombstoneRef | undefined {
    this.ids.add(id);
    const evicted = this.tombstones.insert(this.tombstoneKey("id", id), deleter);
    return evicted === undefined ? undefined : this.#dropEvicted(evicted.key, evicted.pubkey);
  }

  addCoordinateTombstone(key: string, until: number, deleter: string): TombstoneRef | undefined {
    const prev = this.coordinates.get(key);
    this.coordinates.set(key, Math.max(prev ?? Number.NEGATIVE_INFINITY, until));
    if (prev !== undefined) {
      return undefined;
    }
    const evicted = this.tombstones.insert(this.tombstoneKey("coord", key), deleter);
    return evicted === undefined ? undefined : this.#dropEvicted(evicted.key, evicted.pubkey);
  }

  restoreTombstone(type: "id" | "coord", key: string, deleter: string, seq: number): void {
    if (type === "id") {
      this.ids.add(key);
    } else {
      this.coordinates.set(key, this.coordinates.get(key) ?? 0);
    }
    this.tombstones.restore(this.tombstoneKey(type, key), deleter, seq);
  }

  #dropEvicted(key: string, pubkey: string): TombstoneRef {
    if (key.startsWith("id:")) {
      const id = key.slice(3);
      this.ids.delete(id);
      return { type: "id", key: id, pubkey };
    }
    const coordinate = key.slice(6);
    this.coordinates.delete(coordinate);
    return { type: "coord", key: coordinate, pubkey };
  }

  absorb(plan: DeletionPlan, deleter: string): AbsorbEffects {
    const inserted: PendingInsert[] = [];
    const consumed: Array<{ id: string; pubkeys: ReadonlyArray<string> }> = [];
    const tombstoneEvicted: TombstoneRef[] = [];
    const evicted = (row: TombstoneRef | undefined): void => {
      if (row !== undefined) {
        tombstoneEvicted.push(row);
      }
    };
    for (const id of plan.removeIds) {
      evicted(this.addIdTombstone(id, deleter));
      const pubkeys = this.pending.removeId(id);
      if (pubkeys.length > 0) {
        consumed.push({ id, pubkeys });
      }
    }
    for (const p of plan.pendingIds) {
      if (this.ids.has(p.id) || this.pending.has(p.id, p.pubkey)) {
        continue;
      }
      const pendingEvicted = this.pending.insert(p.id, p.pubkey);
      const seq = this.pending.seqOf(p.id, p.pubkey);
      if (seq !== undefined) {
        inserted.push({ ...p, seq, evicted: pendingEvicted });
      }
    }
    for (const c of plan.coordinates) {
      evicted(
        this.addCoordinateTombstone(c.key, c.until, parseEventAddress(c.key)?.pubkey ?? deleter),
      );
    }
    return { inserted, consumed, tombstoneEvicted };
  }
}

export function coordinateRemovals(
  coordinates: ReadonlyArray<{ key: string; until: number }>,
  getCurrent: (key: string) => Pick<Event, "id" | "created_at"> | undefined,
): string[] {
  const ids: string[] = [];
  for (const c of coordinates) {
    const current = getCurrent(c.key);
    if (current && current.created_at <= c.until) {
      ids.push(current.id);
    }
  }
  return ids;
}
