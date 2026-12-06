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

/**
 * Bounded pending-deletion ledger keyed by `(target id, deleter pubkey)`. Duplicate inserts keep
 * the original sequence. The cap is internal plumbing so vector tests can exercise a small bound.
 */
export class PendingDeletions {
  readonly #cap: number;
  readonly #byId = new Map<string, Map<string, number>>();
  readonly #accounts = new Map<string, Account>();
  readonly #rank = new IndexedHeap<string, { count: number; oldestSeq: number }>(rankCompare);
  #nextSeq = 1;
  #size = 0;

  constructor(cap: number) {
    this.#cap = cap;
  }

  get size(): number {
    return this.#size;
  }

  has(id: string, pubkey: string): boolean {
    return this.#byId.get(id)?.has(pubkey) === true;
  }

  seqOf(id: string, pubkey: string): number | undefined {
    return this.#byId.get(id)?.get(pubkey);
  }

  /** Insert one entry; returns the evicted entry when the cap victimizes one. */
  insert(id: string, pubkey: string): PendingDeletionEntry | undefined {
    if (this.has(id, pubkey)) {
      return undefined;
    }
    const seq = this.#nextSeq;
    this.#nextSeq += 1;
    this.#put(id, pubkey, seq);
    if (this.#size <= this.#cap) {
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
    this.#remove(oldest, victim);
    return { id: oldest, pubkey: victim };
  }

  /** Restore a persisted row in seq order without eviction. */
  restore(id: string, pubkey: string, seq: number): void {
    if (this.has(id, pubkey)) {
      return;
    }
    this.#put(id, pubkey, seq);
    this.#nextSeq = Math.max(this.#nextSeq, seq + 1);
  }

  /** Remove every pending entry for one arrived/consumed target id; returns deleter pubkeys sorted. */
  removeId(id: string): string[] {
    const rows = this.#byId.get(id);
    if (rows === undefined) {
      return [];
    }
    const pubkeys = [...rows.keys()].sort();
    for (const pubkey of pubkeys) {
      this.#remove(id, pubkey);
    }
    return pubkeys;
  }

  entries(): Array<PendingDeletionEntry & { seq: number }> {
    const out: Array<PendingDeletionEntry & { seq: number }> = [];
    for (const [id, rows] of this.#byId) {
      for (const [pubkey, seq] of rows) {
        out.push({ id, pubkey, seq });
      }
    }
    out.sort((a, b) => a.id.localeCompare(b.id) || a.pubkey.localeCompare(b.pubkey));
    return out;
  }

  clear(): void {
    this.#byId.clear();
    this.#accounts.clear();
    this.#rank.clear();
    this.#size = 0;
  }

  #put(id: string, pubkey: string, seq: number): void {
    let rows = this.#byId.get(id);
    if (rows === undefined) {
      rows = new Map();
      this.#byId.set(id, rows);
    }
    rows.set(pubkey, seq);
    let account = this.#accounts.get(pubkey);
    if (account === undefined) {
      account = { entries: new Map(), oldestSeq: seq };
      this.#accounts.set(pubkey, account);
    }
    account.entries.set(id, seq);
    this.#size += 1;
    this.#updateRank(pubkey);
  }

  #remove(id: string, pubkey: string): void {
    const rows = this.#byId.get(id);
    if (rows?.delete(pubkey) !== true) {
      return;
    }
    if (rows.size === 0) {
      this.#byId.delete(id);
    }
    const account = this.#accounts.get(pubkey);
    if (account === undefined) {
      return;
    }
    account.entries.delete(id);
    this.#size -= 1;
    if (account.entries.size === 0) {
      this.#accounts.delete(pubkey);
      this.#rank.delete(pubkey);
      return;
    }
    account.oldestSeq = account.entries.values().next().value ?? account.oldestSeq;
    this.#updateRank(pubkey);
  }

  #updateRank(pubkey: string): void {
    const account = this.#accounts.get(pubkey);
    if (account === undefined) {
      return;
    }
    this.#rank.set(pubkey, { count: account.entries.size, oldestSeq: account.oldestSeq });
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

export type AbsorbEffects = {
  readonly inserted: ReadonlyArray<PendingInsert>;
  readonly consumed: ReadonlyArray<{
    readonly id: string;
    readonly pubkeys: ReadonlyArray<string>;
  }>;
};

/** In-memory NIP-09 tombstones shared by MemoryEventStore and IndexedDbEventStore. */
export class DeletionState {
  readonly ids: Set<string> = new Set<string>();
  readonly pending: PendingDeletions = new PendingDeletions(MAX_PENDING_DELETIONS);
  readonly coordinates: Map<string, number> = new Map<string, number>();

  clear(): void {
    this.ids.clear();
    this.pending.clear();
    this.coordinates.clear();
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

  absorb(plan: DeletionPlan): AbsorbEffects {
    const inserted: PendingInsert[] = [];
    const consumed: Array<{ id: string; pubkeys: ReadonlyArray<string> }> = [];
    for (const id of plan.removeIds) {
      this.ids.add(id);
      const pubkeys = this.pending.removeId(id);
      if (pubkeys.length > 0) {
        consumed.push({ id, pubkeys });
      }
    }
    for (const p of plan.pendingIds) {
      if (this.ids.has(p.id) || this.pending.has(p.id, p.pubkey)) {
        continue;
      }
      const evicted = this.pending.insert(p.id, p.pubkey);
      const seq = this.pending.seqOf(p.id, p.pubkey);
      if (seq !== undefined) {
        inserted.push({ ...p, seq, evicted });
      }
    }
    for (const c of plan.coordinates) {
      const prev = this.coordinates.get(c.key) ?? Number.NEGATIVE_INFINITY;
      // Re-absorbing a coordinate moves it to the newest end so FIFO
      // tombstone caps evict the oldest marker, not the freshest.
      this.coordinates.delete(c.key);
      this.coordinates.set(c.key, Math.max(prev, c.until));
    }
    return { inserted, consumed };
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
