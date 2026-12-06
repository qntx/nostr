import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";

/**
 * Result of one store insertion:
 *
 * - `"accepted"`: the event was stored.
 * - `"duplicate"`: the same event was already stored, or a deletion/tombstone covers it; it was not
 *   stored again.
 * - `"replaced"`: the event was stored and replaced the older event at its replaceable/addressable
 *   coordinate.
 * - `"rejected"`: a newer event already occupies the replaceable/addressable coordinate; it was not
 *   stored.
 * - `"ephemeral"`: the event has an ephemeral kind and was not stored.
 * - `"deleted"`: the deletion event itself was stored, together with its NIP-09 deletion effects.
 * - `"invalid"`: the event failed canonical shape validation (see `validateSignedEvent`); it was not
 *   stored and no deletion state changed.
 * - `"expired"`: the event's NIP-40 expiration is not in the store clock's future; it was not stored
 *   and no deletion or replacement state changed.
 */
export type PutResult =
  | "accepted"
  | "duplicate"
  | "replaced"
  | "rejected"
  | "ephemeral"
  | "deleted"
  | "invalid"
  | "expired";

/** NIP-77 item: event id + created_at. Sorted created_at asc, then id. */
export type NegentropyItem = { readonly id: string; readonly created_at: number };

/** Inclusive created_at window of stored live events for one author+kind. */
export type OutboxBound = { readonly oldest: number; readonly newest: number };

/**
 * Event store contract (aligned with nula-storage NostrDatabase, narrowed for v0). Implementations
 * apply replaceable / addressable / deletion semantics on put.
 */
export type EventStore = {
  put: (event: Event) => Promise<PutResult>;
  /**
   * Persist in input order. IndexedDB: one transaction, abort rolls the batch back. Memory:
   * sequential; put does not throw, so a rejected item does not undo earlier accepts.
   */
  putMany: (events: ReadonlyArray<Event>) => Promise<PutResult[]>;
  get: (id: string) => Promise<Event | undefined>;
  /**
   * Unix seconds at which this store physically inserted the stored event; `undefined` when the id
   * is not stored or the event is expired at the store clock. A `duplicate` put keeps the original
   * value; replacement, NIP-09 deletion, `remove` and `clear` drop it with the event.
   */
  firstSeenAt: (id: string) => Promise<number | undefined>;
  /**
   * Union of `filters`, deduplicated, newest first. A filter with `limit: 0` or an empty inclusive
   * `since`/`until` window matches nothing. Events whose NIP-40 expiration has been reached never
   * match and never consume a limit.
   */
  query: (filters: ReadonlyArray<Filter>) => Promise<Event[]>;
  /**
   * Unique events matching `filters` (same cardinality as {@link query}), with the same
   * `"filter-too-complex"` admission error.
   */
  count: (filters: ReadonlyArray<Filter>) => Promise<number>;
  /**
   * Matching `{ id, created_at }` for one filter, sorted created_at asc then id. Does not allocate
   * an `Event[]`. `limit: 0` or an empty inclusive `since`/`until` window yields an empty array,
   * and expired events neither match nor consume a limit. A filter whose IN-list chunks compile to
   * too many SQL statements rejects with `StorageError` code `"filter-too-complex"`.
   */
  negentropyItems: (filter: Filter) => Promise<NegentropyItem[]>;
  getOutboxBound: (pubkey: string, kind: number) => Promise<OutboxBound | undefined>;
  setOutboxBound: (pubkey: string, kind: number, bound: OutboxBound) => Promise<void>;
  /** Remove by id (does not publish NIP-09). */
  remove: (ids: ReadonlyArray<string>) => Promise<number>;
  clear: () => Promise<void>;
};
