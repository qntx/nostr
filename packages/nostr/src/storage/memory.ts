import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { nowSeconds } from "../core/util.ts";
import { MemoryIndex } from "./memory-index.ts";
import { admitFilter } from "./query.ts";
import type { EventStore, NegentropyItem, OutboxBound, PutResult } from "./types.ts";

/** Options for {@link MemoryEventStore}. */
export type MemoryEventStoreOptions = {
  /** Store clock in unix seconds, used for NIP-40 expiry and `firstSeenAt`. Default wall clock. */
  now?: (() => number) | undefined;
};

/** In-memory event store: async {@link EventStore} facade over the synchronous {@link MemoryIndex}. */
export class MemoryEventStore implements EventStore {
  readonly #firstSeen = new Map<string, number>();
  readonly #now: () => number;
  readonly #index: MemoryIndex;

  constructor(opts?: MemoryEventStoreOptions) {
    this.#now = opts?.now ?? nowSeconds;
    this.#index = new MemoryIndex({
      now: this.#now,
      onInsert: (event) => {
        this.#firstSeen.set(event.id, this.#now());
      },
      onRemove: (event) => {
        this.#firstSeen.delete(event.id);
      },
    });
  }

  async put(raw: Event): Promise<PutResult> {
    return this.#index.put(raw);
  }

  /** Sequential `put` in input order with one expiry purge/clock sample for the batch. */
  async putMany(events: ReadonlyArray<Event>): Promise<PutResult[]> {
    return this.#index.putMany(events);
  }

  async get(id: string): Promise<Event | undefined> {
    return this.#index.get(id);
  }

  async firstSeenAt(id: string): Promise<number | undefined> {
    if (this.#index.get(id) === undefined) {
      return undefined;
    }
    return this.#firstSeen.get(id.toLowerCase());
  }

  async query(filters: ReadonlyArray<Filter>): Promise<Event[]> {
    for (const filter of filters) {
      admitFilter(filter);
    }
    return this.#index.query(filters);
  }

  async count(filters: ReadonlyArray<Filter>): Promise<number> {
    for (const filter of filters) {
      admitFilter(filter);
    }
    return this.#index.count(filters);
  }

  async negentropyItems(filter: Filter): Promise<NegentropyItem[]> {
    admitFilter(filter);
    return this.#index.negentropyItems(filter);
  }

  async remove(ids: ReadonlyArray<string>): Promise<number> {
    return this.#index.remove(ids);
  }

  async getOutboxBound(pubkey: string, kind: number): Promise<OutboxBound | undefined> {
    return this.#index.getOutboxBound(pubkey, kind);
  }

  async setOutboxBound(pubkey: string, kind: number, bound: OutboxBound): Promise<void> {
    this.#index.setOutboxBound(pubkey, kind, bound);
  }

  async clear(): Promise<void> {
    this.#index.clear();
  }

  get size(): number {
    return this.#index.size;
  }
}
