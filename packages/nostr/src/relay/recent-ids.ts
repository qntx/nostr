/**
 * Dedupe window for long-lived subscriptions: bound on how many event ids are remembered for
 * duplicate suppression. An id older than the window may be delivered again — consumers already
 * dedupe by id, so a rare re-delivery is preferable to unbounded memory.
 */
export const RECENT_EVENT_IDS = 10_000;

/**
 * FIFO-bounded set of event ids. Insertion order is the eviction order: once `add` pushes the size
 * past capacity, the oldest id is dropped.
 */
export class RecentIds {
  readonly #ids = new Set<string>();
  readonly #capacity: number;

  constructor(capacity: number = RECENT_EVENT_IDS) {
    this.#capacity = capacity;
  }

  get size(): number {
    return this.#ids.size;
  }

  has(id: string): boolean {
    return this.#ids.has(id);
  }

  add(id: string): void {
    this.#ids.add(id);
    if (this.#ids.size > this.#capacity) {
      const oldest = this.#ids.values().next().value;
      if (oldest !== undefined) {
        this.#ids.delete(oldest);
      }
    }
  }

  delete(id: string): void {
    this.#ids.delete(id);
  }
}
