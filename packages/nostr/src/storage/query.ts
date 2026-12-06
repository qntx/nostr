import type { Filter } from "../core/filter.ts";

/**
 * True when a filter cannot match any event before index or SQL planning: a zero limit, or an empty
 * inclusive `since`/`until` window. The missing-bound defaults also treat a `since` beyond the
 * safe-integer range as empty, which keeps IndexedDB from constructing an invalid key range.
 */
export function matchesNothing(filter: Filter): boolean {
  return filter.limit === 0 || (filter.since ?? 0) > (filter.until ?? Number.MAX_SAFE_INTEGER);
}
