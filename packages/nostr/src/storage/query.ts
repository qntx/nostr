import { canonicalizeFilter, filterTagConditions } from "../core/filter.ts";
import type { Filter } from "../core/filter.ts";
import { StorageError } from "./error.ts";

/** Values bound per SQLite `IN (...)` list; stays below every host's variable limit. */
export const IN_CHUNK = 500;

/**
 * Maximum compiled statements admitted for one filter. Chunking is multiplicative: `k` lists of 501
 * values compile to `2^k` statements and lists of 1001 to `3^k`; 729 statements measured 1.4 s in
 * TypeScript and 5.1 s in Rust. 1024 admits 32×32 chunks (two lists of 16 000 values) while
 * refusing eleven 501-value lists.
 */
export const MAX_FILTER_PLANS = 1024;

function chunkCount(values: ReadonlyArray<unknown>): number {
  return Math.ceil(new Set(values).size / IN_CHUNK);
}

function saturatingMultiply(a: number, b: number): number {
  if (a > Math.floor(Number.MAX_SAFE_INTEGER / b)) {
    return Number.MAX_SAFE_INTEGER;
  }
  return a * b;
}

/**
 * The saturating number of SQLite statements one filter compiles to: the product of the
 * {@link IN_CHUNK}-sized chunk counts of every present list field, with duplicates removed by
 * canonicalization.
 */
export function filterPlanCount(filter: Filter): number {
  const canonical = canonicalizeFilter(filter);
  let plans = 1;
  const multiply = (values: ReadonlyArray<unknown> | undefined): void => {
    if (values !== undefined) {
      plans = saturatingMultiply(plans, chunkCount(values));
    }
  };
  multiply(canonical.ids);
  multiply(canonical.authors);
  multiply(canonical.kinds);
  for (const { values } of filterTagConditions(canonical)) {
    multiply(values);
  }
  return plans;
}

/**
 * Admit a filter whose compiled statement count is bounded. Throws a {@link StorageError} with code
 * `"filter-too-complex"` before the empty-window check and before any backend operation.
 */
export function admitFilter(filter: Filter): void {
  const plans = filterPlanCount(filter);
  if (plans > MAX_FILTER_PLANS) {
    throw new StorageError(
      `filter compiles to ${plans} SQL statements, exceeding the maximum ${MAX_FILTER_PLANS}`,
      { code: "filter-too-complex" },
    );
  }
}

/**
 * True when a filter cannot match any event before index or SQL planning: a zero limit, or an empty
 * inclusive `since`/`until` window. The missing-bound defaults also treat a `since` beyond the
 * safe-integer range as empty, which keeps IndexedDB from constructing an invalid key range.
 */
export function matchesNothing(filter: Filter): boolean {
  return filter.limit === 0 || (filter.since ?? 0) > (filter.until ?? Number.MAX_SAFE_INTEGER);
}
