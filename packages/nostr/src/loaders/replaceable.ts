import { touchKey, trimOldest } from "../core/collections.ts";
import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { formatEventAddress } from "../core/tag.ts";
import { nowSeconds } from "../core/util.ts";
import type { LoaderContext } from "./context.ts";
import { DataLoader } from "./dataloader.ts";

/** Result of a replaceable load: the winning event (or none) and freshness. */
export type ReplaceableLoadResult = {
  readonly event: Event | undefined;
  readonly fresh: boolean;
};

/** `default`: fetch when stale or unfetched; `force`: always fetch; `cache-only`: index only. */
export type LoadStyle = "default" | "force" | "cache-only";

/** Loads the winning replaceable/addressable event of one kind for a pubkey. */
export type ReplaceableLoader = (
  pubkey: string,
  opts?: { hints?: string[] | undefined; style?: LoadStyle | undefined },
) => Promise<ReplaceableLoadResult>;

/** FIFO cap on per-address fetch records (misses included). */
const MAX_FETCHED_AT = 10_000;

/**
 * Address -> last network fetch. `hit` is true when the index held a winner right after that fetch;
 * a fresh `hit` record whose winner was evicted since must refetch instead of reporting a miss.
 */
type FetchedAt = Map<string, { at: number; hit: boolean }>;

/**
 * Batch-fetch replaceable events (kind + authors) via the pool. Fetched events are written into the
 * reactive index (`onEvent` records `seenOn`) and the winner is read back from it; the index — not
 * the loader — owns the stored value and winner selection. The loader only tracks per-address
 * `fetchedAt` timestamps so a recent fetch (including a miss) is not repeated within
 * `staleAfterSec`.
 */
export function createReplaceableLoader(ctx: LoaderContext, kind: number): ReplaceableLoader {
  type Key = { pubkey: string; hints?: string[] | undefined };

  const fetchedAt: FetchedAt = new Map();
  const markFetched = (addr: string, hit: boolean, now: number): void => {
    touchKey(fetchedAt, addr, { at: now, hit });
    trimOldest(fetchedAt, MAX_FETCHED_AT);
  };

  const loader = new DataLoader<Key, ReplaceableLoadResult, string>(
    async (keys) => {
      const authors = [...new Set(keys.map((k) => k.pubkey))];
      // per-key hints are untrusted: at most MAX_RELAY_HINTS_PER_SOURCE admitted URLs per key
      const relays = [
        ...new Set([...keys.flatMap((k) => ctx.dialer.admit(k.hints ?? [])), ...ctx.relays]),
      ];
      if (relays.length > 0) {
        const filter: Filter = { kinds: [kind], authors };
        await ctx.dialer.fetch(relays, [filter], {
          timeoutMs: ctx.fetchTimeoutMs,
          onEvent: (event, relayUrl) => ctx.ingest(event, relayUrl),
        });
      }
      const now = nowSeconds();
      return keys.map((k) => {
        const addr = formatEventAddress(kind, k.pubkey, "");
        const event = ctx.index.getByAddress(addr);
        // Record the fetch even when nothing came back: a recent miss must
        // not be retried on every `default` load.
        markFetched(addr, event !== undefined, now);
        return { event, fresh: true };
      });
    },
    {
      cache: false,
      cacheKeyFn: (k) => `${kind}:${k.pubkey}:${(k.hints ?? []).join(",")}`,
      maxBatchSize: 50,
    },
  );

  return async (pubkey, opts) => {
    const pk = pubkey.toLowerCase();
    const address = formatEventAddress(kind, pk, "");
    const style = opts?.style ?? "default";
    const current = (): Event | undefined => ctx.index.getByAddress(address);

    if (style === "cache-only") {
      return { event: current(), fresh: false };
    }
    if (style === "default") {
      const rec = fetchedAt.get(address);
      const event = current();
      // A fresh record short-circuits the fetch, unless it was a hit whose
      // winner has since been evicted — that would report a stale miss.
      if (rec !== undefined && ctx.isFresh(rec.at) && (!rec.hit || event !== undefined)) {
        return { event, fresh: false };
      }
    }
    return loader.load({ pubkey: pk, hints: opts?.hints });
  };
}
