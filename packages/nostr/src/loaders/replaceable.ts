import { touchKey, trimOldest } from "../core/collections.ts";
import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { formatEventAddress } from "../core/tag.ts";
import { nowSeconds } from "../core/util.ts";
import { MAX_ROUTED_RELAYS_PER_OPERATION } from "../nips/relay-admission.ts";
import type { AdmittedRelayUrl } from "../nips/relay-admission.ts";
import type { LoaderContext } from "./context.ts";
import { DataLoader } from "./dataloader.ts";

/** Result of a replaceable load: the winning event (or none) and freshness. */
export type ReplaceableLoadResult = {
  readonly event: Event | undefined;
  readonly fresh: boolean;
  /** This key's admitted hint relays not dialled because the batch reached the routed-relay cap. */
  readonly skippedHints: ReadonlyArray<AdmittedRelayUrl>;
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
      // Per-key hints are untrusted and capped per source; across one batch at most
      // MAX_ROUTED_RELAYS_PER_OPERATION distinct hinted relays are dialled. Caller-configured
      // ctx.relays are added separately and never counted.
      const chosenHints = new Set<AdmittedRelayUrl>();
      const configured = new Set<AdmittedRelayUrl>(ctx.relays);
      const hintPlan = keys.map((k) => {
        const chosen: AdmittedRelayUrl[] = [];
        const skippedHints: AdmittedRelayUrl[] = [];
        for (const url of ctx.dialer.admit(k.hints ?? [])) {
          if (configured.has(url)) {
            continue;
          }
          if (chosenHints.has(url)) {
            chosen.push(url);
          } else if (chosenHints.size < MAX_ROUTED_RELAYS_PER_OPERATION) {
            chosenHints.add(url);
            chosen.push(url);
          } else {
            skippedHints.push(url);
          }
        }
        return { chosen, skippedHints };
      });
      const relays = [...new Set([...hintPlan.flatMap((plan) => plan.chosen), ...ctx.relays])];
      if (relays.length > 0) {
        const filter: Filter = { kinds: [kind], authors };
        await ctx.dialer.fetch(relays, [filter], {
          timeoutMs: ctx.fetchTimeoutMs,
          onEvent: (event, relayUrl) => ctx.ingest(event, relayUrl),
        });
      }
      const now = nowSeconds();
      return keys.map((k, index) => {
        const addr = formatEventAddress(kind, k.pubkey, "");
        const event = ctx.index.getByAddress(addr);
        // Record the fetch even when nothing came back: a recent miss must
        // not be retried on every `default` load.
        markFetched(addr, event !== undefined, now);
        return { event, fresh: true, skippedHints: hintPlan[index]?.skippedHints ?? [] };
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
      return { event: current(), fresh: false, skippedHints: [] };
    }
    if (style === "default") {
      const rec = fetchedAt.get(address);
      const event = current();
      // A fresh record short-circuits the fetch, unless it was a hit whose
      // winner has since been evicted — that would report a stale miss.
      if (rec !== undefined && ctx.isFresh(rec.at) && (!rec.hit || event !== undefined)) {
        return { event, fresh: false, skippedHints: [] };
      }
    }
    return loader.load({ pubkey: pk, hints: opts?.hints });
  };
}
