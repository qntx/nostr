import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import type { Gossip } from "../gossip/gossip.ts";
import type { AdmittedRelayUrl } from "../nips/relay-admission.ts";
import type { AdmittedRoutedJob, PoolSubscribeOptions, RelayDialer } from "../relay/pool.ts";
import type { Closer } from "../relay/subscription.ts";
import { ClientError } from "./types.ts";

/** Remainder is one job on defaults; throw before any REQ when defaults are empty. */
export function jobsForFilters(
  gossip: Gossip,
  filters: ReadonlyArray<Filter>,
  defaultRelays: () => ReadonlyArray<AdmittedRelayUrl>,
): AdmittedRoutedJob[] {
  const routed = filters.map((f) => gossip.route(f));
  const needsDefaults = routed.some((r) => r.remainder !== undefined);
  const defaults = needsDefaults ? defaultRelays() : undefined;
  const jobs: AdmittedRoutedJob[] = [];
  for (const r of routed) {
    for (const [url, sub] of r.perRelay) {
      jobs.push({ urls: [url], filters: [sub] });
    }
    if (r.remainder !== undefined) {
      if (defaults === undefined) {
        throw new ClientError("unrouted remainder without default relays");
      }
      jobs.push({ urls: defaults, filters: [r.remainder] });
    }
  }
  return jobs;
}

export async function fetchGossip(
  dialer: RelayDialer,
  gossip: Gossip,
  filters: ReadonlyArray<Filter>,
  defaultRelays: () => ReadonlyArray<AdmittedRelayUrl>,
  opts?: {
    timeoutMs?: number | undefined;
    signal?: AbortSignal | undefined;
    onEvent?: ((event: Event, relayUrl: string) => void) | undefined;
  },
): Promise<Event[]> {
  return dialer.fetchRouted(jobsForFilters(gossip, filters, defaultRelays), {
    timeoutMs: opts?.timeoutMs,
    signal: opts?.signal,
    onEvent: opts?.onEvent,
  });
}

export function subscribeGossip(
  dialer: RelayDialer,
  gossip: Gossip,
  filters: ReadonlyArray<Filter>,
  defaultRelays: () => ReadonlyArray<AdmittedRelayUrl>,
  opts: PoolSubscribeOptions,
): Closer {
  const jobs = jobsForFilters(gossip, filters, defaultRelays);
  if (jobs.length === 0) {
    queueMicrotask(() => opts.onEose?.());
    return {
      close: () => {
        /* empty */
      },
    };
  }
  return dialer.subscribeRouted(jobs, opts);
}
