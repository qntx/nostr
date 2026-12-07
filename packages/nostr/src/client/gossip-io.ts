import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import type { Gossip } from "../gossip/gossip.ts";
import type { AdmittedRelayUrl } from "../nips/relay-admission.ts";
import type { AdmittedRoutedJob, PoolSubscribeOptions, RelayDialer } from "../relay/pool.ts";
import type { Closer } from "../relay/subscription.ts";
import { ClientError } from "./types.ts";

/** Every remainder filter is a default-relay job; throw before any REQ when defaults are empty. */
export function jobsForFilters(
  gossip: Gossip,
  filters: ReadonlyArray<Filter>,
  defaultRelays: () => ReadonlyArray<AdmittedRelayUrl>,
): AdmittedRoutedJob[] {
  const routed = gossip.route(filters);
  const jobs: AdmittedRoutedJob[] = [];
  for (const [url, subs] of routed.perRelay) {
    for (const sub of subs) {
      jobs.push({ urls: [url], filters: [sub] });
    }
  }
  if (routed.remainder.length > 0) {
    const defaults = defaultRelays();
    if (defaults.length === 0) {
      throw new ClientError("unrouted remainder without default relays");
    }
    for (const remainder of routed.remainder) {
      jobs.push({ urls: defaults, filters: [remainder] });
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
