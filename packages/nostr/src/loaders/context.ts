import type { Event } from "../core/event.ts";
import { nowSeconds } from "../core/util.ts";
import { configuredRelayUrls } from "../nips/relay-admission.ts";
import type { AdmittedRelayUrl } from "../nips/relay-admission.ts";
import type { RelayDialer } from "../relay/pool.ts";
import { DEFAULT_REQUEST_TIMEOUT_MS } from "../relay/relay.ts";
import type { ReactiveEventStore } from "../store/reactive.ts";

export type LoaderContextOptions = {
  /** The relay dialer every fetch goes through; untrusted hints are admitted via `dialer.admit`. */
  dialer: RelayDialer;
  /**
   * Fallback / discovery relays when no per-user routing is known. Caller-configured: branded with
   * {@link configuredRelayUrls} (normalized, never filtered).
   */
  relays: ReadonlyArray<string>;
  /** The reactive index loaders read from and feed fetched events into. */
  index: ReactiveEventStore;
  /**
   * Inbound-event sink for fetched events. Defaults to `index.add`; Client supplies its single
   * ingest path so loader fetches get gossip meta and persistence like every other inbound event.
   */
  ingest?: ((event: Event, relayUrl: string) => void) | undefined;
  /** Max age (seconds) before a fetched replaceable is considered stale. Default 2 days. */
  staleAfterSec?: number | undefined;
  fetchTimeoutMs?: number | undefined;
};

/** Internal dependency bag for loaders — never a module-level singleton. */
export class LoaderContext {
  readonly dialer: RelayDialer;
  readonly index: ReactiveEventStore;
  readonly ingest: (event: Event, relayUrl: string) => void;
  readonly staleAfterSec: number;
  readonly fetchTimeoutMs: number;
  #relays: AdmittedRelayUrl[];

  constructor(opts: LoaderContextOptions) {
    this.dialer = opts.dialer;
    this.#relays = configuredRelayUrls(opts.relays);
    this.index = opts.index;
    this.ingest = opts.ingest ?? ((event, relayUrl) => this.index.add(event, relayUrl));
    this.staleAfterSec = opts.staleAfterSec ?? 60 * 60 * 24 * 2;
    this.fetchTimeoutMs = opts.fetchTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  }

  /** Snapshot of discovery/fallback relays. */
  get relays(): ReadonlyArray<AdmittedRelayUrl> {
    return this.#relays;
  }

  addRelay(url: string): void {
    const [admitted] = configuredRelayUrls([url]);
    if (admitted !== undefined && !this.#relays.includes(admitted)) {
      this.#relays.push(admitted);
    }
  }

  removeRelay(url: string): void {
    this.#relays = this.#relays.filter((r) => r !== url);
  }

  setRelays(urls: ReadonlyArray<string>): void {
    this.#relays = configuredRelayUrls(urls);
  }

  isFresh(fetchedAt: number, now: number = nowSeconds()): boolean {
    return now - fetchedAt < this.staleAfterSec;
  }
}
