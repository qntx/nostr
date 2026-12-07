import { throwIfAborted } from "../core/abort.ts";
import { NostrError } from "../core/error.ts";
import type { Event } from "../core/event.ts";
import { sortedEvents } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { Kind } from "../core/kind.ts";
import { invokeSafely } from "../core/report.ts";
import type { Mutable } from "../core/util.ts";
import { nowSeconds } from "../core/util.ts";
import type { Gossip } from "../gossip/gossip.ts";
import { MAX_ROUTED_RELAYS_PER_OPERATION, configuredRelayUrls } from "../nips/relay-admission.ts";
import type { AdmittedRelayUrl } from "../nips/relay-admission.ts";
import type { RelayDialer } from "../relay/pool.ts";
import { RecentIds } from "../relay/recent-ids.ts";
import { DEFAULT_REQUEST_TIMEOUT_MS } from "../relay/relay.ts";
import type { Closer } from "../relay/subscription.ts";
import { toStorageError } from "../storage/error.ts";
import { outboxBoundKey } from "../storage/put.ts";
import type { EventStore, OutboxBound } from "../storage/types.ts";

export type { OutboxBound } from "../storage/types.ts";

/** Outbox feed lifecycle error (e.g. use after close). */
export class OutboxError extends NostrError {
  override name = "OutboxError";
}

/** Trailing-flush delay for live bound persistence: one write per dirty bound per window. */
export const BOUND_FLUSH_MS = 1000;

/** Options for {@link OutboxFeed}. */
export type OutboxFeedOptions = {
  /** The relay dialer every fetch/subscribe goes through ({@link LoaderContextOptions.dialer}). */
  dialer: RelayDialer;
  gossip: Gossip;
  storage: EventStore;
  /**
   * Fallback relays when an author has no known outbox routes. Caller-configured: branded with
   * {@link configuredRelayUrls} (normalized, never filtered).
   */
  discoveryRelays: ReadonlyArray<string>;
  authors: ReadonlyArray<string>;
  /** Event kinds to fetch. Default `[Kind.TextNote]`. */
  kinds?: ReadonlyArray<number> | undefined;
  /** Max write-relays to use per author. Default 3. */
  maxRelaysPerAuthor?: number | undefined;
  fetchTimeoutMs?: number | undefined;
  /** Called for live events after observe, and for sync events returned by applySync. */
  onEvent?: ((event: Event) => void) | undefined;
  /** Live ingest (e.g. `client.observe`) with the source relay URL. StartLive never putManys. */
  observe?: ((event: Event, relayUrl: string) => void) | undefined;
  /**
   * Every receipt from every relay — live (including duplicates the feed's own dedupe skips) and
   * sync fetch batches — for seenOn bookkeeping.
   */
  seen?: ((event: Event, relayUrl: string) => void) | undefined;
  /**
   * Sync path only. Awaited. Return events that should advance bounds. Throw → sync throws, bounds
   * unchanged.
   */
  applySync?: ((events: ReadonlyArray<Event>) => Promise<ReadonlyArray<Event>>) | undefined;
  /** Load kind:10002 for authors before sync when routes are missing. Requires a relay-list loader. */
  hydrate?: ((pubkeys: ReadonlyArray<string>) => Promise<void>) | undefined;
};

/**
 * Group authors by outbox relay (discovery fallback). `prefer` reorders existing candidates only;
 * it never appends a URL that is not already in the author's outbox or discovery list. Returns
 * Map<relayUrl, authors[]>.
 */
export function groupAuthorsByOutboxRelay(
  authors: ReadonlyArray<string>,
  gossip: Gossip,
  discoveryRelays: ReadonlyArray<AdmittedRelayUrl>,
  maxRelaysPerAuthor = 3,
  prefer: ReadonlyArray<AdmittedRelayUrl> = [],
): Map<AdmittedRelayUrl, string[]> {
  // Cap only the untrusted routed relays this batch can actually dial. Discovery relays are
  // caller-configured: they neither consume cap slots nor become skipped when routing overlaps.
  const configured = new Set<string>(discoveryRelays);
  const preferSet = new Set<string>(prefer);
  const chosen = new Set<AdmittedRelayUrl>();
  const leftover = new Set<string>();
  const routedByAuthor = new Map<string, AdmittedRelayUrl[]>();
  for (const author of authors) {
    const pk = author.toLowerCase();
    const preferred: AdmittedRelayUrl[] = [];
    const rest: AdmittedRelayUrl[] = [];
    for (const url of gossip.outboxRelays(pk)) {
      if (preferSet.has(url)) {
        preferred.push(url);
      } else {
        rest.push(url);
      }
    }
    const usable: AdmittedRelayUrl[] = [];
    let routed = false;
    for (const url of [...preferred, ...rest].slice(0, maxRelaysPerAuthor)) {
      if (configured.has(url) || chosen.has(url)) {
        usable.push(url);
        routed = true;
      } else if (chosen.size < MAX_ROUTED_RELAYS_PER_OPERATION) {
        chosen.add(url);
        usable.push(url);
        routed = true;
      }
    }
    if (!routed) {
      leftover.add(pk);
    }
    routedByAuthor.set(pk, usable);
  }
  const discovery = discoveryRelays;
  const map = new Map<AdmittedRelayUrl, string[]>();

  for (const author of authors) {
    const pk = author.toLowerCase();
    const urls: ReadonlyArray<AdmittedRelayUrl> = leftover.has(pk)
      ? discovery
      : (routedByAuthor.get(pk) ?? []);
    const preferred: AdmittedRelayUrl[] = [];
    const rest: AdmittedRelayUrl[] = [];
    for (const url of urls) {
      if (preferSet.has(url)) {
        preferred.push(url);
      } else {
        rest.push(url);
      }
    }
    for (const url of [...preferred, ...rest].slice(0, maxRelaysPerAuthor)) {
      const list = map.get(url) ?? [];
      if (!list.includes(pk)) {
        list.push(pk);
      }
      map.set(url, list);
    }
  }
  return map;
}

/**
 * Outbox-model feed: history sync + live subscription for a set of authors, routed via NIP-65 write
 * relays (with discovery fallback).
 */
export class OutboxFeed {
  readonly #dialer: RelayDialer;
  readonly #gossip: Gossip;
  readonly #storage: EventStore;
  readonly #discovery: AdmittedRelayUrl[];
  readonly #kinds: number[];
  readonly #maxRelays: number;
  readonly #timeoutMs: number;
  readonly #onEvent: ((event: Event) => void) | undefined;
  readonly #observe: ((event: Event, relayUrl: string) => void) | undefined;
  readonly #seen: ((event: Event, relayUrl: string) => void) | undefined;
  readonly #applySync:
    | ((events: ReadonlyArray<Event>) => Promise<ReadonlyArray<Event>>)
    | undefined;
  readonly #hydrate: ((pubkeys: ReadonlyArray<string>) => Promise<void>) | undefined;
  readonly #bounds = new Map<string, Mutable<OutboxBound>>();
  /** Bound keys dirtied by live events since the last flush. */
  readonly #dirtyBounds = new Set<string>();
  #boundTimer: ReturnType<typeof setTimeout> | undefined;
  #authors: string[];
  #liveCloser: Closer | undefined;
  #closed = false;

  constructor(opts: OutboxFeedOptions) {
    this.#dialer = opts.dialer;
    this.#gossip = opts.gossip;
    this.#storage = opts.storage;
    this.#discovery = configuredRelayUrls(opts.discoveryRelays);
    this.#authors = [...new Set(opts.authors.map((a) => a.toLowerCase()))];
    this.#kinds = [...(opts.kinds ?? [Kind.TextNote])];
    this.#maxRelays = opts.maxRelaysPerAuthor ?? 3;
    this.#timeoutMs = opts.fetchTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.#onEvent = opts.onEvent;
    this.#observe = opts.observe;
    this.#seen = opts.seen;
    this.#applySync = opts.applySync;
    this.#hydrate = opts.hydrate;
  }

  get authors(): ReadonlyArray<string> {
    return this.#authors;
  }

  get kinds(): ReadonlyArray<number> {
    return this.#kinds;
  }

  /** Replace the author set (does not auto-restart live). */
  setAuthors(authors: ReadonlyArray<string>): void {
    this.#authors = [...new Set(authors.map((a) => a.toLowerCase()))];
  }

  getBound(pubkey: string, kind: number): OutboxBound | undefined {
    return this.#bounds.get(outboxBoundKey(pubkey, kind));
  }

  /** Load NIP-65 relay lists for authors that have no outbox routes yet. */
  async hydrate(): Promise<void> {
    this.#assertOpen();
    if (!this.#hydrate) {
      return;
    }
    const missing = this.#authors.filter((pk) => this.#gossip.outboxRelays(pk).length === 0);
    if (missing.length === 0) {
      return;
    }
    await this.#hydrate(missing);
  }

  /** One-shot history pull. Persistence is `applySync`; bounds move only for events it returns. */
  async sync(opts?: {
    limit?: number | undefined;
    since?: number | undefined;
    until?: number | undefined;
    signal?: AbortSignal | undefined;
    /** Skip hydrate() even if provided. */
    skipHydrate?: boolean | undefined;
  }): Promise<Event[]> {
    this.#assertOpen();
    if (opts?.skipHydrate !== true) {
      await this.hydrate();
    }
    await this.#hydrateBoundsFromStore();

    const byRelay = groupAuthorsByOutboxRelay(
      this.#authors,
      this.#gossip,
      this.#discovery,
      this.#maxRelays,
      this.#dialer.connectedUrls(),
    );

    if (byRelay.size === 0) {
      return [];
    }

    const byId = new Map<string, Event>();
    await Promise.all(
      [...byRelay.entries()].map(async ([url, authors]) => {
        throwIfAborted(opts?.signal);

        const filters = this.#syncFilters(authors, opts);
        try {
          const batch = await this.#dialer.fetch([url], filters, {
            timeoutMs: this.#timeoutMs,
            signal: opts?.signal,
            onEvent: (event, relayUrl) => invokeSafely(() => this.#seen?.(event, relayUrl)),
          });
          for (const event of batch) {
            byId.set(event.id, event);
          }
        } catch (error) {
          // An abort rejects the whole sync; per-relay failures are skipped.
          if (opts?.signal?.aborted === true) {
            throw error;
          }
        }
      }),
    );

    const unique = [...byId.values()];
    if (unique.length === 0) {
      return [];
    }

    let applied: ReadonlyArray<Event> = [];
    if (this.#applySync) {
      try {
        applied = await this.#applySync(unique);
      } catch (error) {
        throw toStorageError(error);
      }
    }
    const dirty = new Set<string>();
    for (const event of applied) {
      this.#updateBounds(event);
      dirty.add(outboxBoundKey(event.pubkey, event.kind));
      invokeSafely(() => this.#onEvent?.(event));
    }
    await this.#persistBounds(dirty);
    return sortedEvents(unique);
  }

  /**
   * Start a live subscription across outbox relays for the current authors. Closes any previous
   * live subscription.
   */
  startLive(opts?: { signal?: AbortSignal | undefined; since?: number | undefined }): Closer {
    this.#assertOpen();
    this.#liveCloser?.close("restart");

    const byRelay = groupAuthorsByOutboxRelay(
      this.#authors,
      this.#gossip,
      this.#discovery,
      this.#maxRelays,
      this.#dialer.connectedUrls(),
    );

    // bounded dedupe (F14 sibling): an unbounded Set here grows forever on a long-lived feed
    const seen = new RecentIds();
    const closers: Closer[] = [];
    const since = opts?.since ?? nowSeconds() - 60;

    for (const [url, authors] of byRelay) {
      const filter: Filter = {
        authors,
        kinds: this.#kinds,
        since,
      };
      closers.push(
        this.#dialer.subscribe([url], [filter], {
          signal: opts?.signal,
          onEvent: (event, relayUrl) => {
            invokeSafely(() => this.#seen?.(event, relayUrl));
            if (seen.has(event.id)) {
              return;
            }
            seen.add(event.id);
            this.#noteEvent(event, relayUrl);
          },
        }),
      );
    }

    const closer = {
      close: (reason?: string) => {
        for (const c of closers) {
          c.close(reason);
        }
        if (this.#liveCloser === closer) {
          this.#liveCloser = undefined;
        }
      },
    };
    this.#liveCloser = closer;
    return closer;
  }

  /** Convenience: hydrate + sync + startLive. */
  async start(opts?: {
    limit?: number | undefined;
    signal?: AbortSignal | undefined;
  }): Promise<Closer & { events: Event[] }> {
    const events = await this.sync({ limit: opts?.limit, signal: opts?.signal });
    const live = this.startLive({ signal: opts?.signal });
    return { close: (r) => live.close(r), events };
  }

  close(): void {
    this.#closed = true;
    this.#liveCloser?.close("feed closed");
    this.#liveCloser = undefined;
    if (this.#boundTimer !== undefined) {
      clearTimeout(this.#boundTimer);
      this.#boundTimer = undefined;
    }
    void this.#flushBounds();
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new OutboxError("OutboxFeed is closed");
    }
  }

  async #hydrateBoundsFromStore(): Promise<void> {
    await Promise.all(
      this.#authors.flatMap((pk) =>
        this.#kinds.map(async (kind) => {
          const key = outboxBoundKey(pk, kind);
          if (this.#bounds.has(key)) {
            return;
          }
          const bound = await this.#storage.getOutboxBound(pk, kind);
          if (!bound) {
            return;
          }
          await this.#storage.setOutboxBound(pk, kind, bound);
          this.#bounds.set(key, { oldest: bound.oldest, newest: bound.newest });
        }),
      ),
    );
  }

  #syncFilters(
    authors: string[],
    opts?: { limit?: number | undefined; since?: number | undefined; until?: number | undefined },
  ): Filter[] {
    const base: Filter = {
      kinds: this.#kinds,
      limit: opts?.limit ?? 50,
      ...(opts?.until === undefined ? {} : { until: opts.until }),
    };

    if (opts?.since !== undefined) {
      return [{ ...base, authors, since: opts.since }];
    }

    const bounded: string[] = [];
    const unbounded: string[] = [];
    let minBoundedNewest: number | undefined;

    for (const pk of authors) {
      let newest: number | undefined;
      let complete = true;
      for (const kind of this.#kinds) {
        const b = this.#bounds.get(outboxBoundKey(pk, kind));
        if (!b) {
          complete = false;
          break;
        }
        newest = Math.min(newest ?? b.newest, b.newest);
      }
      if (complete && newest !== undefined) {
        bounded.push(pk);
        if (minBoundedNewest === undefined || newest < minBoundedNewest) {
          minBoundedNewest = newest;
        }
      } else {
        unbounded.push(pk);
      }
    }

    if (bounded.length === 0 || minBoundedNewest === undefined) {
      return [{ ...base, authors }];
    }
    // A bound far in the future (bad clock, hostile stored data) must not push `since` past wall
    // clock — clamp at this single consumer point so live-updated, persisted, and store-derived
    // bounds are all covered. Worst case is re-delivery, never loss.
    const since = Math.max(0, Math.min(minBoundedNewest, nowSeconds()) - 1);
    if (unbounded.length === 0) {
      return [{ ...base, authors, since }];
    }
    return [
      { ...base, authors: bounded, since },
      { ...base, authors: unbounded },
    ];
  }

  #noteEvent(event: Event, relayUrl: string): void {
    this.#updateBounds(event);
    const key = outboxBoundKey(event.pubkey, event.kind);
    if (this.#bounds.has(key)) {
      this.#dirtyBounds.add(key);
      this.#boundTimer ??= setTimeout(() => {
        this.#boundTimer = undefined;
        void this.#flushBounds();
      }, BOUND_FLUSH_MS);
    }
    invokeSafely(() => this.#observe?.(event, relayUrl));
    invokeSafely(() => this.#onEvent?.(event));
  }

  /** Persist all bounds dirtied since the last flush. Best-effort: errors are swallowed. */
  async #flushBounds(): Promise<void> {
    const keys = [...this.#dirtyBounds];
    this.#dirtyBounds.clear();
    try {
      await this.#persistBounds(keys);
    } catch {
      // Bound persistence is best-effort.
    }
  }

  async #persistBounds(keys: Iterable<string>): Promise<void> {
    const writes: Array<Promise<void>> = [];
    for (const key of keys) {
      const bound = this.#bounds.get(key);
      if (!bound) {
        continue;
      }
      const sep = key.lastIndexOf(":");
      writes.push(
        this.#storage.setOutboxBound(key.slice(0, sep), Number(key.slice(sep + 1)), {
          oldest: bound.oldest,
          newest: bound.newest,
        }),
      );
    }
    if (writes.length === 0) {
      return;
    }
    try {
      await Promise.all(writes);
    } catch (error) {
      throw toStorageError(error);
    }
  }

  #updateBounds(event: Event): void {
    const key = outboxBoundKey(event.pubkey, event.kind);
    const prev = this.#bounds.get(key);
    if (!prev) {
      this.#bounds.set(key, { oldest: event.created_at, newest: event.created_at });
      return;
    }
    if (event.created_at < prev.oldest) {
      prev.oldest = event.created_at;
    }
    if (event.created_at > prev.newest) {
      prev.newest = event.created_at;
    }
  }
}
