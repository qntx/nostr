import { EventBuilder } from "../core/builder.ts";
import { Emitter } from "../core/emitter.ts";
import { EventValidationError } from "../core/error.ts";
import { sortedEvents } from "../core/event.ts";
import type { Event, EventTemplate, UnsignedEvent } from "../core/event.ts";
import { canonicalizeFilters, matchFilters } from "../core/filter.ts";
import type { Filter } from "../core/filter.ts";
import { normalizeURL } from "../core/util.ts";
import { verifyEvent } from "../core/verifier.ts";
import { Gossip } from "../gossip/index.ts";
import { createLoaders, OutboxFeed } from "../loaders/index.ts";
import type { Loaders } from "../loaders/index.ts";
import type { Recipient } from "../nips/nip17.ts";
import { isGiftWrapKind, requireNip59Crypto } from "../nips/nip59.ts";
import type { Nip59Crypto } from "../nips/nip59.ts";
import {
  MAX_RELAY_HINTS_PER_SOURCE,
  MAX_ROUTED_RELAYS_PER_OPERATION,
  configuredRelayUrls,
} from "../nips/relay-admission.ts";
import type { AdmittedRelayUrl } from "../nips/relay-admission.ts";
import { Pool } from "../relay/pool.ts";
import type { RelayDialer, PoolFetchResult, PoolPublishResult } from "../relay/pool.ts";
import type { Closer } from "../relay/subscription.ts";
import { NoSignerError } from "../signer/error.ts";
import type { NostrSigner } from "../signer/types.ts";
import { toStorageError } from "../storage/error.ts";
import { MemoryIndex } from "../storage/memory-index.ts";
import { MemoryEventStore } from "../storage/memory.ts";
import type { EventStore } from "../storage/types.ts";
import { ReactiveEventStore } from "../store/reactive.ts";
import {
  fetchPrivateMessages,
  giftWrapRelays,
  sendPrivateMessage,
  setDmRelays,
  subscribePrivateMessages,
} from "./dm.ts";
import type { DmDeps } from "./dm.ts";
import { fetchGossip, subscribeGossip } from "./gossip-io.ts";
import { sync, syncToRelay } from "./sync.ts";
import type { SyncDeps } from "./sync.ts";
import { ClientError } from "./types.ts";
import type {
  ClientEventMap,
  ClientOptions,
  FetchEachOptions,
  FetchEventsOptions,
  FetchPrivateMessagesOptions,
  PrivateMessageSendResult,
  PublishOptions,
  ReceivedPrivateMessage,
  SendPrivateMessageOptions,
  SubscribeOptions,
  SubscribePrivateMessagesOptions,
  SyncOptions,
  SyncSummary,
} from "./types.ts";

function isFilterList(filter: Filter | ReadonlyArray<Filter>): filter is ReadonlyArray<Filter> {
  return Array.isArray(filter);
}

function toFilterList(filter: Filter | ReadonlyArray<Filter>): Filter[] {
  return canonicalizeFilters(isFilterList(filter) ? filter : [filter]);
}

/** Raw `e`/`a` tag relay hints of an event, in tag order (untrusted input for `dialer.admit`). */
function hintsOf(event: Event): string[] {
  const hints: string[] = [];
  for (const tag of event.tags) {
    if ((tag[0] === "e" || tag[0] === "a") && tag[2] !== undefined) {
      hints.push(tag[2]);
    }
  }
  return hints;
}

/** Layer-5 facade: signer + default relays + pool + loaders + gossip + event store. */
export class Client {
  readonly pool: Pool;
  readonly loaders: Loaders;
  readonly gossip: Gossip;
  readonly storage: EventStore;
  readonly index: ReactiveEventStore;
  #signer: NostrSigner | undefined;
  #relays: AdmittedRelayUrl[];
  readonly #dialer: RelayDialer;
  #shutdown = false;
  readonly #persistEvents: boolean;
  readonly #persistQueue: Event[] = [];
  #flushing: Promise<void> | undefined;
  readonly #events = new Emitter<ClientEventMap>();
  readonly #dmDeps: DmDeps;
  readonly #syncDeps: SyncDeps;

  constructor(opts: ClientOptions = {}) {
    const { signer, relays, automaticAuth, gossip, storage, index, persistEvents, ...poolOptions } =
      opts;
    this.#signer = signer;
    // Client-configured relays are trusted input: branded without filtering.
    this.#relays = configuredRelayUrls(relays ?? []);
    // The admission policy is frozen into the default Gossip at construction — a later
    // pool.setAllowInsecure() does not change an existing Gossip's policy.
    this.gossip =
      gossip ??
      new Gossip({
        admission: {
          allowInsecure: poolOptions.allowInsecure ?? false,
          allowPrivateHosts: poolOptions.allowPrivateHosts ?? false,
        },
      });
    this.storage = storage ?? new MemoryEventStore();
    this.index = index ?? new ReactiveEventStore();
    this.#persistEvents = persistEvents ?? true;
    this.pool = new Pool({
      ...poolOptions,
      enableReconnect: poolOptions.enableReconnect ?? true,
      // The sign function resolves the signer at challenge time, so
      // setSigner() takes effect on already-connected relays; challenges
      // without a signer are ignored by the relay (NoSignerError).
      automaticallyAuth:
        (automaticAuth ?? true)
          ? () => async (template) => {
              const signer = this.#signer;
              if (!signer) {
                throw new NoSignerError("no signer configured for AUTH");
              }
              const pk = await signer.getPublicKey();
              return signer.signEvent({ ...template, pubkey: pk });
            }
          : undefined,
    });
    this.#dialer = this.pool;
    this.loaders = createLoaders({
      dialer: this.#dialer,
      relays: this.#relays,
      index: this.index,
      ingest: (event, relayUrl) => this.#ingest(event, relayUrl),
    });
    this.#dmDeps = {
      dialer: this.#dialer,
      gossip: this.gossip,
      hydrateGossip: async (pubkeys) => this.hydrateGossip(pubkeys),
      ingest: (event, relayUrl) => this.#ingest(event, relayUrl),
      markSeen: (id, relayUrl) => {
        this.index.markSeen(id, relayUrl);
      },
      assertAlive: () => this.#assertAlive(),
      requireNip59Crypto: () => this.#requireNip59Crypto(),
      publish: async (eventOrBuilder, opts) => this.publish(eventOrBuilder, opts),
    };
    this.#syncDeps = {
      dialer: this.#dialer,
      storage: this.storage,
      persistEvents: this.#persistEvents,
      assertAlive: () => this.#assertAlive(),
      ingest: (event, relayUrl, opts) => this.#ingest(event, relayUrl, opts),
      markSeen: (id, relayUrl) => {
        this.index.markSeen(id, relayUrl);
      },
      defaultRelays: (urls) => this.#defaultRelays(urls),
    };
  }

  get signer(): NostrSigner | undefined {
    return this.#signer;
  }

  get relays(): ReadonlyArray<string> {
    return this.#relays;
  }

  get isShutdown(): boolean {
    return this.#shutdown;
  }

  setSigner(signer: NostrSigner | undefined): void {
    this.#signer = signer;
    // Re-arm relays whose AUTH challenge was ignored or rejected.
    this.pool.resetAuth();
  }

  addRelay(url: string): void {
    // oxlint-disable-next-line typescript/no-non-null-assertion -- exactly one valid input always yields exactly one entry
    const normalized = configuredRelayUrls([url])[0]!;
    if (!this.#relays.includes(normalized)) {
      this.#relays.push(normalized);
      this.loaders.addRelay(normalized);
    }
  }

  removeRelay(url: string): void {
    const normalized = normalizeURL(url);
    this.#relays = this.#relays.filter((r) => r !== normalized);
    this.loaders.removeRelay(normalized);
    this.pool.closeRelays([normalized]);
  }

  /** Connect all configured relays (best-effort; failures are ignored). */
  async connect(opts?: { signal?: AbortSignal | undefined }): Promise<void> {
    this.#assertAlive();
    await Promise.allSettled(
      this.#relays.map(async (url) => this.#dialer.ensureRelay(url, { signal: opts?.signal })),
    );
  }

  async shutdown(): Promise<void> {
    this.#shutdown = true;
    // Stop inbound events first: a live subscription would otherwise keep
    // refilling the persistence queue and the drain below would never settle.
    this.pool.close();
    while (this.#flushing !== undefined) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- waits for the current flush to settle
      await this.#flushing;
    }
  }

  /**
   * Listen for a client event. Multiple listeners per type are allowed and fire in registration
   * order; a throwing listener is reported and does not break the dispatch. Returns an unsubscribe
   * function.
   */
  on<K extends keyof ClientEventMap>(
    type: K,
    listener: (err: ClientEventMap[K]) => void,
  ): () => void {
    return this.#events.on(type, listener);
  }

  #assertAlive(): void {
    if (this.#shutdown) {
      throw new ClientError("client is shut down");
    }
  }

  // `urls` overrides are caller-configured (trust site); the client default relays were
  // branded at construction. Output is always dialable.
  #defaultRelays(urls?: ReadonlyArray<string>): ReadonlyArray<AdmittedRelayUrl> {
    if (urls !== undefined) {
      const list = configuredRelayUrls(urls);
      if (list.length === 0) {
        throw new ClientError("no relays configured");
      }
      return list;
    }
    if (this.#relays.length === 0) {
      throw new ClientError("no relays configured");
    }
    return this.#relays;
  }

  /**
   * Ingest one inbound event: index (with relay URL) → meta → persistence. The event must carry a
   * valid signature; {@link EventValidationError} is thrown otherwise. Events delivered by relay
   * subscriptions are already verified, so this is a WeakSet cache hit on those paths.
   */
  observe(event: Event, relayUrl?: string): void {
    if (!verifyEvent(event)) {
      throw new EventValidationError("observe requires a verified event");
    }
    this.#ingest(event, relayUrl);
  }

  /**
   * Ingest many events (deduped by id, order preserved) as one persist batch. Every event must
   * carry a valid signature — all are verified before anything is ingested, so a batch is
   * all-or-nothing.
   */
  observeAll(events: ReadonlyArray<Event>): void {
    for (const event of events) {
      if (!verifyEvent(event)) {
        throw new EventValidationError("observe requires a verified event");
      }
    }
    const seen = new Set<string>();
    for (const event of events) {
      if (seen.has(event.id)) {
        continue;
      }
      seen.add(event.id);
      this.#ingest(event);
    }
  }

  /**
   * The single inbound-event pipeline: reactive index add (with the source relay URL recorded in
   * seenOn), gossip routing meta, then the persistence decision. `persist: false` skips the storage
   * queue for callers that persist via their own awaited `putMany` (down-sync); `meta: false` is a
   * pure sighting/index add.
   */
  #ingest(event: Event, relayUrl?: string, opts?: { persist?: boolean; meta?: boolean }): void {
    this.index.add(event, relayUrl);
    if (opts?.meta !== false) {
      this.gossip.ingest(event);
    }
    if (opts?.persist !== false) {
      this.#queuePersist(event);
    }
  }

  /** Gossip + persistence for an event the index already holds — no redundant `index.add`. */
  #ingestMeta(event: Event): void {
    this.gossip.ingest(event);
    this.#queuePersist(event);
  }

  #queuePersist(event: Event): void {
    if (!this.#persistEvents || this.#shutdown) {
      return;
    }
    this.#persistQueue.push(event);
    this.#armFlush();
  }

  #armFlush(): void {
    if (this.#flushing) {
      return;
    }
    this.#flushing = this.#flushLoop();
  }

  async #flushLoop(): Promise<void> {
    try {
      await new Promise<void>((resolve) => {
        queueMicrotask(resolve);
      });
      while (this.#persistQueue.length > 0) {
        const batch = this.#persistQueue.splice(0);
        try {
          // oxlint-disable-next-line eslint/no-await-in-loop -- queued batches are persisted in order
          await this.storage.putMany(batch);
        } catch (error) {
          this.#events.emit("storageerror", toStorageError(error));
        }
      }
    } finally {
      this.#flushing = undefined;
      if (this.#persistQueue.length > 0) {
        this.#armFlush();
      }
    }
  }

  /**
   * Explicitly load kind:10002 and kind:10050 lists for pubkeys and feed gossip. Does not
   * background-fetch unknown authors on every subscribe (predictable DX).
   */
  async hydrateGossip(
    pubkeys: ReadonlyArray<string>,
    opts?: { hints?: string[]; force?: boolean },
  ): Promise<void> {
    this.#assertAlive();
    await Promise.all(
      pubkeys.map(async (pk) => {
        const style = opts?.force === true ? "force" : "default";
        const [relayList, dmList] = await Promise.all([
          this.loaders.relayList(pk, { hints: opts?.hints, style }),
          this.loaders.dmRelayList(pk, { hints: opts?.hints, style }),
        ]);
        if (relayList.event) {
          this.observe(relayList.event);
        }
        if (dmList.event) {
          this.observe(dmList.event);
        }
      }),
    );
  }

  /**
   * Create an outbox-model feed for the given authors (NIP-65 write relays). Live events go through
   * {@link observe}; sync persists via applySync.
   */
  outbox(opts: {
    authors: ReadonlyArray<string>;
    kinds?: ReadonlyArray<number>;
    onEvent?: (event: Event) => void;
    maxRelaysPerAuthor?: number;
  }): OutboxFeed {
    this.#assertAlive();
    return new OutboxFeed({
      dialer: this.#dialer,
      gossip: this.gossip,
      storage: this.storage,
      discoveryRelays: this.#relays,
      authors: opts.authors,
      kinds: opts.kinds,
      onEvent: opts.onEvent,
      maxRelaysPerAuthor: opts.maxRelaysPerAuthor,
      observe: (event, relayUrl) => this.observe(event, relayUrl),
      seen: (event, relayUrl) => this.#ingest(event, relayUrl, { persist: false, meta: false }),
      applySync: async (events) => {
        if (!this.#persistEvents) {
          for (const event of events) {
            this.#ingest(event, undefined, { persist: false });
          }
          return [];
        }
        const results = await this.storage.putMany(events);
        const applied: Event[] = [];
        for (const [i, event] of events.entries()) {
          const result = results[i];
          if (
            result === "rejected" ||
            result === "ephemeral" ||
            result === "invalid" ||
            result === "expired"
          ) {
            continue;
          }
          this.#ingest(event, undefined, { persist: false });
          applied.push(event);
        }
        return applied;
      },
      hydrate: async (pubkeys) => this.hydrateGossip(pubkeys),
    });
  }

  #requireSigner(): NostrSigner {
    const signer = this.#signer;
    if (!signer) {
      throw new ClientError("no signer configured");
    }
    return signer;
  }

  async getPublicKey(): Promise<string> {
    return this.#requireSigner().getPublicKey();
  }

  async signEvent(unsigned: UnsignedEvent): Promise<Event> {
    return this.#requireSigner().signEvent(unsigned);
  }

  async signEventBuilder(builder: EventBuilder): Promise<Event> {
    return builder.sign(this.#requireSigner());
  }

  async signTemplate(template: EventTemplate): Promise<Event> {
    const signer = this.#requireSigner();
    const pubkey = await signer.getPublicKey();
    return signer.signEvent({ ...template, pubkey });
  }

  /**
   * Sign (if builder) and publish to relays. With `gossip: true`, prefers the author's NIP-65
   * outbox relays, tagged `p` inboxes, and up to 5 `e`/`a` tag relay hints when known. On any
   * successful OK, observes the event into storage/gossip.
   */
  async publish(
    eventOrBuilder: Event | EventBuilder,
    opts?: PublishOptions,
  ): Promise<PoolPublishResult[]> {
    this.#assertAlive();
    const event =
      eventOrBuilder instanceof EventBuilder
        ? await this.signEventBuilder(eventOrBuilder)
        : eventOrBuilder;

    let relays: ReadonlyArray<string> | ReadonlyArray<AdmittedRelayUrl> | undefined = opts?.relays;
    let skipped: AdmittedRelayUrl[] = [];
    if (!relays && isGiftWrapKind(event.kind)) {
      relays = giftWrapRelays(this.gossip, event);
    } else if (!relays && opts?.gossip === true) {
      const urls: AdmittedRelayUrl[] = [];
      const configured = new Set<string>(this.#relays);
      let routedCount = 0;
      const add = (list: ReadonlyArray<AdmittedRelayUrl>) => {
        for (const url of list) {
          if (urls.includes(url) || skipped.includes(url)) {
            continue;
          }
          if (configured.has(url)) {
            urls.push(url);
          } else if (routedCount >= MAX_ROUTED_RELAYS_PER_OPERATION) {
            skipped.push(url);
          } else {
            routedCount += 1;
            urls.push(url);
          }
        }
      };
      add(this.gossip.outboxRelays(event.pubkey));
      for (const tag of event.tags) {
        if (tag[0] === "p" && tag[1] !== undefined) {
          add(this.gossip.inboxRelays(tag[1]));
        }
      }
      // e/a tag relay hints are untrusted data: admission caps at MAX_RELAY_HINTS_PER_SOURCE
      add(this.#dialer.admit(hintsOf(event), MAX_RELAY_HINTS_PER_SOURCE));
      if (urls.length > 0) {
        relays = urls;
      } else {
        skipped = [];
      }
    }
    const results = await this.#dialer.publish(this.#defaultRelays(relays), event, {
      timeoutMs: opts?.timeoutMs,
    });
    const configured = new Set<string>(this.#relays);
    results.push(
      ...skipped
        .filter((url) => !configured.has(url))
        .map((url) => ({ url, status: "skipped" as const })),
    );

    const anyOk = results.some((r) => r.status === "ok");
    if (anyOk && opts?.observe !== false) {
      this.observe(event);
    }
    return results;
  }

  /**
   * Fetch events. With `gossip: true`, routes filters by NIP-65 when possible. With `localFirst:
   * true`, merges storage hits with network results.
   */
  async fetchEvents(
    filter: Filter | ReadonlyArray<Filter>,
    opts?: FetchEventsOptions,
  ): Promise<Event[]> {
    this.#assertAlive();
    const filters = toFilterList(filter);
    const shouldObserve = opts?.observe !== false;
    const candidates: Event[] = [];

    if (opts?.localFirst === true) {
      // Persisted storage is merged with the index below; storage may hold a
      // stale replaceable version, so it is only a candidate — the index wins.
      try {
        const local = await this.storage.query(filters);
        for (const e of local) {
          candidates.push(e);
          if (shouldObserve) {
            this.#ingest(e, undefined, { persist: false, meta: false });
          }
        }
      } catch (error) {
        this.#events.emit("storageerror", toStorageError(error));
      }
    }

    // Every inbound event lands in the index (with its relay URL) before the caller's
    // onEvent runs. `onEvent` fires once per relay delivery, so only the first sighting of
    // an id does a full index put — later relays are recorded via markSeen. The batch loop
    // below adds gossip meta and persistence without re-putting.
    const seenIds = new Set<string>();
    const onEvent = (event: Event, relayUrl: string) => {
      if (shouldObserve) {
        if (seenIds.has(event.id)) {
          this.index.markSeen(event.id, relayUrl);
        } else {
          seenIds.add(event.id);
          this.index.add(event, relayUrl);
        }
      }
      opts?.onEvent?.(event, relayUrl);
    };

    const batch =
      opts?.gossip !== true || opts.relays !== undefined
        ? await this.#dialer.fetch(this.#defaultRelays(opts?.relays), filters, {
            timeoutMs: opts?.timeoutMs,
            signal: opts?.signal,
            onEvent,
          })
        : await fetchGossip(this.#dialer, this.gossip, filters, () => this.#defaultRelays(), {
            timeoutMs: opts?.timeoutMs,
            signal: opts?.signal,
            onEvent,
          });
    for (const e of batch) {
      candidates.push(e);
      if (shouldObserve) {
        this.#ingestMeta(e);
      }
    }

    // Merge through a scratch index so NIP-01 replaceable winners, kind-5
    // deletions, dedupe and per-filter limits all apply to the result.
    // Ephemeral kinds are never stored; matching ones join the result directly.
    const tmp = new MemoryIndex();
    const ephemeral = new Map<string, Event>();
    const merged =
      opts?.localFirst === true ? [...this.index.query(filters), ...candidates] : candidates;
    for (const e of merged) {
      if (tmp.put(e) === "ephemeral" && matchFilters(filters, e)) {
        ephemeral.set(e.id, e);
      }
    }
    return sortedEvents([...tmp.query(filters), ...ephemeral.values()]);
  }

  /**
   * One-shot fetch with per-relay results: each entry reports its events and end reason (`eose`,
   * `closed`, `timeout`, or `failed` when the relay could not be reached). Events are ingested into
   * the index with each relay's URL in `seenOn` and persisted exactly like {@link fetchEvents}
   * (`observe` defaults to true). No gossip routing and no local merge.
   */
  async fetchEach(
    filter: Filter | ReadonlyArray<Filter>,
    opts?: FetchEachOptions,
  ): Promise<PoolFetchResult[]> {
    this.#assertAlive();
    const filters = toFilterList(filter);
    const results = await this.#dialer.fetchEach(this.#defaultRelays(opts?.relays), filters, {
      timeoutMs: opts?.timeoutMs,
      signal: opts?.signal,
    });
    if (opts?.observe !== false) {
      const unique: Event[] = [];
      const seen = new Set<string>();
      for (const result of results) {
        for (const event of result.events) {
          if (seen.has(event.id)) {
            this.index.markSeen(event.id, result.url);
            continue;
          }
          seen.add(event.id);
          this.index.add(event, result.url);
          unique.push(event);
        }
      }
      for (const event of unique) {
        this.#ingestMeta(event);
      }
    }
    return results;
  }

  /** Query local storage only (no network). */
  async queryLocal(filter: Filter | ReadonlyArray<Filter>): Promise<Event[]> {
    this.#assertAlive();
    const filters = toFilterList(filter);
    return this.storage.query(filters);
  }

  subscribe(filter: Filter | ReadonlyArray<Filter>, opts?: SubscribeOptions): Closer {
    this.#assertAlive();
    const filters = toFilterList(filter);
    const shouldObserve = opts?.observe !== false;

    const wrapEvent = (event: Event, relayUrl: string) => {
      if (shouldObserve) {
        this.observe(event, relayUrl);
      }
      opts?.onEvent?.(event, relayUrl);
    };

    const wrapReceived = (id: string, relayUrl: string) => {
      if (shouldObserve) {
        this.index.markSeen(id, relayUrl);
      }
      opts?.onEventSeen?.(id, relayUrl);
    };

    if (opts?.gossip !== true || opts.relays !== undefined) {
      return this.#dialer.subscribe(this.#defaultRelays(opts?.relays), filters, {
        onEvent: wrapEvent,
        onEventSeen: wrapReceived,
        onEose: opts?.onEose,
        onClose: opts?.onClose,
        signal: opts?.signal,
        id: opts?.id,
        eoseTimeoutMs: opts?.eoseTimeoutMs,
      });
    }

    return subscribeGossip(this.#dialer, this.gossip, filters, () => this.#defaultRelays(), {
      onEvent: wrapEvent,
      onEventSeen: wrapReceived,
      onEose: opts?.onEose,
      onClose: opts?.onClose,
      signal: opts?.signal,
      eoseTimeoutMs: opts?.eoseTimeoutMs,
    });
  }

  #requireNip59Crypto(): Nip59Crypto {
    return requireNip59Crypto(this.#requireSigner());
  }

  /** Publish a kind:10050 NIP-17 DM relay list (`relay` tags). Not kind 10002. */
  async setDmRelays(
    relays: ReadonlyArray<string>,
    opts?: PublishOptions,
  ): Promise<PoolPublishResult[]> {
    return setDmRelays(this.#dmDeps, relays, opts);
  }

  async sendPrivateMessage(
    recipients: string | Recipient | ReadonlyArray<string | Recipient>,
    content: string,
    opts?: SendPrivateMessageOptions,
  ): Promise<PrivateMessageSendResult> {
    return sendPrivateMessage(this.#dmDeps, recipients, content, opts);
  }

  async fetchPrivateMessages(
    opts?: FetchPrivateMessagesOptions,
  ): Promise<ReceivedPrivateMessage[]> {
    return fetchPrivateMessages(this.#dmDeps, opts);
  }

  async subscribePrivateMessages(opts?: SubscribePrivateMessagesOptions): Promise<Closer> {
    return subscribePrivateMessages(this.#dmDeps, opts);
  }

  /**
   * NIP-77 sync against one relay: reconcile, then optionally upload local-only events and/or
   * download remote-only events. `observe: false` skips putMany and ingest; received ids are still
   * listed. `persistEvents: false` skips putMany, still ingests when observe is on.
   */
  async syncToRelay(
    url: string,
    filter: Filter,
    opts?: Omit<SyncOptions, "relays">,
  ): Promise<SyncSummary> {
    return syncToRelay(this.#syncDeps, url, filter, opts);
  }

  /**
   * NIP-77 sync against the given relays (or Client default relays). Independent sessions run in
   * parallel. Fulfilled summaries are merged; if every relay rejects, throws the first rejection in
   * URL order.
   */
  async sync(filter: Filter, opts?: SyncOptions): Promise<SyncSummary> {
    return sync(this.#syncDeps, filter, opts);
  }
}
