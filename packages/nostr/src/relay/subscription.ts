import { onAbort } from "../core/abort.ts";
import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { createSubscriptionId } from "../core/message.ts";
import { invokeSafely } from "../core/report.ts";
import { nowSeconds } from "../core/util.ts";
import { RelayClosedError } from "./error.ts";

export type SubscriptionHandlers = {
  onEvent?: ((event: Event) => void) | undefined;
  /**
   * Fired when EOSE arrives. `hints` carries the relay's NIP-67 EOSE completeness hints only when
   * it sent a well-formed array; undefined for a plain EOSE and for a synthesized `eoseTimeoutMs`
   * EOSE.
   */
  onEose?: ((hints?: ReadonlyArray<string>) => void) | undefined;
  /**
   * Fired when the subscription ends. `params` carries the NIP-01 `<params>` of a relay-sent CLOSED
   * frame (meaning depends on the prefix, `rate-limited:` → retry-after ms); undefined for local
   * and transport closes.
   */
  onClose?: ((reason: string, params?: string) => void) | undefined;
  /**
   * Skip delivery when true. Verification is skipped as well unless `onEventSeen` is set — the seen
   * notification only fires for verified events.
   */
  alreadyHaveEvent?: ((id: string) => boolean) | undefined;
  /**
   * Fired for every EVENT that matched the filters and verified, including duplicates skipped by
   * alreadyHaveEvent/watermark. Duplicates are verified only when this handler is set; without it
   * they are dropped before verification.
   */
  onEventSeen?: ((id: string) => void) | undefined;
};

/** Options for {@link Relay.subscribe}: event handlers plus REQ behavior. */
export type SubscribeOptions = SubscriptionHandlers & {
  id?: string | undefined;
  /**
   * If set, fire `onEose` once after this many ms if EOSE has not arrived. The synthesized EOSE
   * also closes a `closeOnEose` subscription — without it a one-shot REQ would hang until a real
   * EOSE that is then ignored.
   */
  eoseTimeoutMs?: number | undefined;
  /**
   * One-shot REQ: do not join a live coalescing group, and close on EOSE. Default false (live).
   * `Relay.fetch` passes true.
   */
  closeOnEose?: boolean | undefined;
  signal?: AbortSignal | undefined;
};

/** Uniform close handle returned by subscriptions, fan-ins, and feeds. */
export type Closer = { close: (reason?: string) => void };

/** Public subscription handle returned by {@link Relay.subscribe}. */
export type RelaySubscription = {
  readonly id: string;
  readonly closed: boolean;
  close: (reason?: string) => void;
};

/**
 * Internal REQ runtime: owns its lifecycle flags, watermark bookkeeping and handler dispatch.
 * `onLocalClose` is supplied by the registry — it sends CLOSE / detaches from a live group — and is
 * invoked by {@link close} only, never by {@link end}.
 */
export class Subscription {
  readonly id: string;
  readonly filters: ReadonlyArray<Filter>;
  readonly closeOnEose: boolean;
  readonly #handlers: SubscriptionHandlers;
  readonly #onLocalClose: (sub: Subscription) => void;
  #abortDispose: (() => void) | undefined;
  #eoseTimer: ReturnType<typeof setTimeout> | undefined;
  #closed = false;
  #eosed = false;
  /** True after one CLOSED `auth-required:` retry. */
  #authRetried = false;
  /** Inclusive NIP-01 `since` watermark from verified EVENTs. */
  #lastCreatedAt: number | undefined;
  /** Event ids at `lastCreatedAt` (same-second reconnect dedup). Not all seen ids. */
  readonly #idsAtWatermark = new Set<string>();

  constructor(
    filters: ReadonlyArray<Filter>,
    opts: SubscribeOptions,
    onLocalClose: (sub: Subscription) => void,
  ) {
    this.#onLocalClose = onLocalClose;
    this.id = createSubscriptionId(opts.id);
    this.filters = filters;
    this.closeOnEose = opts.closeOnEose === true;
    this.#handlers = {
      onEvent: opts.onEvent,
      onEose: opts.onEose,
      onClose: opts.onClose,
      alreadyHaveEvent: opts.alreadyHaveEvent,
      onEventSeen: opts.onEventSeen,
    };
    if (opts.eoseTimeoutMs !== undefined) {
      this.#eoseTimer = setTimeout(() => {
        this.#eoseTimer = undefined;
        this.markEose();
      }, opts.eoseTimeoutMs);
    }
    if (opts.signal) {
      if (opts.signal.aborted) {
        this.close("aborted");
      } else {
        this.#abortDispose = onAbort(opts.signal, () => this.close("aborted"));
      }
    }
  }

  get closed(): boolean {
    return this.#closed;
  }

  get eosed(): boolean {
    return this.#eosed;
  }

  get lastCreatedAt(): number | undefined {
    return this.#lastCreatedAt;
  }

  get idsAtWatermark(): ReadonlySet<string> {
    return this.#idsAtWatermark;
  }

  /**
   * Local close: idempotent; clears the EOSE timer and abort listener, detaches via `onLocalClose`
   * (sends CLOSE / leaves the live group), then fires `onClose`.
   */
  close(reason = "closed by client", params?: string): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#teardown();
    this.#onLocalClose(this);
    invokeSafely(() => this.#handlers.onClose?.(reason, params));
  }

  /** Remote/transport termination: like {@link close} but `onLocalClose` is not called. */
  end(reason: string, params?: string): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#teardown();
    invokeSafely(() => this.#handlers.onClose?.(reason, params));
  }

  #teardown(): void {
    if (this.#eoseTimer !== undefined) {
      clearTimeout(this.#eoseTimer);
      this.#eoseTimer = undefined;
    }
    this.#abortDispose?.();
    this.#abortDispose = undefined;
  }

  /** Mark EOSE: fires `onEose`, then closes when `closeOnEose`. No-op when closed or EOSE'd. */
  markEose(hints?: ReadonlyArray<string>): void {
    if (this.#closed || this.#eosed) {
      return;
    }
    this.#eosed = true;
    if (this.#eoseTimer !== undefined) {
      clearTimeout(this.#eoseTimer);
      this.#eoseTimer = undefined;
    }
    invokeSafely(() => this.#handlers.onEose?.(hints));
    if (this.closeOnEose) {
      this.close("eose");
    }
  }

  /** Clear `eosed` for a replayed REQ (AUTH retry / reconnect). */
  rearm(): void {
    this.#eosed = false;
  }

  /** First `auth-required:` retry wins; later calls report false without side effects. */
  beginAuthRetry(): boolean {
    if (this.#authRetried) {
      return false;
    }
    this.#authRetried = true;
    return true;
  }

  resetAuthRetry(): void {
    this.#authRetried = false;
  }

  /** True when this subscription observes every verified matching EVENT, duplicates included. */
  get wantsSeen(): boolean {
    return this.#handlers.onEventSeen !== undefined;
  }

  /** `onEventSeen` for a verified, filter-matching EVENT id, duplicates included. */
  notifyReceived(id: string): void {
    invokeSafely(() => this.#handlers.onEventSeen?.(id));
  }

  alreadyHas(id: string): boolean {
    let have = false;
    invokeSafely(() => {
      have = Boolean(this.#handlers.alreadyHaveEvent?.(id));
    });
    return have;
  }

  isAtWatermark(id: string): boolean {
    return this.#idsAtWatermark.has(id);
  }

  /** Verified event: advance the watermark, then fire `onEvent`. */
  deliver(event: Event): void {
    this.noteVerified(event);
    invokeSafely(() => this.#handlers.onEvent?.(event));
  }

  /**
   * Advance the reconnect watermark after a verified EVENT. A far-future `created_at` (buggy or
   * hostile publishers do exist on the public network) must not push the replayed `since` past wall
   * clock — clamp it to the current wall clock. The worst case is re-delivery of events already
   * seen, never event loss.
   */
  noteVerified(event: Event): void {
    const ts = Math.min(event.created_at, nowSeconds());
    if (this.#lastCreatedAt === undefined || ts > this.#lastCreatedAt) {
      this.#lastCreatedAt = ts;
      this.#idsAtWatermark.clear();
      this.#idsAtWatermark.add(event.id);
      return;
    }
    if (ts === this.#lastCreatedAt) {
      this.#idsAtWatermark.add(event.id);
    }
  }

  /**
   * Filters for re-REQ. Original `filters` stay unchanged. NIP-01 `since` is inclusive — never
   * `lastCreatedAt + 1`.
   */
  replayFilters(): Filter[] {
    const since = this.#lastCreatedAt;
    if (since === undefined) {
      return [...this.filters];
    }
    return this.filters.map((f) => ({
      ...f,
      since: f.since === undefined ? since : Math.max(f.since, since),
    }));
  }
}

/** AsyncIterable wrapper over a subscription's events until EOSE or close. */
export function subscriptionToAsyncIterable(
  start: (handlers: SubscriptionHandlers) => Closer,
  opts?: { signal?: AbortSignal | undefined },
): AsyncIterable<Event> & Closer {
  const queue: Event[] = [];
  let head = 0;
  let done = false;
  let error: Error | undefined;
  // Pending next() resolvers resume in call order, so concurrent consumers hand
  // off queued events in the order they asked.
  let waiters: Array<() => void> = [];
  // `let` is required: onClose can fire synchronously while start() is still assigning closer.
  // oxlint-disable-next-line eslint/prefer-const
  let closer: Closer | undefined;
  // Set before every locally initiated close so onClose can distinguish it
  // from a remote/transport close without comparing reason strings.
  let localClose = false;
  let disposeAbort: (() => void) | undefined;

  const notify = () => {
    const pending = waiters;
    waiters = [];
    for (const wake of pending) {
      wake();
    }
  };

  const waitForWake = async (): Promise<void> =>
    new Promise<void>((resolve) => {
      waiters.push(resolve);
    });

  const closeLocal = (reason: string): void => {
    localClose = true;
    disposeAbort?.();
    closer?.close(reason);
    done = true;
    notify();
  };

  closer = start({
    onEvent(event) {
      queue.push(event);
      notify();
    },
    onClose(reason, params) {
      // The Subscription's own abort listener fires before this wrapper's,
      // so a signal-driven close can surface here while localClose is still
      // false — it is still a local close, not a remote one.
      if (opts?.signal?.aborted === true) {
        localClose = true;
      }
      if (!localClose && reason) {
        error = new RelayClosedError(reason, undefined, { params });
      }
      done = true;
      notify();
    },
  });

  if (opts?.signal) {
    if (opts.signal.aborted) {
      closeLocal("aborted");
    } else {
      disposeAbort = onAbort(opts.signal, () => closeLocal("aborted"));
      // `start` may have ended the subscription synchronously before the
      // listener was registered.
      if (done) {
        disposeAbort();
      }
    }
  }

  return {
    close(reason?: string) {
      closeLocal(reason ?? "closed by client");
    },
    [Symbol.asyncIterator]() {
      return {
        async next(): Promise<IteratorResult<Event>> {
          while (true) {
            const value = head < queue.length ? queue[head] : undefined;
            if (value !== undefined) {
              head += 1;
              if (head === queue.length) {
                queue.length = 0;
                head = 0;
              }
              return { value, done: false };
            }
            if (error !== undefined) {
              throw error;
            }
            if (done) {
              return { value: undefined, done: true };
            }
            // oxlint-disable-next-line eslint/no-await-in-loop -- the async iterator waits for each EVENT serially
            await waitForWake();
          }
        },
        async return(): Promise<IteratorResult<Event>> {
          closeLocal("iterator returned");
          return { value: undefined, done: true };
        },
      };
    },
  };
}
