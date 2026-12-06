import { abortReason, onAbort, throwIfAborted } from "../core/abort.ts";
import type { Event } from "../core/event.ts";
import type { Filter } from "../core/filter.ts";
import { invokeSafely } from "../core/report.ts";
import type { Pool } from "./pool.ts";
import { RecentIds } from "./recent-ids.ts";
import type { Relay } from "./relay.ts";
import type { Closer } from "./subscription.ts";
import { uniqueRelayUrls } from "./url.ts";

export type RoutedJob = {
  urls: ReadonlyArray<string>;
  filters: ReadonlyArray<Filter>;
  id?: string | undefined;
};

export type FanInOptions = {
  /** First receipt only (deduped across jobs). `relayUrl` is the normalized relay URL. */
  onEvent?: ((event: Event, relayUrl: string) => void) | undefined;
  onEose?: (() => void) | undefined;
  onClose?: ((reason: string) => void) | undefined;
  signal?: AbortSignal | undefined;
  /** Armed at fan-in only. Never forwarded to relay.subscribe. */
  eoseTimeoutMs?: number | undefined;
  alreadyHaveEvent?: ((id: string) => boolean) | undefined;
  /**
   * Every verified, filter-matching receipt from every relay, including duplicates skipped by
   * dedupe.
   */
  onEventSeen?: ((id: string, relayUrl: string) => void) | undefined;
  closeOnEose?: boolean | undefined;
  /** Optional. ensureRelay uses Pool.#opts.connectTimeoutMs when omitted. */
  connectTimeoutMs?: number | undefined;
};

/**
 * Aggregate EOSE/close across routed jobs. One `seen` set. `pending` counts URL list entries
 * (duplicates included). `pendingEose` counts unique `jobIndex:url` keys.
 */
export function fanIn(pool: Pool, jobs: ReadonlyArray<RoutedJob>, opts: FanInOptions = {}): Closer {
  const seen = new RecentIds();
  const closers: Closer[] = [];
  let closed = false;
  let eoseFired = false;
  let sawEose = false;
  let eoseTimer: ReturnType<typeof setTimeout> | undefined;
  const eoseDone = new Set<string>();
  const eoseAttempted = new Set<string>();
  let pendingEose = 0;
  let pending = 0;
  /** Close reason of the last attached subscription that ended; drives the aggregate reason. */
  let lastReason: string | undefined;

  const fireEose = () => {
    if (closed || eoseFired) {
      return;
    }
    eoseFired = true;
    if (eoseTimer !== undefined) {
      clearTimeout(eoseTimer);
      eoseTimer = undefined;
    }
    invokeSafely(() => opts.onEose?.());
  };

  /**
   * Remove one relay from the pending-EOSE set. `eosed` credits a real EOSE; a CLOSED or a connect
   * failure only drops the wait — the aggregate `onEose` fires once every remaining relay ended AND
   * at least one actually EOSE'd.
   */
  const settleEose = (jobIndex: number, url: string, eosed: boolean) => {
    const key = `${jobIndex}:${url}`;
    if (eoseDone.has(key)) {
      return;
    }
    eoseDone.add(key);
    if (eosed) {
      sawEose = true;
    }
    pendingEose -= 1;
    if (pendingEose === 0 && sawEose) {
      fireEose();
    }
  };

  const settleClose = () => {
    closed = true;
    disposeAbort();
    if (eoseTimer !== undefined) {
      clearTimeout(eoseTimer);
      eoseTimer = undefined;
    }
  };

  const closeAll = (reason?: string) => {
    if (closed) {
      return;
    }
    settleClose();
    for (const c of closers) {
      c.close(reason);
    }
    invokeSafely(() => opts.onClose?.(reason ?? "closed by client"));
  };

  if (opts.signal?.aborted === true) {
    closed = true;
    invokeSafely(() => opts.onClose?.("aborted"));
    return { close: closeAll };
  }

  const disposeAbort = onAbort(opts.signal, () => closeAll("aborted"));

  /**
   * Single completion rule for both endings: `pending` reaches zero when every URL entry either
   * failed to attach or its subscription ended — at that point no attached closer can still be
   * live. The reason is the last subscription's close reason, or "all relays failed" when no relay
   * ever attached.
   */
  const finish = (): void => {
    if (pending <= 0 && !closed) {
      settleClose();
      invokeSafely(() => opts.onClose?.(lastReason ?? "all relays failed"));
    }
  };

  const failUrl = (jobIndex: number, key: string): void => {
    settleEose(jobIndex, key, false);
    pending -= 1;
    finish();
  };

  const attach = (relay: Relay, job: RoutedJob, jobIndex: number): void => {
    if (closed) {
      return;
    }
    const received = opts.onEventSeen;
    const sub = relay.subscribe([...job.filters], {
      id: jobs.length === 1 ? job.id : undefined,
      closeOnEose: opts.closeOnEose,
      alreadyHaveEvent: (id) => {
        let have = seen.has(id);
        invokeSafely(() => {
          have = have || Boolean(opts.alreadyHaveEvent?.(id));
        });
        return have;
      },
      onEventSeen:
        received === undefined ? undefined : (id) => invokeSafely(() => received(id, relay.url)),
      onEvent: (event) => {
        seen.add(event.id);
        invokeSafely(() => opts.onEvent?.(event, relay.url));
      },
      onEose: () => settleEose(jobIndex, relay.url, true),
      onClose: (reason) => {
        settleEose(jobIndex, relay.url, false);
        lastReason = reason;
        pending -= 1;
        finish();
      },
    });
    closers.push(sub);
  };

  for (const [jobIndex, job] of jobs.entries()) {
    // Equivalent spellings of one relay URL attach exactly once per job.
    for (const key of uniqueRelayUrls(job.urls)) {
      pending += 1;
      const eoseKey = `${jobIndex}:${key}`;
      if (!eoseAttempted.has(eoseKey)) {
        eoseAttempted.add(eoseKey);
        pendingEose += 1;
      }

      const tryAttach = (relay: Relay): void => {
        try {
          attach(relay, job, jobIndex);
        } catch {
          // Any attach failure retires this URL: RelayClosedError is the expected
          // dropped-between-connect-and-subscribe race; anything else must not escape the
          // `void` wrapper as an unhandled rejection, so it fails the URL as well.
          failUrl(jobIndex, key);
        }
      };

      void (async (): Promise<void> => {
        let relay: Relay;
        try {
          relay = await pool.ensureRelay(key, {
            signal: opts.signal,
            timeoutMs: opts.connectTimeoutMs,
          });
        } catch {
          // ensureRelay rejected only — not tryAttach throws (those must not look like connect failure).
          const existing = pool.getRelay(key);
          if (existing !== undefined) {
            tryAttach(existing);
            return;
          }
          failUrl(jobIndex, key);
          return;
        }
        tryAttach(relay);
      })();
    }
  }

  if (opts.eoseTimeoutMs !== undefined && pending > 0) {
    eoseTimer = setTimeout(() => {
      eoseTimer = undefined;
      fireEose();
    }, opts.eoseTimeoutMs);
  }

  if (pending === 0) {
    queueMicrotask(() => {
      if (closed) {
        return;
      }
      settleClose();
      invokeSafely(() => opts.onClose?.("no relays"));
    });
  }

  return { close: closeAll };
}

export async function fetchRouted(
  pool: Pool,
  jobs: ReadonlyArray<RoutedJob>,
  opts: {
    timeoutMs?: number | undefined;
    signal?: AbortSignal | undefined;
    connectTimeoutMs?: number | undefined;
    /** Every event of every relay batch, including cross-relay duplicates. */
    onEvent?: ((event: Event, relayUrl: string) => void) | undefined;
  } = {},
): Promise<Event[]> {
  throwIfAborted(opts.signal);
  const byId = new Map<string, Event>();
  await Promise.all(
    jobs.flatMap((job) => {
      return uniqueRelayUrls(job.urls).map(async (url) => {
        let batch: ReadonlyArray<Event>;
        let relayUrl: string;
        try {
          const relay = await pool.ensureRelay(url, {
            signal: opts.signal,
            timeoutMs: opts.connectTimeoutMs,
          });
          relayUrl = relay.url;
          const result = await relay.fetch([...job.filters], {
            timeoutMs: opts.timeoutMs,
            signal: opts.signal,
          });
          batch = result.events;
        } catch {
          // An abort rejects the whole call; per-relay failures are skipped.
          if (opts.signal?.aborted === true) {
            throw abortReason(opts.signal);
          }
          return;
        }
        // The whole batch lands before callbacks so a throwing onEvent cannot
        // drop events; listener errors are reported, never propagated.
        for (const event of batch) {
          if (!byId.has(event.id)) {
            byId.set(event.id, event);
          }
        }
        for (const event of batch) {
          invokeSafely(() => opts.onEvent?.(event, relayUrl));
        }
      });
    }),
  );
  return [...byId.values()];
}
