import { onAbort, throwIfAborted } from "../core/abort.ts";
import type { EventBuilder } from "../core/builder.ts";
import type { Event } from "../core/event.ts";
import { itemCompare } from "../core/event.ts";
import { Kind } from "../core/kind.ts";
import { SerialQueue } from "../core/serial.ts";
import type { Gossip } from "../gossip/gossip.ts";
import {
  Nip17Error,
  buildChatMessageRumor,
  dmRelayListEventBuilder,
  normalizeRecipients,
  requireDmRelays,
  wrapDirectMessage,
} from "../nips/nip17.ts";
import type { Recipient } from "../nips/nip17.ts";
import { unwrap } from "../nips/nip59.ts";
import type { Rumor, Nip59Crypto } from "../nips/nip59.ts";
import type { PoolPublishResult, RelayDialer } from "../relay/pool.ts";
import { RECENT_EVENT_IDS, RecentIds } from "../relay/recent-ids.ts";
import type { Closer } from "../relay/subscription.ts";
import type {
  FetchPrivateMessagesOptions,
  PrivateMessageSendResult,
  PublishOptions,
  ReceivedPrivateMessage,
  SendPrivateMessageOptions,
  SubscribePrivateMessagesOptions,
} from "./types.ts";

export type DmDeps = {
  dialer: RelayDialer;
  gossip: Gossip;
  hydrateGossip: (pubkeys: ReadonlyArray<string>) => Promise<void>;
  ingest: (event: Event, relayUrl?: string) => void;
  markSeen: (id: string, relayUrl: string) => void;
  assertAlive: () => void;
  requireNip59Crypto: () => Nip59Crypto;
  publish: (
    eventOrBuilder: Event | EventBuilder,
    opts?: PublishOptions,
  ) => Promise<PoolPublishResult[]>;
};

export function giftWrapRelays(gossip: Gossip, event: Event): ReadonlyArray<string> {
  const targets: string[] = [];
  for (const tag of event.tags) {
    if (tag[0] === "p" && tag[1] !== undefined && tag[1] !== "") {
      targets.push(tag[1].toLowerCase());
    }
  }
  if (targets.length === 0) {
    throw new Nip17Error("gift wrap has no p-tag recipient");
  }
  const [target] = targets;
  if (targets.length !== 1 || target === undefined) {
    throw new Nip17Error("gift wrap must have exactly one p-tag recipient");
  }
  const relays = gossip.dmRelays(target);
  if (relays.length === 0) {
    throw new Nip17Error("no kind 10050 in gossip; use sendPrivateMessage or pass relays");
  }
  return relays;
}

export async function setDmRelays(
  deps: DmDeps,
  relays: ReadonlyArray<string>,
  opts?: PublishOptions,
): Promise<PoolPublishResult[]> {
  return deps.publish(dmRelayListEventBuilder(relays), { gossip: true, ...opts });
}

export async function sendPrivateMessage(
  deps: DmDeps,
  recipients: string | Recipient | ReadonlyArray<string | Recipient>,
  content: string,
  opts?: SendPrivateMessageOptions,
): Promise<PrivateMessageSendResult> {
  deps.assertAlive();
  const crypto = deps.requireNip59Crypto();
  const sender = await crypto.getPublicKey();
  const list = normalizeRecipients(recipients);
  if (list.length === 0) {
    throw new Nip17Error("recipients must not be empty");
  }

  const targets = new Set<string>([sender.toLowerCase(), ...list.map((r) => r.pubkey)]);
  await deps.hydrateGossip([...targets]);
  for (const pk of targets) {
    requireDmRelays(pk, deps.gossip.dmRelays(pk));
  }

  const rumor = buildChatMessageRumor(sender, list, content, {
    created_at: opts?.created_at,
    subject: opts?.subject,
    replyTo: opts?.replyTo,
  });
  const wraps = await wrapDirectMessage(crypto, list, rumor, {
    expiration: opts?.expiration,
    ephemeral: opts?.ephemeral,
  });
  const sent = await Promise.all(
    wraps.map(async ({ recipient, wrap }) => {
      const relays = requireDmRelays(recipient, deps.gossip.dmRelays(recipient));
      const results = await deps.dialer.publish(relays, wrap, { timeoutMs: opts?.timeoutMs });
      if (results.some((r) => r.status === "ok") && opts?.observe !== false) {
        deps.ingest(wrap);
      }
      return { recipient, wrap, results };
    }),
  );
  return { rumor, wraps: sent };
}

export async function fetchPrivateMessages(
  deps: DmDeps,
  opts?: FetchPrivateMessagesOptions,
): Promise<ReceivedPrivateMessage[]> {
  deps.assertAlive();
  const crypto = deps.requireNip59Crypto();
  const self = await crypto.getPublicKey();
  throwIfAborted(opts?.signal);
  await deps.hydrateGossip([self]);
  throwIfAborted(opts?.signal);
  const relays = requireDmRelays(self, deps.gossip.dmRelays(self));
  const urls = new Map<string, Set<string>>();
  const events = await deps.dialer.fetch(
    relays,
    [
      {
        kinds: [Kind.GiftWrap],
        "#p": [self],
        since: opts?.since,
        until: opts?.until,
      },
    ],
    {
      timeoutMs: opts?.timeoutMs,
      signal: opts?.signal,
      onEvent: (event, relayUrl) => {
        let set = urls.get(event.id);
        if (!set) {
          urls.set(event.id, (set = new Set()));
        }
        set.add(relayUrl);
      },
    },
  );

  const byRumor = new Map<string, ReceivedPrivateMessage>();
  // Batch unwrap in chunks of 50 when the signer supports it — a corrupt wrap lands as an
  // Error entry and the batch continues, so results and ordering match the fallback exactly.
  const results: Array<Rumor | Error> = [];
  if (crypto.unwrapGiftWraps === undefined) {
    for (const wrap of events) {
      try {
        // oxlint-disable-next-line eslint/no-await-in-loop -- unwraps run serially so ingest/seenOn keep relay order
        results.push(await unwrap(crypto, wrap));
      } catch (error) {
        results.push(error instanceof Error ? error : new Error(String(error)));
      }
    }
  } else {
    for (let i = 0; i < events.length; i += 50) {
      const chunk = events.slice(i, i + 50);
      // oxlint-disable-next-line eslint/no-await-in-loop -- chunks keep relay order
      const unwrapped = await crypto.unwrapGiftWraps(chunk);
      if (unwrapped.length !== chunk.length) {
        throw new TypeError("unwrapGiftWraps must return one result per gift wrap");
      }
      results.push(...unwrapped);
    }
  }
  for (const [idx, wrap] of events.entries()) {
    const rumor = results[idx];
    if (rumor === undefined || rumor instanceof Error) {
      continue; // junk / forgery / key mismatch — not stored
    }
    try {
      const wrapUrls = urls.get(wrap.id);
      const firstUrl = wrapUrls?.values().next().value;
      if (opts?.observe !== false) {
        deps.ingest(wrap, firstUrl);
        // Every other relay that delivered the same wrap is recorded too.
        if (wrapUrls) {
          for (const url of wrapUrls) {
            if (url !== firstUrl) {
              deps.markSeen(wrap.id, url);
            }
          }
        }
      }
      byRumor.set(rumor.id, {
        wrap,
        rumor,
        ...(firstUrl === undefined ? {} : { relayUrl: firstUrl }),
      });
    } catch {
      // ingest/observe failure — not stored
    }
  }

  return [...byRumor.values()].sort((a, b) => itemCompare(a.rumor, b.rumor));
}

export async function subscribePrivateMessages(
  deps: DmDeps,
  opts?: SubscribePrivateMessagesOptions,
): Promise<Closer> {
  deps.assertAlive();
  const crypto = deps.requireNip59Crypto();
  const self = await crypto.getPublicKey();
  throwIfAborted(opts?.signal);
  await deps.hydrateGossip([self]);
  throwIfAborted(opts?.signal);
  const relays = requireDmRelays(self, deps.gossip.dmRelays(self));

  const seen = new RecentIds();
  // Wrap ids processed (observed) already; receipts before that are buffered
  // so every delivering relay URL lands in seenOn once the wrap is indexed.
  const processed = new RecentIds();
  const pendingUrls = new Map<string, string[]>();
  const flushSeen = (wrapId: string): void => {
    processed.add(wrapId);
    const extra = pendingUrls.get(wrapId);
    if (extra === undefined) {
      return;
    }
    pendingUrls.delete(wrapId);
    for (const url of extra) {
      deps.markSeen(wrapId, url);
    }
  };
  const queue = new SerialQueue();
  let closed = false;
  let disposeAbort: (() => void) | undefined;
  const markClosed = (): void => {
    closed = true;
    disposeAbort?.();
  };
  if (opts?.signal?.aborted === true) {
    markClosed();
  } else {
    disposeAbort = onAbort(opts?.signal, markClosed);
  }

  let inner: Closer;
  try {
    inner = deps.dialer.subscribe(
      relays,
      // 21059 is ephemeral (relays MUST NOT store); live inbox has to REQ it.
      [{ kinds: [Kind.GiftWrap, Kind.GiftWrapEphemeral], "#p": [self], since: opts?.since }],
      {
        signal: opts?.signal,
        onEose: opts?.onEose,
        onClose: (reason) => {
          markClosed();
          opts?.onClose?.(reason);
        },
        eoseTimeoutMs: opts?.eoseTimeoutMs,
        onEventSeen: (id, relayUrl) => {
          if (closed) {
            return;
          }
          if (processed.has(id)) {
            deps.markSeen(id, relayUrl);
            return;
          }
          const list = pendingUrls.get(id);
          if (list === undefined) {
            if (pendingUrls.size >= RECENT_EVENT_IDS) {
              const oldest = pendingUrls.keys().next().value;
              if (oldest !== undefined) {
                pendingUrls.delete(oldest);
              }
            }
            pendingUrls.set(id, [relayUrl]);
          } else if (!list.includes(relayUrl)) {
            list.push(relayUrl);
          }
        },
        onEvent: (wrap, relayUrl) => {
          if (closed) {
            return;
          }
          void queue.run(async () => {
            try {
              if (closed) {
                return;
              }
              const rumor = await unwrap(crypto, wrap);
              if (closed) {
                return;
              }
              if (seen.has(rumor.id)) {
                flushSeen(wrap.id);
                return;
              }
              seen.add(rumor.id);
              if (opts?.observe !== false) {
                deps.ingest(wrap, relayUrl);
              }
              flushSeen(wrap.id);
              opts?.onEvent?.({ wrap, rumor, relayUrl });
            } catch {
              // junk / forgery — not stored; keep the queue alive if a handler
              // throws, and still mark the wrap processed so its buffered relay
              // receipts flush instead of accumulating in pendingUrls forever.
              flushSeen(wrap.id);
            }
          });
        },
      },
    );
  } catch (error) {
    // A synchronous subscribe throw must not leave the abort listener armed.
    markClosed();
    throw error;
  }

  return {
    close: (reason?: string) => {
      markClosed();
      inner.close(reason);
    },
  };
}
