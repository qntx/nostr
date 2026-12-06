import type { Event, Filter } from "@qntx/nostr/core";
import { DEFAULT_RELAY_ADMISSION, admitRelayUrls } from "@qntx/nostr/relay";
import type { Nip46SubscribeOptions, Nip46Transport } from "@qntx/nostr/signer";

type PublishResult = ReadonlyArray<{
  readonly status: "ok" | "rejected" | "failed";
  readonly message?: string;
  readonly error?: Error;
}>;
type Runner = {
  subscribe: (
    relays: ReadonlyArray<string>,
    filters: ReadonlyArray<Filter>,
    opts?: Nip46SubscribeOptions,
  ) => { close: (reason?: string) => void };
  publish: (relays: ReadonlyArray<string>, event: Event) => Promise<PublishResult>;
  close: () => void;
};
declare const inner: Runner;

const transport: Nip46Transport = {
  admit: (urls, max) => admitRelayUrls(urls, DEFAULT_RELAY_ADMISSION, max),
  subscribe: (relays, filters, opts) => inner.subscribe(relays, filters, opts),
  publish: async (relays, event) => {
    const result = await inner.publish(relays, event);
    return result;
  },
  close: () => inner.close(),
};
void transport;
