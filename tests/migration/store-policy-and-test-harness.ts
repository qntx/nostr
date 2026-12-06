/* oxlint-disable typescript/require-await -- compile-only conformance callback example. */
import { MemoryEventStore } from "@qntx/nostr/storage";
import type { EventStore } from "@qntx/nostr/storage";

const store = new MemoryEventStore({ now: () => 1_700_000_000 });
const open = async ({ now }: { now: () => number }): Promise<EventStore> =>
  new MemoryEventStore({ now });
void store;
void open;
