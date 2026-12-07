import { MemoryEventStore, MemoryIndex } from "@qntx/nostr/storage";
import { ReactiveEventStore } from "@qntx/nostr/store";
import { eventStoreConformanceCases } from "@qntx/nostr/testing";

declare const test: (name: string, run: () => Promise<void>) => void;

const index = new MemoryIndex();
const reactive = new ReactiveEventStore();
for (const c of eventStoreConformanceCases) {
  test(c.name, async () => {
    await c.run(async ({ now }) => {
      const store = new MemoryEventStore({ now });
      await store.clear();
      return store;
    });
  });
}
void index;
void reactive;
