import { afterEach, beforeEach, describe, test } from "vite-plus/test";

import { IndexedDbEventStore, MemoryEventStore } from "../src/index.ts";
import { eventStoreConformanceCases } from "../src/testing/index.ts";
import { installIdbMock } from "./helpers/idb-mock.ts";
import type { IdbMock } from "./helpers/idb-mock.ts";

describe("MemoryEventStore conformance", () => {
  // oxlint-disable-next-line jest/expect-expect -- assertions live inside each case's run()
  test.each(eventStoreConformanceCases)("$name", async (c) => {
    await c.run(async ({ now }) => Promise.resolve(new MemoryEventStore({ now })));
  });
});

describe("IndexedDbEventStore conformance", () => {
  let mock: IdbMock;
  let dbSeq = 0;

  beforeEach(() => {
    mock = installIdbMock();
  });

  afterEach(() => {
    mock.uninstall();
  });

  // oxlint-disable-next-line jest/expect-expect -- assertions live inside each case's run()
  test.each(eventStoreConformanceCases)("$name", async (c) => {
    const stores: IndexedDbEventStore[] = [];
    try {
      await c.run(async ({ now }) => {
        const store = new IndexedDbEventStore({ dbName: `conformance-${dbSeq++}`, now });
        stores.push(store);
        await store.open();
        return store;
      });
    } finally {
      for (const store of stores) {
        store.close();
      }
    }
  });
});
