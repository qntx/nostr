import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vite-plus/test";

import {
  EventBuilder,
  IndexedDbEventStore,
  Keys,
  MemoryEventStore,
  ReactiveEventStore,
  SqliteEventStore,
} from "../src/index.ts";
import type { Event } from "../src/index.ts";
import { eventExpiration } from "../src/storage/put.ts";
import { installIdbMock } from "./helpers/idb-mock.ts";
import type { IdbMock } from "./helpers/idb-mock.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

type VectorCase = {
  name: string;
  tags: string[][];
  expiration: number | null;
};

const vectorPath = join(import.meta.dirname, "../../../vectors/store/expiration.json");
const vector = JSON.parse(readFileSync(vectorPath, "utf8")) as { cases: VectorCase[] };
const keys = Keys.fromSecretKey("0000000000000000000000000000000000000000000000000000000000000101");

function expirationOrNull(event: Event): number | null {
  return eventExpiration(event) ?? null;
}

function note(content: string, createdAt: number, tags: string[][] = []): Event {
  return new EventBuilder(1, content).tags(tags).createdAt(createdAt).signWithKeys(keys);
}

describe("store expiration vectors", () => {
  test.each(vector.cases)("eventExpiration matches $name", (testCase) => {
    const event = note("vector", 1, testCase.tags);
    expect(expirationOrNull(event)).toBe(testCase.expiration);
  });
});

describe("NIP-40 physical expiry", () => {
  let mock: IdbMock;
  let dbSeq = 0;

  beforeEach(() => {
    mock = installIdbMock();
  });

  afterEach(() => {
    mock.uninstall();
  });

  test("MemoryEventStore physically purges expired events on the next write", async () => {
    let now = 1;
    const store = new MemoryEventStore({ now: () => now });
    const expiring = note("expiring", 1, [["expiration", "2"]]);
    await store.put(expiring);
    expect(store.size).toBe(1);
    now = 2;
    await store.put(note("trigger", 2));
    expect(store.size).toBe(1);
    await expect(store.get(expiring.id)).resolves.toBeUndefined();
  });

  test("SqliteEventStore physically purges expired rows on the next write", async () => {
    let now = 1;
    const driver = await SqliteTestDriver.open();
    try {
      const store = await SqliteEventStore.open(driver, { now: () => now });
      const expiring = note("expiring", 1, [["expiration", "2"]]);
      await store.put(expiring);
      now = 2;
      await store.put(note("trigger", 2));
      const rows = await driver.all<{ n: number }>(
        "SELECT COUNT(*) AS n FROM events WHERE id = ?",
        [expiring.id],
      );
      expect(rows.at(0)?.n).toBe(0);
      const tagRows = await driver.all<{ n: number }>(
        "SELECT COUNT(*) AS n FROM tags WHERE event_id = ?",
        [expiring.id],
      );
      expect(tagRows.at(0)?.n).toBe(0);
    } finally {
      driver.close();
    }
  });

  test("IndexedDbEventStore physically purges expired rows on the next write", async () => {
    let now = 1;
    const dbName = `expiry-${dbSeq++}`;
    const store = new IndexedDbEventStore({ dbName, now: () => now });
    const expiring = note("expiring", 1, [["expiration", "2"]]);
    await store.put(expiring);
    now = 2;
    await store.put(note("trigger", 2));
    const snapshot = mock.snapshotDb(dbName);
    expect(snapshot?.["events"]?.[expiring.id]).toBeUndefined();
    expect(snapshot?.["first_seen"]?.[expiring.id]).toBeUndefined();
    expect(snapshot?.["expirations"]?.[expiring.id]).toBeUndefined();
    store.close();
  });

  test("ReactiveEventStore emits remove and refreshes watches for a purged event", () => {
    let now = 1;
    const store = new ReactiveEventStore({ now: () => now });
    const expiring = note("expiring", 1, [["expiration", "2"]]);
    expect(store.add(expiring)).toBe("accepted");
    const watch = store.watchQuery([{ kinds: [1] }]);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    expect(watch.getSnapshot().map((event) => event.id)).toStrictEqual([expiring.id]);
    const removed = vi.fn();
    store.on("remove", removed);
    now = 2;
    const trigger = note("trigger", 2);
    expect(store.add(trigger)).toBe("accepted");
    expect(removed).toHaveBeenCalledWith(expiring);
    expect(watch.getSnapshot().map((event) => event.id)).toStrictEqual([trigger.id]);
  });
});
