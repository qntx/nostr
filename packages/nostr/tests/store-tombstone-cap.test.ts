import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";

import type { Event } from "../src/core/event.ts";
import { IndexedDbEventStore, MemoryEventStore, SqliteEventStore } from "../src/index.ts";
import { MAX_TOMBSTONES } from "../src/storage/deletion.ts";
import { MemoryIndex } from "../src/storage/memory-index.ts";
import type { PutResult } from "../src/storage/types.ts";
import { ReactiveEventStore } from "../src/store/reactive.ts";
import { installIdbMock } from "./helpers/idb-mock.ts";
import type { IdbMock } from "./helpers/idb-mock.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

const ALICE = "11".repeat(32);
const SIG = "22".repeat(64);
const ATTACKERS = 10;
const TAGS_EACH = MAX_TOMBSTONES / ATTACKERS;
let sequence = 0;

function hex32(value: number): string {
  return value.toString(16).padStart(64, "0");
}

function fabricated(kind: number, pubkey: string, createdAt: number, tags: string[][]): Event {
  sequence += 1;
  return {
    id: hex32(sequence),
    pubkey,
    created_at: createdAt,
    kind,
    tags,
    content: "",
    sig: SIG,
  };
}

function coordinate(pubkey: string, identifier: string): string {
  return `30023:${pubkey}:${identifier}`;
}

function coordinateDeletion(
  pubkey: string,
  identifiers: ReadonlyArray<string>,
  createdAt: number,
): Event {
  return fabricated(
    5,
    pubkey,
    createdAt,
    identifiers.map((identifier) => ["a", coordinate(pubkey, identifier)]),
  );
}

function coordinateTarget(pubkey: string, identifier: string): Event {
  return fabricated(30023, pubkey, 1, [["d", identifier]]);
}

function fixture(): { aliceDelete: Event; attackerDeletes: Event[]; victimKey: string } {
  sequence = 0;
  const aliceDelete = coordinateDeletion(ALICE, ["protected"], 1);
  const attackerDeletes: Event[] = [];
  let victimKey = "";
  for (let attacker = 0; attacker < ATTACKERS; attacker++) {
    const pubkey = hex32(0x200000 + attacker);
    const identifiers: string[] = [];
    for (let i = 0; i < TAGS_EACH; i++) {
      const identifier = `attacker-${attacker}-${i}`;
      identifiers.push(identifier);
      if (attacker === ATTACKERS - 1 && i === 0) {
        victimKey = identifier;
      }
    }
    attackerDeletes.push(coordinateDeletion(pubkey, identifiers, attacker + 2));
  }
  return { aliceDelete, attackerDeletes, victimKey };
}

async function assertRealCap(put: (event: Event) => Promise<PutResult>): Promise<void> {
  const { aliceDelete, attackerDeletes, victimKey } = fixture();
  await expect(put(aliceDelete)).resolves.toBe("deleted");
  for (const deletion of attackerDeletes) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- insertion order determines fair-share eviction
    await expect(put(deletion)).resolves.toBe("deleted");
  }
  await expect(put(coordinateTarget(ALICE, "protected"))).resolves.toBe("duplicate");
  const attacker = hex32(0x200000 + ATTACKERS - 1);
  await expect(put(coordinateTarget(attacker, victimKey))).resolves.toBe("accepted");
}

describe("direct tombstone cap", () => {
  // oxlint-disable-next-line jest/expect-expect -- assertions live in assertRealCap
  test("MemoryEventStore protects small accounts at the real cap", async () => {
    const store = new MemoryEventStore();
    await assertRealCap(async (event) => store.put(event));
  }, 30_000);

  // oxlint-disable-next-line jest/expect-expect -- assertions live in assertRealCap
  test("MemoryIndex protects small accounts at the real cap", async () => {
    const index = new MemoryIndex();
    await assertRealCap(async (event) => Promise.resolve(index.put(event)));
  }, 30_000);

  // oxlint-disable-next-line jest/expect-expect -- assertions live in assertRealCap
  test("ReactiveEventStore protects small accounts at the real cap", async () => {
    const store = new ReactiveEventStore();
    await assertRealCap(async (event) => Promise.resolve(store.add(event)));
  }, 30_000);

  test("SqliteEventStore protects small accounts at the real cap", async () => {
    const driver = await SqliteTestDriver.open();
    const store = await SqliteEventStore.open(driver);
    await assertRealCap(async (event) => store.put(event));
    const rows = await driver.all<{ total: number }>(`SELECT total FROM tombstone_total`);
    expect(rows[0]?.total).toBe(MAX_TOMBSTONES);
    // hang guard only: filling the real 100k-tombstone cap in sqlite is CPU-bound
    // real work (34 s worst under CPU load, x3 margin); no timing is asserted.
  }, 105_000);

  describe("IndexedDbEventStore", () => {
    let mock: IdbMock;
    beforeEach(() => {
      mock = installIdbMock();
    });
    afterEach(() => {
      mock.uninstall();
    });

    // oxlint-disable-next-line jest/expect-expect -- assertions live in assertRealCap
    test("protects small accounts at the real cap", async () => {
      const store = new IndexedDbEventStore({ dbName: "tombstone-cap" });
      await store.open();
      await assertRealCap(async (event) => store.put(event));
    }, 30_000);
  });
});
