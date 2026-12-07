import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";

import type { Event } from "../src/core/event.ts";
import { IndexedDbEventStore, MemoryEventStore, SqliteEventStore } from "../src/index.ts";
import { MAX_PENDING_DELETIONS } from "../src/storage/deletion.ts";
import type { EventStore } from "../src/storage/types.ts";
import { installIdbMock } from "./helpers/idb-mock.ts";
import type { IdbMock } from "./helpers/idb-mock.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

const ALICE = "11".repeat(32);
const SIG = "22".repeat(64);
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

function deletion(pubkey: string, targets: ReadonlyArray<string>, createdAt: number): Event {
  return fabricated(
    5,
    pubkey,
    createdAt,
    targets.map((target) => ["e", target]),
  );
}

async function assertCap(store: EventStore): Promise<void> {
  const aliceTarget = hex32(0xf00001);
  await expect(store.put(deletion(ALICE, [aliceTarget], 1))).resolves.toBe("deleted");
  const attackers = 100;
  const tagsEach = Math.ceil(MAX_PENDING_DELETIONS / attackers);
  let target = 0x100000;
  for (let attacker = 0; attacker < attackers; attacker++) {
    const targets: string[] = [];
    for (let i = 0; i < tagsEach; i++) {
      targets.push(hex32(target++));
    }
    // oxlint-disable-next-line eslint/no-await-in-loop -- insertion order determines fair-share eviction
    await expect(
      store.put(deletion(hex32(0x200000 + attacker), targets, attacker + 2)),
    ).resolves.toBe("deleted");
  }
  const aliceEvent = fabricated(1, ALICE, 1, []);
  Object.defineProperty(aliceEvent, "id", { value: aliceTarget });
  await expect(store.put(aliceEvent)).resolves.toBe("duplicate");
  await expect(store.get(aliceTarget)).resolves.toBeUndefined();
}

describe("pending deletion cap", () => {
  // oxlint-disable-next-line jest/expect-expect -- assertions live in assertCap
  test("MemoryEventStore protects small accounts at the real cap", async () => {
    sequence = 0;
    await assertCap(new MemoryEventStore());
  }, 30_000);

  // oxlint-disable-next-line jest/expect-expect -- assertions live in assertCap
  test("SqliteEventStore protects small accounts at the real cap", async () => {
    sequence = 0;
    const driver = await SqliteTestDriver.open();
    await assertCap(await SqliteEventStore.open(driver));
    // hang guard only: filling the real cap in sqlite is CPU-bound real work
    // (~29 s worst under CPU load, x3 margin); no timing is asserted.
  }, 105_000);

  describe("IndexedDbEventStore", () => {
    let mock: IdbMock;
    beforeEach(() => {
      mock = installIdbMock();
    });
    afterEach(() => {
      mock.uninstall();
    });

    // oxlint-disable-next-line jest/expect-expect -- assertions live in assertCap
    test("protects small accounts at the real cap", async () => {
      sequence = 0;
      const store = new IndexedDbEventStore({ dbName: "pending-cap" });
      await store.open();
      await assertCap(store);
    }, 30_000);
  });
});
