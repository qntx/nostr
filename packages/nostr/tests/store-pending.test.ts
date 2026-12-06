/* oxlint-disable vitest/no-conditional-in-test, vitest/no-conditional-expect, eslint/no-await-in-loop -- vector operations must execute and assert sequentially in their encoded order */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import { PendingDeletions } from "../src/storage/deletion.ts";
import { admitPendingDeletion } from "../src/storage/sqlite.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

type Entry = { id: string; pubkey: string };
type VectorOp =
  | { op: "insert"; id: string; pubkey: string; evicted: Entry | null }
  | { op: "removeId"; id: string; removed: string[] };
type VectorCase = { name: string; cap: number; ops: VectorOp[]; final: Entry[] };

const vector = JSON.parse(
  readFileSync(join(import.meta.dirname, "../../../vectors/store/pending-deletions.json"), "utf8"),
) as { cases: VectorCase[] };

function withoutSeq(entries: ReadonlyArray<Entry & { seq: number }>): Entry[] {
  return entries.map(({ id, pubkey }) => ({ id, pubkey }));
}

describe("pending deletion ledger vectors", () => {
  test.each(vector.cases)("TS ledger: $name", (vectorCase) => {
    const ledger = new PendingDeletions(vectorCase.cap);
    for (const op of vectorCase.ops) {
      if (op.op === "insert") {
        expect(ledger.insert(op.id, op.pubkey) ?? null).toStrictEqual(op.evicted);
      } else {
        expect(ledger.removeId(op.id)).toStrictEqual(op.removed);
      }
    }
    expect(withoutSeq(ledger.entries())).toStrictEqual(vectorCase.final);
  });

  test.each(vector.cases)("TS SQLite admission: $name", async (vectorCase) => {
    const driver = await SqliteTestDriver.open();
    try {
      const store = await import("../src/storage/sqlite.ts");
      await store.SqliteEventStore.open(driver);
      for (const op of vectorCase.ops) {
        if (op.op === "insert") {
          const result = await admitPendingDeletion(driver, op.id, op.pubkey, vectorCase.cap);
          expect(result.evicted ?? null).toStrictEqual(op.evicted);
        } else {
          const before = await driver.all<{ pubkey: string }>(
            `SELECT pubkey FROM pending_deletions WHERE id = ? ORDER BY pubkey`,
            [op.id],
          );
          await driver.run(`DELETE FROM pending_deletions WHERE id = ?`, [op.id]);
          expect(before.map((row) => row.pubkey)).toStrictEqual(op.removed);
        }
      }
      const rows = await driver.all<Entry>(
        `SELECT id, pubkey FROM pending_deletions ORDER BY id, pubkey`,
      );
      expect(rows.map(({ id, pubkey }) => ({ id, pubkey }))).toStrictEqual(vectorCase.final);
    } finally {
      driver.close();
    }
  });
});
