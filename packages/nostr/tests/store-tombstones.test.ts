/* oxlint-disable vitest/no-conditional-in-test, vitest/no-conditional-expect, eslint/no-await-in-loop -- vector operations must execute and assert sequentially in their encoded order */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import { DeletionState } from "../src/storage/deletion.ts";
import { admitTombstone } from "../src/storage/sqlite.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

type Entry = {
  kind: "id" | "coord";
  key: string;
  deleter: string;
  seq: number;
  until?: number;
};
type Evicted = { kind: "id" | "coord"; key: string; deleter: string };
type VectorOp =
  | { op: "id"; key: string; deleter: string; evicted: Evicted | null }
  | { op: "coord"; key: string; until: number; deleter: string; evicted: Evicted | null };
type VectorCase = {
  name: string;
  cap: number;
  ops: VectorOp[];
  final: Entry[];
  uncovered: Evicted[];
};

const vector = JSON.parse(
  readFileSync(join(import.meta.dirname, "../../../vectors/store/tombstones.json"), "utf8"),
) as { cases: VectorCase[] };

function memoryEntries(state: DeletionState): Entry[] {
  return state.tombstones.entries().map((row) => {
    const coord = row.key.startsWith("coord:");
    const key = row.key.slice(coord ? 6 : 3);
    return {
      kind: coord ? ("coord" as const) : ("id" as const),
      key,
      deleter: row.pubkey,
      seq: row.seq,
      ...(coord ? { until: state.coordinates.get(key) ?? 0 } : {}),
    };
  });
}

function applyMemory(state: DeletionState, op: VectorOp): Evicted | null {
  const evicted =
    op.op === "id"
      ? state.addIdTombstone(op.key, op.deleter)
      : state.addCoordinateTombstone(op.key, op.until, op.deleter);
  return evicted === undefined
    ? null
    : { kind: evicted.type, key: evicted.key, deleter: evicted.pubkey };
}

describe("tombstone ledger vectors", () => {
  test.each(vector.cases)("TS memory ledger: $name", (vectorCase) => {
    const state = new DeletionState(vectorCase.cap);
    for (const op of vectorCase.ops) {
      expect(applyMemory(state, op)).toStrictEqual(op.evicted);
    }
    expect(memoryEntries(state)).toStrictEqual(vectorCase.final);
    for (const row of vectorCase.uncovered) {
      if (row.kind === "id") {
        expect(state.ids.has(row.key)).toBe(false);
      } else {
        expect(state.coordinates.has(row.key)).toBe(false);
      }
    }
  });

  test.each(vector.cases)("TS SQLite admission: $name", async (vectorCase) => {
    const driver = await SqliteTestDriver.open();
    try {
      const store = await import("../src/storage/sqlite.ts");
      await store.SqliteEventStore.open(driver);
      for (const op of vectorCase.ops) {
        const result = await admitTombstone(
          driver,
          op.op === "id" ? "id" : "coord",
          op.key,
          op.deleter,
          vectorCase.cap,
        );
        if (op.op === "coord") {
          await driver.run(
            `UPDATE tombstones SET until = MAX(COALESCE(until, 0), ?) WHERE kind = 'coord' AND key = ?`,
            [op.until, op.key],
          );
        }
        expect(result.evicted ?? null).toStrictEqual(op.evicted);
      }
      const rows = await driver.all<Entry>(
        `SELECT kind, key, deleter, seq, until FROM tombstones ORDER BY seq`,
      );
      expect(
        rows.map((row) => ({
          kind: row.kind,
          key: row.key,
          deleter: row.deleter,
          seq: row.seq,
          ...(row.kind === "coord" ? { until: row.until } : {}),
        })),
      ).toStrictEqual(vectorCase.final);
      for (const row of vectorCase.uncovered) {
        const found = await driver.all(
          `SELECT 1 AS found FROM tombstones WHERE kind = ? AND key = ?`,
          [row.kind, row.key],
        );
        expect(found).toStrictEqual([]);
      }
    } finally {
      driver.close();
    }
  });
});
