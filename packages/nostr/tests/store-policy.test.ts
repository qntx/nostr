import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";

import {
  IndexedDbEventStore,
  MemoryEventStore,
  SqliteEventStore,
  StorageError,
} from "../src/index.ts";
import type { EventStore, Filter } from "../src/index.ts";
import { MAX_FILTER_PLANS, filterPlanCount } from "../src/storage/query.ts";
import { installIdbMock } from "./helpers/idb-mock.ts";
import type { IdbMock } from "./helpers/idb-mock.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

type VectorField = { field: string; size: number };
type VectorCase = {
  name: string;
  fields: VectorField[];
  plans: number | "saturated";
  refused: boolean;
};

const vectorPath = join(import.meta.dirname, "../../../vectors/store/filter-plans.json");
const vector = JSON.parse(readFileSync(vectorPath, "utf8")) as { cases: VectorCase[] };

function hexValues(size: number): string[] {
  return Array.from({ length: size }, (_, i) => i.toString(16).padStart(64, "0"));
}

function filterFor(fields: ReadonlyArray<VectorField>): Filter {
  const out: Record<string, unknown> = {};
  for (const { field, size } of fields) {
    out[field] = field === "kinds" ? Array.from({ length: size }, (_, i) => i) : hexValues(size);
  }
  return out as Filter;
}

async function expectComplexError(op: () => Promise<unknown>): Promise<void> {
  let error: unknown;
  try {
    await op();
  } catch (error_) {
    error = error_;
  }
  expect(error).toBeInstanceOf(StorageError);
  expect(error).toMatchObject({ code: "filter-too-complex" });
}

async function expectStoreRefusal(store: EventStore, filter: Filter): Promise<void> {
  await expectComplexError(async () => store.query([filter]));
  await expectComplexError(async () => store.count([filter]));
  await expectComplexError(async () => store.negentropyItems(filter));
}

describe("store filter plan policy vectors", () => {
  let mock: IdbMock;
  let dbSeq = 0;

  beforeEach(() => {
    mock = installIdbMock();
  });

  afterEach(() => {
    mock.uninstall();
  });

  const countCases = vector.cases.map((testCase) => ({
    ...testCase,
    expectedPlans: testCase.plans === "saturated" ? Number.MAX_SAFE_INTEGER : testCase.plans,
  }));

  test.each(countCases)("filterPlanCount matches $name", (testCase) => {
    const got = filterPlanCount(filterFor(testCase.fields));
    expect(got).toBe(testCase.expectedPlans);
    expect(got > MAX_FILTER_PLANS).toBe(testCase.refused);
  });

  test.each(vector.cases.filter((entry) => entry.refused))(
    "every EventStore refuses $name",
    async (testCase) => {
      expect.assertions(18);
      const filter = filterFor(testCase.fields);
      await expectStoreRefusal(new MemoryEventStore(), filter);

      const idb = new IndexedDbEventStore({ dbName: `policy-${dbSeq++}` });
      await idb.open();
      try {
        await expectStoreRefusal(idb, filter);
      } finally {
        idb.close();
      }

      const driver = await SqliteTestDriver.open();
      try {
        const sqlite = await SqliteEventStore.open(driver);
        await expectStoreRefusal(sqlite, filter);
      } finally {
        driver.close();
      }
    },
  );
});
