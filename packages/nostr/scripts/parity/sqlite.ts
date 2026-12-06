// Cross-language SQLite round trip (plan §4.3): `write <dir>` writes a
// deterministic fixture set plus its query results; `read <dir>` opens the
// database nk-store wrote, asserts the same results, and performs the pending-
// deletion/expiry mutation checks recorded in the results file. Both sides use
// one injected fixed clock, so firstSeen values are deterministic.
//
//   bun packages/nostr/scripts/parity/sqlite.ts write <dir>   # → events.json, ts.db, ts-results.json
//   NK_SQLITE_DIR=<dir> cargo test -p nk-store --features sqlite --test it -- --ignored sqlite_interop
//   bun packages/nostr/scripts/parity/sqlite.ts read <dir>    # opens rust.db, asserts rust-results.json

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { isRecord } from "../../src/core/util.ts";
import { EventBuilder, Keys, SqliteEventStore } from "../../src/index.ts";
import type { Event, Filter, SqlDriver, SqlValue } from "../../src/index.ts";

type RawDb = {
  exec: (sql: string) => void;
  prepare: (sql: string) => {
    run: (...params: SqlValue[]) => { changes: number | bigint };
    all: (...params: SqlValue[]) => unknown[];
  };
  close: () => void;
};

/**
 * Bun:sqlite is synchronous; each statement awaits a resolved promise to keep the driver surface
 * async without a real round-trip.
 */
const wrap = (inner: RawDb): SqlDriver => ({
  exec: async (sql) => {
    await Promise.resolve();
    inner.exec(sql);
  },
  run: async (sql, params = []) => {
    await Promise.resolve();
    return { changes: Number(inner.prepare(sql).run(...params).changes) };
  },
  all: async <Row>(sql: string, params: ReadonlyArray<SqlValue> = []) => {
    await Promise.resolve();
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- bun:sqlite returns untyped rows
    return inner.prepare(sql).all(...params) as Row[];
  },
  transaction: async (fn) => {
    await Promise.resolve();
    inner.exec("BEGIN IMMEDIATE");
    try {
      const result = await fn(wrap(inner));
      inner.exec("COMMIT");
      return result;
    } catch (error) {
      inner.exec("ROLLBACK");
      throw error instanceof Error ? error : new Error(String(error));
    }
  },
});

/** `bun:sqlite` `Database` over a file path, wrapped as a `SqlDriver`. */
async function fileDriver(path: string): Promise<SqlDriver & { close: () => void }> {
  const specifier = "bun:sqlite";
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- bun:sqlite has no importable types; this is the RawDb contract
  const mod = (await import(specifier)) as { Database: new (path: string) => RawDb };
  const db = new mod.Database(path);
  return { ...wrap(db), close: () => db.close() };
}

const ALICE_SK = "0000000000000000000000000000000000000000000000000000000000000101";
const BOB_SK = "0000000000000000000000000000000000000000000000000000000000000102";
const MALLORY_SK = "0000000000000000000000000000000000000000000000000000000000000103";
const CLOCK = 1000;
const alice = () => Keys.fromSecretKey(ALICE_SK);
const bob = () => Keys.fromSecretKey(BOB_SK);
const mallory = () => Keys.fromSecretKey(MALLORY_SK);

const note = (keys: Keys, content: string, createdAt: number, tags: string[][] = []): Event =>
  new EventBuilder(1, content).tags(tags).createdAt(createdAt).signWithKeys(keys);

/** Events the writer stores initially, in put order. */
function initialFixtures(): Event[] {
  const regular = note(alice(), "hello", 1);
  const target = note(bob(), "target", 2);
  const tagged = note(alice(), "tagged", 3, [
    ["e", target.id],
    ["p", bob().publicKey],
  ]);
  const replaceableOld = new EventBuilder(0, "old").createdAt(4).signWithKeys(alice());
  const replaceableNew = new EventBuilder(0, "new").createdAt(5).signWithKeys(alice());
  const addressable = new EventBuilder(30001, "v1")
    .tags([["d", "interop"]])
    .createdAt(6)
    .signWithKeys(alice());
  const delE = EventBuilder.deletion([target.id], "").createdAt(7).signWithKeys(bob());
  const delA = EventBuilder.deletion([{ address: `30001:${alice().publicKey}:interop` }], "")
    .createdAt(8)
    .signWithKeys(alice());
  const covered = new EventBuilder(30001, "covered")
    .tags([["d", "interop"]])
    .createdAt(9)
    .signWithKeys(alice());
  const [x, y] = readerTargets();
  const aliceDeleteX = EventBuilder.deletion([x.id], "").createdAt(10).signWithKeys(alice());
  const malloryDeleteXY = EventBuilder.deletion([x.id, y.id], "")
    .createdAt(11)
    .signWithKeys(mallory());
  const expiring = note(alice(), "expires during interop", 12, [
    ["expiration", String(CLOCK + 100)],
  ]);
  return [
    regular,
    target,
    tagged,
    replaceableOld,
    replaceableNew,
    addressable,
    delE,
    delA,
    covered,
    aliceDeleteX,
    malloryDeleteXY,
    expiring,
  ];
}

/** Targets deleted before arrival; the writer does not store these initially. */
function readerTargets(): [Event, Event] {
  return [note(alice(), "pending x", 13), note(bob(), "pending y", 14)];
}

/** Every fixture serialized to events.json; the final two are reader inputs. */
function fixtures(): Event[] {
  return [...initialFixtures(), ...readerTargets()];
}

function expiringFixture(): Event {
  const found = initialFixtures().find((event) =>
    event.tags.some((tag) => tag[0] === "expiration"),
  );
  if (found === undefined) {
    throw new Error("missing expiration fixture");
  }
  return found;
}

function expectedChecks(): unknown {
  return {
    xPut: "duplicate",
    yPut: "accepted",
    expiredAfterAdvance: {
      queryRows: 0,
      count: 0,
      get: null,
      firstSeen: null,
    },
    triggerPut: "duplicate",
    physicalExpiringRows: 0,
  };
}

/** The fixed result set both languages must produce identically. */
function resultFilters(): Array<{ name: string; filter: Filter }> {
  return [
    { name: "all kind 1", filter: { kinds: [1] } },
    { name: "alice kind 1", filter: { kinds: [1], authors: [alice().publicKey] } },
    { name: "e-tag", filter: { "#e": [note(bob(), "target", 2).id] } },
    { name: "since", filter: { kinds: [1], since: 3 } },
    { name: "limit", filter: { kinds: [1], limit: 1 } },
  ];
}

async function collect(
  store: SqliteEventStore,
  ids: ReadonlyArray<string>,
): Promise<Record<string, unknown>> {
  const queries: Record<string, string[]> = {};
  const counts: Record<string, number> = {};
  for (const { name, filter } of resultFilters()) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- results are collected sequentially like sqlite.ts
    const rows = await store.query([filter]);
    queries[name] = rows.map((event) => event.id);
    // oxlint-disable-next-line eslint/no-await-in-loop -- results are collected sequentially like sqlite.ts
    counts[name] = await store.count([filter]);
  }
  const items = await store.negentropyItems({ kinds: [1] });
  const negentropy = items.map((item) => ({
    id: item.id,
    created_at: item.created_at,
  }));
  // oxlint-disable-next-line typescript/no-restricted-types -- a JSON null marks a missing first_seen
  const firstSeen: Array<{ id: string; at: number | null }> = [];
  for (const id of ids) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- results are collected sequentially like sqlite.ts
    firstSeen.push({ id, at: (await store.firstSeenAt(id)) ?? null });
  }
  return { queries, counts, negentropy, firstSeen };
}

async function write(dir: string): Promise<void> {
  mkdirSync(dir, { recursive: true });
  for (const suffix of ["ts.db", "ts.db-wal", "ts.db-shm"]) {
    rmSync(join(dir, suffix), { force: true });
  }
  const driver = await fileDriver(join(dir, "ts.db"));
  const store = await SqliteEventStore.open(driver, { now: () => CLOCK });
  const events = fixtures();
  await store.putMany(initialFixtures());
  writeFileSync(join(dir, "events.json"), JSON.stringify(events));
  writeFileSync(
    join(dir, "ts-results.json"),
    JSON.stringify({
      ...(await collect(
        store,
        events.map((e) => e.id),
      )),
      checks: expectedChecks(),
    }),
  );
  driver.close();
}

/** Recursively sorts object keys — serde_json serializes maps sorted, JS in insertion order. */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (isRecord(value)) {
    return Object.fromEntries(
      Object.keys(value)
        .toSorted()
        .map((key) => [key, canonicalize(value[key])]),
    );
  }
  return value;
}

async function read(dir: string): Promise<void> {
  const driver = await fileDriver(join(dir, "rust.db"));
  let clock = CLOCK;
  const store = await SqliteEventStore.open(driver, { now: () => clock });
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- events.json is written by write()
  const events = JSON.parse(readFileSync(join(dir, "events.json"), "utf8")) as Event[];
  const parsedExpected: unknown = JSON.parse(readFileSync(join(dir, "rust-results.json"), "utf8"));
  if (!isRecord(parsedExpected)) {
    throw new Error("rust-results.json is not an object");
  }
  const expected = parsedExpected;
  const baseline = await collect(
    store,
    events.map((e) => e.id),
  );
  const { checks: _expectedChecks, ...expectedBaseline } = expected;
  if (JSON.stringify(canonicalize(baseline)) !== JSON.stringify(canonicalize(expectedBaseline))) {
    throw new Error(
      `sqlite interop baseline mismatch\nexpected: ${JSON.stringify(expectedBaseline)}\nactual:   ${JSON.stringify(baseline)}`,
    );
  }

  const x = events.at(-2);
  const y = events.at(-1);
  if (x === undefined || y === undefined) {
    throw new Error("events.json is missing reader targets");
  }
  const xPut = await store.put(x);
  const yPut = await store.put(y);
  clock = CLOCK + 101;
  const expiring = expiringFixture();
  const expiredRows = await store.query([{ ids: [expiring.id] }]);
  const expiredCount = await store.count([{ ids: [expiring.id] }]);
  const expiredGet = await store.get(expiring.id);
  const expiredFirstSeen = await store.firstSeenAt(expiring.id);
  const triggerPut = await store.put(x);
  const rawRows = await driver.all<{ count: number | bigint }>(
    "SELECT COUNT(*) AS count FROM events WHERE id = ?",
    [expiring.id],
  );
  const checks = {
    xPut,
    yPut,
    expiredAfterAdvance: {
      queryRows: expiredRows.length,
      count: expiredCount,
      get: expiredGet ?? null,
      firstSeen: expiredFirstSeen ?? null,
    },
    triggerPut,
    physicalExpiringRows: Number(rawRows[0]?.count ?? -1),
  };
  driver.close();
  const actual = { ...baseline, checks };
  if (JSON.stringify(canonicalize(actual)) !== JSON.stringify(canonicalize(expected))) {
    throw new Error(
      `sqlite interop mismatch\nexpected: ${JSON.stringify(expected)}\nactual:   ${JSON.stringify(actual)}`,
    );
  }
  console.log(`sqlite interop: rust.db matches rust-results.json`);
}

const [command, dir] = process.argv.slice(2);
if (dir === undefined || (command !== "write" && command !== "read")) {
  console.error("usage: sqlite.ts write <dir> | sqlite.ts read <dir>");
  process.exitCode = 1;
} else if (command === "write") {
  await write(dir);
} else {
  await read(dir);
}
