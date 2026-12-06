/* oxlint-disable eslint/no-await-in-loop -- deterministic differential comparisons must run in order */
/* oxlint-disable vitest/no-conditional-in-test, vitest/no-conditional-expect -- batch shape is deterministic but data-driven */
import { describe, expect, test } from "vite-plus/test";

import type { Event, Filter } from "../src/index.ts";
import { IndexedDbEventStore, MemoryEventStore, SqliteEventStore } from "../src/index.ts";
import type { EventStore } from "../src/storage/types.ts";
import { installIdbMock } from "./helpers/idb-mock.ts";
import { SqliteTestDriver } from "./helpers/sqlite-driver.ts";

/* oxlint-disable eslint/no-bitwise -- deterministic PRNG state is bit arithmetic */
function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let z = state;
    z = Math.imul(z ^ (z >>> 15), z | 1);
    z ^= z + Math.imul(z ^ (z >>> 7), z | 61);
    return ((z ^ (z >>> 14)) >>> 0) / 0x1_00_00_00_00;
  };
}
/* oxlint-enable eslint/no-bitwise */

const START_CLOCK = 1000;
const SEEDS = [3, 11, 42, 97];
const EVENTS_PER_SEED = 30;
const FILTERS_PER_SEED = 25;

function hex32(n: number): string {
  return n.toString(16).padStart(64, "0");
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.keys(value)
        .toSorted()
        .map((key) => [key, canonicalize((value as Record<string, unknown>)[key])]),
    );
  }
  return value;
}

function event(input: {
  serial: number;
  author: string;
  kind: number;
  createdAt: number;
  tags?: string[][];
  content: string;
}): Event {
  return {
    id: hex32(input.serial + 0x10_00_00),
    pubkey: input.author,
    kind: input.kind,
    created_at: input.createdAt,
    tags: input.tags ?? [],
    content: input.content,
    sig: "ab".repeat(64),
  };
}

function generateEvents(seed: number, authors: string[]): Event[] {
  const random = mulberry32(seed);
  const pickAuthor = (offset: number): string => {
    const author = authors[(seed + offset) % authors.length];
    if (author === undefined) {
      throw new Error("missing author");
    }
    return author;
  };
  const events: Event[] = [];
  let serial = seed * 1000;
  const nextSerial = (): number => {
    serial += 1;
    return serial;
  };
  for (let i = 0; i < EVENTS_PER_SEED; i++) {
    const author = pickAuthor(i);
    const createdAt = 10 + i;
    if (i % 14 === 0) {
      const target = event({
        serial: nextSerial(),
        author,
        kind: 1,
        createdAt,
        content: `target-${seed}-${i}`,
      });
      const third = pickAuthor(i + 2);
      events.push(
        event({
          serial: nextSerial(),
          author,
          kind: 5,
          createdAt: createdAt + 1,
          tags: [["e", target.id]],
          content: "author pending deletion",
        }),
        event({
          serial: nextSerial(),
          author: third,
          kind: 5,
          createdAt: createdAt + 1,
          tags: [["e", target.id]],
          content: "third-party pending deletion",
        }),
        target,
      );
    } else if (i % 14 === 1) {
      const d = `d${Math.floor(i / 14) % 5}`;
      const coordinate = `30023:${author}:${d}`;
      const target = event({
        serial: nextSerial(),
        author,
        kind: 30_023,
        createdAt,
        tags: [["d", d]],
        content: `address-${seed}-${i}`,
      });
      events.push(
        event({
          serial: nextSerial(),
          author,
          kind: 5,
          createdAt: createdAt + 1,
          tags: [["a", coordinate]],
          content: "author coordinate deletion",
        }),
        event({
          serial: nextSerial(),
          author: pickAuthor(i + 3),
          kind: 5,
          createdAt: createdAt + 1,
          tags: [["a", coordinate]],
          content: "third-party coordinate deletion",
        }),
        target,
      );
    } else if (i % 14 === 2 || i % 14 === 3) {
      events.push(
        event({
          serial: nextSerial(),
          author,
          kind: 0,
          createdAt: createdAt + (i % 2),
          content: `profile-${seed}-${i}`,
        }),
      );
    } else {
      const tags = [
        ["t", `t${i % 5}`],
        ["p", pickAuthor(i + 1)],
      ];
      if (i % 2 === 0) {
        tags.push(["e", hex32(0x20_00_00 + i)]);
      }
      if (i % 3 === 0) {
        const expiration = [
          "500",
          String(START_CLOCK + 5 + (i % 45)),
          String(START_CLOCK + 500 + (i % 50)),
          "1e9",
          "-5",
          "",
        ][i % 6];
        if (expiration !== undefined) {
          tags.push(["expiration", expiration]);
        }
      }
      events.push(
        event({
          serial: nextSerial(),
          author,
          kind: i % 9 === 0 ? 4 : 1,
          createdAt,
          tags,
          content: `note-${seed}-${i}-${Math.floor(random() * 1_000_000)}`,
        }),
      );
    }
  }
  return events;
}

function complexFilter(): Filter {
  const values = Array.from({ length: 501 }, (_, i) => hex32(i));
  const filter: Record<string, unknown> = {
    ids: values,
    authors: values,
    kinds: Array.from({ length: 501 }, (_, i) => i),
  };
  for (const letter of ["a", "b", "c", "d", "e", "f", "g", "h"]) {
    filter[`#${letter}`] = values;
  }
  return filter as Filter;
}

function generateFilters(seed: number, authors: string[], events: Event[]): Filter[] {
  const random = mulberry32(seed + 100_000);
  const choose = <T>(values: ReadonlyArray<T>): T => {
    const value = values[Math.floor(random() * values.length)];
    if (value === undefined) {
      throw new Error("choose from empty values");
    }
    return value;
  };
  const filters: Filter[] = [];
  for (let index = 0; index < FILTERS_PER_SEED; index++) {
    if (index % 25 === 24) {
      filters.push(complexFilter());
      continue;
    }
    const filter: Record<string, unknown> = {};
    if (random() < 0.45) {
      filter["ids"] = Array.from({ length: 1 + Math.floor(random() * 4) }, () =>
        random() < 0.8 ? choose(events).id : hex32(0x30_00_00 + Math.floor(random() * 1000)),
      );
    }
    if (random() < 0.45) {
      const chosen = authors.filter(() => random() < 0.5);
      filter["authors"] = chosen.length > 0 ? chosen : [hex32(0x31_00_00 + index)];
    }
    if (random() < 0.45) {
      filter["kinds"] = [
        ...new Set(
          Array.from({ length: 1 + Math.floor(random() * 3) }, () => choose([0, 1, 4, 5, 30023])),
        ),
      ];
    }
    if (random() < 0.35) {
      filter["#e"] = Array.from({ length: 1 + Math.floor(random() * 3) }, () => choose(events).id);
    }
    if (random() < 0.35) {
      filter["#p"] = authors.filter(() => random() < 0.4);
      if ((filter["#p"] as string[]).length === 0) {
        filter["#p"] = [authors[0]];
      }
    }
    if (random() < 0.35) {
      filter["#t"] = Array.from(
        { length: 1 + Math.floor(random() * 3) },
        (_, i) => `t${(index + i) % 5}`,
      );
    }
    if (random() < 0.25) {
      filter["#d"] = [`d${index % 5}`];
    }
    if (random() < 0.08) {
      const ids = [...((filter["ids"] as string[] | undefined) ?? [])];
      while (ids.length < 501) {
        ids.push(hex32(0x32_00_00 + ids.length));
      }
      filter["ids"] = ids;
    }
    switch (Math.floor(random() * 8)) {
      case 0: {
        const since = 5 + Math.floor(random() * 150);
        filter["since"] = since;
        filter["until"] = since + 1 + Math.floor(random() * 25);
        break;
      }
      case 1: {
        const since = 50 + Math.floor(random() * 80);
        filter["since"] = since;
        filter["until"] = since - 1;
        break;
      }
      case 2: {
        const at = 5 + Math.floor(random() * 150);
        filter["since"] = at;
        filter["until"] = at;
        break;
      }
      case 3:
        filter["until"] = 0;
        break;
      case 4:
        filter["until"] = Number.MAX_SAFE_INTEGER;
        break;
      case 5:
        filter["until"] = 2 ** 53 - 1;
        break;
      default:
        break;
    }
    switch (Math.floor(random() * 10)) {
      case 0:
        filter["limit"] = 0;
        break;
      case 1:
        filter["limit"] = 1;
        break;
      case 2:
      case 3:
        filter["limit"] = 1 + Math.floor(random() * 10);
        break;
      case 4:
        filter["limit"] = Number.MAX_SAFE_INTEGER;
        break;
      default:
        break;
    }
    filters.push(filter as Filter);
  }
  return filters;
}

async function outcome<T>(operation: Promise<T>): Promise<unknown> {
  try {
    return { ok: canonicalize(await operation) };
  } catch (error) {
    return {
      err: error instanceof Error ? `${error.name}:${error.message}` : String(error),
    };
  }
}

async function compareReads(
  stores: ReadonlyArray<EventStore>,
  filters: ReadonlyArray<Filter>,
  events: ReadonlyArray<Event>,
  label: string,
): Promise<void> {
  for (const [index, filter] of filters.entries()) {
    const query = await Promise.all(stores.map(async (store) => outcome(store.query([filter]))));
    expect(query[1], `query ${label}/${index}`).toStrictEqual(query[0]);
    expect(query[2], `query idb ${label}/${index}`).toStrictEqual(query[0]);
    const counts = await Promise.all(stores.map(async (store) => outcome(store.count([filter]))));
    expect(counts[1], `count ${label}/${index}`).toStrictEqual(counts[0]);
    expect(counts[2], `count idb ${label}/${index}`).toStrictEqual(counts[0]);
    const negentropy = await Promise.all(
      stores.map(async (store) => outcome(store.negentropyItems(filter))),
    );
    expect(negentropy[1], `negentropy ${label}/${index}`).toStrictEqual(negentropy[0]);
    expect(negentropy[2], `negentropy idb ${label}/${index}`).toStrictEqual(negentropy[0]);
  }
  for (const fixture of events) {
    const got = await Promise.all(stores.map(async (store) => outcome(store.get(fixture.id))));
    expect(got[1], `get ${label}/${fixture.id}`).toStrictEqual(got[0]);
    expect(got[2], `get idb ${label}/${fixture.id}`).toStrictEqual(got[0]);
    const firstSeen = await Promise.all(
      stores.map(async (store) => outcome(store.firstSeenAt(fixture.id))),
    );
    expect(firstSeen[1], `firstSeen ${label}/${fixture.id}`).toStrictEqual(firstSeen[0]);
    expect(firstSeen[2], `firstSeen idb ${label}/${fixture.id}`).toStrictEqual(firstSeen[0]);
  }
}

describe("event store differential", () => {
  test("memory, SQLite and IndexedDB agree over deterministic adversarial streams", async () => {
    const mock = installIdbMock();
    try {
      for (const seed of SEEDS) {
        const authors = Array.from({ length: 5 }, (_, i) => hex32(0x40_00_00 + seed * 10 + i));
        const events = generateEvents(seed, authors);
        const filters = generateFilters(seed, authors, events);
        let clock = START_CLOCK;
        const now = () => clock;
        const memory = new MemoryEventStore({ now });
        const sqliteDriver = await SqliteTestDriver.open();
        const sqlite = await SqliteEventStore.open(sqliteDriver, { now });
        const idb = new IndexedDbEventStore({ dbName: `differential-${seed}`, now });
        const stores = [memory, sqlite, idb] as const;
        try {
          const random = mulberry32(seed + 200_000);
          let position = 0;
          let batch = 0;
          while (position < events.length) {
            const size = 8 + Math.floor(random() * 5);
            const slice = events.slice(position, position + size);
            if (slice.length === 1 && slice[0] !== undefined) {
              const results = await Promise.all(stores.map(async (store) => store.put(slice[0]!)));
              expect(results[1], `put outcome ${seed}/${batch}`).toBe(results[0]);
              expect(results[2], `idb put outcome ${seed}/${batch}`).toBe(results[0]);
            } else {
              const results = await Promise.all(stores.map(async (store) => store.putMany(slice)));
              expect(results[1], `putMany outcome ${seed}/${batch}`).toStrictEqual(results[0]);
              expect(results[2], `idb putMany outcome ${seed}/${batch}`).toStrictEqual(results[0]);
            }
            await compareReads(stores, filters, events, `${seed}/${batch}`);
            position += slice.length;
            batch += 1;
            clock += 7;
          }
        } finally {
          sqliteDriver.close();
          idb.close();
        }
      }
    } finally {
      mock.uninstall();
    }
  }, 30_000);
});
