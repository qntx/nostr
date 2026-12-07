import type { Filter } from "../core/filter.ts";
import { EventBuilder, Keys, Kind } from "../core/index.ts";
import type { Event } from "../core/index.ts";
import { nowSeconds } from "../core/util.ts";
import { StorageError } from "../storage/error.ts";
import type { EventStore } from "../storage/types.ts";

export { type Filter } from "../core/filter.ts";

type OpenConformanceStore = (options: { now: () => number }) => Promise<EventStore>;

export type EventStoreConformanceCase = {
  name: string;
  run: (open: OpenConformanceStore) => Promise<void>;
};

const ALICE_SK = "0000000000000000000000000000000000000000000000000000000000000101";
const BOB_SK = "0000000000000000000000000000000000000000000000000000000000000102";

function alice(): Keys {
  return Keys.fromSecretKey(ALICE_SK);
}
function bob(): Keys {
  return Keys.fromSecretKey(BOB_SK);
}

function note(keys: Keys, content: string, createdAt: number, tags: string[][] = []): Event {
  return new EventBuilder(1, content).tags(tags).createdAt(createdAt).signWithKeys(keys);
}

function replaceable(keys: Keys, kind: number, content: string, createdAt: number): Event {
  return new EventBuilder(kind, content).createdAt(createdAt).signWithKeys(keys);
}

function addressable(
  keys: Keys,
  kind: number,
  d: string,
  content: string,
  createdAt: number,
): Event {
  return new EventBuilder(kind, content)
    .tags([["d", d]])
    .createdAt(createdAt)
    .signWithKeys(keys);
}

function fail(message: string): never {
  throw new Error(`EventStore conformance: ${message}`);
}

function eq<T>(got: T, want: T, what: string): void {
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    fail(`${what}: expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
  }
}

function ids(events: ReadonlyArray<Event>): string[] {
  return events.map((e) => e.id);
}

async function assertFilterRefusal(op: () => Promise<unknown>, label: string): Promise<void> {
  let error: unknown;
  try {
    await op();
  } catch (error_) {
    error = error_;
  }
  if (!(error instanceof StorageError) || error.code !== "filter-too-complex") {
    fail(`${label}: expected filter-too-complex StorageError, got ${String(error)}`);
  }
}

/**
 * Framework-agnostic {@link EventStore} conformance cases. Each `run` throws on failure; register
 * them with the test framework of your choice: `for (const c of eventStoreConformanceCases)
 * test(c.name, () => c.run(store()))`.
 */
export const eventStoreConformanceCases: ReadonlyArray<EventStoreConformanceCase> = [
  {
    name: "put accepted then duplicate",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const e = note(alice(), "hello", 1);
      eq(await store.put(e), "accepted", "first put");
      eq(await store.put(e), "duplicate", "second put");
      eq(await store.get(e.id), e, "get after put");
      eq(
        await store.putMany([note(alice(), "a", 2), note(alice(), "b", 3)]),
        ["accepted", "accepted"],
        "putMany results",
      );
    },
  },
  {
    name: "ephemeral event returns ephemeral and is not stored",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const e = replaceable(alice(), 20001, "ephemeral", 1);
      eq(await store.put(e), "ephemeral", "put ephemeral");
      eq(await store.get(e.id), undefined, "ephemeral not retrievable");
      eq(await store.query([{ kinds: [20001] }]), [], "ephemeral not queryable");
      eq(await store.count([{ kinds: [20001] }]), 0, "ephemeral not counted");
    },
  },
  {
    name: "replaceable event keeps newest and rejects stale",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const older = replaceable(alice(), 0, "old", 1);
      const newer = replaceable(alice(), 0, "new", 2);
      eq(await store.put(older), "accepted", "first replaceable");
      eq(await store.put(newer), "replaced", "newer replaces");
      eq(await store.put(older), "rejected", "stale replaceable rejected");
      eq(await store.get(older.id), undefined, "replaced event gone");
      eq(
        ids(await store.query([{ kinds: [0], authors: [alice().publicKey] }])),
        [newer.id],
        "newest kept",
      );
    },
  },
  {
    name: "addressable event replaces by address",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const v1 = addressable(alice(), 30001, "x", "v1", 1);
      const v2 = addressable(alice(), 30001, "x", "v2", 2);
      const other = addressable(alice(), 30001, "y", "other", 3);
      eq(await store.put(v1), "accepted", "first addressable");
      eq(await store.put(v2), "replaced", "same address replaced");
      eq(await store.put(v1), "rejected", "stale addressable rejected");
      eq(await store.put(other), "accepted", "different address independent");
      eq(await store.get(v1.id), undefined, "v1 gone");
      eq(
        ids(await store.query([{ kinds: [30001], authors: [alice().publicKey] }])).sort(),
        [other.id, v2.id].sort(),
        "independent addresses",
      );
    },
  },
  {
    name: "deletion removes same-author e-tag targets only",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const mine = note(alice(), "mine", 1);
      const theirs = note(bob(), "theirs", 1);
      await store.put(mine);
      await store.put(theirs);
      const delForeign = EventBuilder.deletion([theirs.id]).createdAt(2).signWithKeys(alice());
      eq(await store.put(delForeign), "deleted", "kind 5 accepted");
      eq(await store.get(theirs.id), theirs, "other author's event survives");
      const delMine = EventBuilder.deletion([mine.id]).createdAt(3).signWithKeys(alice());
      eq(await store.put(delMine), "deleted", "kind 5 accepted");
      eq(await store.get(mine.id), undefined, "own event deleted");
      eq(await store.query([{ ids: [mine.id] }]), [], "deleted event not queryable");
      eq(await store.put(mine), "duplicate", "deleted event cannot be re-put");
    },
  },
  {
    name: "pending e-tag deletions are keyed by deleter",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const assertCovered = async (label: string, reverse: boolean): Promise<void> => {
        const target = note(alice(), `target ${label}`, 1);
        const aliceDel = EventBuilder.deletion([target.id]).createdAt(2).signWithKeys(alice());
        const malloryDel = EventBuilder.deletion([target.id]).createdAt(3).signWithKeys(bob());
        const [first, second] = reverse ? [malloryDel, aliceDel] : [aliceDel, malloryDel];
        eq(await store.put(first), "deleted", `${label} first deletion stored`);
        eq(await store.put(second), "deleted", `${label} second deletion stored`);
        eq(await store.put(target), "duplicate", `${label} covered by Alice's pending deletion`);
        eq(await store.get(target.id), undefined, `${label} not retrievable`);
        eq(await store.query([{ ids: [target.id] }]), [], `${label} not queryable`);
      };
      await assertCovered("alice first", false);
      await assertCovered("mallory first", true);

      const free = note(alice(), "mallory cannot cover", 4);
      const malloryOnly = EventBuilder.deletion([free.id]).createdAt(5).signWithKeys(bob());
      eq(await store.put(malloryOnly), "deleted", "mallory deletion stored");
      eq(await store.put(free), "accepted", "mallory's pending entry does not cover Alice");
      eq(await store.get(free.id), free, "event queryable by id");
    },
  },
  {
    name: "foreign a-tag deletions do not tombstone coordinates",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const target = addressable(alice(), 30001, "foreign-coordinate", "target", 1);
      const coord = `30001:${alice().publicKey}:foreign-coordinate`;
      const foreign = EventBuilder.deletion([{ address: coord }], "")
        .createdAt(2)
        .signWithKeys(bob());
      eq(await store.put(foreign), "deleted", "foreign deletion stored");
      eq(await store.put(target), "accepted", "foreign coordinate deletion has no effect");
      eq(await store.get(target.id), target, "target remains stored");
      const own = EventBuilder.deletion([{ address: coord }], "")
        .createdAt(3)
        .signWithKeys(alice());
      eq(await store.put(own), "deleted", "own coordinate deletion stored");
      eq(await store.get(target.id), undefined, "own coordinate deletion works");
    },
  },
  {
    name: "deletion removes addressable via a tag and tombstones re-put",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const target = addressable(alice(), 30001, "z", "target", 1);
      await store.put(target);
      const coord = `30001:${alice().publicKey}:z`;
      const del = EventBuilder.deletion([{ address: coord }], "")
        .createdAt(2)
        .signWithKeys(alice());
      eq(await store.put(del), "deleted", "a-tag deletion");
      eq(await store.get(target.id), undefined, "addressable deleted");
      const stillCovered = addressable(alice(), 30001, "z", "covered", 1);
      eq(await store.put(stillCovered), "duplicate", "tombstoned address rejects re-put");
      eq(await store.query([{ kinds: [30001], authors: [alice().publicKey] }]), [], "none left");
      const after = addressable(alice(), 30001, "z", "after", 3);
      eq(await store.put(after), "accepted", "events newer than the deletion are kept");
    },
  },
  {
    name: "firstSeenAt records the insert time and a duplicate keeps it",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const e = note(alice(), "hello", 1);
      eq(await store.firstSeenAt(e.id), undefined, "unknown id");
      const before = now;
      eq(await store.put(e), "accepted", "first put");
      const after = now;
      const seen = await store.firstSeenAt(e.id);
      if (seen === undefined || seen < before || seen > after) {
        fail(`firstSeenAt: expected a value in [${before}, ${after}], got ${String(seen)}`);
      }
      eq(await store.put(e), "duplicate", "duplicate put");
      eq(await store.firstSeenAt(e.id), seen, "duplicate keeps the original value");
      eq(await store.firstSeenAt(e.id.toUpperCase()), seen, "uppercase id lookup");
    },
  },
  {
    name: "firstSeenAt drops with the event on replace, deletion, remove and clear",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const older = replaceable(alice(), 0, "old", 1);
      const newer = replaceable(alice(), 0, "new", 2);
      await store.put(older);
      if ((await store.firstSeenAt(older.id)) === undefined) {
        fail("firstSeenAt: stored replaceable has none");
      }
      eq(await store.put(newer), "replaced", "newer replaces");
      eq(await store.firstSeenAt(older.id), undefined, "replaced id drops");
      if ((await store.firstSeenAt(newer.id)) === undefined) {
        fail("firstSeenAt: replacement has none");
      }
      const target = note(bob(), "target", 1);
      await store.put(target);
      const del = EventBuilder.deletion([target.id]).createdAt(3).signWithKeys(bob());
      eq(await store.put(del), "deleted", "kind 5 accepted");
      eq(await store.firstSeenAt(target.id), undefined, "deleted target drops");
      if ((await store.firstSeenAt(del.id)) === undefined) {
        fail("firstSeenAt: stored deletion event has none");
      }
      const kept = note(alice(), "kept", 5);
      await store.put(kept);
      eq(await store.remove([kept.id]), 1, "remove count");
      eq(await store.firstSeenAt(kept.id), undefined, "removed id drops");
      await store.clear();
      eq(await store.firstSeenAt(newer.id), undefined, "clear drops replacement");
      eq(await store.firstSeenAt(del.id), undefined, "clear drops deletion");
    },
  },
  {
    name: "query orders newest first and applies limit",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const a = note(alice(), "a", 1);
      const b = note(alice(), "b", 3);
      const c = note(alice(), "c", 2);
      await store.putMany([a, b, c]);
      eq(
        ids(await store.query([{ kinds: [1], authors: [alice().publicKey] }])),
        [b.id, c.id, a.id],
        "descending created_at",
      );
      eq(
        ids(await store.query([{ kinds: [1], authors: [alice().publicKey], limit: 2 }])),
        [b.id, c.id],
        "limit applies",
      );
    },
  },
  {
    name: "query filters by kinds, authors, #e, #p, since, until",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const target = note(bob(), "target", 1);
      const tagged = note(alice(), "tagged", 2, [
        ["e", target.id],
        ["p", bob().publicKey],
      ]);
      const plain = note(alice(), "plain", 3);
      await store.putMany([target, tagged, plain]);
      const all = await store.query([{ kinds: [1] }]);
      eq(all.length, 3, "kind filter");
      eq(ids(await store.query([{ authors: [bob().publicKey] }])), [target.id], "authors");
      eq(ids(await store.query([{ "#e": [target.id] }])), [tagged.id], "#e");
      eq(ids(await store.query([{ "#p": [bob().publicKey] }])), [tagged.id], "#p");
      eq(ids(await store.query([{ kinds: [1], since: 2 }])), [plain.id, tagged.id], "since");
      eq(ids(await store.query([{ kinds: [1], until: 2 }])), [tagged.id, target.id], "until");
      eq(
        ids(await store.query([{ ids: [target.id, tagged.id] }])).sort(),
        [tagged.id, target.id].sort(),
        "ids filter",
      );
    },
  },
  {
    name: "#e/#p tag values compare verbatim, lowercasing only the filter side",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const target = note(bob(), "target", 1);
      const upper = note(alice(), "upper", 2, [
        ["e", target.id.toUpperCase()],
        ["p", bob().publicKey.toUpperCase()],
      ]);
      const lower = note(alice(), "lower", 3, [
        ["e", target.id],
        ["p", bob().publicKey],
      ]);
      await store.putMany([target, upper, lower]);
      // Filter values are caller input and canonicalize to lowercase; the event's tag value is
      // compared literally, so the uppercase-tagged event never matches.
      eq(ids(await store.query([{ "#e": [target.id] }])), [lower.id], "#e lowercase filter");
      eq(
        ids(await store.query([{ "#e": [target.id.toUpperCase()] }])),
        [lower.id],
        "#e uppercase filter",
      );
      eq(
        ids(await store.query([{ "#p": [bob().publicKey.toUpperCase()] }])),
        [lower.id],
        "#p uppercase filter",
      );
    },
  },
  {
    name: "multi-letter # keys are ignored (NIP-01 single-letter tag conditions only)",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const tagged = note(alice(), "tagged", 1, [["client", "test-app"]]);
      const plain = note(bob(), "plain", 2);
      await store.putMany([tagged, plain]);
      eq(await store.count([{ "#client": ["test-app"] }]), 2, "ignored on count");
      eq(await store.count([{ "#client": ["other"] }]), 2, "ignored regardless of value");
      eq(
        ids(await store.query([{ "#client": ["test-app"] }])).sort(),
        [plain.id, tagged.id].sort(),
        "ignored on query",
      );
    },
  },
  {
    name: "count matches query cardinality across overlapping filters",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const a = note(alice(), "a", 1);
      const b = note(bob(), "b", 2);
      await store.putMany([a, b]);
      eq(await store.count([{ kinds: [1] }]), 2, "count all");
      eq(
        await store.count([
          { authors: [alice().publicKey] },
          { authors: [bob().publicKey] },
          { ids: [a.id] },
        ]),
        2,
        "count dedupes union",
      );
      eq(await store.count([{ kinds: [2] }]), 0, "count none");
    },
  },
  {
    name: "negentropyItems sorted by created_at then id and respects limit",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const a = note(alice(), "a", 2);
      const b = note(alice(), "b", 1);
      const c = note(bob(), "c", 3);
      await store.putMany([a, b, c]);
      const items = await store.negentropyItems({ kinds: [1] });
      eq(
        items.map((i) => i.id),
        [b.id, a.id, c.id],
        "created_at asc ordering",
      );
      const limited = await store.negentropyItems({ kinds: [1], limit: 2 });
      eq(
        limited.map((i) => i.id),
        [a.id, c.id],
        "limit keeps newest two, presented ascending",
      );
      eq(await store.negentropyItems({ kinds: [2] }), [], "no match");
      const filtered = await store.negentropyItems({ authors: [bob().publicKey] });
      eq(filtered, [{ id: c.id, created_at: 3 }], "filter");
    },
  },
  {
    name: "empty time windows and zero limits match nothing",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const at0 = note(alice(), "zero", 0);
      const at1 = note(alice(), "one", 1);
      const at2 = note(alice(), "two", 2);
      await store.putMany([at0, at1, at2]);
      const assertWindow = async (label: string, filter: Filter, want: string[]): Promise<void> => {
        eq(ids(await store.query([filter])), want, `${label} query`);
        eq(await store.count([filter]), want.length, `${label} count`);
        const items = await store.negentropyItems(filter);
        eq(
          items.map((item) => item.id),
          want,
          `${label} negentropy`,
        );
      };
      await assertWindow("inverted window", { since: 2, until: 1 }, []);
      await assertWindow("single-second window", { since: 1, until: 1 }, [at1.id]);
      await assertWindow("until zero", { until: 0 }, [at0.id]);
      await assertWindow("zero limit", { limit: 0 }, []);
    },
  },
  {
    name: "negentropy limit keeps the newest rows across chunked author plans",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const authors = Array.from({ length: 600 }, (_, i) =>
        (i + 1).toString(16).padStart(64, "0"),
      ).sort();
      const events = authors.map((pubkey, i): Event => ({
        id: (i + 0x1000).toString(16).padStart(64, "0"),
        pubkey,
        created_at: i + 1,
        kind: 1,
        tags: [],
        content: `author ${i}`,
        sig: (i + 1).toString(16).padStart(128, "0"),
      }));
      await store.putMany(events);
      const filter = { authors, limit: 5 };
      const queried = ids(await store.query([filter]));
      eq(
        queried,
        events
          .slice(-5)
          .reverse()
          .map((event) => event.id),
        "query keeps the newest five",
      );
      const items = await store.negentropyItems(filter);
      eq(
        items.map((item) => item.id),
        [...queried].reverse(),
        "negentropy keeps the same newest five ascending",
      );
    },
  },
  {
    name: "filters compiling to too many statements are refused",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const hexes = Array.from({ length: 501 }, (_, i) => i.toString(16).padStart(64, "0"));
      const filter: Filter = {
        ids: hexes,
        authors: hexes,
        kinds: Array.from({ length: 501 }, (_, i) => i),
        "#a": hexes,
        "#b": hexes,
        "#c": hexes,
        "#d": hexes,
        "#e": hexes,
        "#f": hexes,
        "#g": hexes,
        "#h": hexes,
      };
      await assertFilterRefusal(async () => store.query([filter]), "query");
      await assertFilterRefusal(async () => store.count([filter]), "count");
      await assertFilterRefusal(async () => store.negentropyItems(filter), "negentropy");
    },
  },
  {
    name: "outbox bounds roundtrip",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      eq(await store.getOutboxBound(alice().publicKey, 1), undefined, "unset bound");
      await store.setOutboxBound(alice().publicKey, 1, { oldest: 10, newest: 20 });
      eq(
        await store.getOutboxBound(alice().publicKey, 1),
        { oldest: 10, newest: 20 },
        "bound read",
      );
      await store.setOutboxBound(alice().publicKey, 1, { oldest: 5, newest: 30 });
      eq(
        await store.getOutboxBound(alice().publicKey, 1),
        { oldest: 5, newest: 30 },
        "bound overwrite",
      );
    },
  },
  {
    name: "remove deletes by id and tombstones",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const a = note(alice(), "a", 1);
      await store.put(a);
      eq(await store.remove([a.id]), 1, "remove count");
      eq(await store.get(a.id), undefined, "removed");
      eq(await store.remove([a.id]), 0, "second remove is noop");
      eq(await store.put(a), "duplicate", "removed id tombstoned");
    },
  },
  {
    name: "clear wipes events and bounds",
    async run(open) {
      const now = nowSeconds();
      const store = await open({ now: () => now });
      const a = note(alice(), "a", 1);
      await store.put(a);
      await store.setOutboxBound(alice().publicKey, 1, { oldest: 1, newest: 1 });
      await store.clear();
      eq(await store.get(a.id), undefined, "event gone");
      eq(await store.query([{ kinds: [1] }]), [], "query empty");
      eq(await store.getOutboxBound(alice().publicKey, 1), undefined, "bound gone");
      eq(await store.put(a), "accepted", "store usable after clear");
    },
  },
  {
    name: "expired puts are refused without side effects",
    async run(open) {
      const now = 10;
      const store = await open({ now: () => now });
      const expired = note(alice(), "expired", 1, [["expiration", "10"]]);
      eq(await store.put(expired), "expired", "inclusive expiry refuses the put");
      eq(await store.get(expired.id), undefined, "expired get");
      eq(await store.query([{ ids: [expired.id] }]), [], "expired query");
      eq(await store.count([{ ids: [expired.id] }]), 0, "expired count");
      eq(await store.negentropyItems({ ids: [expired.id] }), [], "expired negentropy");
      eq(await store.firstSeenAt(expired.id), undefined, "expired firstSeenAt");

      const target = note(alice(), "target", 1);
      const deletion = new EventBuilder(Kind.EventDeletion, "")
        .tags([
          ["e", target.id],
          ["expiration", "9"],
        ])
        .createdAt(8)
        .signWithKeys(alice());
      eq(await store.put(deletion), "expired", "expired deletion is not stored");
      eq(await store.put(target), "accepted", "expired deletion creates no tombstone");

      const older = new EventBuilder(0, "old").createdAt(1).signWithKeys(alice());
      const newerExpired = new EventBuilder(0, "new")
        .tags([["expiration", "9"]])
        .createdAt(2)
        .signWithKeys(alice());
      eq(await store.put(older), "accepted", "older replaceable stored");
      eq(await store.put(newerExpired), "expired", "expired replacement refused");
      eq(await store.get(older.id), older, "stored older replaceable survives");
    },
  },
  {
    name: "future expiration is visible until the clock reaches it",
    async run(open) {
      let now = 1;
      const store = await open({ now: () => now });
      const event = note(alice(), "expires", 1, [["expiration", "3"]]);
      eq(await store.put(event), "accepted", "future-expiring event stored");
      eq(await store.get(event.id), event, "visible before expiry");
      eq(await store.count([{ ids: [event.id] }]), 1, "counted before expiry");
      now = 3;
      eq(await store.get(event.id), undefined, "inclusive expiry hides get");
      eq(await store.query([{ ids: [event.id] }]), [], "inclusive expiry hides query");
      eq(await store.count([{ ids: [event.id] }]), 0, "inclusive expiry hides count");
      eq(await store.negentropyItems({ ids: [event.id] }), [], "inclusive expiry hides negentropy");
      eq(await store.firstSeenAt(event.id), undefined, "inclusive expiry hides firstSeenAt");
      eq(
        await store.getOutboxBound(alice().publicKey, 1),
        undefined,
        "inclusive expiry hides the derived outbox bound",
      );
    },
  },
  {
    name: "expiration does not consume per-filter limits",
    async run(open) {
      let now = 1;
      const store = await open({ now: () => now });
      const older = note(alice(), "older live", 1);
      const newer = note(alice(), "newer expiring", 3, [["expiration", "3"]]);
      eq(await store.putMany([older, newer]), ["accepted", "accepted"], "both initially live");
      now = 3;
      const filter: Filter = { authors: [alice().publicKey], limit: 1 };
      eq(ids(await store.query([filter])), [older.id], "query limit counts only live events");
      eq(await store.count([filter]), 1, "count limit counts only live events");
      const items = await store.negentropyItems(filter);
      eq(
        items.map((item) => item.id),
        [older.id],
        "negentropy limit counts only live events",
      );
    },
  },
  {
    name: "malformed expiration values mean no expiration",
    async run(open) {
      const now = 9_007_199_254_740_991;
      const store = await open({ now: () => now });
      const malformed = ["1e9", "-5", "", "9007199254740992"];
      const events = malformed.map((value, i) =>
        note(alice(), `malformed ${i}`, i + 1, [["expiration", value]]),
      );
      eq(
        await store.putMany(events),
        events.map(() => "accepted"),
        "malformed expirations are ignored",
      );
    },
  },
];
