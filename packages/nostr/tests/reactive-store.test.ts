import { describe, expect, test, vi } from "vite-plus/test";

import type { Event } from "../src/core/event.ts";
import { normalizeURL } from "../src/core/util.ts";
import { EventBuilder, Keys, ReactiveEventStore } from "../src/index.ts";
import { MemoryIndex } from "../src/storage/memory-index.ts";
import { stubReportError } from "./helpers/report-error.ts";

const SK = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";
const SK2 = "0000000000000000000000000000000000000000000000000000000000000001";
const SK3 = "0000000000000000000000000000000000000000000000000000000000000002";

const keys = Keys.fromSecretKey(SK);

function note(content: string, created_at: number): Event {
  return EventBuilder.textNote(content).createdAt(created_at).signWithKeys(keys);
}

function kind5(targets: ReadonlyArray<Event>, created_at: number): Event {
  return EventBuilder.deletion(targets.map((t) => t.id))
    .createdAt(created_at)
    .signWithKeys(keys);
}

function meta(created_at: number): Event {
  return EventBuilder.metadata({ name: `n${created_at}` })
    .createdAt(created_at)
    .signWithKeys(keys);
}

function once(fn: () => void): () => void {
  let done = false;
  return () => {
    if (done) {
      return;
    }
    done = true;
    fn();
  };
}

async function flush(): Promise<void> {
  await Promise.resolve();
}

describe("ReactiveEventStore writes", () => {
  test("duplicate add records seenOn", () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    expect(store.add(e, "wss://a")).toBe("accepted");
    expect(store.add(e, "wss://b")).toBe("duplicate");
    expect(store.seenOn(e.id)).toStrictEqual([normalizeURL("wss://a"), normalizeURL("wss://b")]);
  });

  test("a malformed relay label skips seenOn without aborting the add", () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    expect(store.add(e, "ftp://not-a-relay")).toBe("accepted");
    expect(store.get(e.id)?.content).toBe("a");
    expect(store.seenOn(e.id)).toStrictEqual([]);
    expect(store.markSeen(e.id, "ftp://not-a-relay")).toBe(true);
    expect(store.seenOn(e.id)).toStrictEqual([]);
    expect(store.markSeen(e.id, "wss://ok")).toBe(true);
    expect(store.seenOn(e.id)).toStrictEqual([normalizeURL("wss://ok")]);
  });

  test("ephemeral events are not stored", () => {
    const store = new ReactiveEventStore();
    const e = new EventBuilder(20001, "gone").createdAt(1).signWithKeys(keys);
    expect(store.add(e)).toBe("ephemeral");
    expect(store.get(e.id)).toBeUndefined();
    expect(store.size).toBe(0);
  });

  test("markSeen returns false for unknown ids and does not notify", async () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    const watch = store.watchEvent(e.id);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    expect(store.markSeen(e.id, "wss://x")).toBe(false);
    expect(store.markSeen("ab".repeat(32), "wss://x")).toBe(false);
    store.add(e, "wss://a");
    await flush();
    onChange.mockClear();
    expect(store.markSeen(e.id, "wss://b")).toBe(true);
    await flush();
    expect(onChange).not.toHaveBeenCalled();
    expect(store.seenOn(e.id)).toStrictEqual([normalizeURL("wss://a"), normalizeURL("wss://b")]);
  });

  test("seenOn caps at 16 urls per id", () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    store.add(e);
    for (let i = 0; i < 20; i++) {
      store.markSeen(e.id, `wss://r${i}`);
    }
    expect(store.seenOn(e.id)).toHaveLength(16);
    expect(store.seenOn(e.id)[0]).toBe(normalizeURL("wss://r0"));
    expect(store.seenOn(e.id)[15]).toBe(normalizeURL("wss://r15"));
  });

  test("maxSeenOnEntries evicts the oldest id", () => {
    const store = new ReactiveEventStore({ maxSeenOnEntries: 3 });
    const events = [note("a", 1), note("b", 2), note("c", 3), note("d", 4)];
    for (const e of events) {
      store.add(e, `wss://${e.content}`);
    }
    expect(store.seenOn(events[0]!.id)).toStrictEqual([]);
    expect(store.seenOn(events[3]!.id)).toStrictEqual([normalizeURL("wss://d")]);
  });

  test("kind-5 deletion tombstones and isDeleted reports", () => {
    const store = new ReactiveEventStore();
    const e = note("victim", 1);
    store.add(e);
    const del = kind5([e], 2);
    expect(store.add(del)).toBe("deleted");
    expect(store.get(e.id)).toBeUndefined();
    expect(store.isDeleted(e.id)).toBe(true);
  });

  test("remove invalidates and clear empties", () => {
    const store = new ReactiveEventStore();
    const a = note("a", 1);
    const b = note("b", 2);
    store.add(a);
    store.add(b);
    const watch = store.watchQuery([{ kinds: [1] }]);
    watch.subscribe(() => {});
    expect(watch.getSnapshot()).toHaveLength(2);
    expect(store.remove([a.id])).toBe(1);
    expect(watch.getSnapshot()).toHaveLength(1);
    store.clear();
    expect(watch.getSnapshot()).toHaveLength(0);
    expect(store.size).toBe(0);
  });
});

describe("ReactiveEventStore watches", () => {
  test("multiple writes in one microtask notify once", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }]);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.add(note("a", 1));
    store.add(note("b", 2));
    store.add(note("c", 3));
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toHaveLength(3);
  });

  test("a subscriber that writes on every notify cannot starve the flush loop", async () => {
    const stub = stubReportError();
    try {
      const store = new ReactiveEventStore();
      const watch = store.watchQuery([{ kinds: [1] }]);
      let n = 0;
      // Bare event objects — signing thousands of them only costs time; the
      // index validates shape, not signatures. Re-dirty on every notify: an
      // unbounded in-turn drain would never yield the microtask queue back to
      // this test. Unsubscribing lets it settle.
      const stubEvent = (i: number): Event => ({
        id: i.toString(16).padStart(64, "0"),
        pubkey: "ab".repeat(32),
        sig: "cd".repeat(64),
        kind: 1,
        created_at: i + 1,
        content: `w${i}`,
        tags: [],
      });
      const stop = watch.subscribe(() => {
        n += 1;
        store.add(stubEvent(1000 + n));
      });
      store.add(stubEvent(0));
      for (let i = 0; i < 64; i++) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- microtask yields pace the flush passes
        await Promise.resolve();
      }
      stop();
      await flush();
      expect(n).toBeGreaterThan(0);
      expect(stub.reported.length).toBeGreaterThan(0);
    } finally {
      stub.restore();
    }
  });

  test("getSnapshot is referentially stable without writes", () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    store.add(e);
    const watch = store.watchEvent(e.id);
    const first = watch.getSnapshot();
    expect(watch.getSnapshot()).toBe(first);
    const q = store.watchQuery([{ kinds: [1] }]);
    const list = q.getSnapshot();
    expect(q.getSnapshot()).toBe(list);
  });

  test("unrelated writes do not invalidate a watchQuery snapshot", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }]);
    const before = watch.getSnapshot();
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.add(meta(1)); // kind 0 — does not match kinds:[1]
    store.add(new EventBuilder(7, "x").createdAt(1).signWithKeys(keys));
    await flush();
    expect(onChange).not.toHaveBeenCalled();
    expect(watch.getSnapshot()).toBe(before);
  });

  test("subscribed watchQuery does not recompute after an unrelated write", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }]);
    const spy = vi.spyOn(store, "query");
    watch.subscribe(() => {});
    watch.getSnapshot();
    watch.getSnapshot();
    // constructor snapshot is reused; no recompute without invalidation
    expect(spy).not.toHaveBeenCalled();
    store.add(meta(1)); // kind 0 — does not match kinds:[1]
    await flush();
    watch.getSnapshot();
    expect(spy).not.toHaveBeenCalled();
    // a matching write dirties the watch → next getSnapshot recomputes
    store.add(note("a", 1));
    await flush();
    expect(watch.getSnapshot()).toHaveLength(1);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  test("kind-indexed watchQuery skips other kinds and matches its own", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }]);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.add(new EventBuilder(7, "x").createdAt(1).signWithKeys(keys));
    await flush();
    expect(onChange).not.toHaveBeenCalled();
    const e = note("a", 1);
    store.add(e);
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot().map((x) => x.id)).toStrictEqual([e.id]);
  });

  test("watchQuery with a kindless filter watches every kind", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }, { authors: [keys.publicKey] }]);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    const e = new EventBuilder(7, "x").createdAt(1).signWithKeys(keys);
    store.add(e);
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot().map((x) => x.id)).toStrictEqual([e.id]);
  });

  test("unsubscribed watchQuery is removed from the kind index", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }]);
    const onChange = vi.fn();
    const unsubscribe = watch.subscribe(onChange);
    unsubscribe();
    // unregister happens on a queued microtask
    await flush();
    store.add(note("a", 1));
    await flush();
    expect(onChange).not.toHaveBeenCalled();
  });

  test("subscribe after unregistered writes reflects them in getSnapshot", async () => {
    const store = new ReactiveEventStore();
    const watch = store.watchQuery([{ kinds: [1] }]);
    watch.getSnapshot(); // constructor-computed snapshot, unsubscribed
    const e = note("a", 1);
    store.add(e); // write while unregistered
    const onChange = vi.fn();
    watch.subscribe(onChange);
    expect(watch.getSnapshot().map((x) => x.id)).toStrictEqual([e.id]);
    await flush();
    // no new write since subscribe → still no notification
    expect(onChange).not.toHaveBeenCalled();
    store.add(note("b", 2));
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toHaveLength(2);
  });

  test("unsubscribed watch recomputes on version change but keeps identical reference", () => {
    const store = new ReactiveEventStore();
    const a = note("a", 1);
    store.add(a);
    const watch = store.watchQuery([{ kinds: [1] }]);
    const before = watch.getSnapshot();
    // relevant shape but identical content: replaceable rewrite keeps same event ref set
    const sameA = { ...a };
    store.add(sameA); // duplicate — version unchanged in effect but index.put runs
    expect(watch.getSnapshot()).toBe(before);
    // a relevant new event changes the snapshot
    const b = note("b", 2);
    store.add(b);
    const after = watch.getSnapshot();
    expect(after).not.toBe(before);
    expect(after.map((e) => e.id)).toStrictEqual([b.id, a.id]);
  });

  test("shared watch for equal filters and StrictMode re-subscribe keeps registration", async () => {
    const store = new ReactiveEventStore();
    const w1 = store.watchQuery([{ kinds: [1] }]);
    const w2 = store.watchQuery([{ kinds: [1] }]);
    expect(w2).toBe(w1);
    expect(store.watchQuery([{ kinds: [1] }])).toBe(w1);

    // StrictMode: subscribe → unsubscribe → subscribe within the same task
    const onChange = vi.fn();
    const un1 = w1.subscribe(onChange);
    un1();
    w1.subscribe(onChange);
    const e = note("a", 1);
    store.add(e);
    await flush();
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
  });

  test("replaceable replacement invalidates watchReplaceable and old event leaves watchQuery", async () => {
    const store = new ReactiveEventStore();
    const watchMeta = store.watchReplaceable(0, keys.publicKey);
    const watchNotes = store.watchQuery([{ kinds: [0] }]);
    const onMeta = vi.fn();
    const onNotes = vi.fn();
    watchMeta.subscribe(onMeta);
    watchNotes.subscribe(onNotes);

    const m1 = meta(1);
    store.add(m1);
    await flush();
    expect(watchMeta.getSnapshot()?.id).toBe(m1.id);

    const m2 = meta(2);
    store.add(m2);
    await flush();
    expect(watchMeta.getSnapshot()?.id).toBe(m2.id);
    expect(watchNotes.getSnapshot().map((e) => e.id)).toStrictEqual([m2.id]);
    expect(store.get(m1.id)).toBeUndefined();
  });

  test("kind-5 deletion invalidates watchEvent", async () => {
    const store = new ReactiveEventStore();
    const e = note("victim", 1);
    store.add(e);
    const watch = store.watchEvent(e.id);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.add(kind5([e], 2));
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toBeUndefined();
  });

  test("kind-5 tombstone notifies watches for targets absent from the index", async () => {
    const store = new ReactiveEventStore();
    const missing = note("never stored", 1);
    const address = `30001:${keys.publicKey}:d`;

    const byId = store.watchEvent(missing.id);
    const byAddress = store.watchReplaceable(30001, keys.publicKey, "d");
    const onId = vi.fn();
    const onAddress = vi.fn();
    byId.subscribe(onId);
    byAddress.subscribe(onAddress);
    byId.getSnapshot();
    byAddress.getSnapshot();

    const del = EventBuilder.deletion([missing.id, { address }], "gone")
      .createdAt(2)
      .signWithKeys(keys);
    store.add(del);
    await flush();
    // Neither target was ever stored, so no physical removal notified these
    // watches — the kind-5 tag invalidation did. An unseen e-tag target is a
    // pending tombstone (not yet isDeleted); the address tombstone reports now.
    expect(onId).toHaveBeenCalledTimes(1);
    expect(onAddress).toHaveBeenCalledTimes(1);
    expect(store.isDeleted(address)).toBe(true);
    expect(byId.getSnapshot()).toBeUndefined();
    expect(byAddress.getSnapshot()).toBeUndefined();
  });

  test("insert fires synchronously for accepted, replaced and deletion events", () => {
    const store = new ReactiveEventStore();
    const inserted: string[] = [];
    store.on("insert", (e) => inserted.push(e.id));
    const a = note("a", 1);
    const m = meta(2);
    const del = kind5([a], 3);
    store.add(a);
    store.add(m);
    store.add(del);
    expect(inserted).toStrictEqual([a.id, m.id, del.id]);
  });

  test("remove fires once per physical removal", () => {
    const store = new ReactiveEventStore();
    const removed: string[] = [];
    store.on("remove", (e) => removed.push(e.id));
    const a = note("a", 1);
    store.add(a);
    // NIP-09 tombstone: the target leaves the index, the kind-5 itself is inserted.
    store.add(kind5([a], 2));
    expect(removed).toStrictEqual([a.id]);
    // A replaceable superseded by a newer version removes the old event once.
    const m1 = meta(3);
    const m2 = meta(4);
    store.add(m1);
    removed.length = 0;
    store.add(m2);
    expect(removed).toStrictEqual([m1.id]);
    // remove() by id reports each event actually taken out of the index.
    removed.length = 0;
    store.remove([m2.id, "ab".repeat(32)]);
    expect(removed).toStrictEqual([m2.id]);
    // Unsubscribing stops delivery.
    const off = store.on("remove", (e) => removed.push(`dead:${e.id}`));
    off();
    const gone = note("gone", 5);
    store.add(gone);
    removed.length = 0;
    store.remove([gone.id]);
    expect(removed).toStrictEqual([gone.id]);
  });

  test("a throwing remove listener is reported without starving the rest", () => {
    const store = new ReactiveEventStore();
    const { reported, restore } = stubReportError();
    const boom = new Error("boom");
    const seen: string[] = [];
    store.on("remove", () => {
      throw boom;
    });
    store.on("remove", (e) => seen.push(e.id));
    try {
      const a = note("a", 1);
      store.add(a);
      store.remove([a.id]);
      expect(seen).toStrictEqual([a.id]);
      expect(reported).toStrictEqual([boom]);
    } finally {
      restore();
    }
  });
});

describe("ReactiveEventStore watchSeenOn", () => {
  test("snapshot starts empty and tracks the first relay sighting", async () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    const watch = store.watchSeenOn(e.id);
    expect(watch.getSnapshot()).toStrictEqual([]);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.add(e, "wss://a");
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toStrictEqual([normalizeURL("wss://a")]);
  });

  test("an unchanged list keeps the reference and stays silent", async () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    store.add(e, "wss://a");
    const watch = store.watchSeenOn(e.id);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    const before = watch.getSnapshot();
    store.add(e, "wss://a"); // duplicate sighting, list unchanged
    store.markSeen(e.id, "wss://a");
    await flush();
    expect(onChange).not.toHaveBeenCalled();
    expect(watch.getSnapshot()).toBe(before);
    store.markSeen(e.id, "wss://b");
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toStrictEqual([normalizeURL("wss://a"), normalizeURL("wss://b")]);
  });

  test("the per-id cap batches into one notification", async () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    store.add(e);
    const watch = store.watchSeenOn(e.id);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    for (let i = 0; i < 20; i++) {
      store.markSeen(e.id, `wss://r${i}`);
    }
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    const snapshot = watch.getSnapshot();
    expect(snapshot).toHaveLength(16);
    expect(snapshot[15]).toBe(normalizeURL("wss://r15"));
  });

  test("maxSeenOnEntries eviction notifies the trimmed id", async () => {
    const store = new ReactiveEventStore({ maxSeenOnEntries: 2 });
    const a = note("a", 1);
    const b = note("b", 2);
    const c = note("c", 3);
    store.add(a, "wss://a");
    store.add(b, "wss://b");
    const watch = store.watchSeenOn(a.id);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.add(c, "wss://c");
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toStrictEqual([]);
    expect(store.seenOn(a.id)).toStrictEqual([]);
  });

  test("clear notifies and empties the snapshot", async () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    store.add(e, "wss://a");
    const watch = store.watchSeenOn(e.id);
    const onChange = vi.fn();
    watch.subscribe(onChange);
    store.clear();
    await flush();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(watch.getSnapshot()).toStrictEqual([]);
  });

  test("a seen-on watch pins nothing: its event stays evictable", () => {
    const store = new ReactiveEventStore({ maxEvents: 2 });
    const a = note("a", 1);
    store.add(a, "wss://a");
    const watch = store.watchSeenOn(a.id);
    watch.subscribe(() => {});
    watch.getSnapshot();
    store.add(note("b", 2));
    store.add(note("c", 3));
    expect(store.get(a.id)).toBeUndefined();
    expect(store.size).toBe(2);
    // The seen-on record is store metadata; it survives event eviction.
    expect(watch.getSnapshot()).toStrictEqual([normalizeURL("wss://a")]);
  });

  test("watchSeenOn caches per lowercased id", () => {
    const store = new ReactiveEventStore();
    const a = note("a", 1);
    const b = note("b", 2);
    expect(store.watchSeenOn(a.id)).toBe(store.watchSeenOn(a.id.toUpperCase()));
    expect(store.watchSeenOn(a.id)).not.toBe(store.watchSeenOn(b.id));
  });

  test("unsubscribed getSnapshot sees markSeen changes", () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    store.add(e);
    const watch = store.watchSeenOn(e.id);
    expect(watch.getSnapshot()).toStrictEqual([]);
    store.markSeen(e.id, "wss://a");
    expect(watch.getSnapshot()).toStrictEqual([normalizeURL("wss://a")]);
  });
});

describe("ReactiveEventStore LRU", () => {
  test("evicts oldest beyond maxEvents; watched survive, replaceable winners leave watermarks", () => {
    const store = new ReactiveEventStore({ maxEvents: 5 });
    const watched = note("watched", 0);
    const profile = meta(1);
    store.add(watched);
    store.add(profile);
    const watch = store.watchEvent(watched.id);
    watch.subscribe(() => {});
    watch.getSnapshot();

    const rest: Event[] = [];
    for (let i = 0; i < 10; i++) {
      const e = note(`r${i}`, 10 + i);
      rest.push(e);
      store.add(e);
    }

    expect(store.size).toBeLessThanOrEqual(5);
    // watched survives regardless of recency
    expect(store.get(watched.id)?.id).toBe(watched.id);
    // the replaceable winner was evicted; only its watermark remains
    expect(store.get(profile.id)).toBeUndefined();
    expect(store.getByAddress(`0:${keys.publicKey}:`)).toBeUndefined();
    // stale versions stay rejected; re-adding the evicted winner re-inserts it
    const older = EventBuilder.metadata({ name: "old" }).createdAt(0).signWithKeys(keys);
    expect(store.add(older)).toBe("rejected");
    expect(store.add(profile)).toBe("accepted");
    expect(store.getByAddress(`0:${keys.publicKey}:`)?.id).toBe(profile.id);
    // oldest unwatched regular events are gone
    expect(store.get(rest[0]!.id)).toBeUndefined();
    // eviction does not tombstone
    expect(store.isDeleted(rest[0]!.id)).toBe(false);
  });

  test("maxEvents 2 keeps evicting kind-0 profiles of different pubkeys; pinned survive", () => {
    const k1 = Keys.fromSecretKey(SK);
    const k2 = Keys.fromSecretKey(SK2);
    const k3 = Keys.fromSecretKey(SK3);
    const profile = (k: Keys, t: number) =>
      EventBuilder.metadata({ name: `n${t}` })
        .createdAt(t)
        .signWithKeys(k);

    const store = new ReactiveEventStore({ maxEvents: 2 });
    const p1 = profile(k1, 1);
    const p2 = profile(k2, 1);
    const p3 = profile(k3, 1);
    store.add(p1);
    // pin k1's profile via a subscribed watchReplaceable snapshot
    const watch = store.watchReplaceable(0, k1.publicKey);
    watch.subscribe(() => {});
    watch.getSnapshot();

    store.add(p2); // just-inserted: protected for this pass
    store.add(p3); // now p2 is the oldest unpinned entry and is evicted
    expect(store.size).toBe(2);
    expect(store.get(p2.id)).toBeUndefined();
    expect(store.getByAddress(`0:${k2.publicKey}:`)).toBeUndefined();
    expect(store.get(p1.id)?.id).toBe(p1.id);
    expect(store.get(p3.id)?.id).toBe(p3.id);

    // watermark: an older p2 version is rejected, the same id re-inserts
    expect(store.add(profile(k2, 0))).toBe("rejected");
    expect(store.add(p2)).toBe("accepted");
  });

  test("recent access protects events from eviction", () => {
    const store = new ReactiveEventStore({ maxEvents: 3 });
    const a = note("a", 1);
    const b = note("b", 2);
    const c = note("c", 3);
    store.add(a);
    store.add(b);
    store.add(c);
    // touch a → b becomes oldest
    store.get(a.id);
    const d = note("d", 4);
    store.add(d);
    expect(store.get(a.id)?.id).toBe(a.id);
    expect(store.get(b.id)).toBeUndefined();
  });
});

describe("issue #125", () => {
  test("#7 query and hydrate keep LRU order (newest stay hottest)", () => {
    const store = new ReactiveEventStore({ maxEvents: 3 });
    const notes = [1, 2, 3, 4].map((t) => note(`n${t}`, t));
    for (const n of notes) {
      store.add(n);
    }
    store.query([{ kinds: [1] }]);
    store.add(note("n5", 5));
    // t2 is least-recently-used; t4 (just returned by query) must survive
    expect(store.query([{ kinds: [1] }]).map((e) => e.created_at)).toStrictEqual([5, 4, 3]);

    const hydrated = new ReactiveEventStore({ maxEvents: 2 });
    hydrated.hydrate([notes[2]!, notes[1]!, notes[0]!]);
    expect(hydrated.query([{ kinds: [1] }]).map((e) => e.created_at)).toStrictEqual([3, 2]);
  });

  test("#8 a watched query does not evict the event just inserted", async () => {
    const store = new ReactiveEventStore({ maxEvents: 2 });
    const n1 = note("n1", 1);
    const n2 = note("n2", 2);
    const n3 = note("n3", 3);
    store.add(n1);
    store.add(n2);
    const watch = store.watchQuery([{ kinds: [1] }]);
    watch.subscribe(() => {});
    watch.getSnapshot();

    store.add(n3);
    expect(store.get(n3.id)).toBeDefined();
    await flush();
    await flush();
    expect(watch.getSnapshot().map((e) => e.id)).toContain(n3.id);
  });

  test("#10 notifications survive re-entrant adds and isolate a throwing subscriber", async () => {
    const store = new ReactiveEventStore();
    const a = note("a", 1);
    const b = note("b", 2);

    // a re-entrant add inside onChange must trigger a second notification
    const watch = store.watchQuery([{ kinds: [1] }]);
    let calls = 0;
    const reAdd = once(() => store.add(b));
    watch.subscribe(() => {
      calls += 1;
      reAdd();
    });
    watch.getSnapshot();
    store.add(a);
    await flush();
    await flush();
    await flush();
    expect(calls).toBe(2);
    expect(watch.getSnapshot()).toHaveLength(2);

    // a throwing watchEvent subscriber must not starve a later watchQuery
    const c = note("c", 3);
    const boom = new Error("boom");
    store.watchEvent(c.id).subscribe(() => {
      throw boom;
    });
    const queryWatch = store.watchQuery([{ kinds: [1] }]);
    let queryCalls = 0;
    queryWatch.subscribe(() => {
      queryCalls += 1;
    });

    const uncaught: unknown[] = [];
    const onUncaught = (err: unknown): void => {
      uncaught.push(err);
    };
    const { reported, restore } = stubReportError();
    process.on("uncaughtException", onUncaught);
    try {
      store.add(c);
      await flush();
      await flush();
      await flush();
    } finally {
      restore();
      process.removeListener("uncaughtException", onUncaught);
    }
    expect(queryCalls).toBe(1);
    expect(reported).toContain(boom);
  });

  test("#12 uppercase event fields and deletion coordinate casing normalize correctly", () => {
    // (a) a non-canonical event is invalid; uppercase lookup arguments still match
    const store = new ReactiveEventStore();
    const e = note("upper", 1);
    expect(
      store.add(
        { ...e, id: e.id.toUpperCase(), pubkey: e.pubkey.toUpperCase() },
        "wss://r.example",
      ),
    ).toBe("invalid");
    expect(store.get(e.id)).toBeUndefined();
    expect(store.add(e, "wss://r.example")).toBe("accepted");
    expect(store.get(e.id.toUpperCase())?.id).toBe(e.id);
    expect(store.seenOn(e.id)).toStrictEqual([normalizeURL("wss://r.example")]);

    // (b) isDeleted coordinates are case-insensitive and cleared by a newer replacement
    const index = new MemoryIndex();
    const coord = `30001:${keys.publicKey}:z`;
    const upperCoord = `30001:${keys.publicKey.toUpperCase()}:z`;
    const v1 = EventBuilder.textNote("before")
      .kind(30001)
      .tag(["d", "z"])
      .createdAt(1)
      .signWithKeys(keys);
    const del = EventBuilder.deletion([{ address: coord }], "gone")
      .createdAt(2)
      .signWithKeys(keys);
    const v3 = EventBuilder.textNote("after")
      .kind(30001)
      .tag(["d", "z"])
      .createdAt(3)
      .signWithKeys(keys);
    index.put(v1);
    index.put(del);
    expect(index.isDeleted(coord)).toBe(true);
    expect(index.isDeleted(upperCoord)).toBe(true);
    index.put(v3);
    expect(index.getByAddress(coord)?.content).toBe("after");
    expect(index.isDeleted(coord)).toBe(false);
  });

  test("watchEvent and watchReplaceable are interned per key", async () => {
    const store = new ReactiveEventStore();
    const e = note("a", 1);
    const byId = store.watchEvent(e.id);
    expect(store.watchEvent(e.id)).toBe(byId);
    // The cache key is the lowercase id, so casing does not split it.
    expect(store.watchEvent(e.id.toUpperCase())).toBe(byId);

    const byAddress = store.watchReplaceable(0, keys.publicKey);
    expect(store.watchReplaceable(0, keys.publicKey)).toBe(byAddress);
    expect(store.watchReplaceable(0, keys.publicKey.toUpperCase())).toBe(byAddress);
    expect(store.watchReplaceable(0, keys.publicKey, "d")).not.toBe(byAddress);

    // After the last unsubscribe settles, the next call builds a fresh watch.
    const unsubscribe = byId.subscribe(() => {});
    unsubscribe();
    const unsubscribeAddress = byAddress.subscribe(() => {});
    unsubscribeAddress();
    await flush();
    await flush();
    expect(store.watchEvent(e.id)).not.toBe(byId);
    expect(store.watchReplaceable(0, keys.publicKey)).not.toBe(byAddress);
  });

  test("#13 watchQuery cache entries are released after unsubscribe", async () => {
    const store = new ReactiveEventStore();
    const filterSets = [[{ kinds: [1] }], [{ kinds: [3] }], [{ kinds: [1], limit: 5 }]];
    const watches = filterSets.map((filters) => store.watchQuery(filters));
    for (const watch of watches) {
      const unsubscribe = watch.subscribe(() => {});
      unsubscribe();
    }
    await flush();
    await flush();
    for (let i = 0; i < filterSets.length; i++) {
      expect(store.watchQuery(filterSets[i]!)).not.toBe(watches[i]);
    }
  });
});

describe("MemoryIndex maxTombstones (issue #134)", () => {
  const coordOf = (d: string) => `30001:${keys.publicKey}:${d}`;
  const delAddr = (d: string, at: number) =>
    EventBuilder.deletion([{ address: coordOf(d) }], "gone")
      .createdAt(at)
      .signWithKeys(keys);

  test("maxTombstones does not trim pending deletions", () => {
    const index = new MemoryIndex({ maxTombstones: 2 });
    const a = note("a", 1);
    const b = note("b", 1);
    const c = note("c", 1);
    index.put(kind5([a], 2));
    index.put(kind5([b], 3));
    index.put(kind5([c], 4));
    expect(index.put(a)).toBe("duplicate");
    expect(index.put(b)).toBe("duplicate");
    expect(index.put(c)).toBe("duplicate");
  });

  test("pending deletions are scoped to their deleter", () => {
    const store = new ReactiveEventStore();
    const aliceKeys = Keys.fromSecretKey(SK2);
    const malloryKeys = Keys.fromSecretKey(SK3);
    const target = EventBuilder.textNote("target").createdAt(1).signWithKeys(aliceKeys);
    const malloryDelete = EventBuilder.deletion([target.id]).createdAt(2).signWithKeys(malloryKeys);
    const aliceDelete = EventBuilder.deletion([target.id]).createdAt(3).signWithKeys(aliceKeys);
    expect(store.add(malloryDelete)).toBe("deleted");
    expect(store.add(aliceDelete)).toBe("deleted");
    expect(store.add(target)).toBe("duplicate");
    expect(store.get(target.id)).toBeUndefined();

    const free = EventBuilder.textNote("free").createdAt(4).signWithKeys(aliceKeys);
    const foreignOnly = EventBuilder.deletion([free.id]).createdAt(5).signWithKeys(malloryKeys);
    expect(store.add(foreignOnly)).toBe("deleted");
    expect(store.add(free)).toBe("accepted");
    expect(store.get(free.id)).toStrictEqual(free);
  });

  test("coordinate tombstones trim FIFO; re-absorb moves a coordinate to the newest end", () => {
    const index = new MemoryIndex({ maxTombstones: 2 });
    index.put(delAddr("a", 10));
    index.put(delAddr("b", 11));
    expect(index.isDeleted(coordOf("a"))).toBe(true);
    // Re-absorbing "a" makes it the newest entry; "c" then evicts "b".
    index.put(delAddr("a", 12));
    index.put(delAddr("c", 13));
    expect(index.isDeleted(coordOf("a"))).toBe(true);
    expect(index.isDeleted(coordOf("b"))).toBe(false);
    expect(index.isDeleted(coordOf("c"))).toBe(true);
    // A stale event at the trimmed coordinate is accepted again.
    const stale = EventBuilder.textNote("old")
      .kind(30001)
      .tag(["d", "b"])
      .createdAt(5)
      .signWithKeys(keys);
    expect(index.put(stale)).toBe("accepted");
  });
});

describe("MemoryIndex winner watermarks (issue #136)", () => {
  const addr = `30001:${keys.publicKey}:w`;
  const article = (d: string, t: number) =>
    EventBuilder.textNote(`v${t}`).kind(30001).tag(["d", d]).createdAt(t).signWithKeys(keys);

  test("evicted winner leaves a watermark: older rejected, newer accepted, same id re-inserted", () => {
    const index = new MemoryIndex({ maxWatermarks: 10 });
    const v1 = article("w", 1);
    const v2 = article("w", 2);
    const v3 = article("w", 3);
    expect(index.put(v2)).toBe("accepted");
    index.evict([v2.id]);
    // only the watermark remains
    expect(index.get(v2.id)).toBeUndefined();
    expect(index.getByAddress(addr)).toBeUndefined();
    // older than the watermark → rejected
    expect(index.put(v1)).toBe("rejected");
    // the watermarked id itself re-inserts
    expect(index.put(v2)).toBe("accepted");
    expect(index.getByAddress(addr)?.id).toBe(v2.id);
    // evict again, then a newer version wins and drops the watermark
    index.evict([v2.id]);
    expect(index.put(v3)).toBe("accepted");
    expect(index.getByAddress(addr)?.id).toBe(v3.id);
  });

  test("remove() drops a matching watermark", () => {
    const index = new MemoryIndex({ maxWatermarks: 10 });
    const v1 = article("w", 1);
    const v2 = article("w", 2);
    index.put(v2);
    index.evict([v2.id]);
    index.remove([v2.id]);
    // without the watermark the older version is accepted again
    expect(index.put(v1)).toBe("accepted");
    expect(index.getByAddress(addr)?.id).toBe(v1.id);
  });

  test("a kind-5 e-tag deletion drops the winner's watermark", () => {
    const index = new MemoryIndex({ maxWatermarks: 10 });
    const v1 = article("w", 1);
    const v2 = article("w", 2);
    index.put(v2);
    index.evict([v2.id]);
    index.put(kind5([v2], 3));
    expect(index.put(v1)).toBe("accepted");
  });

  test("clear() drops all watermarks", () => {
    const index = new MemoryIndex({ maxWatermarks: 10 });
    const v1 = article("w", 1);
    const v2 = article("w", 2);
    index.put(v2);
    index.evict([v2.id]);
    index.clear();
    expect(index.put(v1)).toBe("accepted");
  });

  test("watermarks trim FIFO; the oldest evicted winner can be re-accepted", () => {
    const index = new MemoryIndex({ maxWatermarks: 2 });
    const a1 = article("a", 1);
    const a2 = article("a", 2);
    const b1 = article("b", 1);
    const b2 = article("b", 2);
    const c1 = article("c", 1);
    const c2 = article("c", 2);
    index.put(a2);
    index.put(b2);
    index.put(c2);
    index.evict([a2.id]);
    index.evict([b2.id]);
    index.evict([c2.id]); // exceeds the cap → "a" watermark trimmed
    expect(index.put(a1)).toBe("accepted");
    expect(index.put(b1)).toBe("rejected");
    expect(index.put(c1)).toBe("rejected");
  });

  test("a stale version rejected while stored stays rejected via the watermark", () => {
    const index = new MemoryIndex({ maxWatermarks: 10 });
    const v1 = article("w", 1);
    const v2 = article("w", 2);
    index.put(v2);
    expect(index.put(v1)).toBe("rejected");
    index.evict([v1.id, v2.id]); // v1 was never stored; v2's winner watermark remains
    expect(index.put(v1)).toBe("rejected");
    expect(index.put(v2)).toBe("accepted");
  });
});
