import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";

import { giftWrapRelays, subscribePrivateMessages } from "../src/client/dm.ts";
import type { DmDeps } from "../src/client/dm.ts";
import { normalizeURL } from "../src/core/util.ts";
import {
  Client,
  EventBuilder,
  Gossip,
  Kind,
  Keys,
  KeysSigner,
  MemoryEventStore,
  relayListEventBuilder,
  finalizeEvent,
} from "../src/index.ts";
import type { Event, EventStore, Filter, PutResult } from "../src/index.ts";
import { Nip17Error, dmRelayListEventBuilder } from "../src/nips/nip17.ts";
import { encryptToPubkey } from "../src/nips/nip44.ts";
import { createGiftWrap, createRumor, createSeal, eventToJson, wrap } from "../src/nips/nip59.ts";
import type { Pool } from "../src/relay/pool.ts";
import { RECENT_EVENT_IDS } from "../src/relay/recent-ids.ts";
import { createFakeRelayNetwork } from "../src/testing/index.ts";
import type { FakeRelayNetwork } from "../src/testing/index.ts";

const ALICE_SK = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";
const BOB_SK = "0000000000000000000000000000000000000000000000000000000000000001";
const MALLORY_SK = "0000000000000000000000000000000000000000000000000000000000000002";

const IDX = "wss://idx.example";
const ALICE_DM = "wss://alice-dm.example";
const BOB_DM = "wss://bob-dm.example";
const ALICE_OUT = "wss://alice-out.example";

let net: FakeRelayNetwork;

function seedLists(net: FakeRelayNetwork, alice: Keys, bob: Keys): void {
  const aliceOut = relayListEventBuilder([{ url: ALICE_OUT, marker: "write" }])
    .createdAt(1)
    .signWithKeys(alice);
  const aliceDm = dmRelayListEventBuilder([ALICE_DM]).createdAt(2).signWithKeys(alice);
  const bobDm = dmRelayListEventBuilder([BOB_DM]).createdAt(3).signWithKeys(bob);
  net.relay(IDX).seed([aliceOut, aliceDm, bobDm]);
}

function clientFrames(url: string): unknown[][] {
  return net.relay(url).clientMessages().filter(Array.isArray) as unknown[][];
}

function reqFilters(url: string): Filter[] {
  const filters: Filter[] = [];
  for (const msg of clientFrames(url)) {
    if (msg[0] !== "REQ") {
      continue;
    }
    for (const item of msg.slice(2)) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new Error("REQ filter is not an object");
      }
      filters.push(item as Filter);
    }
  }
  return filters;
}

function giftWrapReqKinds(url: string, recipient: string): number[] {
  const hits = reqFilters(url).filter((f) => {
    const p = f["#p"];
    return Array.isArray(p) && p.includes(recipient);
  });
  if (hits.length === 0) {
    throw new Error(`no REQ with #p ${recipient} on ${url}`);
  }
  const { kinds } = hits.at(-1)!;
  if (kinds === undefined) {
    throw new Error("REQ kinds missing");
  }
  return [...kinds];
}

const hasPTagArray = (f: Filter): boolean => Array.isArray(f["#p"]);

const sawProgress = (
  received: ReadonlyArray<unknown>,
  persisted: ReadonlyArray<string>,
  id: string,
  decrypts: number,
): boolean => received.length > 0 || persisted.includes(id) || decrypts > 0;

const anyResultOk = (w: {
  results: ReadonlyArray<{ readonly status: "ok" | "rejected" | "failed" | "skipped" }>;
}): boolean => w.results.some((r) => r.status === "ok");

const firstCallGate = (count: number, gate: Promise<void>): Promise<void> | undefined =>
  count === 1 ? gate : undefined;

function requireWrapFor(
  wraps: ReadonlyArray<{ recipient: string; wrap: Event }>,
  recipient: string,
): Event {
  const found = wraps.find((w) => w.recipient === recipient);
  if (found === undefined) {
    throw new Error(`missing wrap for ${recipient}`);
  }
  return found.wrap;
}

async function waitFor(check: () => boolean | Promise<boolean>, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- polling must await each probe
    if (await check()) {
      return;
    }
    // oxlint-disable-next-line eslint/no-await-in-loop -- polling must wait between iterations
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("timed out");
}

async function waitQuiet(check: () => boolean | Promise<boolean>, timeoutMs = 300): Promise<void> {
  try {
    await waitFor(check, timeoutMs);
  } catch {
    // condition never held
  }
}

function deliver(url: string, event: Event): void {
  net.relay(url).inject(event);
}

function trackingStore(inner = new MemoryEventStore()): {
  store: EventStore;
  persistIds: string[];
} {
  const persistIds: string[] = [];
  const store: EventStore = {
    put: async (event) => inner.put(event),
    putMany: async (events) => {
      for (const event of events) {
        persistIds.push(event.id);
      }
      const out: PutResult[] = [];
      for (const event of events) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- forwarding must preserve call order
        out.push(await inner.put(event));
      }
      return out;
    },
    get: async (id) => inner.get(id),
    firstSeenAt: async (id) => inner.firstSeenAt(id),
    query: async (filters) => inner.query(filters),
    count: async (filters) => inner.count(filters),
    negentropyItems: async (filter) => inner.negentropyItems(filter),
    remove: async (ids) => inner.remove(ids),
    clear: async () => inner.clear(),
    getOutboxBound: async (pubkey, kind) => inner.getOutboxBound(pubkey, kind),
    setOutboxBound: async (pubkey, kind, bound) => inner.setOutboxBound(pubkey, kind, bound),
  };
  return { store, persistIds };
}

async function wrapKind21059(
  sender: KeysSigner,
  senderKeys: Keys,
  recipientPk: string,
  content: string,
): Promise<{ wrap: Event; storedKind: number }> {
  const rumor = createRumor(senderKeys.publicKey, {
    kind: Kind.PrivateDirectMessage,
    content,
    tags: [["p", recipientPk]],
    created_at: 10,
  });
  const seal = await createSeal(sender, recipientPk, rumor);
  const stored = createGiftWrap(seal, recipientPk);
  const ephemeral = Keys.generate();
  const wrap = finalizeEvent(
    {
      kind: Kind.GiftWrapEphemeral,
      content: encryptToPubkey(eventToJson(seal), ephemeral.secretKey.bytes, recipientPk),
      created_at: 1,
      tags: [["p", recipientPk]],
    },
    ephemeral.secretKey,
  );
  return { wrap, storedKind: stored.kind };
}

describe("Client NIP-17", () => {
  beforeEach(() => {
    net = createFakeRelayNetwork();
  });

  afterEach(() => {
    net.close();
  });

  test("sendPrivateMessage publishes wraps only to each target's 10050", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();

    const sent = await alice.sendPrivateMessage(bobKeys.publicKey, "hola");
    expect(sent.rumor.content).toBe("hola");
    expect(sent.wraps).toHaveLength(2);

    const onBob = net
      .relay(BOB_DM)
      .events()
      .filter((e) => e.kind === Kind.GiftWrap);
    const onAlice = net
      .relay(ALICE_DM)
      .events()
      .filter((e) => e.kind === Kind.GiftWrap);
    expect(onBob).toHaveLength(1);
    expect(onAlice).toHaveLength(1);
    expect(sent.wraps.every((w) => w.wrap.kind === Kind.GiftWrap)).toBe(true);
    expect(
      net
        .relay(ALICE_OUT)
        .events()
        .some((e) => e.kind === Kind.GiftWrap),
    ).toBe(false);
    expect(
      net
        .relay(IDX)
        .events()
        .some((e) => e.kind === Kind.GiftWrap),
    ).toBe(false);

    await alice.shutdown();
  });

  test("sendPrivateMessage expiration and ephemeral options reach the wrap", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();

    const expiration = 1_800_000_000;
    const sent = await alice.sendPrivateMessage(bobKeys.publicKey, "hola", {
      expiration,
      ephemeral: true,
    });
    expect(sent.wraps).toHaveLength(2);
    for (const { wrap } of sent.wraps) {
      expect(wrap.kind).toBe(Kind.GiftWrapEphemeral);
      expect(wrap.tags).toContainEqual(["expiration", String(expiration)]);
    }

    await alice.shutdown();
  });

  test("missing recipient 10050 throws before any EVENT", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    const aliceDm = dmRelayListEventBuilder([ALICE_DM]).createdAt(2).signWithKeys(aliceKeys);
    net.relay(IDX).seed([aliceDm]);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();

    await expect(alice.sendPrivateMessage(bobKeys.publicKey, "hola")).rejects.toThrow(/not ready/);
    expect(
      net
        .relay(ALICE_DM)
        .events()
        .some((e) => e.kind === Kind.GiftWrap),
    ).toBe(false);
    expect(
      net
        .relay(IDX)
        .events()
        .some((e) => e.kind === Kind.GiftWrap),
    ).toBe(false);

    await alice.shutdown();
  });

  test("missing sender 10050 throws and does not send to recipient", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    const bobDm = dmRelayListEventBuilder([BOB_DM]).createdAt(3).signWithKeys(bobKeys);
    net.relay(IDX).seed([bobDm]);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();

    await expect(alice.sendPrivateMessage(bobKeys.publicKey, "hola")).rejects.toThrow(/not ready/);
    expect(
      net
        .relay(BOB_DM)
        .events()
        .some((e) => e.kind === Kind.GiftWrap),
    ).toBe(false);

    await alice.shutdown();
  });

  test("fetchPrivateMessages returns the rumor and drops junk and forgery", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    const malloryKeys = Keys.fromSecretKey(MALLORY_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new KeysSigner(aliceKeys);
    const gift = await wrap(
      alice,
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "hola",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    const junk = finalizeEvent(
      {
        kind: Kind.GiftWrap,
        content: "not-valid-nip44",
        created_at: 11,
        tags: [["p", bobKeys.publicKey]],
      },
      Keys.generate().secretKey,
    );
    const forgedRumor = createRumor(aliceKeys.publicKey, {
      kind: Kind.PrivateDirectMessage,
      content: "i am alice",
    });
    const forged = await wrap(new KeysSigner(malloryKeys), bobKeys.publicKey, forgedRumor);
    net.relay(BOB_DM).seed([gift, junk, forged]);

    const { store, persistIds } = trackingStore();
    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      storage: store,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();

    const inbox = await bob.fetchPrivateMessages({ timeoutMs: 2000 });
    expect(inbox).toHaveLength(1);
    expect(inbox[0]!.rumor.content).toBe("hola");
    expect(inbox[0]!.rumor.pubkey).toBe(aliceKeys.publicKey);
    expect(giftWrapReqKinds(BOB_DM, bobKeys.publicKey)).toStrictEqual([Kind.GiftWrap]);
    await waitFor(() => persistIds.includes(gift.id));
    expect(persistIds).not.toContain(junk.id);
    expect(persistIds).not.toContain(forged.id);
    await expect(store.get(junk.id)).resolves.toBeUndefined();
    await expect(store.get(forged.id)).resolves.toBeUndefined();

    await bob.shutdown();
  });

  test("fetchPrivateMessages batches unwrapGiftWraps in chunks of 50", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new KeysSigner(aliceKeys);
    const gifts = await Promise.all(
      Array.from({ length: 51 }, async (_, i) =>
        wrap(
          alice,
          bobKeys.publicKey,
          createRumor(aliceKeys.publicKey, {
            kind: Kind.PrivateDirectMessage,
            content: `msg-${i}`,
            tags: [["p", bobKeys.publicKey]],
            created_at: 10 + i,
          }),
        ),
      ),
    );
    net.relay(BOB_DM).seed(gifts);

    const bobSigner = new KeysSigner(bobKeys);
    const calls: number[] = [];
    const inner = bobSigner.unwrapGiftWraps.bind(bobSigner);
    bobSigner.unwrapGiftWraps = async (events) => {
      calls.push(events.length);
      return inner(events);
    };
    const bob = new Client({
      signer: bobSigner,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();

    const inbox = await bob.fetchPrivateMessages({ timeoutMs: 2000 });
    expect(calls).toStrictEqual([50, 1]);
    expect(inbox).toHaveLength(51);
    expect(inbox.map((m) => m.rumor.content).toSorted()).toStrictEqual(
      gifts.map((_, i) => `msg-${i}`).toSorted(),
    );
    bobSigner.dispose();
    await bob.shutdown();
  });

  test("fetchPrivateMessages rejects a batch unwrap that drops results", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new KeysSigner(aliceKeys);
    const gifts = await Promise.all(
      [0, 1].map(async (i) =>
        wrap(
          alice,
          bobKeys.publicKey,
          createRumor(aliceKeys.publicKey, {
            kind: Kind.PrivateDirectMessage,
            content: `msg-${i}`,
            tags: [["p", bobKeys.publicKey]],
            created_at: 10 + i,
          }),
        ),
      ),
    );
    net.relay(BOB_DM).seed(gifts);

    const bobSigner = new KeysSigner(bobKeys);
    const inner = bobSigner.unwrapGiftWraps.bind(bobSigner);
    bobSigner.unwrapGiftWraps = async (events) => {
      const results = await inner(events);
      return results.slice(1);
    };
    const bob = new Client({
      signer: bobSigner,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();

    await expect(bob.fetchPrivateMessages({ timeoutMs: 2000 })).rejects.toThrow(TypeError);
    bobSigner.dispose();
    await bob.shutdown();
  });

  test("fetchPrivateMessages falls back per-event when the signer lacks unwrapGiftWraps", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new KeysSigner(aliceKeys);
    const gift = await wrap(
      alice,
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "hola",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    const junk = finalizeEvent(
      {
        kind: Kind.GiftWrap,
        content: "not-valid-nip44",
        created_at: 11,
        tags: [["p", bobKeys.publicKey]],
      },
      Keys.generate().secretKey,
    );
    net.relay(BOB_DM).seed([gift, junk]);

    // A Nip59Crypto without unwrapGiftWraps: same surface, the client unwraps per event.
    const bobSigner = new KeysSigner(bobKeys);
    const fallbackSigner = {
      getPublicKey: async () => bobSigner.getPublicKey(),
      signEvent: async (unsigned: Parameters<KeysSigner["signEvent"]>[0]) =>
        bobSigner.signEvent(unsigned),
      nip44Encrypt: async (peer: string, plaintext: string) =>
        bobSigner.nip44Encrypt(peer, plaintext),
      nip44Decrypt: async (peer: string, payload: string) => bobSigner.nip44Decrypt(peer, payload),
    };
    const bob = new Client({
      signer: fallbackSigner,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();

    const inbox = await bob.fetchPrivateMessages({ timeoutMs: 2000 });
    expect(inbox).toHaveLength(1);
    expect(inbox[0]!.rumor.content).toBe("hola");
    bobSigner.dispose();
    await bob.shutdown();
  });

  test("fetchPrivateMessages REQ kinds are 1059 only and skip seeded 21059", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new KeysSigner(aliceKeys);
    const gift = await wrap(
      alice,
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "stored",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    const { wrap: ephemeral, storedKind } = await wrapKind21059(
      alice,
      aliceKeys,
      bobKeys.publicKey,
      "not-fetched",
    );
    expect(storedKind).toBe(Kind.GiftWrap);
    expect(ephemeral.kind).toBe(Kind.GiftWrapEphemeral);
    net.relay(BOB_DM).seed([gift, ephemeral]);

    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();

    const inbox = await bob.fetchPrivateMessages({ timeoutMs: 2000 });
    expect(giftWrapReqKinds(BOB_DM, bobKeys.publicKey)).toStrictEqual([Kind.GiftWrap]);
    expect(inbox).toHaveLength(1);
    expect(inbox[0]!.wrap.kind).toBe(Kind.GiftWrap);
    expect(inbox[0]!.rumor.content).toBe("stored");
    expect(inbox.some((m) => m.wrap.kind === Kind.GiftWrapEphemeral)).toBe(false);
    expect(inbox.some((m) => m.wrap.id === ephemeral.id)).toBe(false);

    await bob.shutdown();
  });

  test("subscribePrivateMessages delivers a wrap published after subscribe", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();
    await bob.connect();

    const got: string[] = [];
    const sub = await bob.subscribePrivateMessages({
      onEvent: (msg) => {
        got.push(msg.rumor.content);
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 30));

    await alice.sendPrivateMessage(bobKeys.publicKey, "live");
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(got).toContain("live");

    sub.close();
    await alice.shutdown();
    await bob.shutdown();
  });

  test("subscribePrivateMessages REQ kinds include 1059 and 21059", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();

    const sub = await bob.subscribePrivateMessages();
    await waitFor(() => reqFilters(BOB_DM).some(hasPTagArray));
    expect(giftWrapReqKinds(BOB_DM, bobKeys.publicKey)).toStrictEqual([
      Kind.GiftWrap,
      Kind.GiftWrapEphemeral,
    ]);

    sub.close();
    await bob.shutdown();
  });

  test("subscribePrivateMessages delivers kind 21059 and does not store it", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    const junk = finalizeEvent(
      {
        kind: Kind.GiftWrapEphemeral,
        content: "not-valid-nip44",
        created_at: 11,
        tags: [["p", bobKeys.publicKey]],
      },
      Keys.generate().secretKey,
    );
    net.relay(BOB_DM).seed([junk]);

    await alice.connect();
    await bob.connect();

    const got: Array<{ content: string; kind: number; id: string }> = [];
    let eosed = false;
    const sub = await bob.subscribePrivateMessages({
      onEvent: (msg) => {
        got.push({ content: msg.rumor.content, kind: msg.wrap.kind, id: msg.wrap.id });
      },
      onEose: () => {
        eosed = true;
      },
    });
    await waitFor(() => eosed);
    expect(giftWrapReqKinds(BOB_DM, bobKeys.publicKey)).toStrictEqual([
      Kind.GiftWrap,
      Kind.GiftWrapEphemeral,
    ]);

    const sent = await alice.sendPrivateMessage(bobKeys.publicKey, "stored-1059");
    const wrap1059 = requireWrapFor(sent.wraps, bobKeys.publicKey);
    expect(wrap1059.kind).toBe(Kind.GiftWrap);

    const { wrap: wrap21059, storedKind } = await wrapKind21059(
      new KeysSigner(aliceKeys),
      aliceKeys,
      bobKeys.publicKey,
      "live-21059",
    );
    expect(storedKind).toBe(Kind.GiftWrap);
    expect(wrap21059.kind).toBe(Kind.GiftWrapEphemeral);
    await alice.publish(wrap21059);

    await waitFor(() => got.some((m) => m.content === "stored-1059"));
    expect(got.some((m) => m.id === junk.id)).toBe(false);

    await waitFor(() => got.some((m) => m.content === "live-21059"));
    expect(got.map((m) => m.content).toSorted()).toStrictEqual(["live-21059", "stored-1059"]);
    expect(got.find((m) => m.content === "live-21059")!.kind).toBe(Kind.GiftWrapEphemeral);
    const storedMsg = got.find((m) => m.content === "stored-1059");
    expect(storedMsg?.kind).toBe(Kind.GiftWrap);

    await waitFor(async () => {
      const wraps = await bob.queryLocal({ kinds: [Kind.GiftWrap] });
      return wraps.length > 0;
    });
    const stored1059 = await bob.queryLocal({ kinds: [Kind.GiftWrap] });
    expect(stored1059.some((e) => e.id === wrap1059.id)).toBe(true);
    await expect(bob.queryLocal({ kinds: [Kind.GiftWrapEphemeral] })).resolves.toStrictEqual([]);
    await expect(bob.storage.get(wrap21059.id)).resolves.toBeUndefined();
    await expect(bob.storage.get(junk.id)).resolves.toBeUndefined();

    sub.close();
    await alice.shutdown();
    await bob.shutdown();
  });

  test("subscribePrivateMessages close same turn as deliver skips persist and onEvent", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);
    const gift = await wrap(
      new KeysSigner(aliceKeys),
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "same-turn",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    const { store, persistIds } = trackingStore();
    const signer = new KeysSigner(bobKeys);
    let decrypts = 0;
    const origDecrypt = signer.nip44Decrypt.bind(signer);
    signer.nip44Decrypt = async (peer, payload) => {
      decrypts += 1;
      return origDecrypt(peer, payload);
    };
    const bob = new Client({
      signer,
      storage: store,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();
    const got: string[] = [];
    const sub = await bob.subscribePrivateMessages({
      onEvent: (msg) => {
        got.push(msg.rumor.content);
      },
    });
    await waitFor(() => reqFilters(BOB_DM).some(hasPTagArray));
    deliver(BOB_DM, gift);
    sub.close();
    await waitQuiet(() => sawProgress(got, persistIds, gift.id, decrypts));
    expect(got).toStrictEqual([]);
    expect(persistIds).not.toContain(gift.id);
    expect(decrypts).toBe(0);
    await expect(store.get(gift.id)).resolves.toBeUndefined();
    await bob.shutdown();
  });

  test("subscribePrivateMessages close during decrypt skips persist and onEvent", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);
    const gift = await wrap(
      new KeysSigner(aliceKeys),
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "during-decrypt",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    const { store, persistIds } = trackingStore();
    const signer = new KeysSigner(bobKeys);
    const origDecrypt = signer.nip44Decrypt.bind(signer);
    let decryptEntered = 0;
    let decryptFinished = 0;
    let decryptErrors = 0;
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    signer.nip44Decrypt = async (peer, payload) => {
      decryptEntered += 1;
      await firstCallGate(decryptEntered, held);
      try {
        return await origDecrypt(peer, payload);
      } catch (error) {
        decryptErrors += 1;
        throw error;
      } finally {
        decryptFinished += 1;
      }
    };
    const bob = new Client({
      signer,
      storage: store,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();
    const got: string[] = [];
    const sub = await bob.subscribePrivateMessages({
      onEvent: (msg) => {
        got.push(msg.rumor.content);
      },
    });
    await waitFor(() => reqFilters(BOB_DM).some(hasPTagArray));
    deliver(BOB_DM, gift);
    await waitFor(() => decryptEntered === 1);
    sub.close();
    release();
    await waitFor(() => decryptFinished === 2);
    expect(decryptErrors).toBe(0);
    expect(got).toStrictEqual([]);
    expect(persistIds).not.toContain(gift.id);
    await expect(store.get(gift.id)).resolves.toBeUndefined();
    await bob.shutdown();
  });

  test("subscribePrivateMessages abort during decrypt skips persist and onEvent", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);
    const gift = await wrap(
      new KeysSigner(aliceKeys),
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "abort-decrypt",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    const { store, persistIds } = trackingStore();
    const signer = new KeysSigner(bobKeys);
    const origDecrypt = signer.nip44Decrypt.bind(signer);
    let decryptEntered = 0;
    let decryptFinished = 0;
    let decryptErrors = 0;
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    signer.nip44Decrypt = async (peer, payload) => {
      decryptEntered += 1;
      await firstCallGate(decryptEntered, held);
      try {
        return await origDecrypt(peer, payload);
      } catch (error) {
        decryptErrors += 1;
        throw error;
      } finally {
        decryptFinished += 1;
      }
    };
    const bob = new Client({
      signer,
      storage: store,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();
    const got: string[] = [];
    const ac = new AbortController();
    const sub = await bob.subscribePrivateMessages({
      signal: ac.signal,
      onEvent: (msg) => {
        got.push(msg.rumor.content);
      },
    });
    await waitFor(() => reqFilters(BOB_DM).some(hasPTagArray));
    deliver(BOB_DM, gift);
    await waitFor(() => decryptEntered === 1);
    ac.abort();
    release();
    await waitFor(() => decryptFinished === 2);
    expect(decryptErrors).toBe(0);
    expect(got).toStrictEqual([]);
    expect(persistIds).not.toContain(gift.id);
    await expect(store.get(gift.id)).resolves.toBeUndefined();
    sub.close();
    await bob.shutdown();
  });

  test("subscribePrivateMessages junk wrap is not stored", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);
    const junk = finalizeEvent(
      {
        kind: Kind.GiftWrap,
        content: "not-valid-nip44",
        created_at: 11,
        tags: [["p", bobKeys.publicKey]],
      },
      Keys.generate().secretKey,
    );
    const { store, persistIds } = trackingStore();
    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      storage: store,
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();
    const got: string[] = [];
    const sub = await bob.subscribePrivateMessages({
      onEvent: (msg) => {
        got.push(msg.rumor.content);
      },
    });
    await waitFor(() => reqFilters(BOB_DM).some(hasPTagArray));
    deliver(BOB_DM, junk);
    await waitQuiet(() => sawProgress(got, persistIds, junk.id, 0));
    expect(got).toStrictEqual([]);
    expect(persistIds).not.toContain(junk.id);
    await expect(store.get(junk.id)).resolves.toBeUndefined();
    sub.close();
    await bob.shutdown();
  });

  test("subscribePrivateMessages marks a failed-unwrap wrap processed so later receipts flush", async () => {
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    const gossip = new Gossip();
    gossip.ingest(dmRelayListEventBuilder([BOB_DM]).createdAt(1).signWithKeys(bobKeys));
    let handlers: {
      onEventSeen?: ((id: string, relayUrl: string) => void) | undefined;
      onEvent?: ((event: Event, relayUrl: string) => void) | undefined;
    } = {};
    const markSeenCalls: string[] = [];
    const pool = {
      subscribe: (
        _relays: ReadonlyArray<string>,
        _filters: ReadonlyArray<Filter>,
        opts: typeof handlers,
      ) => {
        handlers = opts;
        return { close: () => {} };
      },
    } as unknown as Pool;
    const deps: DmDeps = {
      dialer: pool,
      gossip,
      hydrateGossip: async () => Promise.resolve(),
      ingest: () => {},
      markSeen: (id, relayUrl) => {
        markSeenCalls.push(`${id.slice(0, 8)}:${relayUrl}`);
      },
      assertAlive: () => {},
      requireNip59Crypto: () => new KeysSigner(bobKeys),
      publish: async () => Promise.resolve([]),
    };
    const closer = await subscribePrivateMessages(deps, {});
    const junk = finalizeEvent(
      {
        kind: Kind.GiftWrap,
        content: "not-valid-nip44",
        created_at: 11,
        tags: [["p", bobKeys.publicKey]],
      },
      ALICE_SK,
    );
    handlers.onEventSeen?.(junk.id, "wss://a.example");
    handlers.onEvent?.(junk, "wss://a.example");
    // The failed unwrap must still flush the buffered receipt: pending urls
    // for undecryptable wraps must not accumulate forever.
    await waitFor(() => markSeenCalls.length > 0);
    handlers.onEventSeen?.(junk.id, "wss://b.example");
    await waitFor(() => markSeenCalls.length >= 2);
    expect(markSeenCalls).toStrictEqual([
      `${junk.id.slice(0, 8)}:wss://a.example`,
      `${junk.id.slice(0, 8)}:wss://b.example`,
    ]);
    closer.close();
  });

  test("subscribePrivateMessages caps buffered receipts of never-processed wraps", async () => {
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    const gossip = new Gossip();
    gossip.ingest(dmRelayListEventBuilder([BOB_DM]).createdAt(1).signWithKeys(bobKeys));
    let handlers: {
      onEventSeen?: ((id: string, relayUrl: string) => void) | undefined;
      onEvent?: ((event: Event, relayUrl: string) => void) | undefined;
    } = {};
    const markSeenCalls: string[] = [];
    const pool = {
      subscribe: (
        _relays: ReadonlyArray<string>,
        _filters: ReadonlyArray<Filter>,
        opts: typeof handlers,
      ) => {
        handlers = opts;
        return { close: () => {} };
      },
    } as unknown as Pool;
    const deps: DmDeps = {
      dialer: pool,
      gossip,
      hydrateGossip: async () => Promise.resolve(),
      ingest: () => {},
      markSeen: (id, relayUrl) => {
        markSeenCalls.push(`${id.slice(0, 8)}:${relayUrl}`);
      },
      assertAlive: () => {},
      requireNip59Crypto: () => new KeysSigner(bobKeys),
      publish: async () => Promise.resolve([]),
    };
    const closer = await subscribePrivateMessages(deps, {});
    // Fabricated wraps: only the id matters to the receipt buffering — every unwrap
    // fails on the junk content either way, and signing 10k real wraps is too slow.
    const template = finalizeEvent(
      {
        kind: Kind.GiftWrap,
        content: "not-valid-nip44",
        created_at: 11,
        tags: [["p", bobKeys.publicKey]],
      },
      ALICE_SK,
    );
    const junk = (seq: number): Event => ({
      ...template,
      id: seq.toString(16).padStart(64, "0"),
    });
    // Buffer receipts for more distinct wraps than the cap; none are ever processed,
    // so the oldest buffered entry must be evicted instead of growing without bound.
    const total = RECENT_EVENT_IDS + 5;
    const wraps: Event[] = [];
    for (let i = 0; i < total; i += 1) {
      const wrap = junk(i);
      wraps.push(wrap);
      handlers.onEventSeen?.(wrap.id, "wss://a.example");
    }
    // The oldest entry was evicted: processing its wrap flushes nothing.
    handlers.onEvent?.(wraps[0]!, "wss://a.example");
    await waitFor(() => {
      // give the serial queue a chance to process; nothing should ever arrive
      return markSeenCalls.length > 0;
    }, 200).catch(() => undefined);
    expect(markSeenCalls).toStrictEqual([]);
    // A wrap still inside the window flushes its buffered receipts as before.
    const last = wraps.at(-1)!;
    handlers.onEvent?.(last, "wss://a.example");
    await waitFor(() => markSeenCalls.length > 0);
    expect(markSeenCalls).toStrictEqual([`${last.id.slice(0, 8)}:wss://a.example`]);
    closer.close();
  });

  test("setDmRelays publishes kind 10050 to outbox, not to peer DM relays", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const aliceOut = relayListEventBuilder([{ url: ALICE_OUT, marker: "write" }])
      .createdAt(1)
      .signWithKeys(aliceKeys);
    net.relay(IDX).seed([aliceOut]);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();
    await alice.hydrateGossip([aliceKeys.publicKey]);

    const results = await alice.setDmRelays([ALICE_DM]);
    expect(results.some((r) => r.status === "ok")).toBe(true);
    expect(
      net
        .relay(ALICE_OUT)
        .events()
        .some((e) => e.kind === Kind.DirectMessageRelaysList),
    ).toBe(true);
    expect(
      net
        .relay(BOB_DM)
        .events()
        .some((e) => e.kind === Kind.DirectMessageRelaysList),
    ).toBe(false);
    expect(alice.gossip.dmRelays(aliceKeys.publicKey).some((u) => u.includes("alice-dm"))).toBe(
      true,
    );

    await alice.shutdown();
  });

  test("publish(wrap) without relays never hits default relays", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();
    await alice.hydrateGossip([bobKeys.publicKey]);

    const gift = await wrap(
      new KeysSigner(aliceKeys),
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, { kind: 14, content: "x" }),
    );
    await alice.publish(gift);
    expect(
      net
        .relay(BOB_DM)
        .events()
        .some((e) => e.id === gift.id),
    ).toBe(true);
    expect(
      net
        .relay(IDX)
        .events()
        .some((e) => e.id === gift.id),
    ).toBe(false);

    alice.gossip.clear();
    const wrap2 = await wrap(
      new KeysSigner(aliceKeys),
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, { kind: 14, content: "y" }),
    );
    await expect(alice.publish(wrap2)).rejects.toThrow(Nip17Error);
    await expect(alice.publish(wrap2)).rejects.toThrow(/no kind 10050 in gossip/);
    expect(
      net
        .relay(IDX)
        .events()
        .some((e) => e.id === wrap2.id),
    ).toBe(false);

    await alice.publish(wrap2, { relays: [IDX] });
    expect(
      net
        .relay(IDX)
        .events()
        .some((e) => e.id === wrap2.id),
    ).toBe(true);

    await alice.shutdown();
  });

  test("AUTH-gated DM relay accepts wrap after automaticAuth", async () => {
    for (const url of [IDX, ALICE_OUT, ALICE_DM, BOB_DM]) {
      net.relay(url, { auth: { challenge: "c", writes: true } });
    }

    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    seedLists(net, aliceKeys, bobKeys);

    const alice = new Client({
      signer: new KeysSigner(aliceKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await alice.connect();
    await alice.hydrateGossip([aliceKeys.publicKey, bobKeys.publicKey]);
    await alice.pool.ensureRelay(ALICE_DM);
    await alice.pool.ensureRelay(BOB_DM);
    await new Promise((resolve) => setTimeout(resolve, 40));
    const sent = await alice.sendPrivateMessage(bobKeys.publicKey, "authed");
    expect(sent.wraps.every(anyResultOk)).toBe(true);

    await alice.shutdown();
  });
});

describe("issue #125", () => {
  beforeEach(() => {
    net = createFakeRelayNetwork();
  });

  afterEach(() => {
    net.close();
  });

  test("#11 sync, outbox live, and DM paths write the index and seenOn", async () => {
    const aliceKeys = Keys.fromSecretKey(ALICE_SK);
    const bobKeys = Keys.fromSecretKey(BOB_SK);
    const alice = new KeysSigner(aliceKeys);

    // (a) Client.sync down-sync records the event and its relay in the index
    const syncNote = EventBuilder.textNote("synced").createdAt(40).signWithKeys(aliceKeys);
    net.relay("wss://sync-src.example").seed([syncNote]);
    const syncClient = new Client({
      relays: ["wss://sync-src.example"],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await syncClient.connect();
    const summary = await syncClient.sync({ kinds: [1] }, { timeoutMs: 2000 });
    expect(summary.remote).toStrictEqual([syncNote.id]);
    expect(syncClient.index.get(syncNote.id)?.id).toBe(syncNote.id);
    expect(syncClient.index.seenOn(syncNote.id)).toStrictEqual([
      normalizeURL("wss://sync-src.example"),
    ]);
    await syncClient.shutdown();

    // (b) a Client.outbox live event is indexed with its relay
    const outClient = new Client({
      relays: ["wss://out.example"],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    const feed = outClient.outbox({ authors: [aliceKeys.publicKey], kinds: [Kind.TextNote] });
    feed.startLive({ since: 0 });
    await waitFor(() => clientFrames("wss://out.example").some((msg) => msg[0] === "REQ"));
    const liveNote = EventBuilder.textNote("live outbox").createdAt(50).signWithKeys(aliceKeys);
    deliver("wss://out.example", liveNote);
    await waitFor(() => outClient.index.get(liveNote.id) !== undefined);
    expect(outClient.index.seenOn(liveNote.id)).toStrictEqual([normalizeURL("wss://out.example")]);
    feed.close();
    await outClient.shutdown();

    // (c) fetchPrivateMessages records every relay that served the same wrap
    const BOB_DM2 = "wss://bob-dm2.example";
    net
      .relay(IDX)
      .seed([dmRelayListEventBuilder([BOB_DM, BOB_DM2]).createdAt(3).signWithKeys(bobKeys)]);
    const wrap1 = await wrap(
      alice,
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "one",
        tags: [["p", bobKeys.publicKey]],
        created_at: 10,
      }),
    );
    net.relay(BOB_DM).seed([wrap1]);
    net.relay(BOB_DM2).seed([wrap1]);
    const bob = new Client({
      signer: new KeysSigner(bobKeys),
      relays: [IDX],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });
    await bob.connect();
    const inbox = await bob.fetchPrivateMessages({ timeoutMs: 2000 });
    expect(inbox).toHaveLength(1);
    expect(bob.index.get(wrap1.id)?.id).toBe(wrap1.id);
    const wantUrls = [normalizeURL(BOB_DM), normalizeURL(BOB_DM2)].toSorted();
    expect([...bob.index.seenOn(wrap1.id)].toSorted()).toStrictEqual(wantUrls);

    // (d) subscribePrivateMessages records every relay that delivered the same wrap
    const wrap2 = await wrap(
      alice,
      bobKeys.publicKey,
      createRumor(aliceKeys.publicKey, {
        kind: Kind.PrivateDirectMessage,
        content: "two",
        tags: [["p", bobKeys.publicKey]],
        created_at: 11,
      }),
    );
    net.relay(BOB_DM).seed([wrap2]);
    net.relay(BOB_DM2).seed([wrap2]);
    const got: string[] = [];
    const sub = await bob.subscribePrivateMessages({
      onEvent: (msg) => got.push(msg.rumor.content),
    });
    await waitFor(() => bob.index.get(wrap2.id) !== undefined);
    await waitQuiet(() => bob.index.seenOn(wrap2.id).length === 2, 100);
    expect(got).toContain("two");
    expect([...bob.index.seenOn(wrap2.id)].toSorted()).toStrictEqual(wantUrls);
    sub.close();
    await bob.shutdown();
  });
});

describe("giftWrapRelays", () => {
  test("ignores empty p-tag values", () => {
    const gossip = new Gossip();
    const bob = Keys.fromSecretKey(BOB_SK);
    gossip.ingest(dmRelayListEventBuilder([BOB_DM]).createdAt(3).signWithKeys(bob));
    const wrapped = finalizeEvent(
      {
        kind: Kind.GiftWrap,
        tags: [
          ["p", ""],
          ["p", bob.publicKey],
        ],
        content: "",
        created_at: 1,
      },
      ALICE_SK,
    );
    expect(giftWrapRelays(gossip, wrapped)).toStrictEqual([normalizeURL(BOB_DM)]);

    const noRecipient = finalizeEvent(
      { kind: Kind.GiftWrap, tags: [["p", ""]], content: "", created_at: 1 },
      ALICE_SK,
    );
    expect(() => giftWrapRelays(gossip, noRecipient)).toThrow(Nip17Error);
    expect(() => giftWrapRelays(gossip, noRecipient)).toThrow(/no p-tag recipient/);
  });
});
