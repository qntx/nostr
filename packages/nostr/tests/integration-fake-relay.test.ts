import { afterEach, beforeEach, describe, expect, test, vi } from "vite-plus/test";

import {
  Client,
  EventBuilder,
  Kind,
  Keys,
  KeysSigner,
  MemoryEventStore,
  relayListEventBuilder,
  Pool,
} from "../src/index.ts";
import { createFakeRelayNetwork } from "../src/testing/index.ts";
import type { FakeRelayNetwork } from "../src/testing/index.ts";
import { turn } from "./helpers/wait.ts";

// Fake timers are per-test; never leak them into the next test.
afterEach(() => {
  vi.useRealTimers();
});

const SK = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";
const SK_B = "0000000000000000000000000000000000000000000000000000000000000001";

describe("integration via createFakeRelayNetwork", () => {
  let net: FakeRelayNetwork;

  beforeEach(() => {
    net = createFakeRelayNetwork();
  });

  afterEach(() => {
    net.close();
  });

  test("Client publish + fetch + local storage observe", async () => {
    vi.useFakeTimers();
    const keys = Keys.fromSecretKey(SK);
    const store = new MemoryEventStore();
    const client = new Client({
      signer: new KeysSigner(keys),
      storage: store,
      relays: ["wss://a.example", "wss://b.example"],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });

    await client.connect();

    const results = await client.publish(EventBuilder.textNote("bus hello").createdAt(42));
    expect(results.every((r) => r.status === "ok")).toBe(true);

    await turn();
    const local = await client.queryLocal({ kinds: [Kind.TextNote] });
    expect(local).toHaveLength(1);
    expect(local[0]!.content).toBe("bus hello");

    const fetched = await client.fetchEvents(
      { kinds: [1], authors: [keys.publicKey], limit: 10 },
      { timeoutMs: 2000 },
    );
    expect(fetched.some((e) => e.content === "bus hello")).toBe(true);

    await client.shutdown();
  });

  test("Pool publishAny + multi-relay fetch dedupe", async () => {
    vi.useFakeTimers();
    const keys = Keys.fromSecretKey(SK);
    const note = EventBuilder.textNote("shared").createdAt(1).signWithKeys(keys);
    net.relay("wss://a.example").seed([note]);
    net.relay("wss://b.example").seed([note]);

    const pool = new Pool({
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });

    const events = await pool.fetch(["wss://a.example", "wss://b.example"], [{ kinds: [1] }], {
      timeoutMs: 2000,
    });
    expect(events).toHaveLength(1);
    expect(events[0]!.id).toBe(note.id);

    const other = EventBuilder.textNote("fan").createdAt(2).signWithKeys(keys);
    const pub = await pool.publish(["wss://a.example", "wss://b.example"], other);
    expect(pub.every((r) => r.status === "ok")).toBe(true);
    expect(
      net
        .relay("wss://a.example")
        .events()
        .some((e) => e.id === other.id),
    ).toBe(true);
    expect(
      net
        .relay("wss://b.example")
        .events()
        .some((e) => e.id === other.id),
    ).toBe(true);

    pool.close();
  });

  test("Pool automaticallyAuth answers AUTH challenge", async () => {
    net.relay("wss://auth.example", {
      auth: { challenge: "chal-xyz", writes: true },
    });

    const keys = Keys.fromSecretKey(SK);
    let authCalls = 0;
    const pool = new Pool({
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
      automaticallyAuth: () => {
        authCalls += 1;
        return async (template) => {
          await Promise.resolve();
          return EventBuilder.textNote("")
            .kind(template.kind)
            .tags(template.tags)
            .content(template.content)
            .createdAt(template.created_at)
            .signWithKeys(keys);
        };
      },
    });

    const note = EventBuilder.textNote("authed").createdAt(3).signWithKeys(keys);
    // ensureRelay triggers connect → AUTH challenge → auto auth
    await pool.ensureRelay("wss://auth.example");
    expect(authCalls).toBe(1);
    await turn();

    const results = await pool.publish(["wss://auth.example"], note);
    expect(results[0]?.status).toBe("ok");
    expect(
      net
        .relay("wss://auth.example")
        .events()
        .some((e) => e.id === note.id),
    ).toBe(true);
    expect(authCalls).toBe(1);

    pool.close();
  });

  test("OutboxFeed.sync against seeded outbox relay", async () => {
    const a = Keys.fromSecretKey(SK);
    const b = Keys.fromSecretKey(SK_B);
    const note = EventBuilder.textNote("from outbox").createdAt(99).signWithKeys(a);
    const list = relayListEventBuilder([{ url: "wss://out.example", marker: "write" }])
      .createdAt(1)
      .signWithKeys(a);

    net.relay("wss://out.example").seed([note]);

    const store = new MemoryEventStore();
    const client = new Client({
      storage: store,
      relays: ["wss://discovery.example"],
      websocketImplementation: net.websocketImplementation,
      enableReconnect: false,
    });

    client.gossip.ingest(list);
    await client.connect();

    const feed = client.outbox({ authors: [a.publicKey], kinds: [Kind.TextNote] });
    const events = await feed.sync({ skipHydrate: true, limit: 20 });
    expect(events.some((e) => e.id === note.id)).toBe(true);
    await expect(store.get(note.id)).resolves.toBeDefined();

    // B has no routes — discovery path still works without throwing
    const feedB = client.outbox({ authors: [b.publicKey], kinds: [Kind.TextNote] });
    await feedB.sync({ skipHydrate: true, limit: 5 });

    feed.close();
    feedB.close();
    await client.shutdown();
  });
});
