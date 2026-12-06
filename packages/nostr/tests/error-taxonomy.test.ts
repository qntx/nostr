import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";

import {
  Client,
  ClientError,
  CryptoError,
  EventBuilder,
  Gossip,
  Keys,
  KeysSigner,
  IndexedDbEventStore,
  MemoryEventStore,
  Nip19Error,
  NoSignerError,
  NostrError,
  OutboxError,
  OutboxFeed,
  Pool,
  Relay,
  ReactiveEventStore,
  RelayClosedError,
  RelayPublishError,
  StorageError,
  createLoaders,
  npubEncode,
  nsecEncode,
} from "../src/index.ts";
import { DataLoader, LoaderError } from "../src/loaders/dataloader.ts";
import { subscriptionToAsyncIterable } from "../src/relay/subscription.ts";
import {
  MockWebSocket,
  MockWebSocketCtor,
  stubGlobalWebSocket,
  unstubGlobalWebSocket,
} from "./helpers/mock-ws.ts";

const SK = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";

async function captureError(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (error) {
    return error;
  }
  throw new Error("expected reject");
}

function syncThrow(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error("expected throw");
}

async function waitUntil(pred: () => boolean, timeoutMs = 500): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (pred()) {
      return;
    }
    // oxlint-disable-next-line eslint/no-await-in-loop -- polling must wait between iterations
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error("timeout waiting for condition");
}

describe("event loader nsec/npub", () => {
  test("nsec ref throws Nip19Error from parseRef default", () => {
    const keys = Keys.fromSecretKey(SK);
    const nsec = nsecEncode(keys.secretKey.bytes);
    expect(nsec.startsWith("nsec1")).toBe(true);
    const loaders = createLoaders({
      dialer: new Pool(),
      relays: [],
      index: new ReactiveEventStore(),
    });
    const err = syncThrow(() => {
      void loaders.event(nsec);
    });
    expect(err).toBeInstanceOf(Nip19Error);
    expect((err as Nip19Error).message).toBe("cannot load event from nsec");
  });

  test("npub ref throws Nip19Error from parseRef default", () => {
    const keys = Keys.fromSecretKey(SK);
    const npub = npubEncode(keys.publicKey);
    expect(npub.startsWith("npub1")).toBe(true);
    const loaders = createLoaders({
      dialer: new Pool(),
      relays: [],
      index: new ReactiveEventStore(),
    });
    const err = syncThrow(() => {
      void loaders.event(npub);
    });
    expect(err).toBeInstanceOf(Nip19Error);
    expect((err as Nip19Error).message).toBe("cannot load event from npub");
  });
});

describe("OutboxFeed closed", () => {
  test("start after close throws OutboxError via sync assertOpen", async () => {
    const keys = Keys.fromSecretKey(SK);
    const feed = new OutboxFeed({
      dialer: new Pool({ websocketImplementation: MockWebSocketCtor }),
      gossip: new Gossip(),
      storage: new MemoryEventStore(),
      discoveryRelays: ["wss://discovery.example"],
      authors: [keys.publicKey],
    });
    feed.close();
    const err = await captureError(feed.start());
    expect(err).toBeInstanceOf(OutboxError);
    expect((err as OutboxError).message).toBe("OutboxFeed is closed");
    expect(MockWebSocket.instances).toHaveLength(0);
  });
});

describe("DataLoader batch length", () => {
  test("values.length !== keys.length rejects LoaderError", async () => {
    let batchLen = 0;
    const loader = new DataLoader<string, string>(async (keys) => {
      batchLen = keys.length;
      return Promise.resolve([]);
    });
    const a = loader.load("a");
    const b = loader.load("b");
    const errA = await captureError(a);
    const errB = await captureError(b);
    expect(batchLen).toBe(2);
    expect(errA).toBeInstanceOf(LoaderError);
    expect(errB).toBe(errA);
    expect((errA as LoaderError).message).toBe(
      "DataLoader batch function must return array of length 2, got 0",
    );
  });

  test("a stale in-flight promise cannot evict a fresh same-key entry", async () => {
    const gates: Array<() => void> = [];
    const loader = new DataLoader<string, string>(
      async (keys) =>
        new Promise<ReadonlyArray<string>>((resolve) => {
          gates.push(() => resolve(keys.map((k) => `v:${k}`)));
        }),
      { cache: false },
    );
    const p1 = loader.load("k");
    await Promise.resolve(); // first batch dispatched, gated in-flight
    loader.clear("k");
    const p2 = loader.load("k");
    await Promise.resolve(); // second batch dispatched, gated in-flight
    gates[0]!(); // p1's batch resolves; its finally must not drop p2's entry
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    const p3 = loader.load("k");
    await Promise.resolve(); // let any third batch dispatch
    // The stale settle deleted p2's inflight entry before the fix: p3 then
    // fetched again instead of coalescing onto p2.
    expect(gates).toHaveLength(2);
    gates[1]!();
    gates[2]?.();
    await expect(p2).resolves.toBe("v:k");
    await expect(p3).resolves.toBe("v:k");
    await expect(p1).resolves.toBe("v:k");
  });
});

function restoreGlobal(name: string, value: unknown): void {
  if (value === undefined) {
    Reflect.deleteProperty(globalThis, name);
  } else {
    Reflect.set(globalThis, name, value);
  }
}

describe("subscriptionToAsyncIterable close reasons", () => {
  function started(opts?: { signal?: AbortSignal }): {
    stream: AsyncIterable<unknown> & { close: (reason?: string) => void };
    onClose: (reason: string) => void;
    next: () => Promise<IteratorResult<unknown>>;
  } {
    let handlersRef: {
      onClose?: ((reason: string) => void) | undefined;
    } = {};
    const stream = subscriptionToAsyncIterable((handlers) => {
      handlersRef = handlers;
      return {
        close: (reason) => {
          handlers.onClose?.(reason ?? "closed by client");
        },
      };
    }, opts);
    if (!handlersRef.onClose) {
      throw new Error("start omitted onClose");
    }
    const iterator = stream[Symbol.asyncIterator]();
    return {
      stream,
      onClose: (reason: string) => handlersRef.onClose?.(reason),
      next: async () => iterator.next(),
    };
  }

  test("onClose relay gone throws RelayClosedError from next", async () => {
    const { onClose, next } = started();
    const pending = next();
    onClose("relay gone");
    const err = await captureError(pending);
    expect(err).toBeInstanceOf(RelayClosedError);
    expect((err as RelayClosedError).message).toBe("relay gone");
  });

  test("any remote close reason throws, even one that looks local", async () => {
    const { onClose, next } = started();
    const pending = next();
    onClose("closed by client");
    const err = await captureError(pending);
    expect(err).toBeInstanceOf(RelayClosedError);
  });

  test("local stream.close() completes without throw", async () => {
    const { stream, next } = started();
    const pending = next();
    stream.close("closed by client");
    await expect(pending).resolves.toStrictEqual({ value: undefined, done: true });
  });

  test("signal abort completes without throw", async () => {
    const ctrl = new AbortController();
    const { next } = started({ signal: ctrl.signal });
    const pending = next();
    ctrl.abort(new Error("stop"));
    await expect(pending).resolves.toStrictEqual({ value: undefined, done: true });
  });

  test("RelayClosedError options carry cause and params", () => {
    const cause = new Error("root");
    const err = new RelayClosedError("x", "wss://r", { cause, params: "1" });
    expect(err.cause).toBe(cause);
    expect(err.params).toBe("1");
  });
});

describe("Pool.publishAny rejected OK", () => {
  beforeEach(() => {
    MockWebSocket.reset();
    stubGlobalWebSocket();
  });

  afterEach(() => {
    MockWebSocket.reset();
    unstubGlobalWebSocket();
  });

  test("rejected OK inner throw is RelayPublishError", async () => {
    const pool = new Pool({
      websocketImplementation: MockWebSocketCtor,
      enableReconnect: false,
    });
    const keys = Keys.fromSecretKey(SK);
    const note = EventBuilder.textNote("rej").createdAt(1).signWithKeys(keys);
    const pending = pool.publishAny(["wss://rej.example"], note);
    await waitUntil(() =>
      MockWebSocket.instances.some((ws) =>
        ws.sent.some((raw) => (JSON.parse(raw) as unknown[])[0] === "EVENT"),
      ),
    );
    expect(MockWebSocket.instances.length).toBeGreaterThan(0);
    MockWebSocket.last().receive(JSON.stringify(["OK", note.id, false, "blocked: spam"]));
    const err = await captureError(pending);
    expect(err).toBeInstanceOf(AggregateError);
    const [inner] = (err as AggregateError).errors;
    expect(inner).toBeInstanceOf(RelayPublishError);
    expect((inner as RelayPublishError).message).toContain("blocked: spam");
    pool.close();
  });
});

describe("IndexedDbEventStore missing IndexedDB", () => {
  test("open throws StorageError not CryptoError", async () => {
    const g = globalThis as { indexedDB?: unknown };
    const prev = g.indexedDB;
    delete g.indexedDB;
    try {
      expect(IndexedDbEventStore.isAvailable()).toBe(false);
      const err = await captureError(new IndexedDbEventStore({ dbName: "taxonomy-no-idb" }).open());
      expect(err).toBeInstanceOf(StorageError);
      expect(err).not.toBeInstanceOf(CryptoError);
      expect(err).toBeInstanceOf(NostrError);
      expect((err as StorageError).message).toBe("IndexedDB is not available in this environment");
    } finally {
      restoreGlobal("indexedDB", prev);
    }
  });
});

describe("ClientError", () => {
  const unsigned = {
    kind: 1,
    content: "x",
    created_at: 1,
    tags: [] as const,
    pubkey: "0".repeat(64),
  };

  function pinClientError(err: unknown, message: string): void {
    expect(err).toBeInstanceOf(ClientError);
    expect(err).not.toBeInstanceOf(CryptoError);
    expect(err).toBeInstanceOf(NostrError);
    expect((err as ClientError).name).toBe("ClientError");
    expect((err as ClientError).message).toBe(message);
  }

  // oxlint-disable-next-line jest/expect-expect -- assertions live in the pinClientError helper
  test("getPublicKey/signEvent/signEventBuilder/signTemplate without signer", async () => {
    const client = new Client();
    pinClientError(await captureError(client.getPublicKey()), "no signer configured");
    pinClientError(await captureError(client.signEvent(unsigned)), "no signer configured");
    pinClientError(
      await captureError(client.signEventBuilder(EventBuilder.textNote("x"))),
      "no signer configured",
    );
    pinClientError(
      await captureError(client.signTemplate({ kind: 1, content: "x", created_at: 1, tags: [] })),
      "no signer configured",
    );
  });

  // oxlint-disable-next-line jest/expect-expect -- assertions live in the pinClientError helper
  test("requireNip59Crypto methods without signer", async () => {
    const client = new Client({ relays: ["wss://a.example"] });
    pinClientError(
      await captureError(client.sendPrivateMessage("0".repeat(64), "hi")),
      "no signer configured",
    );
    pinClientError(await captureError(client.fetchPrivateMessages()), "no signer configured");
    pinClientError(await captureError(client.subscribePrivateMessages()), "no signer configured");
  });

  // oxlint-disable-next-line jest/expect-expect -- assertions live in the pinClientError helper
  test("assertAlive after shutdown", async () => {
    const client = new Client({ relays: ["wss://a.example"] });
    await client.shutdown();
    pinClientError(await captureError(client.connect()), "client is shut down");
    pinClientError(
      syncThrow(() => client.subscribe({ kinds: [1] })),
      "client is shut down",
    );
  });

  // oxlint-disable-next-line jest/expect-expect -- assertions live in the pinClientError helper
  test("defaultRelays with no relays configured", () => {
    const client = new Client();
    pinClientError(
      syncThrow(() => client.subscribe({ kinds: [1] })),
      "no relays configured",
    );
  });

  test("throwIfAborted rejects with a non-Error signal.reason", async () => {
    const client = new Client({
      signer: new KeysSigner(SK),
      storage: new MemoryEventStore(),
    });
    const ac = new AbortController();
    ac.abort("stop");
    const err = await captureError(
      client.syncToRelay("wss://a.example", { kinds: [1] }, { signal: ac.signal }),
    );
    expect(err).toBe("stop");
  });

  test("throwIfAborted with Error reason rethrows that Error", async () => {
    const client = new Client({
      signer: new KeysSigner(SK),
      storage: new MemoryEventStore(),
    });
    const ac = new AbortController();
    const reason = new Error("custom-abort");
    ac.abort(reason);
    const err = await captureError(
      client.syncToRelay("wss://a.example", { kinds: [1] }, { signal: ac.signal }),
    );
    expect(err).toBe(reason);
    expect(err).not.toBeInstanceOf(ClientError);
    expect(err).not.toBeInstanceOf(CryptoError);
  });
});

describe("NoSignerError", () => {
  test("is a NostrError and the relay ignores the challenge", async () => {
    MockWebSocket.reset();
    try {
      const relay = await Relay.connect("wss://nosign.example", {
        websocketImplementation: MockWebSocketCtor,
      });
      const ws = MockWebSocket.last();
      ws.receive(JSON.stringify(["AUTH", "chal"]));
      const result = await relay.auth(async () =>
        Promise.reject(new NoSignerError("no signer configured for AUTH")),
      );
      expect(result.ok).toBe(false);
      expect(result.message).toContain("no signer");
      expect(new NoSignerError("x")).toBeInstanceOf(NostrError);
      expect(ws.sent.filter((s) => (JSON.parse(s) as unknown[])[0] === "AUTH")).toHaveLength(0);
      expect(relay.connected).toBe(true);
      relay.close();
    } finally {
      MockWebSocket.reset();
    }
  });
});

describe("RelayError credentials scrubbing (item-12)", () => {
  test("a relay URL with userinfo never leaks credentials into the message", async () => {
    const { RelayConnectionError } = await import("../src/relay/error.ts");
    const error = new RelayConnectionError("connection failed", "wss://alice:s3cret@relay.example");
    expect(error.message).toContain("relay.example");
    expect(error.message).not.toContain("alice");
    expect(error.message).not.toContain("s3cret");
    expect(String(error)).not.toContain("alice");
    expect(String(error)).not.toContain("s3cret");
    // the url property keeps the verbatim configured URL for programmatic use
    expect(error.url).toBe("wss://alice:s3cret@relay.example");
  });

  test("an unparseable URL is omitted from the message entirely", async () => {
    const { RelayConnectionError } = await import("../src/relay/error.ts");
    const error = new RelayConnectionError("connection failed", "not a url %%%");
    expect(error.message).toBe("connection failed");
    expect(error.url).toBe("not a url %%%");
  });

  test("a clean URL still appears in the message", async () => {
    const { RelayConnectionError } = await import("../src/relay/error.ts");
    const error = new RelayConnectionError("connection failed", "wss://relay.example");
    expect(error.message).toContain("wss://relay.example/");
  });
});
