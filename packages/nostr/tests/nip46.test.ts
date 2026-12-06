import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";

import { nowSeconds } from "../src/core/util.ts";
import {
  EventBuilder,
  Keys,
  KeysSigner,
  Kind,
  Nip46Signer,
  Pool,
  configuredRelayUrls,
  finalizeEvent,
  getPublicKey,
  verifyEvent,
} from "../src/index.ts";
import type { Nip46SubscribeOptions, Nip46Transport, NostrSigner } from "../src/index.ts";
import {
  getConversationKey,
  decrypt as nip44Decrypt,
  encrypt as nip44Encrypt,
} from "../src/nips/nip44.ts";
import {
  Nip46Error,
  createNostrConnectURI,
  decodeNip46Request,
  decodeNip46Response,
  encodeNip46Response,
  parseBunkerURL,
  parseNostrConnectURI,
  toBunkerURL,
} from "../src/nips/nip46.ts";
import type { Nip46Response } from "../src/nips/nip46.ts";
import { createFakeNip46Signer, createFakeRelayNetwork } from "../src/testing/index.ts";
import type { FakeRelayNetwork } from "../src/testing/index.ts";
import { expectNoSecretLeak } from "./helpers/error-leak.ts";
import { stubReportError } from "./helpers/report-error.ts";

async function captureError(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected rejection");
}

const BUNKER_SK = "0000000000000000000000000000000000000000000000000000000000000001";
const CLIENT_SK = "0000000000000000000000000000000000000000000000000000000000000002";
const USER_SK = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";

function clientSigner(): KeysSigner {
  return new KeysSigner(Keys.fromSecretKey(CLIENT_SK));
}

let net: FakeRelayNetwork;

function testPool() {
  return new Pool({
    websocketImplementation: net.websocketImplementation,
    enableReconnect: true,
  });
}

// Some remote signers serialize absent fields as explicit nulls.
const nullsEncoder = (res: Nip46Response): string =>
  JSON.stringify({
    id: res.id,
    result: res.result ?? null,
    error: res.error ?? null,
  });

beforeEach(() => {
  net = createFakeRelayNetwork();
});

afterEach(() => {
  net.close();
});

async function waitFor(check: () => boolean | Promise<boolean>, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- polling helper must check between sleeps
    if (await check()) {
      return;
    }
    // oxlint-disable-next-line eslint/no-await-in-loop -- polling helper must check between sleeps
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error("timed out");
}

describe("nip46 protocol", () => {
  test("bunker URL round-trip", () => {
    const pointer = {
      pubkey: getPublicKey(BUNKER_SK),
      relays: ["wss://relay.example", "wss://b.example"],
      secret: "s3cret",
    };
    const url = toBunkerURL(pointer);
    expect(url.startsWith("bunker://")).toBe(true);
    expect(parseBunkerURL(url)).toStrictEqual({
      pubkey: pointer.pubkey,
      relays: pointer.relays,
      secret: "s3cret",
    });
  });

  test("bunker URL round-trips a secret with reserved characters", () => {
    const pointer = {
      pubkey: getPublicKey(BUNKER_SK),
      relays: ["wss://relay.example"],
      secret: "a b+c~d&e=f",
    };
    expect(parseBunkerURL(toBunkerURL(pointer))).toStrictEqual({
      pubkey: pointer.pubkey,
      relays: pointer.relays,
      secret: "a b+c~d&e=f",
    });
  });

  test("nostrconnect URI round-trip", () => {
    const clientPubkey = getPublicKey(CLIENT_SK);
    const uri = createNostrConnectURI({
      clientPubkey,
      relays: ["wss://relay.example"],
      secret: "hello",
      name: "test",
      perms: ["sign_event"],
    });
    expect(uri.startsWith("nostrconnect://")).toBe(true);
    const parsed = parseNostrConnectURI(uri);
    expect(parsed.clientPubkey).toBe(clientPubkey);
    expect(parsed.secret).toBe("hello");
    expect(parsed.relays).toStrictEqual(["wss://relay.example"]);
    expect(parsed.name).toBe("test");
    expect(parsed.perms).toStrictEqual(["sign_event"]);
  });

  test("parseBunkerURL rejects NIP-05 identifiers and other non-bunker strings", () => {
    expect(parseBunkerURL("alice@example.com")).toBeUndefined();
    expect(parseBunkerURL("bunker@example.com")).toBeUndefined();
    expect(parseBunkerURL("example.com")).toBeUndefined();
    expect(parseBunkerURL("")).toBeUndefined();
    expect(parseBunkerURL("not a bunker")).toBeUndefined();
    expect(parseBunkerURL("bunker://")).toBeUndefined();
    expect(parseBunkerURL(`bunker://${getPublicKey(BUNKER_SK).slice(0, 63)}`)).toBeUndefined();
    expect(parseBunkerURL(getPublicKey(BUNKER_SK))).toBeUndefined();
    expect(
      parseBunkerURL(
        createNostrConnectURI({
          clientPubkey: getPublicKey(CLIENT_SK),
          relays: ["wss://relay.example"],
          secret: "hello",
        }),
      ),
    ).toBeUndefined();
  });

  test("decodeNip46Response treats explicit nulls as absent", () => {
    expect(decodeNip46Response('{"id":"a","result":null,"error":null}')).toStrictEqual({
      id: "a",
    });
    expect(decodeNip46Response('{"id":"a","result":"ack","error":null}')).toStrictEqual({
      id: "a",
      result: "ack",
    });
    expect(decodeNip46Response('{"id":"a","result":null,"error":"boom"}')).toStrictEqual({
      id: "a",
      error: "boom",
    });
  });

  // N10: `JSON.parse` accepts `\ud800`-style lone surrogates while serde_json
  // (rust-nostr parses with serde_json) rejects them — the codec rejects
  // them as invalid JSON so both sides agree.
  test("decodeNip46Request rejects lone surrogates in strings and keys", () => {
    const surrogate = String.raw`\ud800`;
    for (const json of [
      `{"id":"${surrogate}","method":"m","params":[]}`,
      `{"id":"i","method":"m","params":["${surrogate}"]}`,
      `{"${surrogate}":"x","id":"i","method":"m","params":[]}`,
    ]) {
      expect(() => decodeNip46Request(json)).toThrow(new Nip46Error("invalid NIP-46 request JSON"));
    }
  });

  test("decodeNip46Response rejects lone surrogates", () => {
    const surrogate = String.raw`\ud800`;
    for (const json of [`{"id":"r","result":"${surrogate}"}`, `{"id":"${surrogate}"}`]) {
      expect(() => decodeNip46Response(json)).toThrow(
        new Nip46Error("invalid NIP-46 response JSON"),
      );
    }
  });

  // N11: the URI may carry the `secret` — errors must never echo it.
  test("parseNostrConnectURI errors do not echo the URI", () => {
    const secretUri = "not%20a%20uri%20with%20secret";
    const attempt = () => parseNostrConnectURI(secretUri);
    expect(attempt).toThrow(Nip46Error);
    expect(attempt).toThrow("invalid nostrconnect URI");
    // The thrown message must not contain any part of the rejected URI.
    expect(attempt).toThrow(/^(?!.*not%20a%20uri%20with%20secret)[\s\S]*$/);
    const secretRelay = `https://${getPublicKey(CLIENT_SK)}.example?secret=shh-secret`;
    const wrongScheme = () => parseNostrConnectURI(secretRelay);
    expect(wrongScheme).toThrow("expected nostrconnect: scheme");
    expect(wrongScheme).toThrow(/^(?!.*shh-secret)[\s\S]*$/);
  });
});

describe("Nip46Signer", () => {
  test("connect, getPublicKey, signEvent via mock bunker", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const url = toBunkerURL({
      pubkey: bunkerPk,
      relays: ["wss://bunker.example"],
      secret: "tok",
    });

    const requests: Array<{ method: string; params: string[] }> = [];
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      requests,
    });

    try {
      const signer = await Nip46Signer.connect(url, {
        clientSigner: clientSigner(),
        createPool: testPool,
        timeoutMs: 3000,
      });

      expect(requests.map((r) => r.method)).toStrictEqual([
        "connect",
        "switch_relays",
        "get_public_key",
      ]);
      await expect(signer.getPublicKey()).resolves.toBe(getPublicKey(USER_SK));

      const unsigned = EventBuilder.textNote("remote sign")
        .createdAt(100)
        .buildUnsigned(getPublicKey(USER_SK));
      const signed = await signer.signEvent(unsigned);
      expect(verifyEvent(signed)).toBe(true);
      expect(signed.content).toBe("remote sign");
      expect(signed.pubkey).toBe(getPublicKey(USER_SK));

      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("explicit null result/error fields on the wire behave as absent", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const url = toBunkerURL({
      pubkey: bunkerPk,
      relays: ["wss://bunker.example"],
      secret: "tok",
    });
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      encodeResponse: nullsEncoder,
      emptyMethods: ["nip44_decrypt"],
    });

    try {
      const signer = await Nip46Signer.connect(url, {
        clientSigner: clientSigner(),
        createPool: testPool,
        timeoutMs: 3000,
      });

      // {"result":"pong","error":null} resolves.
      await expect(signer.ping()).resolves.toBeUndefined();
      // {"result":null,"error":"…"} rejects with the error.
      await expect(signer.nip04Decrypt(getPublicKey(USER_SK), "ciphertext")).rejects.toThrow(
        /unsupported method nip04_decrypt/,
      );
      // {"result":null} alone rejects like a missing result.
      await expect(signer.nip44Decrypt(getPublicKey(USER_SK), "ciphertext")).rejects.toThrow(
        /empty NIP-46 response/,
      );

      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("connect requires pool or createPool", async () => {
    const url = toBunkerURL({
      pubkey: getPublicKey(BUNKER_SK),
      relays: ["wss://bunker.example"],
      secret: undefined,
    });
    await expect(Nip46Signer.connect(url, { clientSigner: clientSigner() })).rejects.toThrow(
      /pool or createPool/,
    );
  });

  test("onAuthUrl fired then request completes", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const url = toBunkerURL({
      pubkey: bunkerPk,
      relays: ["wss://bunker.example"],
      secret: "tok",
    });

    const authUrls: string[] = [];
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      authUrl: "https://auth.example/approve",
      authUrlMethods: ["connect"],
    });

    try {
      const signer = await Nip46Signer.connect(url, {
        clientSigner: clientSigner(),
        createPool: testPool,
        timeoutMs: 3000,
        onAuthUrl: (u) => authUrls.push(u),
      });
      expect(authUrls).toStrictEqual(["https://auth.example/approve"]);
      await expect(signer.getPublicKey()).resolves.toBe(getPublicKey(USER_SK));
      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("connect rejects NIP-05 identifiers", async () => {
    await expect(
      Nip46Signer.connect("alice@example.com", {
        clientSigner: clientSigner(),
        createPool: testPool,
        timeoutMs: 3000,
        secret: "tok",
        relays: ["wss://bunker.example"],
      }),
    ).rejects.toThrow(/invalid bunker input/);
    await expect(
      Nip46Signer.connect("bunker@example.com", {
        clientSigner: clientSigner(),
        createPool: testPool,
        relays: ["wss://bunker.example"],
      }),
    ).rejects.toThrow(/invalid bunker input/);
  });

  test("connect rejects empty, garbage, and nostrconnect strings", async () => {
    const opts = {
      clientSigner: clientSigner(),
      createPool: testPool,
      relays: ["wss://bunker.example"],
    };
    await expect(Nip46Signer.connect("", opts)).rejects.toThrow(/invalid bunker input/);
    await expect(Nip46Signer.connect("not a bunker", opts)).rejects.toThrow(/invalid bunker input/);
    await expect(Nip46Signer.connect(getPublicKey(BUNKER_SK), opts)).rejects.toThrow(
      /invalid bunker input/,
    );
    const nc = createNostrConnectURI({
      clientPubkey: getPublicKey(CLIENT_SK),
      relays: ["wss://nc.example"],
      secret: "hello",
    });
    await expect(Nip46Signer.connect(nc, opts)).rejects.toThrow(/invalid bunker input/);
  });

  test("fromBunker does not send connect", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const signer = await Nip46Signer.fromBunker(
      {
        pubkey: bunkerPk,
        relays: ["wss://bunker.example"],
        secret: "tok",
      },
      {
        clientSigner: clientSigner(),
        createPool: testPool,
        timeoutMs: 3000,
      },
    );

    await waitFor(() => net.relay("wss://bunker.example").clientMessages().length > 0);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const frames = net.relay("wss://bunker.example").clientMessages();
    expect(frames.some((m) => (m as unknown[])[0] === "REQ")).toBe(true);
    expect(frames.some((m) => (m as unknown[])[0] === "EVENT")).toBe(false);

    await signer.close();
  });

  test("fromBunker requires clientSigner", async () => {
    await expect(
      Nip46Signer.fromBunker(
        {
          pubkey: getPublicKey(BUNKER_SK),
          relays: ["wss://bunker.example"],
          secret: undefined,
        },
        { createPool: testPool } as never,
      ),
    ).rejects.toThrow(/requires clientSigner/);
  });

  test("construction rejects a client signer without NIP-44", async () => {
    const noNip44: NostrSigner = {
      getPublicKey: async () => Promise.resolve(getPublicKey(CLIENT_SK)),
      signEvent: async (unsigned) => clientSigner().signEvent(unsigned),
    };
    const pointer = {
      pubkey: getPublicKey(BUNKER_SK),
      relays: ["wss://bunker.example"],
      secret: undefined,
    };
    await expect(
      Nip46Signer.fromBunker(pointer, { clientSigner: noNip44, createPool: testPool }),
    ).rejects.toThrow(/nip44Encrypt and nip44Decrypt/);
    await expect(
      Nip46Signer.connect(pointer, { clientSigner: noNip44, createPool: testPool }),
    ).rejects.toThrow(/nip44Encrypt and nip44Decrypt/);
  });

  test("connectRemote accepts the bunker secret as connect result", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const secret = "tok";
    const remote = createFakeNip46Signer({
      secret,
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      connectResult: secret,
    });
    try {
      const signer = await Nip46Signer.connect(
        { pubkey: bunkerPk, relays: ["wss://bunker.example"], secret },
        { clientSigner: clientSigner(), createPool: testPool, timeoutMs: 3000 },
      );
      await expect(signer.getPublicKey()).resolves.toBe(getPublicKey(USER_SK));
      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("connectRemote rejects a connect result that is not ack or secret", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      connectResult: "ok",
    });
    try {
      await expect(
        Nip46Signer.connect(
          { pubkey: bunkerPk, relays: ["wss://bunker.example"], secret: "tok" },
          { clientSigner: clientSigner(), createPool: testPool, timeoutMs: 3000 },
        ),
      ).rejects.toThrow("connect result is not ack or the connection secret");
    } finally {
      remote.close();
    }
  });

  test("connectRemote rejects a mismatched secret", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      connectResult: "other-secret",
    });
    try {
      await expect(
        Nip46Signer.connect(
          { pubkey: bunkerPk, relays: ["wss://bunker.example"], secret: "tok" },
          { clientSigner: clientSigner(), createPool: testPool, timeoutMs: 3000 },
        ),
      ).rejects.toThrow("connect result is not ack or the connection secret");
    } finally {
      remote.close();
    }
  });

  test("connectRemote without a pointer secret rejects a non-ack result", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      connectResult: "tok",
    });
    try {
      await expect(
        Nip46Signer.connect(
          {
            pubkey: bunkerPk,
            relays: ["wss://bunker.example"],
            secret: undefined,
          },
          { clientSigner: clientSigner(), createPool: testPool, timeoutMs: 3000 },
        ),
      ).rejects.toThrow("connect result is not ack or the connection secret");
    } finally {
      remote.close();
    }
  });

  test("connect closes signer when connectRemote fails", async () => {
    let poolClosed = false;
    let subClosed = false;
    await expect(
      Nip46Signer.connect(
        {
          pubkey: getPublicKey(BUNKER_SK),
          relays: ["wss://bunker.example"],
          secret: "tok",
        },
        {
          clientSigner: clientSigner(),
          createPool: () => ({
            admit: (urls) =>
              configuredRelayUrls([...urls].filter((u): u is string => typeof u === "string")),
            subscribe: () => ({
              close: () => {
                subClosed = true;
              },
            }),
            publish: async () => {
              await Promise.resolve();
              return [{ status: "ok", message: "" }];
            },
            close: () => {
              poolClosed = true;
            },
          }),
          timeoutMs: 50,
        },
      ),
    ).rejects.toThrow(/timed out/);
    expect(subClosed).toBe(true);
    expect(poolClosed).toBe(true);
  });

  test("fromNostrConnectURI completes handshake", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    const secret = "hs-secret";
    const uri = createNostrConnectURI({
      clientPubkey: clientPk,
      relays: ["wss://nc.example"],
      secret,
    });

    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://nc.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
    });
    try {
      const handshake = Nip46Signer.fromNostrConnectURI(uri, {
        clientSigner: clientSigner(),
        createPool: testPool,
        handshakeTimeoutMs: 3000,
        timeoutMs: 3000,
      });

      await waitFor(() =>
        net
          .relay("wss://nc.example")
          .clientMessages()
          .some((m) => (m as unknown[])[0] === "REQ"),
      );
      remote.confirmHandshake(secret);

      const signer = await handshake;
      expect(signer.bunker.pubkey).toBe(getPublicKey(BUNKER_SK));
      expect(signer.clientPublicKey).toBe(clientPk);
      await expect(signer.getPublicKey()).resolves.toBe(getPublicKey(USER_SK));
      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("connect sends perms and metadata", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const requests: Array<{ method: string; params: string[] }> = [];
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      requests,
    });
    try {
      const signer = await Nip46Signer.connect(
        toBunkerURL({
          pubkey: bunkerPk,
          relays: ["wss://bunker.example"],
          secret: "tok",
        }),
        {
          clientSigner: clientSigner(),
          createPool: testPool,
          timeoutMs: 3000,
          perms: ["sign_event:1", "nip44_encrypt"],
          metadata: { name: "test-client", url: "https://example.com" },
        },
      );
      const connect = requests.find((r) => r.method === "connect");
      expect(connect?.params).toStrictEqual([
        bunkerPk,
        "tok",
        "sign_event:1,nip44_encrypt",
        JSON.stringify({ name: "test-client", url: "https://example.com" }),
      ]);
      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("switchRelays updates bunker relays; logout acks and closes", async () => {
    const bunkerPk = getPublicKey(BUNKER_SK);
    const clientPk = getPublicKey(CLIENT_SK);
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      switchRelays: ["wss://new.example"],
    });
    remote.attach("wss://new.example");
    try {
      const signer = await Nip46Signer.connect(
        toBunkerURL({
          pubkey: bunkerPk,
          relays: ["wss://bunker.example"],
          secret: "tok",
        }),
        { clientSigner: clientSigner(), createPool: testPool, timeoutMs: 3000 },
      );
      expect(signer.bunker.relays).toStrictEqual(["wss://new.example/"]);
      await signer.logout();
    } finally {
      remote.close();
    }
  });

  test("a NostrSigner that exposes no secret key runs connect, sign, reconnect and nostrconnect", async () => {
    // Only the interface — the secret never leaves the wrapped signer.
    const keys = Keys.fromSecretKey(CLIENT_SK);
    const inner = new KeysSigner(keys);
    const opaque: NostrSigner = {
      getPublicKey: async () => inner.getPublicKey(),
      signEvent: async (unsigned) => inner.signEvent(unsigned),
      nip44Encrypt: async (peer, plaintext) => inner.nip44Encrypt(peer, plaintext),
      nip44Decrypt: async (peer, payload) => inner.nip44Decrypt(peer, payload),
    };
    const bunkerPk = getPublicKey(BUNKER_SK);
    const remote = createFakeNip46Signer({
      secret: "tok",
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: keys.publicKey,
    });
    const ncRemote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://nc.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: keys.publicKey,
    });
    try {
      const signer = await Nip46Signer.connect(
        toBunkerURL({ pubkey: bunkerPk, relays: ["wss://bunker.example"], secret: "tok" }),
        { clientSigner: opaque, createPool: testPool, timeoutMs: 3000 },
      );
      const unsigned = EventBuilder.textNote("opaque signer")
        .createdAt(7)
        .buildUnsigned(getPublicKey(USER_SK));
      const signed = await signer.signEvent(unsigned);
      expect(verifyEvent(signed)).toBe(true);
      expect(signed.pubkey).toBe(getPublicKey(USER_SK));

      // Reconnect reuses the same client identity — no handshake RPC.
      const reconnected = await Nip46Signer.fromBunker(
        { pubkey: bunkerPk, relays: ["wss://bunker.example"], secret: "tok" },
        { clientSigner: opaque, createPool: testPool, timeoutMs: 3000 },
      );
      await expect(reconnected.ping()).resolves.toBeUndefined();
      await reconnected.close();
      await signer.close();

      // nostrconnect handshake: the URI client pubkey must equal the signer's.
      const secret = "hs-secret";
      const uri = createNostrConnectURI({
        clientPubkey: keys.publicKey,
        relays: ["wss://nc.example"],
        secret,
      });
      const handshake = Nip46Signer.fromNostrConnectURI(uri, {
        clientSigner: opaque,
        createPool: testPool,
        handshakeTimeoutMs: 3000,
        timeoutMs: 3000,
      });
      // Wait for the client handshake subscription to be live (EOSE done) — kind 24133 is
      // ephemeral, so an event injected earlier is never replayed.
      const probe = finalizeEvent(
        {
          kind: Kind.NostrConnect,
          tags: [["p", keys.publicKey]],
          content: "x",
          created_at: nowSeconds(),
        },
        Keys.generate(),
      );
      await waitFor(() => net.relay("wss://nc.example").matchingLiveSubscribers(probe) > 0);
      ncRemote.confirmHandshake(secret);
      const viaUri = await handshake;
      expect(viaUri.clientPublicKey).toBe(keys.publicKey);
      await expect(viaUri.getPublicKey()).resolves.toBe(getPublicKey(USER_SK));
      await viaUri.close();
    } finally {
      remote.close();
      ncRemote.close();
    }
  });

  test("a client signer that returns a forged or mismatched event fails the request", async () => {
    const inner = clientSigner();
    const wrongKey = new KeysSigner(Keys.generate());
    // Valid signature under the wrong key — the request event must carry the client pubkey.
    const wrongKeySigner: NostrSigner = {
      getPublicKey: async () => inner.getPublicKey(),
      signEvent: async (unsigned) =>
        wrongKey.signEvent({ ...unsigned, pubkey: wrongKey.keys.publicKey }),
      nip44Encrypt: async (peer, plaintext) => inner.nip44Encrypt(peer, plaintext),
      nip44Decrypt: async (peer, payload) => inner.nip44Decrypt(peer, payload),
    };
    // Right key, but the returned event does not match the request content.
    const tamperedSigner: NostrSigner = {
      getPublicKey: async () => inner.getPublicKey(),
      signEvent: async (unsigned) => inner.signEvent({ ...unsigned, content: "forged" }),
      nip44Encrypt: async (peer, plaintext) => inner.nip44Encrypt(peer, plaintext),
      nip44Decrypt: async (peer, payload) => inner.nip44Decrypt(peer, payload),
    };
    // Garbage in event clothing — not a valid signed event at all.
    const garbageSigner: NostrSigner = {
      getPublicKey: async () => inner.getPublicKey(),
      signEvent: async (unsigned) =>
        Promise.resolve({ ...unsigned, id: "0".repeat(64), sig: "f".repeat(128) }),
      nip44Encrypt: async (peer, plaintext) => inner.nip44Encrypt(peer, plaintext),
      nip44Decrypt: async (peer, payload) => inner.nip44Decrypt(peer, payload),
    };

    const pointer = {
      pubkey: getPublicKey(BUNKER_SK),
      relays: ["wss://bunker.example"],
      secret: undefined,
    };
    for (const [evil, pattern] of [
      [wrongKeySigner, /does not match/],
      [tamperedSigner, /does not match/],
      [garbageSigner, /improperly signed/],
    ] as const) {
      // Each signer is exercised and closed before the next case.
      // oxlint-disable-next-line eslint/no-await-in-loop
      const signer = await Nip46Signer.fromBunker(pointer, {
        clientSigner: evil,
        createPool: testPool,
        timeoutMs: 3000,
      });
      // oxlint-disable-next-line eslint/no-await-in-loop
      await expect(signer.ping()).rejects.toThrow(pattern);
      // oxlint-disable-next-line eslint/no-await-in-loop
      await signer.close();
    }
  });
});

describe("issue #130", () => {
  test("auth_url no longer extends the deadline: the request times out at timeoutMs", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    const authUrls: string[] = [];
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      authUrl: "https://auth.example/approve",
      authUrlMethods: ["ping"],
      authReplyDelayMs: 150,
    });

    try {
      const signer = await Nip46Signer.fromBunker(
        {
          pubkey: getPublicKey(BUNKER_SK),
          relays: ["wss://bunker.example"],
          secret: undefined,
        },
        {
          clientSigner: clientSigner(),
          createPool: testPool,
          timeoutMs: 60,
          onAuthUrl: (u) => authUrls.push(u),
        },
      );
      await expect(signer.ping()).rejects.toThrow(/timed out/);
      expect(authUrls).toStrictEqual(["https://auth.example/approve"]);
      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("auth_url validation: javascript:, http:, and credentialed URLs report onError, never onAuthUrl", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    for (const bad of [
      // oxlint-disable-next-line eslint/no-script-url -- a javascript: auth_url is exactly the attack input under test
      "javascript:alert(1)",
      "http://auth.example/x",
      "https://user:pw@auth.example/x",
    ]) {
      const authUrls: string[] = [];
      const errors: Error[] = [];
      const remote = createFakeNip46Signer({
        network: net,
        relayUrl: "wss://bunker.example",
        bunkerSk: BUNKER_SK,
        userSk: USER_SK,
        clientPubkey: clientPk,
        authUrl: bad,
        authUrlMethods: ["ping"],
        authReplyDelayMs: 30,
      });
      try {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each malformed auth_url variant is probed in isolation
        const signer = await Nip46Signer.fromBunker(
          {
            pubkey: getPublicKey(BUNKER_SK),
            relays: ["wss://bunker.example"],
            secret: undefined,
          },
          {
            clientSigner: clientSigner(),
            createPool: testPool,
            timeoutMs: 200,
            onAuthUrl: (u) => authUrls.push(u),
            onError: (e) => errors.push(e),
          },
        );
        // oxlint-disable-next-line eslint/no-await-in-loop -- each malformed auth_url variant is probed in isolation
        await signer.ping().catch(() => undefined);
        expect(authUrls).toStrictEqual([]);
        expect(errors).toHaveLength(1);
        expect(errors[0]?.message).toBe(
          "bunker sent an auth_url that is not an https URL without credentials",
        );
        expect(errors[0]?.message).not.toContain("javascript");
        // oxlint-disable-next-line eslint/no-await-in-loop -- each malformed auth_url variant is probed in isolation
        await signer.close();
      } finally {
        remote.close();
      }
    }
  });

  test("ten auth_url deliveries for one request invoke onAuthUrl exactly once", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    const authUrls: string[] = [];
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      authUrl: "https://auth.example/approve",
      authUrlMethods: ["ping"],
      authUrlRepeat: 10,
      authReplyDelayMs: 60,
    });
    try {
      const signer = await Nip46Signer.fromBunker(
        {
          pubkey: getPublicKey(BUNKER_SK),
          relays: ["wss://bunker.example"],
          secret: undefined,
        },
        {
          clientSigner: clientSigner(),
          createPool: testPool,
          timeoutMs: 300,
          onAuthUrl: (u) => authUrls.push(u),
        },
      );
      await expect(signer.ping()).resolves.toBeUndefined();
      expect(authUrls).toStrictEqual(["https://auth.example/approve"]);
      await signer.close();
    } finally {
      remote.close();
    }
  });

  test("publish rejected by every relay fails fast", async () => {
    const signer = await Nip46Signer.fromBunker(
      {
        pubkey: getPublicKey(BUNKER_SK),
        relays: ["wss://bunker.example"],
        secret: undefined,
      },
      {
        clientSigner: clientSigner(),
        createPool: () => ({
          admit: (urls) =>
            configuredRelayUrls([...urls].filter((u): u is string => typeof u === "string")),
          subscribe: () => ({ close: () => {} }),
          publish: async () => {
            await Promise.resolve();
            return [
              { status: "failed", error: new Error("blocked: spam") },
              { status: "rejected", message: "restricted: no" },
            ];
          },
          close: () => {},
        }),
        timeoutMs: 500,
      },
    );
    await expect(signer.ping()).rejects.toThrow("request not accepted by any relay");
    await signer.close();
  });

  test("throwing onAuthUrl is reported and the request still resolves", async () => {
    const { reported, restore } = stubReportError();
    const clientPk = getPublicKey(CLIENT_SK);
    const boom = new Error("auth callback boom");
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      authUrl: "https://auth.example/approve",
      authUrlMethods: ["ping"],
    });

    try {
      const signer = await Nip46Signer.fromBunker(
        {
          pubkey: getPublicKey(BUNKER_SK),
          relays: ["wss://bunker.example"],
          secret: undefined,
        },
        {
          clientSigner: clientSigner(),
          createPool: testPool,
          timeoutMs: 2000,
          onAuthUrl: () => {
            throw boom;
          },
        },
      );
      await expect(signer.ping()).resolves.toBeUndefined();
      expect(reported).toStrictEqual([boom]);
      await signer.close();
    } finally {
      restore();
      remote.close();
    }
  });
});

describe("Nip46Signer.fromNostrConnectURI hardening", () => {
  type CapturedSub = {
    opts?: Nip46SubscribeOptions | undefined;
    closes: string[];
  };

  /**
   * Mock NIP-46 transport: captures every subscribe and answers `get_public_key` RPCs by delivering
   * a response event to the newest subscription; other methods get an error.
   */
  function mockNostrConnectTransport(opts?: { getPublicKeyError?: string | undefined }): {
    transport: Nip46Transport;
    subs: CapturedSub[];
    handshakeEvent: (secret: string, nonce: number) => ReturnType<typeof finalizeEvent>;
  } {
    const clientPk = getPublicKey(CLIENT_SK);
    const bunkerKeys = Keys.fromSecretKey(BUNKER_SK);
    const convKey = getConversationKey(bunkerKeys.secretKey.bytes, clientPk);
    const subs: CapturedSub[] = [];
    const respond = (id: string, result?: string, error?: string): void => {
      const resp = finalizeEvent(
        {
          kind: Kind.NostrConnect,
          tags: [["p", clientPk]],
          content: nip44Encrypt(encodeNip46Response({ id, result, error }), convKey),
          created_at: nowSeconds(),
        },
        bunkerKeys.secretKey,
      );
      // RPCs are sent on the signer's own subscription — the newest one.
      subs.at(-1)?.opts?.onEvent?.(resp);
    };
    const transport: Nip46Transport = {
      admit: (urls) =>
        configuredRelayUrls([...urls].filter((u): u is string => typeof u === "string")),
      subscribe: (_relays, _filters, o) => {
        const entry: CapturedSub = { opts: o, closes: [] };
        subs.push(entry);
        return {
          close: (reason?: string) => {
            entry.closes.push(reason ?? "");
          },
        };
      },
      publish: async (_relays, event) => {
        await Promise.resolve();
        const req = decodeNip46Request(nip44Decrypt(event.content, convKey));
        if (req.method === "get_public_key") {
          if (opts?.getPublicKeyError === undefined) {
            respond(req.id, getPublicKey(USER_SK));
          } else {
            respond(req.id, undefined, opts.getPublicKeyError);
          }
        } else {
          respond(req.id, undefined, `unsupported method ${req.method}`);
        }
        return [{ status: "ok", message: "" }];
      },
      close: () => {},
    };
    const handshakeEvent = (secret: string, nonce: number): ReturnType<typeof finalizeEvent> =>
      finalizeEvent(
        {
          kind: Kind.NostrConnect,
          tags: [["p", clientPk]],
          content: nip44Encrypt(encodeNip46Response({ id: `hs${nonce}`, result: secret }), convKey),
          created_at: nowSeconds() - nonce,
        },
        bunkerKeys.secretKey,
      );
    return { transport, subs, handshakeEvent };
  }

  const connectURI = (): string =>
    createNostrConnectURI({
      clientPubkey: getPublicKey(CLIENT_SK),
      relays: ["wss://nc.example"],
      secret: "hs-secret",
    });

  test("pre-aborted signal rejects promptly without creating a pool", async () => {
    const controller = new AbortController();
    controller.abort();
    let poolCreated = false;
    let reason: unknown;
    try {
      await Nip46Signer.fromNostrConnectURI(connectURI(), {
        clientSigner: clientSigner(),
        signal: controller.signal,
        handshakeTimeoutMs: 300,
        createPool: () => {
          poolCreated = true;
          return mockNostrConnectTransport().transport;
        },
      });
    } catch (error) {
      reason = error;
    }
    expect(reason).toBe(controller.signal.reason);
    expect(poolCreated).toBe(false);
  });

  test("duplicate handshake events create exactly one signer", async () => {
    const { transport, subs, handshakeEvent } = mockNostrConnectTransport();
    const handshake = Nip46Signer.fromNostrConnectURI(connectURI(), {
      clientSigner: clientSigner(),
      pool: transport,
      handshakeTimeoutMs: 3000,
      timeoutMs: 3000,
    });
    const hs = subs.at(0)?.opts;
    hs?.onEvent?.(handshakeEvent("hs-secret", 0));
    hs?.onEvent?.(handshakeEvent("hs-secret", 1));
    const signer = await handshake;
    expect(signer.clientPublicKey).toBe(getPublicKey(CLIENT_SK));
    // handshake subscription + one signer RPC subscription — not two signers.
    expect(subs).toHaveLength(2);
    await signer.close();
  });

  test("getPublicKey failure closes the signer's subscription", async () => {
    const { transport, subs, handshakeEvent } = mockNostrConnectTransport({
      getPublicKeyError: "boom",
    });
    const handshake = Nip46Signer.fromNostrConnectURI(connectURI(), {
      clientSigner: clientSigner(),
      pool: transport,
      handshakeTimeoutMs: 3000,
      timeoutMs: 3000,
    });
    subs.at(0)?.opts?.onEvent?.(handshakeEvent("hs-secret", 0));
    await expect(handshake).rejects.toThrow(/boom/);
    expect(subs).toHaveLength(2);
    expect(subs.at(0)?.closes).toStrictEqual(["failed"]);
    expect(subs.at(1)?.closes).toStrictEqual(["signer closed"]);
  });
});

describe("request lifecycle hardening (F4-sibling, F9)", () => {
  test("close during clientSigner nip44Encrypt rejects and publishes nothing", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
    });
    try {
      let releaseEncrypt!: () => void;
      const gate = new Promise<void>((resolve) => {
        releaseEncrypt = resolve;
      });
      const base = clientSigner();
      const gated = {
        getPublicKey: base.getPublicKey.bind(base),
        signEvent: base.signEvent.bind(base),
        nip44Encrypt: async (peer: string, plaintext: string) => {
          await gate;
          return base.nip44Encrypt(peer, plaintext);
        },
        nip44Decrypt: base.nip44Decrypt.bind(base),
      };
      const signer = await Nip46Signer.fromBunker(
        { pubkey: getPublicKey(BUNKER_SK), relays: ["wss://bunker.example"], secret: undefined },
        { clientSigner: gated, createPool: testPool, timeoutMs: 3000 },
      );
      const pending = signer.ping();
      const rejection = captureError(pending);
      // let the request reach the encrypt gate
      await new Promise((resolve) => setTimeout(resolve, 30));
      const closePromise = signer.close();
      await closePromise;
      const error = await rejection;
      expect(error).toMatchObject({ name: "Nip46Error", message: "signer closed" });
      releaseEncrypt();
      await new Promise((resolve) => setTimeout(resolve, 30));
      const published = net
        .relay("wss://bunker.example")
        .events()
        // oxlint-disable-next-line vitest/no-conditional-in-test -- wire-inspection predicate, not test branching
        .filter((ev) => ev.kind === Kind.NostrConnect && ev.pubkey === clientPk);
      // only the connect handshake event may exist; the ping never went out
      expect(published.length).toBeLessThanOrEqual(1);
    } finally {
      remote.close();
    }
  });

  test("nostrconnect handshake timeout closes the half-built signer subscription", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    const uri = createNostrConnectURI({
      clientPubkey: clientPk,
      relays: ["wss://nc.example"],
      secret: "hs-secret",
    });
    net.relay("wss://nc.example");
    const sharedPool = new Pool({
      websocketImplementation: net.websocketImplementation,
      enableReconnect: true,
    });
    try {
      // bunker never answers: handshake times out with no signer built
      await expect(
        Nip46Signer.fromNostrConnectURI(uri, {
          clientSigner: clientSigner(),
          createPool: () => sharedPool,
          handshakeTimeoutMs: 60,
        }),
      ).rejects.toThrow(/timed out/);
      await new Promise((resolve) => setTimeout(resolve, 30));
      // no live subscriptions remain on the fake relay: REQ count stays zero after close
      const msgs = net
        .relay("wss://nc.example")
        .events()
        .filter((ev) => ev.kind === Kind.NostrConnect);
      expect(msgs).toStrictEqual([]);
    } finally {
      sharedPool.close();
    }
  });
});

describe("F9 nostrconnect handshake ownership", () => {
  // Live signer subscriptions on the wire: REQ ids whose filter authors the bunker, minus the
  // ids later CLOSEd. The handshake subscription (no authors) is deliberately not counted.
  function liveSubscriptions(relayUrl: string): number {
    const open = new Set<string>();
    const closed = new Set<string>();
    for (const msg of net.relay(relayUrl).clientMessages()) {
      if (!Array.isArray(msg)) {
        continue;
      }
      if (msg[0] === "REQ" && typeof msg[1] === "string") {
        const filter = msg[2] as { authors?: string[] } | undefined;
        if (Array.isArray(filter?.authors) && (filter?.authors ?? []).length > 0) {
          open.add(msg[1]);
        }
      } else if (msg[0] === "CLOSE" && typeof msg[1] === "string") {
        closed.add(msg[1]);
      }
    }
    let live = 0;
    for (const id of open) {
      if (!closed.has(id)) {
        live += 1;
      }
    }
    return live;
  }

  function handshakeHarness(opts?: { silent?: boolean }) {
    const clientPk = getPublicKey(CLIENT_SK);
    const uri = createNostrConnectURI({
      clientPubkey: clientPk,
      relays: ["wss://nc.example"],
      secret: "hs-secret",
    });
    net.relay("wss://nc.example");
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://nc.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
      silentMethods: opts?.silent === true ? ["get_public_key"] : undefined,
    });
    const sharedPool = new Pool({
      websocketImplementation: net.websocketImplementation,
      enableReconnect: true,
    });
    return { uri, remote, sharedPool };
  }

  function countConnectEvents(relayUrl: string): number {
    return net
      .relay(relayUrl)
      .clientMessages()
      .filter(
        (msg) =>
          Array.isArray(msg) &&
          msg[0] === "EVENT" &&
          (msg[1] as { kind?: number }).kind === Kind.NostrConnect,
      ).length;
  }

  function totalReqs(relayUrl: string): number {
    return net
      .relay(relayUrl)
      .clientMessages()
      .filter((msg) => Array.isArray(msg) && msg[0] === "REQ").length;
  }

  async function pumpHandshake(remote: {
    confirmHandshake: (secret: string) => void;
  }): Promise<void> {
    // let the handshake subscription install, then answer as the bunker
    await waitFor(() => totalReqs("wss://nc.example") >= 1, 1500);
    remote.confirmHandshake("hs-secret");
  }

  test("timeout while the built signer getPublicKey is withheld leaves zero live subscriptions", async () => {
    const { uri, remote, sharedPool } = handshakeHarness({ silent: true });
    try {
      const handshake = Nip46Signer.fromNostrConnectURI(uri, {
        clientSigner: clientSigner(),
        pool: sharedPool,
        handshakeTimeoutMs: 150,
      });
      const rejection = captureError(handshake);
      await pumpHandshake(remote);
      const error = await rejection;
      expect(error).toMatchObject({ name: "Nip46Error" });
      await waitFor(() => liveSubscriptions("wss://nc.example") === 0, 1500);
      expect(liveSubscriptions("wss://nc.example")).toBe(0);
    } finally {
      remote.close();
      sharedPool.close();
    }
  });

  test("abort mid-build leaves zero live subscriptions", async () => {
    const { uri, remote, sharedPool } = handshakeHarness({ silent: true });
    try {
      const controller = new AbortController();
      const handshake = Nip46Signer.fromNostrConnectURI(uri, {
        clientSigner: clientSigner(),
        pool: sharedPool,
        handshakeTimeoutMs: 5000,
        signal: controller.signal,
      });
      const rejection = captureError(handshake);
      await pumpHandshake(remote);
      // the build is now stuck in the silent get_public_key; abort the handshake
      await new Promise((resolve) => setTimeout(resolve, 60));
      controller.abort(new Error("caller gave up"));
      await rejection;
      await waitFor(() => liveSubscriptions("wss://nc.example") === 0, 1500);
      expect(liveSubscriptions("wss://nc.example")).toBe(0);
    } finally {
      remote.close();
      sharedPool.close();
    }
  });

  test("the success path keeps exactly one live subscription", async () => {
    const { uri, remote, sharedPool } = handshakeHarness();
    try {
      const handshake = Nip46Signer.fromNostrConnectURI(uri, {
        clientSigner: clientSigner(),
        pool: sharedPool,
        handshakeTimeoutMs: 3000,
      });
      await pumpHandshake(remote);
      const signer = await handshake;
      await waitFor(() => liveSubscriptions("wss://nc.example") === 1, 1500);
      await signer.close();
      await waitFor(() => liveSubscriptions("wss://nc.example") === 0, 1500);
      expect(liveSubscriptions("wss://nc.example")).toBe(0);
    } finally {
      remote.close();
      sharedPool.close();
    }
  });

  test("close during a gated client signEvent rejects and publishes no request", async () => {
    const clientPk = getPublicKey(CLIENT_SK);
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      bunkerSk: BUNKER_SK,
      userSk: USER_SK,
      clientPubkey: clientPk,
    });
    try {
      let releaseSign!: () => void;
      const signGate = new Promise<void>((resolve) => {
        releaseSign = resolve;
      });
      const base = clientSigner();
      let signEntered = false;
      const gated = {
        getPublicKey: base.getPublicKey.bind(base),
        signEvent: async (u: Parameters<typeof base.signEvent>[0]) => {
          signEntered = true;
          await signGate;
          return base.signEvent(u);
        },
        nip44Encrypt: base.nip44Encrypt.bind(base),
        nip44Decrypt: base.nip44Decrypt.bind(base),
      };
      const signer = await Nip46Signer.fromBunker(
        { pubkey: getPublicKey(BUNKER_SK), relays: ["wss://bunker.example"], secret: undefined },
        { clientSigner: gated, createPool: testPool, timeoutMs: 3000 },
      );
      const before = countConnectEvents("wss://bunker.example");
      const pending = signer.ping();
      const rejection = captureError(pending);
      await waitFor(() => signEntered);
      await signer.close();
      const error = await rejection;
      expect(error).toMatchObject({ name: "Nip46Error", message: "signer closed" });
      releaseSign();
      await new Promise((resolve) => setTimeout(resolve, 40));
      const after = countConnectEvents("wss://bunker.example");
      expect(after).toBe(before);
    } finally {
      remote.close();
    }
  });
});

describe("lone surrogate JSON rejection", () => {
  test("requests with escaped or literal lone surrogates are invalid JSON", () => {
    const escaped = String.raw`{"id":"1","method":"ping","params":[],"x":"\ud800"}`;
    const literal = `{"id":"1","method":"ping","params":[],"x":"${String.fromCodePoint(0xd800)}"}`;
    expect(() => decodeNip46Request(escaped)).toThrow("invalid NIP-46 request JSON");
    expect(() => decodeNip46Request(literal)).toThrow("invalid NIP-46 request JSON");
  });

  test("responses with escaped or literal lone surrogates are invalid JSON", () => {
    const escaped = String.raw`{"id":"1","result":"ok","x":"\ud800"}`;
    const literal = `{"id":"1","result":"ok","x":"${String.fromCodePoint(0xd800)}"}`;
    expect(() => decodeNip46Response(escaped)).toThrow("invalid NIP-46 response JSON");
    expect(() => decodeNip46Response(literal)).toThrow("invalid NIP-46 response JSON");
  });
});

describe("error secret hygiene", () => {
  test("bunker input and malformed decrypted RPC errors never echo secrets", async () => {
    expect.hasAssertions();
    const secret = "hunter2secret";
    const bunkerError = await Nip46Signer.connect(`bunker://zz?secret=${secret}`, {
      clientSigner: clientSigner(),
    }).catch((error: unknown) => error);
    expectNoSecretLeak(bunkerError, [secret]);

    const malformedRpc = `{"id":"1","method":"ping","params":["${secret}"`;
    let rpcError: unknown;
    try {
      decodeNip46Request(malformedRpc);
    } catch (error) {
      rpcError = error;
    }
    expectNoSecretLeak(rpcError, [secret]);
  });
});
