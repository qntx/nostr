/* oxlint-disable vitest/no-conditional-in-test -- fake-fetch adapters compose headers, routes and abort timing with boolean logic rather than test branching */
import { afterEach, beforeEach, describe, expect, test, vi } from "vite-plus/test";

import {
  NIP05_REGEX,
  Nip05Error,
  isNip05,
  lookupFromDocument,
  parseNip05,
  parseNip05Document,
  queryProfile,
  verifyNip05,
  wellKnownUrl,
  queryNip05Document,
} from "../src/nips/nip05.ts";
import type { Nip05Fetch } from "../src/nips/nip05.ts";
import { expectNoSecretLeak } from "./helpers/error-leak.ts";

const hasKey = (obj: object | undefined, key: string): boolean => key in (obj ?? {});

const PK = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
const PK2 = "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc";

const nip05Cases: Array<[string, boolean]> = [
  ["bob@example.com", true],
  ["Bob.Smith-99@EXAMPLE.com", true],
  ["_@example.com", true],
  ["example.com", true],
  ["a+b@example.com", false],
  ["a b@example.com", false],
  ["a%b@example.com", false],
  ["a/b@example.com", false],
  ["日本語@example.com", false],
];

describe("nip05 parse", () => {
  test("NIP05_REGEX and isNip05", () => {
    expect(NIP05_REGEX.test("_@bob.com.br")).toBe(true);
    expect(NIP05_REGEX.test("bob@bob.com.br")).toBe(true);
    expect(NIP05_REGEX.test("bob.com.br")).toBe(true);
    expect(NIP05_REGEX.test("b&b@bob.com.br")).toBe(false);
    expect(isNip05("bob@bob.com.br")).toBe(true);
    expect(isNip05("b&b@bob.com.br")).toBe(false);
    expect(isNip05(null)).toBe(false);
  });

  test("parseNip05 forms", () => {
    expect(parseNip05("Bob@Example.COM")).toStrictEqual({ local: "bob", domain: "example.com" });
    expect(parseNip05("_@example.com")).toStrictEqual({ local: "_", domain: "example.com" });
    expect(parseNip05("example.com")).toStrictEqual({ local: "_", domain: "example.com" });
    expect(() => parseNip05("not an id")).toThrow(/invalid NIP-05/);
  });

  test.each(nip05Cases)("isNip05(%s) = %s", (input, valid) => {
    expect(isNip05(input)).toBe(valid);
  });

  test.each(nip05Cases.filter(([, valid]) => valid))("parseNip05(%s) parses", (input) => {
    expect(() => parseNip05(input)).not.toThrow();
  });

  test.each(nip05Cases.filter(([, valid]) => !valid))("parseNip05(%s) rejects", (input) => {
    expect(() => parseNip05(input)).toThrow(Nip05Error);
  });

  test("wellKnownUrl", () => {
    expect(wellKnownUrl({ local: "bob", domain: "example.com" })).toBe(
      "https://example.com/.well-known/nostr.json?name=bob",
    );
    expect(wellKnownUrl({ local: "_", domain: "example.com" })).toBe(
      "https://example.com/.well-known/nostr.json?name=_",
    );
  });

  test("parseNip05Document and lookupFromDocument", () => {
    const doc = parseNip05Document({
      names: { Bob: PK.toUpperCase(), _: PK2 },
      relays: {
        [PK.toUpperCase()]: ["wss://a.example", "wss://b.example"],
      },
    });
    // Uppercase hex values/keys are invalid protocol text — dropped.
    expect(doc.names["bob"]).toBeUndefined();
    expect(lookupFromDocument(doc, { local: "bob", domain: "example.com" })).toBeUndefined();
    expect(lookupFromDocument(doc, { local: "_", domain: "example.com" })).toStrictEqual({
      pubkey: PK2,
    });
    expect(lookupFromDocument(doc, { local: "missing", domain: "example.com" })).toBeUndefined();
  });

  test("parseNip05Document nip46 appendix shape; ignores hex-pubkey maps", () => {
    const spec = parseNip05Document({
      names: { bob: PK },
      nip46: {
        relays: ["wss://spec.example", ""],
        nostrconnect_url: "nostrconnect://abc",
      },
    });
    expect(spec.nip46).toStrictEqual({
      relays: ["wss://spec.example"],
      nostrconnectUrl: "nostrconnect://abc",
    });
    expect(hasKey(spec.nip46, "relaysByPubkey")).toBe(false);

    const hexOnly = parseNip05Document({
      names: { bob: PK },
      nip46: { [PK.toUpperCase()]: ["wss://bunker.example"] },
    });
    expect(hexOnly.nip46).toBeUndefined();

    const mixed = parseNip05Document({
      names: { bob: PK },
      relays: { [PK]: ["wss://profile.example"] },
      nip46: {
        relays: ["wss://spec.example"],
        nostrconnect_url: "nostrconnect://abc",
        [PK]: ["wss://map.example"],
      },
    });
    expect(mixed.nip46).toStrictEqual({
      relays: ["wss://spec.example"],
      nostrconnectUrl: "nostrconnect://abc",
    });
    expect(hasKey(mixed.nip46, "relaysByPubkey")).toBe(false);
    expect(lookupFromDocument(mixed, { local: "bob", domain: "example.com" })).toStrictEqual({
      pubkey: PK,
      relays: ["wss://profile.example"],
    });
  });

  test("parseNip05Document omits empty nip46", () => {
    const ignored = parseNip05Document({
      names: { bob: PK },
      nip46: { ignored: ["wss://x"] },
    });
    expect(ignored.nip46).toBeUndefined();

    const emptyRelays = parseNip05Document({
      names: { bob: PK },
      nip46: { relays: [] },
    });
    expect(emptyRelays.nip46).toStrictEqual({ relays: [] });

    const urlOnly = parseNip05Document({
      names: { bob: PK },
      nip46: { nostrconnect_url: "nostrconnect://abc" },
    });
    expect(urlOnly.nip46).toStrictEqual({ nostrconnectUrl: "nostrconnect://abc" });

    const emptyUrl = parseNip05Document({
      names: { bob: PK },
      nip46: { nostrconnect_url: "" },
    });
    expect(emptyUrl.nip46).toBeUndefined();

    const notObject = parseNip05Document({
      names: { bob: PK },
      nip46: ["wss://x"],
    });
    expect(notObject.nip46).toBeUndefined();

    const badUrlType = parseNip05Document({
      names: { bob: PK },
      nip46: { nostrconnect_url: 1 },
    });
    expect(badUrlType.nip46).toBeUndefined();
  });
});

describe("nip05 query", () => {
  function jsonResponse(status: number, body: unknown): Awaited<ReturnType<Nip05Fetch>> {
    const bytes = new TextEncoder().encode(JSON.stringify(body));
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: {
        get: (name: string) =>
          name.toLowerCase() === "content-length" ? String(bytes.length) : null,
      },
      arrayBuffer: async () => {
        await Promise.resolve();
        const buffer = new ArrayBuffer(bytes.length);
        new Uint8Array(buffer).set(bytes);
        return buffer;
      },
    };
  }

  function mockFetch(map: Record<string, { status: number; body: unknown }>): Nip05Fetch {
    return async (url, init) => {
      await Promise.resolve();
      expect(init?.redirect).toBe("manual");
      const entry = map[url];
      if (!entry) {
        return jsonResponse(404, {});
      }
      return jsonResponse(entry.status, entry.body);
    };
  }

  test("buffered adapter without a stream resolves with truthful content-length", async () => {
    const bytes = new TextEncoder().encode(JSON.stringify({ names: { alice: PK } }));
    const fetchImpl: Nip05Fetch = async () => {
      await Promise.resolve();
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) =>
            name.toLowerCase() === "content-length" ? String(bytes.length) : null,
        },
        arrayBuffer: async () => {
          await Promise.resolve();
          const buffer = new ArrayBuffer(bytes.length);
          new Uint8Array(buffer).set(bytes);
          return buffer;
        },
      };
    };

    const found = await queryNip05Document("alice@example.com", { fetch: fetchImpl });
    expect(found?.doc.names["alice"]).toBe(PK);
  });

  test("private domains fail before any fetch unless explicitly allowed", async () => {
    let calls = 0;
    const fetchImpl: Nip05Fetch = async () => {
      calls += 1;
      await Promise.resolve();
      return jsonResponse(200, { names: { alice: PK } });
    };
    await expect(queryNip05Document("alice@127.0.0.1", { fetch: fetchImpl })).rejects.toMatchObject(
      {
        name: "HttpError",
        code: "private-host",
      },
    );
    await expect(queryProfile("alice@printer.local", { fetch: fetchImpl })).rejects.toMatchObject({
      code: "private-host",
    });
    await expect(verifyNip05(PK, "alice@127.0.0.1", { fetch: fetchImpl })).rejects.toMatchObject({
      code: "private-host",
    });
    expect(calls).toBe(0);

    const allowed = await queryNip05Document("alice@127.0.0.1", {
      fetch: fetchImpl,
      allowPrivateHosts: true,
    });
    expect(allowed?.doc.names["alice"]).toBe(PK);
    expect(calls).toBe(1);
  });

  test("queryProfile resolves names and relays", async () => {
    const fetchImpl = mockFetch({
      "https://fiatjaf.com/.well-known/nostr.json?name=_": {
        status: 200,
        body: {
          names: { _: PK },
          relays: { [PK]: ["wss://pyramid.fiatjaf.com", "wss://nos.lol"] },
        },
      },
      "https://compile-error.net/.well-known/nostr.json?name=_": {
        status: 200,
        body: { names: { _: PK2 } },
      },
      "https://example.com/.well-known/nostr.json?name=alice": {
        status: 200,
        body: { names: { alice: PK } },
      },
    });

    const root = await queryProfile("fiatjaf.com", { fetch: fetchImpl });
    expect(root).toStrictEqual({
      pubkey: PK,
      relays: ["wss://pyramid.fiatjaf.com", "wss://nos.lol"],
    });

    const bare = await queryProfile("_@fiatjaf.com", { fetch: fetchImpl });
    expect(bare?.pubkey).toBe(PK);

    const other = await queryProfile("compile-error.net", { fetch: fetchImpl });
    expect(other?.pubkey).toBe(PK2);

    const named = await queryProfile("alice@example.com", { fetch: fetchImpl });
    expect(named?.pubkey).toBe(PK);
  });

  test("queryProfile rejects non-200 and missing names", async () => {
    const fetchImpl = mockFetch({
      "https://redir.example/.well-known/nostr.json?name=_": {
        status: 302,
        body: { names: { _: PK } },
      },
      "https://empty.example/.well-known/nostr.json?name=bob": {
        status: 200,
        body: { names: {} },
      },
    });

    await expect(queryProfile("redir.example", { fetch: fetchImpl })).resolves.toBeUndefined();
    await expect(queryProfile("bob@empty.example", { fetch: fetchImpl })).resolves.toBeUndefined();
    await expect(queryProfile("%%%", { fetch: fetchImpl })).resolves.toBeUndefined();
  });

  test("caller abort rejects with the caller reason even mid-flight", async () => {
    const controller = new AbortController();
    const reason = new Error("caller gone");
    const fetchImpl: Nip05Fetch = async () => new Promise(() => undefined);
    const promise = queryNip05Document("bob@example.com", {
      fetch: fetchImpl,
      signal: controller.signal,
    });
    controller.abort(reason);
    await expect(promise).rejects.toBe(reason);
  });

  test("an already-aborted signal rejects before any fetch", async () => {
    const controller = new AbortController();
    controller.abort();
    let called = false;
    const fetchImpl: Nip05Fetch = async () => {
      called = true;
      await Promise.resolve();
      return jsonResponse(200, { names: {} });
    };
    await expect(
      queryNip05Document("bob@example.com", { fetch: fetchImpl, signal: controller.signal }),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(called).toBe(false);
  });

  test("network and parse failures return null, not Nip05Error", async () => {
    const net: Nip05Fetch = () => {
      throw new TypeError("fetch failed");
    };
    await expect(queryNip05Document("bob@example.com", { fetch: net })).resolves.toBeUndefined();
    await expect(queryProfile("bob@example.com", { fetch: net })).resolves.toBeUndefined();

    const badDoc: Nip05Fetch = async () => {
      await Promise.resolve();
      return jsonResponse(200, { names: "nope" });
    };
    await expect(queryNip05Document("bob@example.com", { fetch: badDoc })).resolves.toBeUndefined();
  });

  test("verifyNip05", async () => {
    const fetchImpl = mockFetch({
      "https://example.com/.well-known/nostr.json?name=bob": {
        status: 200,
        body: { names: { bob: PK } },
      },
    });

    await expect(verifyNip05(PK, "bob@example.com", { fetch: fetchImpl })).resolves.toBe(true);
    await expect(verifyNip05(PK2, "bob@example.com", { fetch: fetchImpl })).resolves.toBe(false);
    await expect(verifyNip05("zz", "bob@example.com", { fetch: fetchImpl })).resolves.toBe(false);
  });
});

describe("nip05 query hardening", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  test("a hanging fetch resolves undefined after the deadline", async () => {
    const fetchImpl: Nip05Fetch = async () => new Promise(() => undefined);
    const promise = queryProfile("bob@example.com", { fetch: fetchImpl });
    const result = promise.then((value) => value);
    await vi.advanceTimersByTimeAsync(10_000);
    await expect(result).resolves.toBeUndefined();
    expect(vi.getTimerCount()).toBe(0);
  });

  test("per-call timeoutMs is respected", async () => {
    const fetchImpl: Nip05Fetch = async () => new Promise(() => undefined);
    const promise = queryProfile("bob@example.com", { fetch: fetchImpl, timeoutMs: 250 });
    const result = promise.then((value) => value);
    await vi.advanceTimersByTimeAsync(249);
    expect(vi.getTimerCount()).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await expect(result).resolves.toBeUndefined();
  });

  test("F11: prototype-chain names never resolve when the document omits them", () => {
    const doc = parseNip05Document({ names: { bob: PK } });
    // "constructor" and "tostring" are inherited Object.prototype members: an untrusted-key
    // read without an own-property check would resolve them to garbage instead of undefined.
    expect(
      lookupFromDocument(doc, { local: "constructor", domain: "example.com" }),
    ).toBeUndefined();
    expect(lookupFromDocument(doc, { local: "tostring", domain: "example.com" })).toBeUndefined();
    expect(lookupFromDocument(doc, { local: "__proto__", domain: "example.com" })).toBeUndefined();
    expect(lookupFromDocument(doc, { local: "bob", domain: "example.com" })).toStrictEqual({
      pubkey: PK,
    });
  });

  test("F11: crafted objects with prototype-chain keys do not pollute or crash", () => {
    const crafted = JSON.parse(
      `{"names":{"__proto__":${JSON.stringify(PK)},"bob":${JSON.stringify(PK2)}},"relays":{"__proto__":["wss://evil.example"]}}`,
    ) as unknown;
    const doc = parseNip05Document(crafted);
    // The own data key is kept (it is published data) without touching the prototype.
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(Object.getPrototypeOf(doc.names)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(doc.relays ?? {})).toBe(Object.prototype);
    expect(lookupFromDocument(doc, { local: "bob", domain: "example.com" })).toStrictEqual({
      pubkey: PK2,
    });
  });

  test("F11: non-hex values are never returned even when planted as own keys", () => {
    const doc = parseNip05Document({ names: { bob: PK } });
    const mutated = {
      names: { ...doc.names, carol: "not-hex-at-all" },
    };
    expect(lookupFromDocument(mutated, { local: "carol", domain: "example.com" })).toBeUndefined();
  });

  test("error messages never carry the identifier or URL userinfo", async () => {
    expect(() => parseNip05("not an id")).toThrow("invalid NIP-05 identifier");
    expect(() => parseNip05("not an id")).not.toThrow(/not an id/);
    const fetchImpl: Nip05Fetch = () => {
      throw new TypeError("network down at user:pass@example.com");
    };
    // Network failures resolve undefined; nothing leaks even in the worst path.
    await expect(
      queryNip05Document("bob@example.com", { fetch: fetchImpl }),
    ).resolves.toBeUndefined();
  });
});

describe("lone surrogate JSON rejection", () => {
  test("documents containing an escaped lone surrogate are rejected", async () => {
    const body = { names: { bob: PK }, "\uD800": true };
    const fetchImpl: Nip05Fetch = async () => {
      await Promise.resolve();
      return Response.json(body);
    };
    await expect(
      queryNip05Document("bob@example.com", { fetch: fetchImpl }),
    ).resolves.toBeUndefined();
  });
});

describe("error secret hygiene", () => {
  test("document shape errors never echo document text", () => {
    expect.hasAssertions();
    const secret = "document-hunter2secret";
    let error: unknown;
    try {
      parseNip05Document({ names: secret });
    } catch (error_) {
      error = error_;
    }
    expectNoSecretLeak(error, [secret]);
  });
});
