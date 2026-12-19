import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, test } from "vite-plus/test";

import { serializeEvent } from "../src/core/event.ts";
import type { Event } from "../src/core/event.ts";
import type { NostrBackend } from "../src/core/key.ts";
import { bytesToHex, utf8Encoder } from "../src/core/util.ts";
import { EVENT_VERIFIER_CACHE_SIZE } from "../src/core/verifier.ts";
import {
  createEventVerifier,
  finalizeEvent,
  getEventHash,
  Kind,
  nobleBackend,
  verifyEvent,
} from "../src/index.ts";

const SK_HEX = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";
const OTHER_SK_HEX = "0000000000000000000000000000000000000000000000000000000000000001";

function freshEvent(): Event {
  return finalizeEvent(
    {
      kind: Kind.TextNote,
      tags: [["t", "verifier"]],
      content: "Hello, verifier!",
      created_at: 1617932115,
    },
    SK_HEX,
  );
}

function flipFirstHexChar(hex: string): string {
  return (hex.startsWith("0") ? "1" : "0") + hex.slice(1);
}

function wireCopy(event: Event): Event {
  return { ...event, tags: event.tags.map((tag) => [...tag]) };
}

function eventWithCorrectHash(index: number, pubkey: string): Event {
  const unsigned = {
    kind: Kind.TextNote,
    tags: [["t", "verifier-bounds"]],
    content: `bounds ${index}`,
    created_at: 1_700_000_000 + index,
    pubkey,
  };
  return { ...unsigned, id: getEventHash(unsigned), sig: "00".repeat(64) };
}

// A caller-provided backend built from the library's own primitives: hash check plus BIP-340.
const nobleVerifySerialized: NostrBackend["verifySerialized"] = (
  serializedUtf8,
  id,
  pubkey,
  sig,
) => {
  try {
    const digest = sha256(serializedUtf8);
    if (!digest.every((byte, i) => byte === id[i])) {
      return false;
    }
    return schnorr.verify(sig, id, pubkey);
  } catch {
    return false;
  }
};

function verifierWith(
  verifySerialized: NostrBackend["verifySerialized"],
): ReturnType<typeof createEventVerifier> {
  return createEventVerifier({ ...nobleBackend, verifySerialized });
}

describe("createEventVerifier", () => {
  test("passes serialized bytes and decoded id/pubkey/sig to the backend", () => {
    const seen: Array<{ serialized: string; id: string; pubkey: string; sig: string }> = [];
    const verify = verifierWith((serializedUtf8, id, pubkey, sig) => {
      seen.push({
        serialized: new TextDecoder().decode(serializedUtf8),
        id: bytesToHex(id),
        pubkey: bytesToHex(pubkey),
        sig: bytesToHex(sig),
      });
      return true;
    });
    const event = freshEvent();
    expect(verify({ ...event })).toBe(true);
    expect(seen).toStrictEqual([
      {
        serialized: serializeEvent(event),
        id: event.id,
        pubkey: event.pubkey,
        sig: event.sig,
      },
    ]);
  });

  describe("agrees with verifyEvent", () => {
    const verify = createEventVerifier(nobleBackend);

    const cases: Array<[string, (e: Event) => Event]> = [
      ["valid event", (e) => e],
      ["tampered content", (e) => ({ ...e, content: "tampered" })],
      ["tampered id", (e) => ({ ...e, id: flipFirstHexChar(e.id) })],
      ["tampered sig", (e) => ({ ...e, sig: flipFirstHexChar(e.sig) })],
      [
        "tampered pubkey",
        (e) => ({
          ...e,
          pubkey: finalizeEvent({ kind: 1, tags: [], content: "x", created_at: 1 }, OTHER_SK_HEX)
            .pubkey,
        }),
      ],
      ["uppercase id", (e) => ({ ...e, id: e.id.toUpperCase() })],
      ["uppercase pubkey", (e) => ({ ...e, pubkey: e.pubkey.toUpperCase() })],
      ["uppercase sig", (e) => ({ ...e, sig: e.sig.toUpperCase() })],
      ["non-hex pubkey", (e) => ({ ...e, pubkey: `zz${e.pubkey.slice(2)}` })],
      ["short sig", (e) => ({ ...e, sig: e.sig.slice(0, -2) })],
      ["non-integer kind", (e) => ({ ...e, kind: 1.5 })],
      ["negative created_at", (e) => ({ ...e, created_at: -1 })],
      ["missing tags", (e) => ({ ...e, tags: undefined as never })],
    ];

    test.each(cases)("%s", (_name, mutate) => {
      const event = freshEvent();
      const forDefault = mutate({ ...event });
      const forCustom = mutate({ ...event });
      expect(verify(forCustom)).toBe(verifyEvent(forDefault));
    });

    test("non-object input throws like verifyEvent", () => {
      expect(() => verify(null as unknown as Event)).toThrow(TypeError);
      expect(() => verifyEvent(null as unknown as Event)).toThrow(TypeError);
    });
  });

  describe("cache behaviour", () => {
    test("backend is called once per event object, then cached", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = { ...freshEvent() };
      expect(verify(event)).toBe(true);
      expect(verify(event)).toBe(true);
      expect(calls).toBe(1);
    });

    test("finalizeEvent output hits a custom verifier backend once", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      expect(verify(event)).toBe(true);
      expect(verify(event)).toBe(true);
      expect(calls).toBe(1);
    });

    test("a failed event is cached and never re-verified", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      const bad = { ...event, sig: flipFirstHexChar(event.sig) };
      expect(verify(bad)).toBe(false);
      expect(verify(bad)).toBe(false);
      expect(calls).toBe(1);
    });

    test("identical wire copies verify once", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      expect(verify(wireCopy(event))).toBe(true);
      expect(verify(wireCopy(event))).toBe(true);
      expect(verify(wireCopy(event))).toBe(true);
      expect(calls).toBe(1);
    });

    test("tampered same-id content is rejected after a valid copy", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      expect(verify(wireCopy(event))).toBe(true);
      expect(calls).toBe(1);
      const tampered = { ...wireCopy(event), content: "tampered" };
      expect(verify(tampered)).toBe(false);
      expect(verify(wireCopy(event))).toBe(true);
      expect(calls).toBe(1);
    });

    test("an invalid copy does not suppress a valid one", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      const invalid = { ...wireCopy(event), sig: flipFirstHexChar(event.sig) };
      expect(verify(invalid)).toBe(false);
      expect(calls).toBe(1);
      expect(verify(wireCopy(event))).toBe(true);
      expect(verify(wireCopy(event))).toBe(true);
      expect(calls).toBe(2);
    });

    test("failed signature verdicts are not shared across distinct copies", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      const invalid = { ...wireCopy(event), sig: flipFirstHexChar(event.sig) };
      expect(verify(wireCopy(invalid))).toBe(false);
      expect(verify(wireCopy(invalid))).toBe(false);
      expect(calls).toBe(2);
    });

    test("content cache bounds evict the oldest successful verdict", () => {
      let calls = 0;
      const verify = verifierWith(() => {
        calls += 1;
        return true;
      });
      const { pubkey } = freshEvent();
      const events = Array.from({ length: EVENT_VERIFIER_CACHE_SIZE + 1 }, (_, index) =>
        eventWithCorrectHash(index, pubkey),
      );
      for (const event of events) {
        expect(verify(wireCopy(event))).toBe(true);
      }
      expect(calls).toBe(EVENT_VERIFIER_CACHE_SIZE + 1);
      expect(verify(wireCopy(events[0]!))).toBe(true);
      expect(calls).toBe(EVENT_VERIFIER_CACHE_SIZE + 2);
      expect(verify(wireCopy(events[EVENT_VERIFIER_CACHE_SIZE]!))).toBe(true);
      expect(calls).toBe(EVENT_VERIFIER_CACHE_SIZE + 2);
    });

    test("an id mismatch is rejected without populating the content cache", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const event = freshEvent();
      const bad = { ...wireCopy(event), content: "tampered" };
      expect(verify(wireCopy(bad))).toBe(false);
      expect(calls).toBe(1);
      expect(verify(wireCopy(bad))).toBe(false);
      expect(calls).toBe(2);
      expect(verify(wireCopy(event))).toBe(true);
      expect(calls).toBe(3);
      expect(verify(wireCopy(event))).toBe(true);
      expect(calls).toBe(3);
    });

    test("structurally invalid events are rejected without calling the backend", () => {
      let calls = 0;
      const verify = verifierWith((...args) => {
        calls += 1;
        return nobleVerifySerialized(...args);
      });
      const bad = { ...freshEvent(), pubkey: "zz" };
      expect(verify(bad)).toBe(false);
      expect(calls).toBe(0);
    });
  });

  describe("backend results", () => {
    test.each([1, "true", {}])("non-boolean success value %p is false and cached", (value) => {
      let calls = 0;
      const verify = verifierWith(() => {
        calls += 1;
        return value as boolean;
      });
      const event = { ...freshEvent() };
      expect(verify(event)).toBe(false);
      expect(verify(event)).toBe(false);
      expect(calls).toBe(1);
    });

    test("a throw is false and cached", () => {
      let calls = 0;
      const verify = verifierWith(() => {
        calls += 1;
        throw new Error("backend exploded");
      });
      const event = { ...freshEvent() };
      expect(verify(event)).toBe(false);
      expect(verify(event)).toBe(false);
      expect(calls).toBe(1);
    });
  });

  describe("cache isolation", () => {
    test("a custom backend accepting a forged event does not make verifyEvent accept it", () => {
      let calls = 0;
      const verify = verifierWith(() => {
        calls += 1;
        return true;
      });
      const forged = { ...freshEvent(), sig: "00".repeat(64) };
      expect(verify(forged)).toBe(true);
      expect(calls).toBe(1);
      expect(verifyEvent(forged)).toBe(false);
    });

    test("verifyEvent accepting an event does not make a custom verifier trust it", () => {
      let calls = 0;
      const verify = verifierWith(() => {
        calls += 1;
        return false;
      });
      const event = { ...freshEvent() };
      expect(verifyEvent(event)).toBe(true);
      expect(verify(event)).toBe(false);
      expect(calls).toBe(1);
    });

    test("two custom verifiers do not share verdicts", () => {
      const accept = verifierWith(() => true);
      let rejectCalls = 0;
      const reject = verifierWith(() => {
        rejectCalls += 1;
        return false;
      });
      const event = { ...freshEvent() };
      expect(accept(event)).toBe(true);
      expect(reject(event)).toBe(false);
      expect(rejectCalls).toBe(1);
    });
  });

  test("serializes as UTF-8 before calling the backend", () => {
    const bytes: Uint8Array[] = [];
    const verify = verifierWith((serializedUtf8) => {
      bytes.push(serializedUtf8);
      return true;
    });
    const event = finalizeEvent(
      { kind: 1, tags: [], content: "héllo ünïcode", created_at: 1617932115 },
      SK_HEX,
    );
    expect(verify({ ...event })).toBe(true);
    expect(bytes[0]).toStrictEqual(utf8Encoder.encode(serializeEvent(event)));
  });
});
