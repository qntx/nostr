import { schnorr } from "@noble/curves/secp256k1.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { expect, test, describe } from "vite-plus/test";

import { onAbort } from "../src/core/abort.ts";
import {
  constantTimeEqual,
  containsLoneSurrogate,
  hasLoneSurrogate,
  normalizeRelayUrls,
} from "../src/core/util.ts";
import {
  Kind,
  Keys,
  MessageError,
  UrlError,
  SUBSCRIPTION_ID_MAX_CHARS,
  CryptoError,
  SecretKey,
  assertSubscriptionId,
  canonicalizeFilter,
  canonicalizeFilters,
  classifyKind,
  createSubscriptionId,
  eventAddress,
  formatEventAddress,
  encodeClientMessage,
  encodeRelayMessage,
  finalizeEvent,
  getEventHash,
  getPublicKey,
  isAddressableKind,
  isEphemeralKind,
  isRegularKind,
  isReplaceableKind,
  filterFingerprint,
  getFilterLimit,
  matchFilter,
  EventValidationError,
  FilterError,
  matchFilters,
  parseClientMessage,
  parseEventAddress,
  parseRelayMessage,
  serializeEvent,
  signEvent,
  bytesToHex,
  normalizeURL,
  Tag,
  validateEvent,
  validateSignedEvent,
  verifyEvent,
} from "../src/index.ts";
import type { ClientMessage, Event, Filter, RelayMessage } from "../src/index.ts";
import { expectNoSecretLeak } from "./helpers/error-leak.ts";

const SK_HEX = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";

describe("keys", () => {
  test("generate secret key as 32 bytes / 64 hex", () => {
    const sk = SecretKey.generate();
    expect(sk.bytes).toHaveLength(32);
    expect(sk.toHex()).toMatch(/^[0-9a-f]{64}$/);
    sk.zeroize();
  });

  test("public key is deterministic", () => {
    const sk = SecretKey.fromHex(SK_HEX);
    const pk = getPublicKey(sk);
    expect(pk).toMatch(/^[0-9a-f]{64}$/);
    expect(getPublicKey(sk)).toBe(pk);
    expect(getPublicKey(SK_HEX)).toBe(pk);
  });

  test("Keys.generate produces matching pair", () => {
    const keys = Keys.generate();
    expect(getPublicKey(keys.secretKey)).toBe(keys.publicKey);
  });
});

describe("events", () => {
  test("finalizeEvent signs a text note that verifies", () => {
    const event = finalizeEvent(
      {
        kind: Kind.TextNote,
        tags: [],
        content: "Hello, world!",
        created_at: 1617932115,
      },
      SK_HEX,
    );

    expect(event.pubkey).toBe(getPublicKey(SK_HEX));
    expect(event.id).toMatch(/^[0-9a-f]{64}$/);
    expect(event.sig).toMatch(/^[0-9a-f]{128}$/);
    expect(verifyEvent(event)).toBe(true);
    // WeakSet cache path
    expect(verifyEvent(event)).toBe(true);
  });

  test("signEvent with explicit auxRand matches schnorr.sign and is reproducible", () => {
    const keys = Keys.fromSecretKey(SK_HEX);
    const unsigned = {
      kind: Kind.TextNote,
      tags: [],
      content: "hi",
      created_at: 1,
      pubkey: keys.publicKey,
    };
    const aux = hexToBytes("42".repeat(32));
    const a = signEvent(unsigned, keys, aux);
    const b = signEvent(unsigned, keys, aux);
    expect(b).toStrictEqual(a);
    const expected = schnorr.sign(hexToBytes(getEventHash(unsigned)), keys.secretKey.bytes, aux);
    expect(a.sig).toBe(bytesToHex(expected));
    // finalizeEvent forwards auxRand: same template + aux → same signature.
    const finalized = finalizeEvent(
      { kind: unsigned.kind, tags: unsigned.tags, content: unsigned.content, created_at: 1 },
      SK_HEX,
      aux,
    );
    expect(finalized.sig).toBe(a.sig);
  });

  test.each([31, 33])("signEvent rejects a %d-byte auxRand", (len) => {
    const keys = Keys.fromSecretKey(SK_HEX);
    const unsigned = {
      kind: Kind.TextNote,
      tags: [],
      content: "hi",
      created_at: 1,
      pubkey: keys.publicKey,
    };
    expect(() => signEvent(unsigned, keys, new Uint8Array(len))).toThrow(CryptoError);
    expect(() => signEvent(unsigned, keys, new Uint8Array(len))).toThrow(
      "auxRand must be 32 bytes",
    );
    expect(() =>
      finalizeEvent(
        { kind: Kind.TextNote, tags: [], content: "hi", created_at: 1 },
        SK_HEX,
        new Uint8Array(len),
      ),
    ).toThrow("auxRand must be 32 bytes");
  });

  test("signEvent on a structurally invalid unsigned event throws EventValidationError", () => {
    const keys = Keys.fromSecretKey(SK_HEX);
    expect(() =>
      signEvent(
        {
          kind: Kind.TextNote,
          tags: [],
          content: "hi",
          created_at: 1.5,
          pubkey: keys.publicKey,
        },
        keys,
      ),
    ).toThrow(EventValidationError);
  });

  test("validateEvent rejects kind outside 0..65535", () => {
    const pubkey = getPublicKey(SK_HEX);
    expect(
      validateEvent({
        kind: 65536,
        tags: [],
        content: "",
        created_at: 1,
        pubkey,
      }),
    ).toBe(false);
    expect(
      validateEvent({
        kind: -1,
        tags: [],
        content: "",
        created_at: 1,
        pubkey,
      }),
    ).toBe(false);
  });

  test("serializeEvent matches NIP-01 array form", () => {
    const pubkey = getPublicKey(SK_HEX);
    const unsigned = {
      kind: Kind.TextNote,
      tags: [] as [],
      content: "Hello, world!",
      created_at: 1617932115,
      pubkey,
    };
    expect(serializeEvent(unsigned)).toBe(
      JSON.stringify([0, pubkey, 1617932115, Kind.TextNote, [], "Hello, world!"]),
    );
    expect(getEventHash(unsigned)).toHaveLength(64);
  });

  test("validateEvent rejects bad shapes", () => {
    expect(validateEvent("")).toBe(false);
    expect(validateEvent({})).toBe(false);
    expect(
      validateEvent({
        kind: 1,
        tags: [],
        content: "hi",
        created_at: 1,
        pubkey: "not-hex",
      }),
    ).toBe(false);
  });

  test("tampered content fails verify", () => {
    const event = finalizeEvent(
      {
        kind: Kind.TextNote,
        tags: [],
        content: "original",
        created_at: 1617932115,
      },
      SK_HEX,
    );
    const bad: Event = { ...event, content: "tampered" };
    expect(verifyEvent(bad)).toBe(false);
  });

  test("non-canonical uppercase hex fields are rejected everywhere", () => {
    const event = finalizeEvent(
      { kind: Kind.TextNote, tags: [], content: "case", created_at: 1 },
      SK_HEX,
    );
    const upperId: Event = { ...event, id: event.id.toUpperCase() };
    const upperPk: Event = { ...event, pubkey: event.pubkey.toUpperCase() };
    const upperSig: Event = { ...event, sig: event.sig.toUpperCase() };
    for (const bad of [upperId, upperPk, upperSig]) {
      expect(validateSignedEvent(bad)).toBe(false);
      expect(verifyEvent(bad)).toBe(false);
    }
    // serializeEvent must not silently lowercase a non-canonical pubkey
    expect(() => serializeEvent(upperPk)).toThrow(EventValidationError);
  });
});

describe("kinds", () => {
  test("classification ranges", () => {
    expect(isRegularKind(1)).toBe(true);
    expect(isRegularKind(7)).toBe(true);
    expect(isRegularKind(1111)).toBe(true);
    expect(isRegularKind(44)).toBe(true);
    // Kinds 45–999 are not replaceable/ephemeral/addressable, so relays store them like regular
    // events — nostr-tools and rust-nostr classify them the same way.
    expect(isRegularKind(45)).toBe(true);
    expect(isRegularKind(999)).toBe(true);
    expect(isReplaceableKind(0)).toBe(true);
    expect(isReplaceableKind(10002)).toBe(true);
    expect(isEphemeralKind(22242)).toBe(true);
    expect(isAddressableKind(30023)).toBe(true);
    expect(classifyKind(1)).toBe("regular");
    expect(classifyKind(30023)).toBe("addressable");
    // NIP-01 leaves 45–999 and 40000+ undefined; relays store them like regular events.
    for (const kind of [45, 999, 40000, 65535]) {
      expect(classifyKind(kind)).toBe("regular");
    }
    expect(classifyKind(1000)).toBe("regular");
    expect(isRegularKind(40000)).toBe(true);
    expect(isRegularKind(65535)).toBe(true);
  });

  test("every kind satisfies exactly one predicate matching its class", () => {
    for (let kind = 0; kind <= 65535; kind++) {
      const hits = [
        [isRegularKind(kind), "regular"],
        [isReplaceableKind(kind), "replaceable"],
        [isEphemeralKind(kind), "ephemeral"],
        [isAddressableKind(kind), "addressable"],
      ].filter(([hit]) => hit);
      expect(hits).toStrictEqual([[true, classifyKind(kind)]]);
    }
  });

  test("catalog is the 28 production names", () => {
    expect(Kind).toStrictEqual({
      Metadata: 0,
      TextNote: 1,
      Contacts: 3,
      EventDeletion: 5,
      Repost: 6,
      Reaction: 7,
      Seal: 13,
      PrivateDirectMessage: 14,
      GenericRepost: 16,
      GiftWrap: 1059,
      ZapRequest: 9734,
      Zap: 9735,
      MuteList: 10000,
      PinList: 10001,
      RelayList: 10002,
      BookmarkList: 10003,
      FavoriteRelays: 10012,
      UserEmojiList: 10030,
      DirectMessageRelaysList: 10050,
      BlossomServerList: 10063,
      GiftWrapEphemeral: 21059,
      ClientAuth: 22242,
      NostrConnect: 24133,
      BlobsAuth: 24242,
      HttpAuth: 27235,
      RelaySets: 30002,
      EmojiSet: 30030,
      StarterPack: 39089,
    });
    expect(Object.keys(Kind)).toHaveLength(28);
    expect("EncryptionKeyAnnouncement" in Kind).toBe(false);
    expect("ClientKeyAnnouncement" in Kind).toBe(false);
    expect("KeyTransfer" in Kind).toBe(false);
  });

  test("event address coordinates", () => {
    const pk = "aa".repeat(32);
    expect(parseEventAddress(`30023:${pk}:hello:world`)).toStrictEqual({
      kind: 30023,
      pubkey: pk,
      identifier: "hello:world",
    });
    expect(parseEventAddress(`0:${pk}:`)).toStrictEqual({ kind: 0, pubkey: pk, identifier: "" });
    expect(parseEventAddress("0:short:")).toBeUndefined();
    // The kind segment is one to five decimal digits only — no other Number() syntax.
    for (const bad of ["1e4", "0x10", " 1", "+1", "1.0", "123456", ""]) {
      expect(parseEventAddress(`${bad}:${pk}:d`)).toBeUndefined();
    }
    expect(parseEventAddress(`65535:${pk}:d`)).toStrictEqual({
      kind: 65535,
      pubkey: pk,
      identifier: "d",
    });
    expect(formatEventAddress(0, pk)).toBe(`0:${pk}:`);
    expect(eventAddress({ kind: 1, pubkey: pk, tags: [] })).toBeUndefined();
    expect(eventAddress({ kind: 0, pubkey: pk, tags: [] })).toBe(`0:${pk}:`);
    expect(eventAddress({ kind: 30023, pubkey: pk, tags: [["d", "x"]] })).toBe(`30023:${pk}:x`);
  });
});

describe("tags", () => {
  const id = "ab".repeat(32);
  const pk = "cd".repeat(32);

  test("Tag.e lowercases hex slots and leaves relay URL and marker", () => {
    expect(Tag.e(id.toUpperCase(), "wss://Relay.Example", "Root", pk.toUpperCase())).toStrictEqual([
      "e",
      id,
      "wss://Relay.Example",
      "Root",
      pk,
    ]);
    expect(Tag.e(id.toUpperCase())).toStrictEqual(["e", id]);
  });

  test("Tag.e pads absent positions before present ones", () => {
    expect(Tag.e(id, undefined, "root")).toStrictEqual(["e", id, "", "root"]);
    expect(Tag.e(id, undefined, undefined, pk)).toStrictEqual(["e", id, "", "", pk]);
    expect(Tag.e(id, "wss://r", undefined, pk)).toStrictEqual(["e", id, "wss://r", "", pk]);
    expect(Tag.e(id, undefined, "reply")).toStrictEqual(["e", id, "", "reply"]);
    expect(Tag.e(id, "wss://r")).toStrictEqual(["e", id, "wss://r"]);
    expect(Tag.e(id, "wss://r", "mention")).toStrictEqual(["e", id, "wss://r", "mention"]);
  });

  test("Tag.p lowercases pubkey and leaves relay URL and petname", () => {
    expect(Tag.p(pk.toUpperCase(), "wss://Relay.Example", "Alice")).toStrictEqual([
      "p",
      pk,
      "wss://Relay.Example",
      "Alice",
    ]);
    expect(Tag.p(pk.toUpperCase())).toStrictEqual(["p", pk]);
  });

  test("Tag.p pads absent relay before petname", () => {
    expect(Tag.p(pk, undefined, "alice")).toStrictEqual(["p", pk, "", "alice"]);
    expect(Tag.p(pk, "wss://r")).toStrictEqual(["p", pk, "wss://r"]);
    expect(Tag.p(pk, "wss://r", "bob")).toStrictEqual(["p", pk, "wss://r", "bob"]);
  });
});

describe("filter", () => {
  const base = finalizeEvent(
    {
      kind: 1,
      tags: [
        ["t", "nostr"],
        ["p", "abc"],
      ],
      content: "x",
      created_at: 150,
    },
    SK_HEX,
  );

  test("matchFilter positive and negative", () => {
    expect(matchFilter({ kinds: [1], since: 100, until: 200 }, base)).toBe(true);
    expect(matchFilter({ kinds: [2] }, base)).toBe(false);
    expect(matchFilter({ since: 200 }, base)).toBe(false);
    expect(matchFilter({ "#t": ["nostr"] }, base)).toBe(true);
    expect(matchFilter({ "#t": ["other"] }, base)).toBe(false);
    expect(matchFilter({ authors: [base.pubkey.toUpperCase()] }, base)).toBe(true);
    expect(matchFilter({ ids: [base.id.toUpperCase()] }, base)).toBe(true);
  });

  test("matchFilter ignores multi-letter # keys per NIP-01", () => {
    expect(matchFilter({ "#custom": ["v1"] }, base)).toBe(true);
    expect(matchFilter({ "#missing": ["x"] }, base)).toBe(true);
    expect(matchFilter({ "#1": ["x"] }, base)).toBe(true);
  });

  test("matchFilter ignores NIP-50 search", () => {
    expect(matchFilter({ search: "nope" }, base)).toBe(true);
    expect(matchFilter({ kinds: [1], search: "nope" }, base)).toBe(true);
    expect(matchFilter({ kinds: [2], search: "nope" }, base)).toBe(false);
  });

  test("matchFilter compares #e/#p tag values verbatim, lowercasing only the filter side", () => {
    const eid = "abcd".repeat(16);
    const pk = "90ab".repeat(16);
    const tagged = {
      ...base,
      tags: [
        ["e", eid.toUpperCase()],
        ["p", pk.toUpperCase()],
        ["t", "MixedCaseTag"],
      ],
    };
    // Filter values are caller input and canonicalize to lowercase; the event's tag value is
    // compared literally like a relay would — an uppercase tag value never matches.
    expect(matchFilter({ "#e": [eid] }, tagged)).toBe(false);
    expect(matchFilter({ "#p": [pk] }, tagged)).toBe(false);
    expect(matchFilter({ "#p": [pk.toUpperCase()] }, tagged)).toBe(false);
    // Non-hex tag names stay verbatim on both sides.
    expect(matchFilter({ "#t": ["mixedcasetag"] }, tagged)).toBe(false);
    expect(matchFilter({ "#t": ["MixedCaseTag"] }, tagged)).toBe(true);
    const lower = { ...base, tags: [["e", eid]] };
    expect(matchFilter({ "#e": [eid.toUpperCase()] }, lower)).toBe(true);
    // `#e`/`#p` caller values must be 64-hex; non-hex throws FilterError.
    expect(() => matchFilter({ "#e": ["abcd1234"] }, lower)).toThrow(FilterError);
    expect(() => matchFilter({ "#e": [] }, lower)).toThrow(FilterError);
  });

  test("matchFilters is OR across filters", () => {
    expect(matchFilters([{ kinds: [2] }, { kinds: [1] }], base)).toBe(true);
    expect(matchFilters([{ kinds: [2] }, { kinds: [3] }], base)).toBe(false);
  });

  test("filterFingerprint sorts keys, list items, and filter order", () => {
    const pk = "aa".repeat(32);
    expect(filterFingerprint([{ kinds: [1], authors: [pk] }])).toBe(
      filterFingerprint([{ authors: [pk], kinds: [1] }]),
    );
    expect(filterFingerprint([{ kinds: [2, 1] }])).toBe(filterFingerprint([{ kinds: [1, 2] }]));
    expect(filterFingerprint([{ kinds: [1] }, { kinds: [2] }])).toBe(
      filterFingerprint([{ kinds: [2] }, { kinds: [1] }]),
    );
  });

  test("filterFingerprint lowercases hex ids/authors/#e/#p and preserves #t case", () => {
    const id = "ab".repeat(32);
    const pk = "cd".repeat(32);
    expect(filterFingerprint([{ ids: [id.toUpperCase()] }])).toBe(
      filterFingerprint([{ ids: [id] }]),
    );
    expect(filterFingerprint([{ authors: [pk.toUpperCase()] }])).toBe(
      filterFingerprint([{ authors: [pk] }]),
    );
    expect(filterFingerprint([{ "#e": [id.toUpperCase()] }])).toBe(
      filterFingerprint([{ "#e": [id] }]),
    );
    expect(filterFingerprint([{ "#p": [pk.toUpperCase()] }])).toBe(
      filterFingerprint([{ "#p": [pk] }]),
    );
    expect(filterFingerprint([{ "#t": ["b", "a"] }])).toBe(
      filterFingerprint([{ "#t": ["a", "b"] }]),
    );
    expect(filterFingerprint([{ "#t": ["Nostr"] }])).not.toBe(
      filterFingerprint([{ "#t": ["nostr"] }]),
    );
  });

  test("filterFingerprint includes since/until/limit/search; missing key is not []", () => {
    expect(filterFingerprint([{ kinds: [1], limit: 10 }])).not.toBe(
      filterFingerprint([{ kinds: [1], limit: 50 }]),
    );
    expect(filterFingerprint([{ kinds: [1], since: 1 }])).not.toBe(
      filterFingerprint([{ kinds: [1] }]),
    );
    expect(filterFingerprint([{ kinds: [1], until: 1 }])).not.toBe(
      filterFingerprint([{ kinds: [1] }]),
    );
    expect(filterFingerprint([{ search: "x" }])).not.toBe(filterFingerprint([{ search: "X" }]));
    // Empty list fields are invalid — the normalizer throws.
    expect(() => filterFingerprint([{ kinds: [1], authors: [] }])).toThrow(FilterError);
    expect(() => filterFingerprint([{ kinds: [1], "#t": [] }])).toThrow(FilterError);
    expect(filterFingerprint([{ kinds: [1] }])).not.toBe(filterFingerprint([{ kinds: [1, 2] }]));
  });

  test("canonicalizeFilter lowercases hex lists, sorts every array, omits undefined", () => {
    const id = "ab".repeat(32);
    const pkA = "aa".repeat(32);
    const pkB = "cd".repeat(32);
    const filter: Filter = {
      ids: [id.toUpperCase()],
      authors: [pkB.toUpperCase(), pkA],
      kinds: [2, 1],
      "#e": [id.toUpperCase()],
      "#p": [pkB.toUpperCase(), pkA],
      "#t": ["b", "a"],
    };
    const withUndef = { ...filter, since: undefined } as Filter;
    const out = canonicalizeFilter(filter);
    expect(out.ids).toStrictEqual([id]);
    expect(out.authors).toStrictEqual([pkA, pkB]);
    expect(out.kinds).toStrictEqual([1, 2]);
    expect(out["#e"]).toStrictEqual([id]);
    expect(out["#p"]).toStrictEqual([pkA, pkB]);
    expect(out["#t"]).toStrictEqual(["a", "b"]);
    expect(canonicalizeFilter({ "#t": ["Nostr"] })["#t"]).toStrictEqual(["Nostr"]);
    expect("since" in canonicalizeFilter(withUndef)).toBe(false);
    // Empty list fields are invalid — the normalizer throws.
    expect(() => canonicalizeFilter({ kinds: [1], authors: [] })).toThrow(FilterError);
    expect(() => canonicalizeFilter({ ids: [] })).toThrow(FilterError);
    expect(() => canonicalizeFilter({ "#e": [] })).toThrow(FilterError);
    expect(() => canonicalizeFilter({ "#e": ["zz"] })).toThrow(FilterError);
    expect(canonicalizeFilter({ kinds: [1] })).toStrictEqual({ kinds: [1] });
    expect(filter.authors).toStrictEqual([pkB.toUpperCase(), pkA]);
    expect(filter.kinds).toStrictEqual([2, 1]);
  });

  test("canonicalizeFilter dedupes and drops non-NIP-01 keys", () => {
    const id = "ab".repeat(32);
    expect(
      canonicalizeFilter({
        ids: [id, id.toUpperCase(), id],
        kinds: [1, 1, 0],
        "#t": ["b", "a", "b"],
        "#e": [id.toUpperCase(), id],
        "#custom": ["x"],
        "#missing": ["y"],
        zzz: "keep",
        custom: ["b", "a"],
      } as Filter),
    ).toStrictEqual({
      ids: [id],
      kinds: [0, 1],
      "#t": ["a", "b"],
      "#e": [id],
    });
  });

  test("getFilterLimit counts unique values", () => {
    const id = "ab".repeat(32);
    const pk = "cd".repeat(32);
    expect(getFilterLimit({ ids: [id, id.toUpperCase()] })).toBe(1);
    expect(getFilterLimit({ kinds: [0, 0, 3], authors: [pk, pk.toUpperCase()] })).toBe(2);
    expect(getFilterLimit({ kinds: [30023], authors: [pk], "#d": ["a", "a"] })).toBe(1);
    expect(getFilterLimit({ ids: [id, id], limit: 10 })).toBe(1);
  });

  test("getFilterLimit: addressable kinds need #d for a kind bound", () => {
    const pk = "cd".repeat(32);
    const pk2 = "ef".repeat(32);
    // An author can publish any number of addressable events of one kind.
    expect(getFilterLimit({ kinds: [30023], authors: [pk] })).toBe(Number.POSITIVE_INFINITY);
    expect(getFilterLimit({ kinds: [0, 30023], authors: [pk] })).toBe(Number.POSITIVE_INFINITY);
    // authors x (R + A x |#d|): 2 x (0 + 1 x 3) = 6.
    expect(getFilterLimit({ kinds: [30023], authors: [pk, pk2], "#d": ["a", "b", "c"] })).toBe(6);
    // Mixed: 1 x (1 + 1 x 2) = 3; with only replaceable kinds #d changes nothing.
    expect(getFilterLimit({ kinds: [0, 30023], authors: [pk], "#d": ["a", "b"] })).toBe(3);
    expect(getFilterLimit({ kinds: [0, 3], authors: [pk], "#d": ["a", "b", "c"] })).toBe(2);
    // A regular or ephemeral kind anywhere in the list denies the kind bound.
    expect(getFilterLimit({ kinds: [0, 20000], authors: [pk], "#d": ["a"] })).toBe(
      Number.POSITIVE_INFINITY,
    );
    // `ids` still bounds a filter whose kind half is unbounded.
    expect(
      getFilterLimit({ ids: ["ab".repeat(32), "ab".repeat(32)], kinds: [30023], authors: [pk] }),
    ).toBe(1);
  });

  test("canonicalizeFilters maps each filter; fingerprint matches stored form", () => {
    const filters: Filter[] = [
      { kinds: [2, 1], authors: ["BB".repeat(32), "aa".repeat(32)] },
      { "#t": ["z", "a"] },
    ];
    const canonical = canonicalizeFilters(filters);
    expect(canonical).toStrictEqual([
      { authors: ["aa".repeat(32), "bb".repeat(32)], kinds: [1, 2] },
      { "#t": ["a", "z"] },
    ]);
    expect(filterFingerprint(canonical)).toBe(filterFingerprint(filters));
  });
});

function eventPayload(message: ClientMessage): Event {
  if (message[0] !== "EVENT") {
    throw new Error("expected an EVENT client message");
  }
  return message[1];
}

describe("messages", () => {
  test("encode and parse EVENT client message", () => {
    const event = finalizeEvent(
      { kind: 1, tags: [], content: "hi", created_at: 1 },
      hexToBytes(SK_HEX),
    );
    const raw = encodeClientMessage(["EVENT", event]);
    const parsed = parseClientMessage(raw);
    expect(parsed[0]).toBe("EVENT");
    expect(eventPayload(parsed).id).toBe(event.id);
  });

  test("parse relay EVENT / EOSE / OK", () => {
    const event = finalizeEvent({ kind: 1, tags: [], content: "hi", created_at: 1 }, SK_HEX);
    const sub = createSubscriptionId("sub1");
    const eventMsg = parseRelayMessage(JSON.stringify(["EVENT", sub, event]));
    expect(eventMsg[0]).toBe("EVENT");
    // Non-canonical events are rejected at the wire boundary
    expect(() =>
      parseRelayMessage(JSON.stringify(["EVENT", sub, { ...event, id: event.id.toUpperCase() }])),
    ).toThrow(MessageError);
    expect(parseRelayMessage(JSON.stringify(["EOSE", sub]))[0]).toBe("EOSE");
    expect(parseRelayMessage(JSON.stringify(["OK", event.id, true, ""]))[0]).toBe("OK");
  });

  test("REQ round-trip", () => {
    const filter: Filter = { kinds: [1], limit: 10 };
    const raw = encodeClientMessage(["REQ", "abc", filter]);
    const msg = parseClientMessage(raw);
    expect(msg[0]).toBe("REQ");
  });

  test("REQ with no filters is invalid REQ client message", () => {
    expect(() => parseClientMessage(JSON.stringify(["REQ", "abc"]))).toThrow(MessageError);
    expect(() => parseClientMessage(JSON.stringify(["REQ", "abc"]))).toThrow(
      "invalid REQ client message",
    );
  });

  test("encodeClientMessage canonicalizes REQ, COUNT, and NEG-OPEN filters", () => {
    const id = "ab".repeat(32);
    const messy = { kinds: [2, 1], ids: [id.toUpperCase(), id], "#custom": ["x"] } as Filter;
    expect(JSON.parse(encodeClientMessage(["REQ", "s", messy]))).toStrictEqual([
      "REQ",
      "s",
      { ids: [id], kinds: [1, 2] },
    ]);
    expect(JSON.parse(encodeClientMessage(["COUNT", "s", messy]))).toStrictEqual([
      "COUNT",
      "s",
      { ids: [id], kinds: [1, 2] },
    ]);
    expect(JSON.parse(encodeClientMessage(["NEG-OPEN", "s", messy, "aabb"]))).toStrictEqual([
      "NEG-OPEN",
      "s",
      { ids: [id], kinds: [1, 2] },
      "aabb",
    ]);
  });

  test("parseClientMessage validates wire filters", () => {
    const id = "ab".repeat(32);
    const parsed = parseClientMessage(
      JSON.stringify(["REQ", "s", { ids: [id], "#e": [id], "#custom": ["x"], junk: 1 }]),
    );
    expect(parsed).toStrictEqual(["REQ", "s", { "#e": [id], ids: [id] }]);
    expect(() =>
      parseClientMessage(JSON.stringify(["REQ", "s", { ids: [id.toUpperCase()] }])),
    ).toThrow(MessageError);
    expect(() => parseClientMessage(JSON.stringify(["REQ", "s", { kinds: [65536] }]))).toThrow(
      MessageError,
    );
    expect(() => parseClientMessage(JSON.stringify(["REQ", "s", { ids: ["zz"] }]))).toThrow(
      MessageError,
    );
    expect(() => parseClientMessage(JSON.stringify(["REQ", "s", { since: -1 }]))).toThrow(
      MessageError,
    );
    expect(() => parseClientMessage(JSON.stringify(["COUNT", "s", { "#t": [1] }]))).toThrow(
      MessageError,
    );
    expect(() =>
      parseClientMessage(JSON.stringify(["NEG-OPEN", "s", { search: 1 }, "aabb"])),
    ).toThrow(MessageError);
  });

  test("assertSubscriptionId accepts 1..max and rejects empty/too long", () => {
    expect(assertSubscriptionId("a")).toBe("a");
    expect(assertSubscriptionId("x".repeat(SUBSCRIPTION_ID_MAX_CHARS))).toBe(
      "x".repeat(SUBSCRIPTION_ID_MAX_CHARS),
    );
    expect(() => assertSubscriptionId("")).toThrow(MessageError);
    expect(() => assertSubscriptionId("")).toThrow(/1\.\./);
    expect(() => assertSubscriptionId("x".repeat(SUBSCRIPTION_ID_MAX_CHARS + 1))).toThrow(
      MessageError,
    );
    expect(() => assertSubscriptionId("x".repeat(SUBSCRIPTION_ID_MAX_CHARS + 1))).toThrow(/1\.\./);
    // Scalar values, not UTF-16 code units: 64 astral chars are allowed.
    expect(assertSubscriptionId("\u{1F600}".repeat(SUBSCRIPTION_ID_MAX_CHARS))).toBe(
      "\u{1F600}".repeat(SUBSCRIPTION_ID_MAX_CHARS),
    );
    expect(() => assertSubscriptionId("\u{1F600}".repeat(SUBSCRIPTION_ID_MAX_CHARS + 1))).toThrow(
      MessageError,
    );
  });

  test("parseRelayMessage surfaces spec optional elements and ignores trailing", () => {
    const id = "ab".repeat(32);
    // NIP-01 `<params>`: a string items[4] surfaces; mistyped or missing is treated as absent.
    expect(
      parseRelayMessage(`["OK","${id}",false,"rate-limited: slow down","1000"]`),
    ).toStrictEqual(["OK", id, false, "rate-limited: slow down", "1000"]);
    expect(parseRelayMessage(`["OK","${id}",true,"",1000]`)).toStrictEqual(["OK", id, true, ""]);
    expect(parseRelayMessage(`["OK","${id}",true,"","p","x"]`)).toStrictEqual([
      "OK",
      id,
      true,
      "",
      "p",
    ]);
    // NIP-67 EOSE hints: an all-string array is kept (empty included); anything else drops.
    expect(parseRelayMessage(`["EOSE","s",["finish"]]`)).toStrictEqual(["EOSE", "s", ["finish"]]);
    expect(parseRelayMessage(`["EOSE","s",["auth","finish"]]`)).toStrictEqual([
      "EOSE",
      "s",
      ["auth", "finish"],
    ]);
    expect(parseRelayMessage(`["EOSE","s",[]]`)).toStrictEqual(["EOSE", "s", []]);
    expect(parseRelayMessage(`["EOSE","s","x"]`)).toStrictEqual(["EOSE", "s"]);
    expect(parseRelayMessage(`["EOSE","s",["more",1]]`)).toStrictEqual(["EOSE", "s"]);
    // NIP-01 CLOSED `<params>`: same rule as OK.
    expect(parseRelayMessage(`["CLOSED","s","rate-limited: slow down","2500"]`)).toStrictEqual([
      "CLOSED",
      "s",
      "rate-limited: slow down",
      "2500",
    ]);
    expect(parseRelayMessage(`["CLOSED","s","bye",5]`)).toStrictEqual(["CLOSED", "s", "bye"]);
    // Every other relay type tolerates trailing elements.
    const event = finalizeEvent({ kind: 1, tags: [], content: "hi", created_at: 1 }, SK_HEX);
    expect(parseRelayMessage(JSON.stringify(["EVENT", "s", event, "x"]))).toStrictEqual([
      "EVENT",
      "s",
      event,
    ]);
    expect(parseRelayMessage(`["NOTICE","a","b"]`)).toStrictEqual(["NOTICE", "a"]);
    expect(parseRelayMessage(`["AUTH","c",true]`)).toStrictEqual(["AUTH", "c"]);
    expect(parseRelayMessage(`["COUNT","s",{"count":3},"x"]`)).toStrictEqual([
      "COUNT",
      "s",
      { count: 3 },
    ]);
    expect(parseRelayMessage(`["NEG-MSG","s","aabb",7]`)).toStrictEqual(["NEG-MSG", "s", "aabb"]);
    // NIP-77 NEG-ERR tolerates an optional 4th element, not surfaced.
    expect(parseRelayMessage(`["NEG-ERR","s","blocked: too big",100000]`)).toStrictEqual([
      "NEG-ERR",
      "s",
      "blocked: too big",
    ]);
  });

  test("parseRelayMessage still rejects malformed required elements", () => {
    const id = "ab".repeat(32);
    expect(() => parseRelayMessage(`["OK","${id}","true",""]`)).toThrow(MessageError);
    expect(() => parseRelayMessage(`["OK","${id}",true]`)).toThrow(MessageError);
    expect(() => parseRelayMessage(`["OK","${id}","true","","1000"]`)).toThrow(MessageError);
    expect(() => parseRelayMessage(`["EOSE",42,["finish"]]`)).toThrow(MessageError);
    expect(() => parseRelayMessage(`["CLOSED","s",5,"1000"]`)).toThrow(MessageError);
    expect(() => parseRelayMessage(`["EVENT","s"]`)).toThrow(MessageError);
    expect(() => parseRelayMessage(`["UNKNOWN","s"]`)).toThrow(MessageError);
  });

  test("parseClientMessage tolerates trailing elements on fixed-arity types", () => {
    const event = finalizeEvent({ kind: 1, tags: [], content: "hi", created_at: 1 }, SK_HEX);
    const eventJson = JSON.stringify(event);
    expect(parseClientMessage(`["EVENT",${eventJson},{}]`)).toStrictEqual(["EVENT", event]);
    expect(parseClientMessage(`["AUTH",${eventJson},"x"]`)).toStrictEqual(["AUTH", event]);
    expect(parseClientMessage(`["CLOSE","a","b"]`)).toStrictEqual(["CLOSE", "a"]);
    expect(parseClientMessage(`["NEG-OPEN","s",{"kinds":[1]},"aabb","extra"]`)).toStrictEqual([
      "NEG-OPEN",
      "s",
      { kinds: [1] },
      "aabb",
    ]);
    expect(parseClientMessage(`["NEG-MSG","s","aabb",7]`)).toStrictEqual(["NEG-MSG", "s", "aabb"]);
    expect(parseClientMessage(`["NEG-CLOSE","s","x"]`)).toStrictEqual(["NEG-CLOSE", "s"]);
    // The legacy 5-element NEG-OPEN stays rejected: element 3 is not the hex message.
    expect(() => parseClientMessage(`["NEG-OPEN","s",{"kinds":[1]},32,"61"]`)).toThrow(
      MessageError,
    );
    // Malformed required elements still throw.
    expect(() => parseClientMessage(`["CLOSE"]`)).toThrow(MessageError);
    expect(() => parseClientMessage(`["NEG-MSG","s"]`)).toThrow(MessageError);
  });

  test("encodeRelayMessage round-trips OK params, EOSE hints, CLOSED params", () => {
    const id = "ab".repeat(32);
    const ok5: RelayMessage = ["OK", id, false, "rate-limited: x", "1000"];
    expect(JSON.parse(encodeRelayMessage(ok5))).toStrictEqual(ok5);
    const eose3: RelayMessage = ["EOSE", "s", ["finish"]];
    expect(JSON.parse(encodeRelayMessage(eose3))).toStrictEqual(eose3);
    const closed4: RelayMessage = ["CLOSED", "s", "bye", "2500"];
    expect(JSON.parse(encodeRelayMessage(closed4))).toStrictEqual(closed4);
  });

  test("createSubscriptionId validates or generates 8-byte hex", () => {
    expect(createSubscriptionId("sub1")).toBe("sub1");
    expect(() => createSubscriptionId("")).toThrow(MessageError);
    expect(() => createSubscriptionId("x".repeat(SUBSCRIPTION_ID_MAX_CHARS + 1))).toThrow(
      MessageError,
    );
    const generated = createSubscriptionId();
    expect(generated).toMatch(/^[0-9a-f]{16}$/);
    expect(generated).not.toBe(createSubscriptionId());
  });
});

describe("normalizeURL", () => {
  test("rejects non-websocket schemes", () => {
    expect(() => normalizeURL("ftp://x")).toThrow(UrlError);
    expect(() => normalizeURL("ftp://x")).toThrow(/scheme/);
  });

  test("rewrites http(s) and canonicalizes the URL", () => {
    expect(normalizeURL("https://Relay.Example:443/a//b/?z=1&a=2#f")).toBe(
      "wss://relay.example/a/b?a=2&z=1",
    );
    expect(normalizeURL("http://Relay.Example")).toBe("ws://relay.example/");
    expect(normalizeURL("wss://Relay.Example/")).toBe("wss://relay.example/");
    expect(normalizeURL("Relay.Example")).toBe("wss://relay.example/");
  });
});

describe("normalizeRelayUrls", () => {
  test("skips empty/invalid entries and dedupes in first-seen order", () => {
    expect(
      normalizeRelayUrls([
        "",
        "wss://a.example",
        "not a url",
        "wss://a.example/",
        "ftp://x",
        "relay.example",
        "wss://b.example/",
      ]),
    ).toStrictEqual(["wss://a.example/", "wss://relay.example/", "wss://b.example/"]);
  });
});

describe("containsLoneSurrogate", () => {
  test("detects lone surrogates in nested strings and record keys", () => {
    const lone = "\uD800";
    expect(containsLoneSurrogate(lone)).toBe(true);
    expect(containsLoneSurrogate(["ok", [lone]])).toBe(true);
    expect(containsLoneSurrogate({ [lone]: "value" })).toBe(true);
    expect(containsLoneSurrogate({ key: { nested: lone } })).toBe(true);
  });

  test("accepts paired surrogates and non-string values", () => {
    expect(containsLoneSurrogate("paired 𐐷 ok")).toBe(false);
    expect(containsLoneSurrogate(["a", { b: [1, 2] }, null, true, undefined])).toBe(false);
    expect(containsLoneSurrogate({})).toBe(false);
    expect(containsLoneSurrogate(null)).toBe(false);
    expect(containsLoneSurrogate(42)).toBe(false);
  });
});

describe("constantTimeEqual", () => {
  test("compares UTF-8 bytes exactly", () => {
    expect(constantTimeEqual("hunter2", "hunter2")).toBe(true);
    expect(constantTimeEqual("hunter2", "hunter3")).toBe(false);
    expect(constantTimeEqual("sé𝄞", "sé𝄞")).toBe(true);
    expect(constantTimeEqual("sé𝄞", "sé𝄟")).toBe(false);
  });

  test("rejects different lengths and handles empty strings", () => {
    expect(constantTimeEqual("secret", "secretx")).toBe(false);
    expect(constantTimeEqual("secretx", "secret")).toBe(false);
    expect(constantTimeEqual("", "")).toBe(true);
    expect(constantTimeEqual("", "x")).toBe(false);
  });
});

describe("hasLoneSurrogate", () => {
  test("detects a trailing high surrogate", () => {
    expect(hasLoneSurrogate("ok\uD800")).toBe(true);
  });

  test("detects a leading low surrogate", () => {
    expect(hasLoneSurrogate("\uDFFFok")).toBe(true);
  });

  test("accepts a valid surrogate pair", () => {
    expect(hasLoneSurrogate("a 🚀 b")).toBe(false);
    expect(hasLoneSurrogate("🚀")).toBe(false);
  });
});

// F2 regression: core parse errors never echo input.
describe("core errors never echo input", () => {
  test("relay URL with marker scheme and invalid URL", () => {
    for (const input of ["secretmarker123x://relay.example", "wss://secretmarker123 example"]) {
      let error: unknown;
      try {
        normalizeURL(input);
      } catch (error_) {
        error = error_;
      }
      expect(error).toBeInstanceOf(Error);
      expectNoSecretLeak(error, ["secretmarker123"]);
    }
  });

  test("credential-bearing relay and connection strings do not leak secrets", () => {
    expect.hasAssertions();
    const secret = "hunter2secret";
    const inputs = [
      `wss://user:${secret}@host invalid`,
      "nsec1mistyped secret",
      `bunker://abc?secret=${secret}`,
    ];
    for (const input of inputs) {
      let error: unknown;
      try {
        normalizeURL(input);
      } catch (error_) {
        error = error_;
      }
      expectNoSecretLeak(error, [secret, input]);
    }
  });

  test("unknown message types with marker", () => {
    for (const parse of [parseClientMessage, parseRelayMessage]) {
      let error: unknown;
      try {
        parse(JSON.stringify(["SECRETTYPE", "SECRETMARKER123"]));
      } catch (error_) {
        error = error_;
      }
      expect(error).toBeInstanceOf(Error);
      expectNoSecretLeak(error, ["SECRETMARKER123", "SECRETTYPE"]);
    }
  });
});

describe("lone surrogate JSON rejection (F-13)", () => {
  test("relay frames with lone surrogates are rejected", () => {
    const shapes = [
      String.raw`["NOTICE","\ud800"]`,
      String.raw`["EOSE","\ud800"]`,
      `["OK","${"ab".repeat(32)}",true,"\\ud800"]`,
      String.raw`["CLOSED","s","\ud800"]`,
      String.raw`["AUTH","\ud800"]`,
      String.raw`["NOTICE","\uD800"]`,
      String.raw`["NOTICE","\udc00"]`,
      String.raw`["EVENT","s",{"id":"00","x":"\ud800"}]`,
    ];
    for (const raw of shapes) {
      expect(() => parseRelayMessage(raw)).toThrow("not valid JSON");
    }
  });

  test("client frames with lone surrogates are rejected", () => {
    const shapes = [
      String.raw`["REQ","s",{"kinds":[1],"x":"\ud800"}]`,
      String.raw`["REQ","s",{"#t":["\ud800"]}]`,
      String.raw`["REQ","s",{"search":"\ud800"}]`,
    ];
    for (const raw of shapes) {
      expect(() => parseClientMessage(raw)).toThrow("not valid JSON");
    }
  });

  test("literal lone surrogate in the raw text is rejected", () => {
    const literal = `["NOTICE","${String.fromCodePoint(0xd800)}"]`;
    expect(() => parseRelayMessage(literal)).toThrow("not valid JSON");
  });

  test("controls accepted: pairs, escaped backslash, literal emoji", () => {
    expect(parseRelayMessage(String.raw`["NOTICE","\ud83d\ude00"]`)).toStrictEqual([
      "NOTICE",
      "😀",
    ]);
    expect(parseRelayMessage(String.raw`["NOTICE","\uD83D\uDE00"]`)).toStrictEqual([
      "NOTICE",
      "😀",
    ]);
    expect(parseRelayMessage(String.raw`["NOTICE","\\ud800"]`)).toStrictEqual([
      "NOTICE",
      String.raw`\ud800`,
    ]);
    expect(parseRelayMessage('["NOTICE","a😀b"]')).toStrictEqual(["NOTICE", "a😀b"]);
  });

  test("hasLoneSurrogate fallback agrees with native isWellFormed", () => {
    // The native branch never runs `hasLoneSurrogate` on platforms with
    // `String.prototype.isWellFormed`; asserting exact expectations over
    // literal inputs covers the fallback's logic on Node.
    const high = String.fromCodePoint(0xd800);
    const low = String.fromCodePoint(0xdc00);
    const cases: Array<[string, boolean]> = [
      ["plain ascii", false],
      [String.fromCodePoint(0x1f600), false],
      [high, true],
      [low, true],
      [`a${high}b`, true],
      [`a${low}b`, true],
      [`${high}${high}`, true],
      [`${low}${high}`, true],
      [`${high}${low}`, false],
      [`trailing ${high}`, true],
      ["", false],
    ];
    for (const [value, expected] of cases) {
      expect(hasLoneSurrogate(value)).toBe(expected);
    }
  });

  test("hasLoneSurrogateJson fast path vs slow path", async () => {
    const { hasLoneSurrogateJson } = await import("../src/core/util.ts");
    expect(hasLoneSurrogateJson('["NOTICE","hi"]', ["NOTICE", "hi"])).toBe(false);
    const literalLone = `["NOTICE","${String.fromCodePoint(0xd800)}"]`;
    expect(hasLoneSurrogateJson(literalLone, null)).toBe(true);
    expect(hasLoneSurrogateJson(String.raw`["NOTICE","\ud800"]`, ["NOTICE", "\uD800"])).toBe(true);
    expect(hasLoneSurrogateJson(String.raw`["NOTICE","\ud83d\ude00"]`, ["NOTICE", "😀"])).toBe(
      false,
    );
    expect(
      hasLoneSurrogateJson(String.raw`["NOTICE","\\ud800"]`, ["NOTICE", String.raw`\ud800`]),
    ).toBe(false);
  });
});

describe("onAbort", () => {
  test("an already-aborted signal fires the listener once in a microtask", async () => {
    const controller = new AbortController();
    controller.abort();
    let calls = 0;
    onAbort(controller.signal, () => {
      calls += 1;
    });
    expect(calls).toBe(0);
    await Promise.resolve();
    expect(calls).toBe(1);
    await Promise.resolve();
    expect(calls).toBe(1);
  });

  test("disposing an already-aborted registration before the microtask prevents the listener", async () => {
    const controller = new AbortController();
    controller.abort();
    let calls = 0;
    const dispose = onAbort(controller.signal, () => {
      calls += 1;
    });
    dispose();
    await Promise.resolve();
    expect(calls).toBe(0);
  });

  test("a later abort fires synchronously once and a later disposer is a no-op", () => {
    const controller = new AbortController();
    let calls = 0;
    const dispose = onAbort(controller.signal, () => {
      calls += 1;
    });
    controller.abort();
    expect(calls).toBe(1);
    dispose();
    dispose();
    expect(calls).toBe(1);
  });

  test("disposing before a later abort removes the listener", () => {
    const controller = new AbortController();
    let calls = 0;
    const dispose = onAbort(controller.signal, () => {
      calls += 1;
    });
    dispose();
    controller.abort();
    expect(calls).toBe(0);
  });
});
