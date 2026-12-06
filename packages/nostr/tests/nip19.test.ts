import { hexToBytes } from "@noble/hashes/utils.js";
import { bech32 } from "@scure/base";
import { describe, expect, test } from "vite-plus/test";

import { HexError } from "../src/core/error.ts";
import { bytesToHex, utf8Encoder } from "../src/core/util.ts";
import {
  Bech32MaxSize,
  getPublicKey,
  Nip19Error,
  naddrEncode,
  neventEncode,
  nip19Decode,
  noteEncode,
  nprofileEncode,
  npubEncode,
  nsecEncode,
  SecretKey,
} from "../src/index.ts";
import type {
  AddressPointer,
  DecodedResult,
  EventPointer,
  ProfilePointer,
} from "../src/nips/nip19.ts";
import { decode as nip19EntityDecode } from "../src/nips/nip19.ts";
import { isNostrURI, Nip21Error, parseNostrURI } from "../src/nips/nip21.ts";

// secp256k1 group order and its neighbors, for nsec scalar checks.
const NSEC_MAX_HEX = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
const NSEC_ORDER_HEX = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const NSEC_ABOVE_ORDER_HEX = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142";

const nsecBytes = (r: DecodedResult): Uint8Array => {
  if (r.type !== "nsec") {
    throw new Error(`expected nsec, got ${r.type}`);
  }
  return r.data;
};

const npubHex = (r: DecodedResult): string => {
  if (r.type !== "npub") {
    throw new Error(`expected npub, got ${r.type}`);
  }
  return r.data;
};

const nprofileData = (r: DecodedResult): ProfilePointer => {
  if (r.type !== "nprofile") {
    throw new Error(`expected nprofile, got ${r.type}`);
  }
  return r.data;
};

const neventData = (r: DecodedResult): EventPointer => {
  if (r.type !== "nevent") {
    throw new Error(`expected nevent, got ${r.type}`);
  }
  return r.data;
};

const naddrData = (r: DecodedResult): AddressPointer => {
  if (r.type !== "naddr") {
    throw new Error(`expected naddr, got ${r.type}`);
  }
  return r.data;
};

describe("nip19", () => {
  test("nsec / npub / note round-trip", () => {
    const sk = SecretKey.generate();
    const nsec = nsecEncode(sk.bytes);
    expect(nsec).toMatch(/^nsec1/);
    const decoded = nip19Decode(nsec);
    expect(decoded.type).toBe("nsec");
    expect([...nsecBytes(decoded)]).toStrictEqual([...sk.bytes]);

    const pk = getPublicKey(sk);
    const npub = npubEncode(pk);
    expect(nip19Decode(npub)).toStrictEqual({ type: "npub", data: pk });

    const note = noteEncode(pk);
    expect(nip19Decode(note)).toStrictEqual({ type: "note", data: pk });
  });

  test("npub/note/nsec reject payloads that are not 32 bytes", () => {
    const short = bech32.encode("npub", bech32.toWords(new Uint8Array(16)), 1000);
    expect(() => nip19Decode(short)).toThrow(/32 bytes/);
  });

  test("nprofile / nevent / naddr round-trip", () => {
    const pk = getPublicKey(SecretKey.generate());
    const relays = ["wss://relay.example.com", "wss://nostr.banana.com"];

    const nprofile = nprofileEncode({ pubkey: pk, relays });
    const profile = nip19Decode(nprofile);
    expect(profile.type).toBe("nprofile");
    const profileData = nprofileData(profile);
    expect(profileData.pubkey).toBe(pk);
    expect(profileData.relays).toStrictEqual(expect.arrayContaining(relays));

    const nevent = neventEncode({ id: pk, relays, kind: 1, author: pk });
    const event = nip19Decode(nevent);
    expect(event.type).toBe("nevent");
    const eventData = neventData(event);
    expect(eventData.id).toBe(pk);
    expect(eventData.kind).toBe(1);
    expect(eventData.author).toBe(pk);

    const naddr = naddrEncode({
      identifier: "banana",
      pubkey: pk,
      kind: 30023,
      relays,
    });
    const addr = nip19Decode(naddr);
    expect(addr.type).toBe("naddr");
    const addrData = naddrData(addr);
    expect(addrData.identifier).toBe("banana");
    expect(addrData.kind).toBe(30023);
    expect(addrData.pubkey).toBe(pk);
  });

  test("nostr: URI prefix parses via nip21; invalid input throws", () => {
    const pk = getPublicKey(SecretKey.generate());
    const npub = npubEncode(pk);
    expect(parseNostrURI(`nostr:${npub}`).decoded.type).toBe("npub");
    expect(isNostrURI("not-a-code")).toBe(false);
    expect(() => parseNostrURI("not-a-code")).toThrow(Nip21Error);
  });

  test("nostr:nsec is rejected but bare nsec still decodes", () => {
    const sk = SecretKey.generate();
    const nsec = nsecEncode(sk.bytes);
    expect(isNostrURI(`nostr:${nsec}`)).toBe(false);
    expect(() => parseNostrURI(`nostr:${nsec}`)).toThrow(Nip21Error);
    const bare = nip19Decode(nsec);
    expect(bare.type).toBe("nsec");
  });
});

describe("nip19 spec examples", () => {
  test("npub / nsec examples decode and re-encode", () => {
    const npub = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
    const pk = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
    expect(nip19Decode(npub)).toStrictEqual({ type: "npub", data: pk });
    expect(npubEncode(pk)).toBe(npub);

    const nsec = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
    const sk = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa";
    const decoded = nip19Decode(nsec);
    expect(decoded.type).toBe("nsec");
    expect(bytesToHex(nsecBytes(decoded))).toBe(sk);
    expect(nsecEncode(hexToBytes(sk))).toBe(nsec);
  });

  test("nprofile example decodes pubkey and both relays", () => {
    const nprofile =
      "nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gpp4mhxue69uhhytnc9e3k7mgpz4mhxue69uhkg6nzv9ejuumpv34kytnrdaksjlyr9p";
    const decoded = nip19Decode(nprofile);
    expect(decoded.type).toBe("nprofile");
    const decodedData = nprofileData(decoded);
    expect(decodedData.pubkey).toBe(
      "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
    );
    expect(decodedData.relays).toStrictEqual(["wss://r.x.com", "wss://djbas.sadkb.com"]);
  });
});

describe("issue #130 encoder validation", () => {
  const pk = getPublicKey(SecretKey.generate());

  test("hex inputs are validated and normalized to lowercase", () => {
    const decoded = nip19Decode(npubEncode(pk.toUpperCase()));
    expect(decoded.type).toBe("npub");
    expect(npubHex(decoded)).toBe(pk);
    expect(() => npubEncode("nothex")).toThrow(HexError);
    expect(() => noteEncode("ab")).toThrow(HexError);
    expect(() => nprofileEncode({ pubkey: "zz" })).toThrow(HexError);
    expect(() => neventEncode({ id: "xyz" })).toThrow(HexError);
    expect(() => neventEncode({ id: pk, author: "nope" })).toThrow(HexError);
    expect(() => naddrEncode({ kind: 1, identifier: "x", pubkey: "0" })).toThrow(HexError);
  });

  test("nsecEncode requires exactly 32 bytes", () => {
    expect(() => nsecEncode(new Uint8Array(16))).toThrow(HexError);
    expect(() => nsecEncode(new Uint8Array(33))).toThrow(HexError);
    const decoded = nip19Decode(nsecEncode(new Uint8Array(32).fill(7)));
    expect(decoded.type).toBe("nsec");
  });

  test("kind must be a NIP-01 integer in 0..65535", () => {
    expect(() => naddrEncode({ kind: -1, identifier: "x", pubkey: pk })).toThrow(Nip19Error);
    expect(() => naddrEncode({ kind: 65536, identifier: "x", pubkey: pk })).toThrow(Nip19Error);
    expect(() => naddrEncode({ kind: 2 ** 32, identifier: "x", pubkey: pk })).toThrow(Nip19Error);
    expect(() => naddrEncode({ kind: 1.5, identifier: "x", pubkey: pk })).toThrow(Nip19Error);
    expect(() => neventEncode({ id: pk, kind: 65536 })).toThrow(Nip19Error);
    expect(naddrEncode({ kind: 0xffff, identifier: "x", pubkey: pk })).toMatch(/^naddr1/);
    const tlv = (t: number, v: number[]) => [t, v.length, ...v];
    // A decoded kind above 65535 is rejected on both nevent and naddr.
    const badKind = [0x00, 0x01, 0x00, 0x00]; // 65536
    const nevent = bech32.encode(
      "nevent",
      bech32.toWords(new Uint8Array([...tlv(0, [...hexToBytes(pk)]), ...tlv(3, badKind)])),
      Bech32MaxSize,
    );
    expect(() => nip19Decode(nevent)).toThrow(Nip19Error);
    const naddr = bech32.encode(
      "naddr",
      bech32.toWords(
        new Uint8Array([
          ...tlv(0, [...utf8Encoder.encode("x")]),
          ...tlv(2, [...hexToBytes(pk)]),
          ...tlv(3, badKind),
        ]),
      ),
      Bech32MaxSize,
    );
    expect(() => nip19Decode(naddr)).toThrow(Nip19Error);
  });

  test("decoded nsec must be a valid secp256k1 scalar", () => {
    const encode = (bytes: Uint8Array) =>
      bech32.encode("nsec", bech32.toWords(bytes), Bech32MaxSize);
    // All-zero scalar and the curve order itself are rejected.
    expect(() => nip19Decode(encode(new Uint8Array(32)))).toThrow(Nip19Error);
    expect(() => nip19Decode(encode(hexToBytes(NSEC_ORDER_HEX)))).toThrow(Nip19Error);
    expect(() => nip19Decode(encode(hexToBytes(NSEC_ABOVE_ORDER_HEX)))).toThrow(Nip19Error);
    // n - 1 still decodes.
    const decoded = nip19Decode(encode(hexToBytes(NSEC_MAX_HEX)));
    expect(decoded.type).toBe("nsec");
  });

  test("TLV values over 255 bytes throw Nip19Error", () => {
    const longRelay = `wss://${"a".repeat(300)}`;
    expect(() => nprofileEncode({ pubkey: pk, relays: [longRelay] })).toThrow(Nip19Error);
    expect(() => naddrEncode({ kind: 30023, identifier: "x".repeat(300), pubkey: pk })).toThrow(
      Nip19Error,
    );
  });
});

/* oxlint-disable vitest/no-conditional-in-test -- corrupting the checksum needs a char swap */
// F2 regression: decode/parse errors never echo input text or bytes.
function expectNoLeak(error: unknown, secrets: string[]): void {
  const err = error as Error & { cause?: unknown };
  const serialized = JSON.stringify(error, Object.getOwnPropertyNames(error));
  for (const secret of secrets) {
    expect(err.message, `message leaks: ${err.message}`).not.toContain(secret);
    expect(String(error)).not.toContain(secret);
    expect(String(err.cause)).not.toContain(secret);
    expect(serialized).not.toContain(secret);
  }
}

describe("nip19 errors never echo input", () => {
  test.each([
    [
      "corrupted nsec",
      () => {
        const nsec = nsecEncode(new Uint8Array(32).fill(7));
        return nsec.slice(0, -1) + (nsec.endsWith("q") ? "p" : "q");
      },
    ],
    ["truncated nsec", () => nsecEncode(new Uint8Array(32).fill(7)).slice(0, -8)],
    [
      "corrupted npub",
      () => {
        const npub = npubEncode("ab".repeat(32));
        return npub.slice(0, -1) + (npub.endsWith("q") ? "p" : "q");
      },
    ],
    [
      "corrupted nprofile",
      () => {
        const np = nprofileEncode({ pubkey: "ab".repeat(32), relays: ["wss://r.example"] });
        return np.slice(0, -1) + (np.endsWith("q") ? "p" : "q");
      },
    ],
    ["unknown prefix", () => "nunknown1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"],
  ])("%s", (_name, build) => {
    const input = build();
    let error: unknown;
    try {
      nip19EntityDecode(input);
    } catch (error_) {
      error = error_;
    }
    expect(error).toBeInstanceOf(Error);
    expectNoLeak(error, [input.slice(5), input.slice(5, 40)]);
  });

  test("unknown prefix error does not echo the prefix", () => {
    const input = "nsecretmarkerqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    let error: unknown;
    try {
      nip19EntityDecode(input);
    } catch (error_) {
      error = error_;
    }
    expect(error).toBeInstanceOf(Error);
    expectNoLeak(error, ["nsecretmarker"]);
  });
});
