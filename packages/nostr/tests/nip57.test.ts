import { sha256 } from "@noble/hashes/sha2.js";
import { bech32 } from "@scure/base";
import { describe, expect, test } from "vite-plus/test";

import { utf8Encoder } from "../src/core/util.ts";
import { EventBuilder, EventValidationError, Keys, Kind, hexToBytes } from "../src/index.ts";
import type { Event, Tag } from "../src/index.ts";
import {
  makeZapRequest,
  parseBolt11,
  parseZapRequestFromReceipt,
  validateZapReceipt,
} from "../src/nips/nip57.ts";

const keys = Keys.generate();
const relays = ["wss://a.example", "wss://b.example"] as const;

describe("makeZapRequest", () => {
  test("profile zap: kind, p, amount, comment, no e/k/a", () => {
    const before = Math.floor(Date.now() / 1000);
    const zr = makeZapRequest({
      pubkey: keys.publicKey,
      amount: 21000,
      relays,
      comment: "Zap!",
    });
    const after = Math.floor(Date.now() / 1000);

    expect(zr.kind).toBe(Kind.ZapRequest);
    expect(zr.kind).toBe(9734);
    expect(zr.content).toBe("Zap!");
    expect(zr.created_at).toBeGreaterThanOrEqual(before);
    expect(zr.created_at).toBeLessThanOrEqual(after);
    expect(zr.tags).toStrictEqual([
      ["p", keys.publicKey],
      ["amount", "21000"],
      ["relays", "wss://a.example", "wss://b.example"],
    ]);
    expect(zr.tags.some((t) => t[0] === "e")).toBe(false);
    expect(zr.tags.some((t) => t[0] === "k")).toBe(false);
    expect(zr.tags.some((t) => t[0] === "a")).toBe(false);
    expect(zr.tags.some((t) => t[0] === "lnurl")).toBe(false);
  });

  test("profile zap omits comment as empty content", () => {
    const zr = makeZapRequest({
      pubkey: keys.publicKey,
      amount: 1,
      relays: ["wss://r.example"],
    });
    expect(zr.content).toBe("");
  });

  test("relays is a single tag with one or more URLs", () => {
    const zr = makeZapRequest({
      pubkey: keys.publicKey,
      amount: 1000,
      relays,
    });
    const relayTags = zr.tags.filter((t) => t[0] === "relays");
    expect(relayTags).toHaveLength(1);
    expect(relayTags[0]).toStrictEqual(["relays", "wss://a.example", "wss://b.example"]);
    expect(relayTags[0]![1]).toBeTypeOf("string");
  });

  test("rejects non-positive and unsafe amounts", () => {
    for (const amount of [0, -5, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN]) {
      expect(() => makeZapRequest({ pubkey: keys.publicKey, amount, relays })).toThrow(
        EventValidationError,
      );
    }
  });

  test("empty relays throws", () => {
    expect(() => makeZapRequest({ pubkey: keys.publicKey, amount: 1, relays: [] })).toThrow(
      EventValidationError,
    );
    expect(() => makeZapRequest({ pubkey: keys.publicKey, amount: 1, relays: [] })).toThrow(
      /relays tag requires one or more URLs/,
    );
  });

  test("event zap: e, k, p from event.pubkey; no a on kind 1", () => {
    const event = EventBuilder.textNote("hi").signWithKeys(keys);
    const zr = makeZapRequest({
      event,
      amount: 1000,
      relays: ["wss://r.example"],
    });

    expect(zr.kind).toBe(Kind.ZapRequest);
    expect(zr.content).toBe("");
    expect(zr.tags).toStrictEqual([
      ["p", event.pubkey],
      ["amount", "1000"],
      ["relays", "wss://r.example"],
      ["e", event.id],
      ["k", "1"],
    ]);
  });

  test("replaceable event does not add a tag", () => {
    const event = EventBuilder.metadata({ name: "alice" }).signWithKeys(keys);
    const zr = makeZapRequest({ event, amount: 21, relays: ["wss://r.example"] });
    expect(zr.tags.some((t) => t[0] === "a")).toBe(false);
    expect(zr.tags).toContainEqual(["e", event.id]);
    expect(zr.tags).toContainEqual(["k", "0"]);
  });

  test("addressable event adds a tag kind:pubkey:d", () => {
    const event = new EventBuilder(30023, "article").tag(["d", "hello"]).signWithKeys(keys);
    const zr = makeZapRequest({ event, amount: 21, relays: ["wss://r.example"] });
    expect(zr.tags).toContainEqual(["a", `30023:${event.pubkey}:hello`]);
    expect(zr.tags).toContainEqual(["e", event.id]);
    expect(zr.tags).toContainEqual(["k", "30023"]);
  });

  test("addressable event without d throws", () => {
    const event = new EventBuilder(30023, "article").signWithKeys(keys);
    expect(() => makeZapRequest({ event, amount: 21, relays: ["wss://r.example"] })).toThrow(
      EventValidationError,
    );
    expect(() => makeZapRequest({ event, amount: 21, relays: ["wss://r.example"] })).toThrow(
      /d tag not found/,
    );
  });

  test("addressable event with empty d emits a", () => {
    const event = new EventBuilder(30023, "article").tag(["d", ""]).signWithKeys(keys);
    const zr = makeZapRequest({ event, amount: 21, relays: ["wss://r.example"] });
    expect(zr.tags).toContainEqual(["a", `30023:${event.pubkey}:`]);
    expect(zr.tags).toContainEqual(["e", event.id]);
    expect(zr.tags).toContainEqual(["k", "30023"]);
  });

  test("p and e hex slots are lowercase", () => {
    const profile = makeZapRequest({
      pubkey: keys.publicKey.toUpperCase(),
      amount: 1,
      relays: ["wss://r.example"],
    });
    expect(profile.tags[0]).toStrictEqual(["p", keys.publicKey]);
    expect(profile.tags[0]![1]).not.toBe(keys.publicKey.toUpperCase());

    const event = EventBuilder.textNote("hi").signWithKeys(keys);
    const zr = makeZapRequest({
      event: { ...event, id: event.id.toUpperCase(), pubkey: event.pubkey.toUpperCase() },
      amount: 21,
      relays: ["wss://r.example"],
    });
    expect(zr.tags).toContainEqual(["p", event.pubkey]);
    expect(zr.tags).toContainEqual(["e", event.id]);
    expect(hasTagValue(zr.tags, "p", event.pubkey.toUpperCase())).toBe(false);
    expect(hasTagValue(zr.tags, "e", event.id.toUpperCase())).toBe(false);
  });

  test("optional lnurl tag", () => {
    const lnurl =
      "lnurl1dp68gurn8ghj7um5v93kketj9ehx2amn9uh8wetvdskkkmn0wahz7mrww4excup0dajx2mrv92x9xp";
    const zr = makeZapRequest({
      pubkey: keys.publicKey,
      amount: 21000,
      relays: ["wss://r.example"],
      lnurl,
    });
    expect(zr.tags).toContainEqual(["lnurl", lnurl]);
  });
});

// NIP-57 Appendix E (nips/57.md). Full invoice — not a 90-char stub.
const APPENDIX_E_INVOICE =
  "lnbc10u1p3unwfusp5t9r3yymhpfqculx78u027lxspgxcr2n2987mx2j55nnfs95nxnzqpp5jmrh92pfld78spqs78v9euf2385t83uvpwk9ldrlvf6ch7tpascqhp5zvkrmemgth3tufcvflmzjzfvjt023nazlhljz2n9hattj4f8jq8qxqyjw5qcqpjrzjqtc4fc44feggv7065fqe5m4ytjarg3repr5j9el35xhmtfexc42yczarjuqqfzqqqqqqqqlgqqqqqqgq9q9qxpqysgq079nkq507a5tw7xgttmj4u990j7wfggtrasah5gd4ywfr2pjcn29383tphp4t48gquelz9z78p4cq7ml3nrrphw5w6eckhjwmhezhnqpy6gyf0";

const APPENDIX_E_DESCRIPTION =
  '{"pubkey":"97c70a44366a6535c145b333f973ea86dfdc2d7a99da618c40c64705ad98e322","content":"","id":"d9cc14d50fcb8c27539aacf776882942c1a11ea4472f8cdec1dea82fab66279d","created_at":1674164539,"sig":"77127f636577e9029276be060332ea565deaf89ff215a494ccff16ae3f757065e2bc59b2e8c113dd407917a010b3abd36c8d7ad84c0e3ab7dab3a0b0caa9835d","kind":9734,"tags":[["e","3624762a1274dd9636e0c552b53086d70bc88c165bc4dc0f9e836a1eaf86c3b8"],["p","32e1827635450ebb3c5a7d12c1f8e7b2b514439ac10a67eef3d9fd9c5c68e245"],["relays","wss://relay.damus.io","wss://nostr-relay.wlvs.space","wss://nostr.fmt.wiz.biz","wss://relay.nostr.bg","wss://nostr.oxtr.dev","wss://nostr.v0l.io","wss://brb.io","wss://nostr.bitcoiner.social","ws://monad.jb55.com:8080","wss://relay.snort.social"]]}';

const APPENDIX_E_PREIMAGE = "5d006d2cf1e73c7148e7519a4c68adc81642ce0e25a432b2434c99f97344c15f";

// BOLT11 spec examples (lightning/bolts 11-payment-encoding.md): no amount, `d` description,
// timestamp 1496314658, no `x`.
const DONATION_INVOICE =
  "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";

// BOLT11 spec example: 2500u, `d` = '1 cup coffee', `x` = 60, timestamp 1496314658.
const COFFEE_INVOICE =
  "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";
const LNURL =
  "lnurl1dp68gurn8ghj7um5v93kketj9ehx2amn9uh8wetvdskkkmn0wahz7mrww4excup0dajx2mrv92x9xp";

const hasTagValue = (tags: ReadonlyArray<Tag>, name: string, value: string): boolean =>
  tags.some((t) => t[0] === name && t[1] === value);

const rewriteTagValue = (tag: Tag, name: string, value: string): Tag =>
  tag[0] === name ? [name, value] : tag;

function taggedFieldWords(type: number, dataWords: ReadonlyArray<number>): number[] {
  return [type, Math.trunc(dataWords.length / 32), dataWords.length % 32, ...dataWords];
}

function taggedField(type: number, data: Uint8Array): number[] {
  return taggedFieldWords(type, bech32.toWords(data));
}

function intToWords(value: number): number[] {
  const words: number[] = [];
  let remaining = value;
  do {
    words.unshift(remaining % 32);
    remaining = Math.trunc(remaining / 32);
  } while (remaining > 0);
  return words;
}

function encodeBolt11(
  hrp: string,
  fields: {
    paymentHash?: Uint8Array;
    descriptionHash?: Uint8Array;
    description?: Uint8Array;
    expiry?: number;
    timestamp?: number;
  },
): string {
  const words = intToWords(fields.timestamp ?? 0);
  while (words.length < 7) {
    words.unshift(0);
  }
  if (fields.paymentHash) {
    words.push(...taggedField(1, fields.paymentHash));
  }
  if (fields.description) {
    words.push(...taggedField(13, fields.description));
  }
  if (fields.descriptionHash) {
    words.push(...taggedField(23, fields.descriptionHash));
  }
  if (fields.expiry !== undefined) {
    words.push(...taggedFieldWords(6, intToWords(fields.expiry)));
  }
  // BOLT11 data part ends with 104 5-bit words of secp256k1 signature.
  for (let i = 0; i < 104; i++) {
    words.push(0);
  }
  return bech32.encode(hrp, words, false);
}

function signedZapRequest(opts?: { amount?: number; lnurl?: string; extraTags?: Tag[] }): {
  request: Event;
  json: string;
} {
  const payer = Keys.generate();
  const builder = new EventBuilder(Kind.ZapRequest, "")
    .tag(["p", keys.publicKey])
    .tag(["relays", "wss://r.example"]);
  if (opts?.amount !== undefined) {
    builder.tag(["amount", String(opts.amount)]);
  }
  if (opts?.lnurl !== undefined) {
    builder.tag(["lnurl", opts.lnurl]);
  }
  if (opts?.extraTags) {
    builder.tags(opts.extraTags);
  }
  const request = builder.signWithKeys(payer);
  return { request, json: JSON.stringify(request) };
}

function signedReceipt(provider: Keys, tags: Tag[]): Event {
  return new EventBuilder(Kind.Zap, "").tags(tags).signWithKeys(provider);
}

function receiptFor(
  provider: Keys,
  request: Event,
  json: string,
  extra?: { invoice?: string; preimage?: string; extraTags?: Tag[] },
): Event {
  const paymentHash = sha256(hexToBytes(APPENDIX_E_PREIMAGE));
  const invoice =
    extra?.invoice ??
    encodeBolt11("lnbc10u", {
      paymentHash,
      descriptionHash: sha256(utf8Encoder.encode(json)),
    });
  const tags: Tag[] = [
    ["p", request.tags.find((t) => t[0] === "p")![1]!],
    ["bolt11", invoice],
    ["description", json],
  ];
  if (extra?.preimage === undefined) {
    tags.push(["preimage", APPENDIX_E_PREIMAGE]);
  } else {
    tags.push(["preimage", extra.preimage]);
  }
  if (extra?.extraTags) {
    tags.push(...extra.extraTags);
  }
  return signedReceipt(provider, tags);
}

describe("parseBolt11", () => {
  test("Appendix E invoice: 1_000_000 msat and payment hash (full string, not a 90-char stub)", () => {
    expect(APPENDIX_E_INVOICE.length).toBeGreaterThan(90);
    const fields = parseBolt11(APPENDIX_E_INVOICE);
    expect(fields?.amountMsats).toBe(1_000_000);
    expect(fields?.descriptionHash?.length).toBe(32);
    expect(fields?.paymentHash).toStrictEqual(sha256(hexToBytes(APPENDIX_E_PREIMAGE)));
  });

  test("descriptionHash is sha256 of the description TAG STRING", () => {
    const tagHash = sha256(utf8Encoder.encode(APPENDIX_E_DESCRIPTION));
    const paymentHash = sha256(hexToBytes(APPENDIX_E_PREIMAGE));
    const invoice = encodeBolt11("lnbc10u", { paymentHash, descriptionHash: tagHash });
    const fields = parseBolt11(invoice);
    expect(fields?.descriptionHash).toStrictEqual(tagHash);
    expect(fields?.amountMsats).toBe(1_000_000);
    expect(fields?.paymentHash).toStrictEqual(paymentHash);
  });

  test("spec vector: description, timestamp and default expiry", () => {
    const fields = parseBolt11(DONATION_INVOICE);
    expect(fields?.description).toBe("Please consider supporting this project");
    expect(fields?.timestamp).toBe(1_496_314_658);
    expect(fields?.expiry).toBe(3600);
    expect(fields?.amountMsats).toBeUndefined();
    expect(fields?.paymentHash).toStrictEqual(
      hexToBytes("0001020304050607080900010203040506070809000102030405060708090102"),
    );
  });

  test("spec vector: amount, description and explicit expiry", () => {
    const fields = parseBolt11(COFFEE_INVOICE);
    expect(fields?.amountMsats).toBe(250_000_000);
    expect(fields?.description).toBe("1 cup coffee");
    expect(fields?.timestamp).toBe(1_496_314_658);
    expect(fields?.expiry).toBe(60);
  });

  test("h-only invoice has no description but keeps timestamp and expiry", () => {
    const fields = parseBolt11(APPENDIX_E_INVOICE);
    expect(fields?.description).toBeUndefined();
    expect(fields?.descriptionHash?.length).toBe(32);
    expect(fields?.timestamp).toBe(1_674_164_540);
    expect(fields?.expiry).toBe(604_800);
  });

  test("invalid UTF-8 description is omitted, not fatal", () => {
    const invoice = encodeBolt11("lnbc10u", {
      paymentHash: hexToBytes(APPENDIX_E_PREIMAGE),
      description: new Uint8Array([0xff, 0xfe, 0xfd]),
      timestamp: 1_700_000_000,
      expiry: 120,
    });
    const fields = parseBolt11(invoice);
    expect(fields?.paymentHash).toStrictEqual(hexToBytes(APPENDIX_E_PREIMAGE));
    expect(fields?.description).toBeUndefined();
    expect(fields?.timestamp).toBe(1_700_000_000);
    expect(fields?.expiry).toBe(120);
  });

  test("truncated bech32 returns undefined", () => {
    expect(parseBolt11(APPENDIX_E_INVOICE.slice(0, 90))).toBeUndefined();
    expect(parseBolt11("lnbc10u1")).toBeUndefined();
  });

  test("checksum-valid stub without payment hash returns undefined", () => {
    const stub = encodeBolt11("lnbc10u", {});
    expect(stub.length).toBeGreaterThan(8);
    expect(parseBolt11(stub)).toBeUndefined();
    expect(parseBolt11(bech32.encode("lnbc", [0, 0, 0, 0, 0, 0, 0], false))).toBeUndefined();
  });

  test("never throws", () => {
    expect(() => parseBolt11("")).not.toThrow();
    expect(() => parseBolt11("not-an-invoice")).not.toThrow();
    expect(parseBolt11("")).toBeUndefined();
  });
});

describe("parseZapRequestFromReceipt", () => {
  test("signed kind 9734 description round-trips", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const parsed = parseZapRequestFromReceipt(receiptFor(provider, request, json));
    expect(parsed?.kind).toBe(Kind.ZapRequest);
    expect(parsed?.kind).toBe(9734);
    expect(parsed?.id).toBe(request.id);
    expect(parsed?.sig).toBe(request.sig);
  });

  test("official Appendix E description fails verifyEvent", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest();
    const receipt = receiptFor(provider, request, json, { invoice: APPENDIX_E_INVOICE });
    const forged: Event = {
      ...receipt,
      tags: receipt.tags.map((t) => rewriteTagValue(t, "description", APPENDIX_E_DESCRIPTION)),
    };
    expect(parseZapRequestFromReceipt(forged)).toBeUndefined();
  });
});

describe("validateZapReceipt", () => {
  test("matching nostrPubkey is valid", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const receipt = receiptFor(provider, request, json);
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result).toMatchObject({
      valid: true,
      request: { kind: 9734, id: request.id },
      amountMsats: 1_000_000,
    });
  });

  test("wrong nostrPubkey is invalid and does not throw", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const receipt = receiptFor(provider, request, json);
    expect(() => validateZapReceipt(receipt, { nostrPubkey: keys.publicKey })).not.toThrow();
    const result = validateZapReceipt(receipt, { nostrPubkey: keys.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "pubkey mismatch" });
  });

  test("amount mismatch", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 21 });
    const receipt = receiptFor(provider, request, json);
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "amount mismatch" });
  });

  test("request amount with any-amount invoice is amount mismatch", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const paymentHash = sha256(hexToBytes(APPENDIX_E_PREIMAGE));
    const invoice = encodeBolt11("lnbc", {
      paymentHash,
      descriptionHash: sha256(utf8Encoder.encode(json)),
    });
    const receipt = receiptFor(provider, request, json, { invoice });
    const parsed = parseBolt11(invoice);
    expect(parsed).toBeDefined();
    expect("amountMsats" in parsed!).toBe(false);
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "amount mismatch" });
  });

  test("unparseable request amount is amount mismatch", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ extraTags: [["amount", "not-a-number"]] });
    const receipt = receiptFor(provider, request, json);
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "amount mismatch" });
  });

  test("description hash mismatch uses official Appendix E invoice", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const receipt = receiptFor(provider, request, json, { invoice: APPENDIX_E_INVOICE });
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "description hash mismatch" });
  });

  test("bad preimage", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const receipt = receiptFor(provider, request, json, { preimage: "00".repeat(32) });
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "preimage mismatch" });
  });

  test("truncated bech32", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const receipt = receiptFor(provider, request, json, {
      invoice: APPENDIX_E_INVOICE.slice(0, 90),
    });
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "invalid bolt11" });
  });

  test("lnurl mismatch", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000, lnurl: LNURL });
    const receipt = receiptFor(provider, request, json);
    const result = validateZapReceipt(receipt, {
      nostrPubkey: provider.publicKey,
      lnurl: "other",
    });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "lnurl mismatch" });
  });

  test("checksum-valid stub without p/h is invalid bolt11", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const stub = encodeBolt11("lnbc10u", {});
    const receipt = receiptFor(provider, request, json, { invoice: stub });
    const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
    expect(result.valid).toBe(false);
    expect(result).toMatchObject({ reason: "invalid bolt11" });
  });

  test("9734 with two p tags or missing relays is invalid", () => {
    const provider = Keys.generate();
    const twoP = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["p", keys.publicKey]],
    });
    const twoPResult = validateZapReceipt(receiptFor(provider, twoP.request, twoP.json), {
      nostrPubkey: provider.publicKey,
    });
    expect(twoPResult.valid).toBe(false);
    expect(twoPResult).toMatchObject({ reason: "invalid p count" });

    const twoE = signedZapRequest({
      amount: 1_000_000,
      extraTags: [
        ["e", "11".repeat(32)],
        ["e", "22".repeat(32)],
      ],
    });
    const twoEResult = validateZapReceipt(receiptFor(provider, twoE.request, twoE.json), {
      nostrPubkey: provider.publicKey,
    });
    expect(twoEResult.valid).toBe(false);
    expect(twoEResult).toMatchObject({ reason: "too many e tags" });

    const payer = Keys.generate();
    const noRelays = new EventBuilder(Kind.ZapRequest, "")
      .tag(["p", keys.publicKey])
      .tag(["amount", "1000000"])
      .signWithKeys(payer);
    const noRelaysJson = JSON.stringify(noRelays);
    const noRelaysResult = validateZapReceipt(receiptFor(provider, noRelays, noRelaysJson), {
      nostrPubkey: provider.publicKey,
    });
    expect(noRelaysResult.valid).toBe(false);
    expect(noRelaysResult).toMatchObject({ reason: "missing relays" });
  });

  test("never throws on garbage", () => {
    const garbage = {
      kind: 1,
      tags: [],
      content: "",
      created_at: 0,
      pubkey: "aa",
      id: "bb",
      sig: "cc",
    };
    expect(() =>
      validateZapReceipt(garbage as Event, { nostrPubkey: keys.publicKey }),
    ).not.toThrow();
    expect(validateZapReceipt(garbage as Event, { nostrPubkey: keys.publicKey }).valid).toBe(false);
    expect(validateZapReceipt(garbage as Event, { nostrPubkey: keys.publicKey })).toMatchObject({
      reason: "invalid receipt",
    });
  });

  test("D.7: a must be a valid event coordinate", () => {
    const provider = Keys.generate();
    const coord = `30023:${keys.publicKey}:hello`;
    const valid = signedZapRequest({ amount: 1_000_000, extraTags: [["a", coord]] });
    const validResult = validateZapReceipt(
      receiptFor(provider, valid.request, valid.json, { extraTags: [["a", coord]] }),
      { nostrPubkey: provider.publicKey },
    );
    expect(validResult.valid).toBe(true);

    const replaceable = `0:${keys.publicKey}:`;
    const replaceableReq = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["a", replaceable]],
    });
    const replaceableResult = validateZapReceipt(
      receiptFor(provider, replaceableReq.request, replaceableReq.json, {
        extraTags: [["a", replaceable]],
      }),
      { nostrPubkey: provider.publicKey },
    );
    expect(replaceableResult.valid).toBe(false);
    expect(replaceableResult).toMatchObject({ reason: "invalid a" });

    const kind1xxxx = `10002:${keys.publicKey}:`;
    const kind1xxxxReq = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["a", kind1xxxx]],
    });
    const kind1xxxxResult = validateZapReceipt(
      receiptFor(provider, kind1xxxxReq.request, kind1xxxxReq.json, {
        extraTags: [["a", kind1xxxx]],
      }),
      { nostrPubkey: provider.publicKey },
    );
    expect(kind1xxxxResult.valid).toBe(false);
    expect(kind1xxxxResult).toMatchObject({ reason: "invalid a" });

    const nested = `30023:${keys.publicKey}:hello:world`;
    const nestedReq = signedZapRequest({ amount: 1_000_000, extraTags: [["a", nested]] });
    expect(
      validateZapReceipt(
        receiptFor(provider, nestedReq.request, nestedReq.json, { extraTags: [["a", nested]] }),
        { nostrPubkey: provider.publicKey },
      ).valid,
    ).toBe(true);

    const invalids: Tag[][] = [
      [["a", "not-a-coordinate"]],
      [["a", ""]],
      [["a"]],
      [["a", "0:short:"]],
      [["a", `30023:${keys.publicKey}`]],
      [
        ["a", coord],
        ["a", "nope"],
      ],
    ];
    for (const extraTags of invalids) {
      const { request, json } = signedZapRequest({ amount: 1_000_000, extraTags });
      const receipt = receiptFor(provider, request, json);
      expect(() => validateZapReceipt(receipt, { nostrPubkey: provider.publicKey })).not.toThrow();
      const result = validateZapReceipt(receipt, { nostrPubkey: provider.publicKey });
      expect(result.valid).toBe(false);
      expect(result).toMatchObject({ reason: "invalid a" });
    }
  });

  test("D.8: request P is 0 or 1 and equals receipt pubkey", () => {
    const provider = Keys.generate();
    const none = signedZapRequest({ amount: 1_000_000 });
    expect(
      validateZapReceipt(receiptFor(provider, none.request, none.json), {
        nostrPubkey: provider.publicKey,
      }).valid,
    ).toBe(true);

    const matching = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["P", provider.publicKey]],
    });
    expect(
      validateZapReceipt(receiptFor(provider, matching.request, matching.json), {
        nostrPubkey: provider.publicKey,
      }).valid,
    ).toBe(true);

    const mixedCase = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["P", provider.publicKey.toUpperCase()]],
    });
    // Uppercase tag value is invalid protocol text — no fold.
    expect(
      validateZapReceipt(receiptFor(provider, mixedCase.request, mixedCase.json), {
        nostrPubkey: provider.publicKey,
      }).valid,
    ).toBe(false);

    const wrong = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["P", keys.publicKey]],
    });
    const wrongReceipt = receiptFor(provider, wrong.request, wrong.json);
    expect(() =>
      validateZapReceipt(wrongReceipt, { nostrPubkey: provider.publicKey }),
    ).not.toThrow();
    const wrongResult = validateZapReceipt(wrongReceipt, { nostrPubkey: provider.publicKey });
    expect(wrongResult.valid).toBe(false);
    expect(wrongResult).toMatchObject({ reason: "request P mismatch" });

    const emptyValue = signedZapRequest({ amount: 1_000_000, extraTags: [["P", ""]] });
    expect(
      validateZapReceipt(receiptFor(provider, emptyValue.request, emptyValue.json), {
        nostrPubkey: provider.publicKey,
      }),
    ).toMatchObject({ reason: "request P mismatch" });

    const nameless = signedZapRequest({ amount: 1_000_000, extraTags: [["P"]] });
    expect(
      validateZapReceipt(receiptFor(provider, nameless.request, nameless.json), {
        nostrPubkey: provider.publicKey,
      }),
    ).toMatchObject({ reason: "request P mismatch" });

    const twoP = signedZapRequest({
      amount: 1_000_000,
      extraTags: [
        ["P", provider.publicKey],
        ["P", provider.publicKey],
      ],
    });
    const twoPReceipt = receiptFor(provider, twoP.request, twoP.json);
    expect(() =>
      validateZapReceipt(twoPReceipt, { nostrPubkey: provider.publicKey }),
    ).not.toThrow();
    const twoPResult = validateZapReceipt(twoPReceipt, { nostrPubkey: provider.publicKey });
    expect(twoPResult.valid).toBe(false);
    expect(twoPResult).toMatchObject({ reason: "too many P tags" });
  });

  test("E: receipt copies request p, e, and a", () => {
    const provider = Keys.generate();
    const eventId = "11".repeat(32);
    const coord = `30023:${keys.publicKey}:hello`;
    const copied = signedZapRequest({
      amount: 1_000_000,
      extraTags: [
        ["e", eventId],
        ["a", coord],
      ],
    });
    expect(
      validateZapReceipt(
        receiptFor(provider, copied.request, copied.json, {
          extraTags: [
            ["e", eventId],
            ["a", coord],
          ],
        }),
        { nostrPubkey: provider.publicKey },
      ).valid,
    ).toBe(true);

    const aWithHint = signedZapRequest({ amount: 1_000_000, extraTags: [["a", coord]] });
    expect(
      validateZapReceipt(
        receiptFor(provider, aWithHint.request, aWithHint.json, {
          extraTags: [["a", coord, "wss://r.example"]],
        }),
        { nostrPubkey: provider.publicKey },
      ).valid,
    ).toBe(true);

    const missingP = signedZapRequest({ amount: 1_000_000 });
    const missingPBase = receiptFor(provider, missingP.request, missingP.json);
    const missingPReceipt = signedReceipt(
      provider,
      missingPBase.tags.filter((t) => t[0] !== "p"),
    );
    expect(() =>
      validateZapReceipt(missingPReceipt, { nostrPubkey: provider.publicKey }),
    ).not.toThrow();
    const missingPResult = validateZapReceipt(missingPReceipt, {
      nostrPubkey: provider.publicKey,
    });
    expect(missingPResult.valid).toBe(false);
    expect(missingPResult).toMatchObject({ reason: "missing p" });

    const wrongP = signedZapRequest({ amount: 1_000_000 });
    const wrongPBase = receiptFor(provider, wrongP.request, wrongP.json);
    const wrongPReceipt = signedReceipt(
      provider,
      wrongPBase.tags.map((t) => rewriteTagValue(t, "p", provider.publicKey)),
    );
    expect(validateZapReceipt(wrongPReceipt, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "missing p",
    });

    const withE = signedZapRequest({ amount: 1_000_000, extraTags: [["e", eventId]] });
    const missingE = receiptFor(provider, withE.request, withE.json);
    expect(() => validateZapReceipt(missingE, { nostrPubkey: provider.publicKey })).not.toThrow();
    const missingEResult = validateZapReceipt(missingE, { nostrPubkey: provider.publicKey });
    expect(missingEResult.valid).toBe(false);
    expect(missingEResult).toMatchObject({ reason: "missing e" });

    const wrongE = receiptFor(provider, withE.request, withE.json, {
      extraTags: [["e", "22".repeat(32)]],
    });
    expect(validateZapReceipt(wrongE, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "missing e",
    });

    const withA = signedZapRequest({ amount: 1_000_000, extraTags: [["a", coord]] });
    const missingA = receiptFor(provider, withA.request, withA.json);
    expect(() => validateZapReceipt(missingA, { nostrPubkey: provider.publicKey })).not.toThrow();
    const missingAResult = validateZapReceipt(missingA, { nostrPubkey: provider.publicKey });
    expect(missingAResult.valid).toBe(false);
    expect(missingAResult).toMatchObject({ reason: "missing a" });

    const wrongA = receiptFor(provider, withA.request, withA.json, {
      extraTags: [["a", `30023:${keys.publicKey}:other`]],
    });
    expect(validateZapReceipt(wrongA, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "missing a",
    });

    const twoA = signedZapRequest({
      amount: 1_000_000,
      extraTags: [
        ["a", coord],
        ["a", `30023:${keys.publicKey}:other`],
      ],
    });
    const twoAPartial = receiptFor(provider, twoA.request, twoA.json, {
      extraTags: [["a", coord]],
    });
    expect(validateZapReceipt(twoAPartial, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "missing a",
    });
    expect(validateZapReceipt(twoAPartial, { nostrPubkey: provider.publicKey }).valid).toBe(false);

    const mixedHex = signedZapRequest({
      amount: 1_000_000,
      extraTags: [
        ["e", eventId],
        ["a", coord],
      ],
    });
    const mixedHexBase = receiptFor(provider, mixedHex.request, mixedHex.json);
    const mixedHexReceipt = signedReceipt(provider, [
      ...mixedHexBase.tags.map((t) => rewriteTagValue(t, "p", keys.publicKey.toUpperCase())),
      ["e", eventId.toUpperCase()],
      ["a", `30023:${keys.publicKey.toUpperCase()}:hello`],
    ]);
    const mixedHexResult = validateZapReceipt(mixedHexReceipt, {
      nostrPubkey: provider.publicKey,
    });
    expect(mixedHexResult.valid).toBe(false);
  });

  test("E: receipt P is the zap sender, not request tag P", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const appendixE = receiptFor(provider, request, json, {
      extraTags: [["P", request.pubkey]],
    });
    const appendixEResult = validateZapReceipt(appendixE, { nostrPubkey: provider.publicKey });
    expect(appendixEResult.valid).toBe(true);

    const mixedCase = receiptFor(provider, request, json, {
      extraTags: [["P", request.pubkey.toUpperCase()]],
    });
    expect(validateZapReceipt(mixedCase, { nostrPubkey: provider.publicKey }).valid).toBe(false);

    const both = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["P", provider.publicKey]],
    });
    expect(
      validateZapReceipt(
        receiptFor(provider, both.request, both.json, { extraTags: [["P", both.request.pubkey]] }),
        { nostrPubkey: provider.publicKey },
      ).valid,
    ).toBe(true);

    const copiedRequestP = signedZapRequest({
      amount: 1_000_000,
      extraTags: [["P", provider.publicKey]],
    });
    const copiedReceipt = receiptFor(provider, copiedRequestP.request, copiedRequestP.json, {
      extraTags: [["P", provider.publicKey]],
    });
    expect(() =>
      validateZapReceipt(copiedReceipt, { nostrPubkey: provider.publicKey }),
    ).not.toThrow();
    const copiedResult = validateZapReceipt(copiedReceipt, { nostrPubkey: provider.publicKey });
    expect(copiedResult.valid).toBe(false);
    expect(copiedResult).toMatchObject({ reason: "receipt P mismatch" });

    const wrongSender = receiptFor(provider, request, json, {
      extraTags: [["P", keys.publicKey]],
    });
    expect(validateZapReceipt(wrongSender, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "receipt P mismatch",
    });

    const emptyP = receiptFor(provider, request, json, { extraTags: [["P", ""]] });
    expect(validateZapReceipt(emptyP, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "receipt P mismatch",
    });

    const namelessP = receiptFor(provider, request, json, { extraTags: [["P"]] });
    expect(validateZapReceipt(namelessP, { nostrPubkey: provider.publicKey })).toMatchObject({
      reason: "receipt P mismatch",
    });
  });
});

describe("lone surrogate JSON rejection", () => {
  test("zap request descriptions containing an escaped lone surrogate are rejected", () => {
    const provider = Keys.generate();
    const { request, json } = signedZapRequest({ amount: 1_000_000 });
    const withLoneSurrogate = `${json.slice(0, -1)},"x":"\\ud800"}`;
    const receipt = receiptFor(provider, request, withLoneSurrogate);
    expect(parseZapRequestFromReceipt(receipt)).toBeUndefined();
  });
});
