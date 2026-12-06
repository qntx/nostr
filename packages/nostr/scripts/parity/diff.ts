/// <reference types="node" />
// Differential-input generator for the TS ↔ nk-core parity streams.
//
//   bun packages/nostr/scripts/parity/diff.ts --seed <n> --count <n> --out target/parity
//
// One seeded PRNG (mulberry32 — deterministic, no Math.random) produces
// `--count` cases per capability and writes one JSONL file per capability into
// `--out`: the first line is {"capability", "seed", "count"} and every
// following line is {"i", "input", "out" | "err"}. Inputs are raw JSON text so
// number spellings (1e3, 1.0, -0), duplicate keys, and dropped keys survive;
// crates/nk-core/tests/it/diff.rs replays them through nk-core (NK_DIFF_DIR).
//
// Capabilities: core.event.serialize, core.event.id, core.filter.match,
// core.filter.canonicalize, core.message.client, core.message.relay,
// nip10.thread, nip19.codec, nip27.tokenize, nip44.v2, nip46.uri.

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { secp256k1 } from "@noble/curves/secp256k1.js";

import { acceptWireEvent, getEventHash, serializeEvent } from "../../src/core/event.ts";
import type { Event, UnsignedEvent } from "../../src/core/event.ts";
import { canonicalizeFilter, matchFilter } from "../../src/core/filter.ts";
import type { Filter } from "../../src/core/filter.ts";
import { parseJson as parseWireJson } from "../../src/core/json.ts";
import {
  encodeClientMessage,
  encodeRelayMessage,
  parseClientMessage,
  parseRelayMessage,
} from "../../src/core/message.ts";
import type { Tag } from "../../src/core/tag.ts";
import { hexToBytes } from "../../src/core/util.ts";
import { parseThreadTags } from "../../src/nips/nip10.ts";
import {
  decode as nip19Decode,
  naddrEncode,
  neventEncode,
  noteEncode,
  npubEncode,
  nprofileEncode,
  nsecEncode,
} from "../../src/nips/nip19.ts";
import { parseContent } from "../../src/nips/nip27.ts";
import type { ParseContentOptions } from "../../src/nips/nip27.ts";
import { decrypt as nip44Decrypt, encrypt as nip44Encrypt } from "../../src/nips/nip44.ts";
import {
  createNostrConnectURI,
  parseBunkerURL,
  parseNostrConnectURI,
  toBunkerURL,
} from "../../src/nips/nip46.ts";
import { blocksJson } from "./content-json.ts";
import type { EntityJson } from "./gen/entities.ts";
import { encodeEntity, toJson } from "./gen/entities.ts";
import { isNonCanonicalJson } from "./non-canonical.ts";
import { threadJson } from "./thread-json.ts";

/* oxlint-disable eslint/no-bitwise -- a PRNG is bit arithmetic by design */
function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
/* oxlint-enable eslint/no-bitwise */

// `r` is rebound per capability so each file draws its own seeded stream.
let r = mulberry32(0);

function int(bound: number): number {
  return Math.floor(r() * bound);
}
function pick<T>(items: ReadonlyArray<T>): T {
  const item = items[int(items.length)];
  if (item === undefined) {
    throw new Error("pick called with an empty array");
  }
  return item;
}
function chance(p: number): boolean {
  return r() < p;
}
function useStream(seed: number): void {
  r = mulberry32(seed);
}

const ASCII =
  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-:./#@!%&*()+={}[]|;'?~";
// Valid Unicode only — a lone surrogate in the input JSON is rejected by
// serde_json before any capability runs, so it cannot be generated here.
const EDGE_CHARS = [
  '"',
  "\\",
  "\n",
  "\r",
  "\t",
  "\b",
  "\f",
  "\u0000",
  "\u0001",
  "\u001A",
  "\u001B",
  "\u001F",
  "\u007F",
  "\u0085",
  "\u2028",
  "\u2029",
  "<",
  ">",
  "&",
  "'",
  "\uD83D\uDE00", // astral: surrogate pair, not a lone surrogate
  "\uD83C\uDF89",
  "\uD834\uDD1E",
  "\u4E2D",
  "\u00E9",
  "e\u0301",
  "\uD83E\uDD80",
  "\u20AC",
];

function randString(maxLen = 32): string {
  const len = int(maxLen + 1);
  const chars: string[] = [];
  for (let i = 0; i < len; i++) {
    chars.push(chance(0.35) ? pick(EDGE_CHARS) : ASCII.charAt(int(ASCII.length)));
  }
  return chars.join("");
}

const HEX_DIGITS = "0123456789abcdef";

function randHex(chars: number, { anyCase = false } = {}): string {
  let out = "";
  for (let i = 0; i < chars; i++) {
    out += HEX_DIGITS[int(16)];
  }
  return anyCase ? out.toUpperCase() : out;
}

// Integer spellings the wire grammar must normalize to `n` (rulings 8/9):
// `1e3`, `1.0`, `-0` all parse to plain integers on both sides.
function intSpelling(n: number): string {
  if (n === 0) {
    return chance(0.2) ? "-0" : "0";
  }
  if (n % 1000 === 0 && n <= 9000 && chance(0.4)) {
    return `${n / 1000}e3`;
  }
  if (n % 100 === 0 && n <= 900 && chance(0.4)) {
    return `${n / 100}e2`;
  }
  if (chance(0.15)) {
    return `${n}.0`;
  }
  return String(n);
}

// Integers at or inside the safe-integer boundary (rejection above it is part
// of the parity contract).
function randSafeInt(): number {
  return pick([
    0, 1, 2, 7, 42, 100, 999, 1000, 65535, 65536, 999_999, 1_700_000_000, 4_294_967_295,
    4_294_967_296, 9_007_199_254_740_990, 9_007_199_254_740_991,
  ]);
}

function randKind(): number {
  return pick([
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    40,
    41,
    42,
    1111,
    1984,
    9734,
    9735,
    10000,
    10002,
    1063,
    22242,
    30000,
    30023,
    31990,
    39701,
    65535,
    int(65536),
  ]);
}

function randTagName(): string {
  return pick(["e", "p", "a", "d", "t", "r", "k", "q", "x", "client", "emoji"]);
}

function randTag(): string[] {
  const tag = [randTagName()];
  const values = int(4);
  for (let i = 0; i < values; i++) {
    if (tag[0] === "e" || tag[0] === "p") {
      tag.push(chance(0.7) ? randHex(64, { anyCase: chance(0.3) }) : randString(16));
    } else {
      tag.push(randString(24));
    }
  }
  return tag;
}

function randTags(): string[][] {
  return Array.from({ length: int(6) }, randTag);
}

// Assembles the unsigned-event JSON text by hand so number spellings and
// duplicate keys stay under generator control.
function rawUnsignedEvent({ corrupt = 0.15 } = {}): string {
  const pubkey = chance(corrupt)
    ? pick([
        JSON.stringify(randHex(64, { anyCase: true })),
        JSON.stringify(randHex(63)),
        JSON.stringify(`${randHex(64)}z`),
        "42",
      ])
    : JSON.stringify(randHex(64));
  const kindSpell = chance(corrupt)
    ? pick(["65536", "-1", "1.5", '"one"', "9007199254740992"])
    : intSpelling(randKind());
  const createdSpell = chance(corrupt)
    ? pick(["-1", "9007199254740992", "1e16", "3.5", '"now"'])
    : intSpelling(randSafeInt());
  const tags = chance(corrupt)
    ? pick([JSON.stringify("nope"), JSON.stringify([[]]), JSON.stringify([[1, 2]]), "7"])
    : JSON.stringify(randTags());
  const content = chance(corrupt)
    ? pick(["7", "null", "true", "[1]"])
    : JSON.stringify(randString(200));
  const fields = [
    `"pubkey":${pubkey}`,
    `"created_at":${createdSpell}`,
    `"kind":${kindSpell}`,
    `"tags":${tags}`,
    `"content":${content}`,
  ];
  if (chance(0.08)) {
    fields.push(`"extra_${int(100)}":${JSON.stringify(randString(8))}`);
  }
  if (chance(0.08)) {
    // Duplicate key: JSON.parse and serde_json both last-win.
    fields.splice(int(fields.length), 0, `"kind":${pick(["65536", "0", "1.5"])}`);
  }
  if (chance(0.06)) {
    fields.splice(int(fields.length), 1); // drop a required field
  }
  // Shuffle field order; parse order is irrelevant to validity.
  fields.sort(() => r() - 0.5);
  return `{${fields.join(",")}}`;
}

// Signed event with the canonical wire-key order (id, pubkey, created_at,
// kind, tags, content, sig) so relay/client message re-encoding emits
// identical bytes on both sides.
function eventJson({ corrupt = 0.1 } = {}): string {
  const bad = (hex: string): string => pick([hex.toUpperCase(), hex.slice(0, -2), `${hex}zz`]);
  const id = JSON.stringify(chance(corrupt) ? bad(randHex(64)) : randHex(64));
  const pubkey = JSON.stringify(chance(corrupt) ? bad(randHex(64)) : randHex(64));
  const sig = JSON.stringify(chance(corrupt) ? bad(randHex(128)) : randHex(128));
  const kind = chance(corrupt) ? "65536" : intSpelling(randKind());
  const created = chance(corrupt)
    ? pick(["-1", "9007199254740992", "1.5"])
    : intSpelling(randSafeInt());
  const tags = chance(corrupt / 2)
    ? pick([JSON.stringify([[]]), JSON.stringify("x")])
    : JSON.stringify(randTags());
  const content = chance(corrupt / 2) ? "null" : JSON.stringify(randString(120));
  return `{"id":${id},"pubkey":${pubkey},"created_at":${created},"kind":${kind},"tags":${tags},"content":${content},"sig":${sig}}`;
}

// A filter in the shared input domain: every key is either a known NIP-01
// field or one both sides drop (unknown / multi-letter `#`).
function filterJson(): string {
  const fields: string[] = [];
  const hexList = (count: number): string =>
    `[${Array.from({ length: count }, () =>
      JSON.stringify(randHex(64, { anyCase: chance(0.3) })),
    ).join(",")}]`;
  if (chance(0.5)) {
    fields.push(`"ids":${chance(0.15) ? "[]" : hexList(int(4) + 1)}`);
  }
  if (chance(0.4)) {
    fields.push(`"authors":${chance(0.15) ? "[]" : hexList(int(3) + 1)}`);
  }
  if (chance(0.5)) {
    const kinds = Array.from({ length: int(5) + 1 }, () => intSpelling(randKind()));
    fields.push(`"kinds":${chance(0.1) ? "[]" : `[${kinds.join(",")}]`}`);
  }
  if (chance(0.3)) {
    fields.push(`"since":${intSpelling(randSafeInt())}`);
  }
  if (chance(0.3)) {
    fields.push(`"until":${intSpelling(randSafeInt())}`);
  }
  if (chance(0.3)) {
    fields.push(`"limit":${intSpelling(int(500))}`);
  }
  if (chance(0.25)) {
    fields.push(`"search":${JSON.stringify(randString(24))}`);
  }
  for (const letter of ["e", "p", "t", "d", "a", "q"]) {
    if (chance(0.3)) {
      const values = Array.from({ length: int(4) + 1 }, () =>
        JSON.stringify(
          letter === "e" || letter === "p"
            ? chance(0.6)
              ? randHex(64, { anyCase: chance(0.4) })
              : randString(12)
            : randString(16),
        ),
      );
      fields.push(`"#${letter}":${chance(0.1) ? "[]" : `[${values.join(",")}]`}`);
    }
  }
  if (chance(0.2)) {
    // Dropped by both implementations (multi-letter `#` or unknown key).
    fields.push(pick([`"#client":["x"]`, `"zzz":${int(9)}`, `"custom":["a","b"]`]));
  }
  fields.sort(() => r() - 0.5);
  return `{${fields.join(",")}}`;
}

function subId(): string {
  const kind = int(10);
  if (kind === 0) {
    return ""; // invalid: empty
  }
  if (kind === 1) {
    return randString(66); // invalid: over 64 scalar values
  }
  if (kind === 2) {
    return "😀".repeat(64); // valid: exactly 64 scalar values (astral)
  }
  if (kind === 3) {
    return "😀".repeat(65); // invalid: 65 scalar values
  }
  if (kind === 4) {
    return `${randString(30)}😀${randString(33)}`;
  }
  return randString(int(64) + 1);
}

function negHex({ bad = false } = {}): string {
  if (bad) {
    return pick(["", "abc", "zz", "0x12", "😀😀"]);
  }
  return randHex(2 * (int(32) + 1), { anyCase: chance(0.4) });
}

// Trailing elements beyond a message's defined arity are ignored by both
// parsers; spec-defined optional slots (NIP-01 `<params>` on OK/CLOSED, NIP-67
// EOSE hints, the NEG-ERR 4th element) keep well-typed values and treat
// mistyped ones as absent.
function junkTail(): string {
  const items = Array.from({ length: int(2) + 1 }, () =>
    pick([JSON.stringify(randString(12)), "7", "null", "{}", "true", `["x",${int(9)}]`]),
  );
  return `,${items.join(",")}`;
}

// A `<params>` slot value: usually a string, sometimes mistyped (dropped).
function paramsTail(): string {
  return `,${chance(0.6) ? JSON.stringify(randString(12)) : pick(["7", "null", "{}"])}`;
}

// A NIP-67 EOSE hints slot: well-formed all-string arrays (empty included) or
// mistyped values that both parsers treat as absent.
function hintsTail(): string {
  return `,${pick([
    `["${randString(6)}","${randString(6)}"]`,
    '["finish"]',
    "[]",
    `["more",${int(9)}]`,
    JSON.stringify(randString(8)),
    "7",
    "null",
  ])}`;
}

// Surrogate-escape injection (rs F-13): both implementations reject an
// unpaired UTF-16 surrogate anywhere in a wire message — literal or escaped,
// in keys or values, known or unknown members — and accept valid escaped pairs
// and an escaped backslash followed by "uD800". One raw escape sequence is
// spliced right after the opening quote of a random string literal in the
// assembled text; string scanning needs no exactness because both sides parse
// the same bytes either way.
const SURROGATE_INJECTIONS = [
  String.raw`\uD800`, // lone high surrogate: rejected
  String.raw`\uDC00`, // lone low surrogate: rejected
  String.raw`\uD800\u0041`, // high surrogate followed by a non-low escape: rejected
  String.raw`\uDC00\uD800`, // reversed pair: rejected
  String.raw`\ud83d\ude00`, // valid pair, lowercase hex: accepted
  String.raw`\uD83D\uDE00`, // valid pair, uppercase hex: accepted
  String.raw`\\uD800`, // escaped backslash + literal 'uD800': accepted
];
function injectSurrogate(text: string): string {
  if (!chance(0.15)) {
    return text;
  }
  const points: number[] = [];
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      if (c === "\\") {
        i++;
      } else if (c === '"') {
        inString = false;
      }
    } else if (c === '"') {
      inString = true;
      points.push(i + 1);
    }
  }
  if (points.length === 0) {
    return text;
  }
  const at = points[int(points.length)];
  const injection = pick(SURROGATE_INJECTIONS);
  if (at === undefined || injection === undefined) {
    return text;
  }
  return text.slice(0, at) + injection + text.slice(at);
}

// Each client/relay message is assembled as raw text so arity, key order,
// number spellings, and corrupted items stay under generator control. Roughly
// one in six messages is malformed on purpose — rejection is parity-checked.
function clientMessageText(): string {
  const label = pick([
    "EVENT",
    "REQ",
    "REQ",
    "COUNT",
    "CLOSE",
    "AUTH",
    "NEG-OPEN",
    "NEG-MSG",
    "NEG-CLOSE",
    "BOGUS",
  ]);
  const id = JSON.stringify(subId());
  const tail = chance(0.25) ? junkTail() : "";
  switch (label) {
    case "EVENT":
      return `["EVENT",${eventJson({ corrupt: 0.12 })}${tail}]`;
    case "AUTH":
      return `["AUTH",${eventJson({ corrupt: 0.12 })}${tail}]`;
    case "REQ":
    case "COUNT": {
      const filters = Array.from({ length: int(4) }, () =>
        chance(0.12) ? pick(["7", '"x"', "null"]) : filterJson(),
      );
      const head = chance(0.08) ? "7" : id;
      return `["${label}",${head}${filters.length > 0 ? "," : ""}${filters.join(",")}]`;
    }
    case "CLOSE":
      return `["CLOSE",${id}${tail}]`;
    case "NEG-OPEN": {
      if (chance(0.1)) {
        // The real legacy form: element 3 is a hex length, not hex — both reject.
        return `["NEG-OPEN",${id},${filterJson()},32,${JSON.stringify(negHex())}]`;
      }
      const hexPart = chance(0.15)
        ? JSON.stringify(negHex({ bad: true }))
        : JSON.stringify(negHex());
      return `["NEG-OPEN",${id},${chance(0.1) ? "7" : filterJson()},${hexPart}${tail}]`;
    }
    case "NEG-MSG":
      return `["NEG-MSG",${id},${JSON.stringify(negHex({ bad: chance(0.15) }))}${tail}]`;
    case "NEG-CLOSE":
      return `["NEG-CLOSE",${id}${tail}]`;
    default:
      return pick([
        `["${label}"]`,
        `[${JSON.stringify(randString(8))}]`,
        `["REQ",${id}]`,
        `{"type":"${label}"}`,
        `["EVENT",${eventJson()},7]`,
      ]);
  }
}

function relayMessageText(): string {
  const label = pick([
    "EVENT",
    "OK",
    "EOSE",
    "CLOSED",
    "NOTICE",
    "AUTH",
    "COUNT",
    "COUNT",
    "NEG-MSG",
    "NEG-ERR",
    "BOGUS",
  ]);
  const id = JSON.stringify(subId());
  const message = JSON.stringify(randString(40));
  const tail = chance(0.2) ? junkTail() : "";
  switch (label) {
    case "EVENT":
      return `["EVENT",${id},${eventJson({ corrupt: 0.12 })}${tail}]`;
    case "OK": {
      const okId = chance(0.15)
        ? pick([randHex(64, { anyCase: true }), randHex(63), `${randHex(64)}z`])
        : randHex(64);
      const accepted = chance(0.15) ? '"yes"' : chance(0.5) ? "true" : "false";
      const params = chance(0.4) ? paramsTail() : "";
      return `["OK",${JSON.stringify(okId)},${accepted},${message}${params}${tail}]`;
    }
    case "EOSE": {
      const hints = chance(0.4) ? hintsTail() : "";
      return `["EOSE",${id}${hints}${tail}]`;
    }
    case "CLOSED": {
      const params = chance(0.4) ? paramsTail() : "";
      return `["CLOSED",${id},${message}${params}${tail}]`;
    }
    case "AUTH":
      return `["AUTH",${message}${tail}]`;
    case "NOTICE":
      return `["NOTICE",${message}${tail}]`;
    case "COUNT": {
      const count = chance(0.2)
        ? pick(["-1", "9007199254740992", "3.5", '"5"', "null", "9007199254740993"])
        : intSpelling(randSafeInt());
      const parts = [`"count":${count}`];
      if (chance(0.5)) {
        parts.push(chance(0.25) ? `"approximate":"yes"` : `"approximate":${String(chance(0.5))}`);
      }
      if (chance(0.5)) {
        const hll = chance(0.3)
          ? pick([randHex(512, { anyCase: true }), randHex(511), `${randHex(512)}z`, "42"])
          : randHex(512);
        parts.push(`"hll":${JSON.stringify(hll)}`);
      }
      if (chance(0.15)) {
        parts.push(`"extra":${int(9)}`);
      }
      return `["COUNT",${id},{${parts.join(",")}}${tail}]`;
    }
    case "NEG-MSG":
      return `["NEG-MSG",${id},${JSON.stringify(negHex({ bad: chance(0.15) }))}${tail}]`;
    case "NEG-ERR":
      // NIP-77's optional 4th element is tolerated but never surfaced.
      return `["NEG-ERR",${id},${message}${chance(0.4) ? junkTail() : ""}]`;
    default:
      return pick([
        `["${label}",${id}]`,
        `[${JSON.stringify(randString(8))}]`,
        `["NOTICE"]`,
        "[]",
        '"NOTICE"',
        `["OK",${JSON.stringify(randHex(64))},true]`,
      ]);
  }
}

// An event whose filter fields can be copied into a matching filter so hit
// and miss cases both occur naturally.
function matchInputText(): string {
  const id = randHex(64);
  const pubkey = randHex(64);
  const kind = randKind();
  const created = randSafeInt();
  const tags = randTags();
  const content = randString(120);
  const event = `{"id":"${id}","pubkey":"${pubkey}","created_at":${intSpelling(created)},"kind":${kind},"tags":${JSON.stringify(tags)},"content":${JSON.stringify(content)},"sig":"${randHex(128)}"}`;
  const fields: string[] = [];
  if (chance(0.5)) {
    fields.push(`"ids":["${chance(0.6) ? id : randHex(64)}","${randHex(64)}"]`);
  }
  if (chance(0.5)) {
    fields.push(`"authors":["${chance(0.6) ? pubkey : randHex(64)}","${randHex(64)}"]`);
  }
  if (chance(0.5)) {
    fields.push(`"kinds":[${chance(0.6) ? String(kind) : String(randKind())},${randKind()}]`);
  }
  if (chance(0.4)) {
    fields.push(
      `"since":${intSpelling(chance(0.6) ? Math.max(0, created - int(100)) : randSafeInt())}`,
    );
  }
  if (chance(0.4)) {
    fields.push(
      `"until":${intSpelling(chance(0.6) ? Math.min(9_007_199_254_740_991, created + int(100)) : randSafeInt())}`,
    );
  }
  for (const tag of tags) {
    const name = tag.at(0);
    if (name === undefined || name.length !== 1 || !chance(0.5)) {
      continue;
    }
    const values = tag.slice(1);
    if (values.length === 0) {
      continue;
    }
    fields.push(`"#${name}":[${values.map((v) => JSON.stringify(v)).join(",")}]`);
  }
  if (chance(0.3)) {
    fields.push(`"#t":[${JSON.stringify(randString(8))}]`);
  }
  const filter = `{${fields.join(",")}}`;
  return `{"filter":${filter},"event":${event}}`;
}

// NIP-19 stream. `input` is `{"op":"encode","entity":<EntityJson>}` or
// `{"op":"decode","input":"<bech32>"}`; outputs are the encoded string or the
// normalized entity JSON on success, the error class on failure.

// A 64-char hex field for pointers: mostly canonical, occasionally corrupted.
// Any-case hex stays in the domain — TS `assertHex32` lowercases first and
// nk-core's `from_hex` accepts mixed case, so both accept the same inputs.
function randHex32(corrupt: boolean): string {
  if (corrupt) {
    return pick([randHex(62), randHex(66), `${randHex(60)}zzzz`, randString(64), ""]);
  }
  return randHex(64, { anyCase: chance(0.2) });
}

// A 32-byte secret for `nsec` encode entities. Well-formed secrets must be
// valid scalars: nk-core's `SecretKey` cannot express an invalid scalar,
// so encode-side scalar rejection has no TS counterpart. Invalid scalars are
// exercised on the decode side instead (both decoders reject them).
function randSecretHex(): string {
  if (chance(0.12)) {
    return pick([randHex(62), randHex(66), `${randHex(60)}zz`]);
  }
  let hex = randHex(64);
  while (!secp256k1.utils.isValidSecretKey(hexToBytes(hex))) {
    hex = randHex(64);
  }
  return hex;
}

function randNip19Kind(corrupt: boolean): number {
  if (corrupt) {
    return pick([0, 1, 4, 42, 30023, 65534, 65535, 65536, 65537, 70000, int(131_072)]);
  }
  return pick([0, 1, 4, 42, 30023, 65534, 65535, int(65536)]);
}

function randRelays(corrupt: boolean): string[] {
  const relays: string[] = [];
  const count = int(4);
  for (let i = 0; i < count; i++) {
    if (corrupt && chance(0.06)) {
      relays.push("r".repeat(200 + int(80))); // over 255 bytes: encode error
      continue;
    }
    relays.push(
      pick([
        "wss://relay.example.com",
        "wss://nostr.例え.jp",
        `wss://${randString(16)}`,
        randString(20),
        "",
      ]),
    );
  }
  return relays;
}

// `encode` inputs may carry corrupt hex fields, out-of-range kinds, and
// over-length relays. `forDecode` entities are always encodable in TS (their
// strings feed decode inputs); an nsec secret may still hold an invalid
// scalar — encodable, and both decoders reject it.
function randEntityJson(corrupt: boolean): EntityJson {
  switch (int(6)) {
    case 0:
      return {
        type: "nprofile",
        pubkey: randHex32(corrupt && chance(0.15)),
        relays: randRelays(corrupt),
      };
    case 1:
      return {
        type: "nevent",
        id: randHex32(corrupt && chance(0.15)),
        relays: randRelays(corrupt),
        ...(chance(0.7) ? { author: chance(0.08) ? "" : randHex32(corrupt && chance(0.15)) } : {}),
        ...(chance(0.7) ? { kind: randNip19Kind(corrupt) } : {}),
      };
    case 2:
      return {
        type: "naddr",
        identifier: randString(24),
        pubkey: randHex32(corrupt && chance(0.15)),
        kind: randNip19Kind(corrupt),
        relays: randRelays(corrupt),
      };
    case 3:
      return {
        type: "nsec",
        secret: corrupt ? randSecretHex() : randHex(64, { anyCase: chance(0.3) }),
      };
    case 4:
      return { type: "npub", pubkey: randHex32(corrupt && chance(0.15)) };
    default:
      return { type: "note", id: randHex32(corrupt && chance(0.15)) };
  }
}

const BECH32_CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// Mutations that may keep the string valid (all-uppercase is legal bech32) —
// both decoders must agree on whatever comes out.
function mutateBech32(s: string): string {
  switch (int(10)) {
    case 0:
      return s.toUpperCase();
    case 1: {
      const i = int(s.length);
      const c = s.charAt(i);
      const flipped = c.toLowerCase() === c ? c.toUpperCase() : c.toLowerCase();
      return s.slice(0, i) + flipped + s.slice(i + 1);
    }
    case 2: {
      const i = int(s.length);
      return s.slice(0, i) + BECH32_CHARS.charAt(int(32)) + s.slice(i + 1);
    }
    case 3:
      return s.slice(0, Math.max(1, s.length - 1 - int(8)));
    case 4:
      return s + BECH32_CHARS.charAt(int(32));
    case 5:
      return s + pick(["!", " ", "b", "i", "o", "1", "😀"]);
    case 6:
      return `nostr:${s}`;
    case 7:
      return `nfoo${s.slice(s.indexOf("1"))}`;
    case 8:
      return s.slice(1);
    default:
      return `${s} `;
  }
}

function nip19CaseText(): string {
  const roll = int(20);
  if (roll < 8) {
    return JSON.stringify({ op: "encode", entity: randEntityJson(true) });
  }
  if (roll < 19) {
    const encoded = encodeEntity(randEntityJson(false));
    return JSON.stringify({
      op: "decode",
      input: chance(0.45) ? mutateBech32(encoded) : encoded,
    });
  }
  return JSON.stringify({
    op: "decode",
    input: pick([randString(24), "", `nostr:${randHex(20)}`, randHex(64)]),
  });
}

// NIP-44 v2 stream. `input` is `{"op":"encrypt","conversation_key","nonce",
// "plaintext"}` or `{"op":"decrypt","conversation_key","payload"}`; outputs are
// the payload/plaintext on success, the error class on failure.

const BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// A hex field that is usually a well-formed 64-char lowercase string but is
// occasionally corrupt (bad digits, wrong length) or a valid hex string of
// the wrong width — each reaches a different error class.
function randKeyHex(): string {
  if (chance(0.1)) {
    return pick([randHex(62), randHex(66), `${randHex(60)}zz`, randHex(2 * (int(20) + 1))]);
  }
  return randHex(64);
}

// Plaintext lengths spread across the padding buckets (32 / 64 / power-of-two
// eighths) plus random sizes and astral/control characters.
function randPlaintext(): string {
  const len = pick([
    0,
    1,
    2,
    8,
    16,
    31,
    32,
    33,
    47,
    63,
    64,
    65,
    96,
    100,
    128,
    200,
    255,
    256,
    257,
    320,
    384,
    512,
    515,
    640,
    768,
    1024,
    int(2000) + 1,
  ]);
  const chars: string[] = [];
  for (let i = 0; i < len; i++) {
    chars.push(chance(0.35) ? pick(EDGE_CHARS) : ASCII.charAt(int(ASCII.length)));
  }
  return chars.join("");
}

// Mutations of a base64 payload: truncation, appends (valid char, padding,
// invalid char), a flipped character anywhere, or a '#'-prefixed version tag.
// Mutations operate on code points — a UTF-16 slice could split a surrogate
// pair and serde_json rejects lone surrogates in the input JSON. Corruption
// past the fixed head lands in ciphertext or MAC, so a successful decrypt
// after mutation is impossible — both sides must reject.
function mutatePayload(payload: string): string {
  // oxlint-disable-next-line typescript/no-misused-spread -- code-point iteration is exactly the point: a UTF-16 slice could split a surrogate pair
  const codePoints = [...payload];
  switch (int(8)) {
    case 0:
      return codePoints.slice(0, Math.max(0, codePoints.length - 1 - int(8))).join("");
    case 1:
      return payload + pick([BASE64_CHARS.charAt(int(64)), "=", "!", "-", "_", " ", "😀"]);
    case 2:
      return `#${payload}`;
    case 3:
      return payload.replace("=", "");
    case 4:
      return codePoints.toSpliced(Math.min(40, codePoints.length), 0, "=").join("");
    case 5:
      return payload.replace("+", "-").replace("/", "_");
    default: {
      const i = int(codePoints.length);
      codePoints[i] = chance(0.8) ? BASE64_CHARS.charAt(int(64)) : pick(["!", " ", "="]);
      return codePoints.join("");
    }
  }
}

function nip44CaseText(): string {
  const conversationKey = randKeyHex();
  if (chance(0.5)) {
    return JSON.stringify({
      op: "encrypt",
      conversation_key: conversationKey,
      nonce: randKeyHex(),
      plaintext: randPlaintext(),
    });
  }
  // Decrypt: a real payload (mutated half the time) under a random or the
  // matching conversation key, or a totally foreign string.
  const plaintext = randPlaintext();
  let payload: string;
  let decryptKey = conversationKey;
  try {
    payload = nip44Encrypt(plaintext, hexToBytes(conversationKey), hexToBytes(randHex(64)));
  } catch {
    // A corrupt conversation key cannot encrypt; feed a random payload
    // instead so the decrypt op still runs.
    payload = randString(140);
    decryptKey = randHex(64);
  }
  if (chance(0.5)) {
    payload = mutatePayload(payload);
  }
  if (chance(0.08)) {
    decryptKey = randKeyHex();
  }
  return JSON.stringify({ op: "decrypt", conversation_key: decryptKey, payload });
}

// 64-hex with per-character case — `randHex(.., anyCase)` uppercases the
// whole string; NIP-10 accepts mixed-case ids/pubkeys and lowercases them.
function mixedHex(chars: number): string {
  let out = "";
  for (let i = 0; i < chars; i++) {
    const digit = HEX_DIGITS[int(16)];
    out += digit !== undefined && chance(0.3) ? digit.toUpperCase() : digit;
  }
  return out;
}

function nip10Id(): string {
  return pick([randHex(64), mixedHex(64), randHex(64, { anyCase: true }), randString(12)]);
}
function nip10Relay(): string {
  return pick([
    "",
    "wss://relay.example",
    "wss://relay.example/",
    "relay.example",
    "not a url",
    randString(8),
  ]);
}
function nip10Marker(): string {
  return pick(["root", "reply", "mention", "fork", "", mixedHex(64), randString(6)]);
}
function nip10Pubkey(): string {
  return pick([randHex(64), mixedHex(64), randString(10), ""]);
}

// A NIP-10 tag list mixing e/q/p markers and positional forms, hex32 and
// non-hex at the author/marker slots, verbatim relay strings, and foreign or
// malformed entries — replayed by `nip10.thread` on both sides.
function nip10TagsText(): string {
  const tags: unknown[] = [];
  const count = int(9);
  for (let i = 0; i < count; i++) {
    const which = int(12);
    if (which < 5) {
      const tag: unknown[] = ["e"];
      if (chance(0.92)) {
        tag.push(nip10Id());
      }
      if (chance(0.6)) {
        tag.push(nip10Relay());
      }
      if (chance(0.65)) {
        tag.push(nip10Marker());
      }
      if (chance(0.45)) {
        tag.push(nip10Pubkey());
      }
      if (chance(0.05)) {
        // A non-hex string at the id slot: the tag is inert on both sides.
        tag.splice(1, 0, pick(["", "garbage", randString(8)]));
      }
      tags.push(tag);
    } else if (which < 8) {
      const tag: unknown[] = ["q"];
      if (chance(0.9)) {
        tag.push(
          pick([
            randHex(64),
            mixedHex(64),
            `${int(65536)}:${randHex(64)}:${randString(8)}`,
            `${int(99999)}:${randHex(64, { anyCase: true })}:d`,
            `${int(99999)}:badpk:x`,
            "garbage",
            "",
          ]),
        );
      }
      if (chance(0.6)) {
        tag.push(nip10Relay());
      }
      if (chance(0.45)) {
        tag.push(nip10Pubkey());
      }
      tags.push(tag);
    } else if (which < 10) {
      const tag: unknown[] = ["p"];
      if (chance(0.9)) {
        tag.push(nip10Pubkey());
      }
      if (chance(0.5)) {
        tag.push(nip10Relay());
      }
      tags.push(tag);
    } else {
      // Foreign tags and the holes a `Tags` can carry — every member is a
      // string, so bad hex, missing members, and wrong markers stay valid
      // protocol inputs while non-string accidents cannot appear.
      tags.push(
        pick([
          ["t", "nostr"],
          ["a", `30023:${randHex(64)}:d`],
          ["x"],
          ["e"],
          ["E", randHex(64)],
          [],
        ]),
      );
    }
  }
  return JSON.stringify({ tags });
}

// `nip46.uri` exercises the two URI codecs as generate→parse round-trips:
// relays, secrets, permissions, and metadata carry reserved and non-ASCII
// characters through WHATWG form-urlencoding on both sides.
const NIP46_DOMAINS = ["relay.example", "nos.lol", "x.test", "例え.jp"];
const NIP46_PERMS = [
  "sign_event",
  "sign_event:1",
  "sign_event:22242",
  "nip44_encrypt",
  "nip44_decrypt",
  "nip04_encrypt",
  "get_public_key",
];

function nip46Relay(): string {
  if (chance(0.6)) {
    // A plausible relay URL — host plus optional port, path, and query.
    let relay = `wss://r${int(64)}.${pick(NIP46_DOMAINS)}`;
    if (chance(0.3)) {
      relay += `:${1000 + int(9000)}`;
    }
    if (chance(0.5)) {
      relay += `/p${int(99)}`;
    }
    if (chance(0.25)) {
      relay += `?q=${randString(6)}`;
    }
    return relay;
  }
  // The raw pool — reserved characters, unicode, and control characters
  // reach the form-urlencoded layer untouched.
  return randString(1 + int(24));
}

function nip46Pubkey(): string {
  const roll = r();
  if (roll < 0.55) {
    return randHex(64);
  }
  if (roll < 0.65) {
    return randHex(64, { anyCase: true });
  }
  if (roll < 0.75) {
    return randHex(int(64));
  }
  return randString(1 + int(32));
}

type Nip46UriInput = {
  // oxlint-disable-next-line typescript/no-restricted-types -- null covers the JSON-null arm
  pubkey?: string | null;
  client?: string;
  relays: string[];
  secret?: string | undefined;
  perms?: string[] | undefined;
  name?: string | undefined;
  url?: string | undefined;
  image?: string | undefined;
};

// `""` and `undefined` are both "absent" once a NIP-46 URI is encoded: the
// encoders omit empty metadata fields, so expectations normalize both to
// `undefined`.
function emptyIsAbsent(value: string | undefined): string | undefined {
  return value === undefined || value === "" ? undefined : value;
}

function nip46UriInputText(): string {
  if (chance(0.5)) {
    const input: Nip46UriInput = {
      client: nip46Pubkey(),
      relays: Array.from({ length: int(4) }, nip46Relay),
      secret: chance(0.1) ? "" : randString(1 + int(24)),
      perms: chance(0.7) ? Array.from({ length: int(4) }, () => pick(NIP46_PERMS)) : undefined,
      name: chance(0.6) ? randString(1 + int(16)) : undefined,
      url: chance(0.4)
        ? chance(0.5)
          ? `https://${pick(NIP46_DOMAINS)}/${randString(4)}`
          : randString(1 + int(16))
        : undefined,
      image: chance(0.3) ? `https://${pick(NIP46_DOMAINS)}/i.png` : undefined,
    };
    return JSON.stringify(input);
  }
  const input: Nip46UriInput = {
    pubkey: chance(0.05) ? null : nip46Pubkey(),
    relays: Array.from({ length: int(4) }, nip46Relay),
    secret: chance(0.6) ? randString(1 + int(24)) : undefined,
  };
  return JSON.stringify(input);
}

// `nip27.tokenize` builds adversarial content from a fragment alphabet —
// every rule's prefix in mixed case plus the folding outliers U+212A and
// U+017F, bech32 charset runs, stray `1`s, invoice amounts and multipliers,
// URL punctuation, bracket balance, CJK/full-width neighbours, astral
// characters, and stop characters. Emoji tags toggle on and off and the
// `legacy` flag flips so bare bech32 entities surface intermittently.
const NIP27_PK = "11".repeat(32);
const NIP27_ID = "22".repeat(32);
const NIP27_NPUB = npubEncode(NIP27_PK);
const NIP27_NOTE = noteEncode(NIP27_ID);
const NIP27_NPROFILE = nprofileEncode({ pubkey: NIP27_PK, relays: ["wss://r.io"] });
const NIP27_NEVENT = neventEncode({ id: NIP27_ID, relays: ["wss://r.io"] });
const NIP27_NADDR = naddrEncode({
  identifier: "d-tag",
  pubkey: NIP27_PK,
  kind: 30023,
  relays: ["wss://r.io"],
});
const NIP27_NSEC = nsecEncode(hexToBytes("33".repeat(32)));
const NIP27_FRAGMENTS = [
  // nostr: references — valid, invalid, folded prefixes, truncated data
  `nostr:${NIP27_NPUB}`,
  `nostr:${NIP27_NOTE}`,
  `nostr:${NIP27_NPROFILE}`,
  `nostr:${NIP27_NEVENT}`,
  `nostr:${NIP27_NADDR}`,
  `nostr:${NIP27_NSEC}`,
  `NOSTR:${NIP27_NPUB}`,
  `noſtr:${NIP27_NOTE}`,
  `nostr:note1qqqqqqqqqqqq`,
  "nostr:",
  "nostr",
  "nostr:npub",
  `nostr:${NIP27_NPUB.slice(0, 30)}`,
  // bare bech32 (legacy flag only)
  NIP27_NPUB,
  NIP27_NOTE,
  NIP27_NPROFILE,
  NIP27_NSEC,
  NIP27_NPUB.toUpperCase(),
  "npub",
  "note1",
  "npub1x",
  // URLs — valid, dotless, trailing punctuation, brackets, folded scheme
  "http://a.b",
  "https://x.y/p.png",
  "https://x.y/a.MP4",
  "https://m.n/song.opus",
  "https://a.b/c",
  "http://w.z/x.mov?x=1",
  "HTTP://UP.D/x",
  "httpſ://fold.de",
  "https://a.b/tail).,;!?",
  "https://a.b/open(x)",
  "https://localhost/x",
  "https://a.b",
  "http://",
  "wss://r.io",
  "ws://r.io/relay",
  "Wſ://relay.de",
  "wss://no.dot",
  "https:/a.b",
  // invoices — prefixes, networks, amounts, multipliers, stray 1s
  "lnbc10u1xyz",
  "lnbc21n1qqqp",
  "lntb1qqqq",
  "lntbs1qqq",
  "lnbcrt1qq",
  "lightning:lnbc10u1xyz",
  "LIGHTNING:LNBC10U1XYZ",
  "lightning:",
  "ln",
  "lnx",
  "lnbc",
  "lnbcrt",
  "lnbcx1y",
  "lnbc10",
  "lnbc10z",
  "lnbc101xyz",
  "lnbc10a1x",
  "lnbc10ux",
  "lnbc1",
  "lnbc11",
  "lnbc100",
  "lnbc1u",
  "lnbc1uxyz",
  "lnbc0p1q",
  "lnbc5m1qq",
  "LNBC10U1XYZ",
  "lnbcrtn1x",
  // hashtags — boundaries, the 42-cap, unicode, marks
  "#a",
  "#TAG",
  "#_",
  "#42",
  "#日本語",
  "#café",
  "#",
  `#${"x".repeat(41)}`,
  `#${"x".repeat(43)}`,
  "#x́",
  "##",
  "a#b",
  // emoji shortcodes — present/absent, fold chars, empty rows
  ":wave:",
  ":K:",
  ":k:",
  ":a:",
  ":bad:",
  ":x-9_:",
  ":wave",
  "::",
  // glue and boundary characters
  "x",
  "e",
  "j",
  "n",
  "b",
  "i",
  "o",
  "1",
  "0",
  "9",
  "m",
  "u",
  "p",
  "M",
  "中",
  "文",
  "。",
  "、",
  "！",
  "（",
  "）",
  "ｓ",
  "＜",
  "Ｆ",
  "<",
  ">",
  '"',
  "'",
  "(",
  ")",
  "[",
  "]",
  ".",
  ",",
  ";",
  ":",
  "!",
  "?",
  "=",
  "@",
  "/",
  "\\",
  "|",
  "`",
  "~",
  "^",
  "$",
  "%",
  "&",
  "*",
  "+",
  "{",
  "}",
  "😀",
  "🎉",
  "K",
  "ſ",
  "_",
  "-",
  " ",
  "​",
];

const NIP27_EMOJI_SETS: string[][][] = [
  [["emoji", "wave", "https://a.b/w.gif"]],
  [
    ["emoji", "K", "https://a.b/k.png"],
    ["emoji", "k", "https://a.b/kl.png"],
  ],
  [
    ["emoji", "wave", "https://a.b/first.gif"],
    ["emoji", "wave", "https://a.b/last.gif"],
  ],
  [["emoji", "", ""]],
];

const NIP27_IMETAS: Array<Record<string, string>> = [
  { "https://a.b/c": "image/png" },
  { "https://x.y/p.png": "video/mp4" },
  { "https://m.n/song.opus": "audio/mpeg" },
  { "https://a.b/c": "text/html" },
  { "https://w.z/x.mov?x=1": "image/webp" },
];

type Nip27TokenizeInput = {
  content: string;
  tags?: string[][];
  legacy?: boolean;
  imeta?: Record<string, string>;
};

function nip27TokenizeInputText(): string {
  const parts: string[] = [];
  const count = 1 + int(14);
  for (let i = 0; i < count; i++) {
    if (chance(0.18)) {
      parts.push(" ");
    }
    parts.push(pick(NIP27_FRAGMENTS));
  }
  const input: Nip27TokenizeInput = { content: parts.join("") };
  if (chance(0.35)) {
    input.tags = pick(NIP27_EMOJI_SETS);
  }
  if (chance(0.4)) {
    input.legacy = true;
  }
  if (chance(0.3)) {
    input.imeta = pick(NIP27_IMETAS);
  }
  return JSON.stringify(input);
}

const SURROGATE_STREAM_COUNT = 200_000;
const SURROGATE_EVENT_ID = "11".repeat(32);
const SURROGATE_EVENT_PUBKEY = "22".repeat(32);
const SURROGATE_EVENT_SIG = "33".repeat(64);

function surrogateHex4(unit: number): string {
  let hex = unit.toString(16).padStart(4, "0");
  if (chance(0.5)) {
    hex = hex
      .split("")
      .map((c) => (chance(0.5) ? c.toUpperCase() : c))
      .join("");
  }
  return hex;
}

function highSurrogateEscape(): string {
  return `\\u${surrogateHex4(0xd800 + int(0x400))}`;
}

function lowSurrogateEscape(): string {
  return `\\u${surrogateHex4(0xdc00 + int(0x400))}`;
}

function validSurrogatePairEscape(): string {
  return `${highSurrogateEscape()}${lowSurrogateEscape()}`;
}

function multibyteAdjacentToBackslashes(): string {
  const text = pick(["é", "中", "€", "😀", "🎉", "e\u0301", "é中😀", "e\u0301€"]);
  const slashes = "\\".repeat(2 * (1 + int(3)));
  return chance(0.5) ? `${text}${slashes}` : `${slashes}${text}`;
}

function surrogateStringToken(kind: number): { text: string; stringShaped: boolean } {
  const plain = pick(["a", "gm", "x y", "é中😀", "e\u0301"]);
  switch (kind) {
    case 0:
      return { text: `"${highSurrogateEscape()}"`, stringShaped: true };
    case 1:
      return { text: `"${lowSurrogateEscape()}"`, stringShaped: true };
    case 2:
      return { text: `"${validSurrogatePairEscape()}"`, stringShaped: true };
    case 3:
      return { text: `"${lowSurrogateEscape()}${highSurrogateEscape()}"`, stringShaped: true };
    case 4:
      return { text: `"${highSurrogateEscape()}${highSurrogateEscape()}"`, stringShaped: true };
    case 5:
      return { text: `"abc${highSurrogateEscape()}"`, stringShaped: true };
    case 6:
      return {
        text: `"${highSurrogateEscape()}${pick(["x", "é", "😀"])}${lowSurrogateEscape()}"`,
        stringShaped: true,
      };
    case 7:
      return {
        text: `"${"\\".repeat(pick([1, 3, 5]))}u${surrogateHex4(0xd800 + int(0x400))}"`,
        stringShaped: true,
      };
    case 8:
      return {
        text: `"${"\\".repeat(pick([2, 4, 6]))}u${surrogateHex4(0xd800 + int(0x400))}"`,
        stringShaped: true,
      };
    case 9:
      return {
        text: `"${"\\".repeat(pick([1, 3, 5]))}u${surrogateHex4(0xdc00 + int(0x400))}"`,
        stringShaped: true,
      };
    case 10:
      return {
        text: `"${"\\".repeat(pick([2, 4, 6]))}u${surrogateHex4(0xdc00 + int(0x400))}"`,
        stringShaped: true,
      };
    case 11:
      return { text: `"${highSurrogateEscape()}\\u0041"`, stringShaped: true };
    case 12:
      return {
        text: `"${multibyteAdjacentToBackslashes()}${validSurrogatePairEscape()}"`,
        stringShaped: true,
      };
    case 13:
      return {
        text: `"${multibyteAdjacentToBackslashes()}${highSurrogateEscape()}"`,
        stringShaped: true,
      };
    case 14:
      return {
        text: `"${multibyteAdjacentToBackslashes()}${lowSurrogateEscape()}"`,
        stringShaped: true,
      };
    case 15:
      return { text: `"${plain}\\u"`, stringShaped: true };
    case 16:
      return { text: `"${plain}\\uD8"`, stringShaped: true };
    case 17:
      return { text: `"${plain}\\uD83D\\u"`, stringShaped: true };
    case 18:
      return { text: `"${plain}\\"`, stringShaped: true };
    case 19:
      return { text: `"${plain}\\`, stringShaped: true };
    case 20:
      return { text: `"${plain}\\u0041\\\\uD800"`, stringShaped: true };
    case 21:
      return {
        text: `"${validSurrogatePairEscape()}${multibyteAdjacentToBackslashes()}"`,
        stringShaped: true,
      };
    case 22:
      return { text: `"${lowSurrogateEscape()}${validSurrogatePairEscape()}"`, stringShaped: true };
    case 23:
      return {
        text: `"${highSurrogateEscape()}${validSurrogatePairEscape()}"`,
        stringShaped: true,
      };
    default:
      return { text: JSON.stringify(plain), stringShaped: true };
  }
}

function surrogateObjectKey(): string {
  const escape = pick([highSurrogateEscape(), lowSurrogateEscape(), validSurrogatePairEscape()]);
  return `"k${escape}"`;
}

function nestSurrogateValue(inner: string, depth: number, surrogateKeys: boolean): string {
  let value = inner;
  for (let level = 0; level < depth; level++) {
    if (chance(0.5)) {
      const key = surrogateKeys && chance(0.7) ? surrogateObjectKey() : JSON.stringify(`k${level}`);
      value = `{${key}:${value}}`;
    } else {
      value = `[${value}]`;
    }
  }
  return value;
}

function surrogateFragment(): { text: string; stringShaped: boolean } {
  const roll = int(100);
  if (roll < 58) {
    return surrogateStringToken(int(25));
  }
  if (roll < 76) {
    const inner = surrogateStringToken(int(15)).text;
    return {
      text: nestSurrogateValue(inner, 1 + int(32), chance(0.75)),
      stringShaped: false,
    };
  }
  if (roll < 86) {
    const inner = surrogateStringToken(int(15)).text;
    const duplicate = chance(0.5) ? `"dup":${inner},"dup":${inner}` : `"dup":1,"dup":2`;
    return {
      text: nestSurrogateValue(`{${duplicate}}`, int(32), chance(0.5)),
      stringShaped: false,
    };
  }
  if (roll < 94) {
    return {
      text: pick([
        "null",
        "true",
        "0",
        "1",
        "[]",
        "{}",
        "[1,2,3]",
        '{"plain":"é中😀"}',
        JSON.stringify({ plain: ["é", "中", "😀", "e\u0301"] }),
      ]),
      stringShaped: false,
    };
  }
  return surrogateStringToken(20 + int(5));
}

function surrogateEventText(fragment: string, placement: number): string {
  const content = placement === 1 ? fragment : '"gm"';
  const tags = placement === 2 ? `[["t",${fragment}]]` : "[]";
  const extra = placement === 0 ? `,"ignored":${fragment}` : "";
  return `{"id":"${SURROGATE_EVENT_ID}","pubkey":"${SURROGATE_EVENT_PUBKEY}","created_at":1700000000,"kind":1,"tags":${tags},"content":${content},"sig":"${SURROGATE_EVENT_SIG}"${extra}}`;
}

function acceptEventJsonText(text: string): boolean {
  const parsed = parseWireJson(text);
  return parsed !== undefined && acceptWireEvent(parsed);
}

type CaseRecord = {
  i: number;
  input: string;
  out?: unknown;
  err?: string;
  nonCanonicalJson?: boolean;
};

function capture(run: () => unknown): { out?: unknown; err?: string } {
  try {
    return { out: run() };
  } catch (error) {
    return { err: error instanceof Error ? error.constructor.name : "Error" };
  }
}

// oxlint-disable-next-line typescript/no-unnecessary-type-parameters
function parseJson<T>(raw: string): T {
  // The input is generator-produced JSON text; the cast narrows `unknown` to
  // the shape the capability's public API expects.
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion
  return JSON.parse(raw) as T;
}

type Capability = { name: string; count?: number; make: () => CaseRecord };

const CAPABILITIES: ReadonlyArray<Capability> = [
  {
    name: "core.json-surrogates",
    count: SURROGATE_STREAM_COUNT,
    make: () => {
      const fragment = surrogateFragment();
      const placement = fragment.stringShaped ? int(3) : 0;
      const input = surrogateEventText(fragment.text, placement);
      if (acceptEventJsonText(input)) {
        return { i: 0, input, out: true };
      }
      return { i: 0, input, err: "reject" };
    },
  },
  {
    name: "core.event.serialize",
    make: () => {
      const input = rawUnsignedEvent();
      return { i: 0, input, ...capture(() => serializeEvent(parseJson<UnsignedEvent>(input))) };
    },
  },
  {
    name: "core.event.id",
    make: () => {
      const input = rawUnsignedEvent();
      return { i: 0, input, ...capture(() => getEventHash(parseJson<UnsignedEvent>(input))) };
    },
  },
  {
    name: "core.filter.match",
    make: () => {
      const input = matchInputText();
      return {
        i: 0,
        input,
        ...capture(() => {
          const { filter, event } = parseJson<{ filter: Filter; event: Event }>(input);
          return matchFilter(filter, event);
        }),
      };
    },
  },
  {
    name: "core.filter.canonicalize",
    make: () => {
      const input = filterJson();
      return {
        i: 0,
        input,
        ...capture(() => JSON.stringify(canonicalizeFilter(parseJson<Filter>(input)))),
      };
    },
  },
  {
    name: "core.message.client",
    make: () => {
      const input = injectSurrogate(clientMessageText());
      return {
        i: 0,
        input,
        ...capture(() => encodeClientMessage(parseClientMessage(input))),
      };
    },
  },
  {
    name: "core.message.relay",
    make: () => {
      const input = injectSurrogate(relayMessageText());
      return {
        i: 0,
        input,
        ...capture(() => encodeRelayMessage(parseRelayMessage(input))),
      };
    },
  },
  {
    name: "nip10.thread",
    make: () => {
      const input = nip10TagsText();
      return {
        i: 0,
        input,
        ...capture(() => threadJson(parseThreadTags(parseJson<{ tags: Tag[] }>(input)))),
      };
    },
  },
  {
    name: "nip46.uri",
    make: () => {
      const input = nip46UriInputText();
      return {
        i: 0,
        input,
        ...capture(() => {
          const req = parseJson<Nip46UriInput>(input);
          if (req.client !== undefined) {
            const uri = createNostrConnectURI({
              clientPubkey: req.client,
              relays: req.relays,
              secret: req.secret ?? "",
              perms: req.perms,
              name: req.name,
              url: req.url,
              image: req.image,
            });
            const parsed = parseNostrConnectURI(uri);
            const expectedPerms = (req.perms?.length ?? 0) > 0 ? req.perms : undefined;
            if (
              parsed.clientPubkey !== req.client.toLowerCase() ||
              parsed.secret !== (req.secret ?? "") ||
              JSON.stringify(parsed.relays) !== JSON.stringify(req.relays) ||
              JSON.stringify(parsed.perms) !== JSON.stringify(expectedPerms) ||
              parsed.name !== emptyIsAbsent(req.name) ||
              parsed.url !== emptyIsAbsent(req.url) ||
              parsed.image !== emptyIsAbsent(req.image)
            ) {
              throw new Error("nostrconnect round-trip mismatch");
            }
            return {
              uri,
              parsed: {
                clientPubkey: parsed.clientPubkey,
                relays: parsed.relays,
                secret: parsed.secret,
                perms: parsed.perms ?? [],
                name: parsed.name ?? null,
                url: parsed.url ?? null,
                image: parsed.image ?? null,
              },
            };
          }
          const pointer = {
            pubkey: req.pubkey ?? "",
            relays: req.relays,
            secret: req.secret,
          };
          const uri = toBunkerURL(pointer);
          const parsed = parseBunkerURL(uri);
          if (parsed === undefined) {
            throw new Error("bunker round-trip rejected");
          }
          if (
            parsed.pubkey !== pointer.pubkey.toLowerCase() ||
            JSON.stringify(parsed.relays) !== JSON.stringify(pointer.relays) ||
            parsed.secret !== emptyIsAbsent(pointer.secret)
          ) {
            throw new Error("bunker round-trip mismatch");
          }
          return {
            uri,
            parsed: {
              pubkey: parsed.pubkey,
              relays: parsed.relays,
              secret: parsed.secret ?? null,
            },
          };
        }),
      };
    },
  },
  {
    name: "nip19.codec",
    make: () => {
      const input = nip19CaseText();
      return {
        i: 0,
        input,
        ...capture(() => {
          const req = parseJson<{ op: string; entity?: EntityJson; input?: string }>(input);
          if (req.op === "encode" && req.entity !== undefined) {
            return encodeEntity(req.entity);
          }
          if (req.input === undefined) {
            throw new Error("decode case without input");
          }
          return toJson(nip19Decode(req.input));
        }),
      };
    },
  },
  {
    name: "nip27.tokenize",
    make: () => {
      const input = nip27TokenizeInputText();
      return {
        i: 0,
        input,
        ...capture(() => {
          const req = parseJson<Nip27TokenizeInput>(input);
          const options: ParseContentOptions = {};
          if (req.legacy === true) {
            options.legacyBech32 = true;
          }
          if (req.imeta !== undefined) {
            options.imeta = new Map(Object.entries(req.imeta));
          }
          const source =
            req.tags === undefined ? req.content : { content: req.content, tags: req.tags };
          return blocksJson(parseContent(source, options));
        }),
      };
    },
  },
  {
    name: "nip44.v2",
    make: () => {
      const input = nip44CaseText();
      return {
        i: 0,
        input,
        ...capture(() => {
          const req = parseJson<{
            op: string;
            conversation_key?: string;
            nonce?: string;
            plaintext?: string;
            payload?: string;
          }>(input);
          if (req.op === "encrypt") {
            return nip44Encrypt(
              req.plaintext ?? "",
              hexToBytes(req.conversation_key ?? ""),
              hexToBytes(req.nonce ?? ""),
            );
          }
          if (req.op === "decrypt") {
            return nip44Decrypt(req.payload ?? "", hexToBytes(req.conversation_key ?? ""));
          }
          throw new Error(`unknown nip44 op ${req.op}`);
        }),
      };
    },
  },
];

function parseArgs(): { seed: number; count: number; out: string } {
  const args = process.argv.slice(2);
  const get = (flag: string): string | undefined => {
    const at = args.indexOf(flag);
    return at === -1 ? undefined : args.at(at + 1);
  };
  const seed = Number(get("--seed") ?? "0");
  const count = Number(get("--count") ?? "0");
  const out = get("--out") ?? "target/parity";
  if (!Number.isInteger(seed) || !Number.isInteger(count) || count <= 0) {
    throw new Error("usage: diff.ts --seed <n> --count <n> [--out <dir>]");
  }
  return { seed, count, out };
}

const { seed, count, out } = parseArgs();
mkdirSync(out, { recursive: true });

for (const capability of CAPABILITIES) {
  useStream(seed); // same seed → same stream for every capability
  const caseCount = capability.count ?? count;
  const lines: string[] = [JSON.stringify({ capability: capability.name, seed, count: caseCount })];
  for (let i = 0; i < caseCount; i++) {
    const rec = capability.make();
    if (isNonCanonicalJson(rec.input)) {
      rec.nonCanonicalJson = true;
    }
    lines.push(JSON.stringify({ ...rec, i }));
  }
  writeFileSync(join(out, `${capability.name}.jsonl`), `${lines.join("\n")}\n`);
  console.log(`${capability.name}: ${caseCount} cases`);
}
