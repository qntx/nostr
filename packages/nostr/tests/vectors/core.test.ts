import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import { SYNC_MAX_NEED_PER_RELAY } from "../../src/client/sync.ts";
import { EventBuilder } from "../../src/core/builder.ts";
import type { ProfileMetadata } from "../../src/core/builder.ts";
import {
  EventValidationError,
  FilterError,
  HexError,
  MessageError,
  UrlError,
} from "../../src/core/error.ts";
import {
  acceptWireEvent,
  serializeEvent,
  getEventHash,
  itemCompare,
  isReplaceableWinner,
  signedMatchesUnsigned,
  sortEvents,
  validateSignedEvent,
} from "../../src/core/event.ts";
import type { Event, UnsignedEvent } from "../../src/core/event.ts";
import {
  canonicalizeFilter,
  filterFingerprint,
  getFilterLimit,
  matchFilter,
} from "../../src/core/filter.ts";
import type { Filter } from "../../src/core/filter.ts";
import { parseJson } from "../../src/core/json.ts";
import { Keys, signEvent } from "../../src/core/key.ts";
import {
  classifyKind,
  isAddressableKind,
  isEphemeralKind,
  isRegularKind,
  isReplaceableKind,
} from "../../src/core/kind.ts";
import { MAX_PEER_MESSAGE_CHARS } from "../../src/core/limits.ts";
import {
  encodeClientMessage,
  encodeRelayMessage,
  mergeCountHll,
  parseClientMessage,
  parseRelayMessage,
} from "../../src/core/message.ts";
import { eventExpiration, formatEventAddress, parseEventAddress, Tag } from "../../src/core/tag.ts";
import { assertHex32, bytesToHex, hexToBytes, isHex32, normalizeURL } from "../../src/core/util.ts";
import { parseBlobDescriptor } from "../../src/nips/blossom.ts";
import { MAX_BLOB_BYTES, MAX_JSON_BYTES } from "../../src/nips/http.ts";
import { parseNip05Document } from "../../src/nips/nip05.ts";
import { parseRelayInformation } from "../../src/nips/nip11.ts";
import { DEFAULT_FRAME_SIZE_LIMIT } from "../../src/nips/nip77.ts";
import {
  MAX_RELAY_HINTS_PER_SOURCE,
  MAX_ROUTED_RELAYS_PER_OPERATION,
} from "../../src/nips/relay-admission.ts";
import { MAX_AUTH_SIGNATURES_PER_CONNECTION } from "../../src/relay/auth.ts";
import { DEFAULT_MAX_FETCH_EVENTS, STABLE_CONNECTION_MS } from "../../src/relay/relay.ts";
import { MAX_PENDING_DELETIONS, MAX_TOMBSTONES } from "../../src/storage/deletion.ts";
import { MAX_FILTER_PLANS } from "../../src/storage/query.ts";
import { expandVectorRaw } from "./raw.ts";
import type { VectorRaw } from "./raw.ts";

// Shared vectors also replayed against rust-nostr by crates/interop; regenerate with
// `bun scripts/parity/gen/core.ts`.
type Cases<T> = { cases: T[] };

function readVector<T>(name: string): T[] {
  const doc = JSON.parse(
    readFileSync(join(import.meta.dirname, "../../../../vectors/core", name), "utf8"),
  ) as Cases<T>;
  return doc.cases;
}

const serialize = readVector<{
  unsigned: UnsignedEvent;
  serialized: string;
  id: string;
}>("event-serialize.json");
const signed = readVector<{
  secretKey: string;
  aux: string;
  unsigned: UnsignedEvent;
  event: Event;
}>("event-sign.json");
const eventValidateCases = readVector<{
  reason: string;
  raw: string;
  parsed?: string;
  error?: string;
}>("event-validate.json");
const matchFilterCases = readVector<{
  filter: Filter;
  event: Event;
  matches?: boolean;
  error?: string;
}>("filter-match.json");
const filterLimitCases = readVector<{ filter: Filter; limit?: number | null; error?: string }>(
  "filter-limit.json",
);
const canonicalizeCases = readVector<{ input: Filter; canonicalJson?: string; error?: string }>(
  "filter-canonicalize.json",
);
const fingerprintCases = readVector<{ filters: Filter[]; fingerprint?: string; error?: string }>(
  "filter-fingerprint.json",
);
const clientMessageCases = readVector<{ raw: string; encoded?: string; error?: string }>(
  "message-client.json",
);
const relayMessageCases = readVector<{ raw: string; encoded?: string; error?: string }>(
  "message-relay.json",
);
const mergeHllCases = readVector<{ inputs: string[]; output?: string; error?: string }>(
  "count-hll.json",
);
const kindCases = readVector<{
  kind: number;
  regular: boolean;
  replaceable: boolean;
  ephemeral: boolean;
  addressable: boolean;
  class: string;
}>("kind-classify.json");
type AddressParseCase = {
  op: "parse";
  input: string;
  parsed: { kind: number; pubkey: string; identifier: string } | null;
};
type AddressFormatCase = {
  op: "format";
  kind: number;
  pubkey: string;
  identifier: string;
  formatted: string;
};
const addressCases = readVector<AddressParseCase | AddressFormatCase>("tag-address.json");
const normalizeUrlCases = readVector<{ input: string; output?: string; error?: string }>(
  "url-normalize.json",
);
const hexCases = readVector<{
  op: "caller" | "wire";
  input: string;
  output?: string;
  error?: string;
}>("hex.json");

type TagBuildCase = {
  op: string;
  id?: string;
  pubkey?: string;
  relay?: string;
  marker?: string;
  petname?: string;
  address?: string;
  identifier?: string;
  hashtag?: string;
  url?: string;
  kind?: number | string;
  tag: ReadonlyArray<string>;
  rust?: boolean;
};
const tagBuildCases = readVector<TagBuildCase>("tag-build.json");

type EventOrderSortCase = { op: "sort" | "item"; events: Event[]; order: string[] };
type EventOrderCase =
  | EventOrderSortCase
  | { op: "winner"; candidate: Event; incumbent: Event; wins: boolean };
const eventOrderCases = readVector<EventOrderCase>("event-order.json");
const orderSortCases = eventOrderCases.filter((c): c is EventOrderSortCase => c.op === "sort");
const orderItemCases = eventOrderCases.filter((c): c is EventOrderSortCase => c.op === "item");
const orderWinnerCases = eventOrderCases.filter(
  (c): c is Extract<EventOrderCase, { op: "winner" }> => c.op === "winner",
);

const expirationCases = readVector<{ name: string; tags: string[][]; expiration: number | null }>(
  "expiration.json",
);
const jsonSurrogateCases = readVector<{
  reason: string;
  raw: string;
  accept: boolean;
  nonCanonicalJson?: boolean;
}>("json-surrogates.json");
type JsonNestingCase = {
  reason: string;
  entry: "event" | "relay" | "client" | "nip11" | "nip05" | "blossom";
  raw: VectorRaw;
  accept: boolean;
  nonCanonicalJson?: boolean;
};
const jsonNestingCases = readVector<JsonNestingCase>("json-nesting.json");

const signedMatchesCases = readVector<{
  unsigned: UnsignedEvent;
  event: Event;
  matches: boolean;
  rust?: boolean;
}>("event-signed-matches.json");

function expirationExpectation(value: number | null): number | undefined {
  if (value === null) {
    return undefined;
  }
  return value;
}

function noThrow(run: () => unknown): boolean {
  try {
    run();
    return true;
  } catch {
    return false;
  }
}

const jsonNestingEntries: Record<JsonNestingCase["entry"], (raw: string) => boolean> = {
  event: (raw) => acceptWireEvent(parseJson(raw)),
  relay: (raw) => noThrow(() => parseRelayMessage(raw)),
  client: (raw) => noThrow(() => parseClientMessage(raw)),
  nip11: (raw) => {
    const parsed = parseJson(raw);
    return parsed !== undefined && noThrow(() => parseRelayInformation(parsed));
  },
  nip05: (raw) => {
    const parsed = parseJson(raw);
    return parsed !== undefined && noThrow(() => parseNip05Document(parsed));
  },
  blossom: (raw) => {
    const parsed = parseJson(raw);
    return parsed !== undefined && noThrow(() => parseBlobDescriptor(parsed));
  },
};

function acceptsJsonNesting(c: JsonNestingCase): boolean {
  return jsonNestingEntries[c.entry](expandVectorRaw(c.raw));
}

function runTagBuildCase(c: TagBuildCase): ReadonlyArray<string> {
  switch (c.op) {
    case "e":
      return Tag.e(c.id ?? "", c.relay, c.marker, c.pubkey);
    case "p":
      return Tag.p(c.pubkey ?? "", c.relay, c.petname);
    case "a":
      return Tag.a(c.address ?? "", c.relay);
    case "d":
      return Tag.d(c.identifier ?? "");
    case "t":
      return Tag.t(c.hashtag ?? "");
    case "r":
      return Tag.r(c.url ?? "", c.marker);
    case "k":
      return Tag.k(c.kind ?? 0);
    default:
      throw new Error(`unknown tag op ${c.op}`);
  }
}

type BuilderCase = {
  op: string;
  content?: string;
  kind?: number;
  tags?: string[][];
  meta?: ProfileMetadata;
  pubkeys?: string[];
  targets?: ReadonlyArray<string | { id: string; kind?: number } | { address: string }>;
  reason?: string;
  target?: Event;
  relay?: string;
  p_pubkey?: string;
  unsignedJson?: string;
  error?: string;
};
const builderCases = readVector<BuilderCase>("builder.json");
const builderValid = builderCases.filter((c) => c.error === undefined);
const builderInvalid = builderCases.filter((c) => c.error !== undefined);

const BUILD_PK = "90a80db6eb294b9eab0b4e8ddfa3efe7263458ce2d07566df4e6c58868feef23";

function runBuilderCase(c: BuilderCase): EventBuilder {
  switch (c.op) {
    case "text_note":
      return EventBuilder.textNote(c.content ?? "");
    case "new": {
      const builder = new EventBuilder(c.kind ?? 0, c.content ?? "");
      builder.tags(c.tags ?? []);
      return builder;
    }
    case "metadata":
      return EventBuilder.metadata(c.meta ?? {});
    case "contacts":
      return EventBuilder.contacts(c.pubkeys ?? []);
    case "deletion":
      return EventBuilder.deletion(c.targets ?? [], c.reason ?? "");
    case "reaction":
      if (c.target === undefined) {
        throw new Error("reaction case missing target");
      }
      return EventBuilder.reaction(
        c.target,
        c.content ?? "+",
        c.relay === undefined ? undefined : { relayHint: c.relay },
      );
    case "repost":
      if (c.target === undefined) {
        throw new Error("repost case missing target");
      }
      return EventBuilder.repost(c.target, { relayHint: c.relay ?? "" });
    case "generic_repost":
      if (c.target === undefined) {
        throw new Error("generic_repost case missing target");
      }
      if (c.p_pubkey === undefined) {
        return EventBuilder.genericRepost(c.target, { relayHint: c.relay ?? "" });
      }
      return EventBuilder.genericRepost(c.target, {
        relayHint: c.relay ?? "",
        pPubkey: c.p_pubkey,
      });
    default:
      throw new Error(`unknown builder op ${c.op}`);
  }
}

// Derived vectors kept out of the test bodies: `??`, `||` and ternaries inside
// `test` callbacks are rejected by the no-conditional-in-test lint.
const filterLimits = filterLimitCases
  .filter((c) => c.error === undefined)
  .map((c) => ({
    filter: c.filter,
    limit: c.limit ?? Number.POSITIVE_INFINITY,
  }));
const filterErrors = filterLimitCases.filter((c) => c.error !== undefined);
const matchValid = matchFilterCases.filter((c) => c.error === undefined);
const matchInvalid = matchFilterCases.filter((c) => c.error !== undefined);
const canonicalizeValid = canonicalizeCases.filter((c) => c.error === undefined);
const canonicalizeInvalid = canonicalizeCases.filter((c) => c.error !== undefined);
const fingerprintValid = fingerprintCases.filter((c) => c.error === undefined);
const fingerprintInvalid = fingerprintCases.filter((c) => c.error !== undefined);
const clientMessages = clientMessageCases
  .filter((c) => c.error === undefined)
  .map((c) => ({ raw: c.raw, expected: c.encoded ?? c.raw }));
const clientMessagesInvalid = clientMessageCases.filter((c) => c.error !== undefined);
const relayMessages = relayMessageCases
  .filter((c) => c.error === undefined)
  .map((c) => ({ raw: c.raw, expected: c.encoded ?? c.raw }));
const relayMessagesInvalid = relayMessageCases.filter((c) => c.error !== undefined);
const mergeHllValid = mergeHllCases.filter((c) => c.error === undefined);
const mergeHllInvalid = mergeHllCases.filter((c) => c.error !== undefined);
const addressParse = addressCases
  .filter((c): c is AddressParseCase => c.op === "parse")
  .map((c) => ({ input: c.input, expected: c.parsed ?? undefined }));
const addressFormats = addressCases.filter((c): c is AddressFormatCase => c.op === "format");
const normalizeUrlValid = normalizeUrlCases.filter((c) => c.error === undefined);
const normalizeUrlInvalid = normalizeUrlCases.filter((c) => c.error !== undefined);
const hexCallerValid = hexCases.filter((c) => c.op === "caller" && c.error === undefined);
const hexCallerInvalid = hexCases.filter((c) => c.op === "caller" && c.error !== undefined);
const hexWireValid = hexCases.filter((c) => c.op === "wire" && c.error === undefined);
const hexWireInvalid = hexCases.filter((c) => c.op === "wire" && c.error !== undefined);

describe("vectors/core", () => {
  test("event serialize: canonical serialization and id", () => {
    for (const c of serialize) {
      expect(serializeEvent(c.unsigned)).toBe(c.serialized);
      expect(getEventHash(c.unsigned)).toBe(c.id);
    }
  });

  test("event sign: signEvent with fixed aux reproduces id and sig", () => {
    for (const c of signed) {
      const aux = hexToBytes(c.aux);
      const keys = Keys.fromSecretKey(c.secretKey);
      const event = signEvent(c.unsigned, keys, aux);
      expect(event).toStrictEqual(c.event);
    }
  });

  test("event validate: invalid wire events rejected", () => {
    for (const c of eventValidateCases.filter((c) => c.error !== undefined)) {
      expect(validateSignedEvent(JSON.parse(c.raw) as unknown)).toBe(false);
    }
  });

  test("event validate: raw JSON rulings (dup keys, int spellings, bounds)", () => {
    for (const c of eventValidateCases.filter((c) => c.parsed !== undefined)) {
      const parsed = JSON.parse(c.raw) as Event;
      expect(validateSignedEvent(parsed)).toBe(true);
      expect(
        JSON.stringify({
          id: parsed.id,
          pubkey: parsed.pubkey,
          created_at: parsed.created_at,
          kind: parsed.kind,
          tags: parsed.tags,
          content: parsed.content,
          sig: parsed.sig,
        }),
      ).toBe(c.parsed);
    }
  });

  test("json surrogates: raw event text acceptance", () => {
    const acceptsWireEventText = (raw: string): boolean => {
      const parsed = parseJson(raw);
      return acceptWireEvent(parsed);
    };
    for (const c of jsonSurrogateCases) {
      expect(acceptsWireEventText(c.raw)).toBe(c.accept);
    }
  });

  test("json nesting: shared entries acceptance", () => {
    for (const c of jsonNestingCases) {
      expect(acceptsJsonNesting(c)).toBe(c.accept);
    }
  });

  test("filter match", () => {
    for (const c of matchValid) {
      expect(matchFilter(c.filter, c.event)).toBe(c.matches);
    }
    for (const c of matchInvalid) {
      expect(() => matchFilter(c.filter, c.event)).toThrow(FilterError);
    }
  });

  test("filter limit (null = unbounded)", () => {
    for (const c of filterLimits) {
      expect(getFilterLimit(c.filter)).toBe(c.limit);
    }
    for (const c of filterErrors) {
      expect(() => getFilterLimit(c.filter)).toThrow(FilterError);
    }
  });

  test("filter canonicalize and fingerprint", () => {
    for (const c of canonicalizeValid) {
      expect(JSON.stringify(canonicalizeFilter(c.input))).toBe(c.canonicalJson);
    }
    for (const c of canonicalizeInvalid) {
      expect(() => canonicalizeFilter(c.input)).toThrow(FilterError);
    }
    for (const c of fingerprintValid) {
      expect(filterFingerprint(c.filters)).toBe(c.fingerprint);
    }
    for (const c of fingerprintInvalid) {
      expect(() => filterFingerprint(c.filters)).toThrow(FilterError);
    }
  });

  test("client messages: parse -> encode", () => {
    for (const c of clientMessages) {
      expect(encodeClientMessage(parseClientMessage(c.raw))).toBe(c.expected);
    }
  });

  test("client messages: invalid rejected", () => {
    for (const c of clientMessagesInvalid) {
      expect(() => parseClientMessage(c.raw)).toThrow(MessageError);
    }
  });

  test("relay messages: parse -> encode", () => {
    for (const c of relayMessages) {
      expect(encodeRelayMessage(parseRelayMessage(c.raw))).toBe(c.expected);
    }
  });

  test("relay messages: invalid rejected", () => {
    for (const c of relayMessagesInvalid) {
      expect(() => parseRelayMessage(c.raw)).toThrow(MessageError);
    }
  });

  test("count hll merges sketches", () => {
    for (const c of mergeHllValid) {
      expect(mergeCountHll(c.inputs)).toBe(c.output);
    }
  });

  test("count hll rejects malformed sketches", () => {
    for (const c of mergeHllInvalid) {
      expect(() => mergeCountHll(c.inputs)).toThrow(MessageError);
    }
  });

  test("kind classification", () => {
    for (const c of kindCases) {
      expect(isRegularKind(c.kind)).toBe(c.regular);
      expect(isReplaceableKind(c.kind)).toBe(c.replaceable);
      expect(isEphemeralKind(c.kind)).toBe(c.ephemeral);
      expect(isAddressableKind(c.kind)).toBe(c.addressable);
      expect(classifyKind(c.kind)).toBe(c.class);
    }
  });

  test("tag address parse/format", () => {
    for (const c of addressParse) {
      expect(parseEventAddress(c.input)).toStrictEqual(c.expected);
    }
    for (const c of addressFormats) {
      expect(formatEventAddress(c.kind, c.pubkey, c.identifier)).toBe(c.formatted);
    }
  });

  test("hex: caller decode accepts any case", () => {
    for (const c of hexCallerValid) {
      expect(assertHex32(c.input, "hex")).toBe(c.output);
    }
  });

  test("hex: caller decode rejects malformed input", () => {
    for (const c of hexCallerInvalid) {
      expect(() => assertHex32(c.input, "hex")).toThrow(HexError);
    }
  });

  test("hex: wire decode is strict lowercase", () => {
    for (const c of hexWireValid) {
      expect(isHex32(c.input)).toBe(true);
      expect(bytesToHex(hexToBytes(c.input))).toBe(c.output);
    }
    for (const c of hexWireInvalid) {
      expect(isHex32(c.input)).toBe(false);
    }
  });

  test("url normalize", () => {
    for (const c of normalizeUrlValid) {
      expect(normalizeURL(c.input)).toBe(c.output);
    }
  });

  test("url normalize rejects invalid URLs", () => {
    for (const c of normalizeUrlInvalid) {
      expect(c.error).toBe("UrlError");
      expect(() => normalizeURL(c.input)).toThrow(UrlError);
    }
  });

  test("builder: unsigned wire JSON", () => {
    for (const c of builderValid) {
      const unsigned = runBuilderCase(c).createdAt(1_700_000_000).buildUnsigned(BUILD_PK);
      const wire = JSON.stringify({
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
      });
      expect(wire).toBe(c.unsignedJson);
    }
  });

  test("builder: invalid inputs raise EventValidationError", () => {
    for (const c of builderInvalid) {
      expect(c.error).toBe("EventValidationError");
      expect(() => runBuilderCase(c)).toThrow(EventValidationError);
    }
  });

  test("tag build: every constructor output matches", () => {
    for (const c of tagBuildCases) {
      expect(runTagBuildCase(c)).toStrictEqual(c.tag);
    }
  });

  test("event order: sortEvents is newest-first with id tie-break", () => {
    for (const c of orderSortCases) {
      expect(sortEvents([...c.events]).map((e) => e.id)).toStrictEqual(c.order);
    }
  });

  test("event order: itemCompare is oldest-first with id tie-break", () => {
    for (const c of orderItemCases) {
      expect(c.events.toSorted(itemCompare).map((e) => e.id)).toStrictEqual(c.order);
    }
  });

  test("event order: isReplaceableWinner", () => {
    for (const c of orderWinnerCases) {
      expect(isReplaceableWinner(c.candidate, c.incumbent)).toBe(c.wins);
    }
  });

  test("event expiration follows NIP-40 parsing rules", () => {
    for (const c of expirationCases) {
      const event = { tags: c.tags } as unknown as Event;
      expect(eventExpiration(event)).toBe(expirationExpectation(c.expiration));
    }
  });

  test("signed matches unsigned: match and each field mismatch", () => {
    for (const c of signedMatchesCases) {
      expect(signedMatchesUnsigned(c.event, c.unsigned)).toBe(c.matches);
    }
  });
});

describe("core.shared-limits", () => {
  test("shared limits match the TypeScript constants", () => {
    const doc = JSON.parse(
      readFileSync(
        join(import.meta.dirname, "../../../../vectors/core/shared-limits.json"),
        "utf8",
      ),
    ) as { capability: string; limits: Record<string, number> };
    expect(doc.capability).toBe("core.shared-limits");
    const want = {
      authSignaturesPerConnection: MAX_AUTH_SIGNATURES_PER_CONNECTION,
      stableConnectionMs: STABLE_CONNECTION_MS,
      syncMaxNeedPerRelay: SYNC_MAX_NEED_PER_RELAY,
      relayHintsPerSource: MAX_RELAY_HINTS_PER_SOURCE,
      maxRoutedRelaysPerOperation: MAX_ROUTED_RELAYS_PER_OPERATION,
      maxFetchEvents: DEFAULT_MAX_FETCH_EVENTS,
      maxJsonDocumentBytes: MAX_JSON_BYTES,
      maxBlobBytes: MAX_BLOB_BYTES,
      maxPendingDeletions: MAX_PENDING_DELETIONS,
      maxTombstones: MAX_TOMBSTONES,
      maxFilterPlans: MAX_FILTER_PLANS,
      maxPeerMessageChars: MAX_PEER_MESSAGE_CHARS,
      negentropyFrameSizeLimit: DEFAULT_FRAME_SIZE_LIMIT,
    };
    expect(doc.limits).toStrictEqual(want);
  });
});
