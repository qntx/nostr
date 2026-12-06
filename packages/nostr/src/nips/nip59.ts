/**
 * NIP-59: Gift Wrap. Rumor → NIP-44 seal (kind 13) → gift wrap (kind 1059). Does not import signer,
 * relay, or client. Crypto is a structural type.
 *
 * @see https://github.com/nostr-protocol/nips/blob/master/59.md
 */
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { randomBytes } from "@noble/hashes/utils.js";

import { NostrError } from "../core/error.ts";
import type { Event, UnsignedEvent } from "../core/event.ts";
import { getEventHash, validateEvent, validateSignedEvent } from "../core/event.ts";
import { parseJson as parseStrictJson } from "../core/json.ts";
import { Keys, SecretKey, signEvent } from "../core/key.ts";
import { Kind } from "../core/kind.ts";
import type { Tag } from "../core/tag.ts";
import { Tag as TagBuilder } from "../core/tag.ts";
import { assertHex32, isRecord, nowSeconds, lowerAscii } from "../core/util.ts";
import { verifyEvent } from "../core/verifier.ts";
import type { EventVerifier } from "../core/verifier.ts";
import { encrypt, getConversationKey } from "./nip44.ts";
import type { Nip44DecryptOptions } from "./nip44.ts";

/** Unsigned event with a computed id. Never has `sig`. */
export type Rumor = UnsignedEvent & {
  readonly id: string;
};

/**
 * Structural crypto used by NIP-59. Satisfied by NostrSigner when nip44Encrypt/nip44Decrypt are
 * present. This module must not import src/signer/.
 */
export type Nip59Crypto = {
  getPublicKey: () => Promise<string>;
  signEvent: (unsigned: UnsignedEvent) => Promise<Event>;
  nip44Encrypt: (peer: string, plaintext: string) => Promise<string>;
  nip44Decrypt: (peer: string, payload: string, options?: Nip44DecryptOptions) => Promise<string>;
  /**
   * Optional batch unwrap: one entry per input event, preserving order — a Rumor on success or an
   * Error for that wrap's failure. A single bad wrap never fails the batch.
   */
  unwrapGiftWraps?: (events: ReadonlyArray<Event>) => Promise<ReadonlyArray<Rumor | Error>>;
};

export type Nip44Decryptor = {
  nip44Decrypt: (peer: string, payload: string, options?: Nip44DecryptOptions) => Promise<string>;
};

export type GiftWrapTimestamps = {
  readonly seal: number;
  readonly wrap: number;
};

/** `"wrap"` randomizes only the gift wrap; `"seal+wrap"` (default) randomizes both. */
export type TimestampRandomize = "wrap" | "seal+wrap";

export type WrapOptions = {
  /** Unix seconds used as the randomization window end. Default: floor(Date.now()/1000). */
  readonly now?: number | undefined;
  /**
   * Entropy source replacing @noble/hashes `randomBytes` for everything `wrap`/`createGiftWrap`
   * draws — in stream order: the ephemeral secret key (32-byte draws, redrawn while not a valid
   * scalar), the timestamp offset (4-byte big-endian u32 draws under the [0, 2 days) rejection
   * bound), the NIP-44 nonce (32 bytes), and the BIP-340 auxiliary randomness (32 bytes). In
   * `createSeal` only the timestamp offset is drawn here; the seal's nonce and aux belong to the
   * injected {@link Nip59Crypto}. `wrap` = seal draws then gift-wrap draws. Default: noble
   * `randomBytes`.
   */
  readonly randomBytes?: ((n: number) => Uint8Array) | undefined;
  /** When set, used as-is. Overrides now/randomBytes for this call. */
  readonly timestamps?: GiftWrapTimestamps | undefined;
  readonly relayHint?: string | undefined;
  /** Appended after the required wrap `p` tag. Never applied to the seal. */
  readonly extraTags?: ReadonlyArray<Tag> | undefined;
  /**
   * NIP-17 disappearing-message expiry (unix seconds): sets `["expiration", ts]` on the seal and on
   * the gift wrap, signalling relays to discard the wrap after that time.
   */
  readonly expiration?: number | undefined;
  /** Use ephemeral gift wrap kind 21059 instead of 1059 (NIP-59; relays MUST NOT store). */
  readonly ephemeral?: boolean | undefined;
  /**
   * Default `"seal+wrap"` (NIP-59). `"wrap"` = only wrap timestamp is randomized; seal uses
   * rumor.created_at.
   */
  readonly randomize?: TimestampRandomize | undefined;
};

export type SealOptions = Pick<
  WrapOptions,
  "now" | "randomBytes" | "timestamps" | "expiration" | "randomize"
>;

export class Nip59Error extends NostrError {
  override name = "Nip59Error";
}

export const TWO_DAYS_SECS: number = 2 * 24 * 60 * 60;

export function isGiftWrapKind(kind: number): boolean {
  return kind === Kind.GiftWrap || kind === Kind.GiftWrapEphemeral;
}

type Nip59CryptoInput = {
  getPublicKey: () => Promise<string>;
  signEvent: (unsigned: UnsignedEvent) => Promise<Event>;
  nip44Encrypt?: (peer: string, plaintext: string) => Promise<string>;
  nip44Decrypt?: (peer: string, payload: string, options?: Nip44DecryptOptions) => Promise<string>;
  unwrapGiftWraps?: (events: ReadonlyArray<Event>) => Promise<ReadonlyArray<Rumor | Error>>;
};

/** Narrow a signer-shaped object to {@link Nip59Crypto}, or throw. */
export function requireNip59Crypto(crypto: Nip59CryptoInput): Nip59Crypto {
  const encrypt = crypto.nip44Encrypt;
  const decrypt = crypto.nip44Decrypt;
  const batch = crypto.unwrapGiftWraps;
  if (!encrypt || !decrypt) {
    throw new Nip59Error("NIP-44 is required");
  }
  return {
    getPublicKey: async () => crypto.getPublicKey(),
    signEvent: async (unsigned) => crypto.signEvent(unsigned),
    nip44Encrypt: async (peer, plaintext) => encrypt.call(crypto, peer, plaintext),
    nip44Decrypt: async (peer, payload, options) => decrypt.call(crypto, peer, payload, options),
    ...(batch === undefined
      ? {}
      : {
          unwrapGiftWraps: async (events: ReadonlyArray<Event>) => batch.call(crypto, events),
        }),
  };
}

export function requireNip44Decryptor(crypto: {
  nip44Decrypt?: (peer: string, payload: string, options?: Nip44DecryptOptions) => Promise<string>;
}): Nip44Decryptor {
  const decrypt = crypto.nip44Decrypt;
  if (!decrypt) {
    throw new Nip59Error("NIP-44 is required");
  }
  return {
    nip44Decrypt: async (peer, payload, options) => decrypt.call(crypto, peer, payload, options),
  };
}

export function rumorToJson(rumor: Rumor): string {
  return JSON.stringify({
    id: rumor.id,
    pubkey: rumor.pubkey,
    created_at: rumor.created_at,
    kind: rumor.kind,
    tags: rumor.tags,
    content: rumor.content,
  });
}

export function eventToJson(event: Event): string {
  return JSON.stringify({
    id: event.id,
    pubkey: event.pubkey,
    created_at: event.created_at,
    kind: event.kind,
    tags: event.tags,
    content: event.content,
    sig: event.sig,
  });
}

function assertExpiration(ts: number): number {
  if (!Number.isSafeInteger(ts) || ts < 0) {
    throw new Nip59Error("expiration must be a non-negative safe integer");
  }
  return ts;
}

function defaultRandomInt(maxExclusive: number, drawBytes: (n: number) => Uint8Array): number {
  if (!Number.isSafeInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
    throw new Nip59Error("random bound must be a positive integer within uint32 range");
  }
  // rejection sampling: discard draws ≥ the largest multiple of maxExclusive that fits uint32
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  for (;;) {
    const bytes = drawBytes(4);
    const n = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0);
    if (n < limit) {
      return n % maxExclusive;
    }
  }
}

export function randomPastTimestamp(opts?: {
  now?: number | undefined;
  randomBytes?: ((n: number) => Uint8Array) | undefined;
}): number {
  const now = opts?.now ?? nowSeconds();
  const offset = defaultRandomInt(TWO_DAYS_SECS, opts?.randomBytes ?? randomBytes);
  return now - offset;
}

export function createRumor(
  pubkey: string,
  template: {
    kind: number;
    content?: string | undefined;
    tags?: ReadonlyArray<Tag> | undefined;
    created_at?: number | undefined;
  },
): Rumor {
  const unsigned: UnsignedEvent = {
    kind: template.kind,
    content: template.content ?? "",
    tags: template.tags ? [...template.tags] : [],
    created_at: template.created_at ?? nowSeconds(),
    pubkey: assertHex32(pubkey, "public key"),
  };
  return { ...unsigned, id: getEventHash(unsigned) };
}

export async function createSeal(
  crypto: Nip59Crypto,
  recipient: string,
  rumor: Rumor,
  opts?: SealOptions,
): Promise<Event> {
  const recipientPk = assertHex32(recipient, "public key");
  // The timestamp offset is drawn from `opts.randomBytes` before the crypto's nonce and aux so
  // a single recorded entropy stream replays in a fixed order: offset → nonce → aux.
  const created_at =
    opts?.timestamps?.seal ??
    (opts?.randomize === "wrap" ? rumor.created_at : randomPastTimestamp(opts));
  let content: string;
  try {
    content = await crypto.nip44Encrypt(recipientPk, rumorToJson(rumor));
  } catch (error) {
    throw new Nip59Error("failed to encrypt", { cause: error });
  }
  const tags: Tag[] = [];
  if (opts?.expiration !== undefined) {
    tags.push(["expiration", String(assertExpiration(opts.expiration))]);
  }
  const pubkey = await crypto.getPublicKey();
  return crypto.signEvent({
    kind: Kind.Seal,
    content,
    created_at,
    tags,
    pubkey,
  });
}

export function createGiftWrap(seal: Event, recipient: string, opts?: WrapOptions): Event {
  const recipientPk = assertHex32(recipient, "public key");
  const drawBytes = opts?.randomBytes ?? randomBytes;
  // Ephemeral key: redraw 32-byte candidates until a valid scalar. Stream order: key → offset →
  // nonce → aux. The candidates, the ephemeral secret key, and the conversation key are wiped
  // after use.
  let secretKey: SecretKey;
  for (;;) {
    const candidate = drawBytes(32);
    if (secp256k1.utils.isValidSecretKey(candidate)) {
      secretKey = SecretKey.fromBytes(candidate);
      candidate.fill(0);
      break;
    }
    candidate.fill(0);
  }
  try {
    const ephemeral = Keys.fromSecretKey(secretKey);
    const created_at =
      opts?.timestamps?.wrap ?? randomPastTimestamp({ ...opts, randomBytes: drawBytes });
    const secretBytes = secretKey.bytes;
    let conversationKey: Uint8Array | undefined;
    try {
      conversationKey = getConversationKey(secretBytes, recipientPk);
      const content = encrypt(eventToJson(seal), conversationKey, drawBytes(32));
      const tags: Tag[] = [TagBuilder.p(recipientPk, opts?.relayHint)];
      if (opts?.expiration !== undefined) {
        tags.push(["expiration", String(assertExpiration(opts.expiration))]);
      }
      tags.push(...(opts?.extraTags ?? []));
      return signEvent(
        {
          kind: opts?.ephemeral === true ? Kind.GiftWrapEphemeral : Kind.GiftWrap,
          content,
          created_at,
          tags,
          pubkey: ephemeral.publicKey,
        },
        ephemeral,
        drawBytes(32),
      );
    } finally {
      secretBytes.fill(0);
      conversationKey?.fill(0);
    }
  } finally {
    secretKey.zeroize();
  }
}

export async function wrap(
  crypto: Nip59Crypto,
  recipient: string,
  rumor: Rumor,
  opts?: WrapOptions,
): Promise<Event> {
  const seal = await createSeal(crypto, recipient, rumor, opts);
  return createGiftWrap(seal, recipient, opts);
}

function parseJson(text: string): unknown {
  const parsed = parseStrictJson(text);
  if (parsed === undefined) {
    throw new Nip59Error("invalid JSON");
  }
  return parsed;
}

function parseRumor(value: unknown): Rumor {
  if (!isRecord(value)) {
    throw new Nip59Error("invalid rumor");
  }
  if (Object.hasOwn(value, "sig")) {
    throw new Nip59Error("rumor must be unsigned");
  }
  const givenId = value["id"];
  if (!validateEvent(value)) {
    throw new Nip59Error("invalid rumor");
  }
  const unsigned: UnsignedEvent = {
    kind: value.kind,
    tags: value.tags,
    content: value.content,
    created_at: value.created_at,
    pubkey: lowerAscii(value.pubkey),
  };
  const expected = getEventHash(unsigned);
  if (typeof givenId === "string" && givenId !== expected) {
    throw new Nip59Error("invalid rumor");
  }
  return { ...unsigned, id: expected };
}

async function decryptLayer(
  crypto: Nip44Decryptor,
  peer: string,
  payload: string,
  options?: Nip44DecryptOptions,
): Promise<string> {
  try {
    return await crypto.nip44Decrypt(peer, payload, options);
  } catch (error) {
    throw new Nip59Error("failed to decrypt", { cause: error });
  }
}

export async function unwrap(
  crypto: Nip44Decryptor,
  giftWrap: Event,
  options?: { verify?: EventVerifier | undefined },
): Promise<Rumor> {
  const decryptor = requireNip44Decryptor(crypto);
  const verify = options?.verify ?? verifyEvent;
  if (!validateSignedEvent(giftWrap) || !isGiftWrapKind(giftWrap.kind)) {
    throw new Nip59Error("expected gift wrap");
  }
  if ((verify(giftWrap) as unknown) !== true) {
    throw new Nip59Error("gift wrap signature");
  }

  // giftWrap.pubkey is a single-use ephemeral key; retaining its conversation key only grows
  // the signer's secret-material cache with entries that can never recur.
  const sealJson = await decryptLayer(decryptor, giftWrap.pubkey, giftWrap.content, {
    cache: false,
  });
  const sealRaw = parseJson(sealJson);
  if (!validateSignedEvent(sealRaw)) {
    throw new Nip59Error("expected seal");
  }
  if (sealRaw.kind !== Kind.Seal) {
    throw new Nip59Error("expected seal");
  }
  // NIP-17: seals may carry an ["expiration", <unix ts>] tag for disappearing messages.
  for (const tag of sealRaw.tags) {
    if (tag[0] !== "expiration" || typeof tag[1] !== "string" || !/^\d+$/.test(tag[1])) {
      throw new Nip59Error("seal tags must be empty");
    }
  }
  if ((verify(sealRaw) as unknown) !== true) {
    throw new Nip59Error("seal signature");
  }

  const rumorJson = await decryptLayer(decryptor, sealRaw.pubkey, sealRaw.content);
  const rumor = parseRumor(parseJson(rumorJson));
  if (sealRaw.pubkey !== rumor.pubkey) {
    throw new Nip59Error("seal pubkey does not match rumor pubkey");
  }
  return rumor;
}
