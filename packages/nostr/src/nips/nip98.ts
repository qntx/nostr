/**
 * NIP-98: HTTP Auth (kind 27235). Token is standard base64 of the signed event JSON, not base64url.
 *
 * @see https://github.com/nostr-protocol/nips/blob/master/98.md
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { base64 } from "@scure/base";

import { NostrError } from "../core/error.ts";
import type { Event, EventTemplate } from "../core/event.ts";
import { validateSignedEvent } from "../core/event.ts";
import { Kind } from "../core/kind.ts";
import { firstTagValue } from "../core/tag.ts";
import type { Tag } from "../core/tag.ts";
import {
  hasLoneSurrogateJson,
  bytesToHex,
  nowSeconds,
  utf8Decoder,
  utf8Encoder,
  lowerAscii,
} from "../core/util.ts";
import { verifyEvent } from "../core/verifier.ts";

const AUTHORIZATION_SCHEME = "Nostr ";
const DEFAULT_MAX_SKEW_SEC = 60;

export class Nip98Error extends NostrError {
  override name = "Nip98Error";
}

/** SHA-256 of the request body: strings hash as UTF-8, bytes as-is. */
function hashPayload(payload: string | Uint8Array): string {
  if (typeof payload !== "string" && !(payload instanceof Uint8Array)) {
    throw new TypeError("payload must be a string or Uint8Array");
  }
  const bytes = typeof payload === "string" ? utf8Encoder.encode(payload) : payload;
  return bytesToHex(sha256(bytes));
}

/** RFC 4648 standard base64; accept missing `=` (NIP-98 spec example is unpadded). */
function decodeStandardBase64(encoded: string): Uint8Array {
  const rem = encoded.length % 4;
  const padded = rem === 0 ? encoded : encoded + "=".repeat(4 - rem);
  return base64.decode(padded);
}

function stripAuthorizationScheme(token: string): string {
  const prefix = /^nostr[\t\n\f\r ]+/i.exec(token);
  return prefix ? token.slice(prefix[0].length) : token;
}

/**
 * Sign a kind 27235 auth event and encode it as a NIP-98 token. Uses standard base64
 * (`@scure/base`), not base64url.
 */
export async function getToken(
  url: string,
  method: string,
  sign: (template: EventTemplate) => Promise<Event> | Event,
  opts?: {
    includeAuthorizationScheme?: boolean | undefined;
    content?: string | undefined;
    /**
     * The request body the token is bound to: strings hash as UTF-8, bytes as-is; anything else
     * throws `TypeError`. Convert `ArrayBuffer`/`Blob`/objects explicitly first (`new
     * Uint8Array(await req.arrayBuffer())`, `JSON.stringify(obj)`).
     */
    payload?: string | Uint8Array | undefined;
    now?: number | undefined;
  },
): Promise<string> {
  const tags: Tag[] = [
    ["u", url],
    ["method", method],
  ];
  if (opts?.payload !== undefined) {
    tags.push(["payload", hashPayload(opts.payload)]);
  }

  const signed = await sign({
    kind: Kind.HttpAuth,
    created_at: opts?.now ?? nowSeconds(),
    tags,
    content: opts?.content ?? "",
  });

  // Canonical NIP-01 wire field order: the token is deterministic regardless
  // of the signer's object key order, and byte-identical to the token
  // crates/interop builds with `Event::as_json()`. Extra signer-provided
  // properties are dropped.
  const encoded = base64.encode(
    utf8Encoder.encode(
      JSON.stringify({
        id: signed.id,
        pubkey: signed.pubkey,
        created_at: signed.created_at,
        kind: signed.kind,
        tags: signed.tags,
        content: signed.content,
        sig: signed.sig,
      }),
    ),
  );
  return opts?.includeAuthorizationScheme === true ? AUTHORIZATION_SCHEME + encoded : encoded;
}

/** Decode a NIP-98 token (with or without the `Nostr ` scheme) into an event. */
export function unpackEventFromToken(token: string): Event {
  if (token === "") {
    throw new Nip98Error("missing token");
  }

  const encoded = stripAuthorizationScheme(token);

  let json: string;
  try {
    json = utf8Decoder.decode(decodeStandardBase64(encoded));
  } catch {
    throw new Nip98Error("invalid token encoding");
  }
  if (!json.startsWith("{")) {
    throw new Nip98Error("invalid token");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Nip98Error("invalid token JSON");
  }
  if (hasLoneSurrogateJson(json, parsed)) {
    throw new Nip98Error("invalid token JSON");
  }
  if (!validateSignedEvent(parsed)) {
    throw new Nip98Error("token is not a signed event");
  }
  return parsed;
}

/**
 * True when `event` is a valid NIP-98 auth event for `url` + `method`. Verifies signature, kind
 * 27235, timestamp window, `u`, `method`, and optional `payload` tag.
 */
export function validateAuthEvent(
  event: Event,
  url: string,
  method: string,
  opts?: {
    /**
     * The request body the token must be bound to: strings hash as UTF-8, bytes as-is; anything
     * else throws `TypeError`. Convert `ArrayBuffer`/`Blob`/objects explicitly first (`new
     * Uint8Array(await req.arrayBuffer())`, `JSON.stringify(obj)`).
     */
    payload?: string | Uint8Array | undefined;
    maxSkewSec?: number;
  },
): boolean {
  if (!verifyEvent(event)) {
    return false;
  }
  if (event.kind !== Kind.HttpAuth) {
    return false;
  }

  const maxSkewSec = opts?.maxSkewSec ?? DEFAULT_MAX_SKEW_SEC;
  const now = nowSeconds();
  if (Math.abs(now - event.created_at) > maxSkewSec) {
    return false;
  }

  // The `u` tag MUST be exactly the request URL, so a token carrying several `u` (or `method`)
  // tags would be valid for more than one request — reject rather than first-wins.
  const us = event.tags.filter((tag) => tag[0] === "u");
  const methods = event.tags.filter((tag) => tag[0] === "method");
  if (us.length !== 1 || methods.length !== 1) {
    return false;
  }

  if (us[0]?.[1] !== url) {
    return false;
  }

  const m = methods[0]?.[1];
  if (m === undefined || lowerAscii(m) !== lowerAscii(method)) {
    return false;
  }

  if (opts?.payload !== undefined) {
    const payloadTag = firstTagValue(event.tags, "payload");
    if (payloadTag !== hashPayload(opts.payload)) {
      return false;
    }
  }

  return true;
}
