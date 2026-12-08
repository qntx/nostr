import {
  bytesToHex as nobleBytesToHex,
  hexToBytes as nobleHexToBytes,
  randomBytes as nobleRandomBytes,
} from "@noble/hashes/utils.js";

import { HexError, UrlError } from "./error.ts";
import { SECRET_KEY_BYTES } from "./limits.ts";

export const utf8Encoder: TextEncoder = new TextEncoder();
export const utf8Decoder: TextDecoder = new TextDecoder();

const HEX32_RE = /^[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{128}$/;

/** Lowercase hex encode. */
export function bytesToHex(bytes: Uint8Array): string {
  return nobleBytesToHex(bytes);
}

/** Cryptographically secure random bytes (Web Crypto under the hood). */
export function randomBytes(length: number): Uint8Array {
  return nobleRandomBytes(length);
}

/** Decode lowercase or mixed-case hex to bytes. */
export function hexToBytes(hex: string): Uint8Array {
  try {
    return nobleHexToBytes(hex);
  } catch {
    throw new HexError(`invalid hex string of length ${hex.length}`);
  }
}

/** True when value is canonical NIP-01 lowercase hex of 32 bytes (64 chars). */
/**
 * ASCII whitespace — TAB, LF, FF, CR, SPACE (the WHATWG class; Rust `str::trim_ascii`). Protocol
 * and caller tokens trim under this class; Unicode whitespace is never trimmed.
 */
export const ASCII_WHITESPACE = "\t\n\f\r ";

/** `String.prototype.trim()` restricted to ASCII whitespace. */
export function trimAscii(value: string): string {
  return value.replaceAll(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, "");
}

/**
 * ASCII-only lowercase — protocol tokens and identifiers fold A-Z→a-z byte-wise, matching Rust
 * `to_ascii_lowercase`. Unicode case folding is reserved for natural-language text (NIP-51 mute
 * words).
 */
export function lowerAscii(value: string): string {
  return value.replaceAll(/[A-Z]/g, (c) => c.toLowerCase());
}

export function isHex32(value: string): boolean {
  return HEX32_RE.test(value);
}

/** True when value is canonical NIP-01 lowercase hex of 64 bytes (128 chars). */
export function isHex64(value: string): boolean {
  return HEX64_RE.test(value);
}

/** Caller input of any case: lowercases first, then requires canonical hex shape. */
export function assertHex32(value: string, label: string): string {
  const normalized = value.toLowerCase();
  if (!isHex32(normalized)) {
    throw new HexError(`invalid ${label}: expected 64-char hex`);
  }
  return normalized;
}

export function assertByteLength(bytes: Uint8Array, expected: number, label: string): void {
  if (bytes.length !== expected) {
    throw new HexError(`invalid ${label} length: expected ${expected}, got ${bytes.length}`);
  }
}

export function assertSecretKeyBytes(bytes: Uint8Array): void {
  assertByteLength(bytes, SECRET_KEY_BYTES, "secret key");
}

/**
 * Constant-time equality over the UTF-8 bytes of two strings. On a length mismatch the first input
 * is compared against itself, so the work depends only on that input's length.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = utf8Encoder.encode(a);
  const bBytes = utf8Encoder.encode(b);
  const other = aBytes.length === bBytes.length ? bBytes : aBytes;
  let acc = 0;
  /* oxlint-disable eslint/no-bitwise -- constant-time equality is byte arithmetic */
  for (let i = 0; i < aBytes.length; i += 1) {
    acc |= (aBytes[i] ?? 0) ^ (other[i] ?? 0);
  }
  /* oxlint-enable eslint/no-bitwise */
  return aBytes.length === bBytes.length && acc === 0;
}

/** Current unix time in whole seconds (NIP-01 `created_at`). */
export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Structural guard: a plain record (not `null`, not an array). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * True when `value` contains a UTF-16 surrogate code unit without its other half (NIP-01 events
 * reject these; `JSON.parse` accepts `\ud800`-style escapes, so validate after parsing).
 * Char-by-char because Hermes may lack `String.prototype.isWellFormed`.
 */
export function hasLoneSurrogate(value: string): boolean {
  // Code-unit scan: a high surrogate must be followed by a low surrogate; a
  // lone low surrogate fails on its own.
  for (let i = 0; i < value.length; i++) {
    // oxlint-disable-next-line unicorn/prefer-code-point -- surrogate halves need code units, not code points
    const code = value.charCodeAt(i);
    if (code < 0xd800 || code > 0xdfff) {
      continue;
    }
    if (code <= 0xdbff) {
      // oxlint-disable-next-line unicorn/prefer-code-point -- surrogate halves need code units, not code points
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
    }
    return true;
  }
  return false;
}

/**
 * Deep form of {@link hasLoneSurrogate}: true when any string in `value` — including record keys —
 * carries an unpaired surrogate. `JSON.parse` accepts `\ud800`-style escapes that serde_json
 * rejects, so JSON codecs validate the parsed value with this before the shape checks to keep both
 * languages agreeing on the invalid-JSON error (N10).
 */
export function containsLoneSurrogate(value: unknown): boolean {
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (typeof current === "string") {
      if (hasLoneSurrogate(current)) {
        return true;
      }
      continue;
    }
    if (Array.isArray(current)) {
      for (const entry of current) {
        stack.push(entry);
      }
      continue;
    }
    if (isRecord(current)) {
      for (const [key, entry] of Object.entries(current)) {
        stack.push(key, entry);
      }
    }
  }
  return false;
}

/** Mutable view of a readonly exported type, for local construction. */
export type Mutable<T> = { -readonly [K in keyof T]: T[K] };

/**
 * Normalize a relay URL to a stable form: `http:`/`https:` are rewritten to `ws:`/`wss:` (a bare
 * host gets `wss://`), any other scheme throws UrlError. The result has a lowercased host, the
 * default port removed, duplicate path slashes collapsed, a sorted query, and no fragment. `URL`
 * serialization keeps a trailing `/` on the root path (`wss://a.example/`).
 */
export function normalizeURL(url: string): string {
  try {
    let input = url;
    if (!input.includes("://")) {
      input = `wss://${input}`;
    }
    const p = new URL(input);
    if (p.protocol === "http:") {
      p.protocol = "ws:";
    } else if (p.protocol === "https:") {
      p.protocol = "wss:";
    }
    if (p.protocol !== "ws:" && p.protocol !== "wss:") {
      throw new UrlError("unsupported relay URL scheme");
    }
    p.pathname = p.pathname.replaceAll(/\/+/g, "/");
    if (p.pathname.endsWith("/") && p.pathname.length > 1) {
      p.pathname = p.pathname.slice(0, -1);
    }
    if ((p.port === "80" && p.protocol === "ws:") || (p.port === "443" && p.protocol === "wss:")) {
      p.port = "";
    }
    p.searchParams.sort();
    p.hash = "";
    return p.toString();
  } catch (error) {
    if (error instanceof UrlError) {
      throw error;
    }
    throw new UrlError("invalid URL");
  }
}

/**
 * Normalize each entry like {@link normalizeURL}; empty or invalid entries are skipped and the
 * results are deduplicated in first-seen order.
 */
export function normalizeRelayUrls(urls: Iterable<string>): string[] {
  const seen = new Set<string>();
  for (const url of urls) {
    if (url === "") {
      continue;
    }
    try {
      seen.add(normalizeURL(url));
    } catch {
      // invalid relay urls are skipped
    }
  }
  return [...seen];
}

// `isWellFormed` is es2024 — lib is es2023, so the method is typed through
// this local shape and detected once at module load (Hermes may lack it).
// The descriptor read keeps this free of type assertions on the es2023 lib
// type without touching `Reflect`, which hardened runtimes do not expose;
// the method is held directly and invoked with `.call`.
const maybeWellFormed: unknown = Object.getOwnPropertyDescriptor(
  String.prototype,
  "isWellFormed",
)?.value;
const isWellFormedMethod = (value: unknown): value is (this: string) => boolean =>
  typeof value === "function";
const nativeIsWellFormed: ((this: string) => boolean) | undefined = isWellFormedMethod(
  maybeWellFormed,
)
  ? maybeWellFormed
  : undefined;

/**
 * True when the raw JSON text carries an unpaired UTF-16 surrogate — literal or as a `\uXXXX`
 * escape — anywhere in the document. Exact on every branch:
 *
 * - No `\u` in the raw text: no escape can decode to a surrogate, so a lone surrogate can only be a
 *   literal code unit — the native `isWellFormed` scan decides it exactly.
 * - `\u` present but no `\uD`/`\ud` introducer: escapes cannot spell a surrogate either, so the same
 *   literal scan still decides.
 * - Otherwise the parsed value is scanned with {@link containsLoneSurrogate}: after `JSON.parse` the
 *   literal and escaped forms are indistinguishable code units, while `\\ud800` (an escaped
 *   backslash) never decodes to a surrogate and is correctly ignored.
 *
 * Measured fastest of the exact variants: `includes` + direct `isWellFormed` calls beat a regex
 * introducer scan, a combined regex over the raw text, and a deep scan with per-string native
 * checks (object-walk overhead dominates).
 */
export function hasLoneSurrogateJson(raw: string, parsed: unknown): boolean {
  if (nativeIsWellFormed !== undefined) {
    if (!raw.includes(String.raw`\u`)) {
      return !nativeIsWellFormed.call(raw);
    }
    if (!/\\u[dD]/.test(raw)) {
      return !nativeIsWellFormed.call(raw);
    }
  } else if (!/\\u[dD]/.test(raw)) {
    return hasLoneSurrogate(raw);
  }
  return containsLoneSurrogate(parsed);
}
