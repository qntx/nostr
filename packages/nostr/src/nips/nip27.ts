/**
 * NIP-27: Text Note References. Tokenizes note content into text, `nostr:` references, URLs, media,
 * relays, hashtags, custom emoji, and Lightning invoices.
 *
 * The tokenizer is a hand-written scanner — one left-to-right walk over Unicode scalar values. At
 * position `i` the first rule whose shape matches decides; a candidate that fails validation makes
 * the candidate text (no later rule is tried at `i`). URL and relay candidates resume the scan at
 * the raw run end — a URL-shaped run never yields tokens from inside it — every other kind resumes
 * one scalar after the candidate start. Keywords compare ASCII case-insensitively; there is no
 * Unicode case folding and no regex backtracking. Helpers index into the input string instead of
 * slicing per position, so scanning is linear even on runtimes where `slice` copies (Hermes).
 * `crates/nk-core/src/nips/nip27.rs` implements the same rules line for line.
 *
 * @see https://github.com/nostr-protocol/nips/blob/master/27.md
 */
import type { Event } from "../core/event.ts";
import { lowerAscii } from "../core/util.ts";
import { decode } from "./nip19.ts";
import type { AddressPointer, EventPointer, ProfilePointer } from "./nip19.ts";

export type ContentBlock =
  | { readonly type: "text"; readonly text: string }
  | {
      readonly type: "reference";
      readonly pointer: ProfilePointer | EventPointer | AddressPointer;
      /**
       * `true` when the reference had no `nostr:` prefix (see
       * {@link ParseContentOptions.legacyBech32}).
       */
      readonly bare: boolean;
    }
  | { readonly type: "url"; readonly url: string }
  | { readonly type: "image" | "video" | "audio"; readonly url: string }
  | { readonly type: "relay"; readonly url: string }
  | { readonly type: "hashtag"; readonly value: string }
  | { readonly type: "emoji"; readonly shortcode: string; readonly url: string }
  | { readonly type: "invoice"; readonly bolt11: string };

export type ParseContentOptions = {
  /**
   * Recognize bare `npub`, `nprofile`, `note`, `nevent`, `naddr` without the `nostr:` prefix.
   * Default `false`.
   */
  legacyBech32?: boolean | undefined;
  /**
   * URL → MIME type (the `m` field of NIP-92 `imeta` tags); takes precedence over extension
   * classification.
   */
  imeta?: ReadonlyMap<string, string> | undefined;
};

// Per-scalar character classes — each test takes exactly one code point.
const WORD_CHAR = /[\p{L}\p{N}]/u;
const TAG_CHAR = /[\p{L}\p{M}\p{N}_]/u;
const WHITE_SPACE = /\p{White_Space}/u;

/** ASCII lowercase of one code point (`A`-`Z` → `a`-`z`; everything else unchanged). */
function foldAscii(c: string): string {
  return c >= "A" && c <= "Z" ? c.toLowerCase() : c;
}

/** `0`, `2`–`9`, `a c-h j-n p-z`, both ASCII cases — the bech32 data charset. */
function isBech32Char(c: string): boolean {
  const l = foldAscii(c);
  return (
    (l >= "0" && l <= "9" && l !== "1") ||
    (l >= "a" && l <= "z" && l !== "b" && l !== "i" && l !== "o")
  );
}

/** `[A-Za-z0-9_-]` — the emoji shortcode charset. */
function isEmojiChar(c: string): boolean {
  return (
    (c >= "a" && c <= "z") ||
    (c >= "A" && c <= "Z") ||
    (c >= "0" && c <= "9") ||
    c === "_" ||
    c === "-"
  );
}

function isTagChar(c: string): boolean {
  return TAG_CHAR.test(c);
}

function isWordChar(c: string): boolean {
  return WORD_CHAR.test(c);
}

/** URL-run stops: Unicode White_Space plus `<>`, `"`, CJK punctuation and full-width forms. */
function isUrlStop(c: string): boolean {
  if (WHITE_SPACE.test(c) || c === "<" || c === ">" || c === '"') {
    return true;
  }
  const cp = c.codePointAt(0);
  return cp !== undefined && ((cp >= 0x3000 && cp <= 0x303f) || (cp >= 0xff00 && cp <= 0xffef));
}

/**
 * ASCII-insensitive literal match at `pos` — the keyword form (`nostr:`, `lightning:`, `http`…).
 * Returns the absolute end of the match, or `undefined`. Literals are ASCII, so UTF-16-unit
 * indexing is exact.
 */
function litEnd(text: string, pos: number, lit: string): number | undefined {
  if (text.length - pos < lit.length) {
    return undefined;
  }
  for (let i = 0; i < lit.length; i++) {
    if (foldAscii(text[pos + i] ?? "") !== lit[i]) {
      return undefined;
    }
  }
  return pos + lit.length;
}

/** The scalar value at UTF-16 offset `pos`. */
function scalarAt(text: string, utf16: number): string | undefined {
  const cp = text.codePointAt(utf16);
  return cp === undefined ? undefined : String.fromCodePoint(cp);
}

/** End of the maximal bech32-charset run starting at `pos` (may be `pos` itself). */
function bech32RunEnd(text: string, pos: number): number {
  let i = pos;
  while (i < text.length) {
    const c = scalarAt(text, i);
    if (c === undefined || !isBech32Char(c)) {
      break;
    }
    i += c.length;
  }
  return i;
}

/** `1` then a non-empty bech32-charset run at `at` — returns the absolute run end. */
function sepThenData(text: string, at: number): number | undefined {
  if (text[at] !== "1") {
    return undefined;
  }
  const end = bech32RunEnd(text, at + 1);
  return end > at + 1 ? end : undefined;
}

const NIP19_PREFIXES = ["npub", "nprofile", "note", "nevent", "naddr", "nsec"] as const;
const BARE_PREFIXES = ["npub", "nprofile", "note", "nevent", "naddr"] as const;

/** `nostr:` + NIP-19 prefix + `1` + charset at `pos`. Returns `[codeStart, end]` (absolute). */
function nostrAt(text: string, pos: number): [number, number] | undefined {
  const codeStart = litEnd(text, pos, "nostr:");
  if (codeStart === undefined) {
    return undefined;
  }
  let prefixEnd: number | undefined;
  for (const p of NIP19_PREFIXES) {
    prefixEnd = litEnd(text, codeStart, p);
    if (prefixEnd !== undefined) {
      break;
    }
  }
  if (prefixEnd === undefined) {
    return undefined;
  }
  const end = sepThenData(text, prefixEnd);
  return end === undefined ? undefined : [codeStart, end];
}

/** `http(s)://` / `ws(s)://` + URL run at `pos`. Returns the absolute raw match end. */
function urlAt(text: string, pos: number, ws: boolean): number | undefined {
  const base = ws ? "ws" : "http";
  let at = litEnd(text, pos, base);
  if (at === undefined) {
    return undefined;
  }
  // `s?` — optional second s, ASCII-only.
  const s = text[at];
  if (s !== undefined && foldAscii(s) === "s") {
    at += 1;
  }
  const sepEnd = litEnd(text, at, "://");
  if (sepEnd === undefined) {
    return undefined;
  }
  let end = sepEnd;
  while (end < text.length) {
    const c = scalarAt(text, end);
    if (c === undefined || isUrlStop(c)) {
      break;
    }
    end += c.length;
  }
  return end > sepEnd ? end : undefined;
}

const INVOICE_CURRENCIES = ["bcrt", "tbs", "bc", "tb"] as const;

/**
 * `(lightning:)?ln(bcrt|tbs|bc|tb)` + a maximal `BECH32 ∪ {1}` run, then split at the run's last
 * `1`: the amount before it is empty or `\d+` plus at most one of `munp` (ASCII either case), and
 * the data after it is non-empty. Returns `[prefixLen, end]`.
 */
function invoiceAt(text: string, pos: number): [number, number] | undefined {
  const prefixLen = litEnd(text, pos, "lightning:") === undefined ? 0 : "lightning:".length;
  const lnEnd = litEnd(text, pos + prefixLen, "ln");
  if (lnEnd === undefined) {
    return undefined;
  }
  let at = lnEnd;
  let currencyEnd: number | undefined;
  for (const cur of INVOICE_CURRENCIES) {
    currencyEnd = litEnd(text, at, cur);
    if (currencyEnd !== undefined) {
      break;
    }
  }
  if (currencyEnd === undefined) {
    return undefined;
  }
  at = currencyEnd;
  // The maximal run may contain `1`s — the LAST `1` is the bech32 separator.
  let runEnd = at;
  let lastSep = -1;
  while (runEnd < text.length) {
    const c = scalarAt(text, runEnd);
    if (c === "1") {
      lastSep = runEnd;
      runEnd += 1;
      continue;
    }
    if (c === undefined || !isBech32Char(c)) {
      break;
    }
    runEnd += c.length;
  }
  if (lastSep === -1) {
    return undefined;
  }
  if (lastSep + 1 === runEnd) {
    return undefined;
  }
  if (lastSep > at) {
    // The amount before the separator: ASCII digits plus at most one of `munp`.
    let i = at;
    while (i < lastSep) {
      const c = text[i] ?? "";
      if (c < "0" || c > "9") {
        break;
      }
      i += 1;
    }
    const tailLen = lastSep - i;
    if (i === at || tailLen > 1 || (tailLen === 1 && !"munpMUNP".includes(text[i] ?? ""))) {
      return undefined;
    }
  }
  return [prefixLen, runEnd];
}

/** `#` + a maximal `TAG` run at `pos` — returns `[end, count]` (the 1–42 cap is a validation). */
function hashtagAt(text: string, pos: number): [number, number] | undefined {
  if (text[pos] !== "#") {
    return undefined;
  }
  let end = pos + 1;
  let count = 0;
  while (end < text.length) {
    const c = scalarAt(text, end);
    if (c === undefined || !isTagChar(c)) {
      break;
    }
    count += 1;
    end += c.length;
  }
  return count === 0 ? undefined : [end, count];
}

/** `:[A-Za-z0-9_-]+:` at `pos` — a shortcode candidate (membership checked at validation). */
function emojiAt(text: string, pos: number): number | undefined {
  if (text[pos] !== ":") {
    return undefined;
  }
  let end = pos + 1;
  while (end < text.length) {
    const c = text[end] ?? "";
    if (!isEmojiChar(c)) {
      break;
    }
    end += 1;
  }
  if (end === pos + 1) {
    return undefined;
  }
  return text[end] === ":" ? end + 1 : undefined;
}

/** `npub|nprofile|note|nevent|naddr` + `1` + charset at `pos` — the legacy bare rule. */
function bareAt(text: string, pos: number): number | undefined {
  for (const p of BARE_PREFIXES) {
    const prefixEnd = litEnd(text, pos, p);
    if (prefixEnd !== undefined) {
      return sepThenData(text, prefixEnd);
    }
  }
  return undefined;
}

type Token =
  | { kind: "nostr"; codeStart: number }
  | { kind: "hashtag"; count: number }
  | { kind: "url" | "relay" | "emoji" | "bare" }
  | { kind: "invoice"; prefixLen: number };

/** First shape match at `pos`, in rule order. Returns the token and the absolute raw match end. */
function candidateAt(text: string, pos: number, legacy: boolean): [Token, number] | undefined {
  const nostr = nostrAt(text, pos);
  if (nostr !== undefined) {
    return [{ kind: "nostr", codeStart: nostr[0] }, nostr[1]];
  }
  const url = urlAt(text, pos, false);
  if (url !== undefined) {
    return [{ kind: "url" }, url];
  }
  const relay = urlAt(text, pos, true);
  if (relay !== undefined) {
    return [{ kind: "relay" }, relay];
  }
  const invoice = invoiceAt(text, pos);
  if (invoice !== undefined) {
    return [{ kind: "invoice", prefixLen: invoice[0] }, invoice[1]];
  }
  const hashtag = hashtagAt(text, pos);
  if (hashtag !== undefined) {
    return [{ kind: "hashtag", count: hashtag[1] }, hashtag[0]];
  }
  const emoji = emojiAt(text, pos);
  if (emoji !== undefined) {
    return [{ kind: "emoji" }, emoji];
  }
  if (legacy) {
    const bare = bareAt(text, pos);
    if (bare !== undefined) {
      return [{ kind: "bare" }, bare];
    }
  }
  return undefined;
}

const TRAILING_URL_CHARS = new Set([".", ",", ";", ":", "!", "?", "'"]);

/**
 * Drop trailing sentence punctuation and closers that have no opener inside the URL. One pass: the
 * bracket counts are computed once up front and adjusted as closers drop.
 */
function trimUrlTail(raw: string): string {
  let openParens = 0;
  let closeParens = 0;
  let openBrackets = 0;
  let closeBrackets = 0;
  for (const c of raw) {
    if (c === "(") {
      openParens++;
    } else if (c === ")") {
      closeParens++;
    } else if (c === "[") {
      openBrackets++;
    } else if (c === "]") {
      closeBrackets++;
    }
  }
  let end = raw.length;
  for (;;) {
    // Droppable characters are all ASCII, so UTF-16-unit indexing is exact.
    const last = raw[end - 1];
    if (last !== undefined && TRAILING_URL_CHARS.has(last)) {
      end -= last.length;
      continue;
    }
    if (last === ")" && closeParens > openParens) {
      closeParens--;
      end -= 1;
      continue;
    }
    if (last === "]" && closeBrackets > openBrackets) {
      closeBrackets--;
      end -= 1;
      continue;
    }
    return raw.slice(0, end);
  }
}

type MediaType = "image" | "video" | "audio";

function mimeMedia(mime: string | undefined): MediaType | undefined {
  if (mime === undefined) {
    return undefined;
  }
  const slash = mime.indexOf("/");
  const base = slash === -1 ? mime : mime.slice(0, slash);
  return base === "image" || base === "video" || base === "audio" ? base : undefined;
}

const IMAGE_EXT = new Set(["jpg", "jpeg", "png", "gif", "webp", "avif", "svg"]);
const VIDEO_EXT = new Set(["mp4", "webm", "mov", "m4v", "m3u8"]);
const AUDIO_EXT = new Set(["mp3", "m4a", "ogg", "oga", "opus", "wav", "flac", "aac"]);

function extMedia(pathname: string): MediaType | undefined {
  const dot = pathname.lastIndexOf(".");
  if (dot === -1) {
    return undefined;
  }
  const ext = pathname.slice(dot + 1).toLowerCase();
  if (IMAGE_EXT.has(ext)) {
    return "image";
  }
  if (VIDEO_EXT.has(ext)) {
    return "video";
  }
  return AUDIO_EXT.has(ext) ? "audio" : undefined;
}

type UrlBlock =
  | { readonly type: "url" | "relay"; readonly url: string }
  | { readonly type: "image" | "video" | "audio"; readonly url: string };

function urlBlock(
  raw: string,
  relay: boolean,
  imeta: ReadonlyMap<string, string> | undefined,
): UrlBlock | undefined {
  const url = trimUrlTail(raw);
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  if (!parsed.hostname.includes(".")) {
    return undefined;
  }
  if (relay) {
    return { type: "relay", url };
  }
  const media = mimeMedia(imeta?.get(url)) ?? extMedia(parsed.pathname);
  return media === undefined ? { type: "url", url } : { type: media, url };
}

function referenceFor(code: string, bare: boolean): ContentBlock | undefined {
  let pointer: ProfilePointer | EventPointer | AddressPointer;
  try {
    const decoded = decode(code);
    switch (decoded.type) {
      case "npub":
        pointer = { pubkey: decoded.data };
        break;
      case "note":
        pointer = { id: decoded.data };
        break;
      case "nprofile":
      case "nevent":
      case "naddr":
        pointer = decoded.data;
        break;
      case "nsec":
        return undefined;
    }
  } catch {
    return undefined;
  }
  return { type: "reference", pointer, bare };
}

/** The scalar value immediately before `pos` (astral-safe). */
function scalarBefore(text: string, pos: number): string | undefined {
  if (pos <= 0) {
    return undefined;
  }
  // An astral scalar starting at `pos - 2` is a surrogate pair ending exactly at `pos`.
  const pair = pos >= 2 ? text.codePointAt(pos - 2) : undefined;
  if (pair !== undefined && pair > 0xffff) {
    return String.fromCodePoint(pair);
  }
  return scalarAt(text, pos - 1);
}

/**
 * Parse note content (or a full event, to pick up `emoji` tags) into ordered blocks. One
 * left-to-right scan over Unicode scalar values; adjacent text merges and no empty text blocks are
 * emitted.
 */
export function parseContent(
  content: string | Pick<Event, "content" | "tags">,
  opts?: ParseContentOptions,
): ContentBlock[] {
  const emojis = new Map<string, string>();
  let text: string;
  if (typeof content === "string") {
    text = content;
  } else {
    for (const tag of content.tags) {
      if (
        tag[0] === "emoji" &&
        tag[1] !== undefined &&
        tag[1] !== "" &&
        tag[2] !== undefined &&
        tag[2] !== ""
      ) {
        emojis.set(tag[1], tag[2]);
      }
    }
    text = content.content;
  }

  const blocks: ContentBlock[] = [];
  const legacy = opts?.legacyBech32 === true;
  let textStart = 0;
  const flushText = (end: number): void => {
    if (end > textStart) {
      blocks.push({ type: "text", text: text.slice(textStart, end) });
    }
  };

  let pos = 0;
  while (pos < text.length) {
    const candidate = candidateAt(text, pos, legacy);
    if (candidate === undefined) {
      const c = scalarAt(text, pos);
      pos += c === undefined ? 1 : c.length;
      continue;
    }
    const [token, end] = candidate;
    const prevScalar = scalarBefore(text, pos);
    const next = scalarAt(text, end);

    let outcome: [ContentBlock, number] | undefined;
    switch (token.kind) {
      case "nostr": {
        const block = referenceFor(text.slice(token.codeStart, end), false);
        outcome = block === undefined ? undefined : [block, end];
        break;
      }
      case "url": {
        const block = urlBlock(text.slice(pos, end), false, opts?.imeta);
        outcome = block === undefined ? undefined : [block, pos + block.url.length];
        break;
      }
      case "relay": {
        const block = urlBlock(text.slice(pos, end), true, undefined);
        outcome = block === undefined ? undefined : [block, pos + block.url.length];
        break;
      }
      case "invoice": {
        const glued =
          (prevScalar !== undefined && isWordChar(prevScalar)) ||
          (next !== undefined && isWordChar(next));
        outcome = glued
          ? undefined
          : [{ type: "invoice", bolt11: lowerAscii(text.slice(pos + token.prefixLen, end)) }, end];
        break;
      }
      case "hashtag": {
        const invalid = token.count > 42 || (prevScalar !== undefined && isTagChar(prevScalar));
        outcome = invalid ? undefined : [{ type: "hashtag", value: text.slice(pos + 1, end) }, end];
        break;
      }
      case "emoji": {
        const shortcode = text.slice(pos + 1, end - 1);
        const url = emojis.get(shortcode);
        outcome = url === undefined ? undefined : [{ type: "emoji", shortcode, url }, end];
        break;
      }
      case "bare":
        if (
          (prevScalar !== undefined && isWordChar(prevScalar)) ||
          (next !== undefined && isWordChar(next))
        ) {
          outcome = undefined;
        } else {
          const block = referenceFor(text.slice(pos, end), true);
          outcome = block === undefined ? undefined : [block, end];
        }
        break;
    }

    if (outcome === undefined) {
      if (token.kind === "url" || token.kind === "relay") {
        // A URL-shaped run that fails validation stays text as a whole — the
        // scan resumes at the raw run end, never inside the run.
        pos = end;
        continue;
      }
      // Shape matched but validation failed — `pos` is text, resume at the next scalar.
      const c = scalarAt(text, pos);
      pos += c === undefined ? 1 : c.length;
      continue;
    }
    const [block, nextTextStart] = outcome;
    flushText(pos);
    blocks.push(block);
    textStart = nextTextStart;
    pos = end;
  }

  flushText(text.length);
  return blocks;
}
