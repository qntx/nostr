/**
 * NIP-05: Mapping Nostr keys to DNS-based internet identifiers
 *
 * @see https://github.com/nostr-protocol/nips/blob/master/05.md
 */
import { NostrError } from "../core/error.ts";
import type { Mutable } from "../core/util.ts";
import { isHex32, isRecord, lowerAscii, trimAscii } from "../core/util.ts";
import { HttpError, httpRequest, requireGlobalFetch } from "./http.ts";
import type { ManualFetch } from "./http.ts";
import type { ProfilePointer } from "./nip19.ts";
import { isPrivateRelayHost } from "./relay-admission.ts";

export { HTTP_TIMEOUT_MS, HttpError, MAX_JSON_BYTES, MAX_SERVER_TEXT_CHARS } from "./http.ts";
export type { HttpErrorCode } from "./http.ts";

/** Root local-part (`_@domain` rendered as just the domain). */
export const NIP05_ROOT_LOCAL = "_";

export const WELL_KNOWN_PATH = "/.well-known/nostr.json";

/**
 * NIP-05 identifier string.
 *
 * - Full: `name@domain`
 * - Root: `domain` or `_@domain`
 */
export type Nip05 = string;

export type Nip05Address = {
  /** Local part (lowercased). `_` for domain-only identifiers. */
  readonly local: string;
  /** Domain (lowercased). */
  readonly domain: string;
};

/** 46.md appendix discovery metadata (`{relays, nostrconnect_url}`). Not a bunker pointer. */
export type Nip05Nip46 = {
  readonly relays?: ReadonlyArray<string> | undefined;
  readonly nostrconnectUrl?: string | undefined;
};

export type Nip05Document = {
  readonly names: Readonly<Record<string, string>>;
  /** NIP-05 profile relay hints */
  readonly relays?: Readonly<Record<string, ReadonlyArray<string>>> | undefined;
  readonly nip46?: Nip05Nip46 | undefined;
};

export type Nip05Fetch = ManualFetch;

/** Options for NIP-05 network lookups. Private domains are refused before any fetch unless opted in. */
export type Nip05QueryOptions = {
  readonly fetch?: Nip05Fetch;
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number | undefined;
  readonly allowPrivateHosts?: boolean | undefined;
};

export class Nip05Error extends NostrError {
  override name = "Nip05Error";
}

/**
 * Matches optional local@domain. Groups: 1=local (optional), 2=domain. Case classes are written out
 * so matching is ASCII-only: the `i` flag would also fold U+212A (K) into `k`.
 */
// oxlint-disable-next-line typescript/no-inferrable-types -- isolatedDeclarations requires the annotation for dts emit
export const NIP05_REGEX: RegExp = /^(?:([A-Za-z0-9._-]+)@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/;

export function isNip05(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  try {
    parseNip05(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parse an identifier into local + domain. Accepts `name@domain`, `_@domain`, or bare `domain`
 * (local becomes `_`).
 */
export function parseNip05(input: string): Nip05Address {
  const match = NIP05_REGEX.exec(trimAscii(input));
  const domain = match?.at(2);
  if (match === null || domain === undefined || domain === "") {
    throw new Nip05Error("invalid NIP-05 identifier");
  }
  const localRaw = match.at(1) ?? NIP05_ROOT_LOCAL;
  return { local: lowerAscii(localRaw), domain: lowerAscii(domain) };
}

/** Build the well-known HTTPS URL for an address. */
export function wellKnownUrl(address: Nip05Address): string {
  const url = new URL(`https://${address.domain}${WELL_KNOWN_PATH}`);
  url.searchParams.set("name", address.local);
  return url.toString();
}

function stringUrls(list: unknown): string[] | undefined {
  if (!Array.isArray(list)) {
    return undefined;
  }
  return list.filter((u): u is string => typeof u === "string" && u.length > 0);
}

/**
 * Parse nostr.json `nip46`: 46.md appendix `{relays, nostrconnect_url}`. Hex-pubkey maps and other
 * keys are ignored.
 */
export function parseNip05Nip46(raw: unknown): Nip05Nip46 | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }
  const obj = raw;
  const result: Mutable<Nip05Nip46> = {};

  if (Array.isArray(obj["relays"])) {
    result.relays = stringUrls(obj["relays"]) ?? [];
  }

  if (typeof obj["nostrconnect_url"] === "string" && obj["nostrconnect_url"].length > 0) {
    result.nostrconnectUrl = obj["nostrconnect_url"];
  }

  if (result.relays === undefined && result.nostrconnectUrl === undefined) {
    return undefined;
  }
  return result;
}

/** Parse and validate a nostr.json document body. */
export function parseNip05Document(json: unknown): Nip05Document {
  if (!isRecord(json)) {
    throw new Nip05Error("NIP-05 document must be a JSON object");
  }
  const raw = json;
  if (!isRecord(raw["names"])) {
    throw new Nip05Error("NIP-05 document missing names map");
  }

  // Object.fromEntries writes own data keys even for "__proto__" — a plain
  // `names[k] = v` assignment would write onto the prototype chain instead.
  const names: Record<string, string> = Object.fromEntries(
    Object.entries(raw["names"]).filter(
      (e): e is [string, string] =>
        /^[a-z0-9._-]+$/.test(e[0]) && typeof e[1] === "string" && isHex32(e[1]),
    ),
  );

  const rawRelays = raw["relays"];
  let relays: Record<string, string[]> | undefined;
  if (isRecord(rawRelays)) {
    const entries: Array<[string, string[]]> = [];
    for (const [pk, list] of Object.entries(rawRelays)) {
      if (!isHex32(pk)) {
        continue;
      }
      const urls = stringUrls(list);
      if (urls !== undefined && urls.length > 0) {
        entries.push([pk, urls]);
      }
    }
    relays = Object.fromEntries(entries);
  }

  const doc: Mutable<Nip05Document> = { names };
  if (relays !== undefined) {
    doc.relays = relays;
  }
  const nip46 = parseNip05Nip46(raw["nip46"]);
  if (nip46 !== undefined) {
    doc.nip46 = nip46;
  }
  return doc;
}

/** Resolve local name from an already-parsed document. */
export function lookupFromDocument(
  doc: Nip05Document,
  address: Nip05Address,
): ProfilePointer | undefined {
  // Own-property lookups: names like "constructor" or "__proto__" must never
  // resolve through the prototype chain.
  if (!Object.hasOwn(doc.names, address.local)) {
    return undefined;
  }
  const pubkey = doc.names[address.local];
  if (typeof pubkey !== "string" || !isHex32(pubkey)) {
    return undefined;
  }
  const relays =
    doc.relays !== undefined && Object.hasOwn(doc.relays, pubkey) ? doc.relays[pubkey] : undefined;
  return relays !== undefined &&
    Array.isArray(relays) &&
    relays.length > 0 &&
    relays.every((u) => typeof u === "string")
    ? { pubkey, relays: [...relays] }
    : { pubkey };
}

/**
 * Fetch and parse `/.well-known/nostr.json`. Returns `undefined` on network/parse failure (does not
 * throw for those). Rejects HTTP redirects (non-200) per NIP-05 security constraints. AbortError
 * rethrows; it is not mapped to `undefined`.
 */
export async function queryNip05Document(
  identifier: string,
  opts?: Nip05QueryOptions,
): Promise<{ address: Nip05Address; doc: Nip05Document } | undefined> {
  let address: Nip05Address;
  try {
    address = parseNip05(identifier);
  } catch {
    return undefined;
  }

  if (opts?.allowPrivateHosts !== true && isPrivateRelayHost(address.domain)) {
    throw new HttpError("private-host");
  }

  const url = wellKnownUrl(address);
  const fetchImpl =
    opts?.fetch ??
    requireGlobalFetch(() => new Nip05Error("no fetch implementation available; pass opts.fetch"));

  try {
    const res = await httpRequest(
      fetchImpl,
      url,
      { signal: opts?.signal, timeoutMs: opts?.timeoutMs },
      "json",
    );
    // Redirects and errors must not be trusted (NIP-05 security).
    if (res.status !== 200 || res.data === undefined) {
      return undefined;
    }
    return { address, doc: parseNip05Document(res.data) };
  } catch (error) {
    if (opts?.signal?.aborted === true) {
      throw error;
    }
    return undefined;
  }
}

/**
 * Query `/.well-known/nostr.json` for an identifier. Returns `undefined` on network/parse/lookup
 * failure (does not throw for those). Profile `relays` only. `nip46` is discovery metadata, not a
 * bunker pointer.
 */
export async function queryProfile(
  identifier: string,
  opts?: Nip05QueryOptions,
): Promise<ProfilePointer | undefined> {
  const fetched = await queryNip05Document(identifier, opts);
  if (fetched === undefined) {
    return undefined;
  }
  return lookupFromDocument(fetched.doc, fetched.address);
}

/** True when the identifier resolves to exactly `pubkey`. */
export async function verifyNip05(
  pubkey: string,
  identifier: string,
  opts?: Nip05QueryOptions,
): Promise<boolean> {
  if (!isHex32(pubkey.toLowerCase())) {
    return false;
  }
  const profile = await queryProfile(identifier, opts);
  return profile !== undefined && profile.pubkey === pubkey.toLowerCase();
}
