/**
 * One admission function for relay URLs learned from untrusted data (NIP-19 TLV hints, tag hints,
 * NIP-65/10050 lists, bunker pointers). Caller-configured relays go through
 * {@link configuredRelayUrls} instead and are never filtered. No DNS resolution — the host
 * classification is purely textual, relying on WHATWG `URL` hostname canonicalization for numeric
 * IPv4 forms.
 */
import { normalizeURL } from "../core/util.ts";

declare const admittedRelayUrl: unique symbol;

/** A normalized relay URL that may be dialed: admitted from untrusted data, or caller-configured. */
export type AdmittedRelayUrl = string & { readonly [admittedRelayUrl]: true };

export type RelayAdmissionPolicy = {
  readonly allowInsecure: boolean;
  readonly allowPrivateHosts: boolean;
};

export const DEFAULT_RELAY_ADMISSION: RelayAdmissionPolicy = {
  allowInsecure: false,
  allowPrivateHosts: false,
};

/** Relay hints taken from one pointer or event (NIP-19 TLVs, e/a/p tag hints, a bunker pointer). */
export const MAX_RELAY_HINTS_PER_SOURCE = 3;

/**
 * Cap on distinct gossip-routed relays one operation may be steered to. Caller-configured relays
 * are never counted or skipped. 32 covers typical outbox fan-out while staying well below pool
 * caps.
 */
export const MAX_ROUTED_RELAYS_PER_OPERATION = 32;

function parseIpv4(hostname: string): [number, number, number, number] | undefined {
  const parts = hostname.split(".");
  if (parts.length !== 4) {
    return undefined;
  }
  const out: [number, number, number, number] = [0, 0, 0, 0];
  for (const [i, part] of parts.entries()) {
    if (!/^\d{1,3}$/.test(part)) {
      return undefined;
    }
    const n = Number(part);
    if (n > 255) {
      return undefined;
    }
    out[i] = n;
  }
  return out;
}

function isPrivateIpv4(octets: readonly [number, number, number, number]): boolean {
  const [a, b] = octets;
  return (
    a === 0 || // 0.0.0.0/8 — "this host on this network"
    a === 127 || // 127.0.0.0/8 — loopback
    a === 10 || // 10.0.0.0/8 — RFC 1918
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 — RFC 1918
    (a === 192 && b === 168) || // 192.168.0.0/16 — RFC 1918
    (a === 169 && b === 254) // 169.254.0.0/16 — link-local
  );
}

function parseIpv6Group(group: string): number[] | undefined {
  if (group === "") {
    return [];
  }
  const parts = group.split(":");
  const out: number[] = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) {
      return undefined;
    }
    out.push(Number.parseInt(part, 16));
  }
  return out;
}

/** Expand an IPv6 literal into its eight 16-bit hextets, or undefined when malformed. */
function parseIpv6Hextets(host: string): number[] | undefined {
  if (!host.includes(":")) {
    return undefined;
  }
  const halves = host.split("::");
  if (halves.length > 2) {
    return undefined;
  }
  const head = parseIpv6Group(halves[0] ?? "");
  if (head === undefined) {
    return undefined;
  }
  if (halves.length === 1) {
    return head.length === 8 ? head : undefined;
  }
  const tail = parseIpv6Group(halves[1] ?? "");
  if (tail === undefined) {
    return undefined;
  }
  const missing = 8 - head.length - tail.length;
  if (missing < 1) {
    return undefined;
  }
  return [...head, ...Array.from({ length: missing }, () => 0), ...tail];
}

/**
 * Lexical classification of private/non-routable relay hosts: `localhost` and `*.localhost`,
 * `*.local` (mDNS), IPv4 `0.0.0.0/8`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`,
 * `192.168.0.0/16`, `169.254.0.0/16`; IPv6 `::`, `::1`, `fe80::/10`, `fc00::/7`, and IPv4-mapped
 * `::ffff:a.b.c.d` classified by the embedded IPv4. CGNAT `100.64.0.0/10` is routable and therefore
 * NOT private here. Trailing dots are ignored; case-insensitive. The hostname is expected in WHATWG
 * canonical form as `URL.hostname` yields it (IPv6 with or without brackets).
 */
export function isPrivateRelayHost(hostname: string): boolean {
  let host = hostname.toLowerCase();
  while (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  // textual names
  if (host === "localhost" || host.endsWith(".localhost")) {
    return true;
  }
  if (host.endsWith(".local")) {
    return true;
  }
  // IPv4 literals (already canonicalized by WHATWG URL: decimal/hex/octal collapse to dotted)
  const ipv4 = parseIpv4(host);
  if (ipv4) {
    return isPrivateIpv4(ipv4);
  }
  // IPv6 literals
  if (host.includes(":")) {
    const hextets = parseIpv6Hextets(host);
    if (hextets === undefined) {
      return false;
    }
    if (hextets.every((h) => h === 0)) {
      return true; // :: — unspecified
    }
    if (hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1) {
      return true; // ::1 — loopback
    }
    if (hextets.slice(0, 5).every((h) => h === 0) && hextets[5] === 0xffff) {
      // IPv4-mapped ::ffff:a.b.c.d — classified by the embedded IPv4
      const high = hextets[6] ?? 0;
      const low = hextets[7] ?? 0;
      return isPrivateIpv4([
        Math.floor(high / 256) % 256,
        high % 256,
        Math.floor(low / 256) % 256,
        low % 256,
      ]);
    }
    const first = hextets[0] ?? 0;
    if (first >= 0xfc00 && first <= 0xfdff) {
      return true; // fc00::/7 — unique local
    }
    if (first >= 0xfe80 && first <= 0xfebf) {
      return true; // fe80::/10 — link-local
    }
  }
  return false;
}

function hostnameOf(normalized: string): string | undefined {
  try {
    return new URL(normalized).hostname;
  } catch {
    return undefined;
  }
}

/**
 * Admit relay URLs learned from untrusted data. For each entry in order: non-strings and empty
 * strings are skipped; the input must carry an explicit `wss:`/`ws:` scheme as written
 * (case-insensitive prefix — untrusted data never upgrades scheme-less or http(s) input);
 * `normalizeURL` failures are skipped. A `ws:` URL is admitted only when the host ends with
 * `.onion` or the policy allows insecure relays. Private hosts ({@link isPrivateRelayHost}) are
 * dropped unless the policy allows them. Results are de-duplicated and capped at `max`
 * (`Number.POSITIVE_INFINITY` admits everything admissible).
 */
export function admitRelayUrls(
  urls: Iterable<unknown>,
  policy: RelayAdmissionPolicy,
  max: number = MAX_RELAY_HINTS_PER_SOURCE,
): AdmittedRelayUrl[] {
  const out: AdmittedRelayUrl[] = [];
  const seen = new Set<string>();
  for (const entry of urls) {
    if (out.length >= max) {
      break;
    }
    if (typeof entry !== "string" || entry.length === 0) {
      continue;
    }
    const lower = entry.toLowerCase();
    if (!lower.startsWith("wss://") && !lower.startsWith("ws://")) {
      continue;
    }
    let normalized: string;
    try {
      normalized = normalizeURL(entry);
    } catch {
      continue;
    }
    if (seen.has(normalized)) {
      continue;
    }
    const hostname = hostnameOf(normalized);
    if (hostname === undefined) {
      continue;
    }
    if (
      normalized.startsWith("ws:") &&
      !hostname.toLowerCase().replace(/\.+$/, "").endsWith(".onion") &&
      !policy.allowInsecure
    ) {
      continue;
    }
    if (!policy.allowPrivateHosts && isPrivateRelayHost(hostname)) {
      continue;
    }
    seen.add(normalized);
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the brand is the admission proof this function exists to produce
    out.push(normalized as AdmittedRelayUrl);
  }
  return out;
}

/**
 * Brand caller-configured relay URLs without filtering: normalize (throwing on invalid input, like
 * the `Client` constructor) and de-duplicate. Only for URLs the application itself configured —
 * never for URLs learned from events, pointers, or remote signers.
 */
export function configuredRelayUrls(urls: Iterable<string>): AdmittedRelayUrl[] {
  const out: AdmittedRelayUrl[] = [];
  const seen = new Set<string>();
  for (const entry of urls) {
    const normalized = normalizeURL(entry);
    if (seen.has(normalized)) {
      continue;
    }
    seen.add(normalized);
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- caller-configured trust decision, documented at the type
    out.push(normalized as AdmittedRelayUrl);
  }
  return out;
}
