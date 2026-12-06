/**
 * Blossom BUD-01/02/04/06 HTTP helpers, NIP-B7 kind 10063 server lists, and URL healing. Auth is
 * kind 24242, not NIP-98; the Authorization value is base64url.
 *
 * @see https://github.com/hzrd149/blossom
 * @see https://github.com/nostr-protocol/nips/blob/master/B7.md
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { base64urlnopad } from "@scure/base";

import { EventBuilder } from "../core/builder.ts";
import { EventValidationError, NostrError } from "../core/error.ts";
import type { Event, EventTemplate } from "../core/event.ts";
import { Kind } from "../core/kind.ts";
import type { Tag } from "../core/tag.ts";
import type { Mutable } from "../core/util.ts";
import {
  assertHex32,
  bytesToHex,
  isHex32,
  isRecord,
  nowSeconds,
  utf8Encoder,
  trimAscii,
} from "../core/util.ts";
import { HttpError, httpRequest, requireGlobalFetch } from "./http.ts";
import type { HttpExchange, HttpRead, ManualFetch } from "./http.ts";

export {
  HTTP_TIMEOUT_MS,
  HttpError,
  MAX_BLOB_BYTES,
  MAX_JSON_BYTES,
  MAX_SERVER_TEXT_CHARS,
} from "./http.ts";
export type { HttpErrorCode } from "./http.ts";

export type BlobDescriptor = {
  readonly url: string;
  readonly sha256: string;
  readonly size: number;
  readonly type?: string | undefined;
  readonly uploaded?: number | undefined;
  /** BUD-08: NIP-94 file-metadata tags echoed by the server. */
  readonly nip94?: ReadonlyArray<Tag> | undefined;
};

/** A server's failed attempt inside {@link uploadToServers}, in order. */
export type UploadFailure = {
  readonly server: string;
  readonly error: BlossomError | HttpError;
};

/** {@link uploadToServers}' result: the winning upload plus every earlier failure. */
export type ServerUpload = {
  readonly descriptor: BlobDescriptor;
  readonly server: string;
  readonly failures: ReadonlyArray<UploadFailure>;
};

export type BlossomFetch = ManualFetch;

/** Signs a kind 24242 auth template (draft; pubkey is filled by the signer). */
export type BlossomSign = (template: EventTemplate) => Promise<Event>;

/** BUD-11 `t` verbs. Mirror reuses `upload`; there is no `t=mirror`. */
export type BlossomAuthVerb = "upload" | "delete" | "list" | "get" | "media";

const AUTH_VERBS = new Set<BlossomAuthVerb>(["upload", "delete", "list", "get", "media"]);

/** Default BUD-11 expiration: now + 1h. Servers 401 when the tag is missing. */
const AUTH_EXPIRATION_SECS = 3600;

export class BlossomError extends NostrError {
  override name = "BlossomError";
}

/** Every server in {@link uploadToServers} failed: carries each attempt's error in order. */
export class BlossomUploadError extends BlossomError {
  override name = "BlossomUploadError";
  readonly failures: ReadonlyArray<UploadFailure>;

  constructor(failures: ReadonlyArray<UploadFailure>) {
    super("blossom upload failed on every server");
    this.failures = failures;
  }
}

/** Last 64-char hex in the URL path (extension ignored). Undefined if none or the URL is invalid. */
export function getHashFromURL(url: string | URL): string | undefined {
  let path: string;
  try {
    path = (url instanceof URL ? url : new URL(url)).pathname;
  } catch {
    return undefined;
  }
  const matches = path.match(/[0-9a-f]{64}/g);
  if (matches === null || matches.length === 0) {
    return undefined;
  }
  return matches.at(-1);
}

export async function sha256Blob(data: Blob | ArrayBuffer | Uint8Array): Promise<string> {
  let bytes: Uint8Array;
  if (data instanceof Uint8Array) {
    bytes = data;
  } else if (data instanceof ArrayBuffer) {
    bytes = new Uint8Array(data);
  } else {
    bytes = new Uint8Array(await data.arrayBuffer());
  }
  return bytesToHex(sha256(bytes));
}

/** True when `sha256Blob(data)` equals the expected hex (any case). */
export async function verifyBlob(
  data: Blob | ArrayBuffer | Uint8Array,
  sha256Hex: string,
): Promise<boolean> {
  const expected = assertHex32(sha256Hex, "blob sha256");
  return (await sha256Blob(data)) === expected;
}

/** `Nostr ` + base64url(utf8 JSON), padding stripped. NIP-98 uses standard base64; mixing them is a 401. */
export function encodeAuthorizationHeader(event: Event): string {
  return `Nostr ${base64urlnopad.encode(utf8Encoder.encode(JSON.stringify(event)))}`;
}

/** Default BUD-11 human-readable content per verb. */
const AUTH_VERB_MESSAGES: Record<BlossomAuthVerb, string> = {
  upload: "Upload Blob",
  delete: "Delete Blob",
  list: "List Blobs",
  get: "Get Blob",
  media: "Upload Media",
};

/**
 * Hostname for a BUD-11 `server` tag: accepts a full URL or a bare domain; lowercased, undefined
 * when unparseable.
 */
function serverHostname(raw: string): string | undefined {
  try {
    const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return undefined;
    }
    const { hostname } = url;
    return hostname === "" ? undefined : hostname;
  } catch {
    return undefined;
  }
}

export function createAuthTemplate(
  verb: BlossomAuthVerb,
  opts?: {
    sha256?: string | undefined;
    expiration?: number | undefined;
    message?: string | undefined;
    servers?: ReadonlyArray<string> | undefined;
  },
): EventTemplate {
  if (!AUTH_VERBS.has(verb)) {
    throw new BlossomError("invalid blossom auth verb");
  }
  if (opts?.message !== undefined && trimAscii(opts.message) === "") {
    throw new BlossomError("blossom auth message must not be empty");
  }
  const expiration = opts?.expiration ?? nowSeconds() + AUTH_EXPIRATION_SECS;
  const tags: Tag[] = [
    ["t", verb],
    ["expiration", String(expiration)],
  ];
  if (opts?.sha256 !== undefined) {
    tags.push(["x", assertHex32(opts.sha256, "blob sha256")]);
  }
  const seenServers = new Set<string>();
  for (const server of opts?.servers ?? []) {
    const hostname = serverHostname(server);
    if (hostname === undefined || seenServers.has(hostname)) {
      continue;
    }
    seenServers.add(hostname);
    tags.push(["server", hostname]);
  }
  return {
    kind: Kind.BlobsAuth,
    created_at: nowSeconds(),
    tags,
    content: opts?.message ?? AUTH_VERB_MESSAGES[verb],
  };
}

export async function createUploadAuth(
  sign: BlossomSign,
  file: Blob,
  opts?: {
    sha256?: string | undefined;
    message?: string | undefined;
    expiration?: number | undefined;
    servers?: ReadonlyArray<string> | undefined;
  },
): Promise<Event> {
  const hash = opts?.sha256 ?? (await sha256Blob(file));
  return sign(createAuthTemplate("upload", { ...opts, sha256: hash }));
}

export async function upload(
  server: string,
  file: Blob,
  auth: Event,
  opts?: {
    fetch?: BlossomFetch | undefined;
    signal?: AbortSignal | undefined;
    sha256?: string | undefined;
    /** Whole-exchange deadline in milliseconds; defaults to HTTP_TIMEOUT_MS. */
    timeoutMs?: number | undefined;
    /** Descriptor-response byte cap; defaults to MAX_JSON_BYTES. */
    maxBytes?: number | undefined;
    /** Request-body progress, forwarded to fetch adapters that support it. */
    onProgress?: ((sent: number, total: number) => void) | undefined;
  },
): Promise<BlobDescriptor> {
  const hash =
    opts?.sha256 === undefined ? await sha256Blob(file) : assertHex32(opts.sha256, "blob sha256");
  const headers: Record<string, string> = {
    Authorization: encodeAuthorizationHeader(auth),
    "X-SHA-256": hash,
  };
  if (file.type !== "") {
    headers["Content-Type"] = file.type;
  }
  const res = await blossomRequest(
    opts?.fetch,
    blossomUrl(server, "/upload"),
    {
      method: "PUT",
      headers,
      body: file,
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
      maxBytes: opts?.maxBytes,
      onUploadProgress: opts?.onProgress,
    },
    "json",
  );
  return acceptDescriptor(parseBlobDescriptor(res.data), hash, server);
}

export async function listBlobs(
  server: string,
  pubkey: string,
  auth: Event | undefined,
  opts?: {
    fetch?: BlossomFetch;
    signal?: AbortSignal;
    timeoutMs?: number | undefined;
    /** List-response byte cap; defaults to MAX_JSON_BYTES. */
    maxBytes?: number | undefined;
  },
): Promise<BlobDescriptor[]> {
  const pk = assertHex32(pubkey, "pubkey");
  const headers: Record<string, string> = {};
  if (auth) {
    headers["Authorization"] = encodeAuthorizationHeader(auth);
  }
  const res = await blossomRequest(
    opts?.fetch,
    blossomUrl(server, `/list/${pk}`),
    {
      method: "GET",
      headers,
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
      maxBytes: opts?.maxBytes,
    },
    "json",
  );
  if (!Array.isArray(res.data)) {
    throw new BlossomError("blossom list response must be a JSON array");
  }
  return res.data.map(parseBlobDescriptor);
}

export async function deleteBlob(
  server: string,
  sha256Hex: string,
  auth: Event,
  opts?: { fetch?: BlossomFetch; signal?: AbortSignal; timeoutMs?: number | undefined },
): Promise<void> {
  const hash = assertHex32(sha256Hex, "blob sha256");
  await blossomRequest(
    opts?.fetch,
    blossomUrl(server, `/${hash}`),
    {
      method: "DELETE",
      headers: { Authorization: encodeAuthorizationHeader(auth) },
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
    },
    "none",
  );
}

export async function mirrorBlob(
  server: string,
  blob: BlobDescriptor,
  opts: {
    auth: Event;
    fetch?: BlossomFetch;
    signal?: AbortSignal;
    timeoutMs?: number | undefined;
    /** Descriptor-response byte cap; defaults to MAX_JSON_BYTES. */
    maxBytes?: number | undefined;
  },
): Promise<BlobDescriptor> {
  const hash = assertHex32(blob.sha256, "blob sha256");
  const headers: Record<string, string> = {
    Authorization: encodeAuthorizationHeader(opts.auth),
    "Content-Type": "application/json",
    "X-SHA-256": hash,
    "X-Content-Length": String(blob.size),
  };
  if (blob.type !== undefined && blob.type !== "") {
    headers["X-Content-Type"] = blob.type;
  }
  const res = await blossomRequest(
    opts.fetch,
    blossomUrl(server, "/mirror"),
    {
      method: "PUT",
      headers,
      body: JSON.stringify({ url: blob.url }),
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
      maxBytes: opts.maxBytes,
    },
    "json",
  );
  return acceptDescriptor(parseBlobDescriptor(res.data), hash, server);
}

/** BUD-06 statuses meaning the server has no preflight route. */
const PREFLIGHT_UNSUPPORTED: ReadonlySet<number> = new Set([404, 405, 501]);

/**
 * BUD-06 preflight. Does not PUT the body. 2xx → `"accepted"`; a 404/405/501 route absence →
 * `"unsupported"`; any other status throws BlossomError.
 */
export async function checkUpload(
  server: string,
  file: Blob,
  auth: Event,
  opts?: {
    fetch?: BlossomFetch | undefined;
    signal?: AbortSignal | undefined;
    sha256?: string | undefined;
    timeoutMs?: number | undefined;
  },
): Promise<"accepted" | "unsupported"> {
  const hash =
    opts?.sha256 === undefined ? await sha256Blob(file) : assertHex32(opts.sha256, "blob sha256");
  const headers: Record<string, string> = {
    Authorization: encodeAuthorizationHeader(auth),
    "X-SHA-256": hash,
    "X-Content-Length": String(file.size),
  };
  if (file.type) {
    headers["X-Content-Type"] = file.type;
  }
  const res = await blossomExchange(
    opts?.fetch,
    blossomUrl(server, "/upload"),
    {
      method: "HEAD",
      headers,
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
    },
    "none",
  );
  if (res.ok) {
    return "accepted";
  }
  if (PREFLIGHT_UNSUPPORTED.has(res.status)) {
    return "unsupported";
  }
  throw badStatus(res);
}

/**
 * Strict HEAD probe. 2xx → true. 404 → false. Other HTTP (including 405) / network → throw
 * BlossomError. AbortError propagates. No GET fallback.
 */
export async function blobExists(
  server: string,
  sha256Hex: string,
  opts?: { fetch?: BlossomFetch; signal?: AbortSignal; timeoutMs?: number | undefined },
): Promise<boolean> {
  const hash = assertHex32(sha256Hex, "blob sha256");
  const res = await blossomExchange(
    opts?.fetch,
    blossomUrl(server, `/${hash}`),
    {
      method: "HEAD",
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
    },
    "none",
  );
  if (res.status === 404) {
    return false;
  }
  if (res.ok) {
    return true;
  }
  throw badStatus(res);
}

/** GET body, then verifyBlob. Non-2xx or sha256 mismatch → throw BlossomError. */
export async function getBlob(
  server: string,
  sha256Hex: string,
  opts?: {
    fetch?: BlossomFetch;
    signal?: AbortSignal;
    timeoutMs?: number | undefined;
    /** Body byte cap; defaults to MAX_BLOB_BYTES. */
    maxBytes?: number | undefined;
  },
): Promise<Uint8Array> {
  const hash = assertHex32(sha256Hex, "blob sha256");
  const res = await blossomExchange(
    opts?.fetch,
    blossomUrl(server, `/${hash}`),
    {
      method: "GET",
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
      maxBytes: opts?.maxBytes,
    },
    "bytes",
  );
  if (!res.ok) {
    throw badStatus(res);
  }
  const bytes = res.data;
  if (bytes === undefined) {
    throw new HttpError("bad-content");
  }
  if (!(await verifyBlob(bytes, hash))) {
    throw new BlossomError("blob sha256 mismatch");
  }
  return bytes;
}

/**
 * If `url` is not available, try `servers` for the same hash (NIP-B7 SHOULD). Never throws on HTTP
 * status. AbortError still throws. Returns the original URL when no hash, original still available,
 * or nothing else responds.
 */
export async function healBlobUrl(
  url: string,
  servers: ReadonlyArray<string>,
  opts?: { fetch?: BlossomFetch; signal?: AbortSignal; timeoutMs?: number | undefined },
): Promise<string> {
  const hash = getHashFromURL(url);
  if (hash === undefined) {
    return url;
  }

  const ext = extensionFromHashUrl(url, hash);
  const fetchImpl = opts?.fetch ?? requireGlobalFetch(missingBlossomFetch);

  const originalStatus = await headStatus(fetchImpl, url, opts?.signal, opts?.timeoutMs);
  // 2xx/3xx: still available. NIP-B7 only heals URLs that are not.
  if (originalStatus !== undefined && originalStatus >= 200 && originalStatus < 400) {
    return url;
  }

  for (const server of servers) {
    const base = parseHttpUrl(server);
    if (base === undefined) {
      continue;
    }
    const candidate = `${base}/${hash}${ext}`;
    // oxlint-disable-next-line eslint/no-await-in-loop -- probes servers in order, returning on the first hit
    const status = await headStatus(fetchImpl, candidate, opts?.signal, opts?.timeoutMs);
    if (status !== undefined && status >= 200 && status < 300) {
      return candidate;
    }
  }
  return url;
}

/**
 * PUT /upload to each server in order until one descriptor succeeds. The hash is computed once
 * (`opts.sha256` or `sha256Blob`) and sent to every server. When `preflight` is set and the file is
 * at least `preflight.minBytes`, each server is HEADed first — a thrown BlossomError records a
 * failure and skips it. Every server failing throws {@link BlossomUploadError}.
 */
export async function uploadToServers(
  servers: ReadonlyArray<string>,
  file: Blob,
  auth: Event,
  opts?: {
    fetch?: BlossomFetch | undefined;
    signal?: AbortSignal | undefined;
    sha256?: string | undefined;
    /** Whole-exchange deadline in milliseconds; defaults to HTTP_TIMEOUT_MS. */
    timeoutMs?: number | undefined;
    /** Descriptor-response byte cap; defaults to MAX_JSON_BYTES. */
    maxBytes?: number | undefined;
    /** BUD-06 preflight threshold: files of at least `minBytes` are HEADed before the PUT. */
    preflight?: { readonly minBytes: number } | undefined;
    /** Request-body progress, forwarded to fetch adapters that support it. */
    onProgress?: ((sent: number, total: number) => void) | undefined;
  },
): Promise<ServerUpload> {
  if (servers.length === 0) {
    throw new BlossomError("no servers");
  }
  const hash =
    opts?.sha256 === undefined ? await sha256Blob(file) : assertHex32(opts.sha256, "blob sha256");
  const failures: UploadFailure[] = [];
  for (const server of servers) {
    try {
      if (opts?.preflight !== undefined && file.size >= opts.preflight.minBytes) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each server is preflighted before its PUT
        await checkUpload(server, file, auth, {
          fetch: opts.fetch,
          signal: opts.signal,
          sha256: hash,
          timeoutMs: opts.timeoutMs,
        });
      }
      // oxlint-disable-next-line eslint/no-await-in-loop -- tries servers sequentially until one succeeds
      const descriptor = await upload(server, file, auth, {
        fetch: opts?.fetch,
        signal: opts?.signal,
        sha256: hash,
        timeoutMs: opts?.timeoutMs,
        maxBytes: opts?.maxBytes,
        onProgress: opts?.onProgress,
      });
      return { descriptor, server, failures };
    } catch (error) {
      if (opts?.signal?.aborted === true) {
        throw error;
      }
      failures.push({
        server,
        error:
          error instanceof BlossomError || error instanceof HttpError
            ? error
            : new BlossomError("blossom upload failed"),
      });
    }
  }
  throw new BlossomUploadError(failures);
}

export function blossomServerListEventBuilder(servers: ReadonlyArray<string>): EventBuilder {
  const tags: Tag[] = [];
  const seen = new Set<string>();
  for (const raw of servers) {
    const url = parseHttpUrl(raw);
    if (url === undefined || seen.has(url)) {
      continue;
    }
    seen.add(url);
    tags.push(["server", url]);
  }
  if (tags.length === 0) {
    throw new BlossomError("server list requires at least one valid http(s) URL");
  }
  return new EventBuilder(Kind.BlossomServerList, "").tags(tags);
}

export function parseBlossomServerList(event: Pick<Event, "kind" | "tags">): string[] {
  if (event.kind !== Kind.BlossomServerList) {
    throw new EventValidationError(`expected kind ${Kind.BlossomServerList}, got ${event.kind}`);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const tag of event.tags) {
    const tagValue = tag.at(1);
    if (tag[0] !== "server" || tagValue === undefined || tagValue === "") {
      continue;
    }
    const url = parseHttpUrl(tagValue);
    if (url === undefined || seen.has(url)) {
      continue;
    }
    seen.add(url);
    out.push(url);
  }
  return out;
}

function parseHttpUrl(raw: string): string | undefined {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return undefined;
    }
    const path = u.pathname.replace(/\/+$/, "");
    return `${u.origin}${path}`;
  } catch {
    return undefined;
  }
}

/** Join `/upload` etc. onto the stored server, keeping a path prefix (`/v1/upload`). */
function blossomUrl(server: string, path: string): string {
  const base = parseHttpUrl(server);
  if (base === undefined) {
    throw new BlossomError("invalid blossom server URL");
  }
  const suffix = path.startsWith("/") ? path : `/${path}`;
  return `${base}${suffix}`;
}

/** Path suffix after the last 64-hex segment (`HASH.png` → `.png`). */
function extensionFromHashUrl(url: string, hash: string): string {
  let pathname: string;
  try {
    ({ pathname } = new URL(url));
  } catch {
    return "";
  }
  const i = pathname.lastIndexOf(hash);
  if (i === -1) {
    return "";
  }
  const m = /^\.[^/]+/.exec(pathname.slice(i + 64));
  return m?.[0] ?? "";
}

/**
 * BUD-02 `x-reason` is server-supplied text: carried only on {@link HttpError.serverText}, trimmed
 * and capped there — never interpolated into a message.
 */
function xReason(res: HttpExchange): string | undefined {
  try {
    return res.headers.get("x-reason") ?? undefined;
  } catch {
    return undefined;
  }
}

function badStatus(res: HttpExchange): HttpError {
  return new HttpError("bad-status", { status: res.status, serverText: xReason(res) });
}

type BlossomInit = {
  method: string;
  headers?: Record<string, string>;
  body?: Blob | string;
  signal?: AbortSignal | undefined;
  timeoutMs?: number | undefined;
  maxBytes?: number | undefined;
  onUploadProgress?: ((sent: number, total: number) => void) | undefined;
};

function blossomExchange(
  fetchImpl: BlossomFetch | undefined,
  url: string,
  init: BlossomInit,
  read: "bytes",
): Promise<HttpExchange<Uint8Array>>;
function blossomExchange(
  fetchImpl: BlossomFetch | undefined,
  url: string,
  init: BlossomInit,
  read: HttpRead,
): Promise<HttpExchange>;
async function blossomExchange(
  fetchImpl: BlossomFetch | undefined,
  url: string,
  init: BlossomInit,
  read: HttpRead,
): Promise<HttpExchange> {
  return httpRequest(fetchImpl ?? requireGlobalFetch(missingBlossomFetch), url, init, read);
}

/** Exchange that throws {@link HttpError} `bad-status` for any non-2xx response. */
async function blossomRequest(
  fetchImpl: BlossomFetch | undefined,
  url: string,
  init: BlossomInit,
  read: HttpRead,
): Promise<HttpExchange> {
  const res = await blossomExchange(fetchImpl, url, init, read);
  if (!res.ok) {
    throw badStatus(res);
  }
  return res;
}

/**
 * HEAD with redirect:manual and the exchange deadline. Network/timeout/too-large → undefined
 * (treated as unavailable). Caller abort propagates. Never throws on HTTP status.
 */
async function headStatus(
  fetchImpl: ManualFetch,
  url: string,
  signal?: AbortSignal,
  timeoutMs?: number,
): Promise<number | undefined> {
  try {
    const res = await httpRequest(fetchImpl, url, { method: "HEAD", signal, timeoutMs }, "none");
    return res.status;
  } catch (error) {
    if (signal?.aborted === true) {
      throw error;
    }
    return undefined;
  }
}

function missingBlossomFetch(): BlossomError {
  return new BlossomError("no fetch implementation available; pass opts.fetch");
}

/**
 * I5 descriptor acceptance for upload/mirror responses: the hash must match exactly and the URL
 * must parse, be `https:` or share the configured server's protocol (an `http://127.0.0.1` dev
 * server may return http URLs), and carry the hash in its path.
 */
function acceptDescriptor(desc: BlobDescriptor, expected: string, server: string): BlobDescriptor {
  if (desc.sha256 !== expected) {
    throw new BlossomError("blob descriptor sha256 mismatch");
  }
  const serverBase = parseHttpUrl(server);
  let serverProtocol: string | undefined;
  if (serverBase !== undefined) {
    try {
      serverProtocol = new URL(serverBase).protocol;
    } catch {
      serverProtocol = undefined;
    }
  }
  let parsed: URL | undefined;
  try {
    parsed = new URL(desc.url);
  } catch {
    parsed = undefined;
  }
  if (
    parsed === undefined ||
    (parsed.protocol !== "https:" && parsed.protocol !== serverProtocol) ||
    !parsed.pathname.includes(expected)
  ) {
    throw new BlossomError("blob descriptor url rejected");
  }
  return desc;
}

export function parseBlobDescriptor(json: unknown): BlobDescriptor {
  if (!isRecord(json)) {
    throw new BlossomError("invalid blob descriptor");
  }
  const raw = json;
  if (typeof raw["url"] !== "string" || !raw["url"]) {
    throw new BlossomError("blob descriptor missing url");
  }
  if (typeof raw["sha256"] !== "string" || !isHex32(raw["sha256"])) {
    throw new BlossomError("blob descriptor missing sha256");
  }
  const hash = raw["sha256"];
  if (typeof raw["size"] !== "number" || !Number.isInteger(raw["size"]) || raw["size"] < 0) {
    throw new BlossomError("blob descriptor missing size");
  }
  const desc: Mutable<BlobDescriptor> = { url: raw["url"], sha256: hash, size: raw["size"] };
  if (typeof raw["type"] === "string") {
    desc.type = raw["type"];
  }
  if (
    typeof raw["uploaded"] === "number" &&
    Number.isInteger(raw["uploaded"]) &&
    raw["uploaded"] >= 0
  ) {
    desc.uploaded = raw["uploaded"];
  }
  const nip94 = parseNip94Tags(raw["nip94"]);
  if (nip94 !== undefined) {
    desc.nip94 = nip94;
  }
  return desc;
}

/** BUD-08: the value is kept only when every element is a non-empty array of strings. */
function parseNip94Tags(value: unknown): Tag[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const tags: Tag[] = [];
  for (const element of value) {
    if (!isTagShape(element)) {
      return undefined;
    }
    tags.push([...element]);
  }
  return tags;
}

function isTagShape(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === "string")
  );
}
