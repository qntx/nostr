/**
 * Shared nips HTTP exchange: one bounded implementation for NIP-05, NIP-11 and Blossom. Not a pack
 * entry (core has zero network). Every request is `redirect: "manual"` — responses must never be
 * followed through redirects — and carries a whole-exchange deadline plus a response-size cap,
 * because these endpoints answer with attacker-controlled payloads.
 */
import { abortReason, onAbort, raceSignal } from "../core/abort.ts";
import { NostrError } from "../core/error.ts";
import { parseJson } from "../core/json.ts";
import { utf8Decoder } from "../core/util.ts";

/** Whole-exchange deadline: the request, response headers and the body read together. */
export const HTTP_TIMEOUT_MS = 10_000;

/** Cap for nostr.json, NIP-11 and Blossom JSON responses. */
export const MAX_JSON_BYTES = 1_048_576;

/** Default cap for Blossom GET blob bodies. */
export const MAX_BLOB_BYTES = 16_777_216;

/** Cap for server-supplied text carried on errors (e.g. the Blossom `x-reason` header). */
export const MAX_SERVER_TEXT_CHARS = 256;

export type HttpErrorCode =
  | "timeout"
  | "too-large"
  | "bad-status"
  | "bad-content"
  | "network"
  | "private-host";

/**
 * Bounded-context HTTP failure. The message is a fixed string per {@link HttpError.code}: it never
 * carries the URL (which may embed userinfo), runtime error text (which may echo the URL), or
 * server-supplied text. Server text travels only in {@link HttpError.serverText}, trimmed and
 * truncated to {@link MAX_SERVER_TEXT_CHARS}.
 */
export class HttpError extends NostrError {
  override name = "HttpError";
  readonly code: HttpErrorCode;
  readonly status: number | undefined;
  readonly serverText: string | undefined;

  constructor(
    code: HttpErrorCode,
    opts?: { status?: number | undefined; serverText?: string | undefined },
  ) {
    super(
      code === "timeout"
        ? "HTTP request timed out"
        : code === "too-large"
          ? "HTTP response too large"
          : code === "bad-status"
            ? `HTTP status ${opts?.status ?? "unknown"}`
            : code === "bad-content"
              ? "HTTP response content is invalid"
              : code === "private-host"
                ? "HTTP host is private"
                : "HTTP request failed",
    );
    this.code = code;
    this.status = opts?.status;
    const text = opts?.serverText?.trim();
    this.serverText =
      text === undefined || text === "" ? undefined : text.slice(0, MAX_SERVER_TEXT_CHARS);
  }
}

export type ManualFetchInit = {
  method?: string;
  headers?: Record<string, string>;
  // oxlint-disable-next-line typescript/no-restricted-types -- mirrors RequestInit.body, which is nullable
  body?: Blob | FormData | string | null;
  signal?: AbortSignal | undefined;
  /**
   * Request-body upload progress as `(sent, total)` byte counts. Adapters that can observe it call
   * it; the global `fetch` cannot and ignores it.
   */
  onUploadProgress?: ((sent: number, total: number) => void) | undefined;
  /**
   * Always `"manual"`: NIP-05, NIP-11 and Blossom responses must never be followed through
   * redirects. Adapters must forward this to their underlying fetch implementation.
   */
  redirect: "manual";
};

/**
 * Minimal adapter response contract. `json()` is deliberately absent: the library decodes bodies
 * itself so size caps apply before parsing. `body` is probed structurally for a `getReader` method
 * (never against a `ReadableStream` global, which React Native lacks); extra members on adapter
 * responses are fine.
 */
export type ManualFetch = (
  url: string,
  init?: ManualFetchInit,
) => Promise<{
  ok: boolean;
  status: number;
  // oxlint-disable-next-line typescript/no-restricted-types -- mirrors Headers.get, which returns null
  headers: { get: (name: string) => string | null };
  body?: unknown;
  arrayBuffer: () => Promise<ArrayBuffer>;
}>;

type ManualResponse = Awaited<ReturnType<ManualFetch>>;

type ManualInit = Omit<ManualFetchInit, "redirect">;

export function requireGlobalFetch(missing: () => Error): ManualFetch {
  if (typeof globalThis.fetch !== "function") {
    throw missing();
  }
  const fetchImpl = globalThis.fetch.bind(globalThis);
  // RequestInit.signal is AbortSignal | null and rejects explicit undefined under
  // exactOptionalPropertyTypes; normalize it for the real fetch. The real fetch
  // cannot observe request-body progress, so onUploadProgress is stripped.
  return async (url, init) => {
    if (init === undefined) {
      return fetchImpl(url, init);
    }
    const { onUploadProgress: _progress, ...rest } = init;
    return fetchImpl(url, { ...rest, signal: init.signal ?? null });
  };
}

/** What the exchange does with the body: nothing, bounded bytes, or bounded JSON. */
export type HttpRead = "none" | "json" | "bytes";

export type HttpInit = ManualInit & {
  /** Whole-exchange deadline in milliseconds; defaults to {@link HTTP_TIMEOUT_MS}. */
  timeoutMs?: number | undefined;
  /** Body cap in bytes; defaults to {@link MAX_JSON_BYTES} or {@link MAX_BLOB_BYTES} by read kind. */
  maxBytes?: number | undefined;
};

export type HttpExchange<DATA = unknown> = {
  readonly ok: boolean;
  readonly status: number;
  // oxlint-disable-next-line typescript/no-restricted-types -- mirrors Headers.get, which returns null
  readonly headers: { get: (name: string) => string | null };
  /**
   * Parsed JSON or body bytes, present only for a 2xx response with `read` other than `"none"`;
   * `undefined` otherwise — non-2xx bodies are never read.
   */
  readonly data: DATA | undefined;
};

function isAbortLike(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

/** Minimal structural stream-reader contract; probed without any ReadableStream global. */
type ChunkReader = {
  read: () => Promise<{ done: boolean; value?: Uint8Array | undefined }>;
  cancel: () => Promise<void>;
};

function hasReader(body: unknown): body is { getReader: () => ChunkReader } {
  return (
    typeof body === "object" &&
    body !== null &&
    typeof (body as { getReader?: unknown }).getReader === "function"
  );
}

function concatChunks(chunks: Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function parseContentLength(raw: string): number {
  if (!/^\d+$/.test(raw.trim())) {
    throw new HttpError("bad-content");
  }
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value)) {
    throw new HttpError("bad-content");
  }
  return value;
}

/**
 * Read the body under the byte cap. A readable stream is counted chunk by chunk and cancelled the
 * moment the total exceeds the cap. Without a stream the `content-length` header is the only bound:
 * when it is absent the body cannot be bounded, so the exchange fails `too-large` without touching
 * `arrayBuffer()` (the React Native adapter case, where pre-buffering already happened); when it is
 * present the actual length is re-checked after buffering.
 */
async function readBody(res: ManualResponse, maxBytes: number): Promise<Uint8Array> {
  const header = res.headers.get("content-length");
  let declared: number | undefined;
  if (header !== null) {
    declared = parseContentLength(header);
    if (declared > maxBytes) {
      throw new HttpError("too-large");
    }
  }
  if (hasReader(res.body)) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- stream chunks are sequential by nature
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value !== undefined) {
        total += value.length;
        if (total > maxBytes) {
          // oxlint-disable-next-line promise/prefer-await-to-then -- fire-and-forget: the cancel outcome must not mask the size failure
          reader.cancel().catch(() => undefined);
          throw new HttpError("too-large");
        }
        chunks.push(value);
      }
    }
    return concatChunks(chunks, total);
  }
  if (declared === undefined) {
    throw new HttpError("too-large");
  }
  const buffer = await res.arrayBuffer();
  if (buffer.byteLength > maxBytes) {
    throw new HttpError("too-large");
  }
  return new Uint8Array(buffer);
}

/**
 * One bounded HTTP exchange. The deadline covers the request, headers and body read combined and
 * settles the returned promise even when `fetchImpl` ignores the abort signal. Non-abort throws
 * from `fetchImpl` map to `HttpError("network")`; the caller's abort rejects with the caller's
 * `signal.reason` verbatim. The body is read only for a 2xx response with `read` other than
 * `"none"` — otherwise the caller sees status/headers and decides.
 */
export function httpRequest(
  fetchImpl: ManualFetch,
  url: string,
  init: HttpInit,
  read: "bytes",
): Promise<HttpExchange<Uint8Array>>;
export function httpRequest(
  fetchImpl: ManualFetch,
  url: string,
  init: HttpInit,
  read: HttpRead,
): Promise<HttpExchange>;
export async function httpRequest(
  fetchImpl: ManualFetch,
  url: string,
  init: HttpInit,
  read: HttpRead,
): Promise<HttpExchange> {
  const timeoutMs = init.timeoutMs ?? HTTP_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError("timeoutMs must be a positive safe integer");
  }
  const maxBytes = init.maxBytes ?? (read === "bytes" ? MAX_BLOB_BYTES : MAX_JSON_BYTES);
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new TypeError("maxBytes must be a positive safe integer");
  }
  const callerSignal = init.signal;
  if (callerSignal?.aborted === true) {
    throw abortReason(callerSignal);
  }

  const controller = new AbortController();
  const timeoutError = new HttpError("timeout");
  const deadlineState: { timer?: ReturnType<typeof setTimeout> } = {};
  const deadline = new Promise<never>((_resolve, reject) => {
    deadlineState.timer = setTimeout(() => {
      controller.abort(timeoutError);
      reject(timeoutError);
    }, timeoutMs);
  });

  const onCallerAbort = (): void => {
    if (callerSignal !== undefined) {
      controller.abort(abortReason(callerSignal));
    }
  };
  const disposeCallerAbort = onAbort(callerSignal, onCallerAbort);

  const { timeoutMs: _timeout, maxBytes: _maxBytes, signal: _signal, ...fetchInit } = init;
  const work = (async (): Promise<HttpExchange> => {
    let res: ManualResponse;
    try {
      res = await fetchImpl(url, { ...fetchInit, signal: controller.signal, redirect: "manual" });
    } catch (error) {
      if (isAbortLike(error) || controller.signal.aborted) {
        throw error;
      }
      throw new HttpError("network");
    }
    const exchange: HttpExchange = {
      ok: res.ok,
      status: res.status,
      headers: res.headers,
      data: undefined,
    };
    if (!res.ok || read === "none") {
      return exchange;
    }
    let bytes: Uint8Array;
    try {
      bytes = await readBody(res, maxBytes);
    } catch (error) {
      if (isAbortLike(error) || controller.signal.aborted || error instanceof HttpError) {
        throw error;
      }
      throw new HttpError("network");
    }
    if (read === "bytes") {
      return { ...exchange, data: bytes };
    }
    const json: unknown = parseJson(utf8Decoder.decode(bytes));
    if (json === undefined) {
      throw new HttpError("bad-content");
    }
    return { ...exchange, data: json };
  })();

  try {
    return await raceSignal(Promise.race([work, deadline]), callerSignal);
  } finally {
    clearTimeout(deadlineState.timer);
    disposeCallerAbort();
  }
}
