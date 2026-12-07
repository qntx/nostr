/* oxlint-disable vitest/no-conditional-in-test -- fake-fetch adapters compose headers, routes and abort timing with boolean logic rather than test branching */
import { afterEach, beforeEach, describe, expect, test, vi } from "vite-plus/test";

import { utf8Encoder } from "../src/core/util.ts";
import {
  HTTP_TIMEOUT_MS,
  HttpError,
  Nip11Error,
  fetchRelayInformation,
  parseRelayInformation,
  relayInfoHttpUrl,
} from "../src/nips/nip11.ts";
import type { Nip11Fetch, RelayInformation } from "../src/nips/nip11.ts";
import { expectNoSecretLeak } from "./helpers/error-leak.ts";

describe("relayInfoHttpUrl", () => {
  test("rewrites websocket schemes", () => {
    expect(relayInfoHttpUrl("wss://relay.example.com")).toBe("https://relay.example.com/");
    expect(relayInfoHttpUrl("ws://relay.example.com")).toBe("http://relay.example.com/");
    expect(relayInfoHttpUrl("wss://relay.example.com/nostr")).toBe(
      "https://relay.example.com/nostr",
    );
    expect(relayInfoHttpUrl("ws://127.0.0.1:8080")).toBe("http://127.0.0.1:8080/");
    expect(relayInfoHttpUrl("wss://relay.example.com:443")).toBe("https://relay.example.com/");
  });

  test("leaves http(s) schemes unchanged", () => {
    expect(relayInfoHttpUrl("https://relay.example.com/")).toBe("https://relay.example.com/");
    expect(relayInfoHttpUrl("http://relay.example.com/")).toBe("http://relay.example.com/");
  });

  test("rejects invalid urls without echoing the input", () => {
    expect(() => relayInfoHttpUrl("not a url")).toThrow(Nip11Error);
    expect(() => relayInfoHttpUrl("not a url")).toThrow("invalid relay URL");
    expect(() => relayInfoHttpUrl("ftp://relay.example.com")).toThrow(
      "unsupported relay URL scheme",
    );
    expect(() => relayInfoHttpUrl("ftp://relay.example.com")).not.toThrow(/ftp/);
  });
});

const tick = async (): Promise<void> => {
  await Promise.resolve();
};

const rejectionOf = async (promise: Promise<unknown>): Promise<unknown> => {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected rejection");
};

const lacksLimitationField = (info: RelayInformation, key: string): boolean =>
  info.limitation === undefined || !(key in info.limitation);

type FakeResponse = Awaited<ReturnType<Nip11Fetch>>;

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.length);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

/** Buffered adapter response: no stream, truthful content-length. */
function jsonResponse(status: number, body: unknown): FakeResponse {
  const bytes = utf8Encoder.encode(JSON.stringify(body));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (name: string) =>
        name.toLowerCase() === "content-length" ? String(bytes.length) : null,
    },
    arrayBuffer: async () => {
      await tick();
      return toArrayBuffer(bytes);
    },
  };
}

/** Streaming adapter response: body chunks of `chunkSize` pulled on demand. */
function streamResponse(
  status: number,
  totalBytes: number,
  chunkSize: number,
  tracker?: { pulled: number; cancelled: boolean },
): FakeResponse {
  let offset = 0;
  const reader = {
    read: async (): Promise<{ done: boolean; value?: Uint8Array | undefined }> => {
      await tick();
      if (offset >= totalBytes) {
        return { done: true };
      }
      const end = Math.min(offset + chunkSize, totalBytes);
      const chunk = new Uint8Array(end - offset);
      offset = end;
      if (tracker !== undefined) {
        tracker.pulled = offset;
      }
      return { done: false, value: chunk };
    },
    cancel: async (): Promise<void> => {
      await Promise.resolve();
      if (tracker !== undefined) {
        tracker.cancelled = true;
      }
    },
  };
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => null },
    body: { getReader: () => reader },
    arrayBuffer: async () => {
      await Promise.resolve();
      throw new Error("arrayBuffer must not be called on a streaming response");
    },
  };
}

describe("fetchRelayInformation", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  test("GETs the rewritten URL with Accept and redirect: manual", async () => {
    let seenUrl: string | undefined;
    let seenInit: Parameters<Nip11Fetch>[1];
    const fetchImpl: Nip11Fetch = async (url, init) => {
      await tick();
      seenUrl = url;
      seenInit = init;
      return jsonResponse(200, { name: "Example" });
    };

    const info = await fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl });
    expect(seenUrl).toBe("https://relay.example.com/");
    expect(seenInit?.headers?.["Accept"]).toBe("application/nostr+json");
    expect((seenInit as { redirect?: string } | undefined)?.redirect).toBe("manual");
    expect(info).toStrictEqual({ name: "Example" });
  });

  test("404 throws HttpError bad-status with a fixed message", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return jsonResponse(404, { name: "missing" });
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    );
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).code).toBe("bad-status");
    expect((error as HttpError).status).toBe(404);
    expect((error as HttpError).message).toBe("HTTP status 404");
  });

  test("3xx throws HttpError bad-status", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return jsonResponse(302, { name: "redir" });
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("bad-status");
    expect((error as HttpError).status).toBe(302);
  });

  test("extra fields ignored and missing fields omitted", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return jsonResponse(200, {
        name: "relay",
        unknown_field: "drop-me",
        tags: ["bitcoin", "nsfw"],
        supported_nips: [1, 11, "nope", 11.5, -1],
        terms_of_service: "https://example.com/tos",
        limitation: {
          auth_required: true,
          extra: 1,
          max_limit: 500,
          max_filters: 10,
          min_pow_difficulty: 2.5,
          default_limit: 50,
          max_subid_length: 64,
        },
        fees: { admission: [] },
      });
    };

    const info = await fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl });
    expect(info).toStrictEqual({
      name: "relay",
      terms_of_service: "https://example.com/tos",
      supported_nips: [1, 11],
      limitation: {
        auth_required: true,
        max_limit: 500,
        default_limit: 50,
        max_subid_length: 64,
      },
    });
    expect("unknown_field" in info).toBe(false);
    expect("fees" in info).toBe(false);
    expect("tags" in info).toBe(false);
    expect("description" in info).toBe(false);
    expect(lacksLimitationField(info, "max_filters")).toBe(true);
  });

  test("limitation omitted when only unknown keys are present", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return jsonResponse(200, {
        name: "relay",
        tags: ["bitcoin"],
        limitation: { max_filters: 10, extra: true },
      });
    };

    const info = await fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl });
    expect(info).toStrictEqual({ name: "relay" });
    expect("limitation" in info).toBe(false);
    expect("tags" in info).toBe(false);
  });

  test("non-object JSON throws", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return jsonResponse(200, ["not", "an", "object"]);
    };
    await expect(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    ).rejects.toThrow(/must be a JSON object/);
  });

  test("invalid JSON is HttpError bad-content", async () => {
    const bytes = utf8Encoder.encode("{not json");
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        body: {
          getReader: () => ({
            read: async () => {
              await tick();
              return { done: true };
            },
            cancel: async () => {
              await Promise.resolve();
            },
          }),
        },
        arrayBuffer: async () => {
          await Promise.resolve();
          return toArrayBuffer(bytes);
        },
      };
    };
    // no content-length and a stream that immediately ends: body is empty → bad-content
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("bad-content");
    expect((error as HttpError).message).toBe("HTTP response content is invalid");
  });

  test("network TypeError becomes HttpError network without cause or url", async () => {
    const net = new TypeError("fetch failed: secret-host.internal");
    const fetchImpl: Nip11Fetch = () => {
      throw net;
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://user:pass@relay.example.com", { fetch: fetchImpl }),
    );
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).code).toBe("network");
    expect((error as HttpError).message).toBe("HTTP request failed");
    expect((error as HttpError).message).not.toContain("user:pass");
    expect((error as HttpError).message).not.toContain("secret-host");
  });

  test("caller AbortError propagates unwrapped", async () => {
    const aborted = new Error("aborted");
    aborted.name = "AbortError";
    const fetchImpl: Nip11Fetch = () => {
      throw aborted;
    };
    await expect(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    ).rejects.toBe(aborted);
  });

  test("a hanging fetch rejects HttpError timeout at the deadline", async () => {
    const fetchImpl: Nip11Fetch = async () => new Promise(() => undefined);
    const promise = fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl });
    const error = rejectionOf(promise);
    await vi.advanceTimersByTimeAsync(HTTP_TIMEOUT_MS);
    const reason = await error;
    expect(reason).toBeInstanceOf(HttpError);
    expect((reason as HttpError).code).toBe("timeout");
    expect((reason as HttpError).message).toBe("HTTP request timed out");
    expect(vi.getTimerCount()).toBe(0);
  });

  test("per-call timeoutMs is respected", async () => {
    const fetchImpl: Nip11Fetch = async () => new Promise(() => undefined);
    const promise = fetchRelayInformation("wss://relay.example.com", {
      fetch: fetchImpl,
      timeoutMs: 500,
    });
    const error = rejectionOf(promise);
    await vi.advanceTimersByTimeAsync(499);
    expect(vi.getTimerCount()).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(((await error) as HttpError).code).toBe("timeout");
    expect(vi.getTimerCount()).toBe(0);
  });

  test("a body stream that never ends also hits the deadline", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        body: {
          getReader: () => ({
            read: async () => new Promise(() => undefined),
            cancel: async () => {
              await Promise.resolve();
            },
          }),
        },
        arrayBuffer: async () => {
          await Promise.resolve();
          return new ArrayBuffer(0);
        },
      };
    };
    const promise = fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl });
    const error = rejectionOf(promise);
    await vi.advanceTimersByTimeAsync(HTTP_TIMEOUT_MS);
    expect(((await error) as HttpError).code).toBe("timeout");
  });

  test("content-length over the cap is too-large before the body is touched", async () => {
    let arrayBufferCalled = false;
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) => (name.toLowerCase() === "content-length" ? "2097153" : null),
        },
        arrayBuffer: async () => {
          arrayBufferCalled = true;
          await Promise.resolve();
          return new ArrayBuffer(0);
        },
      };
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("too-large");
    expect((error as HttpError).message).toBe("HTTP response too large");
    expect(arrayBufferCalled).toBe(false);
  });

  test("a streaming body over the cap is cut off and the reader cancelled", async () => {
    const tracker = { pulled: 0, cancelled: false };
    const total = 2 * 1024 * 1024;
    const chunk = 64 * 1024;
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return streamResponse(200, total, chunk, tracker);
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("too-large");
    expect(tracker.cancelled).toBe(true);
    expect(tracker.pulled).toBeLessThanOrEqual(1024 * 1024 + chunk);
  });

  test("no stream and no content-length is too-large without arrayBuffer", async () => {
    let arrayBufferCalled = false;
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        arrayBuffer: async () => {
          arrayBufferCalled = true;
          await Promise.resolve();
          return new ArrayBuffer(0);
        },
      };
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("too-large");
    expect(arrayBufferCalled).toBe(false);
  });

  test("no stream with truthful content-length works; lying length is too-large", async () => {
    const bytes = utf8Encoder.encode(JSON.stringify({ name: "buffered" }));
    const honest: Nip11Fetch = async () => {
      await tick();
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) =>
            name.toLowerCase() === "content-length" ? String(bytes.length) : null,
        },
        arrayBuffer: async () => {
          await Promise.resolve();
          return toArrayBuffer(bytes);
        },
      };
    };
    const info = await fetchRelayInformation("wss://relay.example.com", { fetch: honest });
    expect(info).toStrictEqual({ name: "buffered" });

    const fat = new Uint8Array(1024 * 1024 + 1);
    const lying: Nip11Fetch = async () => {
      await tick();
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) => (name.toLowerCase() === "content-length" ? "1" : null),
        },
        arrayBuffer: async () => {
          await Promise.resolve();
          return toArrayBuffer(fat);
        },
      };
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", { fetch: lying }),
    );
    expect((error as HttpError).code).toBe("too-large");
  });

  test("caller abort before the call rejects with the caller reason", async () => {
    const controller = new AbortController();
    const reason = new Error("caller gone");
    controller.abort(reason);
    const fetchImpl: Nip11Fetch = async () => {
      await tick();
      return jsonResponse(200, { name: "x" });
    };
    const error = await rejectionOf(
      fetchRelayInformation("wss://relay.example.com", {
        fetch: fetchImpl,
        signal: controller.signal,
      }),
    );
    expect(error).toBe(reason);
    expect(vi.getTimerCount()).toBe(0);
  });

  test("caller abort during the call rejects with the caller reason", async () => {
    const controller = new AbortController();
    const reason = new Error("caller gone");
    const fetchImpl: Nip11Fetch = async () => new Promise(() => undefined);
    const promise = fetchRelayInformation("wss://relay.example.com", {
      fetch: fetchImpl,
      signal: controller.signal,
    });
    controller.abort(reason);
    await expect(promise).rejects.toBe(reason);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("lone surrogate JSON rejection", () => {
  test("relay documents containing an escaped lone surrogate are bad content", async () => {
    const fetchImpl: Nip11Fetch = async () => {
      await Promise.resolve();
      return Response.json({ name: "relay", "\uD800": true });
    };
    await expect(
      fetchRelayInformation("wss://relay.example.com", { fetch: fetchImpl }),
    ).rejects.toMatchObject({ name: "HttpError", code: "bad-content" });
  });
});

describe("error secret hygiene", () => {
  test("document shape errors never echo document text", () => {
    expect.hasAssertions();
    const secret = "document-hunter2secret";
    let error: unknown;
    try {
      parseRelayInformation(secret);
    } catch (error_) {
      error = error_;
    }
    expectNoSecretLeak(error, [secret]);
  });
});
