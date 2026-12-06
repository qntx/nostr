/* oxlint-disable vitest/no-conditional-in-test -- fake-fetch adapters compose headers, routes and abort timing with boolean logic rather than test branching */
import { base64, base64urlnopad } from "@scure/base";
import { describe, expect, test, vi } from "vite-plus/test";

import { utf8Encoder } from "../src/core/util.ts";
import { EventValidationError, HexError, Kind, Keys, finalizeEvent } from "../src/index.ts";
import type { Event } from "../src/index.ts";
import {
  BlossomError,
  BlossomUploadError,
  blobExists,
  blossomServerListEventBuilder,
  checkUpload,
  createAuthTemplate,
  createUploadAuth,
  deleteBlob,
  encodeAuthorizationHeader,
  getBlob,
  getHashFromURL,
  healBlobUrl,
  listBlobs,
  mirrorBlob,
  parseBlobDescriptor,
  parseBlossomServerList,
  sha256Blob,
  upload,
  uploadToServers,
  verifyBlob,
} from "../src/nips/blossom.ts";
import type { BlobDescriptor, BlossomFetch } from "../src/nips/blossom.ts";
import { HttpError } from "../src/nips/http.ts";

const HASH = "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553";
const ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SK = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";

function signAuth(template: Parameters<typeof finalizeEvent>[0]): Event {
  return finalizeEvent(template, Keys.fromSecretKey(SK).secretKey);
}

function jsonResponse(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

type MockResponse = Response | Error | DOMException;

type FetchCall = { input: string; method: string | undefined };

/// A fetch stub that records each request and answers from a "METHOD url" route table;
/// anything unlisted throws.
function routedFetch(calls: FetchCall[], routes: Record<string, MockResponse>): BlossomFetch {
  return async (input, init) => {
    await Promise.resolve();
    calls.push({ input, method: init?.method });
    return pickResponse(routes, `${init?.method} ${input}`);
  };
}

function pickResponse(
  responses: Record<string, MockResponse>,
  input: string,
  otherwise?: MockResponse,
): Response {
  const res = responses[input] ?? otherwise;
  if (res === undefined) {
    throw new Error(`unexpected ${input}`);
  }
  if (res instanceof Response) {
    return res;
  }
  throw res;
}

async function captureError(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected rejection");
}

function isUnpaddedBase64url(token: string): boolean {
  return token.includes("-") || token.includes("_") || token.length % 4 !== 0;
}

describe("getHashFromURL", () => {
  test("last 64-char hex, extension ignored", () => {
    expect(getHashFromURL(`https://blossom.example.com/${HASH}.pdf`)).toBe(HASH);
    expect(getHashFromURL(`https://cdn.example.com/${HASH}`)).toBe(HASH);
  });

  test("nested path uses the last hash, not a parent hex segment", () => {
    expect(
      getHashFromURL(
        `https://cdn.example.com/user/ec4425ff5e9446080d2f70440188e3ca5d6da8713db7bdeef73d0ed54d9093f0/media/${HASH}.pdf`,
      ),
    ).toBe(HASH);
    expect(getHashFromURL(`http://media.example.com/documents/b1/67/${HASH}.png`)).toBe(HASH);
  });

  test("rejects mixed-case hex; null when none", () => {
    expect(getHashFromURL(`https://cdn.example.com/${HASH.toUpperCase()}.bin`)).toBeUndefined();
    expect(getHashFromURL(`https://cdn.example.com/${HASH}.bin`)).toBe(HASH);
    expect(getHashFromURL("https://cdn.example.com/media/photo.png")).toBeUndefined();
  });

  test("invalid or relative URL returns null", () => {
    expect(getHashFromURL("not a url")).toBeUndefined();
    expect(getHashFromURL(`/${HASH}.pdf`)).toBeUndefined();
  });
});

describe("sha256Blob", () => {
  test("known bytes", async () => {
    const bytes = new Uint8Array([0x61, 0x62, 0x63]);
    await expect(sha256Blob(bytes)).resolves.toBe(ABC_SHA256);
    await expect(sha256Blob(bytes.buffer)).resolves.toBe(ABC_SHA256);
    await expect(sha256Blob(new Blob(["abc"]))).resolves.toBe(ABC_SHA256);
  });

  test("verifyBlob matches known hash", async () => {
    const bytes = new Uint8Array([0x61, 0x62, 0x63]);
    await expect(verifyBlob(bytes, ABC_SHA256)).resolves.toBe(true);
    await expect(verifyBlob(bytes, ABC_SHA256.toUpperCase())).resolves.toBe(true);
    await expect(verifyBlob(bytes, HASH)).resolves.toBe(false);
  });
});

describe("auth", () => {
  test("encodeAuthorizationHeader is Nostr + base64url, not standard base64", () => {
    const event = signAuth(
      createAuthTemplate("upload", { sha256: HASH, message: "Uploading media file" }),
    );
    const header = encodeAuthorizationHeader(event);
    expect(header.startsWith("Nostr ")).toBe(true);
    const token = header.slice("Nostr ".length);
    const json = utf8Encoder.encode(JSON.stringify(event));
    expect(token).toBe(base64urlnopad.encode(json));
    expect(token).not.toBe(base64.encode(json));
    expect(token).not.toContain("+");
    expect(token).not.toContain("/");
    expect(token.endsWith("=")).toBe(false);
    expect(isUnpaddedBase64url(token)).toBe(true);
  });

  test("createAuthTemplate default expiration is ~now+3600", () => {
    const now = Math.floor(Date.now() / 1000);
    const template = createAuthTemplate("upload");
    expect(template.kind).toBe(Kind.BlobsAuth);
    const exp = template.tags.find((t) => t[0] === "expiration")?.[1];
    expect(exp).toBeDefined();
    const n = Number(exp);
    expect(n).toBeGreaterThanOrEqual(now + 3590);
    expect(n).toBeLessThanOrEqual(now + 3610);
  });

  test('createAuthTemplate("upload") never emits t=mirror', () => {
    const template = createAuthTemplate("upload", { sha256: HASH });
    const tValues = template.tags.filter((t) => t[0] === "t").map((t) => t[1]);
    expect(tValues).toStrictEqual(["upload"]);
    expect(template.tags.some((t) => t[1] === "mirror")).toBe(false);
  });

  test("createAuthTemplate defaults content to a per-verb human-readable string", () => {
    expect(createAuthTemplate("upload").content).toBe("Upload Blob");
    expect(createAuthTemplate("delete").content).toBe("Delete Blob");
    expect(createAuthTemplate("list").content).toBe("List Blobs");
    expect(createAuthTemplate("get").content).toBe("Get Blob");
    expect(createAuthTemplate("media").content).toBe("Upload Media");
    expect(createAuthTemplate("upload", { message: "custom" }).content).toBe("custom");
  });

  test("createAuthTemplate rejects an explicitly empty message", () => {
    for (const verb of ["upload", "delete", "list", "get", "media"] as const) {
      expect(() => createAuthTemplate(verb, { message: "" })).toThrow(BlossomError);
      expect(() => createAuthTemplate(verb, { message: "   " })).toThrow(/must not be empty/);
    }
  });

  test("createUploadAuth hashes the file and signs kind 24242", async () => {
    const file = new Blob(["abc"], { type: "text/plain" });
    const event = await createUploadAuth(
      async (t) => {
        await Promise.resolve();
        return signAuth(t);
      },
      file,
      {
        message: "Uploading media file",
      },
    );
    expect(event.kind).toBe(Kind.BlobsAuth);
    expect(event.content).toBe("Uploading media file");
    expect(event.tags).toContainEqual(["t", "upload"]);
    expect(event.tags).toContainEqual(["x", ABC_SHA256]);
  });

  test("createAuthTemplate scopes auth to unique lowercased server hostnames", () => {
    const template = createAuthTemplate("upload", {
      sha256: HASH,
      servers: [
        "https://CDN.Example.com:443/path",
        "media.example",
        "wss://not-http.example",
        "not a url",
        "https://cdn.example.com",
      ],
    });
    expect(template.tags).toStrictEqual([
      ["t", "upload"],
      ["expiration", expect.any(String)],
      ["x", HASH],
      ["server", "cdn.example.com"],
      ["server", "media.example"],
    ]);
  });

  test("createUploadAuth forwards servers as BUD-11 scope tags", async () => {
    const file = new Blob(["abc"]);
    const event = await createUploadAuth(
      async (t) => {
        await Promise.resolve();
        return signAuth(t);
      },
      file,
      { servers: ["https://cdn.example.com", "cdn2.example"] },
    );
    expect(event.tags).toContainEqual(["x", ABC_SHA256]);
    expect(event.tags).toContainEqual(["server", "cdn.example.com"]);
    expect(event.tags).toContainEqual(["server", "cdn2.example"]);
  });

  test("createUploadAuth with a supplied sha256 never reads the blob", async () => {
    class UnreadableBlob extends Blob {
      override async arrayBuffer(): Promise<ArrayBuffer> {
        return Promise.reject(new Error("must not hash"));
      }
    }
    const event = await createUploadAuth(
      async (t) => {
        await Promise.resolve();
        return signAuth(t);
      },
      new UnreadableBlob(["abc"]),
      { sha256: ABC_SHA256 },
    );
    expect(event.tags).toContainEqual(["x", ABC_SHA256]);
  });
});

describe("http", () => {
  test("upload PUT /upload with Authorization, X-SHA-256, redirect manual", async () => {
    const file = new Blob(["abc"], { type: "text/plain" });
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const desc: BlobDescriptor = {
      url: `https://cdn.example.com/${ABC_SHA256}.txt`,
      sha256: ABC_SHA256,
      size: 3,
      type: "text/plain",
      uploaded: 1_700_000_000,
    };
    let seen: { url: string; init?: Parameters<BlossomFetch>[1] } | undefined;
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      seen = { url: input, init };
      return jsonResponse(desc, 201);
    };
    const got = await upload("https://cdn.example.com", file, auth, { fetch: fetchImpl });
    expect(got).toStrictEqual(desc);
    expect(seen?.url).toBe("https://cdn.example.com/upload");
    expect(seen?.init?.method).toBe("PUT");
    expect((seen?.init as { redirect?: string } | undefined)?.redirect).toBe("manual");
    expect(seen?.init?.body).toBe(file);
    const headers = seen?.init?.headers;
    expect(headers?.["Authorization"]).toBe(encodeAuthorizationHeader(auth));
    expect(headers?.["X-SHA-256"]).toBe(ABC_SHA256);
  });

  test("onProgress reaches the adapter as onUploadProgress; the global fetch never sees it", async () => {
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const desc: BlobDescriptor = {
      url: `https://a.example/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const onProgress = vi.fn();
    let captured: Parameters<BlossomFetch>[1];
    const fetchImpl: BlossomFetch = async (_input, init) => {
      await Promise.resolve();
      captured = init;
      return jsonResponse(desc, 201);
    };
    await upload("https://a.example", file, auth, { fetch: fetchImpl, onProgress });
    expect(captured?.onUploadProgress).toBe(onProgress);

    const prev = globalThis.fetch;
    const globalInits: Array<RequestInit | undefined> = [];
    globalThis.fetch = async (_input, init) => {
      globalInits.push(init);
      return Promise.resolve(jsonResponse(desc, 201));
    };
    try {
      await upload("https://a.example", file, auth, { onProgress });
    } finally {
      globalThis.fetch = prev;
    }
    expect(globalInits).toHaveLength(1);
    expect(globalInits[0]).not.toHaveProperty("onUploadProgress");
    expect(onProgress).not.toHaveBeenCalled();
  });

  test("upload/checkUpload accept a precomputed sha256 and never read the blob", async () => {
    class UnreadableBlob extends Blob {
      override async arrayBuffer(): Promise<ArrayBuffer> {
        return Promise.reject(new Error("must not re-hash"));
      }
    }
    const file = new UnreadableBlob(["abc"], { type: "text/plain" });
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const seen: Array<string | null> = [];
    const fetchImpl: BlossomFetch = async (_input, init) => {
      await Promise.resolve();
      seen.push(new Headers(init?.headers).get("x-sha-256"));
      return jsonResponse({
        url: `https://cdn.example.com/${ABC_SHA256}`,
        sha256: ABC_SHA256,
        size: 3,
      });
    };
    const got = await upload("https://cdn.example.com", file, auth, {
      fetch: fetchImpl,
      sha256: ABC_SHA256,
    });
    expect(got.sha256).toBe(ABC_SHA256);
    await checkUpload("https://cdn.example.com", file, auth, {
      fetch: fetchImpl,
      sha256: ABC_SHA256,
    });
    expect(seen).toStrictEqual([ABC_SHA256, ABC_SHA256]);
    await expect(
      upload("https://cdn.example.com", file, auth, { fetch: fetchImpl, sha256: "nope" }),
    ).rejects.toThrow(HexError);
  });

  test("upload keeps 10063 path prefix when joining /upload", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const keys = Keys.fromSecretKey(SK);
    const event = blossomServerListEventBuilder(["https://cdn.example.com/v1/"]).signWithKeys(keys);
    const servers = parseBlossomServerList(event);
    expect(servers).toStrictEqual(["https://cdn.example.com/v1"]);
    let seen: string | undefined;
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      seen = input;
      return jsonResponse({
        url: `https://cdn.example.com/v1/${ABC_SHA256}.txt`,
        sha256: ABC_SHA256,
        size: 3,
      });
    };
    await upload(servers[0]!, file, auth, { fetch: fetchImpl });
    expect(seen).toBe("https://cdn.example.com/v1/upload");
  });

  test("upload network TypeError is HttpError network; AbortError propagates", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const net = new TypeError("fetch failed");
    const fetchNet: BlossomFetch = async () => {
      await Promise.resolve();
      throw net;
    };
    const error = await captureError(
      upload("https://cdn.example.com", file, auth, { fetch: fetchNet }),
    );
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).code).toBe("network");
    expect((error as HttpError).message).toBe("HTTP request failed");
    expect((error as HttpError).cause).toBeUndefined();

    const aborted = abortError();
    const fetchAbort: BlossomFetch = async () => {
      await Promise.resolve();
      throw aborted;
    };
    await expect(upload("https://cdn.example.com", file, auth, { fetch: fetchAbort })).rejects.toBe(
      aborted,
    );
  });

  test("upload rejects descriptor whose sha256 does not match the file", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return jsonResponse({
        url: `https://cdn.example.com/${HASH}.txt`,
        sha256: HASH,
        size: 3,
      });
    };
    await expect(
      upload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
    ).rejects.toThrow(BlossomError);
    await expect(
      upload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
    ).rejects.toThrow(/sha256 mismatch/);
  });

  test("non-OK is HttpError bad-status; empty x-reason yields no serverText", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response("err", { status: 500, headers: { "x-reason": "   " } });
    };
    const error = await captureError(
      upload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
    );
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).code).toBe("bad-status");
    expect((error as HttpError).message).toBe("HTTP status 500");
    expect((error as HttpError).serverText).toBeUndefined();
  });

  test("non-OK x-reason is capped serverText, never the message", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const reason = `secret ${"x".repeat(300)}`;
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response("err", { status: 500, headers: { "x-reason": reason } });
    };
    const error = await captureError(
      upload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("bad-status");
    expect((error as HttpError).message).toBe("HTTP status 500");
    expect((error as HttpError).message).not.toContain("secret");
    expect((error as HttpError).serverText?.length).toBe(256);
  });

  test("listBlobs rejects non-integer size", async () => {
    const keys = Keys.fromSecretKey(SK);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return jsonResponse([
        { url: `https://cdn.example.com/${ABC_SHA256}`, sha256: ABC_SHA256, size: 1.5 },
      ]);
    };
    await expect(
      listBlobs("https://cdn.example.com", keys.publicKey, undefined, { fetch: fetchImpl }),
    ).rejects.toThrow(BlossomError);
  });

  test("checkUpload HEAD /upload → accepted", async () => {
    const file = new Blob(["abc"], { type: "text/plain" });
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      expect(input).toBe("https://cdn.example.com/upload");
      expect(init?.method).toBe("HEAD");
      expect((init as { redirect?: string } | undefined)?.redirect).toBe("manual");
      const headers = init?.headers;
      expect(headers?.["X-SHA-256"]).toBe(ABC_SHA256);
      expect(headers?.["X-Content-Length"]).toBe(String(file.size));
      expect(headers?.["X-Content-Type"]).toBe(file.type);
      return new Response(null, { status: 200 });
    };
    await expect(
      checkUpload("https://cdn.example.com/", file, auth, { fetch: fetchImpl }),
    ).resolves.toBe("accepted");
  });

  test("checkUpload 404/405/501 → unsupported; 401/413 throw BlossomError", async () => {
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    for (const status of [404, 405, 501]) {
      const fetchImpl: BlossomFetch = async () => {
        await Promise.resolve();
        return new Response(null, { status });
      };
      // oxlint-disable-next-line eslint/no-await-in-loop -- each status is probed in turn
      await expect(
        checkUpload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
      ).resolves.toBe("unsupported");
    }
    for (const status of [401, 413]) {
      const fetchImpl: BlossomFetch = async () => {
        await Promise.resolve();
        return new Response(null, { status });
      };
      // oxlint-disable-next-line eslint/no-await-in-loop -- each status is probed in turn
      await expect(
        checkUpload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
      ).rejects.toMatchObject({ name: "HttpError", code: "bad-status", status });
    }
  });

  test("listBlobs GET /list/<pubkey>; omit Authorization when auth is undefined", async () => {
    const keys = Keys.fromSecretKey(SK);
    const desc: BlobDescriptor = {
      url: `https://cdn.example.com/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      expect(input).toBe(`https://cdn.example.com/list/${keys.publicKey}`);
      expect(init?.method).toBe("GET");
      const headers = init?.headers;
      expect(headers?.["Authorization"]).toBeUndefined();
      return jsonResponse([desc]);
    };
    await expect(
      listBlobs("https://cdn.example.com", keys.publicKey, undefined, { fetch: fetchImpl }),
    ).resolves.toStrictEqual([desc]);
  });

  test("deleteBlob DELETE /<sha256>", async () => {
    const auth = signAuth(createAuthTemplate("delete", { sha256: ABC_SHA256 }));
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      expect(input).toBe(`https://cdn.example.com/${ABC_SHA256}`);
      expect(init?.method).toBe("DELETE");
      expect((init as { redirect?: string } | undefined)?.redirect).toBe("manual");
      return new Response(null, { status: 204 });
    };
    await deleteBlob("https://cdn.example.com", ABC_SHA256, auth, { fetch: fetchImpl });
  });

  test("mirrorBlob PUT /mirror JSON { url } with upload auth", async () => {
    const blob: BlobDescriptor = {
      url: `https://origin.example.com/${ABC_SHA256}.txt`,
      sha256: ABC_SHA256,
      size: 3,
      type: "text/plain",
    };
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    expect(auth.tags).toContainEqual(["t", "upload"]);
    const mirrored = { ...blob, url: `https://cdn.example.com/${ABC_SHA256}.txt` };
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      expect(input).toBe("https://cdn.example.com/mirror");
      expect(init?.method).toBe("PUT");
      expect((init as { redirect?: string } | undefined)?.redirect).toBe("manual");
      expect(init?.body).toBe(JSON.stringify({ url: blob.url }));
      const headers = init?.headers;
      expect(headers?.["Authorization"]).toBe(encodeAuthorizationHeader(auth));
      return jsonResponse(mirrored);
    };
    await expect(
      mirrorBlob("https://cdn.example.com", blob, { auth, fetch: fetchImpl }),
    ).resolves.toStrictEqual(mirrored);
  });

  test("mirrorBlob rejects descriptor whose sha256 does not match the source blob", async () => {
    const blob: BlobDescriptor = {
      url: `https://origin.example.com/${ABC_SHA256}.txt`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return jsonResponse({ url: `https://cdn.example.com/${HASH}.txt`, sha256: HASH, size: 3 });
    };
    await expect(
      mirrorBlob("https://cdn.example.com", blob, { auth, fetch: fetchImpl }),
    ).rejects.toThrow(/sha256 mismatch/);
  });
});

describe("kind 10063", () => {
  test("parseBlossomServerList reads server tags", () => {
    const keys = Keys.fromSecretKey(SK);
    const event = blossomServerListEventBuilder([
      "https://blossom.self.hosted/",
      "https://cdn.blossom.cloud",
      "https://cdn.blossom.cloud/",
      "wss://not-http.example",
    ]).signWithKeys(keys);
    expect(event.kind).toBe(Kind.BlossomServerList);
    expect(parseBlossomServerList(event)).toStrictEqual([
      "https://blossom.self.hosted",
      "https://cdn.blossom.cloud",
    ]);
    expect(() => parseBlossomServerList({ kind: Kind.TextNote, tags: event.tags })).toThrow(
      EventValidationError,
    );
  });

  test("blossomServerListEventBuilder throws without a valid server URL", () => {
    expect(() => blossomServerListEventBuilder([])).toThrow(BlossomError);
    expect(() => blossomServerListEventBuilder([])).toThrow(/at least one valid/);
    expect(() => blossomServerListEventBuilder(["wss://not-http.example"])).toThrow(BlossomError);
    expect(() => blossomServerListEventBuilder(["not a url"])).toThrow(BlossomError);
  });
});

function abortError(): Error {
  const err = new Error("aborted");
  err.name = "AbortError";
  return err;
}

describe("blobExists", () => {
  test("HEAD 2xx is true; 404 is false", async () => {
    const fetch200: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      expect(input).toBe(`https://cdn.example.com/${ABC_SHA256}`);
      expect(init?.method).toBe("HEAD");
      expect((init as { redirect?: string } | undefined)?.redirect).toBe("manual");
      return new Response(null, { status: 200 });
    };
    await expect(
      blobExists("https://cdn.example.com/", ABC_SHA256, { fetch: fetch200 }),
    ).resolves.toBe(true);

    const fetch404: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(null, { status: 404 });
    };
    await expect(
      blobExists("https://cdn.example.com", ABC_SHA256, { fetch: fetch404 }),
    ).resolves.toBe(false);
  });

  test("HEAD 500 throws", async () => {
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(null, { status: 500 });
    };
    await expect(
      blobExists("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).rejects.toMatchObject({ name: "HttpError", code: "bad-status", status: 500 });
  });

  test("HEAD 405 throws and does not retry GET", async () => {
    const seenInits: Array<Parameters<BlossomFetch>[1]> = [];
    const fetchImpl: BlossomFetch = async (_input, init) => {
      await Promise.resolve();
      seenInits.push(init);
      return new Response(null, { status: 405 });
    };
    await expect(
      blobExists("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).rejects.toThrow(HttpError);
    expect(seenInits.map((i) => i?.method)).toStrictEqual(["HEAD"]);
  });

  test("HEAD 3xx throws", async () => {
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(null, { status: 302, headers: { Location: "https://other.example/x" } });
    };
    await expect(
      blobExists("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).rejects.toThrow(HttpError);
  });

  test("network error throws HttpError; AbortError propagates", async () => {
    const net: BlossomFetch = async () => {
      await Promise.resolve();
      throw new TypeError("fetch failed");
    };
    await expect(blobExists("https://cdn.example.com", ABC_SHA256, { fetch: net })).rejects.toThrow(
      HttpError,
    );

    const aborted = abortError();
    const abortFetch: BlossomFetch = async () => {
      await Promise.resolve();
      throw aborted;
    };
    await expect(
      blobExists("https://cdn.example.com", ABC_SHA256, { fetch: abortFetch }),
    ).rejects.toBe(aborted);
  });
});

describe("getBlob", () => {
  test("GET 2xx returns bytes when sha256 matches", async () => {
    const body = new Uint8Array([0x61, 0x62, 0x63]);
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      expect(input).toBe(`https://cdn.example.com/${ABC_SHA256}`);
      expect(init?.method).toBe("GET");
      expect((init as { redirect?: string } | undefined)?.redirect).toBe("manual");
      return new Response(body, { status: 200 });
    };
    await expect(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).resolves.toStrictEqual(body);
  });

  test("sha256 mismatch throws", async () => {
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
    };
    await expect(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).rejects.toThrow(BlossomError);
    await expect(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).rejects.toThrow(/sha256 mismatch/);
  });

  test("non-2xx throws", async () => {
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(null, { status: 404 });
    };
    await expect(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    ).rejects.toThrow(HttpError);
  });

  test("network error throws HttpError; AbortError propagates", async () => {
    const net: BlossomFetch = async () => {
      await Promise.resolve();
      throw new TypeError("fetch failed");
    };
    await expect(getBlob("https://cdn.example.com", ABC_SHA256, { fetch: net })).rejects.toThrow(
      HttpError,
    );
    const aborted = abortError();
    const abortFetch: BlossomFetch = async () => {
      await Promise.resolve();
      throw aborted;
    };
    await expect(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: abortFetch }),
    ).rejects.toBe(aborted);
  });
});

describe("healBlobUrl", () => {
  const originalPng = `https://broken.example/${HASH}.png`;
  const originalBare = `https://broken.example/${HASH}`;

  test("no hash returns the original URL without fetching", async () => {
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      throw new Error("should not fetch");
    };
    await expect(
      healBlobUrl("https://cdn.example.com/photo.png", ["https://server.example"], {
        fetch: fetchImpl,
      }),
    ).resolves.toBe("https://cdn.example.com/photo.png");
  });

  test("original 302 stays original", async () => {
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      seen.push(input);
      expect(init?.method).toBe("HEAD");
      expect((init as { redirect?: string } | undefined)?.redirect).toBe("manual");
      return pickResponse(
        {
          [originalPng]: new Response(null, {
            status: 302,
            headers: { Location: "https://other.example/x" },
          }),
        },
        input,
      );
    };
    await expect(
      healBlobUrl(originalPng, ["https://server.example"], { fetch: fetchImpl }),
    ).resolves.toBe(originalPng);
    expect(seen).toStrictEqual([originalPng]);
  });

  test("original 200 stays original; HEAD is the URL as given, not with a trailing slash", async () => {
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      seen.push(input);
      return new Response(null, { status: 200 });
    };
    await expect(
      healBlobUrl(originalPng, ["https://server.example"], { fetch: fetchImpl }),
    ).resolves.toBe(originalPng);
    expect(seen).toStrictEqual([originalPng]);
    expect(seen[0]?.endsWith("/")).toBe(false);
  });

  test("original 404 + server 200 returns https://server/<hash>.ext", async () => {
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      return pickResponse(
        {
          [originalPng]: new Response(null, { status: 404 }),
          [`https://server.example/${HASH}.png`]: new Response(null, { status: 200 }),
        },
        url,
      );
    };
    await expect(
      healBlobUrl(originalPng, ["https://server.example"], { fetch: fetchImpl }),
    ).resolves.toBe(`https://server.example/${HASH}.png`);
  });

  test("original 404 without extension returns https://server/<hash>", async () => {
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      return pickResponse(
        {
          [originalBare]: new Response(null, { status: 404 }),
          [`https://server.example/${HASH}`]: new Response(null, { status: 200 }),
        },
        url,
      );
    };
    await expect(
      healBlobUrl(originalBare, ["https://server.example"], { fetch: fetchImpl }),
    ).resolves.toBe(`https://server.example/${HASH}`);
  });

  test("server 500 then next 200", async () => {
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      return pickResponse(
        {
          [originalPng]: new Response(null, { status: 404 }),
          [`https://a.example/${HASH}.png`]: new Response(null, { status: 500 }),
          [`https://b.example/${HASH}.png`]: new Response(null, { status: 200 }),
        },
        url,
      );
    };
    await expect(
      healBlobUrl(originalPng, ["https://a.example", "https://b.example"], {
        fetch: fetchImpl,
      }),
    ).resolves.toBe(`https://b.example/${HASH}.png`);
  });

  test("candidate 3xx is skipped; nothing hit returns original", async () => {
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      return pickResponse(
        {
          [originalPng]: new Response(null, { status: 404 }),
          [`https://a.example/${HASH}.png`]: new Response(null, {
            status: 302,
            headers: { Location: "https://other.example/x" },
          }),
          [`https://b.example/${HASH}.png`]: new Response(null, { status: 404 }),
        },
        url,
      );
    };
    await expect(
      healBlobUrl(originalPng, ["https://a.example", "https://b.example"], {
        fetch: fetchImpl,
      }),
    ).resolves.toBe(originalPng);
  });

  test("HEAD network failure on original and candidates returns original URL, not BlossomError", async () => {
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      throw new TypeError("fetch failed");
    };
    await expect(
      healBlobUrl(originalPng, ["https://server.example"], { fetch: fetchImpl }),
    ).resolves.toBe(originalPng);
  });

  test("original network error then server 200; invalid servers skipped", async () => {
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      return pickResponse(
        {
          [originalPng]: new TypeError("fetch failed"),
          [`https://cdn.example.com/v1/${HASH}.png`]: new Response(null, { status: 200 }),
        },
        url,
      );
    };
    await expect(
      healBlobUrl(originalPng, ["wss://not-http.example", "https://cdn.example.com/v1/"], {
        fetch: fetchImpl,
      }),
    ).resolves.toBe(`https://cdn.example.com/v1/${HASH}.png`);
  });

  test("caller abort during the original HEAD propagates and does not probe servers", async () => {
    const controller = new AbortController();
    const reason = new Error("caller gone");
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      seen.push(input);
      controller.abort(reason);
      return new Promise(() => undefined) as never;
    };
    await expect(
      healBlobUrl(originalPng, ["https://server.example"], {
        fetch: fetchImpl,
        signal: controller.signal,
      }),
    ).rejects.toBe(reason);
    expect(seen).toStrictEqual([originalPng]);
  });

  test("caller abort on a candidate HEAD aborts remaining servers", async () => {
    const controller = new AbortController();
    const reason = new Error("caller gone");
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      seen.push(url);
      if (url !== originalPng) {
        controller.abort(reason);
        return new Promise(() => undefined) as never;
      }
      return new Response(null, { status: 404 });
    };
    await expect(
      healBlobUrl(originalPng, ["https://a.example", "https://b.example"], {
        fetch: fetchImpl,
        signal: controller.signal,
      }),
    ).rejects.toBe(reason);
    expect(seen).toStrictEqual([originalPng, `https://a.example/${HASH}.png`]);
  });
});

describe("nip94 descriptor field", () => {
  const base = { url: `https://cdn.example.com/${ABC_SHA256}`, sha256: ABC_SHA256, size: 3 };

  test("a valid nip94 array is kept and copied", () => {
    const tags = [
      ["m", "image/png"],
      ["dim", "800x600"],
      ["size", "42", "extra"],
    ];
    const desc = parseBlobDescriptor({ ...base, nip94: tags });
    expect(desc.nip94).toStrictEqual(tags);
    // the descriptor holds copies — mutating the input JSON leaves it unchanged
    tags[0]!.push("mutated");
    expect(desc.nip94).toStrictEqual([
      ["m", "image/png"],
      ["dim", "800x600"],
      ["size", "42", "extra"],
    ]);
  });

  test("malformed nip94 variants are omitted and the descriptor still parses", () => {
    const malformed: unknown[] = [
      "x",
      42,
      { m: "image/png" },
      [["m"], 5],
      [["m", 1]],
      [[]],
      [["m"], "not-a-tag"],
    ];
    for (const nip94 of malformed) {
      const desc = parseBlobDescriptor({ ...base, nip94 });
      expect(desc.url).toBe(base.url);
      expect(desc.nip94).toBeUndefined();
    }
  });
});

describe("uploadToServers", () => {
  test("empty servers throws", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      throw new Error("should not fetch");
    };
    await expect(uploadToServers([], file, auth, { fetch: fetchImpl })).rejects.toThrow(
      BlossomError,
    );
    await expect(uploadToServers([], file, auth, { fetch: fetchImpl })).rejects.toThrow(
      /no servers/,
    );
  });

  test("first success returns and does not PUT later servers", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const desc: BlobDescriptor = {
      url: `https://a.example/${ABC_SHA256}.txt`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      seen.push(input);
      return jsonResponse(desc, 201);
    };
    await expect(
      uploadToServers(["https://a.example", "https://b.example"], file, auth, {
        fetch: fetchImpl,
      }),
    ).resolves.toStrictEqual({ descriptor: desc, server: "https://a.example", failures: [] });
    expect(seen).toStrictEqual(["https://a.example/upload"]);
  });

  test("first failure then next success reports the failure", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const desc: BlobDescriptor = {
      url: `https://b.example/${ABC_SHA256}.txt`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      seen.push(url);
      return pickResponse(
        {
          "https://a.example/upload": jsonResponse({}, 500),
        },
        url,
        jsonResponse(desc, 201),
      );
    };
    const result = await uploadToServers(["https://a.example", "https://b.example"], file, auth, {
      fetch: fetchImpl,
    });
    expect(result.descriptor).toStrictEqual(desc);
    expect(result.server).toBe("https://b.example");
    expect(result.failures).toHaveLength(1);
    expect(result.failures[0]?.server).toBe("https://a.example");
    expect(result.failures[0]?.error).toMatchObject({
      name: "HttpError",
      code: "bad-status",
      status: 500,
    });
    expect(seen).toStrictEqual(["https://a.example/upload", "https://b.example/upload"]);
  });

  test("all fail throws BlossomUploadError with every failure", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      const url = input;
      return pickResponse(
        { "https://a.example/upload": jsonResponse({}, 500) },
        url,
        jsonResponse({}, 503),
      );
    };
    const error = await captureError(
      uploadToServers(["https://a.example", "https://b.example"], file, auth, { fetch: fetchImpl }),
    );
    expect(error).toBeInstanceOf(BlossomUploadError);
    const uploadError = error as BlossomUploadError;
    expect(uploadError).toMatchObject({ name: "BlossomUploadError" });
    expect(uploadError.message).toBe("blossom upload failed on every server");
    expect(uploadError.failures.map((f) => f.server)).toStrictEqual([
      "https://a.example",
      "https://b.example",
    ]);
    expect(
      uploadError.failures.map((f) => (f.error instanceof HttpError ? f.error.status : undefined)),
    ).toStrictEqual([500, 503]);
    expect(uploadError.failures.every((f) => f.error instanceof HttpError)).toBe(true);
  });

  test("preflight below the threshold skips the HEAD", async () => {
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const desc: BlobDescriptor = {
      url: `https://a.example/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const calls: FetchCall[] = [];
    const fetchImpl = routedFetch(calls, {
      "PUT https://a.example/upload": jsonResponse(desc, 201),
    });
    const result = await uploadToServers(["https://a.example"], file, auth, {
      fetch: fetchImpl,
      preflight: { minBytes: 1000 },
    });
    expect(result.server).toBe("https://a.example");
    expect(calls).toStrictEqual([{ input: "https://a.example/upload", method: "PUT" }]);
  });

  test("preflight at the threshold HEADs before the PUT; unsupported still PUTs", async () => {
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const desc: BlobDescriptor = {
      url: `https://a.example/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const calls: FetchCall[] = [];
    const fetchImpl = routedFetch(calls, {
      "HEAD https://a.example/upload": new Response(null, { status: 404 }),
      "PUT https://a.example/upload": jsonResponse(desc, 201),
    });
    const result = await uploadToServers(["https://a.example"], file, auth, {
      fetch: fetchImpl,
      preflight: { minBytes: 3 },
    });
    expect(result.descriptor).toStrictEqual(desc);
    expect(calls).toStrictEqual([
      { input: "https://a.example/upload", method: "HEAD" },
      { input: "https://a.example/upload", method: "PUT" },
    ]);
  });

  test("preflight 413 skips the server without PUTting it", async () => {
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const desc: BlobDescriptor = {
      url: `https://b.example/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const calls: FetchCall[] = [];
    const fetchImpl = routedFetch(calls, {
      "HEAD https://a.example/upload": new Response(null, { status: 413 }),
      "HEAD https://b.example/upload": new Response(null, { status: 200 }),
      "PUT https://b.example/upload": jsonResponse(desc, 201),
    });
    const result = await uploadToServers(["https://a.example", "https://b.example"], file, auth, {
      fetch: fetchImpl,
      preflight: { minBytes: 1 },
    });
    expect(result.server).toBe("https://b.example");
    expect(result.failures).toHaveLength(1);
    expect(result.failures[0]?.server).toBe("https://a.example");
    expect(result.failures[0]?.error).toMatchObject({ status: 413 });
    expect(calls).toStrictEqual([
      { input: "https://a.example/upload", method: "HEAD" },
      { input: "https://b.example/upload", method: "HEAD" },
      { input: "https://b.example/upload", method: "PUT" },
    ]);
  });

  test("the blob is hashed once across preflight and retries", async () => {
    class CountedBlob extends Blob {
      reads = 0;
      override async arrayBuffer(): Promise<ArrayBuffer> {
        this.reads++;
        return super.arrayBuffer();
      }
    }
    const file = new CountedBlob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const desc: BlobDescriptor = {
      url: `https://b.example/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    };
    const calls: FetchCall[] = [];
    const fetchImpl = routedFetch(calls, {
      "HEAD https://a.example/upload": new Response(null, { status: 200 }),
      "PUT https://a.example/upload": jsonResponse({}, 500),
      "HEAD https://b.example/upload": new Response(null, { status: 200 }),
      "PUT https://b.example/upload": jsonResponse(desc, 201),
    });
    const result = await uploadToServers(["https://a.example", "https://b.example"], file, auth, {
      fetch: fetchImpl,
      preflight: { minBytes: 1 },
    });
    expect(result.server).toBe("https://b.example");
    expect(file.reads).toBe(1);
  });

  test("caller abort stops the server loop", async () => {
    const file = new Blob(["abc"]);
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const controller = new AbortController();
    const reason = new Error("caller gone");
    const seen: string[] = [];
    const fetchImpl: BlossomFetch = async (input) => {
      await Promise.resolve();
      seen.push(input);
      controller.abort(reason);
      return new Promise(() => undefined) as never;
    };
    await expect(
      uploadToServers(["https://a.example", "https://b.example"], file, auth, {
        fetch: fetchImpl,
        signal: controller.signal,
      }),
    ).rejects.toBe(reason);
    expect(seen).toStrictEqual(["https://a.example/upload"]);
  });

  test("caller abort inside a preflight rethrows and skips remaining servers", async () => {
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const controller = new AbortController();
    const reason = new Error("caller gone");
    const calls: FetchCall[] = [];
    const fetchImpl: BlossomFetch = async (input, init) => {
      await Promise.resolve();
      calls.push({ input, method: init?.method });
      if (input === "https://b.example/upload") {
        controller.abort(reason);
        return new Promise(() => undefined) as never;
      }
      if (init?.method === "HEAD") {
        return new Response(null, { status: 200 });
      }
      return jsonResponse({}, 500);
    };
    await expect(
      uploadToServers(["https://a.example", "https://b.example", "https://c.example"], file, auth, {
        fetch: fetchImpl,
        preflight: { minBytes: 1 },
        signal: controller.signal,
      }),
    ).rejects.toBe(reason);
    expect(calls).toStrictEqual([
      { input: "https://a.example/upload", method: "HEAD" },
      { input: "https://a.example/upload", method: "PUT" },
      { input: "https://b.example/upload", method: "HEAD" },
    ]);
  });
});

describe("getBlob hardening", () => {
  test("a hanging fetch rejects HttpError timeout at the deadline", async () => {
    vi.useFakeTimers();
    try {
      const fetchImpl: BlossomFetch = async () => new Promise(() => undefined);
      const promise = getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl });
      const error = captureError(promise);
      await vi.advanceTimersByTimeAsync(10_000);
      const reason = await error;
      expect(reason).toBeInstanceOf(HttpError);
      expect((reason as HttpError).code).toBe("timeout");
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  test("content-length over the blob cap is too-large before the body is touched", async () => {
    let arrayBufferCalled = false;
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) => (name.toLowerCase() === "content-length" ? "20971520" : null),
        },
        arrayBuffer: async () => {
          await Promise.resolve();
          arrayBufferCalled = true;
          return new ArrayBuffer(0);
        },
      };
    };
    const error = await captureError(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl }),
    );
    expect((error as HttpError).code).toBe("too-large");
    expect(arrayBufferCalled).toBe(false);
  });

  test("per-call maxBytes overrides the blob default", async () => {
    const body = new Uint8Array([0x61, 0x62, 0x63]);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(body, { status: 200 });
    };
    const error = await captureError(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl, maxBytes: 2 }),
    );
    expect((error as HttpError).code).toBe("too-large");
    await expect(
      getBlob("https://cdn.example.com", ABC_SHA256, { fetch: fetchImpl, maxBytes: 3 }),
    ).resolves.toStrictEqual(body);
  });
});

describe("I5 descriptor acceptance", () => {
  const file = new Blob(["abc"]);

  async function uploadWith(desc: unknown, server = "https://cdn.example.com"): Promise<unknown> {
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return jsonResponse(desc);
    };
    return captureError(upload(server, file, auth, { fetch: fetchImpl }));
  }

  test("https server descriptor with http URL is rejected", async () => {
    const error = await uploadWith({
      url: `http://cdn.example.com/${ABC_SHA256}`,
      sha256: ABC_SHA256,
      size: 3,
    });
    expect(error).toBeInstanceOf(BlossomError);
    expect((error as BlossomError).message).toBe("blob descriptor url rejected");
    expect((error as BlossomError).message).not.toContain("http://");
  });

  test("a URL path without the hash is rejected", async () => {
    const error = await uploadWith({
      url: "https://cdn.example.com/elsewhere/file.bin",
      sha256: ABC_SHA256,
      size: 3,
    });
    expect((error as BlossomError).message).toBe("blob descriptor url rejected");
  });

  test("an unparseable URL is rejected without echoing it", async () => {
    const error = await uploadWith({ url: "not a url at all", sha256: ABC_SHA256, size: 3 });
    expect((error as BlossomError).message).toBe("blob descriptor url rejected");
    expect((error as BlossomError).message).not.toContain("not a url");
  });

  test("a good https descriptor is accepted", async () => {
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const desc = { url: `https://cdn.example.com/${ABC_SHA256}`, sha256: ABC_SHA256, size: 3 };
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return jsonResponse(desc);
    };
    await expect(
      upload("https://cdn.example.com", file, auth, { fetch: fetchImpl }),
    ).resolves.toStrictEqual(desc);
  });

  test("an http dev server may return an http URL carrying the hash", async () => {
    const auth = await createUploadAuth(async (t) => {
      await Promise.resolve();
      return signAuth(t);
    }, file);
    const desc = { url: `http://127.0.0.1:7778/${ABC_SHA256}`, sha256: ABC_SHA256, size: 3 };
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return jsonResponse(desc);
    };
    await expect(
      upload("http://127.0.0.1:7778", file, auth, { fetch: fetchImpl }),
    ).resolves.toStrictEqual(desc);
  });
});

describe("error message scrubbing", () => {
  test("no blossom error message carries the server URL or userinfo", async () => {
    expect(() => createAuthTemplate("bogus" as never)).toThrow("invalid blossom auth verb");
    expect(() => createAuthTemplate("bogus" as never)).not.toThrow(/bogus/);
    const file = new Blob(["abc"]);
    const auth = signAuth(createAuthTemplate("upload", { sha256: ABC_SHA256 }));
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return new Response(null, { status: 500 });
    };
    const error = await captureError(
      upload("https://user:pass@cdn.example.com", file, auth, { fetch: fetchImpl }),
    );
    expect((error as HttpError).message).toBe("HTTP status 500");
    expect((error as HttpError).message).not.toContain("user:pass");
    expect((error as HttpError).message).not.toContain("cdn.example.com");
  });
});

describe("lone surrogate JSON rejection", () => {
  test("blob descriptor documents containing an escaped lone surrogate are bad content", async () => {
    const keys = Keys.fromSecretKey(SK);
    const fetchImpl: BlossomFetch = async () => {
      await Promise.resolve();
      return Response.json([
        {
          url: `https://cdn.example.com/${ABC_SHA256}`,
          sha256: ABC_SHA256,
          size: 3,
          "\uD800": true,
        },
      ]);
    };
    await expect(
      listBlobs("https://cdn.example.com", keys.publicKey, undefined, { fetch: fetchImpl }),
    ).rejects.toMatchObject({ name: "HttpError", code: "bad-content" });
  });
});
