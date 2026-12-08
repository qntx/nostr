/* oxlint-disable vitest/no-conditional-in-test, eslint/no-await-in-loop, typescript/require-await -- depth-entry matrixes run plain and escaped variants through injected async adapters */
import { base64 } from "@scure/base";
import { afterEach, describe, expect, test, vi } from "vite-plus/test";

import { EventBuilder } from "../src/core/builder.ts";
import { MessageError } from "../src/core/error.ts";
import type { UnsignedEvent } from "../src/core/event.ts";
import { acceptWireEvent } from "../src/core/event.ts";
import { parseJson } from "../src/core/json.ts";
import { Keys } from "../src/core/key.ts";
import { Kind } from "../src/core/kind.ts";
import { parseClientMessage, parseRelayMessage } from "../src/core/message.ts";
import { utf8Encoder } from "../src/core/util.ts";
import { Pool, Relay } from "../src/index.ts";
import { createProfileLoader } from "../src/loaders/profile.ts";
import { listBlobs, parseBlobDescriptor } from "../src/nips/blossom.ts";
import { httpRequest } from "../src/nips/http.ts";
import type { ManualFetch } from "../src/nips/http.ts";
import { queryNip05Document, queryProfile } from "../src/nips/nip05.ts";
import { fetchRelayInformation } from "../src/nips/nip11.ts";
import { decode as decodeNip19 } from "../src/nips/nip19.ts";
import { parseContent } from "../src/nips/nip27.ts";
import {
  decodeNip46Request,
  decodeNip46Response,
  encodeNip46Response,
  Nip46Error,
} from "../src/nips/nip46.ts";
import { parseNotificationPayload, parseResponsePayload } from "../src/nips/nip47.ts";
import { decryptPrivateTags } from "../src/nips/nip51.ts";
import type { Nip51Crypto } from "../src/nips/nip51.ts";
import { parseZapRequestFromReceipt } from "../src/nips/nip57.ts";
import { createGiftWrap, createRumor, rumorToJson, unwrap } from "../src/nips/nip59.ts";
import { unpackEventFromToken, validateAuthEvent } from "../src/nips/nip98.ts";
import { configuredRelayUrls } from "../src/nips/relay-admission.ts";
import { KeysSigner } from "../src/signer/keys.ts";
import { Nip46Signer } from "../src/signer/nip46.ts";
import type { Nip46SubscribeOptions, Nip46Transport } from "../src/signer/nip46.ts";
import {
  MockWebSocket,
  MockWebSocketCtor,
  stubGlobalWebSocket,
  unstubGlobalWebSocket,
} from "./helpers/mock-ws.ts";
import { waitUntil } from "./helpers/wait.ts";

const DEPTH = 100_000;
const ID = "11".repeat(32);
const PUBKEY = "22".repeat(32);
const SIG = "33".repeat(64);
const EMOJI_ESCAPE = String.raw`\ud83d\ude00`;
const SK = "000000000000000000000000000000000000000000000000000000000000a1ce";
const BOB_SK = "00000000000000000000000000000000000000000000000000000000000000b0";

const deepArray = (depth = DEPTH): string => "[".repeat(depth) + "]".repeat(depth);
const deepObject = (depth = DEPTH): string => `${'{"a":'.repeat(depth)}1${"}".repeat(depth)}`;
const deepMixed = (depth = DEPTH): string => `${'[{"a":'.repeat(depth)}1${"}]".repeat(depth)}`;

function advisory(layers = 300): string {
  let nested = "1";
  for (let i = 0; i < layers; i += 1) {
    const text = `${"[".repeat(120)}${nested}${"]".repeat(120)}`
      .replaceAll("\\", String.raw`\u005c`)
      .replaceAll('"', String.raw`\u0022`);
    nested = `{"$serde_json::private::RawValue":"${text}"}`;
  }
  return nested;
}
const ADVISORY = advisory();

function spliceMember(objectJson: string, member: string, key = "zz"): string {
  return `${objectJson.slice(0, -1)},"${key}":${member}}`;
}

function wireEventJson(opts?: { emoji?: boolean; member?: string; tags?: string }): string {
  const event = {
    id: ID,
    pubkey: PUBKEY,
    created_at: 1_700_000_000,
    kind: 1,
    tags: [],
    content: "gm",
    sig: SIG,
  };
  let json = JSON.stringify(event);
  if (opts?.tags !== undefined) {
    json = json.replace('"tags":[]', `"tags":${opts.tags}`);
  }
  if (opts?.emoji === true) {
    json = json.replace('"content":"gm"', `"content":"gm ${EMOJI_ESCAPE}"`);
  }
  return opts?.member === undefined ? json : spliceMember(json, opts.member);
}

function fetchText(text: string): ManualFetch {
  return async () => new Response(text, { status: 200 });
}

function expectMessageError(run: () => unknown): void {
  expect(run).toThrow(MessageError);
  expect(run).not.toThrow(RangeError);
}

function notificationJson(member?: string): string {
  const base =
    '{"notification_type":"payment_received","notification":{"type":"incoming","payment_hash":"h","amount":1,"created_at":2}}';
  return member === undefined ? base : spliceMember(base, member);
}

afterEach(() => {
  vi.useRealTimers();
  MockWebSocket.reset();
  unstubGlobalWebSocket();
});

describe("deep JSON inputs", () => {
  test("parseJson accepts deep containers and the advisory document iteratively", () => {
    for (const emoji of [false, true]) {
      const suffix = emoji ? `,"m":"${EMOJI_ESCAPE}"` : "";
      for (const deep of [deepArray(), deepObject(), deepMixed()]) {
        expect(parseJson(`{"v":${deep}${suffix}}`)).toBeDefined();
      }
      expect(
        parseJson(emoji ? spliceMember(ADVISORY, `"${EMOJI_ESCAPE}"`, "m") : ADVISORY),
      ).toBeDefined();
    }
  });

  test("wire event text entry accepts deep unknown members and rejects deep tags", () => {
    for (const emoji of [false, true]) {
      for (const deep of [deepArray(), deepObject(), deepMixed()]) {
        const raw = wireEventJson({ emoji, member: deep });
        expect(acceptWireEvent(parseJson(raw))).toBe(true);
      }
      expect(acceptWireEvent(parseJson(wireEventJson({ emoji, member: ADVISORY })))).toBe(true);
      expect(acceptWireEvent(parseJson(wireEventJson({ emoji, tags: deepArray() })))).toBe(false);
      expect(acceptWireEvent(parseJson(ADVISORY))).toBe(false);
    }
  });

  test("relay messages keep their typed outcomes at depth", () => {
    for (const emoji of [false, true]) {
      const event = wireEventJson({ emoji, member: deepArray() });
      expect(parseRelayMessage(`["EVENT","s",${event}]`)[0]).toBe("EVENT");
      expectMessageError(() =>
        parseRelayMessage(`["EVENT","s",${wireEventJson({ emoji, tags: deepArray() })}]`),
      );
      const ok = parseRelayMessage(
        `["OK","${ID}",true,"${emoji ? EMOJI_ESCAPE : "x"}",${deepArray()}]`,
      );
      expect(ok).toStrictEqual(["OK", ID, true, emoji ? "😀" : "x"]);
      const eose = parseRelayMessage(`["EOSE","s",${deepArray()}]`);
      expect(eose).toStrictEqual(["EOSE", "s"]);
      const count = parseRelayMessage(`["COUNT","s",{"count":7,"zz":${deepArray()}}]`);
      expect(count).toStrictEqual(["COUNT", "s", { count: 7 }]);
      expect(
        parseRelayMessage(`["EVENT","s",${wireEventJson({ emoji, member: ADVISORY })}]`)[0],
      ).toBe("EVENT");
      expectMessageError(() => parseRelayMessage(ADVISORY));
    }
  });

  test("client messages keep their typed outcomes at depth", () => {
    for (const emoji of [false, true]) {
      const req = `["REQ","s",{"kinds":[1],"zz":${deepObject()},"m":"${emoji ? EMOJI_ESCAPE : ""}"}]`;
      expect(parseClientMessage(req)[0]).toBe("REQ");
      const event = wireEventJson({ emoji, member: deepMixed() });
      expect(parseClientMessage(`["EVENT",${event}]`)[0]).toBe("EVENT");
    }
  });

  test("NIP-46 JSON decoders scan deep values iteratively", () => {
    for (const emoji of [false, true]) {
      const template = wireEventJson({ emoji, member: deepArray() });
      const request = decodeNip46Request(
        `{"id":"1","method":"sign_event","params":[${JSON.stringify(template)}],"zz":${deepArray()}}`,
      );
      expect(request.method).toBe("sign_event");
      const response = decodeNip46Response(
        `{"id":"1","result":${JSON.stringify(template)},"zz":${deepArray()}}`,
      );
      expect(response.result).toBe(template);
      expect(() =>
        decodeNip46Response(`{"id":"1","result":${deepArray()},"m":"${EMOJI_ESCAPE}"}`),
      ).toThrow(Nip46Error);
    }
  });

  test("NIP-46 signer sign_event response handling accepts a deep unknown member", async () => {
    vi.useFakeTimers();
    const client = new KeysSigner(SK);
    const bunker = new KeysSigner(BOB_SK);
    const clientPk = await client.getPublicKey();
    const bunkerPk = await bunker.getPublicKey();
    let onEvent: Nip46SubscribeOptions["onEvent"];
    const transport: Nip46Transport = {
      admit: (urls, max) => configuredRelayUrls([...urls].slice(0, max) as string[]),
      subscribe: (_relays, _filters, opts) => {
        onEvent = opts?.onEvent;
        return { close: () => {} };
      },
      publish: async (_relays, event) => {
        const request = decodeNip46Request(await bunker.nip44Decrypt(clientPk, event.content));
        if (request.method === "sign_event") {
          const template = JSON.parse(request.params[0] ?? "{}") as UnsignedEvent;
          const unsigned: UnsignedEvent = { ...template, pubkey: bunkerPk };
          const signed = await bunker.signEvent(unsigned);
          const result = spliceMember(JSON.stringify(signed), deepArray());
          const responseEvent = await bunker.signEvent({
            kind: Kind.NostrConnect,
            content: await bunker.nip44Encrypt(
              clientPk,
              encodeNip46Response({ id: request.id, result }),
            ),
            tags: [["p", clientPk]],
            created_at: 1_700_000_000,
            pubkey: bunkerPk,
          });
          onEvent?.(responseEvent);
        }
        return [{ status: "ok" }];
      },
      close: () => {},
    };
    const signer = await Nip46Signer.fromBunker(
      { pubkey: bunkerPk, relays: ["wss://bunker.example"] },
      { clientSigner: client, pool: transport, timeoutMs: 5000 },
    );
    const unsigned: UnsignedEvent = {
      kind: 1,
      content: "gm",
      tags: [],
      created_at: 1_700_000_000,
      pubkey: bunkerPk,
    };
    const signed = await signer.signEvent(unsigned);
    expect(signed.content).toBe("gm");
    await signer.close();
  });

  test("NIP-47 payload parsers scan deep values iteratively", () => {
    for (const emoji of [false, true]) {
      const marker = emoji ? `,"m":"${EMOJI_ESCAPE}"` : "";
      const balance = `{"result_type":"get_balance","result":{"balance":1,"zz":${deepArray()}}${marker}}`;
      expect(parseResponsePayload("get_balance", balance)).toStrictEqual({
        ok: true,
        result: { method: "get_balance", balance: 1 },
      });
      expect(() =>
        parseResponsePayload(
          "get_balance",
          `{"result_type":"get_balance","result":${deepArray()}${marker}}`,
        ),
      ).toThrow("result must be an object");
      const transaction = `{"type":"incoming","payment_hash":"h","amount":1,"created_at":2,"metadata":{"zz":${deepObject()}}}`;
      const invoice = `{"result_type":"lookup_invoice","result":${transaction}${marker}}`;
      expect(parseResponsePayload("lookup_invoice", invoice).ok).toBe(true);
      const unknown = `{"result_type":"get_balance","result":{"balance":1},"zz":${deepMixed()}${marker}}`;
      expect(parseResponsePayload("get_balance", unknown).ok).toBe(true);
      expect(() => parseResponsePayload("get_balance", ADVISORY)).toThrow(
        "response result_type does not match the request method",
      );
      const notification = parseNotificationPayload(notificationJson(deepArray()));
      expect(notification?.type).toBe("payment_received");
      expect(parseNotificationPayload(ADVISORY)).toBeUndefined();
    }
  });

  test("NIP-59 unwrap accepts real encryption around a rumor with a deep unknown member", async () => {
    for (const emoji of [false, true]) {
      const alice = new KeysSigner(SK);
      const bob = new KeysSigner(BOB_SK);
      const alicePk = await alice.getPublicKey();
      const bobPk = await bob.getPublicKey();
      const rumor = createRumor(alicePk, {
        kind: Kind.PrivateDirectMessage,
        content: "secret",
        created_at: 1_700_000_000,
      });
      let rumorJson = spliceMember(rumorToJson(rumor), deepArray());
      if (emoji) {
        rumorJson = spliceMember(rumorJson, `"${EMOJI_ESCAPE}"`, "m");
      }
      const seal = await alice.signEvent({
        kind: Kind.Seal,
        content: await alice.nip44Encrypt(bobPk, rumorJson),
        tags: [],
        created_at: 1_700_000_000,
        pubkey: alicePk,
      });
      const gift = createGiftWrap(seal, bobPk, {
        timestamps: { seal: 1_700_000_000, wrap: 1_700_000_100 },
      });
      const opened = await unwrap(bob, gift);
      expect(opened.content).toBe("secret");
      expect(opened.id).toBe(rumor.id);
    }
  });

  test("HTTP document entries parse deep and advisory bodies without RangeError", async () => {
    for (const emoji of [false, true]) {
      const marker = emoji ? `,"m":"${EMOJI_ESCAPE}"` : "";
      const nip11 = await fetchRelayInformation("wss://relay.example", {
        fetch: fetchText(`{"name":"r","zz":${deepArray()}${marker}}`),
      });
      expect(nip11.name).toBe("r");
      const nip11Advisory = await fetchRelayInformation("wss://relay.example", {
        fetch: fetchText(spliceMember(ADVISORY, `"r"`, "name")),
      });
      expect(nip11Advisory.name).toBe("r");
      const nip11Whole = await fetchRelayInformation("wss://relay.example", {
        fetch: fetchText(ADVISORY),
      });
      expect(nip11Whole).toStrictEqual({});

      const nip05Body = `{"names":{"alice":"${PUBKEY}"},"zz":${deepObject()}${marker}}`;
      const fetched = await queryNip05Document("alice@example.com", {
        fetch: fetchText(nip05Body),
      });
      expect(fetched?.doc.names["alice"]).toBe(PUBKEY);
      const profile = await queryProfile("alice@example.com", { fetch: fetchText(nip05Body) });
      expect(profile?.pubkey).toBe(PUBKEY);
      await expect(
        queryNip05Document("alice@example.com", { fetch: fetchText(ADVISORY) }),
      ).resolves.toBeUndefined();

      const descriptorBody = `{"url":"https://x.example/b","sha256":"${PUBKEY}","size":3,"zz":${deepMixed()}${marker}}`;
      const descriptorJson = await httpRequest(
        fetchText(descriptorBody),
        "https://cdn.example/d",
        {},
        "json",
      );
      expect(parseBlobDescriptor(descriptorJson.data).size).toBe(3);
      const list = await listBlobs("https://cdn.example", PUBKEY, undefined, {
        fetch: fetchText(`[${descriptorBody}]`),
      });
      expect(list[0]?.size).toBe(3);
      const advisoryJson = await httpRequest(
        fetchText(ADVISORY),
        "https://cdn.example/d",
        {},
        "json",
      );
      expect(() => parseBlobDescriptor(advisoryJson.data)).toThrow("blob descriptor missing url");

      const lnurl = await httpRequest(
        fetchText(`{"callback":"https://x.example/cb","zz":${deepArray()}${marker}}`),
        "https://wallet.example/.well-known/lnurlp/alice",
        {},
        "json",
      );
      expect(lnurl.data).toBeDefined();
    }
  });

  test("NIP-57, NIP-98, NIP-51, and profile JSON entries are depth-safe", async () => {
    for (const emoji of [false, true]) {
      const keys = Keys.fromSecretKey(SK);
      const zap = EventBuilder.textNote("zap")
        .kind(Kind.ZapRequest)
        .tags([
          ["p", PUBKEY],
          ["amount", "1"],
          ["relays", "wss://relay.example"],
        ])
        .createdAt(1_700_000_000)
        .signWithKeys(keys);
      const zapJson = spliceMember(JSON.stringify(zap), deepArray());
      const receipt = {
        ...zap,
        kind: Kind.Zap,
        tags: [["description", zapJson]],
      };
      expect(parseZapRequestFromReceipt(receipt)?.id).toBe(zap.id);

      const auth = EventBuilder.textNote("")
        .kind(Kind.HttpAuth)
        .tags([
          ["u", "https://api.example/upload"],
          ["method", "GET"],
        ])
        .createdAt(1_700_000_000)
        .signWithKeys(keys);
      let authJson = spliceMember(JSON.stringify(auth), deepArray());
      if (emoji) {
        authJson = spliceMember(authJson, `"${EMOJI_ESCAPE}"`, "m");
      }
      const token = base64.encode(utf8Encoder.encode(authJson));
      const unpacked = unpackEventFromToken(token);
      expect(
        validateAuthEvent(unpacked, "https://api.example/upload", "GET", {
          maxSkewSec: 10_000_000_000,
        }),
      ).toBe(true);

      const plaintext = deepArray();
      const crypto: Nip51Crypto = {
        getPublicKey: async () => keys.publicKey,
        nip44Encrypt: async () => "",
        nip44Decrypt: async () => plaintext,
      };
      await expect(
        decryptPrivateTags(crypto, { pubkey: keys.publicKey, content: "cipher" }),
      ).rejects.toThrow("invalid NIP-51 private tags");

      const content = `{"name":"alice","zz":${deepObject()}${emoji ? `,"m":"${EMOJI_ESCAPE}"` : ""}}`;
      const profileEvent = { ...zap, kind: Kind.Metadata, content };
      const loader = createProfileLoader(() => async () => ({
        event: profileEvent,
        fresh: true,
        skippedHints: [],
      }));
      const user = await loader.load(keys.publicKey);
      expect(user.metadata.name).toBe("alice");
    }
  });

  test("NIP-19 and NIP-27 do not treat bracket text as nesting", () => {
    const brackets = "[".repeat(100_000) + "]".repeat(100_000);
    expect(() => decodeNip19(brackets)).toThrow("invalid bech32 encoding");
    expect(parseContent(brackets)).toStrictEqual([{ type: "text", text: brackets }]);
  });

  test("relay survives deep frames and reports deep-tags as MessageError", async () => {
    stubGlobalWebSocket();
    const relay = await Relay.connect("wss://deep.example", {
      websocketImplementation: MockWebSocketCtor,
    });
    const keys = Keys.fromSecretKey(SK);
    const note = EventBuilder.textNote("hi").createdAt(1_700_000_000).signWithKeys(keys);
    const noteJson = JSON.stringify(note);
    const events: string[] = [];
    const invalid: Error[] = [];
    relay.on("invalidmessage", ({ error }) => invalid.push(error));
    const sub = relay.subscribe([{ kinds: [1] }], { onEvent: (event) => events.push(event.id) });
    const ws = MockWebSocket.last();
    ws.receive(
      `["EVENT","${sub.id}",${spliceMember(noteJson.replace('"content":"hi"', `"content":"hi ${EMOJI_ESCAPE}"`), deepArray())}]`,
    );
    ws.receive(
      `["EVENT","${sub.id}",${noteJson.replace('"tags":[]', `"tags":${deepArray()}`).replace('"content":"hi"', `"content":"hi ${EMOJI_ESCAPE}"`)}]`,
    );
    ws.receive(JSON.stringify(["EVENT", sub.id, note]));
    expect(events).toStrictEqual([note.id]);
    expect(invalid).toHaveLength(1);
    expect(invalid[0]).toBeInstanceOf(MessageError);
    expect(invalid[0]).not.toBeInstanceOf(RangeError);
    expect(relay.connected).toBe(true);
    sub.close();
    relay.close();
  });

  test("pool survives deep frames and forwards invalidmessage", async () => {
    vi.useFakeTimers();
    stubGlobalWebSocket();
    const pool = new Pool({ websocketImplementation: MockWebSocketCtor });
    const keys = Keys.fromSecretKey(SK);
    const note = EventBuilder.textNote("pool").createdAt(1_700_000_000).signWithKeys(keys);
    const noteJson = JSON.stringify(note);
    const events: string[] = [];
    const invalid: Error[] = [];
    pool.on("invalidmessage", ({ error }) => invalid.push(error));
    const sub = pool.subscribe(["wss://deep.example"], [{ kinds: [1] }], {
      onEvent: (event) => events.push(event.id),
    });
    await waitUntil(
      () => MockWebSocket.instances.length > 0 && MockWebSocket.last().sent.length > 0,
    );
    const ws = MockWebSocket.last();
    const req = ws.lastSent() as [string, string];
    ws.receive(
      `["EVENT","${req[1]}",${spliceMember(noteJson.replace('"content":"pool"', `"content":"pool ${EMOJI_ESCAPE}"`), deepArray())}]`,
    );
    ws.receive(
      `["EVENT","${req[1]}",${noteJson.replace('"tags":[]', `"tags":${deepArray()}`).replace('"content":"pool"', `"content":"pool ${EMOJI_ESCAPE}"`)}]`,
    );
    ws.receive(JSON.stringify(["EVENT", req[1], note]));
    expect(events).toStrictEqual([note.id]);
    expect(invalid).toHaveLength(1);
    expect(invalid[0]).toBeInstanceOf(MessageError);
    expect(invalid[0]).not.toBeInstanceOf(RangeError);
    sub.close();
    pool.close();
  });
});
