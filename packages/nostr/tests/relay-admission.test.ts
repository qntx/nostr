import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test, afterEach, beforeEach } from "vite-plus/test";

import { Client, EventBuilder, Keys, KeysSigner, Nip46Signer } from "../src/index.ts";
import { neventEncode } from "../src/nips/nip19.ts";
import {
  MAX_RELAY_HINTS_PER_SOURCE,
  admitRelayUrls,
  configuredRelayUrls,
  isPrivateRelayHost,
} from "../src/nips/relay-admission.ts";
import type { AdmittedRelayUrl } from "../src/nips/relay-admission.ts";
import { Pool } from "../src/relay/pool.ts";
import type { RelayDialer } from "../src/relay/pool.ts";
import type { Nip46Transport } from "../src/signer/nip46.ts";
import { MockWebSocket, MockWebSocketCtor } from "./helpers/mock-ws.ts";

const PRIVATE: ReadonlyArray<[string, boolean]> = [
  // textual names
  ["localhost", true],
  ["foo.localhost", true],
  ["LOCALHOST", true],
  ["localhost.", true],
  ["router.local", true],
  ["example.local.com", false],
  ["relay.damus.io", false],
  ["local.example", false],
  // IPv4 literals
  ["127.0.0.1", true],
  ["127.5.9.9", true],
  ["127.0.0.1.", true],
  ["10.0.0.1", true],
  ["10.255.255.255", true],
  ["172.16.0.1", true],
  ["172.31.255.255", true],
  ["172.32.0.1", false],
  ["172.15.0.1", false],
  ["192.168.0.1", true],
  ["192.168.255.255", true],
  ["192.167.0.1", false],
  ["169.254.1.1", true],
  ["169.253.1.1", false],
  ["0.0.0.0", true],
  ["0.1.2.3", true],
  ["8.8.8.8", false],
  ["100.64.0.1", false], // CGNAT is routable — NOT private here
  ["1.1.1.1", false],
  // IPv6 literals
  ["::", true],
  ["::1", true],
  ["0:0:0:0:0:0:0:1", true],
  ["fe80::1", true],
  ["fe80:0:0:0:0:0:0:1", true],
  ["febf::1", true],
  ["fec0::1", false],
  ["fc00::1", true],
  ["fd12:3456::1", true],
  ["fb00::1", false],
  ["2001:db8::1", false],
  ["::ffff:7f00:1", true], // IPv4-mapped loopback
  ["::ffff:a00:1", true], // IPv4-mapped 10.0.0.1
  ["::ffff:808:808", false], // IPv4-mapped 8.8.8.8
  ["0:0:0:0:0:ffff:7f00:1", true],
  ["::ffff:ac10:1", true], // 172.16.0.1
  ["::ffff:ac20:1", false], // 172.32.0.1
  // bracketed form (as written in URLs)
  ["[::1]", true],
  ["[fe80::1]", true],
  ["[2001:db8::1]", false],
];

describe("isPrivateRelayHost", () => {
  test("table classification", () => {
    for (const [host, want] of PRIVATE) {
      expect(isPrivateRelayHost(host)).toBe(want);
    }
  });

  test("WHATWG canonicalizes numeric IPv4 forms before classification", () => {
    expect(new URL("wss://2130706433").hostname).toBe("127.0.0.1");
    expect(new URL("wss://0x7f.1").hostname).toBe("127.0.0.1");
    expect(isPrivateRelayHost(new URL("wss://2130706433").hostname)).toBe(true);
    expect(isPrivateRelayHost(new URL("wss://0x7f.1").hostname)).toBe(true);
  });
});

const POLICY = { allowInsecure: false, allowPrivateHosts: false } as const;

describe("admitRelayUrls", () => {
  test("admits public wss and drops everything else by default", () => {
    const admitted = admitRelayUrls(
      [
        "wss://relay.damus.io",
        "wss://127.0.0.1",
        "wss://192.168.1.1",
        "wss://[::1]",
        "wss://router.local",
        "ws://x.example",
        "https://x.example",
        "relay.example",
        "",
        42,
        null,
        "wss://2130706433",
      ],
      POLICY,
      Number.POSITIVE_INFINITY,
    );
    expect(admitted).toStrictEqual(["wss://relay.damus.io/"]);
  });

  test("ws is admitted for .onion without allowInsecure", () => {
    expect(admitRelayUrls(["ws://abc.onion"], POLICY, Number.POSITIVE_INFINITY)).toStrictEqual([
      "ws://abc.onion/",
    ]);
    expect(admitRelayUrls(["ws://abc.onion"], POLICY, Number.POSITIVE_INFINITY)).toHaveLength(1);
  });

  test("allowInsecure admits plaintext ws but still not private hosts", () => {
    const admitted = admitRelayUrls(
      ["ws://x.example", "ws://127.0.0.1"],
      { allowInsecure: true, allowPrivateHosts: false },
      Number.POSITIVE_INFINITY,
    );
    expect(admitted).toStrictEqual(["ws://x.example/"]);
  });

  test("allowPrivateHosts admits loopback and RFC1918 over wss", () => {
    const admitted = admitRelayUrls(
      ["wss://127.0.0.1", "wss://192.168.1.1", "wss://[::1]", "wss://10.0.0.1"],
      { allowInsecure: false, allowPrivateHosts: true },
      Number.POSITIVE_INFINITY,
    );
    expect(admitted).toHaveLength(4);
  });

  test("de-duplicates after normalization and caps at max", () => {
    const admitted = admitRelayUrls(
      ["wss://a.example", "wss://a.example/", "wss://b.example", "wss://c.example"],
      POLICY,
    );
    expect(admitted).toStrictEqual(["wss://a.example/", "wss://b.example/", "wss://c.example/"]);
    expect(admitRelayUrls(["wss://a.example", "wss://b.example"], POLICY, 1)).toStrictEqual([
      "wss://a.example/",
    ]);
    expect(MAX_RELAY_HINTS_PER_SOURCE).toBe(3);
  });

  test("explicit scheme as written is required (case-insensitive)", () => {
    expect(admitRelayUrls(["WSS://a.example"], POLICY, Number.POSITIVE_INFINITY)).toHaveLength(1);
    expect(admitRelayUrls(["a.example"], POLICY, Number.POSITIVE_INFINITY)).toHaveLength(0);
    expect(admitRelayUrls(["http://a.example"], POLICY, Number.POSITIVE_INFINITY)).toHaveLength(0);
    expect(admitRelayUrls(["not a url at all:::"], POLICY, Number.POSITIVE_INFINITY)).toHaveLength(
      0,
    );
  });
});

describe("configuredRelayUrls", () => {
  test("never filters — ws loopback and private hosts pass through normalized", () => {
    expect(
      configuredRelayUrls(["ws://127.0.0.1", "wss://10.0.0.1", "relay.example"]),
    ).toStrictEqual(["ws://127.0.0.1/", "wss://10.0.0.1/", "wss://relay.example/"]);
  });

  test("de-duplicates and throws on invalid entries", () => {
    expect(configuredRelayUrls(["wss://a.example", "wss://a.example/"])).toHaveLength(1);
    expect(() => configuredRelayUrls(["://not a url"])).toThrow("invalid");
  });
});

describe("type-level enforcement", () => {
  test("Pool is assignable to RelayDialer and Nip46Transport; plain strings are rejected", () => {
    const pool = new Pool();
    const dialer: RelayDialer = pool;
    const transport: Nip46Transport = pool;
    expect(dialer).toBe(pool);
    expect(transport).toBe(pool);
    const admitted: ReadonlyArray<AdmittedRelayUrl> = configuredRelayUrls(["wss://x.example"]);
    void dialer.fetch(admitted, [{ kinds: [1] }]);
    // @ts-expect-error — plain strings are not admitted relay URLs
    void dialer.fetch(["wss://x.example"], [{ kinds: [1] }]);
    // @ts-expect-error — plain strings are not admitted relay URLs
    transport.subscribe(["wss://x.example"], [{ kinds: [1] }]);
    pool.close();
  });
});

describe("source scan: layers above relay dial only through RelayDialer", () => {
  const layers = ["loaders", "client", "signer"];
  const files: Array<[string, string]> = [];
  for (const layer of layers) {
    const dir = join(import.meta.dirname, "../src", layer);
    for (const name of readdirSync(dir)) {
      if (name.endsWith(".ts")) {
        files.push([`${layer}/${name}`, readFileSync(join(dir, name), "utf8")]);
      }
    }
  }

  test("no file imports fan-in, constructs Relay/WebSocket, or imports Pool outside the exceptions", () => {
    for (const [name, src] of files) {
      expect(src).not.toContain("relay/fan-in.ts");
      expect(src).not.toContain("new Relay(");
      expect(src).not.toContain("new WebSocket");
      expect(/websocketImplementation\s*\(/.test(src)).toBe(false);
      const importsPool =
        /import type \{[^}]*\bPool\b[^}]*\} from "\.\.\/relay\/pool\.ts"|import \{[^}]*\bPool\b[^}]*\} from "\.\.\/relay\/pool\.ts"/.test(
          src,
        );
      const excepted = ["client/client.ts", "client/types.ts"].includes(name);
      expect([!importsPool, excepted]).toContain(true);
    }
  });

  test("client.ts never calls this.pool.<dial method>", () => {
    const src = readFileSync(join(import.meta.dirname, "../src/client/client.ts"), "utf8");
    for (const method of [
      "ensureRelay",
      "fetch",
      "fetchEach",
      "subscribe",
      "publish",
      "publishAny",
      "count",
      "fetchRouted",
      "subscribeRouted",
    ]) {
      expect(src).not.toContain(`this.pool.${method}(`);
    }
  });

  test("configuredRelayUrls trust sites are exactly the reviewed list", () => {
    const expected: Record<string, number> = {
      "loaders/context.ts": 3,
      "loaders/outbox.ts": 1,
      "client/client.ts": 3,
      "client/sync.ts": 1,
      "signer/nip46.ts": 2,
    };
    const actual: Record<string, number> = {};
    for (const [name, src] of files) {
      // opening paren directly after the identifier: call sites only (imports and TSDoc mentions have none)
      const count = src.split("configuredRelayUrls(").length - 1;
      actual[name] = count;
    }
    const nonzero = Object.fromEntries(Object.entries(actual).filter(([, n]) => n > 0));
    expect(nonzero).toStrictEqual(expected);
  });
});

describe("behaviour: untrusted relay URLs are capped and filtered before dialing", () => {
  beforeEach(() => {
    MockWebSocket.reset();
  });
  afterEach(() => {
    MockWebSocket.reset();
  });

  const dialedUrls = () => MockWebSocket.instances.map((ws) => ws.url);
  const closeAll = () => {
    for (const ws of MockWebSocket.instances) {
      ws.close();
    }
  };

  test("a nevent with 150 attacker hints opens at most 3 hint sockets plus defaults", async () => {
    const keys = Keys.fromSecretKey(new Uint8Array(32).fill(7));
    const hints = Array.from({ length: 150 }, (_, i) => `wss://a${i}.at`);
    const id = "ab".repeat(32);
    const nevent = neventEncode({ id, relays: hints, author: keys.publicKey });
    const client = new Client({
      signer: new KeysSigner(keys),
      relays: ["wss://default.example"],
      websocketImplementation: MockWebSocketCtor,
    });
    await client.connect();
    const atStart = MockWebSocket.instances.length;

    const loadP = client.loaders.event(nevent);
    await new Promise((resolve) => setTimeout(resolve, 50));
    const dialed = dialedUrls().slice(atStart);
    const attacker = dialed.filter((u) => /\.at(\/|:)/.test(u));
    expect(attacker.length).toBeLessThanOrEqual(3);
    expect(dialed.length).toBeLessThanOrEqual(3 + 1);
    closeAll();
    await loadP.catch(() => undefined);
    await client.shutdown();
  });

  test("private/scheme-violating hints are never dialed by default; opted-in policy dials them", async () => {
    const keys = Keys.fromSecretKey(new Uint8Array(32).fill(7));
    const id = "cd".repeat(32);
    const hints = [
      "wss://127.0.0.1",
      "wss://192.168.1.1",
      "wss://[::1]",
      "wss://router.local",
      "ws://x.example",
    ];
    const nevent = neventEncode({ id, relays: hints, author: keys.publicKey });
    const client = new Client({
      signer: new KeysSigner(keys),
      relays: ["wss://default.example"],
      websocketImplementation: MockWebSocketCtor,
    });
    await client.connect();
    const atStart = MockWebSocket.instances.length;
    const loadP = client.loaders.event(nevent);
    await new Promise((resolve) => setTimeout(resolve, 50));
    const dialed = dialedUrls().slice(atStart);
    expect(dialed.some((u) => u.includes("127.0.0.1"))).toBe(false);
    expect(dialed.some((u) => u.includes("192.168"))).toBe(false);
    expect(dialed.some((u) => u.includes("[::1]"))).toBe(false);
    expect(dialed.some((u) => u.includes("router.local"))).toBe(false);
    expect(dialed.some((u) => u.startsWith("ws://"))).toBe(false);
    closeAll();
    void loadP.catch(() => undefined);
    await client.shutdown();

    // with both policies opted in, the loopback/plaintext hints are dialed
    const open = new Client({
      signer: new KeysSigner(keys),
      relays: ["wss://default.example"],
      websocketImplementation: MockWebSocketCtor,
      allowInsecure: true,
      allowPrivateHosts: true,
    });
    await open.connect();
    const atStart2 = MockWebSocket.instances.length;
    const loadP2 = open.loaders.event(nevent);
    await new Promise((resolve) => setTimeout(resolve, 50));
    const dialed2 = dialedUrls().slice(atStart2);
    expect(dialed2.some((u) => u.includes("127.0.0.1"))).toBe(true);
    closeAll();
    void loadP2.catch(() => undefined);
    await open.shutdown();
  });

  test("publish({ gossip: true }) dials at most 3 of 10 e-tag hints", async () => {
    const keys = Keys.fromSecretKey(new Uint8Array(32).fill(7));
    const client = new Client({
      signer: new KeysSigner(keys),
      relays: ["wss://default.example"],
      websocketImplementation: MockWebSocketCtor,
    });
    await client.connect();
    const note = EventBuilder.textNote("x").createdAt(1);
    for (let i = 0; i < 10; i++) {
      note.tag(["e", i.toString(16).padStart(64, "0"), `wss://hint${i}.example`]);
    }
    const publishP = client.publish(note, { gossip: true });
    await new Promise((resolve) => setTimeout(resolve, 50));
    const eventUrls = MockWebSocket.instances
      .filter((ws) => ws.sent.some((s) => (JSON.parse(s) as unknown[])[0] === "EVENT"))
      .map((ws) => ws.url);
    expect(eventUrls.filter((u) => u.includes("hint")).length).toBeLessThanOrEqual(3);
    for (const ws of MockWebSocket.instances) {
      ws.close();
    }
    await publishP.catch(() => undefined);
    await client.shutdown();
  });

  test("bunker pointer with only private relays admits nothing without opts.relays", async () => {
    const keys = Keys.fromSecretKey(new Uint8Array(32).fill(7));
    const pubkey = keys.publicKey;
    await expect(
      Nip46Signer.connect(`bunker://${pubkey}?relay=wss://10.0.0.1&relay=wss://192.168.1.1`, {
        clientSigner: new KeysSigner(keys),
        createPool: () => new Pool({ websocketImplementation: MockWebSocketCtor }),
      }),
    ).rejects.toThrow("no relays for bunker connection");
    expect(dialedUrls().some((u) => u.includes("10.0.0.1"))).toBe(false);
  });

  test("switch_relays answering only private relays throws and keeps the current relays", async () => {
    const { createFakeNip46Signer, createFakeRelayNetwork } =
      await import("../src/testing/index.ts");
    const clientKeys = Keys.fromSecretKey(new Uint8Array(32).fill(9));
    const net = createFakeRelayNetwork();
    const remote = createFakeNip46Signer({
      network: net,
      relayUrl: "wss://bunker.example",
      clientPubkey: clientKeys.publicKey,
      switchRelays: ["wss://10.0.0.1", "wss://192.168.1.1"],
    });
    const signer = await Nip46Signer.connect(
      { pubkey: remote.bunkerPubkey, relays: ["wss://bunker.example"] },
      {
        clientSigner: new KeysSigner(clientKeys),
        createPool: () => new Pool({ websocketImplementation: net.websocketImplementation }),
      },
    );
    expect(signer.bunker.relays).toStrictEqual(["wss://bunker.example/"]);
    await expect(signer.switchRelays()).rejects.toThrow(
      "switch_relays returned no admissible relay",
    );
    expect(signer.bunker.relays).toStrictEqual(["wss://bunker.example/"]);
    await signer.close();
    remote.close();
  });
});
