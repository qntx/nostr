/**
 * Optional live-relay smoke tests. Enable with: NOSTR_LIVE_RELAY=wss://… bun test
 * tests/live-relay.test.ts
 *
 * Skipped by default so CI stays deterministic without network. Uses describe.skip (not
 * describe.runIf) for bun:test + vite-plus compatibility.
 */
import { describe, expect, test } from "vite-plus/test";

import { EventBuilder, Keys, KeysSigner, Client } from "../src/index.ts";
import type { WebSocketConstructor } from "../src/relay/websocket.ts";
import { stubGlobalWebSocket } from "./helpers/mock-ws.ts";

const LIVE = process.env["NOSTR_LIVE_RELAY"]?.trim();
const describeLive = LIVE ? describe : describe.skip;

async function ensureNodeWebSocket(): Promise<void> {
  if (globalThis.WebSocket !== undefined) {
    return;
  }
  try {
    // Optional peer; avoid static resolve of `ws` types in typecheck.
    const mod = (await import(/* @vite-ignore */ "ws")) as {
      default: WebSocketConstructor;
    };
    stubGlobalWebSocket(mod.default);
  } catch {
    throw new Error("NOSTR_LIVE_RELAY set but no global WebSocket and `ws` is not installed");
  }
}

describeLive("live relay", () => {
  test("connect publish fetch against NOSTR_LIVE_RELAY", async () => {
    await ensureNodeWebSocket();
    const url = LIVE!;
    const keys = Keys.generate();
    const client = new Client({
      signer: new KeysSigner(keys),
      relays: [url],
      enableReconnect: false,
    });

    await client.connect();
    const stamp = `qntx-live-${Date.now()}`;
    const results = await client.publish(EventBuilder.textNote(stamp));
    expect(results.some((r) => r.status === "ok")).toBe(true);

    const found = await client.fetchEvents(
      { kinds: [1], authors: [keys.publicKey], limit: 5 },
      // real-time: NOSTR_LIVE_RELAY is a real network relay — hang-guard budget
      { timeoutMs: 8000 },
    );
    expect(found.some((e) => e.content === stamp)).toBe(true);

    await client.shutdown();
  }, 20_000);
});
