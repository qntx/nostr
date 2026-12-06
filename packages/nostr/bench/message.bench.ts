import { describe, expect, test } from "vite-plus/test";

import { validateSignedEvent } from "../src/core/event.ts";
import { parseRelayMessage } from "../src/core/message.ts";

const HEX = "ab".repeat(32);
const SIG = "cd".repeat(64);

function eventFrame(contentLen: number): string {
  // ~half the content is escaped/non-ASCII text like real notes.
  const unit = 'gm\nline "q" 你好世界 😀 abcdefgh';
  const content = unit.repeat(Math.ceil(contentLen / unit.length)).slice(0, contentLen);
  const json =
    `{"id":"${HEX}","pubkey":"${HEX}","created_at":1700000000,"kind":1,` +
    `"tags":[["t","hello"]],"content":${JSON.stringify(content)},"sig":"${SIG}"}`;
  return `["EVENT","s",${json}]`;
}

const event50 = eventFrame(50);
const event500 = eventFrame(500);
const event4k = eventFrame(4096);
const okFrame = `["OK","${HEX}",true,""]`;
export const frames: Record<string, string> = {
  event50,
  event500,
  event4k,
  ok: okFrame,
  eose: '["EOSE","s"]',
  notice: '["NOTICE","rate limited"]',
  closed: '["CLOSED","s","auth-required: x"]',
  count: '["COUNT","s",{"count":42}]',
};

// 90% EVENT across the three sizes, 10% control frames — relay streams are
// EVENT-dominated.
export const mix: string[] = [
  event50,
  event500,
  event4k,
  event50,
  event500,
  event4k,
  event50,
  event500,
  event4k,
  okFrame,
];

// End-to-end relay ingest: parse the frame, then validate the event the way
// the verifier does before crypto. On base the parse populated the validation
// cache; the fixed frame path must keep it a cache hit.
export function runIngest(corpus: string[], iterations: number): number {
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    for (const raw of corpus) {
      const msg = parseRelayMessage(raw);
      if (msg[0] === "EVENT") {
        validateSignedEvent(msg[2]);
      }
    }
  }
  return performance.now() - t0;
}

export function run(corpus: string[], iterations: number): number {
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    for (const raw of corpus) {
      parseRelayMessage(raw);
    }
  }
  return performance.now() - t0;
}

describe("message bench", () => {
  test("per frame type + weighted mix", () => {
    for (const [name, raw] of Object.entries(frames)) {
      const iterations = Math.max(200, Math.ceil(200_000 / raw.length / 4));
      const ms = run([raw], iterations);
      console.log(`[message bench] ${name}: ${ms.toFixed(1)}ms for ${iterations} frames`);
    }
    const ms = run(mix, 5000);
    console.log(`[message bench] mix: ${ms.toFixed(1)}ms for ${5000 * mix.length} frames`);
    expect(Number.isFinite(ms)).toBe(true);
  }, 300_000);
});
