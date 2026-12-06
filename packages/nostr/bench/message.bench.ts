import { describe, expect, test } from "vite-plus/test";

import { parseRelayMessage } from "../src/core/message.ts";

const N = 20_000;
const HEX = "ab".repeat(32);
const SIG = "cd".repeat(64);
const eventJson =
  `{"id":"${HEX}","pubkey":"${HEX}","created_at":1700000000,"kind":1,` +
  `"tags":[["t","hello"]],"content":"gm\\nline \\"quoted\\" 你好世界 😀 text","sig":"${SIG}"}`;

// Ordinary corpus: typical signed EVENT with escapes and non-ASCII, OK,
// EOSE, NOTICE, CLOSED, COUNT — no surrogate-escape introducer anywhere.
const ordinary = [
  `["EVENT","s",${eventJson}]`,
  `["OK","${HEX}",true,""]`,
  '["EOSE","s"]',
  '["NOTICE","rate limited"]',
  '["CLOSED","s","auth-required: we only allow authd"]',
  '["COUNT","s",{"count":42}]',
];

// Slow-path corpus: escaped pairs force the deep scan of the parsed value.
const escapedPairs = [
  String.raw`["NOTICE","\ud83d\ude00 pair"]`,
  `["EVENT","s",${eventJson.replace('" gm', String.raw`"x":"\ud83d\ude00","sig":`).replace('"sig":', '"sig":')}]`,
];

function run(corpus: string[], iterations: number): number {
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    for (const raw of corpus) {
      parseRelayMessage(raw);
    }
  }
  return performance.now() - t0;
}

describe("message bench", () => {
  test(`${N} ordinary frames parse`, () => {
    const ms = run(ordinary, N);
    console.log(`[message bench] ordinary: ${ms.toFixed(1)}ms for ${N * ordinary.length} frames`);
    expect(Number.isFinite(ms)).toBe(true);
  }, 120_000);

  test(`${N} escaped-pair frames parse (slow path)`, () => {
    const ms = run(escapedPairs, N);
    console.log(
      `[message bench] escaped pairs: ${ms.toFixed(1)}ms for ${N * escapedPairs.length} frames`,
    );
    expect(Number.isFinite(ms)).toBe(true);
  }, 120_000);
});
