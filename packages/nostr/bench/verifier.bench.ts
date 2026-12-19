import { describe, expect, test } from "vite-plus/test";

import type { Event } from "../src/core/event.ts";
import type { NostrBackend } from "../src/core/key.ts";
import { createEventVerifier, finalizeEvent, Kind, nobleBackend } from "../src/index.ts";

const SK_HEX = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";
const RELAYS = 5;
const EVENTS = 200;
const FOLLOW_TAGS = 500;
const ROUNDS = 3;

function followTag(index: number): string[] {
  return ["p", index.toString(16).padStart(64, "0")];
}

function contactEvent(index: number): Event {
  return finalizeEvent(
    {
      kind: Kind.Contacts,
      tags: Array.from({ length: FOLLOW_TAGS }, (_, tagIndex) =>
        followTag(index * FOLLOW_TAGS + tagIndex),
      ),
      content: "",
      created_at: 1_700_000_000 + index,
    },
    SK_HEX,
  );
}

function wireCopy(event: Event): Event {
  return { ...event, tags: event.tags.map((tag) => [...tag]) };
}

function countedVerifier(): { verify: (event: Event) => boolean; backendCalls: () => number } {
  let calls = 0;
  const verifySerialized: NostrBackend["verifySerialized"] = (...args) => {
    calls += 1;
    return nobleBackend.verifySerialized(...args);
  };
  return {
    verify: createEventVerifier({ ...nobleBackend, verifySerialized }),
    backendCalls: () => calls,
  };
}

function measure(
  events: ReadonlyArray<Event>,
  copiesPerEvent: number,
): { ms: number; calls: number } {
  const counted = countedVerifier();
  const t0 = performance.now();
  for (let copy = 0; copy < copiesPerEvent; copy++) {
    for (const event of events) {
      counted.verify(wireCopy(event));
    }
  }
  return { ms: performance.now() - t0, calls: counted.backendCalls() };
}

describe("verifier bench", () => {
  test(`${RELAYS} relays × ${EVENTS} contact events with ${FOLLOW_TAGS} tags`, () => {
    const events = Array.from({ length: EVENTS }, (_, index) => contactEvent(index));
    const rows: unknown[] = [];
    for (let round = 0; round < ROUNDS; round++) {
      const unique = measure(events, 1);
      const fanout = measure(events, RELAYS);
      rows.push({
        round,
        uniqueMs: Number(unique.ms.toFixed(3)),
        uniqueBackendCalls: unique.calls,
        fanoutMs: Number(fanout.ms.toFixed(3)),
        fanoutBackendCalls: fanout.calls,
        fanoutPerUnique: Number((fanout.ms / unique.ms).toFixed(3)),
      });
    }
    console.log(`[verifier bench] ${JSON.stringify({ RELAYS, EVENTS, FOLLOW_TAGS, rows })}`);
    expect(rows).toHaveLength(ROUNDS);
  }, 300_000);
});
