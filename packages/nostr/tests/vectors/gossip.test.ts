import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import type { Event } from "../../src/core/event.ts";
import { canonicalizeFilter } from "../../src/core/filter.ts";
import type { Filter } from "../../src/core/filter.ts";
import { Gossip } from "../../src/gossip/gossip.ts";

const doc = JSON.parse(
  readFileSync(join(import.meta.dirname, "../../../../vectors/gossip/route-cap.json"), "utf8"),
) as {
  capability: string;
  routeSets: Record<string, Array<{ pubkey: string; write: string[]; read: string[] }>>;
  cases: Array<{
    name: string;
    routes: string;
    filters: Filter[];
    perRelay: Record<string, Filter[]>;
    remainder: Filter[];
    skipped: string[];
  }>;
};

function relayListEvent(route: { pubkey: string; write: string[]; read: string[] }): Event {
  const markers = new Map<string, { write: boolean; read: boolean }>();
  for (const url of route.write) {
    markers.set(url, { write: true, read: false });
  }
  for (const url of route.read) {
    const entry = markers.get(url) ?? { write: false, read: false };
    entry.read = true;
    markers.set(url, entry);
  }
  const tags = [...markers].map(([url, marker]) => {
    if (marker.write && marker.read) {
      return ["r", url];
    }
    return ["r", url, marker.write ? "write" : "read"];
  });
  return {
    id: "00".repeat(32),
    pubkey: route.pubkey,
    created_at: 1_700_000_000,
    kind: 10002,
    tags,
    content: "",
    sig: "00".repeat(64),
  };
}

function routeSet(name: string) {
  const routes = doc.routeSets[name];
  if (routes === undefined) {
    throw new Error(`missing route set ${name}`);
  }
  return routes;
}

describe("gossip.route-cap vectors", () => {
  test("capability id", () => {
    expect(doc.capability).toBe("gossip.route-cap");
  });

  test.each(doc.cases)("$name", (c) => {
    const gossip = new Gossip();
    for (const route of routeSet(c.routes)) {
      expect(gossip.ingest(relayListEvent(route))).toBe(true);
    }
    const routed = gossip.route(c.filters.map(canonicalizeFilter));
    expect(Object.fromEntries(routed.perRelay)).toStrictEqual(c.perRelay);
    expect(routed.remainder).toStrictEqual(c.remainder);
    expect(routed.skipped).toStrictEqual(c.skipped);
  });
});
