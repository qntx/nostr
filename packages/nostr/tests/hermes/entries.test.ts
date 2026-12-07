import { describe, expect, test } from "vite-plus/test";

import pkg from "../../package.json" with { type: "json" };
import config from "../../vite.config.ts";
import { entryPoints } from "./entries.ts";

const EXCLUDED = new Set(["./testing", "./package.json"]);

const packEntry = (config.pack as { entry?: Record<string, string> } | undefined)?.entry ?? {};

const entryName = (key: string): string => (key === "." ? "index" : key.slice(2));

// Lazy glob: the matching module records are the same ones entries.ts links statically,
// so identity (`toBe`) is the proof the export table and the pack entries agree.
// vite/types are not in this program; the glob call is vite-node's own feature.
const srcModules = (
  import.meta as ImportMeta & {
    glob: (pattern: string) => Record<string, () => Promise<unknown>>;
  }
).glob("../../src/**/*.ts");

describe("entryPoints", () => {
  test("keys equal the package exports minus ./testing and ./package.json", () => {
    const want = Object.keys(pkg.exports).filter((k) => !EXCLUDED.has(k));
    expect(Object.keys(entryPoints)).toStrictEqual(want);
  });

  test("each namespace is the module pack builds for that export", async () => {
    await Promise.all(
      Object.keys(entryPoints).map(async (key) => {
        const src = packEntry[entryName(key)];
        expect(src).toBeDefined();
        const load = srcModules[`../../${src}`];
        expect(load).toBeDefined();
        const ns = await load?.();
        expect(entryPoints[key as keyof typeof entryPoints]).toBe(ns);
      }),
    );
  });
});
