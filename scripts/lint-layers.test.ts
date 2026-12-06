import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import { classifySpecifier } from "./lint/layers-classify.ts";

const root = join(import.meta.dirname, "..");

const LAYERS = {
  core: [],
  nips: ["core"],
  storage: ["core"],
  signer: ["core", "nips"],
  gossip: ["core", "nips"],
  relay: ["core", "nips", "signer"],
  store: ["core", "storage"],
  loaders: ["core", "nips", "relay", "storage", "store", "gossip"],
  client: ["core", "nips", "signer", "gossip", "storage", "relay", "store", "loaders"],
  testing: ["core", "nips", "relay", "storage"],
};

const nipsFile = "/repo/packages/nostr/src/nips/nip01.ts";

// vp lint exits non-zero when it reports errors; capture stdout+stderr either
// way. Passed as relative args so the fixture config governs the run.
function lintOutput(root: string, fixture: string): string {
  try {
    return execFileSync(
      join(root, "node_modules/.bin/vp"),
      ["lint", "packages/nostr/src/nips/probe.ts"],
      { cwd: fixture, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (error) {
    const stdout =
      typeof error === "object" && error !== null && "stdout" in error ? String(error.stdout) : "";
    const stderr =
      typeof error === "object" && error !== null && "stderr" in error ? String(error.stderr) : "";
    return `${stdout}\n${stderr}`;
  }
}

describe("qntx/layers classifier", () => {
  test("flags a direct cross-layer import", () => {
    expect(classifySpecifier(nipsFile, "../relay/relay.ts", LAYERS)).toStrictEqual({
      importer: "nips",
      target: "relay",
    });
  });

  test("flags the bypass shapes the glob patterns missed", () => {
    for (const specifier of ["../core/../relay/x.ts", "./../relay/x.ts"]) {
      const violation = classifySpecifier(nipsFile, specifier, LAYERS);
      expect(violation?.target).toBe("relay");
    }
  });

  test("accepts same-layer and allowed-layer imports", () => {
    expect(classifySpecifier(nipsFile, "./b.ts", LAYERS)).toBeUndefined();
    expect(classifySpecifier(nipsFile, "../core/x.ts", LAYERS)).toBeUndefined();
    expect(classifySpecifier(nipsFile, "../core", LAYERS)).toBeUndefined();
    expect(
      classifySpecifier("/repo/packages/nostr/src/relay/a.ts", "../signer/x.ts", LAYERS),
    ).toBeUndefined();
  });

  test("flags the package root from a layer file", () => {
    for (const specifier of ["../index.ts", "../index", "..", "../"]) {
      expect(classifySpecifier(nipsFile, specifier, LAYERS)?.target).toBe("root");
    }
  });

  test("flags resolution outside packages/nostr/src", () => {
    expect(classifySpecifier(nipsFile, "../../../somewhere/x.ts", LAYERS)?.target).toBe("outside");
  });

  test("flags the package self-import anywhere under src", () => {
    for (const specifier of ["@qntx/nostr", "@qntx/nostr/relay", "@qntx/nostr/core"]) {
      expect(classifySpecifier(nipsFile, specifier, LAYERS)?.target).toBe("self");
    }
    expect(
      classifySpecifier("/repo/packages/nostr/src/index.ts", "@qntx/nostr/relay", LAYERS)?.target,
    ).toBe("self");
  });

  test("ignores other packages and bare specifiers", () => {
    expect(classifySpecifier(nipsFile, "@qntx/nostr-wasm", LAYERS)).toBeUndefined();
    expect(classifySpecifier(nipsFile, "@qntx/nostr-native/x", LAYERS)).toBeUndefined();
    expect(classifySpecifier(nipsFile, "@noble/hashes/sha2.js", LAYERS)).toBeUndefined();
    expect(classifySpecifier(nipsFile, "node:fs", LAYERS)).toBeUndefined();
  });

  test("does not apply outside packages/nostr/src", () => {
    expect(
      classifySpecifier("/repo/packages/nostr-wasm/src/a.ts", "../relay/x.ts", LAYERS),
    ).toBeUndefined();
    expect(
      classifySpecifier("/repo/scripts/a.ts", "../packages/nostr/src/relay/x.ts", LAYERS),
    ).toBeUndefined();
  });

  test("package root files aggregate the layers", () => {
    expect(
      classifySpecifier("/repo/packages/nostr/src/index.ts", "./relay/relay.ts", LAYERS),
    ).toBeUndefined();
  });
});

describe("qntx/layers oxlint integration", () => {
  test("reports the bypass shapes and not the control", () => {
    const fixture = join(tmpdir(), `layers-fixture-${process.pid}`);
    try {
      mkdirSync(join(fixture, "packages/nostr/src/nips"), { recursive: true });
      writeFileSync(
        join(fixture, "package.json"),
        JSON.stringify({ name: "layers-fixture", private: true, version: "0.0.0" }),
      );
      writeFileSync(
        join(fixture, "vite.config.mjs"),
        [
          `import { defineConfig } from ${JSON.stringify(join(root, "node_modules/vite-plus/dist/define-config.js"))};`,
          "export default defineConfig({",
          "  lint: {",
          `    jsPlugins: [${JSON.stringify(join(root, "scripts/lint/layers.ts"))}],`,
          "    overrides: [{",
          '      files: ["packages/nostr/src/**"],',
          "      rules: {",
          `        "qntx/layers": ["error", { layers: ${JSON.stringify(LAYERS)} }],`,
          "      },",
          "    }],",
          "  },",
          "});",
        ].join("\n"),
      );
      writeFileSync(
        join(fixture, "packages/nostr/src/nips/probe.ts"),
        [
          'import { a } from "../core/../relay/relay.ts";',
          'import { b } from "@qntx/nostr/relay";',
          'import { c } from "../core/x.ts";',
          'export * from "../core/../relay/relay.ts";',
          'const d = import("../core/../relay/relay.ts");',
          "export const probe = a + b + c + d;",
          "",
        ].join("\n"),
      );
      const output = lintOutput(root, fixture);
      const diagnostics = output.split("\n").filter((line) => line.includes("qntx(layers)"));
      // static import bypass, self-import, export-star bypass, dynamic import
      // bypass — the control ../core/x.ts is absent.
      expect(diagnostics).toHaveLength(4);
      expect(output).toContain("nips may only import core (AGENTS.md layering)");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});
