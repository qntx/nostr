import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import { isJsonDestructuring, isJsonParseMember, jsonParseRuleApplies } from "./lint/json-parse.ts";

const root = join(import.meta.dirname, "..");

function lintOutput(rootDir: string, fixture: string, file: string): string {
  try {
    return execFileSync(join(rootDir, "node_modules/.bin/vp"), ["lint", file], {
      cwd: fixture,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    const stdout =
      typeof error === "object" && error !== null && "stdout" in error ? String(error.stdout) : "";
    const stderr =
      typeof error === "object" && error !== null && "stderr" in error ? String(error.stderr) : "";
    return `${stdout}\n${stderr}`;
  }
}

describe("qntx/json-parse AST classifiers", () => {
  test("recognizes direct, globalThis, and computed JSON.parse members", () => {
    const json = { type: "Identifier", name: "JSON" };
    expect(
      isJsonParseMember({
        type: "MemberExpression",
        object: json,
        property: { type: "Identifier", name: "parse" },
      }),
    ).toBe(true);
    expect(
      isJsonParseMember({
        type: "MemberExpression",
        object: {
          type: "MemberExpression",
          object: { type: "Identifier", name: "globalThis" },
          property: { type: "Identifier", name: "JSON" },
        },
        property: { type: "Literal", value: "parse" },
        computed: true,
      }),
    ).toBe(true);
    expect(
      isJsonParseMember({
        type: "MemberExpression",
        object: { type: "Identifier", name: "other" },
        property: { type: "Identifier", name: "parse" },
      }),
    ).toBe(false);
  });

  test("recognizes destructuring JSON.parse", () => {
    expect(
      isJsonDestructuring({
        type: "VariableDeclarator",
        id: {
          type: "ObjectPattern",
          properties: [{ type: "Property", key: { type: "Identifier", name: "parse" } }],
        },
        init: { type: "Identifier", name: "JSON" },
      }),
    ).toBe(true);
    expect(
      isJsonDestructuring({
        type: "VariableDeclarator",
        id: { type: "ObjectPattern", properties: [] },
        init: { type: "Identifier", name: "JSON" },
      }),
    ).toBe(false);
  });

  test("applies under every package src except core/json.ts", () => {
    expect(jsonParseRuleApplies("/repo/packages/nostr/src/nips/x.ts")).toBe(true);
    expect(jsonParseRuleApplies("/repo/packages/nostr-wasm/src/x.ts")).toBe(true);
    expect(jsonParseRuleApplies("/repo/packages/nostr/src/core/json.ts")).toBe(false);
    expect(jsonParseRuleApplies("/repo/scripts/x.ts")).toBe(false);
  });
});

describe("qntx/json-parse oxlint integration", () => {
  test("reports direct, globalThis, computed, alias, and destructured parse", () => {
    const fixture = join(tmpdir(), `json-parse-fixture-${process.pid}`);
    try {
      mkdirSync(join(fixture, "packages/nostr/src/core"), { recursive: true });
      writeFileSync(
        join(fixture, "package.json"),
        JSON.stringify({ name: "json-parse-fixture", private: true, version: "0.0.0" }),
      );
      writeFileSync(
        join(fixture, "vite.config.mjs"),
        [
          `import { defineConfig } from ${JSON.stringify(join(root, "node_modules/vite-plus/dist/define-config.js"))};`,
          "export default defineConfig({",
          "  lint: {",
          `    jsPlugins: [${JSON.stringify(join(root, "scripts/lint/json-parse.ts"))}],`,
          "    overrides: [{",
          '      files: ["packages/*/src/**"],',
          '      rules: { "qntx/json-parse": "error" },',
          "    }],",
          "  },",
          "});",
        ].join("\n"),
      );
      writeFileSync(
        join(fixture, "packages/nostr/src/core/probe.ts"),
        [
          'const a = JSON.parse("{}");',
          'const b = globalThis.JSON.parse("{}");',
          'const c = JSON["parse"]("{}");',
          "const alias = JSON.parse;",
          "const { parse } = JSON;",
          "export const probe = [a, b, c, alias, parse];",
          "",
        ].join("\n"),
      );
      const output = lintOutput(root, fixture, "packages/nostr/src/core/probe.ts");
      const diagnostics = output.split("\n").filter((line) => line.includes("qntx(json-parse)"));
      expect(diagnostics).toHaveLength(5);
      expect(output).toContain("use parseJson from core/json.ts");

      writeFileSync(
        join(fixture, "packages/nostr/src/core/json.ts"),
        'export const ok = JSON.parse("{}");\n',
      );
      const allowed = lintOutput(root, fixture, "packages/nostr/src/core/json.ts");
      expect(allowed).not.toContain("qntx(json-parse)");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});
