import { readFileSync, readdirSync } from "node:fs";

import { describe, expect, test } from "vite-plus/test";

const migration = readFileSync("MIGRATION.md", "utf8");

function afterBlocks(language: "ts" | "rust"): string[] {
  const names = language === "ts" ? "(?:ts|typescript)" : "rust";
  const pattern = new RegExp(`^\\\`\\\`\\\`${names} after\\n([\\s\\S]*?)^\\\`\\\`\\\`$`, "gm");
  return [...migration.matchAll(pattern)].map((match) => (match[1] ?? "").trimEnd());
}

function withoutHiddenRustLines(source: string): string {
  return source
    .split("\n")
    .filter((line) => !line.startsWith("#"))
    .join("\n");
}

describe("migration snippets", () => {
  test("every TypeScript After block is type-checked verbatim", () => {
    const blocks = afterBlocks("ts");
    expect(blocks.length).toBeGreaterThan(0);
    const homes = readdirSync("tests/migration")
      .filter((name) => name.endsWith(".ts"))
      .map((name) => readFileSync(`tests/migration/${name}`, "utf8"));
    for (const block of blocks) {
      expect(homes.some((home) => home.includes(block))).toBe(true);
    }
  });

  test("every Rust After block is doctested verbatim in a crate README", () => {
    const blocks = afterBlocks("rust");
    expect(blocks.length).toBeGreaterThan(0);
    const homes = ["nk-core", "nk-store", "nk"].map((crate) =>
      withoutHiddenRustLines(readFileSync(`crates/${crate}/README.md`, "utf8")),
    );
    for (const block of blocks) {
      expect(homes.some((home) => home.includes(block))).toBe(true);
    }
  });
});
