import { readFileSync, readdirSync } from "node:fs";

import { describe, expect, test } from "vite-plus/test";

const migration = readFileSync("MIGRATION.md", "utf8");
const changelog = readFileSync("CHANGELOG.md", "utf8");

function anchorFor(heading: string): string {
  return heading
    .toLowerCase()
    .replaceAll(/[^a-z0-9 -]/g, "")
    .replaceAll(" ", "-");
}

function afterBlocks(language: "ts" | "rust"): string[] {
  const names = language === "ts" ? "(?:ts|typescript)" : "rust";
  const pattern = new RegExp(`^\\\`\\\`\\\`${names} after\\n([\\s\\S]*?)^\\\`\\\`\\\`$`, "gm");
  return [...migration.matchAll(pattern)].flatMap((match) => {
    const [, block] = match;
    return block === undefined ? [] : [block.trimEnd()];
  });
}

function withoutHiddenRustLines(source: string): string {
  return source
    .split("\n")
    .filter((line) => !line.startsWith("#"))
    .join("\n");
}

const target = /^# Migration from \S+ to (\S+)$/m.exec(migration)?.[1] ?? "";

/** The CHANGELOG section of the release MIGRATION.md targets: `[Unreleased]` until it is cut. */
function releaseSection(): string {
  const name = changelog.includes(`\n## [${target}] `) ? target : "Unreleased";
  const heading = `## [${name}]`;
  const start = changelog.indexOf(heading);
  if (start === -1) {
    return "";
  }
  const body = changelog.indexOf("\n", start) + 1;
  const end = changelog.indexOf("\n## [", body);
  return changelog.slice(body, end === -1 ? undefined : end);
}

function correspondenceFailures(): string[] {
  const section = releaseSection();
  if (section.trim().length === 0) {
    return [`CHANGELOG section for ${target} is missing`];
  }
  const links = [...section.matchAll(/MIGRATION\.md#([a-z0-9-]+)/g)].flatMap((match) => {
    const [, link] = match;
    return link === undefined ? [] : [link];
  });
  const headings = [...migration.matchAll(/^## (.+)$/gm)].flatMap((match) => {
    const [, heading] = match;
    return heading === undefined ? [] : [heading];
  });
  const anchors = new Map(headings.map((heading) => [anchorFor(heading), heading]));
  const failures = links
    .filter((link) => !anchors.has(link))
    .map((link) => `CHANGELOG link has no MIGRATION.md anchor: ${link}`);
  for (const heading of headings) {
    if (heading === "Contents" || heading === "Behaviour changes without a type error") {
      continue;
    }
    const anchor = anchorFor(heading);
    const count = links.filter((link) => link === anchor).length;
    if (count !== 1) {
      failures.push(`${heading} is linked ${count} times`);
    }
  }
  return failures;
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

  test("CHANGELOG breaking links and migration sections correspond", () => {
    expect(target).not.toBe("");
    expect(releaseSection().trim().length).toBeGreaterThan(0);
    expect(correspondenceFailures()).toStrictEqual([]);
  });
});
