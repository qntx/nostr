import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vite-plus/test";

import { isBudgetPropertyKey, isSleepOrDelayCallee, isTimerCallee } from "./lint/real-time-wait.ts";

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

describe("qntx/real-time-wait classifiers", () => {
  test("recognizes bare and globalThis timer callees", () => {
    expect(isTimerCallee({ type: "Identifier", name: "setTimeout" })).toBe(true);
    expect(isTimerCallee({ type: "Identifier", name: "setInterval" })).toBe(true);
    expect(
      isTimerCallee({
        type: "MemberExpression",
        object: { type: "Identifier", name: "globalThis" },
        property: { type: "Identifier", name: "setTimeout" },
      }),
    ).toBe(true);
    expect(
      isTimerCallee({
        type: "MemberExpression",
        object: { type: "Identifier", name: "window" },
        property: { type: "Identifier", name: "setTimeout" },
      }),
    ).toBe(false);
    expect(isTimerCallee({ type: "Identifier", name: "setTimeoutAsync" })).toBe(false);
  });

  test("recognizes sleep and delay callees", () => {
    expect(isSleepOrDelayCallee({ type: "Identifier", name: "sleep" })).toBe(true);
    expect(isSleepOrDelayCallee({ type: "Identifier", name: "delay" })).toBe(true);
    expect(isSleepOrDelayCallee({ type: "Identifier", name: "sleepy" })).toBe(false);
    expect(
      isSleepOrDelayCallee({
        type: "MemberExpression",
        object: { type: "Identifier", name: "x" },
        property: { type: "Identifier", name: "sleep" },
      }),
    ).toBe(false);
  });

  test("recognizes budget property keys", () => {
    expect(isBudgetPropertyKey({ type: "Identifier", name: "timeoutMs" })).toBe(true);
    expect(isBudgetPropertyKey({ type: "Identifier", name: "latencyMs" })).toBe(true);
    expect(isBudgetPropertyKey({ type: "Identifier", name: "replyDelayMs" })).toBe(true);
    expect(isBudgetPropertyKey({ type: "Literal", value: "authReplyDelayMs" })).toBe(true);
    expect(isBudgetPropertyKey({ type: "Identifier", name: "eoseTimeoutMs" })).toBe(false);
    expect(isBudgetPropertyKey({ type: "Identifier", name: "timeout" })).toBe(false);
  });
});

describe("qntx/real-time-wait oxlint integration", () => {
  test("reports unscoped waits and honors fake timers, hooks, and allow comments", () => {
    const fixture = join(tmpdir(), `real-time-wait-fixture-${process.pid}`);
    try {
      mkdirSync(join(fixture, "packages/nostr/tests"), { recursive: true });
      writeFileSync(
        join(fixture, "package.json"),
        JSON.stringify({ name: "real-time-wait-fixture", private: true, version: "0.0.0" }),
      );
      writeFileSync(
        join(fixture, "vite.config.mjs"),
        [
          `import { defineConfig } from ${JSON.stringify(join(root, "node_modules/vite-plus/dist/define-config.js"))};`,
          "export default defineConfig({",
          "  lint: {",
          `    jsPlugins: [${JSON.stringify(join(root, "scripts/lint/real-time-wait.ts"))}],`,
          "    overrides: [{",
          '      files: ["packages/*/tests/**"],',
          '      rules: { "qntx/real-time-wait": "error" },',
          "    }],",
          "  },",
          "});",
        ].join("\n"),
      );
      writeFileSync(
        join(fixture, "packages/nostr/tests/probe.test.ts"),
        [
          'import { vi } from "vite-plus/test";',
          "function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }",
          "async function bad() {",
          "  setTimeout(() => undefined, 50);",
          "  globalThis.setInterval(() => undefined, 10);",
          "  await sleep(100);",
          "  await delay(5);",
          "  const o = { timeoutMs: 200, latencyMs: 30, replyDelayMs: 3 };",
          "  setTimeout(() => undefined, 0);",
          "  return o;",
          "}",
          "async function faked() {",
          "  vi.useFakeTimers();",
          "  setTimeout(() => undefined, 50);",
          "  await sleep(100);",
          "  vi.useRealTimers();",
          "}",
          'describe("fake suite", () => {',
          "  beforeEach(() => {",
          "    vi.useFakeTimers();",
          "  });",
          '  test("hook scoped", () => {',
          "    setTimeout(() => undefined, 50);",
          "  });",
          "});",
          "async function annotated() {",
          "  // real-time: loopback socket delivery is real I/O",
          "  await sleep(100);",
          "}",
          "export { bad, faked, annotated, sleep };",
          "",
        ].join("\n"),
      );
      const output = lintOutput(root, fixture, "packages/nostr/tests/probe.test.ts");
      const diagnostics = output
        .split("\n")
        .filter((line) => line.includes("qntx(real-time-wait)"));
      // 7 reports: setTimeout 50, setInterval 10, sleep 100, delay 5 and the
      // three budget keys — all inside `bad`; the zero delay, the fake-timer
      // scope, and the allow comment produce none.
      expect(diagnostics).toHaveLength(7);
      expect(output).toContain("real-time wait in a test");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});
