/// <reference types="node" />
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const SLEEP_PATTERN = /(?:tokio::time|time|std::thread|thread)::sleep\(/;
const ALLOW_PATTERN = /\/\/ real-time: \S/;

/**
 * Rust integration tests must not wait on real time: a sleep is only allowed when the same or the
 * previous line justifies it with `// real-time: <reason>`, or when the enclosing test fn is
 * `#[tokio::test(start_paused = true)]` (the sleep then runs on virtual time). Returns one message
 * per violation.
 */
export function checkTestSleeps(path: string, text: string): string[] {
  const errors: string[] = [];
  const lines = text.split("\n");
  // Whether the enclosing fn (the nearest preceding line starting a fn)
  // carries a paused-clock tokio::test attribute.
  let currentFnPaused = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (/^\s*(?:pub(?:\(crate\))?\s+)?(?:async\s+)?fn\s/.test(line)) {
      currentFnPaused = false;
      for (let j = i - 1; j >= 0; j--) {
        const attr = (lines[j] ?? "").trim();
        if (attr.startsWith("#[")) {
          if (/#\[tokio::test\([^\]]*start_paused\s*=\s*true/.test(attr)) {
            currentFnPaused = true;
          }
          continue;
        }
        if (attr === "" || attr.startsWith("//")) {
          continue;
        }
        break;
      }
    }
    if (!SLEEP_PATTERN.test(line)) {
      continue;
    }
    if (currentFnPaused) {
      continue;
    }
    if (ALLOW_PATTERN.test(line) || (i > 0 && ALLOW_PATTERN.test(lines[i - 1] ?? ""))) {
      continue;
    }
    errors.push(
      `${path}:${i + 1}: sleep in a test — use start_paused virtual time or justify with \`// real-time: <reason>\``,
    );
  }
  return errors;
}

function collectRsFiles(dir: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      collectRsFiles(path, out);
    } else if (entry.name.endsWith(".rs")) {
      out.push(path);
    }
  }
}

if (import.meta.main) {
  const files: string[] = [];
  for (const entry of readdirSync("crates", { withFileTypes: true })) {
    if (!entry.isDirectory()) {
      continue;
    }
    const testsDir = join("crates", entry.name, "tests");
    if (existsSync(testsDir)) {
      collectRsFiles(testsDir, files);
    }
  }
  const errors: string[] = [];
  for (const path of files) {
    errors.push(...checkTestSleeps(path, readFileSync(path, "utf8")));
  }
  for (const error of errors) {
    console.error(`check-test-sleeps: ${error}`);
  }
  if (errors.length > 0) {
    process.exitCode = 1;
  }
}
