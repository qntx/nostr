import { describe, expect, test } from "vite-plus/test";

import { parseNostrURI } from "../src/nips/nip21.ts";

// F2 regression: parse errors never echo input.
function expectNoLeak(error: unknown, secrets: string[]): void {
  const err = error as Error & { cause?: unknown };
  const serialized = JSON.stringify(error, Object.getOwnPropertyNames(error));
  for (const secret of secrets) {
    expect(err.message).not.toContain(secret);
    expect(String(error)).not.toContain(secret);
    expect(String(err.cause)).not.toContain(secret);
    expect(serialized).not.toContain(secret);
  }
}

describe("nip21 errors never echo input", () => {
  test("bad nostr URI with marker", () => {
    const input = "nostr:npub1SECRETMARKER123zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    let error: unknown;
    try {
      parseNostrURI(input);
    } catch (error_) {
      error = error_;
    }
    expect(error).toBeInstanceOf(Error);
    expectNoLeak(error, ["SECRETMARKER123", input.slice(6)]);
  });
});
