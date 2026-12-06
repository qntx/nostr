import { expect } from "vite-plus/test";

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/** Assert that neither an error nor anything nested below it echoes attacker-controlled text. */
export function expectNoSecretLeak(error: unknown, secrets: ReadonlyArray<string>): void {
  expect(error).toBeInstanceOf(Error);
  const seen = new Set<unknown>();
  const walk = (value: unknown): void => {
    if (!isObject(value) || seen.has(value)) {
      return;
    }
    seen.add(value);
    if (value instanceof Error) {
      for (const secret of secrets) {
        expect(value.message).not.toContain(secret);
        expect(String(value)).not.toContain(secret);
      }
      walk(value.cause);
    }
    if (value instanceof AggregateError) {
      for (const inner of value.errors) {
        walk(inner);
      }
    }
  };
  walk(error);
}
