import { vi } from "vite-plus/test";

// Captured at import, before any test installs fake timers.
const realSetImmediate = globalThis.setImmediate;

/** One real macrotask turn; fake timers do not affect it. */
export async function turn(): Promise<void> {
  await new Promise<void>((resolve) => {
    realSetImmediate(resolve);
  });
}

/**
 * Resolve once `check` holds. There is no wall-clock deadline. Under fake timers a miss flushes
 * pending microtasks, then advances virtual time 1 ms (failing after `maxVirtualMs`, default
 * 60_000). With real timers it re-checks every macrotask turn; a condition that never holds fails
 * by the test timeout.
 */
export async function waitUntil(
  check: () => boolean | Promise<boolean>,
  opts?: { maxVirtualMs?: number },
): Promise<void> {
  const maxVirtualMs = opts?.maxVirtualMs ?? 60_000;
  if (vi.isFakeTimers()) {
    let advanced = 0;
    for (;;) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- condition polling is inherently sequential
      if (await check()) {
        return;
      }
      // oxlint-disable-next-line eslint/no-await-in-loop -- condition polling is inherently sequential
      await vi.advanceTimersByTimeAsync(0);
      // oxlint-disable-next-line eslint/no-await-in-loop -- condition polling is inherently sequential
      if (await check()) {
        return;
      }
      if (advanced >= maxVirtualMs) {
        throw new Error("condition never held within the virtual time budget");
      }
      // oxlint-disable-next-line eslint/no-await-in-loop -- virtual time advances one step per miss
      await vi.advanceTimersByTimeAsync(1);
      advanced += 1;
    }
  }
  for (;;) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- condition polling is inherently sequential
    if (await check()) {
      return;
    }
    // oxlint-disable-next-line eslint/no-await-in-loop -- one real macrotask per miss
    await turn();
  }
}
