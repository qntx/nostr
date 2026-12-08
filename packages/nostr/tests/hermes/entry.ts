/**
 * Bundle entry for the Hermes smoke test. Runs in two passes (scripts/hermes-smoke.ts): the default
 * Hermes CLI runtime, and the hardened runtime reproduced by the hardened.ts prelude (the wallet
 * kernel's global surface — no Reflect/Proxy, hidden crypto/TextDecoder/timers).
 *
 * Ordering is the point: `installLoadGlobals()` provides the one global the SDK needs at module
 * load (`src/core/util.ts` constructs `new TextDecoder()` at module top level), then every entry
 * point evaluates, then the call-time shims arrive, then the functional checks run. The dynamic
 * imports enforce that order — oxfmt's import sorting would otherwise hoist static `src` imports
 * ahead of the shim installation. Failures print `HERMES_SMOKE_FAIL:` and the runner decides from
 * the markers (`quit` is absent in the hardened runtime).
 */
import { installCallGlobals, installLoadGlobals } from "./globals.ts";

declare function print(msg: string): void;

async function bootstrap(): Promise<void> {
  installLoadGlobals();
  const { entryPoints } = await import("./entries.ts");
  for (const [key, ns] of Object.entries(entryPoints)) {
    // Also the anti-tree-shake use: package.json sets `sideEffects: false`, so an
    // unread namespace import would vanish from the bundle entirely.
    if (Object.keys(ns).length === 0) {
      throw new Error(`smoke: entry point ${key} exports nothing`);
    }
  }
  installCallGlobals();
  const { main } = await import("./smoke.ts");
  await main();
}

// oxlint-disable-next-line unicorn/prefer-top-level-await -- top-level await cannot appear in the iife classic-script bundle Hermes runs
void (async (): Promise<void> => {
  try {
    await bootstrap();
    print("HERMES_SMOKE_OK");
  } catch (error) {
    print(
      `HERMES_SMOKE_FAIL: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`,
    );
  }
})();
