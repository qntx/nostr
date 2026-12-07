/**
 * Test-only globals installed before the library modules evaluate, for the raw Hermes CLI
 * (`hermes`, no RN host). Each shim mirrors what an Expo / React Native runtime provides in
 * production — the library documents these as runtime requirements and ships no fallbacks.
 *
 * Split in two phases because the hardened pass (hardened.ts prelude) reproduces the wallet
 * kernel's global surface, which has no Reflect: every read/install below goes through
 * Object.getOwnPropertyDescriptor / Object.defineProperty instead.
 */

import { Buffer as BufferPolyfill } from "node:buffer";

import { URL as WhatwgURL, URLSearchParams as WhatwgURLSearchParams } from "whatwg-url";

import { fillTestRandom, TestTextDecoder } from "./shims.ts";

const has = (name: string): boolean =>
  Object.getOwnPropertyDescriptor(globalThis, name) !== undefined;
const install = (name: string, value: unknown): void => {
  if (!has(name)) {
    Object.defineProperty(globalThis, name, { value, writable: true, configurable: true });
  }
};
const read = (name: string): unknown => Object.getOwnPropertyDescriptor(globalThis, name)?.value;

/**
 * The only global the SDK needs at module load (`src/core/util.ts` constructs `new TextDecoder()`
 * at module top level): installed before the entry points evaluate. On the hardened pass the
 * prelude has already rebound a frozen TextDecoder, so this is a no-op there.
 */
export function installLoadGlobals(): void {
  install("TextDecoder", TestTextDecoder);
}

// Mapped onto the promise job queue: identical microtask semantics.
const runOnMicrotask = (fn: () => void): void => {
  void (async (): Promise<void> => {
    await Promise.resolve();
    fn();
  })();
};

/**
 * The call-time globals the functional checks exercise. Installed after every entry point has
 * evaluated, so the hardened pass proves the SDK's module-load surface needs none of them.
 */
export function installCallGlobals(): void {
  // crypto.getRandomValues — production: react-native-quick-crypto / expo-crypto
  // polyfill.
  install("crypto", {});
  const cryptoHost = read("crypto");
  if (
    typeof cryptoHost === "object" &&
    cryptoHost !== null &&
    typeof Object.getOwnPropertyDescriptor(cryptoHost, "getRandomValues")?.value !== "function"
  ) {
    Object.defineProperty(cryptoHost, "getRandomValues", {
      value: fillTestRandom,
      writable: true,
      configurable: true,
    });
  }

  // queueMicrotask — production: React Native.
  install("queueMicrotask", runOnMicrotask);

  // URL / URLSearchParams — production: Expo ships spec-compliant globals built
  // on its whatwg-url fork; this shim uses the upstream `whatwg-url` package.
  // Pinned to 7.x: whatwg-url >= 8 ships webidl2js-built sources that parse
  // `async function*`, which Hermes V1 rejects at parse time.
  install("URL", WhatwgURL);
  install("URLSearchParams", WhatwgURLSearchParams);

  // Buffer — not a documented runtime requirement; only whatwg-url's host
  // parser touches it (`Buffer.from`/`alloc`/`toString`). Installed solely to
  // satisfy the test shim above, via the browser `buffer` package.
  install("Buffer", BufferPolyfill);
}
