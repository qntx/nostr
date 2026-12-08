/**
 * Hardened-runtime prelude for the second Hermes smoke pass: bundled as its own iife and
 * concatenated ahead of the smoke bundle (scripts/hermes-smoke.ts), it reproduces the wallet
 * kernel's JS-observable global surface on the Hermes CLI. Each step names the wallet source it
 * mirrors. No Reflect/Proxy — the runtime configuration (`hardenedHermesRuntimeConfig` + the
 * kernel's runtimeConfigFor, mirrored by the CLI flags in scripts/hermes-smoke.ts) does not provide
 * them.
 */

import { fillTestRandom, TestTextDecoder } from "./shims.ts";

declare function print(msg: string): void;
declare const HermesInternal: {
  enablePromiseRejectionTracker?: (options: {
    allRejections: boolean;
    onHandled: (id: number) => void;
    onUnhandled: (id: number, reason: unknown) => void;
  }) => void;
};

// Mirrors cpp/runtime/KernelGlobals.cpp kKernelPrelude's defineHidden.
const defineHidden = (name: string, value: unknown): void => {
  Object.defineProperty(globalThis, name, {
    value,
    writable: false,
    configurable: false,
    enumerable: false,
  });
};

// The bare JSI runtime the kernel embeds has none of the Hermes CLI's host
// globals (measured against cpp/runtime/KernelRuntime.cpp): delete the CLI's
// so the smoke runs on the kernel's surface. `print` exists in both — kept.
const CLI_ONLY_GLOBALS = [
  "$262",
  "alert",
  "console",
  "createHeapSnapshot",
  "loadSegment",
  "quit",
  "setImmediate",
];
// oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the CLI host globals are not in the globalThis type
const globalSlots = globalThis as unknown as Record<string, unknown>;
delete globalSlots["$262"];
delete globalSlots["alert"];
delete globalSlots["console"];
delete globalSlots["createHeapSnapshot"];
delete globalSlots["loadSegment"];
delete globalSlots["quit"];
delete globalSlots["setImmediate"];
for (const name of CLI_ONLY_GLOBALS) {
  if (Object.getOwnPropertyDescriptor(globalThis, name) !== undefined) {
    throw new Error(`hardened prelude: cannot remove CLI global ${name}`);
  }
}

// Mirrors kKernelPrelude's defineHidden("setTimeout"/"clearTimeout"): the kernel
// installs its own native-timer-backed pair hidden; the smoke rebinds the CLI's
// own pair hidden instead — either way a script cannot swap or tamper with them.
for (const name of ["setTimeout", "clearTimeout"]) {
  const desc = Object.getOwnPropertyDescriptor(globalThis, name);
  if (desc === undefined || typeof desc.value !== "function") {
    throw new Error(`hardened prelude: CLI global ${name} missing`);
  }
  defineHidden(name, desc.value);
}

// Mirrors installKernelGlobals' crypto object: hidden, frozen, only
// getRandomValues. Integer TypedArrays only — decided by the
// %TypedArray%.prototype[Symbol.toStringTag] getter — a 65536-byte cap, and
// the argument returned. The kernel fills from arc4random/getrandom; the
// smoke fills from the shared test PRNG (test-grade, not cryptographic).
const typedArrayProto: unknown = Object.getPrototypeOf(Uint8Array.prototype);
if (typeof typedArrayProto !== "object" || typedArrayProto === null) {
  throw new Error("hardened prelude: %TypedArray%.prototype missing");
}
// oxlint-disable-next-line typescript/unbound-method -- intentionally unbound: the intrinsic tag getter is invoked with each view as `this`, mirroring intrinsics.taTagGet.callWithThis in the kernel
const tagGetter = Object.getOwnPropertyDescriptor(typedArrayProto, Symbol.toStringTag)?.get;
if (typeof tagGetter !== "function") {
  throw new TypeError("hardened prelude: %TypedArray%.prototype[Symbol.toStringTag] missing");
}
const INTEGER_TYPED_ARRAYS = new Set([
  "Int8Array",
  "Uint8Array",
  "Uint8ClampedArray",
  "Int16Array",
  "Uint16Array",
  "Int32Array",
  "Uint32Array",
  "BigInt64Array",
  "BigUint64Array",
]);
const cryptoObject = Object.freeze({
  getRandomValues<T extends { byteLength: number; byteOffset: number; buffer: ArrayBufferLike }>(
    view: T,
  ): T {
    if (view === null || typeof view !== "object") {
      throw new Error("crypto.getRandomValues expects a TypedArray");
    }
    const tag: unknown = tagGetter.call(view);
    if (typeof tag !== "string" || !INTEGER_TYPED_ARRAYS.has(tag)) {
      throw new Error("crypto.getRandomValues accepts only integer TypedArrays");
    }
    if (view.byteLength > 65536) {
      throw new Error("QuotaExceededError: crypto.getRandomValues view exceeds 65536 bytes");
    }
    // Filled byte-wise so the BigInt typed arrays work too (their elements
    // reject number assignments).
    fillTestRandom(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
    return view;
  },
});
defineHidden("crypto", cryptoObject);

// Mirrors kKernelPrelude's TextDecoder adoption: Hermes 260318099+ (RN 0.88)
// ships a native one; the CI pin (RN 0.86) does not, so the smoke installs the
// shared test stand-in first, then freezes and rebinds hidden either way.
if (typeof globalSlots["TextDecoder"] !== "function") {
  Object.defineProperty(globalThis, "TextDecoder", {
    value: TestTextDecoder,
    writable: true,
    configurable: true,
  });
}
const textDecoder: unknown = Object.getOwnPropertyDescriptor(globalThis, "TextDecoder")?.value;
if (typeof textDecoder !== "function") {
  throw new TypeError("hardened prelude: TextDecoder missing");
}
Object.freeze(textDecoder.prototype);
Object.freeze(textDecoder);
defineHidden("TextDecoder", textDecoder);

// Mirrors kKernelPrelude's rejection-tracker wiring: the kernel reports an
// unhandled rejection to the host as a fatal error; the smoke prints a marker
// the runner treats as failure.
// `typeof` first: it is the only reference form that cannot ReferenceError if the
// runtime strips the binding entirely.
if (
  typeof HermesInternal !== "object" ||
  typeof HermesInternal.enablePromiseRejectionTracker !== "function"
) {
  throw new TypeError("hardened prelude: HermesInternal.enablePromiseRejectionTracker missing");
}
HermesInternal.enablePromiseRejectionTracker({
  allRejections: true,
  onHandled: () => undefined,
  onUnhandled(_id, reason) {
    print(
      `HERMES_SMOKE_UNHANDLED: ${
        reason instanceof Error ? (reason.stack ?? reason.message) : String(reason)
      }`,
    );
  },
});

print("HERMES_HARDENED_PRELUDE_OK");
