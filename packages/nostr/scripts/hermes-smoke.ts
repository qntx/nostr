/// <reference types="node" />
/**
 * Bundle tests/hermes/entry.ts into a single classic script and run it on the Hermes CLI (`HERMES`
 * env var) in two passes:
 *
 * - `default`: the bare CLI runtime;
 * - `hardened`: the wallet kernel's hardened runtime — tests/hermes/hardened.ts (bundled as its own
 *   iife and concatenated ahead of the smoke bundle, because the CLI refuses multiple input files)
 *   reproduces the kernel's global surface, and HARDENED_FLAGS reproduce its runtime
 *   configuration.
 *
 * Pass contract: exit code 0, `HERMES_SMOKE_OK` in the output (Hermes exits 0 even for unhandled
 * async errors, so the marker is the contract), no `HERMES_SMOKE_UNHANDLED`, and for the hardened
 * pass `HERMES_HARDENED_PRELUDE_OK` proving the prelude ran. The full Hermes output is printed
 * either way. Exits 1 if any pass fails.
 */
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The repo does not depend on @types/bun; declare the used surface.
type BunBuildOutput = {
  success: boolean;
  logs: ReadonlyArray<{ toString: () => string }>;
  outputs: ReadonlyArray<{ kind: string; text: () => Promise<string> }>;
};
type BunResolver = {
  onResolve: (
    args: { filter: RegExp },
    callback: (args: { importer: string }) => { path: string },
  ) => void;
};
declare const Bun: {
  resolveSync: (specifier: string, from: string) => string;
  build: (options: {
    entrypoints: string[];
    target: "browser";
    format: "iife";
    plugins?: Array<{ name: string; setup: (build: BunResolver) => void }>;
  }) => Promise<BunBuildOutput>;
  write: (path: string, data: unknown) => Promise<unknown>;
  spawnSync: (
    cmd: ReadonlyArray<string>,
    options: { stdout: "pipe"; stderr: "pipe" },
  ) => {
    exitCode: number;
    stdout: { toString: () => string };
    stderr: { toString: () => string };
  };
};

const root = fileURLToPath(new URL("..", import.meta.url));
const outfile = resolve(root, ".hermes-smoke.iife.js");
const hardenedOutfile = resolve(root, ".hermes-smoke.hardened.iife.js");

/**
 * The CLI reproduction of the wallet kernel's runtime configuration: hermes
 * `hardenedHermesRuntimeConfig()` plus the kernel's additions in cpp/runtime/KernelRuntime.cpp
 * `runtimeConfigFor` (microtask queue, eval off, block scoping). No Proxy/Reflect, eval/Function
 * throw, HermesInternal reduced to its non-test methods, per-iteration `let` bindings.
 */
const HARDENED_FLAGS = [
  "-Xes6-proxy=false",
  "-enable-eval=false",
  "-enable-hermes-internal=false",
  "-Xhermes-internal-test-methods=false",
  "-Xrandomize-memory-layout",
  "-Xmicrotask-queue",
  "-Xes6-block-scoping",
];

async function buildEntry(entrypoint: string): Promise<string | undefined> {
  const result = await Bun.build({
    entrypoints: [resolve(root, entrypoint)],
    target: "browser",
    format: "iife",
    plugins: [
      {
        name: "punycode-cjs",
        setup(build: BunResolver) {
          // tr46 (whatwg-url dependency) `require("punycode")`s; bun build maps
          // the specifier to its `node:punycode` ESM shim (default-only export),
          // so `punycode.ucs2` is undefined at runtime. Resolve to the installed
          // CJS implementation instead. punycode is tr46's transitive dep, so it
          // is only reachable from the importer's location, not this package's.
          build.onResolve({ filter: /^(node:)?punycode$/ }, (args) => ({
            path: Bun.resolveSync("punycode/punycode.js", args.importer),
          }));
        },
      },
    ],
  });
  if (!result.success) {
    for (const log of result.logs) {
      console.error(String(log));
    }
    return undefined;
  }
  const bundle = result.outputs.find((o: { kind: string }) => o.kind === "entry-point");
  if (!bundle) {
    console.error("bun build produced no entry-point output");
    return undefined;
  }
  return bundle.text();
}

type Pass = {
  label: string;
  argv: (hermes: string) => string[];
  requirePreludeMarker: boolean;
};

function runPass(hermes: string, pass: Pass): string[] {
  process.stdout.write(`--- hermes smoke: ${pass.label} ---
`);
  const proc = Bun.spawnSync(pass.argv(hermes), { stdout: "pipe", stderr: "pipe" });
  const out = proc.stdout.toString() + proc.stderr.toString();
  process.stdout.write(out);
  const failures: string[] = [];
  if (proc.exitCode !== 0) {
    failures.push("nonzero exit");
  }
  if (!out.includes("HERMES_SMOKE_OK")) {
    failures.push("no HERMES_SMOKE_OK");
  }
  if (out.includes("HERMES_SMOKE_UNHANDLED")) {
    failures.push("HERMES_SMOKE_UNHANDLED present");
  }
  if (pass.requirePreludeMarker && !out.includes("HERMES_HARDENED_PRELUDE_OK")) {
    failures.push("no HERMES_HARDENED_PRELUDE_OK");
  }
  return failures.map(
    (f) => `hermes smoke failed: ${pass.label} pass (exit ${proc.exitCode}): ${f}`,
  );
}

async function main(): Promise<number> {
  const hermes = process.env["HERMES"];
  if (hermes === undefined || hermes === "") {
    console.error("set HERMES to the hermes binary");
    return 1;
  }

  const bundle = await buildEntry("tests/hermes/entry.ts");
  if (bundle === undefined) {
    return 1;
  }
  await Bun.write(outfile, bundle);

  const prelude = await buildEntry("tests/hermes/hardened.ts");
  if (prelude === undefined) {
    return 1;
  }
  await Bun.write(hardenedOutfile, `${prelude};\n${bundle}`);

  const passes: Pass[] = [
    {
      label: "default",
      argv: (h) => [h, outfile],
      requirePreludeMarker: false,
    },
    {
      label: "hardened",
      argv: (h) => [h, ...HARDENED_FLAGS, hardenedOutfile],
      requirePreludeMarker: true,
    },
  ];
  const failures: string[] = [];
  for (const pass of passes) {
    failures.push(...runPass(hermes, pass));
  }
  for (const failure of failures) {
    console.error(failure);
  }
  return failures.length === 0 ? 0 : 1;
}

process.exitCode = await main();
