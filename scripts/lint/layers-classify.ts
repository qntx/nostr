// Pure classifier for the qntx/layers oxlint rule — importable without the
// plugin machinery so scripts/lint-layers.test.ts can unit-test it.
//
// Audit: ts I1 — the layer graph must classify module references by their
// RESOLVED path, not the raw specifier text: `../core/../relay/x.ts` and the
// `@qntx/nostr` self-import bypass glob patterns on the specifier.

import path from "node:path";

export type Layers = Record<string, string[]>;

export type Violation = {
  importer: string;
  target: string;
};

/**
 * The nearest `packages/nostr/src` ancestor of a file inside it, or null when the file is outside
 * that tree (the rule does not apply there — note `packages/nostr-wasm` is a different package and
 * does not match).
 */
export function srcRootOf(filename: string): string | undefined {
  const dir = path.dirname(path.resolve(filename));
  const parts = dir.split(path.sep);
  // Find the innermost <…>/packages/nostr/src prefix the file sits under.
  for (let i = parts.length - 1; i >= 2; i--) {
    if (parts[i] === "src" && parts[i - 1] === "nostr" && parts[i - 2] === "packages") {
      return parts.slice(0, i + 1).join(path.sep);
    }
  }
  return undefined;
}

function layerOf(filename: string, srcRoot: string): string | undefined {
  const rel = path.relative(srcRoot, path.resolve(filename));
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return undefined;
  }
  return rel.split(path.sep)[0];
}

/**
 * Classify one module reference. `layers` maps layer name → allowed layers. Returns the violation
 * (importing layer + offending target) or null when the reference is legitimate or not this rule's
 * business.
 */
export function classifySpecifier(
  filename: string,
  specifier: unknown,
  layers: Layers,
): Violation | undefined {
  if (typeof specifier !== "string") {
    return undefined;
  }
  const srcRoot = srcRootOf(filename);
  if (srcRoot === undefined) {
    return undefined;
  }
  const importer = layerOf(filename, srcRoot);
  if (importer === undefined) {
    return undefined;
  }
  if (specifier === "@qntx/nostr" || specifier.startsWith("@qntx/nostr/")) {
    // Self-imports through the package name bypass the graph — an error
    // anywhere under src, package root included. `@qntx/nostr-wasm` is a
    // different package name and does not match either test.
    return { importer, target: "self" };
  }
  if (
    !specifier.startsWith("./") &&
    !specifier.startsWith("../") &&
    specifier !== "." &&
    specifier !== ".."
  ) {
    return undefined;
  }
  if (!(importer in layers)) {
    // Files at the package root (index.ts) aggregate the layers; the graph
    // constrains layer files only.
    return undefined;
  }
  const resolved = path.resolve(path.dirname(path.resolve(filename)), specifier);
  const rel = path.relative(srcRoot, resolved);
  if (rel === "") {
    // `..` from a layer file is the src directory itself — the package root.
    return { importer, target: "root" };
  }
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    // Resolves outside packages/nostr/src — bypasses the graph.
    return { importer, target: "outside" };
  }
  const first = rel.split(path.sep)[0] ?? "";
  if (!(first in layers)) {
    // A file directly in src/ (index.ts) — the package root.
    return { importer, target: "root" };
  }
  if (first === importer || layers[importer]?.includes(first) === true) {
    return undefined;
  }
  return { importer, target: first };
}

/** The rule message for a violation, in the established wording style. */
export function layerMessage(importer: string, layers: Layers): string {
  const allowed = layers[importer];
  if (allowed === undefined) {
    return "the package root must not import through the package name (AGENTS.md layering)";
  }
  return allowed.length > 0
    ? `${importer} may only import ${allowed.join(", ")} (AGENTS.md layering)`
    : `${importer} is the leaf layer (AGENTS.md layering)`;
}
