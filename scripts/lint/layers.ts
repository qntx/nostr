// oxlint JS-plugin rule enforcing the packages/nostr/src layer graph by
// RESOLVED path (audit ts I1). LAYERS in vite.config.ts stays the single
// source and arrives as the rule's options.

import { definePlugin, defineRule } from "vite-plus/lint/plugins";
import type { Context, ESTree, Node, Plugin } from "vite-plus/lint/plugins";

import { jsonParseRule } from "./json-parse.ts";
import { classifySpecifier, layerMessage } from "./layers-classify.ts";
import { realTimeWaitRule } from "./real-time-wait.ts";

type Layers = Record<string, string[]>;

function isLayers(value: unknown): value is Layers {
  return (
    typeof value === "object" &&
    value !== null &&
    Object.values(value).every(
      (allowed) => Array.isArray(allowed) && allowed.every((name) => typeof name === "string"),
    )
  );
}

function layersOption(context: Context): Layers | undefined {
  const option: unknown = context.options[0];
  if (typeof option === "object" && option !== null && "layers" in option) {
    const { layers } = option;
    if (isLayers(layers)) {
      return layers;
    }
  }
  return undefined;
}

function isStringLiteralNode(value: unknown): value is ESTree.StringLiteral {
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    value.type === "Literal" &&
    "value" in value &&
    typeof value.value === "string"
  );
}

// The string literal of a module reference, for the node shapes that carry
// one: static imports/exports and TSImportType have a StringLiteral `source`;
// dynamic import() is an ImportExpression whose `source` is any expression —
// only a string literal argument is statically classifiable.
function moduleSpecifier(node: Node): { value: string; node: ESTree.StringLiteral } | undefined {
  if (!("source" in node)) {
    return undefined;
  }
  const { source } = node;
  if (isStringLiteralNode(source)) {
    return { value: source.value, node: source };
  }
  return undefined;
}

const layersRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "enforce the packages/nostr/src layer graph on resolved import paths (AGENTS.md layering)",
    },
    schema: [
      {
        type: "object",
        properties: { layers: { type: "object" } },
        required: ["layers"],
      },
    ],
  },
  create(context) {
    const layers = layersOption(context);
    if (layers === undefined) {
      return {};
    }
    const run = (node: Node): void => {
      const specifier = moduleSpecifier(node);
      if (specifier === undefined) {
        return;
      }
      const violation = classifySpecifier(context.filename, specifier.value, layers);
      if (violation !== undefined) {
        context.report({
          node: specifier.node,
          message: layerMessage(violation.importer, layers),
        });
      }
    };
    return {
      ImportDeclaration: run,
      ExportNamedDeclaration: run,
      ExportAllDeclaration: run,
      ImportExpression: run,
      TSImportType: run,
    };
  },
});

const plugin: Plugin = definePlugin({
  meta: { name: "qntx" },
  rules: { layers: layersRule, "json-parse": jsonParseRule, "real-time-wait": realTimeWaitRule },
});

export default plugin;
