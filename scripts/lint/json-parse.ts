// oxlint JS-plugin rule keeping JSON.parse behind packages/nostr/src/core/json.ts.

import { definePlugin, defineRule } from "vite-plus/lint/plugins";
import type { ESTree, Plugin, Rule } from "vite-plus/lint/plugins";

type UnknownNode = {
  type?: unknown;
  name?: unknown;
  value?: unknown;
  computed?: unknown;
  object?: unknown;
  property?: unknown;
  id?: unknown;
  init?: unknown;
  properties?: unknown;
  key?: unknown;
};

function isRecord(value: unknown): value is UnknownNode {
  return typeof value === "object" && value !== null;
}

function isIdentifier(node: unknown, name: string): boolean {
  return isRecord(node) && node.type === "Identifier" && node.name === name;
}

function isStringLiteral(node: unknown, value: string): node is ESTree.StringLiteral {
  return isRecord(node) && node.type === "Literal" && node.value === value;
}

function memberName(node: UnknownNode): string | undefined {
  const { property } = node;
  if (node.computed === true) {
    return isStringLiteral(property, "parse") || isStringLiteral(property, "JSON")
      ? property.value
      : undefined;
  }
  return isRecord(property) && property.type === "Identifier" && typeof property.name === "string"
    ? property.name
    : undefined;
}

function isJsonReference(node: unknown): boolean {
  if (isIdentifier(node, "JSON")) {
    return true;
  }
  if (!isRecord(node) || node.type !== "MemberExpression" || memberName(node) !== "JSON") {
    return false;
  }
  return isIdentifier(node.object, "globalThis");
}

export function isJsonParseMember(node: unknown): node is ESTree.MemberExpression {
  return (
    isRecord(node) &&
    node.type === "MemberExpression" &&
    memberName(node) === "parse" &&
    isJsonReference(node.object)
  );
}

export function isJsonDestructuring(node: unknown): node is ESTree.VariableDeclarator {
  if (!isRecord(node) || node.type !== "VariableDeclarator" || !isJsonReference(node.init)) {
    return false;
  }
  const { id } = node;
  if (!isRecord(id) || id.type !== "ObjectPattern" || !Array.isArray(id.properties)) {
    return false;
  }
  return id.properties.some((property) => {
    if (!isRecord(property) || property.type !== "Property") {
      return false;
    }
    const { key } = property;
    return isIdentifier(key, "parse") || isStringLiteral(key, "parse");
  });
}

export function jsonParseRuleApplies(filename: string): boolean {
  const path = filename.replaceAll("\\", "/");
  return (
    /\/packages\/[^/]+\/src\//.test(path) && !path.endsWith("/packages/nostr/src/core/json.ts")
  );
}

export const jsonParseRule: Rule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description: "require JSON parsing to go through packages/nostr/src/core/json.ts parseJson",
    },
    schema: [],
  },
  create(context) {
    if (!jsonParseRuleApplies(context.filename)) {
      return {};
    }
    const reportMember = (node: unknown): void => {
      if (isJsonParseMember(node)) {
        context.report({
          node,
          message: "use parseJson from core/json.ts",
        });
      }
    };
    const reportDestructuring = (node: unknown): void => {
      if (isJsonDestructuring(node)) {
        context.report({
          node,
          message: "use parseJson from core/json.ts",
        });
      }
    };
    return {
      MemberExpression: reportMember,
      VariableDeclarator: reportDestructuring,
    };
  },
});

const plugin: Plugin = definePlugin({
  meta: { name: "qntx" },
  rules: { "json-parse": jsonParseRule },
});

export default plugin;
