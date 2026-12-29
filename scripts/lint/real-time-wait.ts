// oxlint JS-plugin rule reporting real-time waits in test files that are
// not inside fake-timer scope and carry no `// real-time: <reason>`
// justification: (a) setTimeout(cb, n) / setInterval(cb, n) with numeric
// literal n > 0, (b) sleep(n) / delay(n) with numeric literal n > 0,
// (c) object properties timeoutMs / latencyMs / *DelayMs with numeric n > 0.

import { defineRule } from "vite-plus/lint/plugins";
import type { ESTree, Plugin, Rule } from "vite-plus/lint/plugins";

type UnknownNode = {
  type?: unknown;
  name?: unknown;
  value?: unknown;
  computed?: unknown;
  callee?: unknown;
  object?: unknown;
  property?: unknown;
  key?: unknown;
  arguments?: unknown;
  loc?: { start?: { line?: unknown } };
};

function isRecord(value: unknown): value is UnknownNode {
  return typeof value === "object" && value !== null;
}

function identifierName(node: unknown): string | undefined {
  if (!isRecord(node) || node.type !== "Identifier") {
    return undefined;
  }
  return typeof node.name === "string" ? node.name : undefined;
}

function memberPropertyName(node: UnknownNode): string | undefined {
  if (!isRecord(node.property) || node.computed === true) {
    return undefined;
  }
  return identifierName(node.property);
}

/** Numeric literal n > 0. */
export function isPositiveNumericLiteral(node: unknown): boolean {
  return (
    isRecord(node) && node.type === "Literal" && typeof node.value === "number" && node.value > 0
  );
}

/** (a) bare or globalThis-qualified setTimeout/setInterval callee. */
export function isTimerCallee(callee: unknown): boolean {
  const bare = identifierName(callee);
  if (bare === "setTimeout" || bare === "setInterval") {
    return true;
  }
  if (!isRecord(callee) || callee.type !== "MemberExpression") {
    return false;
  }
  const name = memberPropertyName(callee);
  return (
    (name === "setTimeout" || name === "setInterval") &&
    identifierName(callee.object) === "globalThis"
  );
}

/** (b) a call to an identifier named `sleep` or `delay`. */
export function isSleepOrDelayCallee(callee: unknown): boolean {
  const name = identifierName(callee);
  return name === "sleep" || name === "delay";
}

/** (c) object property key `timeoutMs`, `latencyMs`, or ending in `DelayMs`. */
export function isBudgetPropertyKey(key: unknown): boolean {
  const name =
    identifierName(key) ?? (isRecord(key) && key.type === "Literal" ? key.value : undefined);
  if (typeof name !== "string") {
    return false;
  }
  return name === "timeoutMs" || name === "latencyMs" || name.endsWith("DelayMs");
}

function isUseFakeTimersCall(node: unknown): boolean {
  if (!isRecord(node) || !isRecord(node.callee) || node.callee.type !== "MemberExpression") {
    return false;
  }
  const { callee } = node;
  return memberPropertyName(callee) === "useFakeTimers" && identifierName(callee.object) === "vi";
}

const MESSAGE =
  "real-time wait in a test: use fake timers or justify it with `// real-time: <reason>`";

export const realTimeWaitRule: Rule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description: MESSAGE,
    },
    schema: [],
  },
  create(context) {
    const fakeScopes = new Set<unknown>();
    const hookCallbacks = new Set<unknown>();
    type CandidateNode =
      | ESTree.CallExpression
      | ESTree.ObjectProperty
      | ESTree.ObjectMethodProperty
      | ESTree.BindingProperty
      | ESTree.AssignmentTargetProperty;
    const candidates: Array<{
      node: CandidateNode;
      scope: ReadonlyArray<unknown>;
    }> = [];
    const fnStack: unknown[] = [];
    let program: unknown;
    let hookDepth = 0;

    const enterFunction = (node: unknown): void => {
      if (hookDepth > 0) {
        hookCallbacks.add(node);
      }
      fnStack.push(node);
    };
    const exitFunction = (): void => {
      fnStack.pop();
    };

    const scopeExempting = (): unknown => {
      const innermost = fnStack.at(-1);
      if (innermost !== undefined && hookCallbacks.has(innermost)) {
        // useFakeTimers inside a beforeEach/beforeAll callback covers the
        // function (or Program) containing the hook call.
        return fnStack.at(-2) ?? program;
      }
      return innermost ?? program;
    };

    const hasAllowComment = (node: CandidateNode): boolean => {
      const { line } = node.loc.start;
      const { lines } = context.sourceCode;
      const pattern = /\/\/ real-time: \S/;
      const own = line - 1 < lines.length ? (lines[line - 1] ?? "") : "";
      const above = line - 2 >= 0 && line - 2 < lines.length ? (lines[line - 2] ?? "") : "";
      return pattern.test(own) || pattern.test(above);
    };

    const collect = (node: CandidateNode): void => {
      candidates.push({ node, scope: [...fnStack] });
    };

    return {
      Program(node) {
        program = node;
      },
      FunctionDeclaration: enterFunction,
      FunctionExpression: enterFunction,
      ArrowFunctionExpression: enterFunction,
      "FunctionDeclaration:exit": exitFunction,
      "FunctionExpression:exit": exitFunction,
      "ArrowFunctionExpression:exit": exitFunction,
      CallExpression(node) {
        const hook = identifierName(node.callee);
        if (hook === "beforeEach" || hook === "beforeAll") {
          hookDepth += 1;
        }
        if (isUseFakeTimersCall(node)) {
          fakeScopes.add(scopeExempting());
        }
        const args: unknown[] = node.arguments;
        if (isTimerCallee(node.callee) && args.length >= 2 && isPositiveNumericLiteral(args[1])) {
          collect(node);
          return;
        }
        if (
          isSleepOrDelayCallee(node.callee) &&
          args.length > 0 &&
          isPositiveNumericLiteral(args[0])
        ) {
          collect(node);
        }
      },
      "CallExpression:exit"(node) {
        const hook = identifierName(node.callee);
        if (hook === "beforeEach" || hook === "beforeAll") {
          hookDepth -= 1;
        }
      },
      Property(node) {
        if (!isBudgetPropertyKey(node.key)) {
          return;
        }
        const { value } = node;
        if (isPositiveNumericLiteral(value)) {
          collect(node);
        }
      },
      "Program:exit"() {
        for (const { node, scope } of candidates) {
          const inFakeScope = fakeScopes.has(program) || scope.some((fn) => fakeScopes.has(fn));
          if (inFakeScope || hasAllowComment(node)) {
            continue;
          }
          context.report({ node, message: MESSAGE });
        }
      },
    };
  },
});

const plugin: Plugin = {
  meta: { name: "qntx" },
  rules: { "real-time-wait": realTimeWaitRule },
};

export default plugin;
