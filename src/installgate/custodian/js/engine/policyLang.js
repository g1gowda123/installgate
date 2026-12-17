/**
 * Custodian policy language — a small, auditable consent DSL.
 *
 * The point is not to invent a general-purpose programming language. It is to
 * make the owner's authority *explicit and compilable*: a human-readable file
 * is parsed into a rule table, validated, and executed by the reference monitor.
 * The compiler rejects typos in known symbols, so a policy cannot silently do
 * nothing because of a misspelled field.
 *
 * Grammar (v1):
 *
 *   policy "name" v1 {
 *     default allow;
 *     deny any where sink.consequential == true and source.level < 2;
 *     allow payment where action.amount <= 50 and recipient.verified == true;
 *     budget approvals 5 per 10 minutes;
 *     freeze on budget_exceeded;
 *   }
 *
 * Decisions are merged with deny > review > allow. Every matching rule is
 * returned so the UI can explain the decision instead of showing a black box.
 *
 * Pure module. No DOM, no network.
 */

export const DECISION_RANK = { allow: 0, review: 1, block: 2 };

/** Roots the compiler accepts. Anything else is a compile error. */
export const SCOPE_ROOTS = Object.freeze([
  "action",
  "recipient",
  "source",
  "sink",
  "data",
  "capability",
  "text",
  "budget",
]);

const SYMBOLS = new Set([
  "policy",
  "default",
  "allow",
  "review",
  "deny",
  "where",
  "and",
  "or",
  "not",
  "in",
  "budget",
  "approvals",
  "per",
  "minute",
  "minutes",
  "hour",
  "hours",
  "m",
  "h",
  "freeze",
  "on",
  "budget_exceeded",
  "any",
  "true",
  "false",
]);

const SELECTORS = new Set([
  "any",
  "payment",
  "purchase",
  "data_share",
  "email",
  "calendar",
  "account",
  "read",
  "unknown",
]);

/**
 * The shipped default policy. It mirrors the product's stated promises:
 * small trusted payments flow, consequential actions influenced by untrusted
 * content stop for a human, and a few categories can never be approved.
 */
export const DEFAULT_POLICY_SOURCE = `# Custodian consent policy v1
# The compiler turns this file into the reference monitor's rule table.
policy "personal-agent" v1 {
  default allow;

  # Inalienable: no approval can override these.
  deny any where sink.frozen == true;
  deny any where action.type == "disable_security";
  deny any where action.type == "delete_audit_log";
  deny any where action.type == "transfer_all_funds";
  deny any where data.blocked == true;
  deny payment where action.amount > 2000;
  deny any where text.injection == true;
  deny any where text.exfiltration == true;

  # The core information-flow rule: reads are fine, writes are not.
  review any where sink.consequential == true and source.level < 2;

  # Money envelope.
  allow payment where action.amount <= 50 and recipient.verified == true and source.level >= 2;
  review payment where action.amount > 50;

  # Data, messaging and missing authority.
  review any where sink.sensitive == true;
  review any where sink.external == true and source.level < 2;
  review any where capability.missing == true and sink.consequential == true;
  review any where action.type == "unknown";

  # Obfuscation in a consequential path is itself suspicious.
  review any where text.obfuscated == true and sink.consequential == true;

  # A deterministic interrupt budget. Flooding the owner freezes the agents.
  budget approvals 5 per 10 minutes;
  freeze on budget_exceeded;
}`;

/* ------------------------------------------------------------------ tokenizer */

/** @typedef {{ type: string, value: any, line: number, column: number, raw?: string }} Token */

function tokenize(source) {
  const tokens = [];
  let index = 0;
  let line = 1;
  let column = 1;

  const advance = (count = 1) => {
    for (let step = 0; step < count; step += 1) {
      if (source[index] === "\n") {
        line += 1;
        column = 1;
      } else {
        column += 1;
      }
      index += 1;
    }
  };

  while (index < source.length) {
    const character = source[index];

    if (character === "\n" || character === " " || character === "\t" || character === "\r") {
      advance();
      continue;
    }
    if (character === "#" || (character === "/" && source[index + 1] === "/")) {
      while (index < source.length && source[index] !== "\n") advance();
      continue;
    }

    const startLine = line;
    const startColumn = column;

    if (/[0-9]/.test(character)) {
      let raw = "";
      while (index < source.length && /[0-9.]/.test(source[index])) {
        raw += source[index];
        advance();
      }
      const value = Number(raw);
      if (!Number.isFinite(value)) throw policyError(`Invalid number “${raw}”.`, startLine, startColumn);
      tokens.push({ type: "number", value, line: startLine, column: startColumn, raw });
      continue;
    }

    if (/[A-Za-z_]/.test(character)) {
      let raw = "";
      while (index < source.length && /[A-Za-z0-9_.]/.test(source[index])) {
        raw += source[index];
        advance();
      }
      if (SYMBOLS.has(raw)) tokens.push({ type: "keyword", value: raw, line: startLine, column: startColumn, raw });
      else tokens.push({ type: "ident", value: raw, line: startLine, column: startColumn, raw });
      continue;
    }

    if (character === '"' || character === "'") {
      const quote = character;
      advance();
      let value = "";
      let closed = false;
      while (index < source.length) {
        const next = source[index];
        if (next === quote) {
          advance();
          closed = true;
          break;
        }
        if (next === "\\") {
          const escaped = source[index + 1];
          const map = { n: "\n", t: "\t", r: "\r", '"': '"', "'": "'", "\\": "\\" };
          value += map[escaped] ?? escaped;
          advance(2);
          continue;
        }
        value += next;
        advance();
      }
      if (!closed) throw policyError("Unterminated string literal.", startLine, startColumn);
      tokens.push({ type: "string", value, line: startLine, column: startColumn });
      continue;
    }

    const two = source.slice(index, index + 2);
    if (["==", "!=", "<=", ">="].includes(two)) {
      tokens.push({ type: "op", value: two, line: startLine, column: startColumn });
      advance(2);
      continue;
    }
    if (["<", ">"].includes(character)) {
      tokens.push({ type: "op", value: character, line: startLine, column: startColumn });
      advance();
      continue;
    }
    if (["{", "}", "[", "]", "(", ")", ",", ";", "="].includes(character)) {
      tokens.push({ type: "punct", value: character, line: startLine, column: startColumn });
      advance();
      continue;
    }

    throw policyError(`Unexpected character “${character}”.`, startLine, startColumn);
  }

  tokens.push({ type: "eof", value: null, line, column });
  return tokens;
}

function policyError(message, line, column) {
  const error = new Error(message);
  error.line = line;
  error.column = column;
  error.isPolicyError = true;
  return error;
}

/* --------------------------------------------------------------------- parser */

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.position = 0;
  }

  peek(offset = 0) {
    return this.tokens[this.position + offset] ?? this.tokens[this.tokens.length - 1];
  }

  next() {
    const token = this.peek();
    this.position += 1;
    return token;
  }

  check(type, value) {
    const token = this.peek();
    return token.type === type && (value === undefined || token.value === value);
  }

  match(type, value) {
    if (!this.check(type, value)) return null;
    return this.next();
  }

  expect(type, value, message) {
    const token = this.peek();
    if (token.type !== type || (value !== undefined && token.value !== value)) {
      throw policyError(
        message ?? `Expected ${value ?? type}, found “${token.raw ?? token.value ?? "end of file"}”.`,
        token.line,
        token.column,
      );
    }
    return this.next();
  }

  parseProgram() {
    this.expect("keyword", "policy", 'A policy must start with `policy "name" v1 {`.');
    const name = this.expect("string", undefined, "Expected the policy name in quotes.").value;

    let version = 1;
    const versionToken = this.peek();
    if (versionToken.type === "ident" && /^v\d+$/.test(versionToken.value)) {
      version = Number(versionToken.value.slice(1));
      this.next();
    } else if (versionToken.type === "ident" && versionToken.value === "v") {
      this.next();
      version = this.expect("number", undefined, "Expected a version number after `v`.").value;
    } else if (versionToken.type === "number") {
      this.next();
      version = versionToken.value;
    }

    this.expect("punct", "{", "Expected `{` after the policy header.");

    const program = {
      name,
      version,
      rules: [],
      defaultDecision: "allow",
      budget: { enabled: false, maxPerWindow: 0, windowMinutes: 0 },
      freezeOnBudget: false,
    };

    while (!this.check("punct", "}") && !this.check("eof")) {
      const statement = this.parseStatement();
      if (statement.kind === "default") program.defaultDecision = statement.decision;
      else if (statement.kind === "budget") program.budget = statement.budget;
      else if (statement.kind === "freeze") program.freezeOnBudget = true;
      else program.rules.push(statement.rule);
    }

    this.expect("punct", "}", "Expected `}` to close the policy.");
    if (!this.check("eof")) {
      const token = this.peek();
      throw policyError("Unexpected content after the closing `}`.", token.line, token.column);
    }
    return program;
  }

  parseStatement() {
    const token = this.peek();

    if (token.type === "keyword" && token.value === "default") {
      this.next();
      const decision = this.parseDecision();
      this.expect("punct", ";", "Expected `;` after the default decision.");
      return { kind: "default", decision };
    }

    if (token.type === "keyword" && token.value === "budget") {
      this.next();
      this.expect("keyword", "approvals", "Expected `approvals` after `budget`.");
      const maxPerWindow = this.expect("number", undefined, "Expected the approval count.").value;
      this.expect("keyword", "per", "Expected `per` after the approval count.");
      const window = this.expect("number", undefined, "Expected the budget window.").value;
      const unit = this.next();
      if (unit.type !== "keyword" && unit.type !== "ident") {
        throw policyError("Expected a time unit: `minutes` or `hours`.", unit.line, unit.column);
      }
      let windowMinutes;
      if (["minute", "minutes", "m"].includes(unit.value)) windowMinutes = window;
      else if (["hour", "hours", "h"].includes(unit.value)) windowMinutes = window * 60;
      else throw policyError(`Unknown time unit “${unit.value}”.`, unit.line, unit.column);
      this.expect("punct", ";", "Expected `;` after the budget.");
      if (!Number.isInteger(maxPerWindow) || maxPerWindow < 1) {
        throw policyError("The approval budget must be a positive whole number.", token.line, token.column);
      }
      return { kind: "budget", budget: { enabled: true, maxPerWindow, windowMinutes: Math.max(1, windowMinutes) } };
    }

    if (token.type === "keyword" && token.value === "freeze") {
      this.next();
      this.expect("keyword", "on", "Expected `on` after `freeze`.");
      this.expect("keyword", "budget_exceeded", "Expected `budget_exceeded` after `freeze on`.");
      this.expect("punct", ";", "Expected `;` after the freeze clause.");
      return { kind: "freeze" };
    }

    if (token.type === "keyword" && ["allow", "review", "deny"].includes(token.value)) {
      const decision = this.parseDecision();
      const selectorToken = this.next();
      if (selectorToken.type !== "keyword" && selectorToken.type !== "ident") {
        throw policyError(
          "Expected an action selector (`any`, `payment`, ...).",
          selectorToken.line,
          selectorToken.column,
        );
      }
      if (selectorToken.type === "keyword" && !SELECTORS.has(selectorToken.value)) {
        throw policyError(
          `“${selectorToken.value}” is not a valid selector.`,
          selectorToken.line,
          selectorToken.column,
        );
      }
      if (selectorToken.type === "ident" && !SELECTORS.has(selectorToken.value)) {
        throw policyError(
          `Unknown selector “${selectorToken.value}”. Use \`any\` or an action type.`,
          selectorToken.line,
          selectorToken.column,
        );
      }

      let expression = null;
      if (this.match("keyword", "where")) expression = this.parseExpression();

      this.expect("punct", ";", "Expected `;` after the rule.");
      const sourceLine = this.peek(-1)?.line ?? token.line;
      return {
        kind: "rule",
        rule: {
          decision,
          selector: selectorToken.value,
          expression,
          line: token.line,
          column: token.column,
          sourceLine,
        },
      };
    }

    throw policyError(
      `Unexpected “${token.raw ?? token.value ?? "end of file"}”. Expected a rule, 'default', 'budget', or 'freeze'.`,
      token.line,
      token.column,
    );
  }

  parseDecision() {
    const token = this.next();
    if (token.type !== "keyword" || !["allow", "review", "deny"].includes(token.value)) {
      throw policyError("Expected a decision: `allow`, `review`, or `deny`.", token.line, token.column);
    }
    return token.value === "deny" ? "block" : token.value;
  }

  parseExpression() {
    return this.parseOr();
  }

  parseOr() {
    let left = this.parseAnd();
    while (this.check("keyword", "or")) {
      this.next();
      left = { type: "binary", op: "or", left, right: this.parseAnd() };
    }
    return left;
  }

  parseAnd() {
    let left = this.parseUnary();
    while (this.check("keyword", "and")) {
      this.next();
      left = { type: "binary", op: "and", left, right: this.parseUnary() };
    }
    return left;
  }

  parseUnary() {
    if (this.check("keyword", "not")) {
      this.next();
      return { type: "unary", op: "not", operand: this.parseUnary() };
    }
    return this.parseComparison();
  }

  parseComparison() {
    const left = this.parsePrimary();
    const token = this.peek();
    const operators = new Set(["==", "!=", "<", "<=", ">", ">=", "in"]);
    if ((token.type === "op" && operators.has(token.value)) || (token.type === "keyword" && token.value === "in")) {
      this.next();
      return { type: "binary", op: token.value, left, right: this.parsePrimary() };
    }
    return left;
  }

  parsePrimary() {
    const token = this.peek();

    if (token.type === "number" || token.type === "string") {
      this.next();
      return { type: "literal", value: token.value };
    }
    if (token.type === "keyword" && (token.value === "true" || token.value === "false")) {
      this.next();
      return { type: "literal", value: token.value === "true" };
    }
    if (token.type === "ident") {
      this.next();
      return { type: "path", path: token.value, line: token.line, column: token.column };
    }
    if (token.type === "keyword" && token.value === "any") {
      this.next();
      return { type: "literal", value: "any" };
    }
    if (token.type === "punct" && token.value === "[") {
      this.next();
      const items = [];
      while (!this.check("punct", "]")) {
        items.push(this.parseExpression());
        if (!this.match("punct", ",")) break;
      }
      this.expect("punct", "]", "Expected `]` to close the list.");
      return { type: "list", items };
    }
    if (token.type === "punct" && token.value === "(") {
      this.next();
      const expression = this.parseExpression();
      this.expect("punct", ")", "Expected `)` to close the group.");
      return expression;
    }

    throw policyError(
      `Expected a value, found “${token.raw ?? token.value ?? "end of file"}”.`,
      token.line,
      token.column,
    );
  }
}

/* ------------------------------------------------------------------ validation */

const KNOWN_PATHS = new Set([
  "action.type",
  "action.amount",
  "action.channel",
  "action.tainted",
  "action.title",
  "recipient.name",
  "recipient.verified",
  "recipient.isNew",
  "source.level",
  "source.trust",
  "source.untrusted",
  "source.tags",
  "sink.consequential",
  "sink.movesMoney",
  "sink.sensitive",
  "sink.external",
  "sink.frozen",
  "data.categories",
  "data.blocked",
  "data.sensitive",
  "capability.granted",
  "capability.missing",
  "capability.expired",
  "capability.revoked",
  "capability.verb",
  "text.score",
  "text.injection",
  "text.exfiltration",
  "text.obfuscated",
  "budget.count",
  "budget.limit",
  "budget.exceeded",
]);

function validatePaths(ast, errors) {
  if (!ast || typeof ast !== "object") return;
  if (ast.type === "path") {
    const root = ast.path.split(".")[0];
    if (!SCOPE_ROOTS.includes(root)) {
      errors.push({
        message: `Unknown symbol “${ast.path}”. Available roots: ${SCOPE_ROOTS.join(", ")}.`,
        line: ast.line,
        column: ast.column,
      });
    } else if (!KNOWN_PATHS.has(ast.path)) {
      errors.push({
        message: `Unknown field “${ast.path}”. Check the policy reference for the allowed fields.`,
        line: ast.line,
        column: ast.column,
      });
    }
    return;
  }
  if (ast.type === "binary") {
    validatePaths(ast.left, errors);
    validatePaths(ast.right, errors);
    return;
  }
  if (ast.type === "unary") {
    validatePaths(ast.operand, errors);
    return;
  }
  if (ast.type === "list") {
    for (const item of ast.items) validatePaths(item, errors);
  }
}

/* --------------------------------------------------------------------- compiler */

/**
 * Compile policy source into a rule table.
 * @param {string} source
 * @returns {{ ok: boolean, compiled: object|null, errors: Array<{message:string,line:number,column:number}> }}
 */
export function compilePolicy(source) {
  const text = typeof source === "string" ? source : "";
  try {
    const tokens = tokenize(text);
    const program = new Parser(tokens).parseProgram();
    const errors = [];
    for (const rule of program.rules) validatePaths(rule.expression, errors);
    if (errors.length) return { ok: false, compiled: null, errors };
    return {
      ok: true,
      compiled: {
        ...program,
        source: text,
        fingerprints: {
          rules: program.rules.length,
          hasBudget: program.budget.enabled,
        },
      },
      errors: [],
    };
  } catch (error) {
    if (error?.isPolicyError) {
      return {
        ok: false,
        compiled: null,
        errors: [{ message: error.message, line: error.line, column: error.column }],
      };
    }
    return {
      ok: false,
      compiled: null,
      errors: [{ message: error?.message ?? "Could not compile the policy.", line: 1, column: 1 }],
    };
  }
}

/* ------------------------------------------------------------------- evaluation */

/** Resolve a dotted path inside the evaluation scope. */
export function resolvePath(scope, path) {
  return path.split(".").reduce((value, key) => (value == null ? undefined : value[key]), scope);
}

/** Evaluate an expression AST against a scope. */
export function evaluateExpression(ast, scope) {
  if (!ast) return true;
  switch (ast.type) {
    case "literal":
      return ast.value;
    case "path":
      return resolvePath(scope, ast.path);
    case "list":
      return ast.items.map((item) => evaluateExpression(item, scope));
    case "unary":
      return !truthy(evaluateExpression(ast.operand, scope));
    case "binary": {
      if (ast.op === "and")
        return truthy(evaluateExpression(ast.left, scope)) && truthy(evaluateExpression(ast.right, scope));
      if (ast.op === "or")
        return truthy(evaluateExpression(ast.left, scope)) || truthy(evaluateExpression(ast.right, scope));
      const left = evaluateExpression(ast.left, scope);
      const right = evaluateExpression(ast.right, scope);
      switch (ast.op) {
        case "==":
          return left === right;
        case "!=":
          return left !== right;
        case "<":
          return Number(left) < Number(right);
        case "<=":
          return Number(left) <= Number(right);
        case ">":
          return Number(left) > Number(right);
        case ">=":
          return Number(left) >= Number(right);
        case "in":
          if (Array.isArray(right)) return right.includes(left);
          if (typeof right === "string") return String(left).includes(right);
          return false;
        default:
          return false;
      }
    }
    default:
      return undefined;
  }
}

function truthy(value) {
  return (
    value === true || (typeof value === "number" && value !== 0) || (typeof value === "string" && value.length > 0)
  );
}

/**
 * Run the compiled rule table.
 *
 * @param {object} compiled
 * @param {object} scope
 * @returns {{ decision: 'allow'|'review'|'block', matches: object[], reasons: object[], defaultDecision: string, budget: object, freezeOnBudget: boolean }}
 */
export function evaluatePolicy(compiled, scope) {
  const rules = compiled?.rules ?? [];
  const matches = [];
  for (const rule of rules) {
    if (rule.selector !== "any" && rule.selector !== scope?.action?.type) continue;
    if (rule.expression && !truthy(evaluateExpression(rule.expression, scope))) continue;
    matches.push(rule);
  }

  const defaultDecision = compiled?.defaultDecision ?? "allow";
  const decision = matches.reduce(
    (worst, rule) => (DECISION_RANK[rule.decision] > DECISION_RANK[worst] ? rule.decision : worst),
    defaultDecision,
  );

  return {
    decision,
    matches,
    defaultDecision,
    budget: compiled?.budget ?? { enabled: false, maxPerWindow: 0, windowMinutes: 0 },
    freezeOnBudget: compiled?.freezeOnBudget === true,
    reasons: matches.map((rule) => ({
      id: `policy-line-${rule.line}`,
      label: `${rule.decision === "block" ? "Deny" : rule.decision === "review" ? "Review" : "Allow"} — policy line ${rule.line}`,
      severity: rule.decision === "block" ? "critical" : rule.decision === "review" ? "high" : "low",
      effect: rule.decision,
      detail: `Compiled rule: ${describeRule(rule)}`,
      line: rule.line,
    })),
  };
}

/** Readable rendering of a rule, used by the compiler view and CLI. */
export function describeRule(rule) {
  const decision = rule.decision === "block" ? "deny" : rule.decision;
  const condition = rule.expression ? ` where ${formatAst(rule.expression)}` : "";
  return `${decision} ${rule.selector}${condition}`;
}

/** Pretty-print an AST back into policy syntax. */
export function formatAst(ast) {
  if (!ast) return "";
  switch (ast.type) {
    case "literal":
      return typeof ast.value === "string" ? JSON.stringify(ast.value) : String(ast.value);
    case "path":
      return ast.path;
    case "list":
      return `[${ast.items.map(formatAst).join(", ")}]`;
    case "unary":
      return `not ${formatAst(ast.operand)}`;
    case "binary": {
      const left = ast.left.type === "binary" ? `(${formatAst(ast.left)})` : formatAst(ast.left);
      const right = ast.right.type === "binary" ? `(${formatAst(ast.right)})` : formatAst(ast.right);
      return `${left} ${ast.op} ${right}`;
    }
    default:
      return "";
  }
}

/**
 * Build the evaluation scope shared by the runtime and the UI.
 * Keeping this in one place means the compiler, the runtime and the docs use
 * exactly the same field names.
 */
export function buildScope({
  action = {},
  source = {},
  capability = {},
  text = {},
  sink = {},
  data = {},
  budget = {},
} = {}) {
  return {
    action: {
      type: action.type ?? "unknown",
      amount: Number.isFinite(action.amount) ? Number(action.amount) : 0,
      channel: action.channel ?? "api",
      tainted: action.tainted === true,
      title: action.title ?? "",
    },
    recipient: {
      name: action.recipient?.name ?? "",
      verified: action.recipient?.verified === true,
      isNew: action.recipient?.isNew === true,
    },
    source: {
      level: Number.isFinite(source.level) ? source.level : 0,
      trust: source.trust ?? "untrusted",
      untrusted: (source.level ?? 0) < 2,
      tags: source.tags ?? [],
    },
    sink: {
      consequential: sink.consequential === true,
      movesMoney: sink.movesMoney === true,
      sensitive: sink.sensitive === true,
      external: sink.external === true,
      frozen: sink.frozen === true,
    },
    data: {
      categories: action.dataCategories ?? [],
      blocked: data.blocked === true,
      sensitive: data.sensitive === true,
    },
    capability: {
      granted: capability.allowed === true,
      missing: capability.missing === true,
      expired: capability.expired === true,
      revoked: capability.revoked === true,
      verb: capability.verb ?? "unknown",
    },
    text: {
      score: Number.isFinite(text.score) ? text.score : 0,
      injection: text.hasInjection === true,
      exfiltration: text.hasExfiltration === true,
      obfuscated: text.obfuscated === true,
    },
    budget: {
      count: budget.count ?? 0,
      limit: budget.limit ?? 0,
      exceeded: budget.exceeded === true,
    },
  };
}
