import type { Annotation, BinaryOp, Expr, Program } from "./ast.js";
import type { Counterexample } from "./diagnostics.js";
import type { SmtExpr, SmtSort, SmtVar } from "./light-solver.js";
import { parse } from "./parser.js";
import {
  extractSpecLock,
  sha256Hex,
  type CanonicalEndpoint,
  type CanonicalExternFn,
  type CanonicalField,
  type CanonicalModel,
  type CanonicalPolicy,
  type CanonicalPred,
  type CanonicalSpec,
  type CanonicalState,
  type SpecLockFile,
} from "./spec-lock.js";
import {
  checkSmtWithMode,
  createLazyZ3Context,
  type Ctx,
  type SolverEngine,
  type SolverMode,
} from "./verifier.js";

export type DiffClassification =
  | "unchanged"
  | "equivalent"
  | "narrowing"
  | "widening"
  | "incomparable"
  | "added"
  | "removed"
  | "unknown";

export interface DiffItem {
  kind: "policy" | "invariant" | "state" | "taint" | "guardrail" | "extern";
  target: string;
  classification: DiffClassification;
  summary: string;
  wideningCounterexample?: Counterexample;
  narrowingCounterexample?: Counterexample;
  solver?: SolverEngine;
  oldDetail?: string;
  newDetail?: string;
}

export interface SpecDiffResult {
  ok: boolean;
  hasWidening: boolean;
  hasUnknown: boolean;
  oldFile: string;
  newFile: string;
  items: DiffItem[];
  counts: Record<DiffClassification, number>;
}

export interface DiffSpecsOptions {
  solver?: SolverMode;
}

type VarKind = "int" | "bool" | "string" | "id" | "list";

interface SmtVal {
  kind: VarKind;
  expr: SmtExpr;
}

interface ParsedPred {
  name: string;
  params: Array<{ name: string; type: string | null }>;
  body: Expr;
}

interface NormalizedSide {
  file: string;
  spec: CanonicalSpec;
}

const MAX_PRED_DEPTH = 16;
const MAX_PRED_EXPANSIONS = 2048;

const TAINT_ANNOTATIONS = new Set(["@pii", "@secret", "@untrusted"]);

const AUTH_USER_FIELDS: Readonly<Record<string, VarKind>> = {
  id: "id",
  role: "string",
  isActive: "bool",
  kind: "string",
  tenantId: "id",
  scopes: "list",
};

const AUTH_USER_NULLABLE: Readonly<Record<string, boolean>> = {
  id: false,
  role: false,
  isActive: false,
  kind: false,
  tenantId: true,
  scopes: true,
};

const DURATION_MULTIPLIERS_BIGINT: Readonly<Record<string, bigint>> = {
  ms: 1n,
  s: 1_000n,
  m: 60_000n,
  h: 3_600_000n,
  d: 86_400_000n,
};

const MAX_SAFE_DURATION_MS = BigInt(Number.MAX_SAFE_INTEGER);

function parseDurationMsSafe(per: string): bigint | undefined {
  const match = /^(\d+)(ms|s|m|h|d)$/.exec(per.trim());
  if (match === null) {
    return undefined;
  }
  const amountText = match[1];
  const unit = match[2];
  const multiplier = unit !== undefined ? DURATION_MULTIPLIERS_BIGINT[unit] : undefined;
  if (amountText === undefined || multiplier === undefined) {
    return undefined;
  }
  let amount: bigint;
  try {
    amount = BigInt(amountText);
  } catch {
    return undefined;
  }
  if (amount <= 0n) {
    return undefined;
  }
  const ms = amount * multiplier;
  if (ms <= 0n || ms > MAX_SAFE_DURATION_MS) {
    return undefined;
  }
  return ms;
}

function findDuplicateKeys<T>(
  entries: readonly T[],
  keyFn: (entry: T) => string,
): Set<string> {
  const seen = new Set<string>();
  const dups = new Set<string>();
  for (const entry of entries) {
    const key = keyFn(entry);
    if (seen.has(key)) {
      dups.add(key);
    } else {
      seen.add(key);
    }
  }
  return dups;
}

function cmpStr(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

class StringTable {
  private readonly toId = new Map<string, number>();
  private readonly toValue = new Map<number, string>();
  private nextId = 1;

  intern(value: string): number {
    const existing = this.toId.get(value);
    if (existing !== undefined) {
      return existing;
    }
    const id = this.nextId;
    this.nextId += 1;
    this.toId.set(value, id);
    this.toValue.set(id, value);
    return id;
  }

  decode(id: number): string {
    return this.toValue.get(id) ?? "other";
  }
}

function isSpecLockFile(input: SpecLockFile | Program): input is SpecLockFile {
  return "spec" in input && "hash" in input;
}

function normalizeInput(input: SpecLockFile | Program): NormalizedSide {
  if (isSpecLockFile(input)) {
    const expectedHash = sha256Hex(JSON.stringify(input.spec));
    if (expectedHash !== input.hash) {
      throw new Error(
        `Spec lock hash mismatch for '${input.file}': lock file integrity check failed.`,
      );
    }
    return { file: input.file, spec: input.spec };
  }
  const lock = extractSpecLock(input);
  return { file: lock.file, spec: lock.spec };
}

function isOptionType(typeStr: string): boolean {
  return /^Option<(.+)>$/.test(typeStr.trim());
}

function parseStateVariants(typeStr: string): string[] | undefined {
  let trimmed = typeStr.trim();
  const optionMatch = /^Option<(.+)>$/.exec(trimmed);
  if (optionMatch?.[1] !== undefined) {
    trimmed = optionMatch[1].trim();
  }
  const stateMatch = /^State<(.+)>$/.exec(trimmed);
  if (stateMatch?.[1] === undefined) {
    return undefined;
  }
  const variants = stateMatch[1]
    .split("|")
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  return variants.length > 0 ? variants : undefined;
}

function canonicalTypeToVarKind(typeStr: string): VarKind | undefined {
  const trimmed = typeStr.trim();
  const optionMatch = /^Option<(.+)>$/.exec(trimmed);
  if (optionMatch?.[1] !== undefined) {
    return canonicalTypeToVarKind(optionMatch[1]);
  }
  if (trimmed === "Int") return "int";
  if (trimmed === "Bool") return "bool";
  if (trimmed === "String") return "string";
  if (trimmed === "Id") return "id";
  if (/^State<(.+)>$/.test(trimmed)) return "string";
  return undefined;
}

function varKindToSmtSort(kind: VarKind): SmtSort {
  if (kind === "bool") return "bool";
  if (kind === "string") return "string";
  return "int";
}

function memberPathKey(expr: Expr): string | undefined {
  if (expr.kind === "IdentExpr") {
    return expr.name;
  }
  if (expr.kind === "MemberExpr") {
    const base = memberPathKey(expr.object);
    if (base === undefined) {
      return undefined;
    }
    return `${base}.${expr.property}`;
  }
  return undefined;
}

function canonicalExprKey(expr: Expr): string {
  switch (expr.kind) {
    case "IntLit":
      return `i:${expr.value}`;
    case "StringLit":
      return `s:${JSON.stringify(expr.value)}`;
    case "BoolLit":
      return `b:${expr.value}`;
    case "NullLit":
      return "null";
    case "IdentExpr":
      return `id:${expr.name}`;
    case "MemberExpr":
      return `m:${canonicalExprKey(expr.object)}.${expr.property}`;
    case "UnaryExpr":
      return `u:${expr.op}(${canonicalExprKey(expr.operand)})`;
    case "BinaryExpr":
      return `bin:${expr.op}(${canonicalExprKey(expr.left)},${canonicalExprKey(expr.right)})`;
    case "CallExpr":
      return `call:${canonicalExprKey(expr.callee)}(${expr.args.map(canonicalExprKey).join(",")})`;
    case "IndexExpr":
      return `idx:${canonicalExprKey(expr.object)}[${canonicalExprKey(expr.index)}]`;
    case "ListExpr":
      return `list:[${expr.elements.map(canonicalExprKey).join(",")}]`;
    case "ObjectExpr": {
      const props = [...expr.properties]
        .sort((a, b) => cmpStr(a.key, b.key))
        .map((p) => `${p.key}:${canonicalExprKey(p.value)}`)
        .join(",");
      return `obj:{${props}}`;
    }
  }
}

function parseCanonicalExpr(bodyText: string): Expr | undefined {
  const parsed = parse(`pred __expr() { ${bodyText} }`, "<diff>");
  if (parsed.diagnostics.length > 0) {
    return undefined;
  }
  if (parsed.program.declarations.length !== 1) {
    return undefined;
  }
  const decl = parsed.program.declarations[0];
  if (decl === undefined || decl.kind !== "PredDecl") {
    return undefined;
  }
  return decl.body;
}

function parseCanonicalAnnotation(annText: string): Annotation | undefined {
  const parsed = parse(`${annText}\nendpoint __ep() { }`, "<diff>");
  if (parsed.diagnostics.length > 0) {
    return undefined;
  }
  if (parsed.program.declarations.length !== 1) {
    return undefined;
  }
  const decl = parsed.program.declarations[0];
  if (
    decl === undefined ||
    decl.kind !== "EndpointDecl" ||
    decl.annotations.length !== 1
  ) {
    return undefined;
  }
  return decl.annotations[0];
}

function buildPredMap(
  preds: readonly CanonicalPred[] | undefined,
): { map: Map<string, ParsedPred>; invalidNames: Set<string>; duplicates: Set<string> } {
  const map = new Map<string, ParsedPred>();
  const invalidNames = new Set<string>();
  const duplicates = new Set<string>();
  if (preds === undefined) {
    return { map, invalidNames, duplicates };
  }
  const seen = new Set<string>();
  for (const pred of preds) {
    if (seen.has(pred.name)) {
      duplicates.add(pred.name);
      invalidNames.add(pred.name);
      map.delete(pred.name);
      continue;
    }
    seen.add(pred.name);
    const body = parseCanonicalExpr(pred.body);
    if (body === undefined) {
      invalidNames.add(pred.name);
      continue;
    }
    map.set(pred.name, { name: pred.name, params: pred.params, body });
  }
  return { map, invalidNames, duplicates };
}

function substituteExpr(expr: Expr, subst: ReadonlyMap<string, Expr>): Expr {
  switch (expr.kind) {
    case "IdentExpr": {
      const replacement = subst.get(expr.name);
      return replacement !== undefined ? replacement : expr;
    }
    case "MemberExpr":
      return {
        ...expr,
        object: substituteExpr(expr.object, subst),
      };
    case "UnaryExpr":
      return {
        ...expr,
        operand: substituteExpr(expr.operand, subst),
      };
    case "BinaryExpr":
      return {
        ...expr,
        left: substituteExpr(expr.left, subst),
        right: substituteExpr(expr.right, subst),
      };
    case "CallExpr":
      return {
        ...expr,
        callee: substituteExpr(expr.callee, subst),
        args: expr.args.map((arg) => substituteExpr(arg, subst)),
      };
    case "IndexExpr":
      return {
        ...expr,
        object: substituteExpr(expr.object, subst),
        index: substituteExpr(expr.index, subst),
      };
    case "ListExpr":
      return {
        ...expr,
        elements: expr.elements.map((el) => substituteExpr(el, subst)),
      };
    case "ObjectExpr":
      return {
        ...expr,
        properties: expr.properties.map((prop) => ({
          ...prop,
          value: substituteExpr(prop.value, subst),
        })),
      };
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return expr;
  }
}

type InlineResult =
  | { ok: true; expr: Expr }
  | { ok: false; reason: string };

function inlinePreds(
  expr: Expr,
  preds: ReadonlyMap<string, ParsedPred>,
  invalidPreds: ReadonlySet<string>,
  active: Set<string>,
  depth: number,
  budget: { remaining: number } = { remaining: MAX_PRED_EXPANSIONS },
): InlineResult {
  if (budget.remaining <= 0) {
    return {
      ok: false,
      reason: `Predicate expansion exceeded max budget (${MAX_PRED_EXPANSIONS}).`,
    };
  }
  budget.remaining -= 1;
  if (depth > MAX_PRED_DEPTH) {
    return { ok: false, reason: `Predicate expansion exceeded max depth (${MAX_PRED_DEPTH}).` };
  }

  switch (expr.kind) {
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
    case "IdentExpr":
      return { ok: true, expr };
    case "MemberExpr": {
      const obj = inlinePreds(expr.object, preds, invalidPreds, active, depth, budget);
      if (!obj.ok) return obj;
      return { ok: true, expr: { ...expr, object: obj.expr } };
    }
    case "UnaryExpr": {
      const op = inlinePreds(expr.operand, preds, invalidPreds, active, depth, budget);
      if (!op.ok) return op;
      return { ok: true, expr: { ...expr, operand: op.expr } };
    }
    case "BinaryExpr": {
      const left = inlinePreds(expr.left, preds, invalidPreds, active, depth, budget);
      if (!left.ok) return left;
      const right = inlinePreds(expr.right, preds, invalidPreds, active, depth, budget);
      if (!right.ok) return right;
      return { ok: true, expr: { ...expr, left: left.expr, right: right.expr } };
    }
    case "CallExpr": {
      if (expr.callee.kind !== "IdentExpr") {
        return { ok: false, reason: "Unsupported call expression in policy or invariant." };
      }
      const predName = expr.callee.name;
      if (invalidPreds.has(predName)) {
        return { ok: false, reason: `Predicate '${predName}' could not be parsed.` };
      }
      const pred = preds.get(predName);
      if (pred === undefined) {
        return { ok: false, reason: `Undefined predicate or unsupported call '${predName}'.` };
      }
      if (active.has(predName)) {
        return { ok: false, reason: `Recursive predicate cycle involving '${predName}'.` };
      }
      if (pred.params.length !== expr.args.length) {
        return {
          ok: false,
          reason: `Predicate '${predName}' called with ${expr.args.length} arg(s), expected ${pred.params.length}.`,
        };
      }
      const subst = new Map<string, Expr>();
      for (let i = 0; i < pred.params.length; i += 1) {
        const param = pred.params[i];
        const arg = expr.args[i];
        if (param === undefined || arg === undefined) continue;
        const inlinedArg = inlinePreds(arg, preds, invalidPreds, active, depth, budget);
        if (!inlinedArg.ok) return inlinedArg;
        subst.set(param.name, inlinedArg.expr);
      }
      const substituted = substituteExpr(pred.body, subst);
      active.add(predName);
      try {
        return inlinePreds(substituted, preds, invalidPreds, active, depth + 1, budget);
      } finally {
        active.delete(predName);
      }
    }
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
      return { ok: false, reason: `Unsupported expression kind '${expr.kind}'.` };
  }
}

interface SingleModelIndex {
  models: Map<string, Map<string, string>>;
  lowercaseModels: Map<string, string>;
}

interface ModelSchemaIndex extends SingleModelIndex {
  old: SingleModelIndex;
  new: SingleModelIndex;
}

function indexSingleModels(modelList: readonly CanonicalModel[]): SingleModelIndex {
  const models = new Map<string, Map<string, string>>();
  const lowercaseModels = new Map<string, string>();
  for (const model of modelList) {
    let fieldMap = models.get(model.name);
    if (fieldMap === undefined) {
      fieldMap = new Map<string, string>();
      models.set(model.name, fieldMap);
    }
    lowercaseModels.set(model.name.toLowerCase(), model.name);
    for (const field of model.fields) {
      fieldMap.set(field.name, field.type);
    }
  }
  return { models, lowercaseModels };
}

function buildModelSchemaIndex(
  oldModels: readonly CanonicalModel[],
  newModels: readonly CanonicalModel[],
): ModelSchemaIndex {
  const models = new Map<string, Map<string, string>>();
  const lowercaseModels = new Map<string, string>();

  const register = (modelList: readonly CanonicalModel[]): void => {
    for (const model of modelList) {
      let fieldMap = models.get(model.name);
      if (fieldMap === undefined) {
        fieldMap = new Map<string, string>();
        models.set(model.name, fieldMap);
      }
      lowercaseModels.set(model.name.toLowerCase(), model.name);
      for (const field of model.fields) {
        fieldMap.set(field.name, field.type);
      }
    }
  };

  register(oldModels);
  register(newModels);
  return {
    models,
    lowercaseModels,
    old: indexSingleModels(oldModels),
    new: indexSingleModels(newModels),
  };
}

function kindsCompatible(a: VarKind, b: VarKind): boolean {
  if (a === b) return true;
  if ((a === "int" && b === "id") || (a === "id" && b === "int")) return true;
  return false;
}

function mergeVarKind(a: VarKind, b: VarKind): VarKind {
  if (a === b) return a;
  if ((a === "int" && b === "id") || (a === "id" && b === "int")) return "id";
  return a;
}

type KindInferResult =
  | { ok: true; kinds: Map<string, VarKind> }
  | { ok: false; reason: string };

function inferVarKinds(
  exprs: readonly Expr[],
  schemaHints: ReadonlyMap<string, VarKind>,
  displayMap: ReadonlyMap<string, string>,
): KindInferResult {
  const kinds = new Map<string, VarKind>();
  const eqPairs: Array<readonly [string, string]> = [];
  const allPaths = new Set<string>();

  const formatPath = (key: string): string => remapDisplayPath(key, displayMap);

  const assign = (key: string, kind: VarKind): string | null => {
    const existing = kinds.get(key);
    if (existing === undefined) {
      kinds.set(key, kind);
      return null;
    }
    if (!kindsCompatible(existing, kind)) {
      return `Conflicting types for '${formatPath(key)}' (${existing} vs ${kind}).`;
    }
    kinds.set(key, mergeVarKind(existing, kind));
    return null;
  };

  const visit = (expr: Expr, expected?: VarKind): string | null => {
    switch (expr.kind) {
      case "IntLit":
        if (!Number.isSafeInteger(expr.value)) {
          return `Integer literal '${expr.raw}' exceeds safe integer range.`;
        }
        return null;
      case "BoolLit":
      case "StringLit":
      case "NullLit":
        return null;
      case "IdentExpr":
      case "MemberExpr": {
        const key = memberPathKey(expr);
        if (key === undefined) {
          return "Unsupported dynamic member access expression.";
        }
        allPaths.add(key);
        const hint = schemaHints.get(key);
        if (hint !== undefined) {
          const err = assign(key, hint);
          if (err !== null) return err;
        }
        if (expected !== undefined) {
          const err = assign(key, expected);
          if (err !== null) return err;
        }
        return null;
      }
      case "UnaryExpr":
        if (expr.op === "!") {
          return visit(expr.operand, "bool");
        }
        if (expr.op === "-") {
          return visit(expr.operand, "int");
        }
        return `Unsupported unary operator '${expr.op}'.`;
      case "BinaryExpr": {
        const op: BinaryOp = expr.op;
        if (op === "&&" || op === "||") {
          return visit(expr.left, "bool") ?? visit(expr.right, "bool");
        }
        if (op === "+" || op === "-" || op === "*" || op === "/" || op === "<" || op === "<=" || op === ">" || op === ">=") {
          return visit(expr.left, "int") ?? visit(expr.right, "int");
        }
        if (op === "==" || op === "!=") {
          if (expr.left.kind === "NullLit" || expr.right.kind === "NullLit") {
            const other = expr.left.kind === "NullLit" ? expr.right : expr.left;
            if (other.kind === "NullLit") {
              return null;
            }
            const otherKey = memberPathKey(other);
            if (otherKey === undefined) {
              return "Null comparison is only supported on identifiers and member paths.";
            }
            allPaths.add(otherKey);
            const hint = schemaHints.get(otherKey);
            if (hint !== undefined) {
              return assign(otherKey, hint);
            }
            return null;
          }

          const leftKey = memberPathKey(expr.left);
          const rightKey = memberPathKey(expr.right);
          const leftLitKind = literalKind(expr.left);
          const rightLitKind = literalKind(expr.right);

          const errLeft = visit(expr.left, rightLitKind);
          if (errLeft !== null) return errLeft;
          const errRight = visit(expr.right, leftLitKind);
          if (errRight !== null) return errRight;

          if (leftKey !== undefined && rightKey !== undefined) {
            eqPairs.push([leftKey, rightKey]);
          }
          return null;
        }
        return `Unsupported binary operator '${String(op)}'.`;
      }
      case "CallExpr":
        return expr.callee.kind === "IdentExpr"
          ? `Unsupported call '${expr.callee.name}'.`
          : "Unsupported call expression.";
      case "IndexExpr":
      case "ListExpr":
      case "ObjectExpr":
        return `Unsupported expression kind '${expr.kind}'.`;
    }
  };

  for (const expr of exprs) {
    const err = visit(expr, "bool");
    if (err !== null) {
      return { ok: false, reason: err };
    }
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const [leftKey, rightKey] of eqPairs) {
      const lk = kinds.get(leftKey);
      const rk = kinds.get(rightKey);
      if (lk !== undefined && rk !== undefined) {
        if (!kindsCompatible(lk, rk)) {
          return {
            ok: false,
            reason: `Incompatible comparison between '${formatPath(leftKey)}' (${lk}) and '${formatPath(rightKey)}' (${rk}).`,
          };
        }
        const merged = mergeVarKind(lk, rk);
        if (merged !== lk) {
          kinds.set(leftKey, merged);
          changed = true;
        }
        if (merged !== rk) {
          kinds.set(rightKey, merged);
          changed = true;
        }
      } else if (lk !== undefined) {
        kinds.set(rightKey, lk);
        changed = true;
      } else if (rk !== undefined) {
        kinds.set(leftKey, rk);
        changed = true;
      }
    }
  }

  // Fallback for unconstrained paths compared only to each other or to null
  for (const pathKey of allPaths) {
    if (!kinds.has(pathKey)) {
      kinds.set(pathKey, "id");
    }
  }

  return { ok: true, kinds };
}

function literalKind(expr: Expr): VarKind | undefined {
  switch (expr.kind) {
    case "IntLit":
      return "int";
    case "StringLit":
      return "string";
    case "BoolLit":
      return "bool";
    default:
      return undefined;
  }
}

type TranslateResult =
  | { ok: true; val: SmtVal }
  | { ok: false; reason: string };

function collectNullCheckedPaths(
  exprs: readonly Expr[],
  nullableHints: ReadonlyMap<string, boolean>,
): Set<string> {
  const out = new Set<string>();
  const visit = (expr: Expr): void => {
    switch (expr.kind) {
      case "BinaryExpr":
        if (
          (expr.op === "==" || expr.op === "!=") &&
          (expr.left.kind === "NullLit" || expr.right.kind === "NullLit") &&
          !(expr.left.kind === "NullLit" && expr.right.kind === "NullLit")
        ) {
          const other = expr.left.kind === "NullLit" ? expr.right : expr.left;
          const key = memberPathKey(other);
          if (key !== undefined && nullableHints.get(key) !== false) {
            out.add(key);
          }
          return;
        }
        visit(expr.left);
        visit(expr.right);
        return;
      case "UnaryExpr":
        visit(expr.operand);
        return;
      case "MemberExpr":
        visit(expr.object);
        return;
      case "CallExpr":
        visit(expr.callee);
        for (const arg of expr.args) visit(arg);
        return;
      case "IndexExpr":
        visit(expr.object);
        visit(expr.index);
        return;
      case "ListExpr":
        for (const el of expr.elements) visit(el);
        return;
      case "ObjectExpr":
        for (const prop of expr.properties) visit(prop.value);
        return;
      case "IntLit":
      case "StringLit":
      case "BoolLit":
      case "NullLit":
      case "IdentExpr":
        return;
    }
  };
  for (const expr of exprs) {
    visit(expr);
  }
  return out;
}

function translateExpr(
  expr: Expr,
  kinds: ReadonlyMap<string, VarKind>,
  nullableHints: ReadonlyMap<string, boolean>,
  nullCheckedPaths: ReadonlySet<string>,
  strings: StringTable,
  vars: SmtVar[],
  declared: Set<string>,
): TranslateResult {
  const ensureVar = (name: string, sort: SmtSort): SmtExpr => {
    if (!declared.has(name)) {
      declared.add(name);
      vars.push({ name, sort });
    }
    return { kind: "var", name, sort };
  };

  const pathIsNullable = (candidate: Expr): string | undefined => {
    const key = memberPathKey(candidate);
    if (
      key !== undefined &&
      (nullableHints.get(key) === true || nullCheckedPaths.has(key))
    ) {
      return key;
    }
    return undefined;
  };

  switch (expr.kind) {
    case "IntLit":
      if (!Number.isSafeInteger(expr.value)) {
        return { ok: false, reason: `Integer literal '${expr.raw}' exceeds safe integer range.` };
      }
      return { ok: true, val: { kind: "int", expr: { kind: "intLit", value: expr.value } } };
    case "BoolLit":
      return { ok: true, val: { kind: "bool", expr: { kind: "boolLit", value: expr.value } } };
    case "StringLit":
      return {
        ok: true,
        val: { kind: "string", expr: { kind: "intLit", value: strings.intern(expr.value) } },
      };
    case "NullLit":
      return { ok: false, reason: "Null literal is only supported with '==' or '!='." };
    case "IdentExpr":
    case "MemberExpr": {
      const key = memberPathKey(expr);
      if (key === undefined) {
        return { ok: false, reason: "Unsupported dynamic member access." };
      }
      const kind = kinds.get(key) ?? "id";
      if (kind === "list") {
        return { ok: false, reason: `Unsupported list expression '${key}' outside null check.` };
      }
      const sort = varKindToSmtSort(kind);
      return { ok: true, val: { kind, expr: ensureVar(key, sort) } };
    }
    case "UnaryExpr": {
      const inner = translateExpr(
        expr.operand,
        kinds,
        nullableHints,
        nullCheckedPaths,
        strings,
        vars,
        declared,
      );
      if (!inner.ok) return inner;
      if (expr.op === "!") {
        if (inner.val.kind !== "bool") {
          return { ok: false, reason: "Logical '!' requires a Bool operand." };
        }
        return { ok: true, val: { kind: "bool", expr: { kind: "not", operand: inner.val.expr } } };
      }
      if (expr.op === "-") {
        if (inner.val.kind !== "int" && inner.val.kind !== "id") {
          return { ok: false, reason: "Unary '-' requires an Int operand." };
        }
        return {
          ok: true,
          val: {
            kind: "int",
            expr: { kind: "sub", left: { kind: "intLit", value: 0 }, right: inner.val.expr },
          },
        };
      }
      return { ok: false, reason: `Unsupported unary operator '${expr.op}'.` };
    }
    case "BinaryExpr": {
      const op = expr.op;
      if (op === "==" || op === "!=") {
        if (expr.left.kind === "NullLit" || expr.right.kind === "NullLit") {
          if (expr.left.kind === "NullLit" && expr.right.kind === "NullLit") {
            return { ok: true, val: { kind: "bool", expr: { kind: "boolLit", value: op === "==" } } };
          }
          const other = expr.left.kind === "NullLit" ? expr.right : expr.left;
          const key = memberPathKey(other);
          if (key === undefined) {
            return { ok: false, reason: "Null check is only supported on paths." };
          }
          if (nullableHints.get(key) === false) {
            return { ok: true, val: { kind: "bool", expr: { kind: "boolLit", value: op === "!=" } } };
          }
          const isNullVar = ensureVar(`null:${key}`, "bool");
          return {
            ok: true,
            val: {
              kind: "bool",
              expr: op === "==" ? isNullVar : { kind: "not", operand: isNullVar },
            },
          };
        }
      }

      const left = translateExpr(
        expr.left,
        kinds,
        nullableHints,
        nullCheckedPaths,
        strings,
        vars,
        declared,
      );
      if (!left.ok) return left;
      const right = translateExpr(
        expr.right,
        kinds,
        nullableHints,
        nullCheckedPaths,
        strings,
        vars,
        declared,
      );
      if (!right.ok) return right;

      if (op === "&&" || op === "||") {
        if (left.val.kind !== "bool" || right.val.kind !== "bool") {
          return { ok: false, reason: `Operator '${op}' requires Bool operands.` };
        }
        return {
          ok: true,
          val: {
            kind: "bool",
            expr: {
              kind: op === "&&" ? "and" : "or",
              operands: [left.val.expr, right.val.expr],
            },
          },
        };
      }

      if (op === "==" || op === "!=") {
        const lSort = varKindToSmtSort(left.val.kind);
        const rSort = varKindToSmtSort(right.val.kind);
        if (lSort !== rSort) {
          return { ok: false, reason: `Incompatible equality sorts (${lSort} vs ${rSort}).` };
        }
        const lk = pathIsNullable(expr.left);
        const rk = pathIsNullable(expr.right);
        const valEq: SmtExpr = {
          kind: "eq",
          left: left.val.expr,
          right: right.val.expr,
        };
        let eqExpr: SmtExpr;
        if (lk !== undefined && rk !== undefined) {
          const ln = ensureVar(`null:${lk}`, "bool");
          const rn = ensureVar(`null:${rk}`, "bool");
          eqExpr = {
            kind: "or",
            operands: [
              { kind: "and", operands: [ln, rn] },
              {
                kind: "and",
                operands: [
                  { kind: "not", operand: ln },
                  { kind: "not", operand: rn },
                  valEq,
                ],
              },
            ],
          };
        } else if (lk !== undefined) {
          const ln = ensureVar(`null:${lk}`, "bool");
          eqExpr = {
            kind: "and",
            operands: [{ kind: "not", operand: ln }, valEq],
          };
        } else if (rk !== undefined) {
          const rn = ensureVar(`null:${rk}`, "bool");
          eqExpr = {
            kind: "and",
            operands: [{ kind: "not", operand: rn }, valEq],
          };
        } else {
          eqExpr = {
            kind: op === "==" ? "eq" : "neq",
            left: left.val.expr,
            right: right.val.expr,
          };
          return { ok: true, val: { kind: "bool", expr: eqExpr } };
        }
        return {
          ok: true,
          val: {
            kind: "bool",
            expr: op === "==" ? eqExpr : { kind: "not", operand: eqExpr },
          },
        };
      }

      if (op === "<" || op === "<=" || op === ">" || op === ">=") {
        if (
          varKindToSmtSort(left.val.kind) !== "int" ||
          varKindToSmtSort(right.val.kind) !== "int"
        ) {
          return { ok: false, reason: `Comparison '${op}' requires numeric operands.` };
        }
        const kind =
          op === "<" ? "lt" : op === "<=" ? "lte" : op === ">" ? "gt" : "gte";
        return {
          ok: true,
          val: {
            kind: "bool",
            expr: { kind, left: left.val.expr, right: right.val.expr },
          },
        };
      }

      if (op === "+" || op === "-" || op === "*" || op === "/") {
        if (
          varKindToSmtSort(left.val.kind) !== "int" ||
          varKindToSmtSort(right.val.kind) !== "int"
        ) {
          return { ok: false, reason: `Arithmetic '${op}' requires numeric operands.` };
        }
        const kind =
          op === "+" ? "add" : op === "-" ? "sub" : op === "*" ? "mul" : "div";
        return {
          ok: true,
          val: {
            kind: "int",
            expr: { kind, left: left.val.expr, right: right.val.expr },
          },
        };
      }

      return { ok: false, reason: `Unsupported binary operator '${String(op)}'.` };
    }
    case "CallExpr":
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
      return { ok: false, reason: `Unsupported expression kind '${expr.kind}'.` };
  }
}

function remapDisplayPath(
  pathKey: string,
  displayMap: ReadonlyMap<string, string>,
): string {
  const dotIdx = pathKey.indexOf(".");
  if (dotIdx === -1) {
    return displayMap.get(pathKey) ?? pathKey;
  }
  const head = pathKey.slice(0, dotIdx);
  const rest = pathKey.slice(dotIdx);
  const mappedHead = displayMap.get(head);
  return mappedHead !== undefined ? `${mappedHead}${rest}` : pathKey;
}

function decodeCounterexample(
  model: Record<string, number | boolean>,
  vars: readonly SmtVar[],
  strings: StringTable,
  displayMap: ReadonlyMap<string, string>,
): Counterexample {
  const out: Counterexample = {};
  for (const v of vars) {
    if (v.name.startsWith("null:")) {
      continue;
    }
    const raw = model[v.name];
    if (raw === undefined) {
      continue;
    }
    const displayKey = remapDisplayPath(v.name, displayMap);
    if (v.sort === "string" && typeof raw === "number") {
      out[displayKey] = strings.decode(raw);
    } else {
      out[displayKey] = raw;
    }
  }
  for (const v of vars) {
    if (!v.name.startsWith("null:")) {
      continue;
    }
    const raw = model[v.name];
    if (raw === true) {
      const displayKey = remapDisplayPath(v.name.slice("null:".length), displayMap);
      out[displayKey] = "null";
    }
  }
  return out;
}

interface PolicySchemaMetadata {
  hints: Map<string, VarKind>;
  nullableHints: Map<string, boolean>;
  oldNullableHints: Map<string, boolean>;
  newNullableHints: Map<string, boolean>;
  conflictingKinds: Map<string, string>;
  oldStateDomains: Map<string, string[]>;
  newStateDomains: Map<string, string[]>;
}

function collectExprMemberPaths(exprs: readonly Expr[]): Set<string> {
  const out = new Set<string>();
  const visit = (expr: Expr): void => {
    switch (expr.kind) {
      case "IdentExpr":
      case "MemberExpr": {
        const key = memberPathKey(expr);
        if (key !== undefined) {
          out.add(key);
          return;
        }
        if (expr.kind === "MemberExpr") {
          visit(expr.object);
        }
        return;
      }
      case "UnaryExpr":
        visit(expr.operand);
        return;
      case "BinaryExpr":
        visit(expr.left);
        visit(expr.right);
        return;
      case "CallExpr":
        visit(expr.callee);
        for (const arg of expr.args) visit(arg);
        return;
      case "IndexExpr":
        visit(expr.object);
        visit(expr.index);
        return;
      case "ListExpr":
        for (const el of expr.elements) visit(el);
        return;
      case "ObjectExpr":
        for (const prop of expr.properties) visit(prop.value);
        return;
      case "IntLit":
      case "StringLit":
      case "BoolLit":
      case "NullLit":
        return;
    }
  };
  for (const expr of exprs) {
    visit(expr);
  }
  return out;
}

function nullableMapsEqual(
  a: ReadonlyMap<string, boolean>,
  b: ReadonlyMap<string, boolean>,
): boolean {
  if (a.size !== b.size) {
    return false;
  }
  for (const [k, v] of a) {
    if (b.get(k) !== v) {
      return false;
    }
  }
  return true;
}

function populateSideStateDomains(
  slot: string,
  targetModel: string,
  sideIndex: SingleModelIndex,
  out: Map<string, string[]>,
): void {
  const fields = sideIndex.models.get(targetModel);
  if (fields === undefined) return;
  for (const [fieldName, fieldType] of fields) {
    const variants = parseStateVariants(fieldType);
    if (variants !== undefined) {
      out.set(`${slot}.${fieldName}`, variants);
    }
  }
}

function buildPolicySchemaHints(
  oldPolicy: CanonicalPolicy,
  newPolicy: CanonicalPolicy,
  schema: ModelSchemaIndex,
): PolicySchemaMetadata {
  const hints = new Map<string, VarKind>();
  const nullableHints = new Map<string, boolean>();
  const oldNullableHints = new Map<string, boolean>();
  const newNullableHints = new Map<string, boolean>();
  const conflictingKinds = new Map<string, string>();
  const oldStateDomains = new Map<string, string[]>();
  const newStateDomains = new Map<string, string[]>();
  const modelName = oldPolicy.modelName;
  const paramCount = oldPolicy.params.length;

  const populateFields = (slot: string, fields: Readonly<Record<string, VarKind>>): void => {
    for (const [fieldName, kind] of Object.entries(fields)) {
      const pathKey = `${slot}.${fieldName}`;
      hints.set(pathKey, kind);
      const isNullable = AUTH_USER_NULLABLE[fieldName];
      if (isNullable !== undefined) {
        nullableHints.set(pathKey, isNullable);
        oldNullableHints.set(pathKey, isNullable);
        newNullableHints.set(pathKey, isNullable);
      }
    }
  };

  const populateModelFields = (slot: string, targetModel: string): void => {
    const oldFields = schema.old.models.get(targetModel);
    const newFields = schema.new.models.get(targetModel);
    const fieldNames = new Set<string>();
    if (oldFields !== undefined) {
      for (const fieldName of oldFields.keys()) fieldNames.add(fieldName);
    }
    if (newFields !== undefined) {
      for (const fieldName of newFields.keys()) fieldNames.add(fieldName);
    }
    for (const fieldName of fieldNames) {
      const pathKey = `${slot}.${fieldName}`;
      const oldType = oldFields?.get(fieldName);
      const newType = newFields?.get(fieldName);
      const ok = oldType !== undefined ? canonicalTypeToVarKind(oldType) : undefined;
      const nk = newType !== undefined ? canonicalTypeToVarKind(newType) : undefined;
      if (ok !== undefined && nk !== undefined && !kindsCompatible(ok, nk)) {
        conflictingKinds.set(
          pathKey,
          `Incompatible field type change on '${targetModel}.${fieldName}' (${oldType} -> ${newType}).`,
        );
      }
      const effectiveKind = nk ?? ok;
      if (effectiveKind !== undefined) {
        hints.set(pathKey, effectiveKind);
      }
      const oldNullable = oldType !== undefined ? isOptionType(oldType) : undefined;
      const newNullable = newType !== undefined ? isOptionType(newType) : undefined;
      if (oldNullable !== undefined) {
        oldNullableHints.set(pathKey, oldNullable);
      }
      if (newNullable !== undefined) {
        newNullableHints.set(pathKey, newNullable);
      }
      if (oldNullable !== undefined || newNullable !== undefined) {
        nullableHints.set(pathKey, Boolean(oldNullable) || Boolean(newNullable));
      }
    }
  };

  const resolveSideModel = (
    i: number,
    declaredType: string | null,
    candidateName: string,
    sideIndex: SingleModelIndex,
    sideModelName: string,
  ): string | undefined => {
    if (declaredType === "AuthUser") {
      return undefined;
    }
    if (declaredType !== null) {
      return sideIndex.models.has(declaredType) ? declaredType : undefined;
    }
    if (i === 0) {
      return undefined;
    }
    if (i === 1 && sideIndex.models.has(sideModelName)) {
      return sideModelName;
    }
    return sideIndex.lowercaseModels.get(candidateName);
  };

  for (let i = 0; i < paramCount; i += 1) {
    const slot = `__p${i}`;
    const oldParam = oldPolicy.params[i];
    const newParam = newPolicy.params[i];
    const oldType = oldParam?.type ?? null;
    const newType = newParam?.type ?? null;
    const oldCandidateName = (oldParam?.name ?? "").toLowerCase();
    const newCandidateName = (newParam?.name ?? "").toLowerCase();

    const oldTargetModel = resolveSideModel(
      i,
      oldType,
      oldCandidateName,
      schema.old,
      oldPolicy.modelName,
    );
    if (oldTargetModel !== undefined) {
      populateSideStateDomains(slot, oldTargetModel, schema.old, oldStateDomains);
    }

    const newTargetModel = resolveSideModel(
      i,
      newType,
      newCandidateName,
      schema.new,
      newPolicy.modelName,
    );
    if (newTargetModel !== undefined) {
      populateSideStateDomains(slot, newTargetModel, schema.new, newStateDomains);
    }

    const isUntypedAuthAlias = (name: string): boolean =>
      name === "actor" || name === "user" || name === "caller" || name === "viewer";
    const oldIsAuthUser =
      oldType === "AuthUser" ||
      (oldType === null &&
        oldTargetModel === undefined &&
        (i === 0 || isUntypedAuthAlias(oldCandidateName)));
    const newIsAuthUser =
      newType === "AuthUser" ||
      (newType === null &&
        newTargetModel === undefined &&
        (i === 0 || isUntypedAuthAlias(newCandidateName)));

    if (
      (oldIsAuthUser && newTargetModel !== undefined) ||
      (newIsAuthUser && oldTargetModel !== undefined)
    ) {
      conflictingKinds.set(
        slot,
        `Incompatible policy parameter kind change on position ${i} (${oldIsAuthUser ? "AuthUser" : (oldTargetModel ?? "untyped")} -> ${newIsAuthUser ? "AuthUser" : (newTargetModel ?? "untyped")}).`,
      );
      continue;
    }

    if (oldType === "AuthUser" || newType === "AuthUser") {
      if (oldType !== null && newType !== null && oldType !== newType) {
        conflictingKinds.set(
          slot,
          `Incompatible policy parameter type change on position ${i} (${oldType} -> ${newType}).`,
        );
      }
      populateFields(slot, AUTH_USER_FIELDS);
      continue;
    }

    if (oldTargetModel !== undefined || newTargetModel !== undefined) {
      if (oldTargetModel !== newTargetModel) {
        conflictingKinds.set(
          slot,
          `Incompatible policy parameter model change on position ${i} (${oldTargetModel ?? oldType ?? "untyped"} -> ${newTargetModel ?? newType ?? "untyped"}).`,
        );
      }
      const targetModel = newTargetModel ?? oldTargetModel;
      if (targetModel !== undefined) {
        populateModelFields(slot, targetModel);
      }
      continue;
    }

    if (i === 0 || isUntypedAuthAlias(newCandidateName)) {
      populateFields(slot, AUTH_USER_FIELDS);
      continue;
    }
    if (i === 1 && schema.models.has(modelName)) {
      populateModelFields(slot, modelName);
      continue;
    }
    const matchedModel = schema.lowercaseModels.get(newCandidateName);
    if (matchedModel !== undefined) {
      populateModelFields(slot, matchedModel);
    }
  }

  return {
    hints,
    nullableHints,
    oldNullableHints,
    newNullableHints,
    conflictingKinds,
    oldStateDomains,
    newStateDomains,
  };
}

interface InvariantSchemaMetadata {
  hints: Map<string, VarKind>;
  nullableHints: Map<string, boolean>;
  oldNullableHints: Map<string, boolean>;
  newNullableHints: Map<string, boolean>;
  conflictingKinds: Map<string, string>;
  oldStateDomains: Map<string, string[]>;
  newStateDomains: Map<string, string[]>;
}

function buildInvariantSchemaHints(
  modelName: string,
  schema: ModelSchemaIndex,
): InvariantSchemaMetadata {
  const hints = new Map<string, VarKind>();
  const nullableHints = new Map<string, boolean>();
  const oldNullableHints = new Map<string, boolean>();
  const newNullableHints = new Map<string, boolean>();
  const conflictingKinds = new Map<string, string>();
  const oldStateDomains = new Map<string, string[]>();
  const newStateDomains = new Map<string, string[]>();

  const oldFields = schema.old.models.get(modelName);
  const newFields = schema.new.models.get(modelName);
  const fieldNames = new Set<string>();
  if (oldFields !== undefined) {
    for (const fieldName of oldFields.keys()) fieldNames.add(fieldName);
  }
  if (newFields !== undefined) {
    for (const fieldName of newFields.keys()) fieldNames.add(fieldName);
  }
  for (const fieldName of fieldNames) {
    const oldType = oldFields?.get(fieldName);
    const newType = newFields?.get(fieldName);
    const ok = oldType !== undefined ? canonicalTypeToVarKind(oldType) : undefined;
    const nk = newType !== undefined ? canonicalTypeToVarKind(newType) : undefined;
    if (ok !== undefined && nk !== undefined && !kindsCompatible(ok, nk)) {
      conflictingKinds.set(
        fieldName,
        `Incompatible field type change on '${modelName}.${fieldName}' (${oldType} -> ${newType}).`,
      );
    }
    const effectiveKind = nk ?? ok;
    if (effectiveKind !== undefined) {
      hints.set(fieldName, effectiveKind);
    }
    const oldNullable = oldType !== undefined ? isOptionType(oldType) : undefined;
    const newNullable = newType !== undefined ? isOptionType(newType) : undefined;
    if (oldNullable !== undefined) {
      oldNullableHints.set(fieldName, oldNullable);
    }
    if (newNullable !== undefined) {
      newNullableHints.set(fieldName, newNullable);
    }
    if (oldNullable !== undefined || newNullable !== undefined) {
      nullableHints.set(fieldName, Boolean(oldNullable) || Boolean(newNullable));
    }
    if (oldType !== undefined) {
      const variants = parseStateVariants(oldType);
      if (variants !== undefined) oldStateDomains.set(fieldName, variants);
    }
    if (newType !== undefined) {
      const variants = parseStateVariants(newType);
      if (variants !== undefined) newStateDomains.set(fieldName, variants);
    }
  }
  return {
    hints,
    nullableHints,
    oldNullableHints,
    newNullableHints,
    conflictingKinds,
    oldStateDomains,
    newStateDomains,
  };
}

function buildDomainConstraints(
  declared: ReadonlySet<string>,
  stateDomains: ReadonlyMap<string, string[]>,
  sideNullableHints: ReadonlyMap<string, boolean>,
  strings: StringTable,
): SmtExpr[] {
  const constraints: SmtExpr[] = [];
  for (const name of declared) {
    if (name.startsWith("null:")) {
      const path = name.slice("null:".length);
      if (sideNullableHints.get(path) === false) {
        constraints.push({
          kind: "not",
          operand: { kind: "var", name, sort: "bool" },
        });
      }
      continue;
    }
    const variants = stateDomains.get(name);
    if (variants === undefined || variants.length === 0) continue;
    const vExpr: SmtExpr = { kind: "var", name, sort: "string" };
    const disjuncts: SmtExpr[] = variants.map((variant) => ({
      kind: "eq",
      left: vExpr,
      right: { kind: "intLit", value: strings.intern(variant) },
    }));
    const nullName = `null:${name}`;
    if (declared.has(nullName) && sideNullableHints.get(name) !== false) {
      disjuncts.unshift({ kind: "var", name: nullName, sort: "bool" });
    }
    if (disjuncts.length === 1) {
      constraints.push(disjuncts[0]!);
    } else {
      constraints.push({ kind: "or", operands: disjuncts });
    }
  }
  return constraints;
}

function renameParamsToSlots(
  expr: Expr,
  params: ReadonlyArray<{ name: string; type: string | null }>,
): Expr {
  const subst = new Map<string, Expr>();
  for (let i = 0; i < params.length; i += 1) {
    const p = params[i];
    if (p === undefined) continue;
    subst.set(p.name, {
      kind: "IdentExpr",
      name: `__p${i}`,
      span: expr.span,
    });
  }
  return substituteExpr(expr, subst);
}

async function compareBooleanExpressions(params: {
  kind: "policy" | "invariant" | "guardrail" | "extern";
  target: string;
  oldExpr: Expr;
  newExpr: Expr;
  exactParamsMatch: boolean;
  schemaHints: ReadonlyMap<string, VarKind>;
  nullableHints: ReadonlyMap<string, boolean>;
  oldNullableHints: ReadonlyMap<string, boolean>;
  newNullableHints: ReadonlyMap<string, boolean>;
  conflictingKinds: ReadonlyMap<string, string>;
  oldStateDomains: ReadonlyMap<string, string[]>;
  newStateDomains: ReadonlyMap<string, string[]>;
  displayMap: ReadonlyMap<string, string>;
  solverMode: SolverMode;
  getZ3Ctx: () => Promise<Ctx>;
  oldDetail: string;
  newDetail: string;
}): Promise<DiffItem> {
  const {
    kind,
    target,
    oldExpr,
    newExpr,
    exactParamsMatch,
    schemaHints,
    nullableHints,
    oldNullableHints,
    newNullableHints,
    conflictingKinds,
    oldStateDomains,
    newStateDomains,
    displayMap,
    solverMode,
    getZ3Ctx,
    oldDetail,
    newDetail,
  } = params;

  const referencedPaths = collectExprMemberPaths([oldExpr, newExpr]);
  for (const refPath of referencedPaths) {
    const rootSegment = refPath.split(".")[0];
    const conflictReason =
      conflictingKinds.get(refPath) ??
      (rootSegment !== undefined ? conflictingKinds.get(rootSegment) : undefined);
    if (conflictReason !== undefined) {
      return {
        kind,
        target,
        classification: "unknown",
        summary: `Could not prove relationship for '${target}': ${conflictReason}`,
        oldDetail,
        newDetail,
      };
    }
  }

  if (
    exactParamsMatch &&
    canonicalExprKey(oldExpr) === canonicalExprKey(newExpr) &&
    nullableMapsEqual(oldNullableHints, newNullableHints) &&
    oldStateDomains.size === newStateDomains.size &&
    [...oldStateDomains.entries()].every(
      ([k, v]) => newStateDomains.get(k)?.join("|") === v.join("|"),
    )
  ) {
    return {
      kind,
      target,
      classification: "unchanged",
      summary: `${kind === "policy" ? "Policy" : "Invariant"} '${target}' is unchanged.`,
      oldDetail,
      newDetail,
    };
  }

  const inferred = inferVarKinds([oldExpr, newExpr], schemaHints, displayMap);
  if (!inferred.ok) {
    return {
      kind,
      target,
      classification: "unknown",
      summary: `Could not prove relationship for '${target}': ${inferred.reason}`,
      oldDetail,
      newDetail,
    };
  }

  const nullCheckedPaths = collectNullCheckedPaths([oldExpr, newExpr], nullableHints);
  const strings = new StringTable();
  const vars: SmtVar[] = [];
  const declared = new Set<string>();

  const oldSmt = translateExpr(
    oldExpr,
    inferred.kinds,
    nullableHints,
    nullCheckedPaths,
    strings,
    vars,
    declared,
  );
  if (!oldSmt.ok) {
    return {
      kind,
      target,
      classification: "unknown",
      summary: `Could not translate old '${target}': ${oldSmt.reason}`,
      oldDetail,
      newDetail,
    };
  }
  const newSmt = translateExpr(
    newExpr,
    inferred.kinds,
    nullableHints,
    nullCheckedPaths,
    strings,
    vars,
    declared,
  );
  if (!newSmt.ok) {
    return {
      kind,
      target,
      classification: "unknown",
      summary: `Could not translate new '${target}': ${newSmt.reason}`,
      oldDetail,
      newDetail,
    };
  }
  if (oldSmt.val.kind !== "bool" || newSmt.val.kind !== "bool") {
    return {
      kind,
      target,
      classification: "unknown",
      summary: `Expression for '${target}' must evaluate to Bool.`,
      oldDetail,
      newDetail,
    };
  }

  const oldDomainExprs = buildDomainConstraints(
    declared,
    oldStateDomains,
    oldNullableHints,
    strings,
  );
  const newDomainExprs = buildDomainConstraints(
    declared,
    newStateDomains,
    newNullableHints,
    strings,
  );

  const oldWithDomain: SmtExpr =
    oldDomainExprs.length > 0
      ? { kind: "and", operands: [...oldDomainExprs, oldSmt.val.expr] }
      : oldSmt.val.expr;
  const newWithDomain: SmtExpr =
    newDomainExprs.length > 0
      ? { kind: "and", operands: [...newDomainExprs, newSmt.val.expr] }
      : newSmt.val.expr;

  const wideningCheck = await checkSmtWithMode(
    vars,
    [...newDomainExprs, newSmt.val.expr, { kind: "not", operand: oldWithDomain }],
    solverMode,
    getZ3Ctx,
  );
  const narrowingCheck = await checkSmtWithMode(
    vars,
    [...oldDomainExprs, oldSmt.val.expr, { kind: "not", operand: newWithDomain }],
    solverMode,
    getZ3Ctx,
  );

  const solver: SolverEngine =
    wideningCheck.engine === "z3" || narrowingCheck.engine === "z3"
      ? "z3"
      : "builtin";

  if (
    wideningCheck.outcome.status === "unknown" ||
    narrowingCheck.outcome.status === "unknown"
  ) {
    return {
      kind,
      target,
      classification: "unknown",
      summary: `Solver returned unknown while comparing '${target}'.`,
      solver,
      oldDetail,
      newDetail,
    };
  }

  const canWiden = wideningCheck.outcome.status === "sat";
  const canNarrow = narrowingCheck.outcome.status === "sat";
  const wideningCounterexample =
    wideningCheck.outcome.status === "sat"
      ? decodeCounterexample(wideningCheck.outcome.model, vars, strings, displayMap)
      : undefined;
  const narrowingCounterexample =
    narrowingCheck.outcome.status === "sat"
      ? decodeCounterexample(narrowingCheck.outcome.model, vars, strings, displayMap)
      : undefined;

  if (!canWiden && !canNarrow) {
    return {
      kind,
      target,
      classification: "equivalent",
      summary: `${kind === "policy" ? "Policy" : "Invariant"} '${target}' is semantically equivalent.`,
      solver,
      oldDetail,
      newDetail,
    };
  }

  if (canWiden && !canNarrow) {
    return {
      kind,
      target,
      classification: "widening",
      summary: `${kind === "policy" ? "Policy" : "Invariant"} '${target}' is strictly wider (allows previously rejected cases).`,
      ...(wideningCounterexample !== undefined ? { wideningCounterexample } : {}),
      solver,
      oldDetail,
      newDetail,
    };
  }

  if (!canWiden && canNarrow) {
    return {
      kind,
      target,
      classification: "narrowing",
      summary: `${kind === "policy" ? "Policy" : "Invariant"} '${target}' is strictly narrower (rejects previously allowed cases).`,
      ...(narrowingCounterexample !== undefined ? { narrowingCounterexample } : {}),
      solver,
      oldDetail,
      newDetail,
    };
  }

  return {
    kind,
    target,
    classification: "incomparable",
    summary: `${kind === "policy" ? "Policy" : "Invariant"} '${target}' both widens and narrows compared to baseline.`,
    ...(wideningCounterexample !== undefined ? { wideningCounterexample } : {}),
    ...(narrowingCounterexample !== undefined ? { narrowingCounterexample } : {}),
    solver,
    oldDetail,
    newDetail,
  };
}

function stateEdges(state: CanonicalState): Set<string> {
  const edges = new Set<string>();
  for (const t of state.transitions) {
    for (const target of t.to) {
      edges.add(`${t.from} -> ${target}`);
    }
  }
  return edges;
}

function diffStates(
  oldStates: readonly CanonicalState[],
  newStates: readonly CanonicalState[],
): DiffItem[] {
  const oldMap = new Map<string, CanonicalState>();
  const newMap = new Map<string, CanonicalState>();
  for (const s of oldStates) oldMap.set(`${s.modelName}.${s.fieldName}`, s);
  for (const s of newStates) newMap.set(`${s.modelName}.${s.fieldName}`, s);

  const keys = [...new Set([...oldMap.keys(), ...newMap.keys()])].sort(cmpStr);
  const items: DiffItem[] = [];

  for (const key of keys) {
    const oldState = oldMap.get(key);
    const newState = newMap.get(key);

    if (oldState !== undefined && newState === undefined) {
      items.push({
        kind: "state",
        target: key,
        classification: "removed",
        summary: `State machine '${key}' was removed.`,
        oldDetail: [...stateEdges(oldState)].sort(cmpStr).join(", "),
      });
      continue;
    }

    if (oldState === undefined && newState !== undefined) {
      items.push({
        kind: "state",
        target: key,
        classification: "added",
        summary: `State machine '${key}' was added.`,
        newDetail: [...stateEdges(newState)].sort(cmpStr).join(", "),
      });
      continue;
    }

    if (oldState === undefined || newState === undefined) continue;

    const oldEdges = stateEdges(oldState);
    const newEdges = stateEdges(newState);
    const added = [...newEdges].filter((e) => !oldEdges.has(e)).sort(cmpStr);
    const removed = [...oldEdges].filter((e) => !newEdges.has(e)).sort(cmpStr);

    if (added.length === 0 && removed.length === 0) {
      items.push({
        kind: "state",
        target: key,
        classification: "unchanged",
        summary: `State machine '${key}' is unchanged.`,
      });
    } else if (added.length > 0 && removed.length === 0) {
      items.push({
        kind: "state",
        target: key,
        classification: "widening",
        summary: `State machine '${key}' added transition(s): ${added.join(", ")}.`,
        oldDetail: [...oldEdges].sort(cmpStr).join(", "),
        newDetail: [...newEdges].sort(cmpStr).join(", "),
      });
    } else if (added.length === 0 && removed.length > 0) {
      items.push({
        kind: "state",
        target: key,
        classification: "narrowing",
        summary: `State machine '${key}' removed transition(s): ${removed.join(", ")}.`,
        oldDetail: [...oldEdges].sort(cmpStr).join(", "),
        newDetail: [...newEdges].sort(cmpStr).join(", "),
      });
    } else {
      items.push({
        kind: "state",
        target: key,
        classification: "incomparable",
        summary: `State machine '${key}' added (${added.join(", ")}) and removed (${removed.join(", ")}) transition(s).`,
        oldDetail: [...oldEdges].sort(cmpStr).join(", "),
        newDetail: [...newEdges].sort(cmpStr).join(", "),
      });
    }
  }

  return items;
}

function diffTaints(
  oldModels: readonly CanonicalModel[],
  newModels: readonly CanonicalModel[],
  duplicateModels: ReadonlySet<string>,
  duplicateFields: ReadonlySet<string>,
): DiffItem[] {
  const oldMap = new Map<string, CanonicalModel>();
  const newMap = new Map<string, CanonicalModel>();
  for (const m of oldModels) {
    if (!duplicateModels.has(m.name)) oldMap.set(m.name, m);
  }
  for (const m of newModels) {
    if (!duplicateModels.has(m.name)) newMap.set(m.name, m);
  }

  const items: DiffItem[] = [];
  const allOldModels = [...oldMap.keys()].sort(cmpStr);

  for (const modelName of allOldModels) {
    const oldModel = oldMap.get(modelName);
    if (oldModel === undefined) continue;
    const newModel = newMap.get(modelName);

    if (newModel === undefined) {
      for (const oldField of oldModel.fields) {
        const target = `${modelName}.${oldField.name}`;
        if (duplicateFields.has(target)) continue;
        const oldTaints = oldField.annotations.filter((a) => TAINT_ANNOTATIONS.has(a));
        if (oldTaints.length > 0) {
          items.push({
            kind: "taint",
            target,
            classification: "removed",
            summary: `Taint-annotated field '${target}' (${oldTaints.sort(cmpStr).join(", ")}) was removed with model '${modelName}'.`,
            oldDetail: oldTaints.sort(cmpStr).join(" "),
          });
        }
      }
      continue;
    }

    const oldFields = new Map<string, CanonicalField>();
    const newFields = new Map<string, CanonicalField>();
    for (const f of oldModel.fields) {
      if (!duplicateFields.has(`${modelName}.${f.name}`)) oldFields.set(f.name, f);
    }
    for (const f of newModel.fields) {
      if (!duplicateFields.has(`${modelName}.${f.name}`)) newFields.set(f.name, f);
    }
    const allFields = [...new Set([...oldFields.keys(), ...newFields.keys()])].sort(cmpStr);

    for (const fieldName of allFields) {
      const target = `${modelName}.${fieldName}`;
      const oldField = oldFields.get(fieldName);
      const newField = newFields.get(fieldName);
      if (oldField !== undefined && newField === undefined) {
        const oldTaints = oldField.annotations.filter((a) => TAINT_ANNOTATIONS.has(a));
        if (oldTaints.length > 0) {
          items.push({
            kind: "taint",
            target,
            classification: "removed",
            summary: `Taint-annotated field '${target}' (${oldTaints.sort(cmpStr).join(", ")}) was removed.`,
            oldDetail: oldTaints.sort(cmpStr).join(" "),
          });
        }
        continue;
      }
      if (oldField === undefined || newField === undefined) continue;

      const oldTaints = new Set(
        oldField.annotations.filter((a) => TAINT_ANNOTATIONS.has(a)),
      );
      const newTaints = new Set(
        newField.annotations.filter((a) => TAINT_ANNOTATIONS.has(a)),
      );

      if (oldTaints.size === 0 && newTaints.size === 0) {
        continue;
      }

      const removed = [...oldTaints].filter((a) => !newTaints.has(a)).sort(cmpStr);
      const added = [...newTaints].filter((a) => !oldTaints.has(a)).sort(cmpStr);

      if (removed.length === 0 && added.length === 0) {
        items.push({
          kind: "taint",
          target,
          classification: "unchanged",
          summary: `Taint annotations on '${target}' are unchanged.`,
          oldDetail: [...oldTaints].sort(cmpStr).join(" "),
          newDetail: [...newTaints].sort(cmpStr).join(" "),
        });
      } else if (removed.length > 0 && added.length === 0) {
        items.push({
          kind: "taint",
          target,
          classification: "widening",
          summary: `Removed taint annotation(s) on '${target}': ${removed.join(", ")}.`,
          oldDetail: [...oldTaints].sort(cmpStr).join(" "),
          newDetail: [...newTaints].sort(cmpStr).join(" "),
        });
      } else if (removed.length === 0 && added.length > 0) {
        items.push({
          kind: "taint",
          target,
          classification: "narrowing",
          summary: `Added taint annotation(s) on '${target}': ${added.join(", ")}.`,
          oldDetail: [...oldTaints].sort(cmpStr).join(" "),
          newDetail: [...newTaints].sort(cmpStr).join(" "),
        });
      } else {
        items.push({
          kind: "taint",
          target,
          classification: "incomparable",
          summary: `Taint annotations on '${target}' removed (${removed.join(", ")}) and added (${added.join(", ")}).`,
          oldDetail: [...oldTaints].sort(cmpStr).join(" "),
          newDetail: [...newTaints].sort(cmpStr).join(" "),
        });
      }
    }
  }

  return items;
}

interface ParsedRateLimit {
  max: number;
  per: string;
  windowMs: bigint;
}

interface ParsedAgentAllowed {
  maxAmount?: number;
  maxTotal?: number;
  per?: string;
  windowMs?: bigint;
  scopes?: Set<string>;
}

interface EndpointGuardrails {
  humanOnly: boolean;
  requireApproval: boolean;
  idempotent: boolean;
  rateLimit?: ParsedRateLimit;
  rateLimitRaw?: string;
  agentAllowed?: ParsedAgentAllowed;
  agentAllowedRaw?: string;
  egressAllow?: Set<string>;
  egressAllowRaw?: string;
  parseErrors: string[];
}

function getNamedArg(ann: Annotation, name: string): Expr | undefined {
  return ann.args.find((a) => a.name === name)?.value;
}

function extractStringList(expr: Expr): Set<string> | undefined {
  if (expr.kind !== "ListExpr") {
    return undefined;
  }
  const out = new Set<string>();
  for (const el of expr.elements) {
    if (el.kind !== "StringLit") {
      return undefined;
    }
    out.add(el.value);
  }
  return out;
}

const ALLOWED_AGENT_ALLOWED_ARGS = new Set([
  "scopes",
  "maxAmount",
  "maxTotal",
  "per",
]);

function parseEndpointGuardrails(ep: CanonicalEndpoint): EndpointGuardrails {
  const result: EndpointGuardrails = {
    humanOnly: false,
    requireApproval: false,
    idempotent: false,
    parseErrors: [],
  };

  for (const annText of ep.annotations) {
    const ann = parseCanonicalAnnotation(annText);
    if (ann === undefined) {
      if (
        annText.startsWith("@human_only") ||
        annText.startsWith("@require_approval") ||
        annText.startsWith("@idempotent") ||
        annText.startsWith("@rate_limit") ||
        annText.startsWith("@agent_allowed") ||
        annText.startsWith("@egress_allow")
      ) {
        result.parseErrors.push(`Could not parse annotation '${annText}'.`);
      }
      continue;
    }

    switch (ann.name) {
      case "human_only":
        result.humanOnly = true;
        break;
      case "require_approval":
        result.requireApproval = true;
        break;
      case "idempotent":
        result.idempotent = true;
        break;
      case "rate_limit": {
        if (result.rateLimitRaw !== undefined) {
          result.parseErrors.push(`Duplicate @rate_limit annotation on endpoint '${ep.name}'.`);
          break;
        }
        result.rateLimitRaw = annText;
        const maxExpr =
          getNamedArg(ann, "max") ??
          (ann.args[0]?.name === undefined ? ann.args[0]?.value : undefined);
        const perExpr =
          getNamedArg(ann, "per") ??
          (ann.args[1]?.name === undefined ? ann.args[1]?.value : undefined);
        if (maxExpr?.kind !== "IntLit" || perExpr?.kind !== "StringLit") {
          result.parseErrors.push(`Invalid @rate_limit annotation '${annText}'.`);
          break;
        }
        const windowMs = parseDurationMsSafe(perExpr.value);
        if (windowMs === undefined || !Number.isSafeInteger(maxExpr.value) || maxExpr.value <= 0) {
          result.parseErrors.push(`Invalid @rate_limit duration or max in '${annText}'.`);
          break;
        }
        result.rateLimit = { max: maxExpr.value, per: perExpr.value, windowMs };
        break;
      }
      case "agent_allowed": {
        if (result.agentAllowedRaw !== undefined) {
          result.parseErrors.push(`Duplicate @agent_allowed annotation on endpoint '${ep.name}'.`);
          break;
        }
        result.agentAllowedRaw = annText;
        const parsed: ParsedAgentAllowed = {};
        let hasUnknownArg = false;
        for (const arg of ann.args) {
          if (arg.name === undefined || !ALLOWED_AGENT_ALLOWED_ARGS.has(arg.name)) {
            result.parseErrors.push(
              `Unknown or unsupported argument '${arg.name ?? "<positional>"}' in '${annText}'.`,
            );
            hasUnknownArg = true;
          }
        }
        if (hasUnknownArg) {
          break;
        }
        const maxAmountExpr = getNamedArg(ann, "maxAmount");
        if (maxAmountExpr !== undefined) {
          if (maxAmountExpr.kind !== "IntLit" || !Number.isSafeInteger(maxAmountExpr.value)) {
            result.parseErrors.push(`Invalid maxAmount in '${annText}'.`);
          } else {
            parsed.maxAmount = maxAmountExpr.value;
          }
        }
        const maxTotalExpr = getNamedArg(ann, "maxTotal");
        if (maxTotalExpr !== undefined) {
          if (maxTotalExpr.kind !== "IntLit" || !Number.isSafeInteger(maxTotalExpr.value)) {
            result.parseErrors.push(`Invalid maxTotal in '${annText}'.`);
          } else {
            parsed.maxTotal = maxTotalExpr.value;
          }
        }
        const perExpr = getNamedArg(ann, "per");
        if (perExpr !== undefined) {
          if (perExpr.kind !== "StringLit") {
            result.parseErrors.push(`Invalid per in '${annText}'.`);
          } else {
            const windowMs = parseDurationMsSafe(perExpr.value);
            if (windowMs === undefined) {
              result.parseErrors.push(`Invalid per duration in '${annText}'.`);
            } else {
              parsed.per = perExpr.value;
              parsed.windowMs = windowMs;
            }
          }
        }
        const scopesExpr = getNamedArg(ann, "scopes");
        if (scopesExpr !== undefined) {
          const scopes = extractStringList(scopesExpr);
          if (scopes === undefined) {
            result.parseErrors.push(`Invalid scopes list in '${annText}'.`);
          } else {
            parsed.scopes = scopes;
          }
        }
        result.agentAllowed = parsed;
        break;
      }
      case "egress_allow": {
        if (result.egressAllowRaw !== undefined) {
          result.parseErrors.push(`Duplicate @egress_allow annotation on endpoint '${ep.name}'.`);
          break;
        }
        result.egressAllowRaw = annText;
        const listArg = getNamedArg(ann, "origins") ?? ann.args[0]?.value;
        if (listArg === undefined) {
          result.parseErrors.push(`Missing origin list in '${annText}'.`);
          break;
        }
        const origins = extractStringList(listArg);
        if (origins === undefined) {
          result.parseErrors.push(`Invalid origin list in '${annText}'.`);
          break;
        }
        result.egressAllow = origins;
        break;
      }
      default:
        break;
    }
  }

  return result;
}

function hasAnyGuardrail(g: EndpointGuardrails): boolean {
  return (
    g.humanOnly ||
    g.requireApproval ||
    g.idempotent ||
    g.rateLimitRaw !== undefined ||
    g.agentAllowedRaw !== undefined ||
    g.egressAllowRaw !== undefined ||
    g.parseErrors.length > 0
  );
}

function formatEndpointParams(params: ReadonlyArray<{ name: string; type: string | null }>): string {
  return params.map((p) => `${p.name}:${p.type ?? ""}`).join(", ");
}

function parseCanonicalObjectFields(
  typeStr: string,
): Map<string, string> | undefined {
  const trimmed = typeStr.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return undefined;
  }
  const inner = trimmed.slice(1, -1).trim();
  const fields = new Map<string, string>();
  if (inner.length === 0) {
    return fields;
  }
  let depth = 0;
  let start = 0;
  const parts: string[] = [];
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === "{" || ch === "<") depth += 1;
    else if (ch === "}" || ch === ">") depth -= 1;
    else if (ch === "," && depth === 0) {
      parts.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  if (depth !== 0) return undefined;
  parts.push(inner.slice(start));
  for (const rawPart of parts) {
    const colonIdx = rawPart.indexOf(":");
    if (colonIdx === -1) return undefined;
    const fieldName = rawPart.slice(0, colonIdx).trim();
    const fieldType = rawPart.slice(colonIdx + 1).trim();
    if (fieldName.length === 0 || fieldType.length === 0) return undefined;
    fields.set(fieldName, fieldType);
  }
  return fields;
}

function resolveCanonicalFieldType(
  typeStr: string,
  sideIndex: SingleModelIndex,
): string {
  const trimmed = typeStr.trim();
  const optionMatch = /^Option<(.+)>$/.exec(trimmed);
  if (optionMatch?.[1] !== undefined) {
    const innerResolved = resolveCanonicalFieldType(optionMatch[1], sideIndex);
    return isOptionType(innerResolved)
      ? innerResolved
      : `Option<${innerResolved}>`;
  }
  const dotIdx = trimmed.indexOf(".");
  if (dotIdx > 0 && trimmed.indexOf(".", dotIdx + 1) === -1) {
    const modelName = trimmed.slice(0, dotIdx);
    const fieldName = trimmed.slice(dotIdx + 1);
    const resolved = sideIndex.models.get(modelName)?.get(fieldName);
    if (resolved !== undefined) {
      return resolved;
    }
  }
  return trimmed;
}

function buildEndpointSchemaHints(
  oldEp: CanonicalEndpoint,
  newEp: CanonicalEndpoint,
  schema: ModelSchemaIndex,
  includeResult: boolean,
): PolicySchemaMetadata {
  const hints = new Map<string, VarKind>();
  const nullableHints = new Map<string, boolean>();
  const oldNullableHints = new Map<string, boolean>();
  const newNullableHints = new Map<string, boolean>();
  const conflictingKinds = new Map<string, string>();
  const oldStateDomains = new Map<string, string[]>();
  const newStateDomains = new Map<string, string[]>();

  const applyType = (
    varName: string,
    oldType: string | null,
    newType: string | null,
  ): void => {
    const applyModel = (modelName: string, side: "old" | "new" | "both"): void => {
      const oldFields = side === "new" ? undefined : schema.old.models.get(modelName);
      const newFields = side === "old" ? undefined : schema.new.models.get(modelName);
      const fieldNames = new Set<string>();
      if (oldFields !== undefined) for (const k of oldFields.keys()) fieldNames.add(k);
      if (newFields !== undefined) for (const k of newFields.keys()) fieldNames.add(k);
      for (const fieldName of fieldNames) {
        const pathKey = `${varName}.${fieldName}`;
        const ot = oldFields?.get(fieldName);
        const nt = newFields?.get(fieldName);
        const ok = ot !== undefined ? canonicalTypeToVarKind(ot) : undefined;
        const nk = nt !== undefined ? canonicalTypeToVarKind(nt) : undefined;
        if (ok !== undefined && nk !== undefined && !kindsCompatible(ok, nk)) {
          conflictingKinds.set(
            pathKey,
            `Incompatible field type change on '${modelName}.${fieldName}' (${ot} -> ${nt}).`,
          );
        }
        const effectiveKind = nk ?? ok;
        if (effectiveKind !== undefined) hints.set(pathKey, effectiveKind);
        const oNull = ot !== undefined ? isOptionType(ot) : undefined;
        const nNull = nt !== undefined ? isOptionType(nt) : undefined;
        if (oNull !== undefined) oldNullableHints.set(pathKey, oNull);
        if (nNull !== undefined) newNullableHints.set(pathKey, nNull);
        if (oNull !== undefined || nNull !== undefined) {
          nullableHints.set(pathKey, Boolean(oNull) || Boolean(nNull));
        }
      }
    };

    const oldResolved =
      oldType !== null ? resolveCanonicalFieldType(oldType, schema.old) : null;
    const newResolved =
      newType !== null ? resolveCanonicalFieldType(newType, schema.new) : null;

    if (oldResolved !== null && newResolved !== null && oldResolved !== newResolved) {
      conflictingKinds.set(
        varName,
        `Incompatible type change for '${varName}' (${oldType} -> ${newType}).`,
      );
    }

    const oldModel =
      oldResolved !== null && schema.old.models.has(oldResolved)
        ? oldResolved
        : undefined;
    const newModel =
      newResolved !== null && schema.new.models.has(newResolved)
        ? newResolved
        : undefined;
    if (oldModel !== undefined) populateSideStateDomains(varName, oldModel, schema.old, oldStateDomains);
    if (newModel !== undefined) populateSideStateDomains(varName, newModel, schema.new, newStateDomains);

    if (oldResolved === "AuthUser" || newResolved === "AuthUser") {
      for (const [fieldName, kind] of Object.entries(AUTH_USER_FIELDS)) {
        const pathKey = `${varName}.${fieldName}`;
        hints.set(pathKey, kind);
        const isNull = AUTH_USER_NULLABLE[fieldName];
        if (isNull !== undefined) {
          nullableHints.set(pathKey, isNull);
          oldNullableHints.set(pathKey, isNull);
          newNullableHints.set(pathKey, isNull);
        }
      }
      return;
    }

    if (oldModel !== undefined && newModel !== undefined && oldModel === newModel) {
      applyModel(oldModel, "both");
      return;
    }
    if (oldModel !== undefined) applyModel(oldModel, "old");
    if (newModel !== undefined) applyModel(newModel, "new");

    const unwrapOpt = (t: string): string =>
      /^Option<(.+)>$/.exec(t.trim())?.[1]?.trim() ?? t.trim();
    const oldObjFields =
      oldResolved !== null
        ? parseCanonicalObjectFields(unwrapOpt(oldResolved))
        : undefined;
    const newObjFields =
      newResolved !== null
        ? parseCanonicalObjectFields(unwrapOpt(newResolved))
        : undefined;
    if (oldObjFields !== undefined || newObjFields !== undefined) {
      const fieldNames = new Set<string>();
      if (oldObjFields !== undefined) for (const k of oldObjFields.keys()) fieldNames.add(k);
      if (newObjFields !== undefined) for (const k of newObjFields.keys()) fieldNames.add(k);
      for (const fieldName of fieldNames) {
        applyType(
          `${varName}.${fieldName}`,
          oldObjFields?.get(fieldName) ?? null,
          newObjFields?.get(fieldName) ?? null,
        );
      }
      const oNull = oldResolved !== null ? isOptionType(oldResolved) : undefined;
      const nNull = newResolved !== null ? isOptionType(newResolved) : undefined;
      if (oNull !== undefined) oldNullableHints.set(varName, oNull);
      if (nNull !== undefined) newNullableHints.set(varName, nNull);
      if (oNull !== undefined || nNull !== undefined) {
        nullableHints.set(varName, Boolean(oNull) || Boolean(nNull));
      }
      return;
    }

    const oldState =
      oldResolved !== null ? parseStateVariants(oldResolved) : undefined;
    const newState =
      newResolved !== null ? parseStateVariants(newResolved) : undefined;
    if (oldState !== undefined) oldStateDomains.set(varName, oldState);
    if (newState !== undefined) newStateDomains.set(varName, newState);

    const ok = oldResolved !== null ? canonicalTypeToVarKind(oldResolved) : undefined;
    const nk = newResolved !== null ? canonicalTypeToVarKind(newResolved) : undefined;
    if (ok !== undefined && nk !== undefined && !kindsCompatible(ok, nk)) {
      conflictingKinds.set(
        varName,
        `Incompatible type change for '${varName}' (${oldType} -> ${newType}).`,
      );
    }
    const effective = nk ?? ok;
    if (effective !== undefined) hints.set(varName, effective);
    const oNull = oldResolved !== null ? isOptionType(oldResolved) : undefined;
    const nNull = newResolved !== null ? isOptionType(newResolved) : undefined;
    if (oNull !== undefined) oldNullableHints.set(varName, oNull);
    if (nNull !== undefined) newNullableHints.set(varName, nNull);
    if (oNull !== undefined || nNull !== undefined) {
      nullableHints.set(varName, Boolean(oNull) || Boolean(nNull));
    }
  };

  const oldParams = new Map(oldEp.params.map((p) => [p.name, p.type]));
  const newParams = new Map(newEp.params.map((p) => [p.name, p.type]));
  const allNames = new Set([...oldParams.keys(), ...newParams.keys()]);
  for (const name of allNames) {
    applyType(name, oldParams.get(name) ?? null, newParams.get(name) ?? null);
  }
  if (includeResult) {
    applyType("result", oldEp.returnType, newEp.returnType);
  }

  return {
    hints,
    nullableHints,
    oldNullableHints,
    newNullableHints,
    conflictingKinds,
    oldStateDomains,
    newStateDomains,
  };
}

async function diffGuardrails(
  oldEndpoints: readonly CanonicalEndpoint[],
  newEndpoints: readonly CanonicalEndpoint[],
  duplicateEndpoints: ReadonlySet<string>,
  schema: ModelSchemaIndex,
  oldPreds: { map: Map<string, ParsedPred>; invalidNames: Set<string> },
  newPreds: { map: Map<string, ParsedPred>; invalidNames: Set<string> },
  solverMode: SolverMode,
  getZ3Ctx: () => Promise<Ctx>,
): Promise<DiffItem[]> {
  const oldMap = new Map<string, CanonicalEndpoint>();
  const newMap = new Map<string, CanonicalEndpoint>();
  for (const e of oldEndpoints) {
    if (!duplicateEndpoints.has(e.name)) oldMap.set(e.name, e);
  }
  for (const e of newEndpoints) {
    if (!duplicateEndpoints.has(e.name)) newMap.set(e.name, e);
  }
  const allEndpoints = [...new Set([...oldMap.keys(), ...newMap.keys()])].sort(cmpStr);
  const items: DiffItem[] = [];

  for (const epName of allEndpoints) {
    const oldEp = oldMap.get(epName);
    const newEp = newMap.get(epName);

    if (oldEp !== undefined && newEp === undefined) {
      items.push({
        kind: "guardrail",
        target: epName,
        classification: "removed",
        summary: `Endpoint '${epName}' was removed.`,
        oldDetail: oldEp.annotations.join(" "),
      });
      continue;
    }

    if (oldEp === undefined && newEp !== undefined) {
      items.push({
        kind: "guardrail",
        target: epName,
        classification: "added",
        summary: `Endpoint '${epName}' was added.`,
        newDetail: newEp.annotations.join(" "),
      });
      continue;
    }

    if (oldEp === undefined || newEp === undefined) continue;

    const oldG = parseEndpointGuardrails(oldEp);
    const newG = parseEndpointGuardrails(newEp);

    const widenReasons: string[] = [];
    const narrowReasons: string[] = [];
    const unknownReasons: string[] = [...oldG.parseErrors, ...newG.parseErrors];

    // Method change
    const oldMethod = oldEp.method ?? "POST";
    const newMethod = newEp.method ?? "POST";
    if (oldMethod !== newMethod) {
      widenReasons.push(`HTTP method changed (${oldMethod} -> ${newMethod})`);
      narrowReasons.push(`HTTP method changed (${oldMethod} -> ${newMethod})`);
    }

    // Signature changes (params / returnType)
    const oldParamsStr = formatEndpointParams(oldEp.params);
    const newParamsStr = formatEndpointParams(newEp.params);
    if (oldParamsStr !== newParamsStr) {
      widenReasons.push(`params changed (${oldParamsStr || "(none)"} -> ${newParamsStr || "(none)"})`);
      narrowReasons.push(`params changed (${oldParamsStr || "(none)"} -> ${newParamsStr || "(none)"})`);
    }
    if ((oldEp.returnType ?? "") !== (newEp.returnType ?? "")) {
      widenReasons.push(
        `return type changed (${oldEp.returnType ?? "(none)"} -> ${newEp.returnType ?? "(none)"})`,
      );
      narrowReasons.push(
        `return type changed (${oldEp.returnType ?? "(none)"} -> ${newEp.returnType ?? "(none)"})`,
      );
    }

    // Effects comparison
    const oldEffects = new Set(oldEp.effects);
    const newEffects = new Set(newEp.effects);
    const addedEffects = [...newEffects].filter((e) => !oldEffects.has(e)).sort(cmpStr);
    const removedEffects = [...oldEffects].filter((e) => !newEffects.has(e)).sort(cmpStr);
    if (addedEffects.length > 0) {
      widenReasons.push(`added effect(s): ${addedEffects.join(", ")}`);
    }
    if (removedEffects.length > 0) {
      narrowReasons.push(`removed effect(s): ${removedEffects.join(", ")}`);
    }

    const hasContractDiff =
      widenReasons.length > 0 || narrowReasons.length > 0 || unknownReasons.length > 0;

    if (hasAnyGuardrail(oldG) || hasAnyGuardrail(newG) || hasContractDiff) {
      // Boolean guardrails: @human_only, @require_approval, @idempotent
      const checkBoolGuard = (
        flag: boolean,
        newFlag: boolean,
        label: string,
      ): void => {
        if (flag && !newFlag) widenReasons.push(`removed ${label}`);
        if (!flag && newFlag) narrowReasons.push(`added ${label}`);
      };
      checkBoolGuard(oldG.humanOnly, newG.humanOnly, "@human_only");
      checkBoolGuard(oldG.requireApproval, newG.requireApproval, "@require_approval");
      checkBoolGuard(oldG.idempotent, newG.idempotent, "@idempotent");

      // @rate_limit
      if (oldG.rateLimit !== undefined && newG.rateLimit === undefined) {
        if (newG.rateLimitRaw === undefined) {
          widenReasons.push("removed @rate_limit");
        }
      } else if (oldG.rateLimit === undefined && newG.rateLimit !== undefined) {
        if (oldG.rateLimitRaw === undefined) {
          narrowReasons.push("added @rate_limit");
        }
      } else if (oldG.rateLimit !== undefined && newG.rateLimit !== undefined) {
        const oldCross = BigInt(oldG.rateLimit.max) * newG.rateLimit.windowMs;
        const newCross = BigInt(newG.rateLimit.max) * oldG.rateLimit.windowMs;
        if (newCross > oldCross) {
          widenReasons.push(
            `raised @rate_limit (${oldG.rateLimit.max}/${oldG.rateLimit.per} -> ${newG.rateLimit.max}/${newG.rateLimit.per})`,
          );
        } else if (newCross < oldCross) {
          narrowReasons.push(
            `tightened @rate_limit (${oldG.rateLimit.max}/${oldG.rateLimit.per} -> ${newG.rateLimit.max}/${newG.rateLimit.per})`,
          );
        }
        if (newG.rateLimit.max > oldG.rateLimit.max) {
          widenReasons.push(
            `raised @rate_limit burst cap (${oldG.rateLimit.max}/${oldG.rateLimit.per} -> ${newG.rateLimit.max}/${newG.rateLimit.per})`,
          );
        }
      }

      // @agent_allowed
      if (oldG.agentAllowed !== undefined && newG.agentAllowed === undefined) {
        if (newG.agentAllowedRaw === undefined) {
          if (newG.humanOnly) {
            narrowReasons.push("replaced @agent_allowed with @human_only");
          } else {
            widenReasons.push("removed @agent_allowed without adding @human_only");
          }
        }
      } else if (oldG.agentAllowed === undefined && newG.agentAllowed !== undefined) {
        if (oldG.agentAllowedRaw === undefined) {
          if (oldG.humanOnly) {
            widenReasons.push("replaced @human_only with @agent_allowed");
          } else {
            narrowReasons.push("added @agent_allowed constraints");
          }
        }
      } else if (oldG.agentAllowed !== undefined && newG.agentAllowed !== undefined) {
        const oldA = oldG.agentAllowed;
        const newA = newG.agentAllowed;

        // maxAmount
        if (oldA.maxAmount !== undefined && newA.maxAmount === undefined) {
          widenReasons.push("removed @agent_allowed maxAmount");
        } else if (oldA.maxAmount === undefined && newA.maxAmount !== undefined) {
          narrowReasons.push("added @agent_allowed maxAmount");
        } else if (oldA.maxAmount !== undefined && newA.maxAmount !== undefined) {
          if (newA.maxAmount > oldA.maxAmount) {
            widenReasons.push(`raised @agent_allowed maxAmount (${oldA.maxAmount} -> ${newA.maxAmount})`);
          } else if (newA.maxAmount < oldA.maxAmount) {
            narrowReasons.push(`lowered @agent_allowed maxAmount (${oldA.maxAmount} -> ${newA.maxAmount})`);
          }
        }

        // maxTotal & per
        if (oldA.maxTotal !== undefined && newA.maxTotal === undefined) {
          widenReasons.push("removed @agent_allowed maxTotal");
        } else if (oldA.maxTotal === undefined && newA.maxTotal !== undefined) {
          narrowReasons.push("added @agent_allowed maxTotal");
        } else if (oldA.maxTotal !== undefined && newA.maxTotal !== undefined) {
          if (oldA.windowMs !== undefined && newA.windowMs !== undefined) {
            const oldCross = BigInt(oldA.maxTotal) * newA.windowMs;
            const newCross = BigInt(newA.maxTotal) * oldA.windowMs;
            if (newCross > oldCross) {
              widenReasons.push(
                `raised @agent_allowed budget rate (${oldA.maxTotal}/${oldA.per} -> ${newA.maxTotal}/${newA.per})`,
              );
            } else if (newCross < oldCross) {
              narrowReasons.push(
                `lowered @agent_allowed budget rate (${oldA.maxTotal}/${oldA.per} -> ${newA.maxTotal}/${newA.per})`,
              );
            }
            if (newA.maxTotal > oldA.maxTotal) {
              widenReasons.push(
                `raised @agent_allowed maxTotal burst cap (${oldA.maxTotal}/${oldA.per} -> ${newA.maxTotal}/${newA.per})`,
              );
            }
          } else if (oldA.per !== undefined && newA.per === undefined) {
            widenReasons.push("removed @agent_allowed per window");
          } else if (oldA.per === undefined && newA.per !== undefined) {
            narrowReasons.push("added @agent_allowed per window");
          } else if (newA.maxTotal > oldA.maxTotal) {
            widenReasons.push(`raised @agent_allowed maxTotal (${oldA.maxTotal} -> ${newA.maxTotal})`);
          } else if (newA.maxTotal < oldA.maxTotal) {
            narrowReasons.push(`lowered @agent_allowed maxTotal (${oldA.maxTotal} -> ${newA.maxTotal})`);
          }
        }

        // scopes
        if (oldA.scopes !== undefined && newA.scopes === undefined) {
          widenReasons.push("removed @agent_allowed scopes restriction");
        } else if (oldA.scopes === undefined && newA.scopes !== undefined) {
          narrowReasons.push("added @agent_allowed scopes restriction");
        } else if (oldA.scopes !== undefined && newA.scopes !== undefined) {
          const addedScopes = [...newA.scopes].filter((s) => !oldA.scopes?.has(s)).sort(cmpStr);
          const removedScopes = [...oldA.scopes].filter((s) => !newA.scopes?.has(s)).sort(cmpStr);
          if (addedScopes.length > 0) {
            widenReasons.push(`added @agent_allowed scope(s): ${addedScopes.join(", ")}`);
          }
          if (removedScopes.length > 0) {
            narrowReasons.push(`removed @agent_allowed scope(s): ${removedScopes.join(", ")}`);
          }
        }
      }

      // @egress_allow
      if (oldG.egressAllow !== undefined && newG.egressAllow === undefined) {
        if (newG.egressAllowRaw === undefined) {
          widenReasons.push("removed @egress_allow");
        }
      } else if (oldG.egressAllow === undefined && newG.egressAllow !== undefined) {
        if (oldG.egressAllowRaw === undefined) {
          narrowReasons.push("added @egress_allow");
        }
      } else if (oldG.egressAllow !== undefined && newG.egressAllow !== undefined) {
        const addedOrigins = [...newG.egressAllow]
          .filter((o) => !oldG.egressAllow?.has(o))
          .sort(cmpStr);
        const removedOrigins = [...oldG.egressAllow]
          .filter((o) => !newG.egressAllow?.has(o))
          .sort(cmpStr);
        if (addedOrigins.length > 0) {
          widenReasons.push(`added @egress_allow origin(s): ${addedOrigins.join(", ")}`);
        }
        if (removedOrigins.length > 0) {
          narrowReasons.push(`removed @egress_allow origin(s): ${removedOrigins.join(", ")}`);
        }
      }

      let classification: DiffClassification;
      let summary: string;

      if (unknownReasons.length > 0) {
        classification = "unknown";
        summary = `Endpoint '${epName}' guardrails could not be fully compared: ${unknownReasons.join("; ")}.`;
      } else if (widenReasons.length > 0 && narrowReasons.length > 0) {
        classification = "incomparable";
        summary = `Endpoint '${epName}' guardrails both widened (${widenReasons.join("; ")}) and narrowed (${narrowReasons.join("; ")}).`;
      } else if (widenReasons.length > 0) {
        classification = "widening";
        summary = `Endpoint '${epName}' guardrails widened: ${widenReasons.join("; ")}.`;
      } else if (narrowReasons.length > 0) {
        classification = "narrowing";
        summary = `Endpoint '${epName}' guardrails narrowed: ${narrowReasons.join("; ")}.`;
      } else {
        classification = "unchanged";
        summary = `Endpoint '${epName}' guardrails are unchanged.`;
      }

      items.push({
        kind: "guardrail",
        target: epName,
        classification,
        summary,
        oldDetail: oldEp.annotations.join(" "),
        newDetail: newEp.annotations.join(" "),
      });
    }

    // Compare requires & ensures clauses semantically
    for (const clauseKind of ["requires", "ensures"] as const) {
      const oldClauses = clauseKind === "requires" ? oldEp.requires : oldEp.ensures;
      const newClauses = clauseKind === "requires" ? newEp.requires : newEp.ensures;
      if (oldClauses.length === 0 && newClauses.length === 0) {
        continue;
      }
      const target = `${epName}.${clauseKind}`;
      const oldText = oldClauses.length > 0 ? oldClauses.map((c) => `(${c})`).join(" && ") : "true";
      const newText = newClauses.length > 0 ? newClauses.map((c) => `(${c})`).join(" && ") : "true";
      const oldParsed = parseCanonicalExpr(oldText);
      const newParsed = parseCanonicalExpr(newText);
      if (oldParsed === undefined || newParsed === undefined) {
        items.push({
          kind: "guardrail",
          target,
          classification: "unknown",
          summary: `Could not parse ${clauseKind} clause(s) for endpoint '${epName}'.`,
          oldDetail: oldText,
          newDetail: newText,
        });
        continue;
      }
      const oldInlined = inlinePreds(oldParsed, oldPreds.map, oldPreds.invalidNames, new Set(), 0);
      if (!oldInlined.ok) {
        items.push({
          kind: "guardrail",
          target,
          classification: "unknown",
          summary: `Could not expand old ${clauseKind} for '${epName}': ${oldInlined.reason}`,
          oldDetail: oldText,
          newDetail: newText,
        });
        continue;
      }
      const newInlined = inlinePreds(newParsed, newPreds.map, newPreds.invalidNames, new Set(), 0);
      if (!newInlined.ok) {
        items.push({
          kind: "guardrail",
          target,
          classification: "unknown",
          summary: `Could not expand new ${clauseKind} for '${epName}': ${newInlined.reason}`,
          oldDetail: oldText,
          newDetail: newText,
        });
        continue;
      }
      const schemaMeta = buildEndpointSchemaHints(
        oldEp,
        newEp,
        schema,
        clauseKind === "ensures",
      );
      items.push(
        await compareBooleanExpressions({
          kind: "guardrail",
          target,
          oldExpr: oldInlined.expr,
          newExpr: newInlined.expr,
          exactParamsMatch:
            oldParamsStr === newParamsStr &&
            (clauseKind !== "ensures" || oldEp.returnType === newEp.returnType),
          schemaHints: schemaMeta.hints,
          nullableHints: schemaMeta.nullableHints,
          oldNullableHints: schemaMeta.oldNullableHints,
          newNullableHints: schemaMeta.newNullableHints,
          conflictingKinds: schemaMeta.conflictingKinds,
          oldStateDomains: schemaMeta.oldStateDomains,
          newStateDomains: schemaMeta.newStateDomains,
          displayMap: new Map(),
          solverMode,
          getZ3Ctx,
          oldDetail: oldText,
          newDetail: newText,
        }),
      );
    }
  }

  return items;
}

const EXTERN_DECL_WIDENING_ANNS = new Set(["@readonly", "@pii_sink"]);
const EXTERN_PARAM_WIDENING_ANNS = new Set(["@allow_pii", "@allow_untrusted"]);

function combineDiffClassifications(
  classes: readonly DiffClassification[],
): DiffClassification {
  if (classes.includes("unknown")) return "unknown";
  if (classes.includes("incomparable")) return "incomparable";
  const hasWidening = classes.includes("widening");
  const hasNarrowing = classes.includes("narrowing");
  if (hasWidening && hasNarrowing) return "incomparable";
  if (hasWidening) return "widening";
  if (hasNarrowing) return "narrowing";
  if (classes.includes("equivalent")) return "equivalent";
  return "unchanged";
}

function classifyExternAnnotationChanges(
  oldAnns: readonly string[],
  newAnns: readonly string[],
  knownWidening: ReadonlySet<string>,
  label: string,
): { classes: DiffClassification[]; reasons: string[] } {
  const oldSet = new Set(oldAnns);
  const newSet = new Set(newAnns);
  const added = [...newSet].filter((a) => !oldSet.has(a)).sort(cmpStr);
  const removed = [...oldSet].filter((a) => !newSet.has(a)).sort(cmpStr);
  const classes: DiffClassification[] = [];
  const reasons: string[] = [];

  for (const ann of added) {
    if (knownWidening.has(ann)) {
      classes.push("widening");
      reasons.push(`added ${ann}${label}`);
    } else {
      classes.push("unknown");
      reasons.push(`added unrecognized annotation ${ann}${label}`);
    }
  }
  for (const ann of removed) {
    if (knownWidening.has(ann)) {
      classes.push("narrowing");
      reasons.push(`removed ${ann}${label}`);
    } else {
      classes.push("unknown");
      reasons.push(`removed unrecognized annotation ${ann}${label}`);
    }
  }
  return { classes, reasons };
}

function formatExternFnSignature(ext: CanonicalExternFn): string {
  const anns = ext.annotations.length > 0 ? `${ext.annotations.join(" ")} ` : "";
  const params = ext.params
    .map((p) => {
      const pAnns = p.annotations.length > 0 ? `${p.annotations.join(" ")} ` : "";
      return `${pAnns}${p.name}: ${p.type}`;
    })
    .join(", ");
  const ret = ext.returnType !== null ? ` -> ${ext.returnType}` : "";
  const req =
    ext.requires.length > 0
      ? ` requires { ${ext.requires.join(" && ")} }`
      : "";
  return `${anns}extern fn ${ext.name}(${params})${ret}${req}`;
}

async function diffExternFns(
  oldExterns: readonly CanonicalExternFn[],
  newExterns: readonly CanonicalExternFn[],
  duplicateExterns: ReadonlySet<string>,
  schema: ModelSchemaIndex,
  oldPreds: { map: Map<string, ParsedPred>; invalidNames: Set<string> },
  newPreds: { map: Map<string, ParsedPred>; invalidNames: Set<string> },
  solverMode: SolverMode,
  getZ3Ctx: () => Promise<Ctx>,
): Promise<DiffItem[]> {
  const oldMap = new Map<string, CanonicalExternFn>();
  const newMap = new Map<string, CanonicalExternFn>();
  for (const e of oldExterns) {
    if (!duplicateExterns.has(e.name)) oldMap.set(e.name, e);
  }
  for (const e of newExterns) {
    if (!duplicateExterns.has(e.name)) newMap.set(e.name, e);
  }

  const allNames = [...new Set([...oldMap.keys(), ...newMap.keys()])].sort(cmpStr);
  const items: DiffItem[] = [];

  for (const name of allNames) {
    const oldExt = oldMap.get(name);
    const newExt = newMap.get(name);

    if (oldExt === undefined && newExt !== undefined) {
      items.push({
        kind: "extern",
        target: name,
        classification: "widening",
        summary: `Extern function '${name}' was added (expands TCB).`,
        newDetail: formatExternFnSignature(newExt),
      });
      continue;
    }

    if (oldExt !== undefined && newExt === undefined) {
      items.push({
        kind: "extern",
        target: name,
        classification: "narrowing",
        summary: `Extern function '${name}' was removed (shrinks TCB).`,
        oldDetail: formatExternFnSignature(oldExt),
      });
      continue;
    }

    if (oldExt === undefined || newExt === undefined) continue;

    const classes: DiffClassification[] = [];
    const reasons: string[] = [];
    let wideningCounterexample: Counterexample | undefined;
    let narrowingCounterexample: Counterexample | undefined;
    let solver: SolverEngine | undefined;

    if (oldExt.params.length !== newExt.params.length) {
      classes.push("incomparable");
      reasons.push(
        `parameter count changed (${oldExt.params.length} -> ${newExt.params.length})`,
      );
    } else {
      for (let i = 0; i < oldExt.params.length; i += 1) {
        const op = oldExt.params[i]!;
        const np = newExt.params[i]!;
        if (op.name !== np.name || op.type !== np.type) {
          classes.push("incomparable");
          reasons.push(
            `parameter ${i} changed (${op.name}: ${op.type} -> ${np.name}: ${np.type})`,
          );
        }
        const pAnn = classifyExternAnnotationChanges(
          op.annotations,
          np.annotations,
          EXTERN_PARAM_WIDENING_ANNS,
          ` on param '${np.name}'`,
        );
        classes.push(...pAnn.classes);
        reasons.push(...pAnn.reasons);
      }
    }

    if (oldExt.returnType !== newExt.returnType) {
      classes.push("incomparable");
      reasons.push(
        `return type changed (${oldExt.returnType ?? "(none)"} -> ${newExt.returnType ?? "(none)"})`,
      );
    }

    const dAnn = classifyExternAnnotationChanges(
      oldExt.annotations,
      newExt.annotations,
      EXTERN_DECL_WIDENING_ANNS,
      "",
    );
    classes.push(...dAnn.classes);
    reasons.push(...dAnn.reasons);

    if (oldExt.requires.length > 0 || newExt.requires.length > 0) {
      const oldText =
        oldExt.requires.length > 0
          ? oldExt.requires.map((c) => `(${c})`).join(" && ")
          : "true";
      const newText =
        newExt.requires.length > 0
          ? newExt.requires.map((c) => `(${c})`).join(" && ")
          : "true";
      const oldParsed = parseCanonicalExpr(oldText);
      const newParsed = parseCanonicalExpr(newText);
      if (oldParsed === undefined || newParsed === undefined) {
        classes.push("unknown");
        reasons.push("could not parse requires clause(s)");
      } else {
        const oldInlined = inlinePreds(
          oldParsed,
          oldPreds.map,
          oldPreds.invalidNames,
          new Set(),
          0,
        );
        const newInlined = inlinePreds(
          newParsed,
          newPreds.map,
          newPreds.invalidNames,
          new Set(),
          0,
        );
        if (!oldInlined.ok) {
          classes.push("unknown");
          reasons.push(`could not expand old requires: ${oldInlined.reason}`);
        } else if (!newInlined.ok) {
          classes.push("unknown");
          reasons.push(`could not expand new requires: ${newInlined.reason}`);
        } else {
          const toEndpointView = (ext: CanonicalExternFn): CanonicalEndpoint => ({
            name: ext.name,
            method: null,
            annotations: ext.annotations,
            params: ext.params.map((p) => ({ name: p.name, type: p.type })),
            returnType: ext.returnType,
            effects: [],
            requires: ext.requires,
            ensures: [],
          });
          const schemaMeta = buildEndpointSchemaHints(
            toEndpointView(oldExt),
            toEndpointView(newExt),
            schema,
            false,
          );
          const exactParamsMatch =
            oldExt.params.length === newExt.params.length &&
            oldExt.params.every(
              (p, i) =>
                p.name === newExt.params[i]?.name &&
                p.type === newExt.params[i]?.type,
            );
          const reqDiff = await compareBooleanExpressions({
            kind: "extern",
            target: `${name}.requires`,
            oldExpr: oldInlined.expr,
            newExpr: newInlined.expr,
            exactParamsMatch,
            schemaHints: schemaMeta.hints,
            nullableHints: schemaMeta.nullableHints,
            oldNullableHints: schemaMeta.oldNullableHints,
            newNullableHints: schemaMeta.newNullableHints,
            conflictingKinds: schemaMeta.conflictingKinds,
            oldStateDomains: schemaMeta.oldStateDomains,
            newStateDomains: schemaMeta.newStateDomains,
            displayMap: new Map(),
            solverMode,
            getZ3Ctx,
            oldDetail: oldText,
            newDetail: newText,
          });
          classes.push(reqDiff.classification);
          if (reqDiff.classification !== "unchanged") {
            reasons.push(`requires ${reqDiff.classification}`);
          }
          if (reqDiff.wideningCounterexample !== undefined) {
            wideningCounterexample = reqDiff.wideningCounterexample;
          }
          if (reqDiff.narrowingCounterexample !== undefined) {
            narrowingCounterexample = reqDiff.narrowingCounterexample;
          }
          if (reqDiff.solver !== undefined) {
            solver = reqDiff.solver;
          }
        }
      }
    }

    const classification = combineDiffClassifications(classes);
    const summary =
      classification === "unchanged"
        ? `Extern function '${name}' is unchanged.`
        : classification === "equivalent"
          ? `Extern function '${name}' is semantically equivalent.`
          : `Extern function '${name}' ${classification}: ${reasons.join("; ")}.`;

    items.push({
      kind: "extern",
      target: name,
      classification,
      summary,
      ...(wideningCounterexample !== undefined ? { wideningCounterexample } : {}),
      ...(narrowingCounterexample !== undefined ? { narrowingCounterexample } : {}),
      ...(solver !== undefined ? { solver } : {}),
      oldDetail: formatExternFnSignature(oldExt),
      newDetail: formatExternFnSignature(newExt),
    });
  }

  return items;
}

export async function diffSpecs(
  oldInput: SpecLockFile | Program,
  newInput: SpecLockFile | Program,
  options?: DiffSpecsOptions,
): Promise<SpecDiffResult> {
  const oldNorm = normalizeInput(oldInput);
  const newNorm = normalizeInput(newInput);
  const solverMode: SolverMode = options?.solver ?? "auto";
  const getZ3Ctx = createLazyZ3Context();

  const oldSpec = oldNorm.spec;
  const newSpec = newNorm.spec;
  const schema = buildModelSchemaIndex(oldSpec.models, newSpec.models);
  const oldPreds = buildPredMap(oldSpec.preds);
  const newPreds = buildPredMap(newSpec.preds);

  const items: DiffItem[] = [];

  // 0. Duplicate declaration checks (fail closed as unknown)
  const dupPolicies = new Set([
    ...findDuplicateKeys(oldSpec.policies, (p) => `${p.modelName}.${p.action}`),
    ...findDuplicateKeys(newSpec.policies, (p) => `${p.modelName}.${p.action}`),
  ]);
  for (const key of [...dupPolicies].sort(cmpStr)) {
    items.push({
      kind: "policy",
      target: key,
      classification: "unknown",
      summary: `Duplicate policy declaration '${key}' detected; refusing to compare shadowed definitions.`,
    });
  }

  const dupModels = new Set([
    ...findDuplicateKeys(oldSpec.models, (m) => m.name),
    ...findDuplicateKeys(newSpec.models, (m) => m.name),
  ]);
  for (const key of [...dupModels].sort(cmpStr)) {
    items.push({
      kind: "invariant",
      target: key,
      classification: "unknown",
      summary: `Duplicate model declaration '${key}' detected; refusing to compare shadowed definitions.`,
    });
  }

  const dupFields = new Set<string>();
  for (const model of [...oldSpec.models, ...newSpec.models]) {
    for (const fieldName of findDuplicateKeys(model.fields, (f) => f.name)) {
      dupFields.add(`${model.name}.${fieldName}`);
    }
  }
  for (const key of [...dupFields].sort(cmpStr)) {
    items.push({
      kind: "invariant",
      target: key,
      classification: "unknown",
      summary: `Duplicate field declaration '${key}' detected; refusing to compare shadowed definitions.`,
    });
  }

  const dupStates = new Set([
    ...findDuplicateKeys(oldSpec.states, (s) => `${s.modelName}.${s.fieldName}`),
    ...findDuplicateKeys(newSpec.states, (s) => `${s.modelName}.${s.fieldName}`),
  ]);
  for (const key of [...dupStates].sort(cmpStr)) {
    items.push({
      kind: "state",
      target: key,
      classification: "unknown",
      summary: `Duplicate state machine declaration '${key}' detected; refusing to compare shadowed definitions.`,
    });
  }

  const dupPreds = new Set([...oldPreds.duplicates, ...newPreds.duplicates]);
  for (const key of [...dupPreds].sort(cmpStr)) {
    items.push({
      kind: "policy",
      target: `pred:${key}`,
      classification: "unknown",
      summary: `Duplicate predicate declaration '${key}' detected; refusing to expand shadowed definitions.`,
    });
  }

  const dupEndpoints = new Set([
    ...findDuplicateKeys(oldSpec.endpoints, (e) => e.name),
    ...findDuplicateKeys(newSpec.endpoints, (e) => e.name),
  ]);
  for (const key of [...dupEndpoints].sort(cmpStr)) {
    items.push({
      kind: "guardrail",
      target: key,
      classification: "unknown",
      summary: `Duplicate endpoint declaration '${key}' detected; refusing to compare shadowed definitions.`,
    });
  }

  const dupExterns = new Set([
    ...findDuplicateKeys(oldSpec.externFns ?? [], (e) => e.name),
    ...findDuplicateKeys(newSpec.externFns ?? [], (e) => e.name),
  ]);
  for (const key of [...dupExterns].sort(cmpStr)) {
    items.push({
      kind: "extern",
      target: key,
      classification: "unknown",
      summary: `Duplicate extern function declaration '${key}' detected; refusing to compare shadowed definitions.`,
    });
  }

  // 1. Policies
  const oldPolicies = new Map<string, CanonicalPolicy>();
  for (const p of oldSpec.policies) {
    const key = `${p.modelName}.${p.action}`;
    if (!dupPolicies.has(key)) oldPolicies.set(key, p);
  }
  const newPolicies = new Map<string, CanonicalPolicy>();
  for (const p of newSpec.policies) {
    const key = `${p.modelName}.${p.action}`;
    if (!dupPolicies.has(key)) newPolicies.set(key, p);
  }
  const policyKeys = [...new Set([...oldPolicies.keys(), ...newPolicies.keys()])].sort(cmpStr);

  for (const key of policyKeys) {
    const oldPol = oldPolicies.get(key);
    const newPol = newPolicies.get(key);

    if (oldPol !== undefined && newPol === undefined) {
      items.push({
        kind: "policy",
        target: key,
        classification: "removed",
        summary: `Policy '${key}' was removed.`,
        oldDetail: oldPol.body,
      });
      continue;
    }

    if (oldPol === undefined && newPol !== undefined) {
      items.push({
        kind: "policy",
        target: key,
        classification: "added",
        summary: `Policy '${key}' was added.`,
        newDetail: newPol.body,
      });
      continue;
    }

    if (oldPol === undefined || newPol === undefined) continue;

    if (oldPol.params.length !== newPol.params.length) {
      items.push({
        kind: "policy",
        target: key,
        classification: "unknown",
        summary: `Policy '${key}' parameter count changed (${oldPol.params.length} -> ${newPol.params.length}).`,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      });
      continue;
    }

    const oldParsed = parseCanonicalExpr(oldPol.body);
    if (oldParsed === undefined) {
      items.push({
        kind: "policy",
        target: key,
        classification: "unknown",
        summary: `Could not parse old policy '${key}'.`,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      });
      continue;
    }

    const newParsed = parseCanonicalExpr(newPol.body);
    if (newParsed === undefined) {
      items.push({
        kind: "policy",
        target: key,
        classification: "unknown",
        summary: `Could not parse new policy '${key}'.`,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      });
      continue;
    }

    const oldInlined = inlinePreds(oldParsed, oldPreds.map, oldPreds.invalidNames, new Set(), 0);
    if (!oldInlined.ok) {
      items.push({
        kind: "policy",
        target: key,
        classification: "unknown",
        summary: `Could not expand old policy '${key}': ${oldInlined.reason}`,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      });
      continue;
    }

    const newInlined = inlinePreds(newParsed, newPreds.map, newPreds.invalidNames, new Set(), 0);
    if (!newInlined.ok) {
      items.push({
        kind: "policy",
        target: key,
        classification: "unknown",
        summary: `Could not expand new policy '${key}': ${newInlined.reason}`,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      });
      continue;
    }

    const exactParamsMatch = oldPol.params.every(
      (p, idx) =>
        p.name === newPol.params[idx]?.name &&
        p.type === newPol.params[idx]?.type,
    );
    const paramTypeMismatchIdx = oldPol.params.findIndex((p, idx) => {
      const np = newPol.params[idx];
      return p.type !== null && np?.type !== null && np?.type !== undefined && p.type !== np.type;
    });
    if (paramTypeMismatchIdx !== -1) {
      const oldP = oldPol.params[paramTypeMismatchIdx]!;
      const newP = newPol.params[paramTypeMismatchIdx]!;
      items.push({
        kind: "policy",
        target: key,
        classification: "unknown",
        summary: `Policy '${key}' parameter type changed at position ${paramTypeMismatchIdx} (${oldP.type} -> ${newP.type}).`,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      });
      continue;
    }
    const displayMap = new Map<string, string>();
    for (let i = 0; i < newPol.params.length; i += 1) {
      const p = newPol.params[i];
      if (p !== undefined) {
        displayMap.set(`__p${i}`, p.name);
      }
    }

    const oldSlotted = renameParamsToSlots(oldInlined.expr, oldPol.params);
    const newSlotted = renameParamsToSlots(newInlined.expr, newPol.params);
    const schemaMeta = buildPolicySchemaHints(oldPol, newPol, schema);

    items.push(
      await compareBooleanExpressions({
        kind: "policy",
        target: key,
        oldExpr: oldSlotted,
        newExpr: newSlotted,
        exactParamsMatch,
        schemaHints: schemaMeta.hints,
        nullableHints: schemaMeta.nullableHints,
        oldNullableHints: schemaMeta.oldNullableHints,
        newNullableHints: schemaMeta.newNullableHints,
        conflictingKinds: schemaMeta.conflictingKinds,
        oldStateDomains: schemaMeta.oldStateDomains,
        newStateDomains: schemaMeta.newStateDomains,
        displayMap,
        solverMode,
        getZ3Ctx,
        oldDetail: oldPol.body,
        newDetail: newPol.body,
      }),
    );
  }

  // 1b. Effective policies across fallback chains (detects shadowing policies)
  const modelNamesWithPolicies = new Set<string>();
  for (const p of oldPolicies.values()) modelNamesWithPolicies.add(p.modelName);
  for (const p of newPolicies.values()) modelNamesWithPolicies.add(p.modelName);

  const pickEffective = (
    policyMap: ReadonlyMap<string, CanonicalPolicy>,
    modelName: string,
    op: "delete" | "update" | "increment_debit" | "increment_credit",
  ): { key: string; policies: CanonicalPolicy[] } | undefined => {
    const get = (action: string): CanonicalPolicy | undefined =>
      policyMap.get(`${modelName}.${action}`);
    switch (op) {
      case "delete": {
        const p = get("delete") ?? get("write");
        return p !== undefined ? { key: p.action, policies: [p] } : undefined;
      }
      case "update": {
        const w = get("write");
        const d = get("debit");
        if (w !== undefined && d !== undefined) {
          return { key: "debit+write", policies: [w, d] };
        }
        const p = w ?? d ?? get("reply");
        return p !== undefined ? { key: p.action, policies: [p] } : undefined;
      }
      case "increment_debit": {
        const p = get("debit") ?? get("write");
        return p !== undefined ? { key: p.action, policies: [p] } : undefined;
      }
      case "increment_credit": {
        const p = get("credit") ?? get("write") ?? get("debit");
        return p !== undefined ? { key: p.action, policies: [p] } : undefined;
      }
    }
  };

  const inlinePolicyConj = (
    policies: readonly CanonicalPolicy[],
    preds: ReturnType<typeof buildPredMap>,
  ): { ok: true; expr: Expr; detail: string; basePolicy: CanonicalPolicy } | { ok: false; reason: string; detail: string } => {
    const basePolicy = policies[0]!;
    const detail = policies.map((p) => (policies.length > 1 ? `(${p.body})` : p.body)).join(" && ");
    let combined: Expr | undefined;
    for (const pol of policies) {
      if (pol.params.length !== basePolicy.params.length) {
        return {
          ok: false,
          reason: `Policy parameter count mismatch across fallback chain (${basePolicy.action} vs ${pol.action}).`,
          detail,
        };
      }
      const parsed = parseCanonicalExpr(pol.body);
      if (parsed === undefined) {
        return { ok: false, reason: `Could not parse policy '${pol.modelName}.${pol.action}'.`, detail };
      }
      const inlined = inlinePreds(parsed, preds.map, preds.invalidNames, new Set(), 0);
      if (!inlined.ok) {
        return { ok: false, reason: inlined.reason, detail };
      }
      const slotted = renameParamsToSlots(inlined.expr, pol.params);
      combined =
        combined === undefined
          ? slotted
          : {
              kind: "BinaryExpr",
              op: "&&",
              left: combined,
              right: slotted,
              span: slotted.span,
            };
    }
    return { ok: true, expr: combined!, detail, basePolicy };
  };

  for (const modelName of [...modelNamesWithPolicies].sort(cmpStr)) {
    for (const op of ["delete", "update", "increment_debit", "increment_credit"] as const) {
      const oldEff = pickEffective(oldPolicies, modelName, op);
      const newEff = pickEffective(newPolicies, modelName, op);
      if (oldEff === undefined || newEff === undefined) {
        continue;
      }
      // Only compare when fallback precedence actually shifted (shadowing or conjunction change).
      if (oldEff.key === newEff.key) {
        continue;
      }
      const target = `${modelName}.effective.${op}`;
      const oldConj = inlinePolicyConj(oldEff.policies, oldPreds);
      const newConj = inlinePolicyConj(newEff.policies, newPreds);
      if (!oldConj.ok || !newConj.ok) {
        items.push({
          kind: "policy",
          target,
          classification: "unknown",
          summary: `Effective policy '${target}' (${oldEff.key} -> ${newEff.key}) could not be expanded: ${!oldConj.ok ? oldConj.reason : (!newConj.ok ? newConj.reason : "")}`,
          oldDetail: oldConj.detail,
          newDetail: newConj.detail,
        });
        continue;
      }
      if (oldConj.basePolicy.params.length !== newConj.basePolicy.params.length) {
        items.push({
          kind: "policy",
          target,
          classification: "unknown",
          summary: `Effective policy '${target}' (${oldEff.key} -> ${newEff.key}) parameter count changed.`,
          oldDetail: oldConj.detail,
          newDetail: newConj.detail,
        });
        continue;
      }
      const displayMap = new Map<string, string>();
      for (let i = 0; i < newConj.basePolicy.params.length; i += 1) {
        const p = newConj.basePolicy.params[i];
        if (p !== undefined) {
          displayMap.set(`__p${i}`, p.name);
        }
      }
      const schemaMeta = buildPolicySchemaHints(
        oldConj.basePolicy,
        newConj.basePolicy,
        schema,
      );
      const compared = await compareBooleanExpressions({
        kind: "policy",
        target,
        oldExpr: oldConj.expr,
        newExpr: newConj.expr,
        exactParamsMatch: false,
        schemaHints: schemaMeta.hints,
        nullableHints: schemaMeta.nullableHints,
        oldNullableHints: schemaMeta.oldNullableHints,
        newNullableHints: schemaMeta.newNullableHints,
        conflictingKinds: schemaMeta.conflictingKinds,
        oldStateDomains: schemaMeta.oldStateDomains,
        newStateDomains: schemaMeta.newStateDomains,
        displayMap,
        solverMode,
        getZ3Ctx,
        oldDetail: oldConj.detail,
        newDetail: newConj.detail,
      });
      if (
        compared.classification === "widening" ||
        compared.classification === "incomparable" ||
        compared.classification === "unknown"
      ) {
        items.push({
          ...compared,
          summary: `Effective policy '${target}' shifted (${oldEff.key} -> ${newEff.key}): ${compared.summary}`,
        });
      }
    }
  }

  // 2. Field invariants (including removed models/fields carrying invariants)
  const oldModelMap = new Map<string, CanonicalModel>();
  for (const m of oldSpec.models) {
    if (!dupModels.has(m.name)) oldModelMap.set(m.name, m);
  }
  const newModelMap = new Map<string, CanonicalModel>();
  for (const m of newSpec.models) {
    if (!dupModels.has(m.name)) newModelMap.set(m.name, m);
  }
  const allOldModels = [...oldModelMap.keys()].sort(cmpStr);

  for (const modelName of allOldModels) {
    const oldModel = oldModelMap.get(modelName);
    if (oldModel === undefined) continue;
    const newModel = newModelMap.get(modelName);

    if (newModel === undefined) {
      for (const oldField of oldModel.fields) {
        const target = `${modelName}.${oldField.name}`;
        if (dupFields.has(target)) continue;
        if (oldField.invariant !== null) {
          items.push({
            kind: "invariant",
            target,
            classification: "removed",
            summary: `Invariant field '${target}' was removed with model '${modelName}'.`,
            oldDetail: oldField.invariant,
          });
        }
      }
      continue;
    }

    const oldFields = new Map<string, CanonicalField>();
    for (const f of oldModel.fields) {
      if (!dupFields.has(`${modelName}.${f.name}`)) oldFields.set(f.name, f);
    }
    const newFields = new Map<string, CanonicalField>();
    for (const f of newModel.fields) {
      if (!dupFields.has(`${modelName}.${f.name}`)) newFields.set(f.name, f);
    }
    const allFields = [...new Set([...oldFields.keys(), ...newFields.keys()])].sort(cmpStr);
    const schemaMeta = buildInvariantSchemaHints(modelName, schema);

    for (const fieldName of allFields) {
      const target = `${modelName}.${fieldName}`;
      const oldField = oldFields.get(fieldName);
      const newField = newFields.get(fieldName);
      if (oldField !== undefined && newField === undefined) {
        if (oldField.invariant !== null) {
          items.push({
            kind: "invariant",
            target,
            classification: "removed",
            summary: `Invariant field '${target}' was removed.`,
            oldDetail: oldField.invariant,
          });
        }
        continue;
      }
      if (oldField === undefined || newField === undefined) continue;
      const oldInv = oldField.invariant;
      const newInv = newField.invariant;
      if (oldInv === null && newInv === null) continue;
      if (oldInv !== null && newInv === null) {
        items.push({
          kind: "invariant",
          target,
          classification: "widening",
          summary: `Invariant on '${target}' was removed.`,
          oldDetail: oldInv,
        });
        continue;
      }
      if (oldInv === null && newInv !== null) {
        items.push({
          kind: "invariant",
          target,
          classification: "narrowing",
          summary: `Invariant on '${target}' was added.`,
          newDetail: newInv,
        });
        continue;
      }
      if (oldInv === null || newInv === null) continue;

      const oldParsed = parseCanonicalExpr(oldInv);
      if (oldParsed === undefined) {
        items.push({
          kind: "invariant",
          target,
          classification: "unknown",
          summary: `Could not parse old invariant on '${target}'.`,
          oldDetail: oldInv,
          newDetail: newInv,
        });
        continue;
      }
      const newParsed = parseCanonicalExpr(newInv);
      if (newParsed === undefined) {
        items.push({
          kind: "invariant",
          target,
          classification: "unknown",
          summary: `Could not parse new invariant on '${target}'.`,
          oldDetail: oldInv,
          newDetail: newInv,
        });
        continue;
      }

      const oldInlined = inlinePreds(oldParsed, oldPreds.map, oldPreds.invalidNames, new Set(), 0);
      if (!oldInlined.ok) {
        items.push({
          kind: "invariant",
          target,
          classification: "unknown",
          summary: `Could not expand old invariant on '${target}': ${oldInlined.reason}`,
          oldDetail: oldInv,
          newDetail: newInv,
        });
        continue;
      }
      const newInlined = inlinePreds(newParsed, newPreds.map, newPreds.invalidNames, new Set(), 0);
      if (!newInlined.ok) {
        items.push({
          kind: "invariant",
          target,
          classification: "unknown",
          summary: `Could not expand new invariant on '${target}': ${newInlined.reason}`,
          oldDetail: oldInv,
          newDetail: newInv,
        });
        continue;
      }

      items.push(
        await compareBooleanExpressions({
          kind: "invariant",
          target,
          oldExpr: oldInlined.expr,
          newExpr: newInlined.expr,
          exactParamsMatch: true,
          schemaHints: schemaMeta.hints,
          nullableHints: schemaMeta.nullableHints,
          oldNullableHints: schemaMeta.oldNullableHints,
          newNullableHints: schemaMeta.newNullableHints,
          conflictingKinds: schemaMeta.conflictingKinds,
          oldStateDomains: schemaMeta.oldStateDomains,
          newStateDomains: schemaMeta.newStateDomains,
          displayMap: new Map(),
          solverMode,
          getZ3Ctx,
          oldDetail: oldInv,
          newDetail: newInv,
        }),
      );
    }
  }

  // 3. State machines
  items.push(
    ...diffStates(
      oldSpec.states.filter((s) => !dupStates.has(`${s.modelName}.${s.fieldName}`)),
      newSpec.states.filter((s) => !dupStates.has(`${s.modelName}.${s.fieldName}`)),
    ),
  );

  // 4. Taint annotations
  items.push(...diffTaints(oldSpec.models, newSpec.models, dupModels, dupFields));

  // 5. Endpoint guardrails, signatures, effects, requires, and ensures
  items.push(
    ...(await diffGuardrails(
      oldSpec.endpoints,
      newSpec.endpoints,
      dupEndpoints,
      schema,
      oldPreds,
      newPreds,
      solverMode,
      getZ3Ctx,
    )),
  );

  // 6. Extern functions
  if ((oldSpec.externFns?.length ?? 0) > 0 || (newSpec.externFns?.length ?? 0) > 0) {
    items.push(
      ...(await diffExternFns(
        oldSpec.externFns ?? [],
        newSpec.externFns ?? [],
        dupExterns,
        schema,
        oldPreds,
        newPreds,
        solverMode,
        getZ3Ctx,
      )),
    );
  }

  const counts: Record<DiffClassification, number> = {
    unchanged: 0,
    equivalent: 0,
    narrowing: 0,
    widening: 0,
    incomparable: 0,
    added: 0,
    removed: 0,
    unknown: 0,
  };
  for (const item of items) {
    counts[item.classification] += 1;
  }

  const hasWidening =
    counts.widening > 0 || counts.incomparable > 0 || counts.removed > 0;
  const hasUnknown = counts.unknown > 0;
  const ok = !hasWidening && !hasUnknown;

  return {
    ok,
    hasWidening,
    hasUnknown,
    oldFile: oldNorm.file,
    newFile: newNorm.file,
    items,
    counts,
  };
}

function formatCounterexampleInline(ce: Counterexample): string {
  return Object.entries(ce)
    .sort(([a], [b]) => cmpStr(a, b))
    .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
    .join(", ");
}

function escapeMdCell(text: string): string {
  return text.replaceAll("|", "\\|").replace(/[\r\n]+/g, " ");
}

function escapeMdInlineCode(text: string): string {
  const cleaned = text.replace(/[\r\n]+/g, " ");
  const maxRun = (cleaned.match(/`+/g) ?? []).reduce(
    (max, run) => Math.max(max, run.length),
    0,
  );
  const fence = "`".repeat(maxRun + 1);
  const needsPad = cleaned.startsWith("`") || cleaned.endsWith("`");
  return needsPad ? `${fence} ${cleaned} ${fence}` : `${fence}${cleaned}${fence}`;
}

export function formatSpecDiffHuman(result: SpecDiffResult): string {
  const lines: string[] = [];
  const verdict = result.ok
    ? "OK (no widening or unknown changes)"
    : result.hasWidening && result.hasUnknown
      ? "FAILED (widening and unknown changes detected)"
      : result.hasWidening
        ? "FAILED (widening/breaking security changes detected)"
        : "FAILED (unknown/unverified changes detected)";

  lines.push(`Verdict Semantic Diff: ${result.oldFile} -> ${result.newFile}`);
  lines.push(`Status: ${verdict}`);

  if (result.items.length === 0) {
    lines.push("No policies, invariants, states, taint annotations, or guardrails to compare.");
    return lines.join("\n");
  }

  for (const item of result.items) {
    const tag = item.classification.toUpperCase().padEnd(12, " ");
    const solverNote = item.solver !== undefined ? ` [${item.solver}]` : "";
    lines.push(`  [${tag}] ${item.kind} ${item.target}${solverNote} - ${item.summary}`);
    if (item.wideningCounterexample !== undefined) {
      lines.push(
        `                 widening example: ${formatCounterexampleInline(item.wideningCounterexample)}`,
      );
    }
    if (item.narrowingCounterexample !== undefined) {
      lines.push(
        `                 narrowing example: ${formatCounterexampleInline(item.narrowingCounterexample)}`,
      );
    }
  }

  const c = result.counts;
  lines.push(
    `Summary: widening=${c.widening}, incomparable=${c.incomparable}, removed=${c.removed}, unknown=${c.unknown}, narrowing=${c.narrowing}, added=${c.added}, equivalent=${c.equivalent}, unchanged=${c.unchanged}`,
  );
  return lines.join("\n");
}

export function formatSpecDiffJson(result: SpecDiffResult): string {
  return JSON.stringify(result, null, 2);
}

export function formatSpecDiffMarkdown(result: SpecDiffResult): string {
  const lines: string[] = [];
  const heading = result.ok
    ? "PASS — No semantic widening or unverified security changes"
    : result.hasWidening
      ? "FAIL — Semantic widening or removed security rules detected"
      : "FAIL — Unverified (unknown) security changes detected";

  lines.push(`## Verdict Semantic Diff: ${heading}`);
  lines.push("");
  lines.push(`- **Baseline:** ${escapeMdInlineCode(result.oldFile)}`);
  lines.push(`- **Target:** ${escapeMdInlineCode(result.newFile)}`);
  const c = result.counts;
  lines.push(
    `- **Counts:** widening: ${c.widening} | incomparable: ${c.incomparable} | removed: ${c.removed} | unknown: ${c.unknown} | narrowing: ${c.narrowing} | added: ${c.added} | equivalent: ${c.equivalent} | unchanged: ${c.unchanged}`,
  );
  lines.push("");

  if (result.items.length === 0) {
    lines.push("_No policies, invariants, states, taint annotations, or guardrails to compare._");
    return lines.join("\n");
  }

  lines.push("| Classification | Kind | Target | Summary | Counterexample |");
  lines.push("| --- | --- | --- | --- | --- |");

  for (const item of result.items) {
    const examples: string[] = [];
    if (item.wideningCounterexample !== undefined) {
      examples.push(`widening: ${escapeMdInlineCode(formatCounterexampleInline(item.wideningCounterexample))}`);
    }
    if (item.narrowingCounterexample !== undefined) {
      examples.push(`narrowing: ${escapeMdInlineCode(formatCounterexampleInline(item.narrowingCounterexample))}`);
    }
    const ceText = examples.length > 0 ? examples.join("; ") : "—";
    lines.push(
      `| \`${item.classification}\` | ${item.kind} | ${escapeMdCell(escapeMdInlineCode(item.target))} | ${escapeMdCell(item.summary)} | ${escapeMdCell(ceText)} |`,
    );
  }

  return lines.join("\n");
}
