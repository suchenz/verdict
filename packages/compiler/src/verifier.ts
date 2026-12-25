import type { Arith, Bool, Context } from "z3-solver";
import type {
  CallExpr,
  EndpointDecl,
  Expr,
  ObjectExpr,
  PolicyDecl,
  PredDecl,
  Program,
  Statement,
} from "./ast.js";
import {
  computeEndpointCacheKeyWithShared,
  extractSharedSpecHeader,
  type CachedEndpointResult,
  type VerificationCache,
} from "./cache.js";
import {
  checkProgram,
  type CheckedProgram,
  type EndpointInfo,
  type ExternFnInfo,
  type ModelInfo,
  type ValueType,
} from "./checker.js";
import type {
  Counterexample,
  Diagnostic,
  DiagnosticCategory,
  Span,
} from "./diagnostics.js";
import {
  evalSmtExpr,
  solveLight,
  type SmtCheckOutcome,
  type SmtExpr,
  type SmtSort,
  type SmtVar,
} from "./light-solver.js";
import { loadProgram, type ModuleResolver } from "./loader.js";
import { parse } from "./parser.js";
import { verifySpecLock, type SpecLockFile } from "./spec-lock.js";
import { getZ3 } from "./z3.js";

export type ClaimKind = "access_control" | "invariant" | "ensures";
export type SolverMode = "auto" | "builtin" | "z3";
export type SolverEngine = "builtin" | "z3";

export interface ProvedClaim {
  kind: ClaimKind;
  endpoint: string;
  description: string;
  span: Span;
  solver?: SolverEngine;
}

export interface VerificationResult {
  diagnostics: Diagnostic[];
  provedClaims: ProvedClaim[];
  solverUsed?: SolverEngine;
  cacheStats?: { hits: number; misses: number };
}

export interface CheckPipelineResult {
  program: Program;
  checked: CheckedProgram;
  diagnostics: Diagnostic[];
  provedClaims: ProvedClaim[];
  solverUsed?: SolverEngine;
  cacheStats?: { hits: number; misses: number };
}

export type Ctx = Context<"verdict">;
type VarKind = "int" | "bool" | "string" | "id";

interface SmtVal {
  kind: VarKind;
  expr: SmtExpr;
}

interface Z3Val {
  kind: "int" | "bool";
  expr: Arith<"verdict"> | Bool<"verdict">;
}

interface FetchedRecord {
  varName: string;
  modelName: string;
  idPath: string | undefined;
  idVal: SmtVal | undefined;
  filterVals?: Array<readonly [string, SmtVal]>;
  span: Span;
}

interface OptionalExternRecord {
  varName: string;
  valueType: ValueType;
}

interface PathState {
  declaredVars: SmtVar[];
  assumptions: SmtExpr[];
  bindings: Map<string, SmtVal>;
  modelBindings: Map<string, string>;
  fetchedRecords: FetchedRecord[];
  optionalFindRecords: Map<string, FetchedRecord>;
  optionalExternRecords: Map<string, OptionalExternRecord>;
  checkedPolicies: Set<string>;
  stateValues: Map<string, string>;
  varRecordDeps: Map<string, Set<string>>;
  lastClockMsVar?: SmtExpr;
  lastClockSecVar?: SmtExpr;
  terminated: boolean;
}

interface ObligationRecord {
  kind: ClaimKind;
  endpoint: string;
  description: string;
  span: Span;
  failed: boolean;
  solver?: SolverEngine;
}

interface MissingWitness {
  paramName: string;
  modelName: string | undefined;
  aliasPrefix: string;
}

const SOLVER_TIMEOUT_MS = 5000;
const MAX_PATHS_PER_ENDPOINT = 32;
const MAX_PRED_DEPTH = 16;

const AUTH_USER_FIELDS: ReadonlyArray<readonly [string, VarKind]> = [
  ["id", "id"],
  ["role", "string"],
  ["isActive", "bool"],
  ["kind", "string"],
  ["tenantId", "id"],
];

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

function valueTypeToVarKind(type: ValueType): VarKind | undefined {
  switch (type.kind) {
    case "primitive":
      switch (type.name) {
        case "Id":
          return "id";
        case "Int":
          return "int";
        case "String":
          return "string";
        case "Bool":
          return "bool";
        case "Null":
        case "Unknown":
          return undefined;
      }
    case "state":
      return "string";
    case "model":
    case "list":
    case "object":
    case "option":
      return undefined;
  }
}

function varKindToSmtSort(kind: VarKind): SmtSort {
  if (kind === "bool") {
    return "bool";
  }
  if (kind === "string") {
    return "string";
  }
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

function clonePath(path: PathState): PathState {
  const varRecordDeps = new Map<string, Set<string>>();
  for (const [key, deps] of path.varRecordDeps) {
    varRecordDeps.set(key, new Set(deps));
  }
  const cloned: PathState = {
    declaredVars: [...path.declaredVars],
    assumptions: [...path.assumptions],
    bindings: new Map(path.bindings),
    modelBindings: new Map(path.modelBindings),
    fetchedRecords: [...path.fetchedRecords],
    optionalFindRecords: new Map(path.optionalFindRecords),
    optionalExternRecords: new Map(path.optionalExternRecords),
    checkedPolicies: new Set(path.checkedPolicies),
    stateValues: new Map(path.stateValues),
    varRecordDeps,
    terminated: path.terminated,
  };
  if (path.lastClockMsVar !== undefined) {
    cloned.lastClockMsVar = path.lastClockMsVar;
  }
  if (path.lastClockSecVar !== undefined) {
    cloned.lastClockSecVar = path.lastClockSecVar;
  }
  return cloned;
}

function expandRecordDeps(
  idents: ReadonlySet<string>,
  path: PathState,
): Set<string> {
  const result = new Set<string>(idents);
  const worklist = [...idents];
  while (worklist.length > 0) {
    const cur = worklist.pop();
    if (cur === undefined) {
      continue;
    }
    const deps = path.varRecordDeps.get(cur);
    if (deps === undefined) {
      continue;
    }
    for (const dep of deps) {
      if (!result.has(dep)) {
        result.add(dep);
        worklist.push(dep);
      }
    }
  }
  return result;
}

function smtExprKey(expr: SmtExpr): string {
  switch (expr.kind) {
    case "intLit":
      return `i:${expr.value}`;
    case "boolLit":
      return `b:${expr.value}`;
    case "var":
      return `v:${expr.sort}:${expr.name}`;
    case "not":
      return `!(${smtExprKey(expr.operand)})`;
    case "and":
      return `&&(${expr.operands.map(smtExprKey).join(",")})`;
    case "or":
      return `||(${expr.operands.map(smtExprKey).join(",")})`;
    case "eq":
    case "neq":
    case "lt":
    case "lte":
    case "gt":
    case "gte":
    case "add":
    case "sub":
    case "mul":
    case "div":
      return `${expr.kind}(${smtExprKey(expr.left)},${smtExprKey(expr.right)})`;
  }
}

function smtExprsEqual(a: SmtExpr, b: SmtExpr): boolean {
  return smtExprKey(a) === smtExprKey(b);
}

function stmtAlwaysTerminates(stmt: Statement): boolean {
  switch (stmt.kind) {
    case "ReturnStmt":
      return true;
    case "ExprStmt":
      return isDenyCall(stmt.expr);
    case "IfStmt": {
      if (stmt.elseBranch === undefined) {
        return false;
      }
      const elseTerminates = Array.isArray(stmt.elseBranch)
        ? blockAlwaysTerminates(stmt.elseBranch)
        : stmtAlwaysTerminates(stmt.elseBranch);
      return blockAlwaysTerminates(stmt.thenBranch) && elseTerminates;
    }
    case "TransactionStmt":
      return blockAlwaysTerminates(stmt.body);
    case "LetStmt":
    case "GuardStmt":
    case "TransitionStmt":
      return false;
  }
}

function blockAlwaysTerminates(stmts: Statement[]): boolean {
  return stmts.some(stmtAlwaysTerminates);
}

function guardOtherwiseTerminates(otherwise: Statement[] | Expr): boolean {
  return Array.isArray(otherwise)
    ? blockAlwaysTerminates(otherwise)
    : isDenyCall(otherwise);
}

function extractNullCheckVar(expr: Expr): string | undefined {
  if (expr.kind !== "BinaryExpr") {
    return undefined;
  }
  if (expr.left.kind === "IdentExpr" && expr.right.kind === "NullLit") {
    return expr.left.name;
  }
  if (expr.right.kind === "IdentExpr" && expr.left.kind === "NullLit") {
    return expr.right.name;
  }
  return undefined;
}

function extractNonNullVars(
  expr: Expr,
  negated: boolean,
  out = new Set<string>(),
): Set<string> {
  if (expr.kind === "UnaryExpr" && expr.op === "!") {
    return extractNonNullVars(expr.operand, !negated, out);
  }
  if (expr.kind === "BinaryExpr") {
    if (expr.op === "&&" && !negated) {
      extractNonNullVars(expr.left, false, out);
      extractNonNullVars(expr.right, false, out);
      return out;
    }
    if (expr.op === "||" && negated) {
      extractNonNullVars(expr.left, true, out);
      extractNonNullVars(expr.right, true, out);
      return out;
    }
    if ((expr.op === "!=" && !negated) || (expr.op === "==" && negated)) {
      const varName = extractNullCheckVar(expr);
      if (varName !== undefined) {
        out.add(varName);
      }
    }
  }
  return out;
}

function parseDbCall(
  expr: CallExpr,
): { modelName: string; op: string } | undefined {
  if (expr.callee.kind !== "MemberExpr") {
    return undefined;
  }
  const op = expr.callee.property;
  const obj = expr.callee.object;
  if (obj.kind !== "MemberExpr" || obj.object.kind !== "IdentExpr") {
    return undefined;
  }
  if (obj.object.name !== "db") {
    return undefined;
  }
  return { modelName: obj.property, op };
}

function isDenyCall(expr: Expr): boolean {
  return (
    expr.kind === "CallExpr" &&
    expr.callee.kind === "IdentExpr" &&
    expr.callee.name === "deny"
  );
}

function collectReferencedPaths(
  expr: Expr,
  aliases?: ReadonlyMap<string, string>,
  preds?: ReadonlyMap<string, PredDecl>,
  out = new Set<string>(),
  depth = 0,
  skipParams?: ReadonlySet<string>,
): Set<string> {
  switch (expr.kind) {
    case "IdentExpr": {
      if (skipParams?.has(expr.name) === true && aliases?.has(expr.name) !== true) {
        return out;
      }
      const resolved = aliases?.get(expr.name) ?? expr.name;
      out.add(resolved);
      return out;
    }
    case "MemberExpr": {
      if (expr.object.kind === "IdentExpr") {
        const alias = aliases?.get(expr.object.name);
        if (alias !== undefined) {
          out.add(`${alias}.${expr.property}`);
          return out;
        }
      }
      const key = memberPathKey(expr);
      if (key !== undefined) {
        out.add(key);
        return out;
      }
      collectReferencedPaths(expr.object, aliases, preds, out, depth, skipParams);
      return out;
    }
    case "UnaryExpr":
      return collectReferencedPaths(
        expr.operand,
        aliases,
        preds,
        out,
        depth,
        skipParams,
      );
    case "BinaryExpr":
      collectReferencedPaths(expr.left, aliases, preds, out, depth, skipParams);
      collectReferencedPaths(expr.right, aliases, preds, out, depth, skipParams);
      return out;
    case "CallExpr": {
      if (expr.callee.kind === "IdentExpr") {
        const pred = preds?.get(expr.callee.name);
        if (pred !== undefined && depth < MAX_PRED_DEPTH) {
          const predAliases = new Map<string, string>();
          const nonPathParams = new Set<string>();
          for (let i = 0; i < pred.params.length; i += 1) {
            const param = pred.params[i];
            const arg = expr.args[i];
            if (param === undefined || arg === undefined) {
              continue;
            }
            if (arg.kind === "IdentExpr") {
              if (
                skipParams?.has(arg.name) === true &&
                aliases?.has(arg.name) !== true
              ) {
                nonPathParams.add(param.name);
              } else {
                predAliases.set(param.name, aliases?.get(arg.name) ?? arg.name);
              }
            } else if (arg.kind === "MemberExpr") {
              let resolved: string | undefined;
              if (arg.object.kind === "IdentExpr") {
                const baseAlias = aliases?.get(arg.object.name);
                if (baseAlias !== undefined) {
                  resolved = `${baseAlias}.${arg.property}`;
                }
              }
              resolved ??= memberPathKey(arg);
              if (resolved !== undefined) {
                predAliases.set(param.name, resolved);
              } else {
                nonPathParams.add(param.name);
                collectReferencedPaths(
                  arg,
                  aliases,
                  preds,
                  out,
                  depth + 1,
                  skipParams,
                );
              }
            } else {
              nonPathParams.add(param.name);
              collectReferencedPaths(
                arg,
                aliases,
                preds,
                out,
                depth + 1,
                skipParams,
              );
            }
          }
          collectReferencedPaths(
            pred.body,
            predAliases,
            preds,
            out,
            depth + 1,
            nonPathParams,
          );
          return out;
        }
      }
      collectReferencedPaths(expr.callee, aliases, preds, out, depth, skipParams);
      for (const arg of expr.args) {
        collectReferencedPaths(arg, aliases, preds, out, depth, skipParams);
      }
      return out;
    }
    case "IndexExpr":
      collectReferencedPaths(expr.object, aliases, preds, out, depth, skipParams);
      collectReferencedPaths(expr.index, aliases, preds, out, depth, skipParams);
      return out;
    case "ListExpr":
      for (const elem of expr.elements) {
        collectReferencedPaths(elem, aliases, preds, out, depth, skipParams);
      }
      return out;
    case "ObjectExpr":
      for (const prop of expr.properties) {
        collectReferencedPaths(
          prop.value,
          aliases,
          preds,
          out,
          depth,
          skipParams,
        );
      }
      return out;
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return out;
  }
}

function collectRootIdents(expr: Expr, out = new Set<string>()): Set<string> {
  switch (expr.kind) {
    case "IdentExpr":
      out.add(expr.name);
      return out;
    case "MemberExpr":
      return collectRootIdents(expr.object, out);
    case "UnaryExpr":
      return collectRootIdents(expr.operand, out);
    case "BinaryExpr":
      collectRootIdents(expr.left, out);
      collectRootIdents(expr.right, out);
      return out;
    case "CallExpr":
      for (const arg of expr.args) {
        collectRootIdents(arg, out);
      }
      return out;
    case "IndexExpr":
      collectRootIdents(expr.object, out);
      collectRootIdents(expr.index, out);
      return out;
    case "ListExpr":
      for (const elem of expr.elements) {
        collectRootIdents(elem, out);
      }
      return out;
    case "ObjectExpr":
      for (const prop of expr.properties) {
        collectRootIdents(prop.value, out);
      }
      return out;
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return out;
  }
}

function formatExpr(
  expr: Expr,
  aliases?: ReadonlyMap<string, string>,
): string {
  switch (expr.kind) {
    case "IntLit":
      return expr.raw;
    case "StringLit":
      return JSON.stringify(expr.value);
    case "BoolLit":
      return expr.value ? "true" : "false";
    case "NullLit":
      return "null";
    case "IdentExpr":
      return aliases?.get(expr.name) ?? expr.name;
    case "MemberExpr": {
      if (expr.object.kind === "IdentExpr") {
        const alias = aliases?.get(expr.object.name);
        if (alias !== undefined) {
          return `${alias}.${expr.property}`;
        }
      }
      return `${formatExpr(expr.object, aliases)}.${expr.property}`;
    }
    case "UnaryExpr":
      return `${expr.op}${formatExpr(expr.operand, aliases)}`;
    case "BinaryExpr":
      return `(${formatExpr(expr.left, aliases)} ${expr.op} ${formatExpr(expr.right, aliases)})`;
    case "CallExpr": {
      const args = expr.args.map((a) => formatExpr(a, aliases)).join(", ");
      return `${formatExpr(expr.callee, aliases)}(${args})`;
    }
    case "IndexExpr":
      return `${formatExpr(expr.object, aliases)}[${formatExpr(expr.index, aliases)}]`;
    case "ListExpr":
      return `[${expr.elements.map((e) => formatExpr(e, aliases)).join(", ")}]`;
    case "ObjectExpr": {
      const props = expr.properties
        .map((p) => `${p.key}: ${formatExpr(p.value, aliases)}`)
        .join(", ");
      return `{ ${props} }`;
    }
  }
}

function spanKey(span: Span): string {
  return `${span.file}:${span.startLine}:${span.startCol}:${span.endLine}:${span.endCol}`;
}

function dedupeObjectProps<T extends { key: string }>(
  props: readonly T[],
): T[] {
  const byKey = new Map<string, T>();
  for (const prop of props) {
    byKey.set(prop.key, prop);
  }
  return [...byKey.values()];
}

function toZ3Expr(
  ctx: Ctx,
  expr: SmtExpr,
  z3Vars: Map<string, Z3Val>,
): Z3Val | undefined {
  switch (expr.kind) {
    case "intLit":
      return { kind: "int", expr: ctx.Int.val(expr.value.toString()) };
    case "boolLit":
      return { kind: "bool", expr: ctx.Bool.val(expr.value) };
    case "var": {
      const existing = z3Vars.get(expr.name);
      if (existing !== undefined) {
        return existing;
      }
      const created: Z3Val =
        expr.sort === "bool"
          ? { kind: "bool", expr: ctx.Bool.const(expr.name) }
          : { kind: "int", expr: ctx.Int.const(expr.name) };
      z3Vars.set(expr.name, created);
      return created;
    }
    case "not": {
      const op = toZ3Expr(ctx, expr.operand, z3Vars);
      if (op === undefined || op.kind !== "bool") {
        return undefined;
      }
      return { kind: "bool", expr: (op.expr as Bool<"verdict">).not() };
    }
    case "and": {
      const ops: Bool<"verdict">[] = [];
      for (const operand of expr.operands) {
        const val = toZ3Expr(ctx, operand, z3Vars);
        if (val === undefined || val.kind !== "bool") {
          return undefined;
        }
        ops.push(val.expr as Bool<"verdict">);
      }
      if (ops.length === 0) {
        return { kind: "bool", expr: ctx.Bool.val(true) };
      }
      return { kind: "bool", expr: ctx.And(...ops) };
    }
    case "or": {
      const ops: Bool<"verdict">[] = [];
      for (const operand of expr.operands) {
        const val = toZ3Expr(ctx, operand, z3Vars);
        if (val === undefined || val.kind !== "bool") {
          return undefined;
        }
        ops.push(val.expr as Bool<"verdict">);
      }
      if (ops.length === 0) {
        return { kind: "bool", expr: ctx.Bool.val(false) };
      }
      return { kind: "bool", expr: ctx.Or(...ops) };
    }
    case "eq":
    case "neq": {
      const l = toZ3Expr(ctx, expr.left, z3Vars);
      const r = toZ3Expr(ctx, expr.right, z3Vars);
      if (l === undefined || r === undefined || l.kind !== r.kind) {
        return undefined;
      }
      if (l.kind === "bool") {
        const lb = l.expr as Bool<"verdict">;
        const rb = r.expr as Bool<"verdict">;
        return { kind: "bool", expr: expr.kind === "eq" ? lb.eq(rb) : lb.neq(rb) };
      }
      const li = l.expr as Arith<"verdict">;
      const ri = r.expr as Arith<"verdict">;
      return { kind: "bool", expr: expr.kind === "eq" ? li.eq(ri) : li.neq(ri) };
    }
    case "lt":
    case "lte":
    case "gt":
    case "gte": {
      const l = toZ3Expr(ctx, expr.left, z3Vars);
      const r = toZ3Expr(ctx, expr.right, z3Vars);
      if (l === undefined || r === undefined || l.kind !== "int" || r.kind !== "int") {
        return undefined;
      }
      const li = l.expr as Arith<"verdict">;
      const ri = r.expr as Arith<"verdict">;
      switch (expr.kind) {
        case "lt":
          return { kind: "bool", expr: li.lt(ri) };
        case "lte":
          return { kind: "bool", expr: li.le(ri) };
        case "gt":
          return { kind: "bool", expr: li.gt(ri) };
        case "gte":
          return { kind: "bool", expr: li.ge(ri) };
      }
    }
    case "add":
    case "sub":
    case "mul":
    case "div": {
      const l = toZ3Expr(ctx, expr.left, z3Vars);
      const r = toZ3Expr(ctx, expr.right, z3Vars);
      if (l === undefined || r === undefined || l.kind !== "int" || r.kind !== "int") {
        return undefined;
      }
      const li = l.expr as Arith<"verdict">;
      const ri = r.expr as Arith<"verdict">;
      switch (expr.kind) {
        case "add":
          return { kind: "int", expr: li.add(ri) };
        case "sub":
          return { kind: "int", expr: li.sub(ri) };
        case "mul":
          return { kind: "int", expr: li.mul(ri) };
        case "div":
          return { kind: "int", expr: li.div(ri) };
      }
    }
  }
}

async function checkWithZ3(
  ctx: Ctx,
  vars: readonly SmtVar[],
  assertions: readonly SmtExpr[],
): Promise<SmtCheckOutcome> {
  const solver = new ctx.Solver();
  solver.set("timeout", SOLVER_TIMEOUT_MS);
  const z3Vars = new Map<string, Z3Val>();

  for (const v of vars) {
    if (v.sort === "bool") {
      z3Vars.set(v.name, { kind: "bool", expr: ctx.Bool.const(v.name) });
    } else {
      const expr = ctx.Int.const(v.name);
      z3Vars.set(v.name, { kind: "int", expr });
      if (v.sort === "string") {
        solver.add(expr.ge(0));
      }
    }
  }

  for (const a of assertions) {
    const z3Expr = toZ3Expr(ctx, a, z3Vars);
    if (z3Expr === undefined || z3Expr.kind !== "bool") {
      return { status: "unknown" };
    }
    solver.add(z3Expr.expr as Bool<"verdict">);
  }

  const result = await solver.check();
  if (result === "sat") {
    const z3Model = solver.model();
    const model: Record<string, number | boolean> = {};
    for (const [name, z3Val] of z3Vars) {
      const evaluated = z3Model.eval(z3Val.expr, true);
      if (z3Val.kind === "bool") {
        if (ctx.isTrue(evaluated)) {
          model[name] = true;
        } else if (ctx.isFalse(evaluated)) {
          model[name] = false;
        }
      } else if (ctx.isIntVal(evaluated)) {
        const raw = evaluated.value();
        const num = Number(raw);
        if (!Number.isSafeInteger(num)) {
          return { status: "unknown" };
        }
        model[name] = num;
      }
    }
    return { status: "sat", model };
  }
  return { status: result };
}

export function createLazyZ3Context(): () => Promise<Ctx> {
  let z3Ctx: Ctx | undefined;
  return async (): Promise<Ctx> => {
    if (z3Ctx === undefined) {
      const api = await getZ3();
      z3Ctx = new api.Context("verdict");
    }
    return z3Ctx;
  };
}

export async function checkSmtWithMode(
  vars: readonly SmtVar[],
  assertions: readonly SmtExpr[],
  solverMode: SolverMode,
  getZ3Ctx: () => Promise<Ctx>,
): Promise<{ outcome: SmtCheckOutcome; engine: SolverEngine }> {
  if (solverMode === "builtin") {
    return { outcome: solveLight(vars, assertions), engine: "builtin" };
  }
  if (solverMode === "auto") {
    const light = solveLight(vars, assertions);
    if (light.status === "unsat" || light.status === "sat") {
      return { outcome: light, engine: "builtin" };
    }
  }
  const ctx = await getZ3Ctx();
  const outcome = await checkWithZ3(ctx, vars, assertions);
  return { outcome, engine: "z3" };
}

class EndpointVerifier {
  private readonly diagnostics: Diagnostic[] = [];
  private readonly obligations = new Map<string, ObligationRecord>();
  private readonly strings = new StringTable();
  private freshCounter = 0;
  private clockCounter = 0;
  private approvalCounter = 0;
  private pathLimitReported = false;
  private solverUsed: SolverEngine | undefined;

  constructor(
    private readonly solverMode: SolverMode,
    private readonly getZ3Ctx: () => Promise<Ctx>,
    private readonly checked: CheckedProgram,
    private readonly endpoint: EndpointDecl,
    private readonly endpointInfo: EndpointInfo,
  ) {}

  async run(): Promise<{
    diagnostics: Diagnostic[];
    provedClaims: ProvedClaim[];
    solverUsed?: SolverEngine;
  }> {
    const initialPath: PathState = {
      declaredVars: [],
      assumptions: [],
      bindings: new Map(),
      modelBindings: new Map(),
      fetchedRecords: [],
      optionalFindRecords: new Map(),
      optionalExternRecords: new Map(),
      checkedPolicies: new Set(),
      stateValues: new Map(),
      varRecordDeps: new Map(),
      terminated: false,
    };

    for (const [paramName, paramType] of this.endpointInfo.paramTypes) {
      if (paramType.kind === "object") {
        for (const [fieldName, fieldType] of Object.entries(paramType.fields)) {
          const kind = valueTypeToVarKind(fieldType);
          if (kind !== undefined) {
            this.declareVar(initialPath, `${paramName}.${fieldName}`, kind);
          }
        }
      } else {
        const kind = valueTypeToVarKind(paramType);
        if (kind !== undefined) {
          this.declareVar(initialPath, paramName, kind);
        }
      }
    }

    for (const req of this.endpoint.requires) {
      const val = this.translateExpr(req, initialPath);
      if (val !== undefined && val.kind === "bool") {
        initialPath.assumptions.push(val.expr);
      }
    }

    const fallthroughPaths = await this.processStatements(this.endpoint.body, [
      initialPath,
    ]);
    for (const path of fallthroughPaths) {
      if (path.terminated) {
        continue;
      }
      await this.checkFetchedReadPolicies(path, this.endpoint.span);
      await this.checkEnsures(path);
    }

    const provedClaims: ProvedClaim[] = [];
    for (const record of this.obligations.values()) {
      if (!record.failed) {
        const claim: ProvedClaim = {
          kind: record.kind,
          endpoint: record.endpoint,
          description: record.description,
          span: record.span,
        };
        if (record.solver !== undefined) {
          claim.solver = record.solver;
        }
        provedClaims.push(claim);
      }
    }

    const out: {
      diagnostics: Diagnostic[];
      provedClaims: ProvedClaim[];
      solverUsed?: SolverEngine;
    } = { diagnostics: this.diagnostics, provedClaims };
    if (this.solverUsed !== undefined) {
      out.solverUsed = this.solverUsed;
    }
    return out;
  }

  private recordEngine(engine: SolverEngine, obligation?: ObligationRecord): void {
    if (engine === "z3") {
      this.solverUsed = "z3";
    } else if (this.solverUsed === undefined) {
      this.solverUsed = "builtin";
    }
    if (obligation !== undefined) {
      if (engine === "z3") {
        obligation.solver = "z3";
      } else if (obligation.solver === undefined) {
        obligation.solver = "builtin";
      }
    }
  }

  private async solveCheck(
    vars: readonly SmtVar[],
    assertions: readonly SmtExpr[],
  ): Promise<{ outcome: SmtCheckOutcome; engine: SolverEngine }> {
    const result = await checkSmtWithMode(
      vars,
      assertions,
      this.solverMode,
      this.getZ3Ctx,
    );
    this.recordEngine(result.engine);
    return result;
  }

  private declareVar(path: PathState, name: string, kind: VarKind): SmtVal {
    const sort = varKindToSmtSort(kind);
    path.declaredVars.push({ name, sort });
    const expr: SmtExpr = { kind: "var", name, sort };
    const v: SmtVal = { kind, expr };
    path.bindings.set(name, v);
    return v;
  }

  private declareFreshVar(
    path: PathState,
    bindingName: string,
    kind: VarKind,
  ): SmtVal {
    this.freshCounter += 1;
    const sym = `${bindingName}#${this.freshCounter}`;
    const sort = varKindToSmtSort(kind);
    path.declaredVars.push({ name: sym, sort });
    const expr: SmtExpr = { kind: "var", name: sym, sort };
    const v: SmtVal = { kind, expr };
    path.bindings.set(bindingName, v);
    return v;
  }

  private declareVarOrFresh(
    path: PathState,
    bindingName: string,
    kind: VarKind,
  ): SmtVal {
    const alreadyUsed =
      path.bindings.has(bindingName) ||
      path.declaredVars.some((d) => d.name === bindingName);
    return alreadyUsed
      ? this.declareFreshVar(path, bindingName, kind)
      : this.declareVar(path, bindingName, kind);
  }

  private findActorParamName(): string | undefined {
    for (const param of this.endpoint.params) {
      if (param.name === "actor") {
        return param.name;
      }
    }
    for (const param of this.endpoint.params) {
      if (param.type?.kind === "NamedType" && param.type.name === "AuthUser") {
        return param.name;
      }
    }
    return undefined;
  }

  private translateExpr(
    expr: Expr,
    path: PathState,
    aliases?: ReadonlyMap<string, string>,
    valueOverrides?: ReadonlyMap<string, SmtVal>,
    depth = 0,
    isolatedParams?: ReadonlySet<string>,
  ): SmtVal | undefined {
    switch (expr.kind) {
      case "IntLit":
        return { kind: "int", expr: { kind: "intLit", value: expr.value } };
      case "BoolLit":
        return { kind: "bool", expr: { kind: "boolLit", value: expr.value } };
      case "StringLit":
        return {
          kind: "string",
          expr: { kind: "intLit", value: this.strings.intern(expr.value) },
        };
      case "IdentExpr": {
        const override = valueOverrides?.get(expr.name);
        if (override !== undefined) {
          return override;
        }
        const alias = aliases?.get(expr.name);
        if (alias !== undefined) {
          return path.bindings.get(alias);
        }
        if (isolatedParams?.has(expr.name)) {
          return undefined;
        }
        return path.bindings.get(expr.name);
      }
      case "MemberExpr": {
        const key = memberPathKey(expr);
        if (key === undefined) {
          return undefined;
        }
        const override = valueOverrides?.get(key);
        if (override !== undefined) {
          return override;
        }
        const dotIdx = key.indexOf(".");
        const root = dotIdx === -1 ? key : key.slice(0, dotIdx);
        const rest = dotIdx === -1 ? "" : key.slice(dotIdx);
        const alias = aliases?.get(root);
        if (alias !== undefined) {
          const aliasedKey = `${alias}${rest}`;
          const aliasedOverride = valueOverrides?.get(aliasedKey);
          if (aliasedOverride !== undefined) {
            return aliasedOverride;
          }
          return path.bindings.get(aliasedKey);
        }
        if (isolatedParams?.has(root)) {
          return undefined;
        }
        return path.bindings.get(key);
      }
      case "UnaryExpr": {
        const operand = this.translateExpr(
          expr.operand,
          path,
          aliases,
          valueOverrides,
          depth,
          isolatedParams,
        );
        if (operand === undefined) {
          return undefined;
        }
        if (expr.op === "!" && operand.kind === "bool") {
          return {
            kind: "bool",
            expr: { kind: "not", operand: operand.expr },
          };
        }
        if (expr.op === "-" && operand.kind !== "bool") {
          return {
            kind: "int",
            expr: {
              kind: "sub",
              left: { kind: "intLit", value: 0 },
              right: operand.expr,
            },
          };
        }
        return undefined;
      }
      case "BinaryExpr": {
        const left = this.translateExpr(
          expr.left,
          path,
          aliases,
          valueOverrides,
          depth,
          isolatedParams,
        );
        const right = this.translateExpr(
          expr.right,
          path,
          aliases,
          valueOverrides,
          depth,
          isolatedParams,
        );
        if (left === undefined || right === undefined) {
          return undefined;
        }
        switch (expr.op) {
          case "&&":
            if (left.kind === "bool" && right.kind === "bool") {
              return {
                kind: "bool",
                expr: { kind: "and", operands: [left.expr, right.expr] },
              };
            }
            return undefined;
          case "||":
            if (left.kind === "bool" && right.kind === "bool") {
              return {
                kind: "bool",
                expr: { kind: "or", operands: [left.expr, right.expr] },
              };
            }
            return undefined;
          case "==":
            if (
              (left.kind === "bool" && right.kind === "bool") ||
              (left.kind !== "bool" && right.kind !== "bool")
            ) {
              return {
                kind: "bool",
                expr: { kind: "eq", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "!=":
            if (
              (left.kind === "bool" && right.kind === "bool") ||
              (left.kind !== "bool" && right.kind !== "bool")
            ) {
              return {
                kind: "bool",
                expr: { kind: "neq", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "<":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "bool",
                expr: { kind: "lt", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "<=":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "bool",
                expr: { kind: "lte", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case ">":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "bool",
                expr: { kind: "gt", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case ">=":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "bool",
                expr: { kind: "gte", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "+":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "int",
                expr: { kind: "add", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "-":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "int",
                expr: { kind: "sub", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "*":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "int",
                expr: { kind: "mul", left: left.expr, right: right.expr },
              };
            }
            return undefined;
          case "/":
            if (left.kind !== "bool" && right.kind !== "bool") {
              return {
                kind: "int",
                expr: { kind: "div", left: left.expr, right: right.expr },
              };
            }
            return undefined;
        }
      }
      case "CallExpr": {
        if (
          expr.callee.kind === "MemberExpr" &&
          expr.callee.object.kind === "IdentExpr" &&
          expr.callee.object.name === "clock" &&
          expr.args.length === 0 &&
          !this.endpointInfo.paramTypes.has("clock") &&
          !path.bindings.has("clock") &&
          !path.modelBindings.has("clock") &&
          !path.optionalFindRecords.has("clock") &&
          !aliases?.has("clock") &&
          !valueOverrides?.has("clock")
        ) {
          const method = expr.callee.property;
          if (method === "now" || method === "nowSeconds") {
            this.clockCounter += 1;
            const isSeconds = method === "nowSeconds";
            const name = isSeconds
              ? `__clock_now_s_${this.clockCounter}`
              : `__clock_now_${this.clockCounter}`;
            path.declaredVars.push({ name, sort: "int" });
            const clockVar: SmtExpr = { kind: "var", name, sort: "int" };
            path.assumptions.push({
              kind: "gte",
              left: clockVar,
              right: { kind: "intLit", value: 0 },
            });
            const prev = isSeconds ? path.lastClockSecVar : path.lastClockMsVar;
            if (prev !== undefined) {
              path.assumptions.push({
                kind: "gte",
                left: clockVar,
                right: prev,
              });
            }
            if (isSeconds) {
              if (path.lastClockMsVar !== undefined) {
                path.assumptions.push({
                  kind: "gt",
                  left: {
                    kind: "mul",
                    left: { kind: "intLit", value: 1000 },
                    right: {
                      kind: "add",
                      left: clockVar,
                      right: { kind: "intLit", value: 1 },
                    },
                  },
                  right: path.lastClockMsVar,
                });
              }
              path.lastClockSecVar = clockVar;
            } else {
              if (path.lastClockSecVar !== undefined) {
                path.assumptions.push({
                  kind: "gte",
                  left: clockVar,
                  right: {
                    kind: "mul",
                    left: path.lastClockSecVar,
                    right: { kind: "intLit", value: 1000 },
                  },
                });
              }
              path.lastClockMsVar = clockVar;
            }
            return { kind: "int", expr: clockVar };
          }
        }
        if (
          expr.callee.kind === "MemberExpr" &&
          expr.callee.object.kind === "IdentExpr" &&
          expr.callee.object.name === "approval" &&
          expr.callee.property === "verify" &&
          !this.endpointInfo.paramTypes.has("approval") &&
          !path.bindings.has("approval") &&
          !path.modelBindings.has("approval") &&
          !path.optionalFindRecords.has("approval") &&
          !aliases?.has("approval") &&
          !valueOverrides?.has("approval")
        ) {
          this.approvalCounter += 1;
          const name = `__approval_verified_${this.approvalCounter}`;
          path.declaredVars.push({ name, sort: "bool" });
          const approvalVar: SmtExpr = { kind: "var", name, sort: "bool" };
          return { kind: "bool", expr: approvalVar };
        }
        if (expr.callee.kind === "IdentExpr") {
          const externFn = this.checked.externFns.get(expr.callee.name);
          if (
            externFn !== undefined &&
            !this.endpointInfo.paramTypes.has(expr.callee.name) &&
            !aliases?.has(expr.callee.name) &&
            !valueOverrides?.has(expr.callee.name) &&
            externFn.returnType !== undefined
          ) {
            const kind = valueTypeToVarKind(externFn.returnType);
            if (kind !== undefined) {
              this.freshCounter += 1;
              const sym = `__extern_${externFn.name}_${this.freshCounter}`;
              const sort = varKindToSmtSort(kind);
              path.declaredVars.push({ name: sym, sort });
              const symExpr: SmtExpr = { kind: "var", name: sym, sort };
              if (externFn.returnType.kind === "state") {
                this.assumeStateVariants(
                  path,
                  symExpr,
                  externFn.returnType.variants,
                );
              }
              return { kind, expr: symExpr };
            }
          }
          const pred = this.checked.preds.get(expr.callee.name);
          if (
            pred !== undefined &&
            depth < MAX_PRED_DEPTH &&
            expr.args.length === pred.params.length
          ) {
            const predAliases = new Map<string, string>();
            const predOverrides = new Map<string, SmtVal>();
            const predIsolated =
              isolatedParams !== undefined ? new Set(isolatedParams) : undefined;
            for (let i = 0; i < pred.params.length; i += 1) {
              const param = pred.params[i];
              const arg = expr.args[i];
              if (param === undefined || arg === undefined) {
                continue;
              }
              if (arg.kind === "IdentExpr") {
                const override = valueOverrides?.get(arg.name);
                if (override !== undefined) {
                  predOverrides.set(param.name, override);
                } else {
                  const alias = aliases?.get(arg.name);
                  if (alias !== undefined) {
                    predAliases.set(param.name, alias);
                  } else if (isolatedParams?.has(arg.name)) {
                    predIsolated?.add(param.name);
                  } else {
                    predAliases.set(param.name, arg.name);
                  }
                }
              } else if (arg.kind === "MemberExpr") {
                const key = memberPathKey(arg);
                const dotIdx = key?.indexOf(".") ?? -1;
                const root =
                  key === undefined
                    ? undefined
                    : dotIdx === -1
                      ? key
                      : key.slice(0, dotIdx);
                const rest =
                  key === undefined || dotIdx === -1 ? "" : key.slice(dotIdx);
                let resolved: string | undefined;
                if (root !== undefined) {
                  const baseAlias = aliases?.get(root);
                  if (baseAlias !== undefined) {
                    resolved = `${baseAlias}${rest}`;
                  } else if (!isolatedParams?.has(root)) {
                    resolved = key;
                  }
                }
                if (resolved !== undefined) {
                  predAliases.set(param.name, resolved);
                }
                const argVal = this.translateExpr(
                  arg,
                  path,
                  aliases,
                  valueOverrides,
                  depth + 1,
                  isolatedParams,
                );
                if (argVal !== undefined) {
                  predOverrides.set(param.name, argVal);
                } else if (resolved === undefined) {
                  predIsolated?.add(param.name);
                }
              } else {
                const argVal = this.translateExpr(
                  arg,
                  path,
                  aliases,
                  valueOverrides,
                  depth + 1,
                  isolatedParams,
                );
                if (argVal !== undefined) {
                  predOverrides.set(param.name, argVal);
                } else {
                  predIsolated?.add(param.name);
                }
              }
            }
            const translated = this.translateExpr(
              pred.body,
              path,
              predAliases,
              predOverrides,
              depth + 1,
              predIsolated,
            );
            if (translated !== undefined && translated.kind === "bool") {
              return translated;
            }
          }
        }
        return undefined;
      }
      case "NullLit":
      case "IndexExpr":
      case "ListExpr":
      case "ObjectExpr":
        return undefined;
    }
  }

  private async processStatements(
    stmts: Statement[],
    paths: PathState[],
  ): Promise<PathState[]> {
    let active = paths.filter((p) => !p.terminated);
    for (const stmt of stmts) {
      if (active.length === 0) {
        break;
      }
      active = await this.processStatement(stmt, active);
      active = active.filter((p) => !p.terminated);
      if (active.length > MAX_PATHS_PER_ENDPOINT) {
        if (!this.pathLimitReported) {
          this.pathLimitReported = true;
          this.emit(
            "VRD-E403",
            "invariant",
            `Verification exceeded the ${MAX_PATHS_PER_ENDPOINT}-path limit in endpoint '${this.endpoint.name}'`,
            stmt.span,
            "Simplify nested branching or split the endpoint so all execution paths stay within the 32-path verification limit.",
            {},
          );
        }
        active = active.slice(0, MAX_PATHS_PER_ENDPOINT);
      }
    }
    return active;
  }

  private async processStatement(
    stmt: Statement,
    paths: PathState[],
  ): Promise<PathState[]> {
    switch (stmt.kind) {
      case "LetStmt": {
        for (const path of paths) {
          await this.handleLet(stmt.name, stmt.value, stmt.span, path);
        }
        return paths;
      }
      case "GuardStmt": {
        for (const path of paths) {
          await this.checkCallsInExpr(stmt.condition, path);
        }
        if (guardOtherwiseTerminates(stmt.otherwise)) {
          for (const path of paths) {
            const elsePath = clonePath(path);
            this.assumeCondition(stmt.condition, true, elsePath);
            const elseStmts: Statement[] = Array.isArray(stmt.otherwise)
              ? stmt.otherwise
              : [
                  {
                    kind: "ExprStmt",
                    expr: stmt.otherwise,
                    span: stmt.otherwise.span,
                  },
                ];
            await this.processStatements(elseStmts, [elsePath]);
            this.assumeCondition(stmt.condition, false, path);
          }
          return paths;
        }
        const nextPaths: PathState[] = [];
        for (const path of paths) {
          const passPath = clonePath(path);
          const elsePath = clonePath(path);
          this.assumeCondition(stmt.condition, false, passPath);
          this.assumeCondition(stmt.condition, true, elsePath);
          nextPaths.push(passPath);
          const elseStmts: Statement[] = Array.isArray(stmt.otherwise)
            ? stmt.otherwise
            : [
                {
                  kind: "ExprStmt",
                  expr: stmt.otherwise,
                  span: stmt.otherwise.span,
                },
              ];
          const elseOut = await this.processStatements(elseStmts, [elsePath]);
          nextPaths.push(...elseOut);
        }
        return nextPaths;
      }
      case "IfStmt": {
        for (const path of paths) {
          await this.checkCallsInExpr(stmt.condition, path);
        }
        const nextPaths: PathState[] = [];
        for (const path of paths) {
          const thenPath = clonePath(path);
          const elsePath = clonePath(path);
          this.assumeCondition(stmt.condition, false, thenPath);
          this.assumeCondition(stmt.condition, true, elsePath);
          const thenOut = await this.processStatements(stmt.thenBranch, [
            thenPath,
          ]);
          nextPaths.push(...thenOut);

          if (stmt.elseBranch !== undefined) {
            const elseStmts = Array.isArray(stmt.elseBranch)
              ? stmt.elseBranch
              : [stmt.elseBranch];
            const elseOut = await this.processStatements(elseStmts, [elsePath]);
            nextPaths.push(...elseOut);
          } else {
            nextPaths.push(elsePath);
          }
        }
        return nextPaths;
      }
      case "TransitionStmt": {
        for (const path of paths) {
          const key = memberPathKey(stmt.target);
          if (key !== undefined) {
            const nextId = this.strings.intern(stmt.toState);
            const stateVar = this.declareFreshVar(path, key, "string");
            if (stateVar.kind !== "bool") {
              path.assumptions.push({
                kind: "eq",
                left: stateVar.expr,
                right: { kind: "intLit", value: nextId },
              });
            }
            path.stateValues.set(key, stmt.toState);
          }
        }
        return paths;
      }
      case "TransactionStmt":
        return this.processStatements(stmt.body, paths);
      case "ReturnStmt": {
        for (const path of paths) {
          if (stmt.value !== undefined) {
            await this.checkCallsInExpr(stmt.value, path);
            await this.checkReadPoliciesForExpr(stmt.value, path, stmt.span);
          }
          await this.checkFetchedReadPolicies(path, stmt.span);
          await this.checkEnsures(path);
          path.terminated = true;
        }
        return paths;
      }
      case "ExprStmt": {
        for (const path of paths) {
          await this.checkCallsInExpr(stmt.expr, path);
          if (isDenyCall(stmt.expr)) {
            path.terminated = true;
          }
        }
        return paths;
      }
    }
  }

  private assumeCondition(
    expr: Expr,
    negated: boolean,
    path: PathState,
  ): void {
    if (expr.kind === "UnaryExpr" && expr.op === "!") {
      this.assumeCondition(expr.operand, !negated, path);
      return;
    }
    if (expr.kind === "BinaryExpr") {
      if (expr.op === "&&" && !negated) {
        this.assumeCondition(expr.left, false, path);
        this.assumeCondition(expr.right, false, path);
        return;
      }
      if (expr.op === "||" && negated) {
        this.assumeCondition(expr.left, true, path);
        this.assumeCondition(expr.right, true, path);
        return;
      }
    }
    const nonNullVars = extractNonNullVars(expr, negated);
    for (const varName of nonNullVars) {
      this.promoteOptionalRecord(varName, path);
    }
    const val = this.translateExpr(expr, path);
    if (val !== undefined && val.kind === "bool") {
      path.assumptions.push(
        negated ? { kind: "not", operand: val.expr } : val.expr,
      );
    }
  }

  private preserveShadowedRecord(
    varName: string,
    deps: Set<string>,
    path: PathState,
  ): void {
    const hasFetched = path.fetchedRecords.some((r) => r.varName === varName);
    const optRec = path.optionalFindRecords.get(varName);
    if (!hasFetched && optRec === undefined) {
      return;
    }
    this.freshCounter += 1;
    const fresh = `__shadowed_${varName}_${this.freshCounter}`;
    for (let i = 0; i < path.fetchedRecords.length; i += 1) {
      const rec = path.fetchedRecords[i]!;
      if (rec.varName === varName) {
        path.fetchedRecords[i] = { ...rec, varName: fresh };
      }
    }
    if (optRec !== undefined) {
      path.optionalFindRecords.delete(varName);
      path.optionalFindRecords.set(fresh, { ...optRec, varName: fresh });
    }
    const modelName = path.modelBindings.get(varName);
    if (modelName !== undefined) {
      path.modelBindings.set(fresh, modelName);
    }
    const scalarBinding = path.bindings.get(varName);
    if (scalarBinding !== undefined) {
      path.bindings.set(fresh, scalarBinding);
    }
    const memberPrefix = `${varName}.`;
    for (const [key, val] of [...path.bindings.entries()]) {
      if (key.startsWith(memberPrefix)) {
        path.bindings.set(`${fresh}.${key.slice(memberPrefix.length)}`, val);
      }
    }
    for (const [key, val] of [...path.stateValues.entries()]) {
      if (key.startsWith(memberPrefix)) {
        path.stateValues.set(`${fresh}.${key.slice(memberPrefix.length)}`, val);
      }
    }
    const policyPrefix = `${varName}:`;
    for (const key of [...path.checkedPolicies]) {
      if (key.startsWith(policyPrefix)) {
        path.checkedPolicies.add(`${fresh}:${key.slice(policyPrefix.length)}`);
      }
    }
    if (deps.delete(varName)) {
      deps.add(fresh);
    }
    for (const [key, varDeps] of path.varRecordDeps) {
      if (key !== varName && varDeps.delete(varName)) {
        varDeps.add(fresh);
      }
    }
  }

  private clearOrPreserveVarRecordState(
    varName: string,
    deps: Set<string>,
    path: PathState,
  ): void {
    const isReferenced =
      deps.has(varName) ||
      [...path.varRecordDeps.entries()].some(
        ([k, v]) => k !== varName && v.has(varName),
      );
    if (isReferenced) {
      this.preserveShadowedRecord(varName, deps, path);
    }
    this.clearVarRecordState(varName, path);
  }

  private clearVarRecordState(varName: string, path: PathState): void {
    path.fetchedRecords = path.fetchedRecords.filter(
      (r) => r.varName !== varName,
    );
    path.optionalFindRecords.delete(varName);
    path.optionalExternRecords.delete(varName);
    path.modelBindings.delete(varName);
    path.bindings.delete(varName);
    const policyPrefix = `${varName}:`;
    for (const key of path.checkedPolicies) {
      if (key.startsWith(policyPrefix)) {
        path.checkedPolicies.delete(key);
      }
    }
    const memberPrefix = `${varName}.`;
    for (const key of path.bindings.keys()) {
      if (key.startsWith(memberPrefix)) {
        path.bindings.delete(key);
      }
    }
    for (const key of path.stateValues.keys()) {
      if (key.startsWith(memberPrefix)) {
        path.stateValues.delete(key);
      }
    }
  }

  private assumeStateVariants(
    path: PathState,
    symExpr: SmtExpr,
    variants: readonly string[],
  ): void {
    if (variants.length === 0) {
      return;
    }
    const eqs: SmtExpr[] = variants.map((v) => ({
      kind: "eq",
      left: symExpr,
      right: { kind: "intLit", value: this.strings.intern(v) },
    }));
    if (eqs.length === 1) {
      path.assumptions.push(eqs[0]!);
    } else {
      path.assumptions.push({ kind: "or", operands: eqs });
    }
  }

  private declareHavocValue(
    path: PathState,
    prefix: string,
    type: ValueType,
  ): void {
    if (type.kind === "object") {
      for (const [fieldName, fieldType] of Object.entries(type.fields)) {
        this.declareHavocValue(path, `${prefix}.${fieldName}`, fieldType);
      }
      return;
    }
    const kind = valueTypeToVarKind(type);
    if (kind === undefined) {
      return;
    }
    const v = this.declareVarOrFresh(path, prefix, kind);
    if (type.kind === "state") {
      this.assumeStateVariants(path, v.expr, type.variants);
    }
  }

  private collectObjectLiteralVals(
    prefix: string,
    obj: ObjectExpr,
    path: PathState,
    out: Array<readonly [string, SmtVal]>,
  ): void {
    for (const prop of dedupeObjectProps(obj.properties)) {
      const key = `${prefix}.${prop.key}`;
      if (prop.value.kind === "ObjectExpr") {
        this.collectObjectLiteralVals(key, prop.value, path, out);
      } else {
        const val = this.translateExpr(prop.value, path);
        if (val !== undefined) {
          out.push([key, val] as const);
        }
      }
    }
  }

  private collectRecordDeps(expr: Expr, path: PathState): Set<string> {
    const rawIdents = collectRootIdents(expr);
    const expanded = expandRecordDeps(rawIdents, path);
    const recordNames = new Set<string>();
    for (const rec of path.fetchedRecords) {
      recordNames.add(rec.varName);
    }
    for (const name of path.optionalFindRecords.keys()) {
      recordNames.add(name);
    }
    const deps = new Set<string>();
    for (const id of expanded) {
      if (recordNames.has(id)) {
        deps.add(id);
      }
    }
    return deps;
  }

  private promoteOptionalRecord(varName: string, path: PathState): void {
    const extRec = path.optionalExternRecords.get(varName);
    if (extRec !== undefined) {
      this.clearVarRecordState(varName, path);
      this.declareHavocValue(path, varName, extRec.valueType);
      return;
    }
    const rec = path.optionalFindRecords.get(varName);
    if (rec === undefined) {
      return;
    }
    const model = this.checked.models.get(rec.modelName);
    if (model === undefined) {
      path.optionalFindRecords.delete(varName);
      return;
    }
    this.clearVarRecordState(varName, path);
    path.modelBindings.set(varName, model.name);
    path.fetchedRecords.push(rec);
    this.bindModelRecord(varName, model, rec.idVal, path, rec.filterVals);
  }

  private async handleLet(
    varName: string,
    value: Expr,
    span: Span,
    path: PathState,
  ): Promise<void> {
    const deps = this.collectRecordDeps(value, path);

    if (value.kind === "CallExpr") {
      const dbCall = parseDbCall(value);
      if (
        dbCall !== undefined &&
        (dbCall.op === "get" || dbCall.op === "find" || dbCall.op === "findFirst")
      ) {
        await this.checkCallsInExpr(value, path, true);
        const model = this.checked.models.get(dbCall.modelName);
        if (model !== undefined) {
          if (dbCall.op === "findFirst") {
            const filterArg = value.args[0];
            const filterVals: Array<readonly [string, SmtVal]> = [];
            let idPath: string | undefined;
            let idVal: SmtVal | undefined;
            if (filterArg !== undefined && filterArg.kind === "ObjectExpr") {
              for (const prop of dedupeObjectProps(filterArg.properties)) {
                const val = this.translateExpr(prop.value, path);
                if (val !== undefined) {
                  filterVals.push([prop.key, val] as const);
                  if (prop.key === "id") {
                    idPath = memberPathKey(prop.value);
                    idVal = val;
                  }
                }
              }
            }
            const rec: FetchedRecord = {
              varName,
              modelName: model.name,
              idPath,
              idVal,
              filterVals,
              span,
            };
            this.clearOrPreserveVarRecordState(varName, deps, path);
            path.varRecordDeps.delete(varName);
            path.optionalFindRecords.set(varName, rec);
            return;
          }
          const idArg = value.args[0];
          const idPath = idArg !== undefined ? memberPathKey(idArg) : undefined;
          const idVal =
            idArg !== undefined ? this.translateExpr(idArg, path) : undefined;
          const rec: FetchedRecord = {
            varName,
            modelName: model.name,
            idPath,
            idVal,
            span,
          };
          this.clearOrPreserveVarRecordState(varName, deps, path);
          path.varRecordDeps.delete(varName);
          if (dbCall.op === "find") {
            path.optionalFindRecords.set(varName, rec);
            return;
          }
          path.modelBindings.set(varName, model.name);
          path.fetchedRecords.push(rec);
          this.bindModelRecord(varName, model, idVal, path);
          return;
        }
      }
      if (
        dbCall !== undefined &&
        (dbCall.op === "create" ||
          dbCall.op === "update" ||
          dbCall.op === "increment" ||
          dbCall.op === "delete")
      ) {
        await this.checkCallsInExpr(value, path);
        this.clearOrPreserveVarRecordState(varName, deps, path);
        if (deps.size > 0) {
          path.varRecordDeps.set(varName, deps);
        } else {
          path.varRecordDeps.delete(varName);
        }
        return;
      }
      if (value.callee.kind === "IdentExpr") {
        const externFn = this.checked.externFns.get(value.callee.name);
        if (externFn !== undefined) {
          await this.checkCallsInExpr(value, path);
          this.clearOrPreserveVarRecordState(varName, deps, path);
          if (deps.size > 0) {
            path.varRecordDeps.set(varName, deps);
          } else {
            path.varRecordDeps.delete(varName);
          }
          if (externFn.returnType !== undefined) {
            if (externFn.returnType.kind === "option") {
              path.optionalExternRecords.set(varName, {
                varName,
                valueType: externFn.returnType.inner,
              });
            } else {
              this.declareHavocValue(path, varName, externFn.returnType);
            }
          }
          return;
        }
      }
    }

    await this.checkCallsInExpr(value, path);

    if (value.kind === "IdentExpr" && path.modelBindings.has(value.name)) {
      const srcName = value.name;
      const srcModelName = path.modelBindings.get(srcName);
      const srcModel =
        srcModelName !== undefined
          ? this.checked.models.get(srcModelName)
          : undefined;
      if (srcModel !== undefined) {
        const srcFieldVals = new Map<string, SmtVal>();
        for (const fieldInfo of srcModel.fields.values()) {
          const srcVal = path.bindings.get(`${srcName}.${fieldInfo.name}`);
          if (srcVal !== undefined) {
            srcFieldVals.set(fieldInfo.name, srcVal);
          }
        }
        this.clearOrPreserveVarRecordState(varName, deps, path);
        path.modelBindings.set(varName, srcModel.name);
        for (const [fieldName, srcVal] of srcFieldVals) {
          const bindingName = `${varName}.${fieldName}`;
          const dstVal = this.declareVarOrFresh(path, bindingName, srcVal.kind);
          if (
            (dstVal.kind === "bool" && srcVal.kind === "bool") ||
            (dstVal.kind !== "bool" && srcVal.kind !== "bool")
          ) {
            path.assumptions.push({
              kind: "eq",
              left: dstVal.expr,
              right: srcVal.expr,
            });
          }
        }
        if (srcName !== varName) {
          deps.add(srcName);
        }
        path.varRecordDeps.set(varName, deps);
        return;
      }
    }

    if (value.kind === "IdentExpr") {
      const srcName = value.name;
      const srcOptExt = path.optionalExternRecords.get(srcName);
      if (srcOptExt !== undefined) {
        this.clearOrPreserveVarRecordState(varName, deps, path);
        if (deps.size > 0) {
          path.varRecordDeps.set(varName, deps);
        } else {
          path.varRecordDeps.delete(varName);
        }
        path.optionalExternRecords.set(varName, {
          varName,
          valueType: srcOptExt.valueType,
        });
        return;
      }
      const memberPrefix = `${srcName}.`;
      const srcMemberVals: Array<readonly [string, SmtVal]> = [];
      for (const [k, v] of path.bindings) {
        if (k.startsWith(memberPrefix)) {
          srcMemberVals.push([k.slice(memberPrefix.length), v] as const);
        }
      }
      if (srcMemberVals.length > 0) {
        const srcScalar = path.bindings.get(srcName);
        this.clearOrPreserveVarRecordState(varName, deps, path);
        if (deps.size > 0) {
          path.varRecordDeps.set(varName, deps);
        } else {
          path.varRecordDeps.delete(varName);
        }
        for (const [suffix, srcVal] of srcMemberVals) {
          const dstVal = this.declareVarOrFresh(
            path,
            `${varName}.${suffix}`,
            srcVal.kind,
          );
          if (
            (dstVal.kind === "bool" && srcVal.kind === "bool") ||
            (dstVal.kind !== "bool" && srcVal.kind !== "bool")
          ) {
            path.assumptions.push({
              kind: "eq",
              left: dstVal.expr,
              right: srcVal.expr,
            });
          }
        }
        if (srcScalar !== undefined) {
          const dstScalar = this.declareVarOrFresh(
            path,
            varName,
            srcScalar.kind,
          );
          if (
            (dstScalar.kind === "bool" && srcScalar.kind === "bool") ||
            (dstScalar.kind !== "bool" && srcScalar.kind !== "bool")
          ) {
            path.assumptions.push({
              kind: "eq",
              left: dstScalar.expr,
              right: srcScalar.expr,
            });
          }
        }
        return;
      }
    }

    if (value.kind === "ObjectExpr") {
      const propVals: Array<readonly [string, SmtVal]> = [];
      this.collectObjectLiteralVals(varName, value, path, propVals);
      this.clearOrPreserveVarRecordState(varName, deps, path);
      if (deps.size > 0) {
        path.varRecordDeps.set(varName, deps);
      } else {
        path.varRecordDeps.delete(varName);
      }
      for (const [key, propVal] of propVals) {
        const dstVal = this.declareVarOrFresh(path, key, propVal.kind);
        if (
          (dstVal.kind === "bool" && propVal.kind === "bool") ||
          (dstVal.kind !== "bool" && propVal.kind !== "bool")
        ) {
          path.assumptions.push({
            kind: "eq",
            left: dstVal.expr,
            right: propVal.expr,
          });
        }
      }
      return;
    }

    const translated = this.translateExpr(value, path);
    this.clearOrPreserveVarRecordState(varName, deps, path);
    if (deps.size > 0) {
      path.varRecordDeps.set(varName, deps);
    } else {
      path.varRecordDeps.delete(varName);
    }
    if (translated === undefined) {
      return;
    }
    const v = this.declareVarOrFresh(path, varName, translated.kind);
    if (
      (v.kind === "bool" && translated.kind === "bool") ||
      (v.kind !== "bool" && translated.kind !== "bool")
    ) {
      path.assumptions.push({
        kind: "eq",
        left: v.expr,
        right: translated.expr,
      });
    }
  }

  private bindModelRecord(
    varName: string,
    model: ModelInfo,
    idVal: SmtVal | undefined,
    path: PathState,
    filterVals?: ReadonlyArray<readonly [string, SmtVal]>,
  ): void {
    const fieldOverrides = new Map<string, SmtVal>();
    for (const fieldInfo of model.fields.values()) {
      const kind = valueTypeToVarKind(fieldInfo.type);
      if (kind === undefined) {
        continue;
      }
      const bindingName = `${varName}.${fieldInfo.name}`;
      const v = this.declareVarOrFresh(path, bindingName, kind);
      fieldOverrides.set(fieldInfo.name, v);
      if (fieldInfo.name === "id" && idVal !== undefined) {
        if (v.kind !== "bool" && idVal.kind !== "bool") {
          path.assumptions.push({
            kind: "eq",
            left: v.expr,
            right: idVal.expr,
          });
        }
      }
    }
    if (filterVals !== undefined) {
      const dedupedFilterVals = new Map<string, SmtVal>();
      for (const [fieldName, filterVal] of filterVals) {
        dedupedFilterVals.set(fieldName, filterVal);
      }
      for (const [fieldName, filterVal] of dedupedFilterVals) {
        const v = fieldOverrides.get(fieldName);
        if (v === undefined) {
          continue;
        }
        if (
          (v.kind === "bool" && filterVal.kind === "bool") ||
          (v.kind !== "bool" && filterVal.kind !== "bool")
        ) {
          path.assumptions.push({
            kind: "eq",
            left: v.expr,
            right: filterVal.expr,
          });
        }
      }
    }
    for (const fieldInfo of model.fields.values()) {
      const inv = fieldInfo.decl.invariant;
      if (inv === undefined) {
        continue;
      }
      const invVal = this.translateExpr(inv, path, undefined, fieldOverrides);
      if (invVal !== undefined && invVal.kind === "bool") {
        path.assumptions.push(invVal.expr);
      }
    }
  }

  private async handleCallStmt(call: CallExpr, path: PathState): Promise<void> {
    const dbCall = parseDbCall(call);
    if (dbCall !== undefined) {
      const model = this.checked.models.get(dbCall.modelName);
      if (model === undefined) {
        return;
      }
      if (dbCall.op === "delete") {
        const targetIdArg = call.args[0];
        const rec = this.findTargetRecord(model.name, targetIdArg, path);
        const policy =
          model.policies.get("delete") ?? model.policies.get("write");
        if (policy !== undefined) {
          if (rec !== undefined) {
            await this.checkPolicy(model, policy, rec, path, call.span);
          } else {
            await this.checkPolicyOnUnfetchedTarget(
              model,
              policy,
              targetIdArg,
              path,
              call.span,
            );
          }
        }
        return;
      }
      if (dbCall.op === "increment") {
        const targetIdArg = call.args[0];
        const objArg = call.args[1];
        const rec = this.findTargetRecord(model.name, targetIdArg, path);
        if (objArg !== undefined && objArg.kind === "ObjectExpr") {
          await this.checkIncrementInvariants(model, rec, objArg, call.span, path);
          const canBeNegative = await this.incrementCanBeNegative(objArg, path);
          const policiesToCheck: PolicyDecl[] = [];
          if (canBeNegative) {
            const debitPolicy = model.policies.get("debit");
            const writePolicy = model.policies.get("write");
            if (debitPolicy !== undefined) {
              policiesToCheck.push(debitPolicy);
            }
            if (writePolicy !== undefined) {
              policiesToCheck.push(writePolicy);
            }
          } else {
            const fallback =
              model.policies.get("credit") ??
              model.policies.get("write") ??
              model.policies.get("debit");
            if (fallback !== undefined) {
              policiesToCheck.push(fallback);
            }
          }
          for (const policy of policiesToCheck) {
            if (rec !== undefined) {
              await this.checkPolicy(model, policy, rec, path, call.span);
            } else {
              await this.checkPolicyOnUnfetchedTarget(
                model,
                policy,
                targetIdArg,
                path,
                call.span,
              );
            }
          }
        }
        return;
      }
      if (dbCall.op === "update" || dbCall.op === "create") {
        const targetIdArg = dbCall.op === "update" ? call.args[0] : undefined;
        const objArg = dbCall.op === "update" ? call.args[1] : call.args[0];
        const rec =
          dbCall.op === "update"
            ? this.findTargetRecord(model.name, targetIdArg, path)
            : undefined;
        if (objArg !== undefined && objArg.kind === "ObjectExpr") {
          await this.checkObjectInvariants(
            model,
            objArg,
            dbCall.op,
            path,
            rec,
          );
        }
        if (dbCall.op === "create") {
          if (objArg !== undefined && objArg.kind === "ObjectExpr") {
            const createPolicy = model.policies.get("create");
            if (createPolicy !== undefined) {
              await this.checkCreatePolicy(
                model,
                createPolicy,
                objArg,
                path,
                call.span,
              );
            }
          }
        } else {
          const writePolicy = model.policies.get("write");
          const debitPolicy = model.policies.get("debit");
          const policiesToCheck: PolicyDecl[] = [];
          if (writePolicy !== undefined) {
            policiesToCheck.push(writePolicy);
          }
          if (debitPolicy !== undefined) {
            const shouldCheckDebit =
              rec === undefined ||
              objArg === undefined ||
              objArg.kind !== "ObjectExpr" ||
              (await this.updateCanDebit(model, rec, objArg, path));
            if (shouldCheckDebit) {
              policiesToCheck.push(debitPolicy);
            }
          }
          if (writePolicy === undefined && debitPolicy === undefined) {
            const replyPolicy = model.policies.get("reply");
            if (replyPolicy !== undefined) {
              policiesToCheck.push(replyPolicy);
            }
          }
          for (const policy of policiesToCheck) {
            if (rec !== undefined) {
              await this.checkPolicy(model, policy, rec, path, call.span);
            } else {
              await this.checkPolicyOnUnfetchedTarget(
                model,
                policy,
                targetIdArg,
                path,
                call.span,
              );
            }
          }
        }
        return;
      }
      return;
    }

    if (
      call.callee.kind === "MemberExpr" &&
      call.callee.object.kind === "IdentExpr" &&
      call.callee.object.name === "http"
    ) {
      for (const arg of call.args) {
        await this.checkReadPoliciesForExpr(arg, path, call.span);
      }
    }
  }

  private async updateCanDebit(
    model: ModelInfo,
    rec: FetchedRecord,
    obj: ObjectExpr,
    path: PathState,
  ): Promise<boolean> {
    const props = dedupeObjectProps(obj.properties).filter(
      (p) => p.key !== "id",
    );
    if (props.length === 0) {
      return true;
    }
    for (const prop of props) {
      const field = model.fields.get(prop.key);
      if (
        field === undefined ||
        field.decl.invariant === undefined ||
        !(field.type.kind === "primitive" && field.type.name === "Int")
      ) {
        return true;
      }
      const oldVal = path.bindings.get(`${rec.varName}.${prop.key}`);
      const newVal = this.translateExpr(prop.value, path);
      if (
        oldVal === undefined ||
        newVal === undefined ||
        oldVal.kind === "bool" ||
        newVal.kind === "bool"
      ) {
        return true;
      }
      const { outcome } = await this.solveCheck(path.declaredVars, [
        ...path.assumptions,
        { kind: "lt", left: newVal.expr, right: oldVal.expr },
      ]);
      if (outcome.status === "sat" || outcome.status === "unknown") {
        return true;
      }
    }
    return false;
  }

  private async incrementCanBeNegative(
    obj: ObjectExpr,
    path: PathState,
  ): Promise<boolean> {
    for (const prop of obj.properties) {
      const deltaVal = this.translateExpr(prop.value, path);
      if (deltaVal === undefined || deltaVal.kind === "bool") {
        return true;
      }
      const { outcome } = await this.solveCheck(path.declaredVars, [
        ...path.assumptions,
        { kind: "lt", left: deltaVal.expr, right: { kind: "intLit", value: 0 } },
      ]);
      if (outcome.status === "sat" || outcome.status === "unknown") {
        return true;
      }
    }
    return false;
  }

  private async checkIncrementInvariants(
    model: ModelInfo,
    rec: FetchedRecord | undefined,
    obj: ObjectExpr,
    callSpan: Span,
    path: PathState,
  ): Promise<void> {
    const checkPath = clonePath(path);
    const beforeFields = new Map<string, SmtVal>();

    if (rec !== undefined) {
      for (const fieldInfo of model.fields.values()) {
        const existing = path.bindings.get(`${rec.varName}.${fieldInfo.name}`);
        if (existing !== undefined) {
          beforeFields.set(fieldInfo.name, existing);
        }
      }
    } else {
      for (const fieldInfo of model.fields.values()) {
        const kind = valueTypeToVarKind(fieldInfo.type);
        if (kind === undefined) {
          continue;
        }
        const v = this.declareFreshVar(
          checkPath,
          `incTarget.${fieldInfo.name}`,
          kind,
        );
        beforeFields.set(fieldInfo.name, v);
      }
      for (const fieldInfo of model.fields.values()) {
        const inv = fieldInfo.decl.invariant;
        if (inv === undefined) {
          continue;
        }
        const invVal = this.translateExpr(inv, checkPath, undefined, beforeFields);
        if (invVal !== undefined && invVal.kind === "bool") {
          checkPath.assumptions.push(invVal.expr);
        }
      }
    }

    const afterFields = new Map<string, SmtVal>(beforeFields);
    const incrementedFields = new Set<string>();
    const propSpans = new Map<string, Span>();

    const props = dedupeObjectProps(obj.properties);
    for (const prop of props) {
      const beforeVal = beforeFields.get(prop.key);
      const deltaVal = this.translateExpr(prop.value, path);
      if (
        beforeVal === undefined ||
        deltaVal === undefined ||
        beforeVal.kind === "bool" ||
        deltaVal.kind === "bool"
      ) {
        const obligationKey = `invariant:${model.name}.${prop.key}:increment:${spanKey(prop.span)}`;
        const record = this.getOrCreateObligation(
          obligationKey,
          "invariant",
          `Invariant on ${model.name}.${prop.key} holds on increment`,
          prop.span,
        );
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `increment delta for '${model.name}.${prop.key}' in endpoint '${this.endpoint.name}'`,
            "builtin",
            prop.span,
          );
        }
        continue;
      }
      afterFields.set(prop.key, {
        kind: "int",
        expr: { kind: "add", left: beforeVal.expr, right: deltaVal.expr },
      });
      incrementedFields.add(prop.key);
      propSpans.set(prop.key, prop.span);
    }

    for (const fieldInfo of model.fields.values()) {
      const inv = fieldInfo.decl.invariant;
      if (inv === undefined) {
        continue;
      }
      const refs = collectReferencedPaths(inv, undefined, this.checked.preds);
      const touched =
        incrementedFields.has(fieldInfo.name) ||
        [...refs].some((ref) => incrementedFields.has(ref));
      if (!touched) {
        continue;
      }
      const targetSpan = propSpans.get(fieldInfo.name) ?? callSpan;
      const obligationKey = `invariant:${model.name}.${fieldInfo.name}:increment:${spanKey(targetSpan)}`;
      const record = this.getOrCreateObligation(
        obligationKey,
        "invariant",
        `Invariant ${model.name}.${fieldInfo.name} holds on increment`,
        targetSpan,
      );
      const invVal = this.translateExpr(inv, checkPath, undefined, afterFields);
      if (invVal === undefined || invVal.kind !== "bool") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `invariant '${model.name}.${fieldInfo.name}' on increment in endpoint '${this.endpoint.name}'`,
            "builtin",
            targetSpan,
          );
        }
        continue;
      }

      const { outcome, engine } = await this.solveCheck(checkPath.declaredVars, [
        ...checkPath.assumptions,
        { kind: "not", operand: invVal.expr },
      ]);
      this.recordEngine(engine, record);
      if (outcome.status === "unsat") {
        continue;
      }
      if (outcome.status === "unknown") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `invariant '${model.name}.${fieldInfo.name}' on increment in endpoint '${this.endpoint.name}'`,
            engine,
            targetSpan,
          );
        }
        continue;
      }

      if (record.failed) {
        continue;
      }
      record.failed = true;

      const refPaths = new Set<string>(refs);
      for (const prop of obj.properties) {
        for (const r of collectReferencedPaths(
          prop.value,
          undefined,
          this.checked.preds,
        )) {
          refPaths.add(r);
        }
      }
      if (rec === undefined) {
        for (const fieldName of incrementedFields) {
          refPaths.add(`incTarget.${fieldName}`);
        }
      }
      const counterexample = this.extractCounterexample(
        outcome.model,
        checkPath,
        refPaths,
      );
      this.emit(
        "VRD-E401",
        "invariant",
        `Field invariant on '${model.name}.${fieldInfo.name}' may be violated by increment in endpoint '${this.endpoint.name}'`,
        targetSpan,
        `Add a guard ensuring '${formatExpr(inv)}' holds before calling 'db.${model.name}.increment(...)'.`,
        counterexample,
      );
    }
  }

  private varExprMatchesRecordId(
    targetExpr: SmtExpr,
    rec: FetchedRecord,
    path: PathState,
  ): boolean {
    const goalKeys = new Set<string>();
    if (rec.idVal !== undefined) {
      goalKeys.add(smtExprKey(rec.idVal.expr));
    }
    const recIdBinding = path.bindings.get(`${rec.varName}.id`);
    if (recIdBinding !== undefined) {
      goalKeys.add(smtExprKey(recIdBinding.expr));
    }
    if (goalKeys.size === 0) {
      return false;
    }

    const startKey = smtExprKey(targetExpr);
    if (goalKeys.has(startKey)) {
      return true;
    }

    const adj = new Map<string, string[]>();
    const addEdge = (a: string, b: string): void => {
      let list = adj.get(a);
      if (list === undefined) {
        list = [];
        adj.set(a, list);
      }
      list.push(b);
    };
    for (const assumption of path.assumptions) {
      if (assumption.kind === "eq") {
        const lk = smtExprKey(assumption.left);
        const rk = smtExprKey(assumption.right);
        addEdge(lk, rk);
        addEdge(rk, lk);
      }
    }

    const visited = new Set<string>([startKey]);
    const queue: string[] = [startKey];
    while (queue.length > 0) {
      const cur = queue.shift();
      if (cur === undefined) {
        continue;
      }
      const neighbors = adj.get(cur);
      if (neighbors === undefined) {
        continue;
      }
      for (const next of neighbors) {
        if (goalKeys.has(next)) {
          return true;
        }
        if (!visited.has(next)) {
          visited.add(next);
          queue.push(next);
        }
      }
    }
    return false;
  }

  private findTargetRecord(
    modelName: string,
    targetIdArg: Expr | undefined,
    path: PathState,
  ): FetchedRecord | undefined {
    const candidates = path.fetchedRecords.filter(
      (r) => r.modelName === modelName,
    );
    if (candidates.length === 0 || targetIdArg === undefined) {
      return undefined;
    }
    const targetPath = memberPathKey(targetIdArg);
    const targetIdVal = this.translateExpr(targetIdArg, path);
    for (const r of candidates) {
      if (
        targetPath !== undefined &&
        (r.idPath === targetPath || `${r.varName}.id` === targetPath)
      ) {
        return r;
      }
      if (targetIdVal !== undefined) {
        if (
          r.idVal !== undefined &&
          smtExprsEqual(targetIdVal.expr, r.idVal.expr)
        ) {
          return r;
        }
        const recIdBinding = path.bindings.get(`${r.varName}.id`);
        if (
          recIdBinding !== undefined &&
          smtExprsEqual(targetIdVal.expr, recIdBinding.expr)
        ) {
          return r;
        }
        if (this.varExprMatchesRecordId(targetIdVal.expr, r, path)) {
          return r;
        }
      }
    }
    return undefined;
  }

  private async checkPolicyOnUnfetchedTarget(
    model: ModelInfo,
    policy: PolicyDecl,
    targetIdArg: Expr | undefined,
    path: PathState,
    span: Span,
  ): Promise<void> {
    const checkPath = clonePath(path);
    const fieldOverrides = new Map<string, SmtVal>();
    for (const fieldInfo of model.fields.values()) {
      const kind = valueTypeToVarKind(fieldInfo.type);
      if (kind === undefined) {
        continue;
      }
      const v = this.declareFreshVar(
        checkPath,
        `targetRow.${fieldInfo.name}`,
        kind,
      );
      fieldOverrides.set(fieldInfo.name, v);
    }
    if (targetIdArg !== undefined) {
      const targetIdVal = this.translateExpr(targetIdArg, path);
      const rowIdVal = checkPath.bindings.get("targetRow.id");
      if (
        targetIdVal !== undefined &&
        rowIdVal !== undefined &&
        rowIdVal.kind !== "bool" &&
        targetIdVal.kind !== "bool"
      ) {
        checkPath.assumptions.push({
          kind: "eq",
          left: rowIdVal.expr,
          right: targetIdVal.expr,
        });
      }
    }
    for (const fieldInfo of model.fields.values()) {
      const inv = fieldInfo.decl.invariant;
      if (inv === undefined) {
        continue;
      }
      const invVal = this.translateExpr(
        inv,
        checkPath,
        undefined,
        fieldOverrides,
      );
      if (invVal !== undefined && invVal.kind === "bool") {
        checkPath.assumptions.push(invVal.expr);
      }
    }

    const aliases = new Map<string, string>();
    const actorParamInPolicy = policy.params[0]?.name;
    const rowParamInPolicy = policy.params[1]?.name;
    const endpointActorName = this.findActorParamName();

    if (actorParamInPolicy !== undefined) {
      if (endpointActorName !== undefined) {
        aliases.set(actorParamInPolicy, endpointActorName);
      } else {
        aliases.set(actorParamInPolicy, "__missing_actor");
        for (const [fieldName, kind] of AUTH_USER_FIELDS) {
          const key = `__missing_actor.${fieldName}`;
          if (!checkPath.bindings.has(key)) {
            this.declareVar(checkPath, key, kind);
          }
        }
      }
    }
    if (rowParamInPolicy !== undefined) {
      aliases.set(rowParamInPolicy, "targetRow");
    }

    const missingWitnesses = this.bindExtraPolicyParams(
      policy,
      checkPath,
      aliases,
    );

    const obligationKey = `access_control:${model.name}.${policy.action}:target:${spanKey(span)}`;
    const record = this.getOrCreateObligation(
      obligationKey,
      "access_control",
      `Policy ${model.name}.${policy.action} holds for target record`,
      span,
    );

    const bodyVal = this.translateExpr(policy.body, checkPath, aliases);
    if (bodyVal === undefined || bodyVal.kind !== "bool") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.${policy.action}' for target record in endpoint '${this.endpoint.name}'`,
          "builtin",
          span,
        );
      }
      return;
    }

    const { outcome, engine } = await this.solveCheck(checkPath.declaredVars, [
      ...checkPath.assumptions,
      { kind: "not", operand: bodyVal.expr },
    ]);
    this.recordEngine(engine, record);
    if (outcome.status === "unsat") {
      return;
    }
    if (outcome.status === "unknown") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.${policy.action}' for target '${model.name}' in endpoint '${this.endpoint.name}'`,
          engine,
          span,
        );
      }
      return;
    }
    if (record.failed) {
      return;
    }
    record.failed = true;

    const refPaths = collectReferencedPaths(
      policy.body,
      aliases,
      this.checked.preds,
    );
    const rawCounterexample = this.extractCounterexample(
      outcome.model,
      checkPath,
      refPaths,
    );
    const displayRowName = rowParamInPolicy ?? "row";
    const replacements: Array<readonly [string, string]> = [
      ["targetRow", displayRowName],
      ...missingWitnesses.map((w) => [w.aliasPrefix, w.paramName] as const),
    ];
    const counterexample = this.remapCounterexampleKeys(
      rawCounterexample,
      replacements,
    );
    const firstMissing = missingWitnesses[0];
    const fixHint =
      firstMissing !== undefined
        ? this.formatMissingWitnessHint(firstMissing)
        : `Fetch the target '${model.name}' record first and guard '${formatExpr(policy.body, aliases)}' before mutating/deleting it.`;
    this.emit(
      "VRD-E201",
      "access_control",
      `Access control policy '${model.name}.${policy.action}' is not enforced for unfetched target '${model.name}' in endpoint '${this.endpoint.name}'`,
      span,
      fixHint,
      counterexample,
    );
  }

  private async checkCallsInExpr(
    expr: Expr,
    path: PathState,
    skipRootCall = false,
  ): Promise<void> {
    switch (expr.kind) {
      case "CallExpr": {
        const dbCall = parseDbCall(expr);
        const isHttpCall =
          expr.callee.kind === "MemberExpr" &&
          expr.callee.object.kind === "IdentExpr" &&
          expr.callee.object.name === "http";
        if (dbCall === undefined && !isHttpCall) {
          await this.checkCallsInExpr(expr.callee, path);
        }
        for (const arg of expr.args) {
          await this.checkCallsInExpr(arg, path);
        }
        if (!skipRootCall) {
          if (dbCall !== undefined && dbCall.op === "list") {
            const model = this.checked.models.get(dbCall.modelName);
            if (model !== undefined) {
              await this.checkListQueryPolicy(model, expr, path);
              await this.checkListPagination(model, expr, path);
            }
          } else if (dbCall !== undefined && dbCall.op === "findFirst") {
            const model = this.checked.models.get(dbCall.modelName);
            if (model !== undefined) {
              await this.checkListQueryPolicy(model, expr, path, "findFirst");
            }
          } else if (
            (dbCall !== undefined &&
              (dbCall.op === "create" ||
                dbCall.op === "update" ||
                dbCall.op === "increment" ||
                dbCall.op === "delete")) ||
            isHttpCall
          ) {
            await this.handleCallStmt(expr, path);
          } else if (expr.callee.kind === "IdentExpr") {
            const externFn = this.checked.externFns.get(expr.callee.name);
            if (externFn !== undefined) {
              await this.checkExternCallObligations(expr, externFn, path);
            }
          }
        }
        return;
      }
      case "UnaryExpr":
        await this.checkCallsInExpr(expr.operand, path);
        return;
      case "BinaryExpr":
        await this.checkCallsInExpr(expr.left, path);
        if (expr.op === "&&" || expr.op === "||") {
          const rhsPath = clonePath(path);
          this.assumeCondition(expr.left, expr.op === "||", rhsPath);
          await this.checkCallsInExpr(expr.right, rhsPath);
        } else {
          await this.checkCallsInExpr(expr.right, path);
        }
        return;
      case "MemberExpr":
        await this.checkCallsInExpr(expr.object, path);
        return;
      case "IndexExpr":
        await this.checkCallsInExpr(expr.object, path);
        await this.checkCallsInExpr(expr.index, path);
        return;
      case "ListExpr":
        for (const elem of expr.elements) {
          await this.checkCallsInExpr(elem, path);
        }
        return;
      case "ObjectExpr":
        for (const prop of expr.properties) {
          await this.checkCallsInExpr(prop.value, path);
        }
        return;
      case "IntLit":
      case "StringLit":
      case "BoolLit":
      case "NullLit":
      case "IdentExpr":
        return;
    }
  }

  private async checkExternCallObligations(
    call: CallExpr,
    externFn: ExternFnInfo,
    path: PathState,
  ): Promise<void> {
    for (const arg of call.args) {
      await this.checkReadPoliciesForExpr(arg, path, call.span);
    }
    if (externFn.decl.requires.length === 0) {
      return;
    }

    const valueOverrides = new Map<string, SmtVal>();
    const aliases = new Map<string, string>();
    for (let i = 0; i < externFn.params.length; i += 1) {
      const param = externFn.params[i]!;
      const arg = call.args[i];
      if (arg === undefined) {
        continue;
      }
      if (param.type.kind === "object") {
        if (arg.kind === "ObjectExpr") {
          const flattened: Array<readonly [string, SmtVal]> = [];
          this.collectObjectLiteralVals(param.name, arg, path, flattened);
          for (const [k, v] of flattened) {
            valueOverrides.set(k, v);
          }
        } else {
          const argKey = memberPathKey(arg);
          if (argKey !== undefined) {
            aliases.set(param.name, argKey);
          }
        }
      } else {
        const argVal = this.translateExpr(arg, path);
        if (argVal !== undefined) {
          valueOverrides.set(param.name, argVal);
        }
      }
    }

    const isolatedParams = new Set<string>(externFn.params.map((p) => p.name));
    for (const req of externFn.decl.requires) {
      const obligationKey = `ensures:extern:${externFn.name}:${spanKey(call.span)}:${spanKey(req.span)}`;
      const record = this.getOrCreateObligation(
        obligationKey,
        "ensures",
        `Extern precondition '${formatExpr(req)}' holds for call to ${externFn.name}`,
        call.span,
      );
      const reqVal = this.translateExpr(
        req,
        path,
        aliases,
        valueOverrides,
        0,
        isolatedParams,
      );
      if (reqVal === undefined || reqVal.kind !== "bool") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `precondition '${formatExpr(req)}' for extern call '${externFn.name}' in endpoint '${this.endpoint.name}'`,
            "builtin",
            call.span,
          );
        }
        continue;
      }

      const { outcome, engine } = await this.solveCheck(path.declaredVars, [
        ...path.assumptions,
        { kind: "not", operand: reqVal.expr },
      ]);
      this.recordEngine(engine, record);
      if (outcome.status === "unsat") {
        continue;
      }
      if (outcome.status === "unknown") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `precondition '${formatExpr(req)}' for extern call '${externFn.name}' in endpoint '${this.endpoint.name}'`,
            engine,
            call.span,
          );
        }
        continue;
      }

      if (record.failed) {
        continue;
      }
      record.failed = true;

      const refPaths = new Set<string>(
        collectReferencedPaths(req, aliases, this.checked.preds),
      );
      for (const arg of call.args) {
        for (const r of collectReferencedPaths(
          arg,
          undefined,
          this.checked.preds,
        )) {
          refPaths.add(r);
        }
      }
      const counterexample = this.extractCounterexample(
        outcome.model,
        path,
        refPaths,
      );
      this.emit(
        "VRD-E402",
        "invariant",
        `Extern precondition '${formatExpr(req)}' may be violated calling '${externFn.name}' in endpoint '${this.endpoint.name}'`,
        call.span,
        `Guard the arguments so '${formatExpr(req)}' holds before calling '${externFn.name}(...)'.`,
        counterexample,
      );
    }
  }

  private findModelCaseInsensitive(name: string): ModelInfo | undefined {
    const exact = this.checked.models.get(name);
    if (exact !== undefined) {
      return exact;
    }
    const lower = name.toLowerCase();
    for (const modelInfo of this.checked.models.values()) {
      if (modelInfo.name.toLowerCase() === lower) {
        return modelInfo;
      }
    }
    return undefined;
  }

  private bindExtraPolicyParams(
    policy: PolicyDecl,
    checkPath: PathState,
    aliases: Map<string, string>,
  ): MissingWitness[] {
    const missingWitnesses: MissingWitness[] = [];

    for (let i = 2; i < policy.params.length; i += 1) {
      const param = policy.params[i];
      if (param === undefined) {
        continue;
      }

      let matched: FetchedRecord | undefined;
      let targetModel: ModelInfo | undefined;

      if (param.type?.kind === "NamedType") {
        const typedModel = this.checked.models.get(param.type.name);
        if (typedModel !== undefined) {
          targetModel = typedModel;
          const modelRecords = checkPath.fetchedRecords.filter(
            (r) => r.modelName === typedModel.name,
          );
          matched =
            modelRecords.find((r) => r.varName === param.name) ??
            modelRecords[0];
        }
      }

      if (matched === undefined && targetModel === undefined) {
        const lower = param.name.toLowerCase();
        matched =
          checkPath.fetchedRecords.find(
            (r) => r.varName.toLowerCase() === lower,
          ) ??
          checkPath.fetchedRecords.find(
            (r) => r.modelName.toLowerCase() === lower,
          );
        if (matched === undefined) {
          targetModel = this.findModelCaseInsensitive(param.name);
        }
      }

      if (matched !== undefined) {
        aliases.set(param.name, matched.varName);
        continue;
      }

      const aliasPrefix = `__missing_witness_${param.name}`;
      aliases.set(param.name, aliasPrefix);
      missingWitnesses.push({
        paramName: param.name,
        modelName: targetModel?.name,
        aliasPrefix,
      });

      if (targetModel !== undefined) {
        for (const fieldInfo of targetModel.fields.values()) {
          const kind = valueTypeToVarKind(fieldInfo.type);
          if (kind === undefined) {
            continue;
          }
          this.declareFreshVar(
            checkPath,
            `${aliasPrefix}.${fieldInfo.name}`,
            kind,
          );
        }
      }
    }

    return missingWitnesses;
  }

  private remapCounterexampleKeys(
    raw: Counterexample,
    replacements: ReadonlyArray<readonly [string, string]>,
  ): Counterexample {
    const out: Counterexample = {};
    for (const [k, v] of Object.entries(raw)) {
      let key = k;
      for (const [fromPrefix, toPrefix] of replacements) {
        if (key.startsWith(`${fromPrefix}.`)) {
          key = `${toPrefix}.${key.slice(fromPrefix.length + 1)}`;
          break;
        }
      }
      out[key] = v;
    }
    return out;
  }

  private formatMissingWitnessHint(missing: MissingWitness): string {
    const fetchExample =
      missing.modelName !== undefined
        ? ` (e.g., let ${missing.paramName} = db.${missing.modelName}.get(...))`
        : "";
    return `Fetch the matching '${missing.paramName}' record${fetchExample} and guard its ownership/org link.`;
  }

  private async checkListQueryPolicy(
    model: ModelInfo,
    call: CallExpr,
    path: PathState,
    queryOp: "list" | "findFirst" = "list",
  ): Promise<void> {
    const policy = model.policies.get("read");
    if (policy === undefined) {
      return;
    }

    const checkPath = clonePath(path);
    const fieldOverrides = new Map<string, SmtVal>();
    for (const fieldInfo of model.fields.values()) {
      const kind = valueTypeToVarKind(fieldInfo.type);
      if (kind === undefined) {
        continue;
      }
      const v = this.declareFreshVar(checkPath, `listRow.${fieldInfo.name}`, kind);
      fieldOverrides.set(fieldInfo.name, v);
    }
    for (const fieldInfo of model.fields.values()) {
      const inv = fieldInfo.decl.invariant;
      if (inv === undefined) {
        continue;
      }
      const invVal = this.translateExpr(inv, checkPath, undefined, fieldOverrides);
      if (invVal !== undefined && invVal.kind === "bool") {
        checkPath.assumptions.push(invVal.expr);
      }
    }

    const filterArg = call.args[0];
    if (filterArg !== undefined && filterArg.kind === "ObjectExpr") {
      for (const prop of dedupeObjectProps(filterArg.properties)) {
        const filterVal = this.translateExpr(prop.value, path);
        const rowFieldVal = checkPath.bindings.get(`listRow.${prop.key}`);
        if (filterVal === undefined || rowFieldVal === undefined) {
          continue;
        }
        if (
          (rowFieldVal.kind === "bool" && filterVal.kind === "bool") ||
          (rowFieldVal.kind !== "bool" && filterVal.kind !== "bool")
        ) {
          checkPath.assumptions.push({
            kind: "eq",
            left: rowFieldVal.expr,
            right: filterVal.expr,
          });
        }
      }
    }

    const aliases = new Map<string, string>();
    const actorParamInPolicy = policy.params[0]?.name;
    const rowParamInPolicy = policy.params[1]?.name;
    const endpointActorName = this.findActorParamName();

    if (actorParamInPolicy !== undefined) {
      if (endpointActorName !== undefined) {
        aliases.set(actorParamInPolicy, endpointActorName);
      } else {
        aliases.set(actorParamInPolicy, "__missing_actor");
        for (const [fieldName, kind] of AUTH_USER_FIELDS) {
          const key = `__missing_actor.${fieldName}`;
          if (!checkPath.bindings.has(key)) {
            this.declareVar(checkPath, key, kind);
          }
        }
      }
    }
    if (rowParamInPolicy !== undefined) {
      aliases.set(rowParamInPolicy, "listRow");
    }

    const missingWitnesses = this.bindExtraPolicyParams(
      policy,
      checkPath,
      aliases,
    );

    const obligationKey = `access_control:${model.name}.read:${queryOp}:${spanKey(call.span)}`;
    const record = this.getOrCreateObligation(
      obligationKey,
      "access_control",
      queryOp === "list"
        ? `Policy ${model.name}.read holds for every row in list query`
        : `Policy ${model.name}.read holds for findFirst query`,
      call.span,
    );

    const bodyVal = this.translateExpr(policy.body, checkPath, aliases);
    if (bodyVal === undefined || bodyVal.kind !== "bool") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.read' for ${queryOp} query on '${model.name}' in endpoint '${this.endpoint.name}'`,
          "builtin",
          call.span,
        );
      }
      return;
    }
    const { outcome, engine } = await this.solveCheck(checkPath.declaredVars, [
      ...checkPath.assumptions,
      { kind: "not", operand: bodyVal.expr },
    ]);
    this.recordEngine(engine, record);

    if (outcome.status === "unsat") {
      return;
    }

    if (outcome.status === "unknown") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.read' for ${queryOp} query on '${model.name}' in endpoint '${this.endpoint.name}'`,
          engine,
          call.span,
        );
      }
      return;
    }

    if (record.failed) {
      return;
    }
    record.failed = true;

    const refPaths = collectReferencedPaths(
      policy.body,
      aliases,
      this.checked.preds,
    );
    const rawCounterexample = this.extractCounterexample(
      outcome.model,
      checkPath,
      refPaths,
    );
    const displayRowName = rowParamInPolicy ?? "row";
    const replacements: Array<readonly [string, string]> = [
      ["listRow", displayRowName],
      ...missingWitnesses.map((w) => [w.aliasPrefix, w.paramName] as const),
    ];
    const counterexample = this.remapCounterexampleKeys(
      rawCounterexample,
      replacements,
    );

    const firstMissing = missingWitnesses[0];
    const fixHint =
      firstMissing !== undefined
        ? this.formatMissingWitnessHint(firstMissing)
        : queryOp === "list"
          ? `Scope the query with db.${model.name}.list({ ownerId: actor.id }) or guard actor.role == "admin".`
          : `Scope the query with db.${model.name}.findFirst({ ownerId: actor.id }) or guard the result after checking != null.`;

    this.emit(
      queryOp === "list" ? "VRD-E202" : "VRD-E201",
      "access_control",
      `Access control policy '${model.name}.read' is not enforced for ${queryOp} query on '${model.name}' in endpoint '${this.endpoint.name}'`,
      call.span,
      fixHint,
      counterexample,
    );
  }

  private async checkListPagination(
    model: ModelInfo,
    call: CallExpr,
    path: PathState,
  ): Promise<void> {
    const optionsArg = call.args[1];
    if (optionsArg === undefined || optionsArg.kind !== "ObjectExpr") {
      return;
    }

    for (const prop of optionsArg.properties) {
      if (prop.key === "limit") {
        const obligationKey = `access_control:${model.name}.list:limit:${spanKey(prop.span)}`;
        const record = this.getOrCreateObligation(
          obligationKey,
          "access_control",
          "Pagination limit bounded to [1, 100]",
          prop.span,
        );
        const limitVal = this.translateExpr(prop.value, path);
        if (limitVal === undefined || limitVal.kind === "bool") {
          if (!record.failed) {
            record.failed = true;
            this.emitUnknown(
              `pagination limit bound on 'db.${model.name}.list' in endpoint '${this.endpoint.name}'`,
              "builtin",
              prop.span,
            );
          }
          continue;
        }
        const boundExpr: SmtExpr = {
          kind: "and",
          operands: [
            {
              kind: "gte",
              left: limitVal.expr,
              right: { kind: "intLit", value: 1 },
            },
            {
              kind: "lte",
              left: limitVal.expr,
              right: { kind: "intLit", value: 100 },
            },
          ],
        };
        const { outcome, engine } = await this.solveCheck(path.declaredVars, [
          ...path.assumptions,
          { kind: "not", operand: boundExpr },
        ]);
        this.recordEngine(engine, record);
        if (outcome.status === "unsat") {
          continue;
        }
        if (outcome.status === "unknown") {
          if (!record.failed) {
            record.failed = true;
            this.emitUnknown(
              `pagination limit bound on 'db.${model.name}.list' in endpoint '${this.endpoint.name}'`,
              engine,
              prop.span,
            );
          }
          continue;
        }
        if (record.failed) {
          continue;
        }
        record.failed = true;
        const refPaths = collectReferencedPaths(
          prop.value,
          undefined,
          this.checked.preds,
        );
        const counterexample = this.extractCounterexample(
          outcome.model,
          path,
          refPaths,
        );
        this.emit(
          "VRD-E607",
          "agentic_security",
          `Unbounded pagination limit in 'db.${model.name}.list' in endpoint '${this.endpoint.name}' (must satisfy 1 <= limit <= 100)`,
          prop.span,
          "Guard pagination bounds with 'guard limit >= 1 && limit <= 100 else deny(400)'.",
          counterexample,
        );
      } else if (prop.key === "offset") {
        const obligationKey = `access_control:${model.name}.list:offset:${spanKey(prop.span)}`;
        const record = this.getOrCreateObligation(
          obligationKey,
          "access_control",
          "Pagination offset bounded to >= 0",
          prop.span,
        );
        const offsetVal = this.translateExpr(prop.value, path);
        if (offsetVal === undefined || offsetVal.kind === "bool") {
          if (!record.failed) {
            record.failed = true;
            this.emitUnknown(
              `pagination offset bound on 'db.${model.name}.list' in endpoint '${this.endpoint.name}'`,
              "builtin",
              prop.span,
            );
          }
          continue;
        }
        const boundExpr: SmtExpr = {
          kind: "gte",
          left: offsetVal.expr,
          right: { kind: "intLit", value: 0 },
        };
        const { outcome, engine } = await this.solveCheck(path.declaredVars, [
          ...path.assumptions,
          { kind: "not", operand: boundExpr },
        ]);
        this.recordEngine(engine, record);
        if (outcome.status === "unsat") {
          continue;
        }
        if (outcome.status === "unknown") {
          if (!record.failed) {
            record.failed = true;
            this.emitUnknown(
              `pagination offset bound on 'db.${model.name}.list' in endpoint '${this.endpoint.name}'`,
              engine,
              prop.span,
            );
          }
          continue;
        }
        if (record.failed) {
          continue;
        }
        record.failed = true;
        const refPaths = collectReferencedPaths(
          prop.value,
          undefined,
          this.checked.preds,
        );
        const counterexample = this.extractCounterexample(
          outcome.model,
          path,
          refPaths,
        );
        this.emit(
          "VRD-E607",
          "agentic_security",
          `Negative pagination offset in 'db.${model.name}.list' in endpoint '${this.endpoint.name}' (must satisfy offset >= 0)`,
          prop.span,
          "Guard offset with 'guard offset >= 0 else deny(400)'.",
          counterexample,
        );
      }
    }
  }

  private async checkFetchedReadPolicies(
    path: PathState,
    span: Span,
  ): Promise<void> {
    for (const rec of path.fetchedRecords) {
      const model = this.checked.models.get(rec.modelName);
      if (model === undefined) {
        continue;
      }
      const policy = model.policies.get("read");
      if (policy === undefined) {
        continue;
      }
      if (path.checkedPolicies.has(`${rec.varName}:${policy.action}`)) {
        continue;
      }
      await this.checkPolicy(model, policy, rec, path, span);
    }
  }

  private async checkReadPoliciesForExpr(
    expr: Expr,
    path: PathState,
    span: Span,
  ): Promise<void> {
    const idents = expandRecordDeps(collectRootIdents(expr), path);
    for (const rec of path.fetchedRecords) {
      if (!idents.has(rec.varName)) {
        continue;
      }
      const model = this.checked.models.get(rec.modelName);
      if (model === undefined) {
        continue;
      }
      const policy = model.policies.get("read");
      if (policy === undefined) {
        continue;
      }
      if (path.checkedPolicies.has(`${rec.varName}:${policy.action}`)) {
        continue;
      }
      await this.checkPolicy(model, policy, rec, path, span);
    }
    for (const [varName, optRec] of path.optionalFindRecords) {
      if (!idents.has(varName)) {
        continue;
      }
      const model = this.checked.models.get(optRec.modelName);
      if (model === undefined) {
        continue;
      }
      const policy = model.policies.get("read");
      if (policy === undefined) {
        continue;
      }
      if (path.checkedPolicies.has(`${optRec.varName}:${policy.action}`)) {
        continue;
      }
      const optPath = clonePath(path);
      this.promoteOptionalRecord(varName, optPath);
      await this.checkPolicy(model, policy, optRec, optPath, span);
      path.checkedPolicies.add(`${optRec.varName}:${policy.action}`);
    }
  }

  private async checkPolicy(
    model: ModelInfo,
    policy: PolicyDecl,
    rec: FetchedRecord,
    path: PathState,
    span: Span,
  ): Promise<void> {
    const obligationKey = `access_control:${model.name}.${policy.action}:${rec.varName}:${spanKey(span)}`;
    path.checkedPolicies.add(`${rec.varName}:${policy.action}`);

    const checkPath = clonePath(path);
    const aliases = new Map<string, string>();
    const actorParamInPolicy = policy.params[0]?.name;
    const rowParamInPolicy = policy.params[1]?.name;
    const endpointActorName = this.findActorParamName();

    if (actorParamInPolicy !== undefined) {
      if (endpointActorName !== undefined) {
        aliases.set(actorParamInPolicy, endpointActorName);
      } else {
        aliases.set(actorParamInPolicy, "__missing_actor");
        for (const [fieldName, kind] of AUTH_USER_FIELDS) {
          const key = `__missing_actor.${fieldName}`;
          if (!checkPath.bindings.has(key)) {
            this.declareVar(checkPath, key, kind);
          }
        }
      }
    }
    if (rowParamInPolicy !== undefined) {
      aliases.set(rowParamInPolicy, rec.varName);
    }

    const missingWitnesses = this.bindExtraPolicyParams(
      policy,
      checkPath,
      aliases,
    );

    const record = this.getOrCreateObligation(
      obligationKey,
      "access_control",
      `Policy ${model.name}.${policy.action} holds for ${rec.varName}`,
      span,
    );

    const bodyVal = this.translateExpr(policy.body, checkPath, aliases);
    if (bodyVal === undefined || bodyVal.kind !== "bool") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.${policy.action}' for '${rec.varName}' in endpoint '${this.endpoint.name}'`,
          "builtin",
          span,
        );
      }
      return;
    }

    const { outcome, engine } = await this.solveCheck(checkPath.declaredVars, [
      ...checkPath.assumptions,
      { kind: "not", operand: bodyVal.expr },
    ]);
    this.recordEngine(engine, record);
    if (outcome.status === "unsat") {
      return;
    }
    if (outcome.status === "unknown") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.${policy.action}' for '${rec.varName}' in endpoint '${this.endpoint.name}'`,
          engine,
          span,
        );
      }
      return;
    }

    if (record.failed) {
      return;
    }
    record.failed = true;

    const refPaths = collectReferencedPaths(
      policy.body,
      aliases,
      this.checked.preds,
    );
    const rawCounterexample = this.extractCounterexample(
      outcome.model,
      checkPath,
      refPaths,
    );
    const replacements: Array<readonly [string, string]> = missingWitnesses.map(
      (w) => [w.aliasPrefix, w.paramName] as const,
    );
    const counterexample = this.remapCounterexampleKeys(
      rawCounterexample,
      replacements,
    );
    const firstMissing = missingWitnesses[0];
    const fixHintExpr = formatExpr(policy.body, aliases);
    const fixHint =
      firstMissing !== undefined
        ? this.formatMissingWitnessHint(firstMissing)
        : `Add a guard before accessing '${rec.varName}', e.g. 'guard ${fixHintExpr} else deny(403)'.`;
    this.emit(
      "VRD-E201",
      "access_control",
      `Access control policy '${model.name}.${policy.action}' is not enforced for '${rec.varName}' in endpoint '${this.endpoint.name}'`,
      span,
      fixHint,
      counterexample,
    );
  }

  private async checkCreatePolicy(
    model: ModelInfo,
    policy: PolicyDecl,
    obj: ObjectExpr,
    path: PathState,
    span: Span,
  ): Promise<void> {
    const checkPath = clonePath(path);
    for (const fieldInfo of model.fields.values()) {
      const kind = valueTypeToVarKind(fieldInfo.type);
      if (kind === undefined) {
        continue;
      }
      this.declareFreshVar(checkPath, `createdRow.${fieldInfo.name}`, kind);
    }

    for (const prop of dedupeObjectProps(obj.properties)) {
      const propVal = this.translateExpr(prop.value, path);
      const rowFieldVal = checkPath.bindings.get(`createdRow.${prop.key}`);
      if (propVal === undefined || rowFieldVal === undefined) {
        continue;
      }
      if (
        (rowFieldVal.kind === "bool" && propVal.kind === "bool") ||
        (rowFieldVal.kind !== "bool" && propVal.kind !== "bool")
      ) {
        checkPath.assumptions.push({
          kind: "eq",
          left: rowFieldVal.expr,
          right: propVal.expr,
        });
      }
    }

    const aliases = new Map<string, string>();
    const actorParamInPolicy = policy.params[0]?.name;
    const rowParamInPolicy = policy.params[1]?.name;
    const endpointActorName = this.findActorParamName();

    if (actorParamInPolicy !== undefined) {
      if (endpointActorName !== undefined) {
        aliases.set(actorParamInPolicy, endpointActorName);
      } else {
        aliases.set(actorParamInPolicy, "__missing_actor");
        for (const [fieldName, kind] of AUTH_USER_FIELDS) {
          const key = `__missing_actor.${fieldName}`;
          if (!checkPath.bindings.has(key)) {
            this.declareVar(checkPath, key, kind);
          }
        }
      }
    }
    if (rowParamInPolicy !== undefined) {
      aliases.set(rowParamInPolicy, "createdRow");
    }

    const missingWitnesses = this.bindExtraPolicyParams(
      policy,
      checkPath,
      aliases,
    );

    const obligationKey = `access_control:${model.name}.create:${spanKey(span)}`;
    const record = this.getOrCreateObligation(
      obligationKey,
      "access_control",
      `Policy ${model.name}.create holds for created record`,
      span,
    );

    const bodyVal = this.translateExpr(policy.body, checkPath, aliases);
    if (bodyVal === undefined || bodyVal.kind !== "bool") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.create' for '${model.name}' in endpoint '${this.endpoint.name}'`,
          "builtin",
          span,
        );
      }
      return;
    }

    const { outcome, engine } = await this.solveCheck(checkPath.declaredVars, [
      ...checkPath.assumptions,
      { kind: "not", operand: bodyVal.expr },
    ]);
    this.recordEngine(engine, record);
    if (outcome.status === "unsat") {
      return;
    }
    if (outcome.status === "unknown") {
      if (!record.failed) {
        record.failed = true;
        this.emitUnknown(
          `policy '${model.name}.create' for '${model.name}' in endpoint '${this.endpoint.name}'`,
          engine,
          span,
        );
      }
      return;
    }

    if (record.failed) {
      return;
    }
    record.failed = true;

    const refPaths = collectReferencedPaths(
      policy.body,
      aliases,
      this.checked.preds,
    );
    const rawCounterexample = this.extractCounterexample(
      outcome.model,
      checkPath,
      refPaths,
    );
    const displayRowName = rowParamInPolicy ?? "row";
    const replacements: Array<readonly [string, string]> = [
      ["createdRow", displayRowName],
      ...missingWitnesses.map((w) => [w.aliasPrefix, w.paramName] as const),
    ];
    const counterexample = this.remapCounterexampleKeys(
      rawCounterexample,
      replacements,
    );
    const firstMissing = missingWitnesses[0];
    const fixHint =
      firstMissing !== undefined
        ? this.formatMissingWitnessHint(firstMissing)
        : `Add a guard enforcing '${formatExpr(policy.body)}' before calling 'db.${model.name}.create(...)'.`;
    this.emit(
      "VRD-E201",
      "access_control",
      `Access control policy '${model.name}.create' is not enforced before creating '${model.name}' in endpoint '${this.endpoint.name}'`,
      span,
      fixHint,
      counterexample,
    );
  }

  private async checkObjectInvariants(
    model: ModelInfo,
    obj: ObjectExpr,
    op: string,
    path: PathState,
    rec?: FetchedRecord,
  ): Promise<void> {
    const props = dedupeObjectProps(obj.properties);
    const fieldValues = new Map<string, SmtVal>();
    if (op === "update" && rec !== undefined) {
      for (const fieldInfo of model.fields.values()) {
        const existing = path.bindings.get(`${rec.varName}.${fieldInfo.name}`);
        if (existing !== undefined) {
          fieldValues.set(fieldInfo.name, existing);
        }
      }
    }
    for (const prop of props) {
      const val = this.translateExpr(prop.value, path);
      if (val !== undefined) {
        fieldValues.set(prop.key, val);
      }
    }

    for (const prop of props) {
      const fieldInfo = model.fields.get(prop.key);
      const inv = fieldInfo?.decl.invariant;
      if (fieldInfo === undefined || inv === undefined) {
        continue;
      }
      const obligationKey = `invariant:${model.name}.${prop.key}:${spanKey(prop.span)}`;
      const record = this.getOrCreateObligation(
        obligationKey,
        "invariant",
        `Invariant ${model.name}.${prop.key} holds on ${op}`,
        prop.span,
      );
      const invVal = this.translateExpr(inv, path, undefined, fieldValues);
      if (invVal === undefined || invVal.kind !== "bool") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `invariant '${model.name}.${prop.key}' on ${op} in endpoint '${this.endpoint.name}'`,
            "builtin",
            prop.span,
          );
        }
        continue;
      }

      const { outcome, engine } = await this.solveCheck(path.declaredVars, [
        ...path.assumptions,
        { kind: "not", operand: invVal.expr },
      ]);
      this.recordEngine(engine, record);
      if (outcome.status === "unsat") {
        continue;
      }
      if (outcome.status === "unknown") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `invariant '${model.name}.${prop.key}' on ${op} in endpoint '${this.endpoint.name}'`,
            engine,
            prop.span,
          );
        }
        continue;
      }

      if (record.failed) {
        continue;
      }
      record.failed = true;

      const refPaths = collectReferencedPaths(
        prop.value,
        undefined,
        this.checked.preds,
      );
      for (const key of path.bindings.keys()) {
        if (key === "amount" || key.endsWith("Before") || key.endsWith("After")) {
          refPaths.add(key);
        }
      }
      const counterexample = this.extractCounterexample(
        outcome.model,
        path,
        refPaths,
      );
      this.emit(
        "VRD-E401",
        "invariant",
        `Field invariant on '${model.name}.${prop.key}' may be violated in endpoint '${this.endpoint.name}'`,
        prop.span,
        `Add a guard ensuring '${formatExpr(inv)}' holds before calling 'db.${model.name}.${op}(...)'.`,
        counterexample,
      );
    }
  }

  private async checkEnsures(path: PathState): Promise<void> {
    for (const ens of this.endpoint.ensures) {
      const obligationKey = `ensures:${this.endpoint.name}:${spanKey(ens.span)}`;
      const record = this.getOrCreateObligation(
        obligationKey,
        "ensures",
        `Postcondition holds at return`,
        ens.span,
      );
      const ensVal = this.translateExpr(ens, path);
      if (ensVal === undefined || ensVal.kind !== "bool") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `postcondition '${formatExpr(ens)}' in endpoint '${this.endpoint.name}'`,
            "builtin",
            ens.span,
          );
        }
        continue;
      }

      const { outcome, engine } = await this.solveCheck(path.declaredVars, [
        ...path.assumptions,
        { kind: "not", operand: ensVal.expr },
      ]);
      this.recordEngine(engine, record);
      if (outcome.status === "unsat") {
        continue;
      }
      if (outcome.status === "unknown") {
        if (!record.failed) {
          record.failed = true;
          this.emitUnknown(
            `postcondition '${formatExpr(ens)}' in endpoint '${this.endpoint.name}'`,
            engine,
            ens.span,
          );
        }
        continue;
      }

      if (record.failed) {
        continue;
      }
      record.failed = true;

      const refPaths = collectReferencedPaths(
        ens,
        undefined,
        this.checked.preds,
      );
      if (path.bindings.has("amount")) {
        refPaths.add("amount");
      }
      const counterexample = this.extractCounterexample(
        outcome.model,
        path,
        refPaths,
      );
      this.emit(
        "VRD-E402",
        "invariant",
        `Postcondition '${formatExpr(ens)}' may be violated in endpoint '${this.endpoint.name}'`,
        ens.span,
        `Ensure all execution paths satisfy '${formatExpr(ens)}' before returning.`,
        counterexample,
      );
    }
  }

  private extractCounterexample(
    model: Record<string, number | boolean>,
    path: PathState,
    refPaths: ReadonlySet<string>,
  ): Counterexample {
    const out: Counterexample = {};
    for (const name of refPaths) {
      const v = path.bindings.get(name);
      if (v === undefined) {
        continue;
      }
      const evaluated = evalSmtExpr(v.expr, model);
      if (v.kind === "bool") {
        if (typeof evaluated === "boolean") {
          out[name] = evaluated;
        }
      } else if (typeof evaluated === "number") {
        out[name] = v.kind === "string" ? this.strings.decode(evaluated) : evaluated;
      }
    }
    return out;
  }

  private getOrCreateObligation(
    key: string,
    kind: ClaimKind,
    description: string,
    span: Span,
  ): ObligationRecord {
    const existing = this.obligations.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created: ObligationRecord = {
      kind,
      endpoint: this.endpoint.name,
      description,
      span,
      failed: false,
    };
    this.obligations.set(key, created);
    return created;
  }

  private emitUnknown(
    obligation: string,
    engine: SolverEngine,
    span: Span,
  ): void {
    this.emit(
      "VRD-E403",
      "invariant",
      `Unable to verify ${obligation} with solver '${engine}' (result: unknown)`,
      span,
      "Re-run with '--solver z3' or simplify non-linear/high-branching expressions.",
      {},
    );
  }

  private emit(
    code: string,
    category: DiagnosticCategory,
    message: string,
    span: Span,
    fixHint: string,
    counterexample: Counterexample,
  ): void {
    const diag: Diagnostic = {
      code,
      severity: "error",
      category,
      message,
      span,
      fixHint,
    };
    if (Object.keys(counterexample).length > 0) {
      diag.counterexample = counterexample;
    }
    this.diagnostics.push(diag);
  }
}

function spansEqual(a: Span | undefined, b: Span): boolean {
  if (a === undefined) {
    return false;
  }
  return (
    a.file === b.file &&
    a.startLine === b.startLine &&
    a.startCol === b.startCol &&
    a.endLine === b.endLine &&
    a.endCol === b.endCol
  );
}

function rebaseSpan(span: Span, from: Span, to: Span): Span {
  if (
    span.file === from.file &&
    (from.startLine !== to.startLine || from.file !== to.file)
  ) {
    const delta = to.startLine - from.startLine;
    return {
      ...span,
      file: to.file,
      startLine: span.startLine + delta,
      endLine: span.endLine + delta,
    };
  }
  return span;
}

export async function verifyProgram(
  program: Program,
  checked: CheckedProgram,
  options?: { solver?: SolverMode; cache?: VerificationCache },
): Promise<VerificationResult> {
  const solverMode: SolverMode = options?.solver ?? "auto";
  const cache = options?.cache;
  const sharedHeader =
    cache !== undefined ? extractSharedSpecHeader(program) : undefined;
  let hits = 0;
  let misses = 0;

  const getZ3Ctx = createLazyZ3Context();

  const diagnostics: Diagnostic[] = [];
  const provedClaims: ProvedClaim[] = [];
  let solverUsed: SolverEngine | undefined;

  for (const decl of program.declarations) {
    if (decl.kind !== "EndpointDecl") {
      continue;
    }
    const endpointInfo = checked.endpoints.get(decl.name);
    if (endpointInfo === undefined) {
      continue;
    }

    let result: CachedEndpointResult;
    if (cache !== undefined && sharedHeader !== undefined) {
      const key = computeEndpointCacheKeyWithShared(
        decl,
        sharedHeader,
        solverMode,
      );
      const cached = cache.get(key);
      if (cached !== undefined) {
        if (
          cached.diagnostics.length === 0 ||
          spansEqual(cached.endpointSpan, decl.span)
        ) {
          hits += 1;
          if (
            cached.endpointSpan !== undefined &&
            (cached.endpointSpan.startLine !== decl.span.startLine ||
              cached.endpointSpan.file !== decl.span.file)
          ) {
            const fromSpan = cached.endpointSpan;
            cached.provedClaims = cached.provedClaims.map((claim) => ({
              ...claim,
              span: rebaseSpan(claim.span, fromSpan, decl.span),
            }));
          }
          result = cached;
        } else {
          misses += 1;
          const verifier = new EndpointVerifier(
            solverMode,
            getZ3Ctx,
            checked,
            decl,
            endpointInfo,
          );
          result = await verifier.run();
          cache.set(key, { ...result, endpointSpan: { ...decl.span } });
        }
      } else {
        misses += 1;
        const verifier = new EndpointVerifier(
          solverMode,
          getZ3Ctx,
          checked,
          decl,
          endpointInfo,
        );
        result = await verifier.run();
        cache.set(key, { ...result, endpointSpan: { ...decl.span } });
      }
    } else {
      const verifier = new EndpointVerifier(
        solverMode,
        getZ3Ctx,
        checked,
        decl,
        endpointInfo,
      );
      result = await verifier.run();
    }

    diagnostics.push(...result.diagnostics);
    provedClaims.push(...result.provedClaims);
    if (result.solverUsed === "z3") {
      solverUsed = "z3";
    } else if (result.solverUsed === "builtin" && solverUsed === undefined) {
      solverUsed = "builtin";
    }
  }

  const output: VerificationResult = { diagnostics, provedClaims };
  if (solverUsed !== undefined) {
    output.solverUsed = solverUsed;
  }
  if (cache !== undefined) {
    output.cacheStats = { hits, misses };
  }
  return output;
}

export interface CompileCheckOptions {
  lock?: SpecLockFile;
  solver?: SolverMode;
  cache?: VerificationCache;
}

export async function compileProgram(
  program: Program,
  options?: CompileCheckOptions,
): Promise<CheckPipelineResult> {
  const lockDiagnostics =
    options?.lock !== undefined ? verifySpecLock(program, options.lock) : [];
  const checkResult = checkProgram(program);
  const diagnostics: Diagnostic[] = [
    ...lockDiagnostics,
    ...checkResult.diagnostics,
  ];
  const hasBlockingErrors = diagnostics.some(
    (d) =>
      d.severity === "error" &&
      (d.category === "syntax" ||
        d.category === "type" ||
        d.category === "spec_tamper"),
  );
  if (hasBlockingErrors) {
    return {
      program,
      checked: checkResult.checked,
      diagnostics,
      provedClaims: [],
    };
  }
  const verifyOptions: { solver?: SolverMode; cache?: VerificationCache } = {};
  if (options?.solver !== undefined) {
    verifyOptions.solver = options.solver;
  }
  if (options?.cache !== undefined) {
    verifyOptions.cache = options.cache;
  }
  const verified = await verifyProgram(
    program,
    checkResult.checked,
    Object.keys(verifyOptions).length > 0 ? verifyOptions : undefined,
  );
  diagnostics.push(...verified.diagnostics);
  const result: CheckPipelineResult = {
    program,
    checked: checkResult.checked,
    diagnostics,
    provedClaims: verified.provedClaims,
  };
  if (verified.solverUsed !== undefined) {
    result.solverUsed = verified.solverUsed;
  }
  if (verified.cacheStats !== undefined) {
    result.cacheStats = verified.cacheStats;
  }
  return result;
}

export async function compileWithResolver(
  entryFile: string,
  resolver: ModuleResolver,
  options?: CompileCheckOptions,
): Promise<CheckPipelineResult> {
  const loaded = loadProgram(entryFile, resolver);
  if (loaded.diagnostics.some((d) => d.severity === "error")) {
    return {
      program: loaded.program,
      checked: {
        models: new Map(),
        endpoints: new Map(),
        preds: new Map(),
        predParamTypes: new Map(),
        externFns: new Map(),
        resolvedTransitions: new Map(),
      },
      diagnostics: loaded.diagnostics,
      provedClaims: [],
    };
  }
  const result = await compileProgram(loaded.program, options);
  return {
    ...result,
    diagnostics: [...loaded.diagnostics, ...result.diagnostics],
  };
}

export async function compileAndCheck(
  source: string,
  file = "app.vrd",
  options?: CompileCheckOptions,
): Promise<CheckPipelineResult> {
  const parsed = parse(source, file);
  if (parsed.diagnostics.some((d) => d.severity === "error")) {
    const lockDiagnostics =
      options?.lock !== undefined
        ? verifySpecLock(parsed.program, options.lock)
        : [];
    const checkResult = checkProgram(parsed.program);
    return {
      program: parsed.program,
      checked: checkResult.checked,
      diagnostics: [
        ...parsed.diagnostics,
        ...lockDiagnostics,
        ...checkResult.diagnostics,
      ],
      provedClaims: [],
    };
  }
  const result = await compileProgram(parsed.program, options);
  return {
    ...result,
    diagnostics: [...parsed.diagnostics, ...result.diagnostics],
  };
}
