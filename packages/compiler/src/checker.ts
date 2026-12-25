import type {
  Annotation,
  BinaryExpr,
  CallExpr,
  Declaration,
  EffectDecl,
  EndpointDecl,
  Expr,
  ExternFnDecl,
  FieldDecl,
  IfStmt,
  MemberExpr,
  ModelDecl,
  Param,
  PolicyDecl,
  PredDecl,
  Program,
  StateDecl,
  Statement,
  TransitionStmt,
  TypeExpr,
  UnaryExpr,
} from "./ast.js";
import type { Diagnostic, DiagnosticCategory, Span } from "./diagnostics.js";

export type TaintKind = "pii" | "secret" | "untrusted";

export type ValueType =
  | {
      kind: "primitive";
      name: "Id" | "Int" | "String" | "Bool" | "Null" | "Unknown";
    }
  | { kind: "model"; name: string }
  | { kind: "state"; modelName: string; fieldName: string; variants: string[] }
  | { kind: "list"; element: ValueType }
  | {
      kind: "object";
      fields: Record<string, ValueType>;
      fieldTaints?: Record<string, ReadonlySet<TaintKind>>;
    }
  | { kind: "option"; inner: ValueType };

export interface ExternParamInfo {
  name: string;
  decl: Param;
  type: ValueType;
  allowPii: boolean;
  allowUntrusted: boolean;
}

export interface ExternFnInfo {
  name: string;
  decl: ExternFnDecl;
  annotations: Map<string, Annotation>;
  params: ExternParamInfo[];
  paramTypes: Map<string, ValueType>;
  returnType: ValueType | undefined;
  isReadonly: boolean;
  isPiiSink: boolean;
}

export interface FieldInfo {
  name: string;
  decl: FieldDecl;
  type: ValueType;
  taints: ReadonlySet<TaintKind>;
  refModel?: string;
  isUnique?: boolean;
  isIndexed?: boolean;
}

export interface StateMachineInfo {
  modelName: string;
  fieldName: string;
  decl: StateDecl;
  variants: Set<string>;
  transitions: Map<string, Set<string>>;
  allTargets: Set<string>;
}

export interface ModelInfo {
  name: string;
  decl: ModelDecl;
  fields: Map<string, FieldInfo>;
  stateMachines: Map<string, StateMachineInfo>;
  policies: Map<string, PolicyDecl>;
  uniqueConstraints: string[][];
  indexes: string[][];
}

export interface EndpointInfo {
  decl: EndpointDecl;
  annotations: Map<string, Annotation>;
  paramTypes: Map<string, ValueType>;
  isMutating: boolean;
  allowedEgressOrigins: string[];
  usesCryptoApproval: boolean;
}

export interface ResolvedTransitionInfo {
  modelName: string;
  fieldName: string;
  allowedFrom: string[];
  toState: string;
}

export interface CheckedProgram {
  models: Map<string, ModelInfo>;
  endpoints: Map<string, EndpointInfo>;
  preds: Map<string, PredDecl>;
  predParamTypes: Map<string, ValueType[]>;
  externFns: Map<string, ExternFnInfo>;
  resolvedTransitions: Map<TransitionStmt, ResolvedTransitionInfo>;
}

export interface CheckResult {
  diagnostics: Diagnostic[];
  checked: CheckedProgram;
}

const PRIMITIVE_ID: ValueType = { kind: "primitive", name: "Id" };
const PRIMITIVE_INT: ValueType = { kind: "primitive", name: "Int" };
const PRIMITIVE_STRING: ValueType = { kind: "primitive", name: "String" };
const PRIMITIVE_BOOL: ValueType = { kind: "primitive", name: "Bool" };
const PRIMITIVE_NULL: ValueType = { kind: "primitive", name: "Null" };
const PRIMITIVE_UNKNOWN: ValueType = { kind: "primitive", name: "Unknown" };

const AUTH_USER_TYPE: ValueType = {
  kind: "object",
  fields: {
    id: PRIMITIVE_ID,
    role: PRIMITIVE_STRING,
    isActive: PRIMITIVE_BOOL,
    kind: PRIMITIVE_STRING,
    tenantId: PRIMITIVE_ID,
    scopes: { kind: "list", element: PRIMITIVE_STRING },
  },
};

const BUILTIN_GLOBALS = new Set<string>([
  "db",
  "log",
  "http",
  "clock",
  "approval",
  "redact",
  "anonymize",
  "sanitize",
  "deny",
  "project",
]);

const VALID_DURATION_RE = /^(\d+)(ms|s|m|h|d)$/;

function isValidDurationString(value: string): boolean {
  const match = VALID_DURATION_RE.exec(value.trim());
  if (match === null) {
    return false;
  }
  const amount = Number(match[1]);
  return Number.isFinite(amount) && amount > 0;
}

const MUTATING_HTTP_METHODS = new Set<string>([
  "post",
  "put",
  "patch",
  "delete",
]);

const PROTOTYPE_KEYS = new Set<string>([
  "__proto__",
  "constructor",
  "prototype",
]);

const EMPTY_TAINTS: ReadonlySet<TaintKind> = new Set<TaintKind>();

interface Binding {
  type: ValueType;
  taints: ReadonlySet<TaintKind>;
  cryptoApproval?: boolean;
  fromExtern?: boolean;
}

interface DeclaredEffects {
  dbRead: Set<string>;
  dbWrite: Set<string>;
  dbDelete: Set<string>;
  hasLogWrite: boolean;
  httpMethods: Set<string>;
  hasHttpAny: boolean;
  hasPrivilegedExtern: boolean;
  externNames: Set<string>;
}

interface Scope {
  bindings: Map<string, Binding>;
  narrowedStates: Map<string, Set<string>>;
  approvalWitnessed: boolean;
  inTransaction: boolean;
  inRequires?: boolean;
  inEnsures?: boolean;
  inExternRequires?: boolean;
  preTxReadModels: Set<string>;
  txReadModels: Set<string>;
  preTxReadVars: Map<string, Set<string>>;
  txStaleGuardedModels: Set<string>;
}

interface EndpointCheckState {
  decl: EndpointDecl;
  annotations: Map<string, Annotation>;
  effects: DeclaredEffects;
  allowedEgressOrigins: string[];
  hasEgressAllow: boolean;
  hasRequireApproval: boolean;
  usesCryptoApproval: boolean;
  anyApprovalGuardSeen: boolean;
  emittedApprovalError: boolean;
  isMutating: boolean;
  returnType: ValueType | undefined;
  bodyTopBindings: Map<string, Binding>;
  paramTypes: Map<string, ValueType>;
}

function unionTaints(
  ...sets: ReadonlyArray<ReadonlySet<TaintKind>>
): Set<TaintKind> {
  const out = new Set<TaintKind>();
  for (const s of sets) {
    for (const t of s) {
      out.add(t);
    }
  }
  return out;
}

function withoutTaint(
  taints: ReadonlySet<TaintKind>,
  removed: TaintKind,
): Set<TaintKind> {
  const out = new Set<TaintKind>();
  for (const t of taints) {
    if (t !== removed) {
      out.add(t);
    }
  }
  return out;
}

function cloneScope(scope: Scope): Scope {
  const narrowedStates = new Map<string, Set<string>>();
  for (const [key, states] of scope.narrowedStates) {
    narrowedStates.set(key, new Set(states));
  }
  const preTxReadVars = new Map<string, Set<string>>();
  for (const [key, models] of scope.preTxReadVars) {
    preTxReadVars.set(key, new Set(models));
  }
  return {
    bindings: new Map(scope.bindings),
    narrowedStates,
    approvalWitnessed: scope.approvalWitnessed,
    inTransaction: scope.inTransaction,
    ...(scope.inRequires === true ? { inRequires: true } : {}),
    ...(scope.inEnsures === true ? { inEnsures: true } : {}),
    ...(scope.inExternRequires === true ? { inExternRequires: true } : {}),
    preTxReadModels: new Set(scope.preTxReadModels),
    txReadModels: new Set(scope.txReadModels),
    preTxReadVars,
    txStaleGuardedModels: new Set(scope.txStaleGuardedModels),
  };
}

function extractDbReadModel(expr: Expr): string | undefined {
  if (
    expr.kind === "CallExpr" &&
    expr.callee.kind === "MemberExpr" &&
    expr.callee.object.kind === "MemberExpr" &&
    expr.callee.object.object.kind === "IdentExpr" &&
    expr.callee.object.object.name === "db"
  ) {
    const op = expr.callee.property;
    if (op === "get" || op === "find" || op === "findFirst" || op === "list") {
      return expr.callee.object.property;
    }
  }
  return undefined;
}

function collectPreTxModelDeps(
  expr: Expr,
  preTxReadVars: ReadonlyMap<string, ReadonlySet<string>>,
): Set<string> {
  const deps = new Set<string>();
  const visit = (node: Expr): void => {
    switch (node.kind) {
      case "IdentExpr": {
        const models = preTxReadVars.get(node.name);
        if (models !== undefined) {
          for (const m of models) {
            deps.add(m);
          }
        }
        break;
      }
      case "UnaryExpr":
        visit(node.operand);
        break;
      case "BinaryExpr":
        visit(node.left);
        visit(node.right);
        break;
      case "MemberExpr":
        visit(node.object);
        break;
      case "CallExpr":
        visit(node.callee);
        for (const arg of node.args) {
          visit(arg);
        }
        break;
      case "IndexExpr":
        visit(node.object);
        visit(node.index);
        break;
      case "ListExpr":
        for (const elem of node.elements) {
          visit(elem);
        }
        break;
      case "ObjectExpr":
        for (const prop of node.properties) {
          visit(prop.value);
        }
        break;
      case "IntLit":
      case "StringLit":
      case "BoolLit":
      case "NullLit":
        break;
      default: {
        const _exhaustive: never = node;
        void _exhaustive;
      }
    }
  };
  visit(expr);
  return deps;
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

function isUnknown(t: ValueType): boolean {
  return t.kind === "primitive" && t.name === "Unknown";
}

function isBoolType(t: ValueType): boolean {
  return t.kind === "primitive" && t.name === "Bool";
}

function isIntType(t: ValueType): boolean {
  return t.kind === "primitive" && t.name === "Int";
}

function isStringType(t: ValueType): boolean {
  return t.kind === "primitive" && t.name === "String";
}

function formatType(t: ValueType): string {
  switch (t.kind) {
    case "primitive":
      return t.name;
    case "model":
      return t.name;
    case "state":
      return t.modelName && t.fieldName
        ? `${t.modelName}.${t.fieldName}`
        : `State<${t.variants.join(" | ")}>`;
    case "list":
      return `List<${formatType(t.element)}>`;
    case "object": {
      const entries = Object.entries(t.fields).map(
        ([k, v]) => `${k}: ${formatType(v)}`,
      );
      return `{ ${entries.join(", ")} }`;
    }
    case "option":
      return `Option<${formatType(t.inner)}>`;
    default: {
      const _exhaustive: never = t;
      return _exhaustive;
    }
  }
}

function typesEqualOrCompatible(a: ValueType, b: ValueType): boolean {
  if (isUnknown(a) || isUnknown(b)) {
    return true;
  }
  if (
    (a.kind === "primitive" && a.name === "Null") ||
    (b.kind === "primitive" && b.name === "Null")
  ) {
    return true;
  }
  if (
    (a.kind === "state" && isStringType(b)) ||
    (b.kind === "state" && isStringType(a))
  ) {
    return true;
  }
  if (a.kind !== b.kind) {
    return false;
  }
  switch (a.kind) {
    case "primitive":
      return b.kind === "primitive" && a.name === b.name;
    case "model":
      return b.kind === "model" && a.name === b.name;
    case "state":
      if (b.kind !== "state") {
        return false;
      }
      if (a.modelName && b.modelName) {
        return a.modelName === b.modelName && a.fieldName === b.fieldName;
      }
      return true;
    case "list":
      return b.kind === "list" && typesEqualOrCompatible(a.element, b.element);
    case "object": {
      if (b.kind !== "object") {
        return false;
      }
      for (const [k, bField] of Object.entries(b.fields)) {
        const aField = a.fields[k];
        if (aField === undefined || !typesEqualOrCompatible(aField, bField)) {
          return false;
        }
      }
      return true;
    }
    case "option":
      return b.kind === "option" && typesEqualOrCompatible(a.inner, b.inner);
    default: {
      const _exhaustive: never = a;
      return _exhaustive;
    }
  }
}

function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.+$/, "");
  if (
    host === "" ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "127.0.0.1" ||
    host === "::" ||
    host === "[::]" ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    host === "169.254.169.254"
  ) {
    return true;
  }

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match !== null) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    const c = Number(ipv4Match[3]);
    const d = Number(ipv4Match[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) {
      return true;
    }
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  if (host.startsWith("[") && host.endsWith("]")) {
    let inner = host.slice(1, -1);
    const zoneIdx = inner.indexOf("%");
    if (zoneIdx >= 0) {
      inner = inner.slice(0, zoneIdx);
    }
    if (
      inner === "" ||
      inner === "::" ||
      inner === "::1" ||
      inner.startsWith("::ffff:") ||
      inner.startsWith("fc") ||
      inner.startsWith("fd") ||
      /^fe[89ab][0-9a-f]:/i.test(inner)
    ) {
      return true;
    }
  }

  return false;
}

function containsApprovalIdent(expr: Expr): boolean {
  switch (expr.kind) {
    case "IdentExpr":
      return /approv/i.test(expr.name);
    case "MemberExpr":
      return /approv/i.test(expr.property) || containsApprovalIdent(expr.object);
    case "UnaryExpr":
      return containsApprovalIdent(expr.operand);
    case "BinaryExpr":
      return (
        containsApprovalIdent(expr.left) || containsApprovalIdent(expr.right)
      );
    case "CallExpr":
      return (
        containsApprovalIdent(expr.callee) ||
        expr.args.some(containsApprovalIdent)
      );
    case "IndexExpr":
      return (
        containsApprovalIdent(expr.object) || containsApprovalIdent(expr.index)
      );
    case "ListExpr":
      return expr.elements.some(containsApprovalIdent);
    case "ObjectExpr":
      return expr.properties.some((p) => containsApprovalIdent(p.value));
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return false;
    default: {
      const _exhaustive: never = expr;
      return _exhaustive;
    }
  }
}

const NON_GRANTING_APPROVAL_PROPERTY_RE =
  /(?:^|_)(?:denied|rejected|revoked|expired|failed|missing|absent|invalid|pending|blocked|waived|unapproved|disapproved|not_approved|non_approved|false|none|null|never|self_approved|auto_approved)(?:_|$)/i;

function isNegatedApprovalName(name: string): boolean {
  return /^(?:is_?|has_?)?(?:un_?|not_?|dis_?|non_?|no_?|without_?|lacks_?|skip_?|bypass_?|requires?_?|needs?_?|pending_?|awaiting_?|denied_?|rejected_?|revoked_?|expired_?|failed_?|missing_?|auto_?|self_?|never_?|false_?)approv|approv(?:al_?)?(?:er_id|is_?denied|is_?pending|absent|waived|\w*(?:denied|rejected|revoked|failed|expired|missing|cancelled|canceled|blocked|invalid|pending|required|needed|absent|waived))/i.test(
    name,
  );
}

function isPositiveApprovalName(name: string): boolean {
  return /approv/i.test(name) && !isNegatedApprovalName(name);
}

function exprOriginatesFromExtern(
  expr: Expr,
  scope?: Scope,
  externFns?: ReadonlyMap<string, ExternFnInfo>,
): boolean {
  switch (expr.kind) {
    case "IdentExpr":
      return scope?.bindings.get(expr.name)?.fromExtern === true;
    case "CallExpr":
      return (
        expr.callee.kind === "IdentExpr" &&
        externFns?.has(expr.callee.name) === true
      );
    case "MemberExpr":
      return exprOriginatesFromExtern(expr.object, scope, externFns);
    case "IndexExpr":
      return exprOriginatesFromExtern(expr.object, scope, externFns);
    case "UnaryExpr":
      return exprOriginatesFromExtern(expr.operand, scope, externFns);
    default:
      return false;
  }
}

function isCryptoApprovalVerifyCall(expr: Expr, scope?: Scope): boolean {
  if (expr.kind === "IdentExpr") {
    const binding = scope?.bindings.get(expr.name);
    return binding?.cryptoApproval === true && binding.fromExtern !== true;
  }
  if (
    expr.kind === "CallExpr" &&
    expr.callee.kind === "MemberExpr" &&
    expr.callee.object.kind === "IdentExpr" &&
    expr.callee.object.name === "approval" &&
    expr.callee.property === "verify" &&
    scope?.bindings.has("approval") !== true
  ) {
    if (expr.args.length !== 1) {
      return false;
    }
    const arg = expr.args[0]!;
    if (arg.kind === "ObjectExpr") {
      return arg.properties.length > 0;
    }
    if (arg.kind === "IdentExpr" && scope !== undefined) {
      const binding = scope.bindings.get(arg.name);
      if (binding !== undefined) {
        return (
          binding.type.kind === "object" &&
          Object.keys(binding.type.fields).length > 0
        );
      }
    }
    return false;
  }
  return false;
}

function isPositiveApprovalRef(
  expr: Expr,
  scope?: Scope,
  externFns?: ReadonlyMap<string, ExternFnInfo>,
): boolean {
  if (exprOriginatesFromExtern(expr, scope, externFns)) {
    return false;
  }
  if (isCryptoApprovalVerifyCall(expr, scope)) {
    return true;
  }
  switch (expr.kind) {
    case "IdentExpr":
      return isPositiveApprovalName(expr.name);
    case "MemberExpr":
      if (
        isNegatedApprovalName(expr.property) ||
        NON_GRANTING_APPROVAL_PROPERTY_RE.test(expr.property)
      ) {
        return false;
      }
      return (
        isPositiveApprovalName(expr.property) ||
        isPositiveApprovalRef(expr.object, scope, externFns)
      );
    default:
      return false;
  }
}

function exprUsesCryptoApproval(expr: Expr, scope?: Scope): boolean {
  switch (expr.kind) {
    case "IdentExpr":
    case "CallExpr":
      return isCryptoApprovalVerifyCall(expr, scope);
    case "UnaryExpr":
      return expr.op === "!" && exprDeniesCryptoApproval(expr.operand, scope);
    case "BinaryExpr": {
      if (expr.op === "&&") {
        return (
          exprUsesCryptoApproval(expr.left, scope) ||
          exprUsesCryptoApproval(expr.right, scope)
        );
      }
      if (expr.op === "||") {
        return (
          exprUsesCryptoApproval(expr.left, scope) &&
          exprUsesCryptoApproval(expr.right, scope)
        );
      }
      if (expr.op === "==") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprUsesCryptoApproval(expr.right, scope)
            : exprDeniesCryptoApproval(expr.right, scope);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprUsesCryptoApproval(expr.left, scope)
            : exprDeniesCryptoApproval(expr.left, scope);
        }
        return false;
      }
      if (expr.op === "!=") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprDeniesCryptoApproval(expr.right, scope)
            : exprUsesCryptoApproval(expr.right, scope);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprDeniesCryptoApproval(expr.left, scope)
            : exprUsesCryptoApproval(expr.left, scope);
        }
        return false;
      }
      return false;
    }
    case "MemberExpr":
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return false;
    default: {
      const _exhaustive: never = expr;
      return _exhaustive;
    }
  }
}

function exprDeniesCryptoApproval(expr: Expr, scope?: Scope): boolean {
  switch (expr.kind) {
    case "UnaryExpr":
      return expr.op === "!" && exprUsesCryptoApproval(expr.operand, scope);
    case "BinaryExpr": {
      if (expr.op === "&&") {
        return (
          exprDeniesCryptoApproval(expr.left, scope) &&
          exprDeniesCryptoApproval(expr.right, scope)
        );
      }
      if (expr.op === "||") {
        return (
          exprDeniesCryptoApproval(expr.left, scope) ||
          exprDeniesCryptoApproval(expr.right, scope)
        );
      }
      if (expr.op === "==") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprDeniesCryptoApproval(expr.right, scope)
            : exprUsesCryptoApproval(expr.right, scope);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprDeniesCryptoApproval(expr.left, scope)
            : exprUsesCryptoApproval(expr.left, scope);
        }
        return false;
      }
      if (expr.op === "!=") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprUsesCryptoApproval(expr.right, scope)
            : exprDeniesCryptoApproval(expr.right, scope);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprUsesCryptoApproval(expr.left, scope)
            : exprDeniesCryptoApproval(expr.left, scope);
        }
        return false;
      }
      return false;
    }
    case "IdentExpr":
    case "MemberExpr":
    case "CallExpr":
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return false;
    default: {
      const _exhaustive: never = expr;
      return _exhaustive;
    }
  }
}

function exprGrantsApproval(
  expr: Expr,
  scope?: Scope,
  externFns?: ReadonlyMap<string, ExternFnInfo>,
): boolean {
  switch (expr.kind) {
    case "IdentExpr":
    case "MemberExpr":
    case "CallExpr":
      if (exprOriginatesFromExtern(expr, scope, externFns)) {
        return false;
      }
      return isPositiveApprovalRef(expr, scope, externFns);
    case "UnaryExpr":
      return (
        expr.op === "!" && exprDeniesApproval(expr.operand, scope, externFns)
      );
    case "BinaryExpr": {
      if (expr.op === "&&") {
        return (
          exprGrantsApproval(expr.left, scope, externFns) ||
          exprGrantsApproval(expr.right, scope, externFns)
        );
      }
      if (expr.op === "||") {
        return (
          exprGrantsApproval(expr.left, scope, externFns) &&
          exprGrantsApproval(expr.right, scope, externFns)
        );
      }
      if (expr.op === "==") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprGrantsApproval(expr.right, scope, externFns)
            : exprDeniesApproval(expr.right, scope, externFns);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprGrantsApproval(expr.left, scope, externFns)
            : exprDeniesApproval(expr.left, scope, externFns);
        }
        return false;
      }
      if (expr.op === "!=") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprDeniesApproval(expr.right, scope, externFns)
            : exprGrantsApproval(expr.right, scope, externFns);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprDeniesApproval(expr.left, scope, externFns)
            : exprGrantsApproval(expr.left, scope, externFns);
        }
        return false;
      }
      return false;
    }
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return false;
    default: {
      const _exhaustive: never = expr;
      return _exhaustive;
    }
  }
}

function exprDeniesApproval(
  expr: Expr,
  scope?: Scope,
  externFns?: ReadonlyMap<string, ExternFnInfo>,
): boolean {
  switch (expr.kind) {
    case "UnaryExpr":
      return (
        expr.op === "!" && exprGrantsApproval(expr.operand, scope, externFns)
      );
    case "BinaryExpr": {
      if (expr.op === "&&") {
        return (
          exprDeniesApproval(expr.left, scope, externFns) &&
          exprDeniesApproval(expr.right, scope, externFns)
        );
      }
      if (expr.op === "||") {
        return (
          exprDeniesApproval(expr.left, scope, externFns) ||
          exprDeniesApproval(expr.right, scope, externFns)
        );
      }
      if (expr.op === "==") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprDeniesApproval(expr.right, scope, externFns)
            : exprGrantsApproval(expr.right, scope, externFns);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprDeniesApproval(expr.left, scope, externFns)
            : exprGrantsApproval(expr.left, scope, externFns);
        }
        return false;
      }
      if (expr.op === "!=") {
        if (expr.left.kind === "BoolLit") {
          return expr.left.value
            ? exprGrantsApproval(expr.right, scope, externFns)
            : exprDeniesApproval(expr.right, scope, externFns);
        }
        if (expr.right.kind === "BoolLit") {
          return expr.right.value
            ? exprGrantsApproval(expr.left, scope, externFns)
            : exprDeniesApproval(expr.left, scope, externFns);
        }
        return false;
      }
      return false;
    }
    case "IdentExpr":
    case "MemberExpr":
    case "CallExpr":
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return false;
    default: {
      const _exhaustive: never = expr;
      return _exhaustive;
    }
  }
}

function isDenyCallExpr(expr: Expr): boolean {
  return (
    expr.kind === "CallExpr" &&
    expr.callee.kind === "IdentExpr" &&
    expr.callee.name === "deny"
  );
}

function guardOtherwiseTerminates(otherwise: Statement[] | Expr): boolean {
  return Array.isArray(otherwise)
    ? blockAlwaysTerminates(otherwise)
    : isDenyCallExpr(otherwise);
}

function blockAlwaysTerminates(stmts: Statement[]): boolean {
  return stmts.some(stmtAlwaysTerminates);
}

function stmtAlwaysTerminates(stmt: Statement): boolean {
  switch (stmt.kind) {
    case "ReturnStmt":
      return true;
    case "ExprStmt":
      return isDenyCallExpr(stmt.expr);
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
    default: {
      const _exhaustive: never = stmt;
      return _exhaustive;
    }
  }
}

function extractNullCheckVar(expr: BinaryExpr): string | undefined {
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

function optionalFixHint(varName?: string): string {
  const target = varName ?? "<var>";
  return `Narrow the optional value first with 'guard ${target} != null else deny(404)' or 'if ${target} != null { ... }'.`;
}

function collectAnnotations(annotations: Annotation[]): Map<string, Annotation> {
  const map = new Map<string, Annotation>();
  for (const ann of annotations) {
    map.set(ann.name, ann);
  }
  return map;
}

function extractFieldTaints(annotations: Annotation[]): Set<TaintKind> {
  const taints = new Set<TaintKind>();
  for (const ann of annotations) {
    if (ann.name === "pii" || ann.name === "secret" || ann.name === "untrusted") {
      taints.add(ann.name);
    }
  }
  return taints;
}

function extractEgressOrigins(ann: Annotation | undefined): string[] {
  if (ann === undefined) {
    return [];
  }
  const firstArg = ann.args[0]?.value;
  if (firstArg === undefined || firstArg.kind !== "ListExpr") {
    return [];
  }
  const origins: string[] = [];
  for (const elem of firstArg.elements) {
    if (elem.kind === "StringLit") {
      try {
        const parsed = new URL(elem.value);
        if (
          parsed.protocol === "https:" &&
          parsed.username === "" &&
          parsed.password === "" &&
          !isBlockedHostname(parsed.hostname)
        ) {
          origins.push(parsed.origin);
        }
      } catch {
        // Ignore malformed origins in @egress_allow.
      }
    }
  }
  return origins;
}

class Checker {
  readonly diagnostics: Diagnostic[] = [];
  readonly models = new Map<string, ModelInfo>();
  readonly endpoints = new Map<string, EndpointInfo>();
  readonly preds = new Map<string, PredDecl>();
  readonly predParamTypes = new Map<string, ValueType[]>();
  readonly externFns = new Map<string, ExternFnInfo>();
  readonly resolvedTransitions = new Map<TransitionStmt, ResolvedTransitionInfo>();

  private collectDeepTaints(
    type: ValueType,
    directTaints: ReadonlySet<TaintKind>,
    visited = new Set<string>(),
  ): Set<TaintKind> {
    const out = new Set<TaintKind>(directTaints);
    switch (type.kind) {
      case "model": {
        if (visited.has(type.name)) {
          return out;
        }
        visited.add(type.name);
        const model = this.models.get(type.name);
        if (model !== undefined) {
          for (const field of model.fields.values()) {
            for (const t of field.taints) {
              out.add(t);
            }
            const nested = this.collectDeepTaints(
              field.type,
              EMPTY_TAINTS,
              visited,
            );
            for (const t of nested) {
              out.add(t);
            }
          }
        }
        break;
      }
      case "list": {
        const nested = this.collectDeepTaints(
          type.element,
          EMPTY_TAINTS,
          visited,
        );
        for (const t of nested) {
          out.add(t);
        }
        break;
      }
      case "option": {
        const nested = this.collectDeepTaints(
          type.inner,
          EMPTY_TAINTS,
          visited,
        );
        for (const t of nested) {
          out.add(t);
        }
        break;
      }
      case "object": {
        if (type.fieldTaints !== undefined) {
          for (const fieldTaint of Object.values(type.fieldTaints)) {
            for (const t of fieldTaint) {
              out.add(t);
            }
          }
        }
        for (const fieldType of Object.values(type.fields)) {
          const nested = this.collectDeepTaints(
            fieldType,
            EMPTY_TAINTS,
            visited,
          );
          for (const t of nested) {
            out.add(t);
          }
        }
        break;
      }
      case "primitive":
      case "state":
        break;
    }
    return out;
  }

  private emit(
    code: string,
    category: DiagnosticCategory,
    message: string,
    span: Span,
    fixHint: string,
  ): void {
    this.diagnostics.push({
      code,
      severity: "error",
      category,
      message,
      span,
      fixHint,
    });
  }

  private emitWarning(
    code: string,
    category: DiagnosticCategory,
    message: string,
    span: Span,
    fixHint: string,
  ): void {
    this.diagnostics.push({
      code,
      severity: "warning",
      category,
      message,
      span,
      fixHint,
    });
  }

  check(program: Program): CheckResult {
    const modelDecls: ModelDecl[] = [];
    const stateDecls: StateDecl[] = [];
    const policyDecls: PolicyDecl[] = [];
    const predDecls: PredDecl[] = [];
    const externFnDecls: ExternFnDecl[] = [];
    const endpointDecls: EndpointDecl[] = [];

    for (const decl of program.declarations) {
      this.bucketDeclaration(
        decl,
        modelDecls,
        stateDecls,
        policyDecls,
        predDecls,
        externFnDecls,
        endpointDecls,
      );
    }

    for (const modelDecl of modelDecls) {
      if (this.models.has(modelDecl.name)) {
        this.emit(
          "VRD-E101",
          "type",
          `Duplicate model '${modelDecl.name}'`,
          modelDecl.span,
          `Rename or remove the duplicate declaration of model '${modelDecl.name}'.`,
        );
        continue;
      }
      this.models.set(modelDecl.name, {
        name: modelDecl.name,
        decl: modelDecl,
        fields: new Map(),
        stateMachines: new Map(),
        policies: new Map(),
        uniqueConstraints: [],
        indexes: [],
      });
    }

    for (const modelDecl of modelDecls) {
      const modelInfo = this.models.get(modelDecl.name);
      if (modelInfo === undefined || modelInfo.decl !== modelDecl) {
        continue;
      }
      for (const field of modelDecl.fields) {
        if (field.name === "__proto__") {
          this.emit(
            "VRD-E101",
            "type",
            `Forbidden field name '__proto__' on model '${modelDecl.name}'`,
            field.span,
            "Rename the field to avoid prototype pollution.",
          );
          continue;
        }
        if (modelInfo.fields.has(field.name)) {
          this.emit(
            "VRD-E101",
            "type",
            `Duplicate field '${field.name}' on model '${modelDecl.name}'`,
            field.span,
            `Rename or remove the duplicate field '${field.name}'.`,
          );
          continue;
        }
        const resolved = this.resolveTypeExpr(
          field.type,
          modelDecl.name,
          field.name,
        );
        const refModel = this.extractRefModel(field);
        let isUnique = false;
        let isIndexed = false;
        for (const ann of field.annotations) {
          if (ann.name === "unique" || ann.name === "index") {
            if (ann.args.length > 0) {
              this.emit(
                "VRD-E105",
                "type",
                `@${ann.name} on field '${modelDecl.name}.${field.name}' takes no arguments`,
                ann.span,
                `Use '@${ann.name}' on a field or '@${ann.name}(["field1", "field2"])' above the model declaration.`,
              );
              continue;
            }
            if (ann.name === "unique") {
              isUnique = true;
            } else {
              isIndexed = true;
            }
          }
        }
        const fieldInfo: FieldInfo = {
          name: field.name,
          decl: field,
          type: resolved,
          taints: extractFieldTaints(field.annotations),
        };
        if (refModel !== undefined) {
          fieldInfo.refModel = refModel;
        }
        if (isUnique) {
          fieldInfo.isUnique = true;
        }
        if (isIndexed) {
          fieldInfo.isIndexed = true;
        }
        modelInfo.fields.set(field.name, fieldInfo);
      }
      for (const ann of modelDecl.annotations) {
        if (ann.name === "unique" || ann.name === "index") {
          const cols = this.extractModelColumnList(modelInfo, ann);
          if (cols !== undefined) {
            if (ann.name === "unique") {
              modelInfo.uniqueConstraints.push(cols);
            } else {
              modelInfo.indexes.push(cols);
            }
          }
        }
      }
    }

    for (const modelInfo of this.models.values()) {
      const scope: Scope = {
        bindings: new Map(),
        narrowedStates: new Map(),
        approvalWitnessed: false,
        inTransaction: false,
        preTxReadModels: new Set(),
        txReadModels: new Set(),
        preTxReadVars: new Map(),
        txStaleGuardedModels: new Set(),
      };
      for (const fieldInfo of modelInfo.fields.values()) {
        scope.bindings.set(fieldInfo.name, {
          type: fieldInfo.type,
          taints: fieldInfo.taints,
        });
      }
      for (const fieldInfo of modelInfo.fields.values()) {
        const inv = fieldInfo.decl.invariant;
        if (inv === undefined) {
          continue;
        }
        const invType = this.checkExpr(inv, scope, undefined);
        if (!isUnknown(invType.type) && !isBoolType(invType.type)) {
          this.emit(
            "VRD-E104",
            "type",
            `Field invariant on '${modelInfo.name}.${fieldInfo.name}' must be Bool, got ${formatType(invType.type)}`,
            inv.span,
            "Change the invariant expression to evaluate to a boolean condition.",
          );
        }
      }
    }

    for (const stateDecl of stateDecls) {
      this.registerStateMachine(stateDecl);
    }

    for (const predDecl of predDecls) {
      this.registerPred(predDecl);
    }

    this.checkPredCycles();

    const endpointNames = new Set(endpointDecls.map((e) => e.name));
    for (const externDecl of externFnDecls) {
      this.registerExternFn(externDecl, endpointNames);
    }
    for (const externInfo of this.externFns.values()) {
      this.checkExternFnRequires(externInfo);
    }

    for (const predDecl of this.preds.values()) {
      this.checkPredBody(predDecl);
    }

    for (const policyDecl of policyDecls) {
      this.checkPolicy(policyDecl);
    }

    for (const endpointDecl of endpointDecls) {
      this.checkEndpoint(endpointDecl);
    }

    return {
      diagnostics: this.diagnostics,
      checked: {
        models: this.models,
        endpoints: this.endpoints,
        preds: this.preds,
        predParamTypes: this.predParamTypes,
        externFns: this.externFns,
        resolvedTransitions: this.resolvedTransitions,
      },
    };
  }

  private extractModelColumnList(
    modelInfo: ModelInfo,
    ann: Annotation,
  ): string[] | undefined {
    const arg = ann.args[0];
    if (
      ann.args.length !== 1 ||
      arg === undefined ||
      arg.name !== undefined ||
      arg.value.kind !== "ListExpr" ||
      arg.value.elements.length === 0 ||
      arg.value.elements.some((elem) => elem.kind !== "StringLit")
    ) {
      this.emit(
        "VRD-E105",
        "type",
        `@${ann.name} on model '${modelInfo.name}' requires a non-empty list of field name strings`,
        ann.span,
        `Use @${ann.name}(["field1", "field2"]) with declared field names.`,
      );
      return undefined;
    }
    const cols: string[] = [];
    const seen = new Set<string>();
    let valid = true;
    for (const elem of arg.value.elements) {
      if (elem.kind !== "StringLit") {
        valid = false;
        continue;
      }
      const fieldName = elem.value;
      if (!modelInfo.fields.has(fieldName)) {
        this.emit(
          "VRD-E103",
          "type",
          `Model '${modelInfo.name}' has no field '${fieldName}'`,
          elem.span,
          `Use declared fields of model '${modelInfo.name}' in @${ann.name}(...).`,
        );
        valid = false;
        continue;
      }
      if (seen.has(fieldName)) {
        this.emit(
          "VRD-E105",
          "type",
          `Duplicate field '${fieldName}' in @${ann.name} on model '${modelInfo.name}'`,
          elem.span,
          `List each field at most once in @${ann.name}(...).`,
        );
        valid = false;
        continue;
      }
      seen.add(fieldName);
      cols.push(fieldName);
    }
    return valid ? cols : undefined;
  }

  private extractRefModel(field: FieldDecl): string | undefined {
    const ann = field.annotations.find((a) => a.name === "ref");
    if (ann === undefined) {
      return undefined;
    }
    const arg = ann.args[0];
    if (
      ann.args.length !== 1 ||
      arg === undefined ||
      arg.name !== undefined ||
      arg.value.kind !== "IdentExpr"
    ) {
      this.emit(
        "VRD-E105",
        "type",
        `@ref on '${field.name}' requires a single model identifier argument`,
        ann.span,
        "Use @ref(TargetModel) with a declared model name.",
      );
      return undefined;
    }
    const targetName = arg.value.name;
    if (!this.models.has(targetName)) {
      this.emit(
        "VRD-E105",
        "type",
        `Unknown model '${targetName}' in @ref(${targetName}) on field '${field.name}'`,
        arg.value.span,
        `Declare 'model ${targetName} { ... }' or fix the target model name in @ref(...).`,
      );
      return undefined;
    }
    return targetName;
  }

  private bucketDeclaration(
    decl: Declaration,
    models: ModelDecl[],
    states: StateDecl[],
    policies: PolicyDecl[],
    preds: PredDecl[],
    externFns: ExternFnDecl[],
    endpoints: EndpointDecl[],
  ): void {
    switch (decl.kind) {
      case "ModelDecl":
        models.push(decl);
        break;
      case "StateDecl":
        states.push(decl);
        break;
      case "PolicyDecl":
        policies.push(decl);
        break;
      case "PredDecl":
        preds.push(decl);
        break;
      case "ExternFnDecl":
        externFns.push(decl);
        break;
      case "EndpointDecl":
        endpoints.push(decl);
        break;
      default: {
        const _exhaustive: never = decl;
        void _exhaustive;
      }
    }
  }

  private resolveTypeExpr(
    typeExpr: TypeExpr,
    ownerModelName = "",
    ownerFieldName = "",
  ): ValueType {
    switch (typeExpr.kind) {
      case "NamedType": {
        switch (typeExpr.name) {
          case "Id":
            return PRIMITIVE_ID;
          case "Int":
            return PRIMITIVE_INT;
          case "String":
            return PRIMITIVE_STRING;
          case "Bool":
            return PRIMITIVE_BOOL;
          case "AuthUser":
            return AUTH_USER_TYPE;
          default:
            if (this.models.has(typeExpr.name)) {
              return { kind: "model", name: typeExpr.name };
            }
            this.emit(
              "VRD-E105",
              "type",
              `Unknown type or model '${typeExpr.name}'`,
              typeExpr.span,
              `Declare 'model ${typeExpr.name} { ... }' or use a built-in type (Id, Int, String, Bool, AuthUser).`,
            );
            return PRIMITIVE_UNKNOWN;
        }
      }
      case "DottedType": {
        if (typeExpr.parts.length !== 2) {
          this.emit(
            "VRD-E105",
            "type",
            `Invalid dotted type '${typeExpr.parts.join(".")}'`,
            typeExpr.span,
            "Reference a model field type as 'Model.field'.",
          );
          return PRIMITIVE_UNKNOWN;
        }
        const modelName = typeExpr.parts[0] ?? "";
        const fieldName = typeExpr.parts[1] ?? "";
        const model = this.models.get(modelName);
        if (model === undefined) {
          this.emit(
            "VRD-E105",
            "type",
            `Unknown model '${modelName}' in type '${modelName}.${fieldName}'`,
            typeExpr.span,
            `Declare 'model ${modelName} { ... }' before referencing it.`,
          );
          return PRIMITIVE_UNKNOWN;
        }
        const field = model.fields.get(fieldName);
        if (field === undefined) {
          this.emit(
            "VRD-E103",
            "type",
            `Model '${modelName}' has no field '${fieldName}'`,
            typeExpr.span,
            `Define field '${fieldName}' on model '${modelName}'.`,
          );
          return PRIMITIVE_UNKNOWN;
        }
        return field.type;
      }
      case "StateType":
        return {
          kind: "state",
          modelName: ownerModelName,
          fieldName: ownerFieldName,
          variants: [...typeExpr.variants],
        };
      case "GenericType": {
        const resolvedArgs = typeExpr.typeArgs.map((arg) =>
          this.resolveTypeExpr(arg),
        );
        if (typeExpr.name === "List" && resolvedArgs.length === 1) {
          return {
            kind: "list",
            element: resolvedArgs[0] ?? PRIMITIVE_UNKNOWN,
          };
        }
        if (typeExpr.name === "Option" && resolvedArgs.length === 1) {
          return {
            kind: "option",
            inner: resolvedArgs[0] ?? PRIMITIVE_UNKNOWN,
          };
        }
        this.emit(
          "VRD-E105",
          "type",
          `Unknown generic type '${typeExpr.name}'`,
          typeExpr.span,
          "Use 'List<T>', 'Option<T>', or 'State<A | B>'.",
        );
        return PRIMITIVE_UNKNOWN;
      }
      case "ObjectType": {
        const fields: Record<string, ValueType> = {};
        for (const f of typeExpr.fields) {
          fields[f.name] = this.resolveTypeExpr(f.type);
        }
        return { kind: "object", fields };
      }
      default: {
        const _exhaustive: never = typeExpr;
        return _exhaustive;
      }
    }
  }

  private registerStateMachine(decl: StateDecl): void {
    const model = this.models.get(decl.modelName);
    if (model === undefined) {
      this.emit(
        "VRD-E102",
        "type",
        `State machine references undefined model '${decl.modelName}'`,
        decl.span,
        `Declare 'model ${decl.modelName} { ... }' first.`,
      );
      return;
    }

    const field = model.fields.get(decl.fieldName);
    if (field === undefined) {
      this.emit(
        "VRD-E102",
        "type",
        `Model '${decl.modelName}' has no field '${decl.fieldName}' for state machine`,
        decl.span,
        `Add '${decl.fieldName}: State<...>' to model '${decl.modelName}'.`,
      );
      return;
    }

    if (field.type.kind !== "state") {
      this.emit(
        "VRD-E102",
        "type",
        `Field '${decl.modelName}.${decl.fieldName}' is not a State<...> type`,
        decl.span,
        `Change '${decl.fieldName}' on model '${decl.modelName}' to a 'State<...>' type.`,
      );
      return;
    }

    if (model.stateMachines.has(decl.fieldName)) {
      this.emit(
        "VRD-E101",
        "type",
        `Duplicate state machine '${decl.modelName}.${decl.fieldName}'`,
        decl.span,
        `Keep only one 'state ${decl.modelName}.${decl.fieldName}' declaration.`,
      );
      return;
    }

    const variants = new Set(field.type.variants);
    const transitions = new Map<string, Set<string>>();
    const allTargets = new Set<string>();

    for (const tr of decl.transitions) {
      if (!variants.has(tr.from)) {
        this.emit(
          "VRD-E501",
          "state_machine",
          `Unknown source state '${tr.from}' in '${decl.modelName}.${decl.fieldName}'`,
          tr.span,
          `Use one of the declared variants: ${field.type.variants.join(", ")}.`,
        );
      }
      let targets = transitions.get(tr.from);
      if (targets === undefined) {
        targets = new Set<string>();
        transitions.set(tr.from, targets);
      }
      for (const target of tr.to) {
        if (!variants.has(target)) {
          this.emit(
            "VRD-E501",
            "state_machine",
            `Unknown target state '${target}' in '${decl.modelName}.${decl.fieldName}'`,
            tr.span,
            `Use one of the declared variants: ${field.type.variants.join(", ")}.`,
          );
        } else {
          targets.add(target);
          allTargets.add(target);
        }
      }
    }

    model.stateMachines.set(decl.fieldName, {
      modelName: decl.modelName,
      fieldName: decl.fieldName,
      decl,
      variants,
      transitions,
      allTargets,
    });
  }

  private registerPred(decl: PredDecl): void {
    if (this.preds.has(decl.name)) {
      this.emit(
        "VRD-E101",
        "type",
        `Duplicate predicate '${decl.name}'`,
        decl.span,
        `Rename or remove the duplicate predicate '${decl.name}'.`,
      );
      return;
    }
    this.preds.set(decl.name, decl);
  }

  private collectDirectPredCalls(expr: Expr, out: Set<string>): void {
    switch (expr.kind) {
      case "CallExpr":
        if (expr.callee.kind === "IdentExpr" && this.preds.has(expr.callee.name)) {
          out.add(expr.callee.name);
        } else {
          this.collectDirectPredCalls(expr.callee, out);
        }
        for (const arg of expr.args) {
          this.collectDirectPredCalls(arg, out);
        }
        return;
      case "UnaryExpr":
        this.collectDirectPredCalls(expr.operand, out);
        return;
      case "BinaryExpr":
        this.collectDirectPredCalls(expr.left, out);
        this.collectDirectPredCalls(expr.right, out);
        return;
      case "MemberExpr":
        this.collectDirectPredCalls(expr.object, out);
        return;
      case "IndexExpr":
        this.collectDirectPredCalls(expr.object, out);
        this.collectDirectPredCalls(expr.index, out);
        return;
      case "ListExpr":
        for (const elem of expr.elements) {
          this.collectDirectPredCalls(elem, out);
        }
        return;
      case "ObjectExpr":
        for (const prop of expr.properties) {
          this.collectDirectPredCalls(prop.value, out);
        }
        return;
      case "IdentExpr":
      case "IntLit":
      case "StringLit":
      case "BoolLit":
      case "NullLit":
        return;
    }
  }

  private checkPredCycles(): void {
    const edges = new Map<string, Set<string>>();
    for (const [name, decl] of this.preds) {
      const callees = new Set<string>();
      this.collectDirectPredCalls(decl.body, callees);
      edges.set(name, callees);
    }

    const visiting = new Set<string>();
    const visited = new Set<string>();
    const reported = new Set<string>();
    const stack: string[] = [];

    const dfs = (name: string): void => {
      if (visited.has(name)) {
        return;
      }
      visiting.add(name);
      stack.push(name);

      const callees = edges.get(name);
      if (callees !== undefined) {
        for (const callee of callees) {
          if (visiting.has(callee)) {
            const cycleStart = stack.indexOf(callee);
            const cycle =
              cycleStart >= 0 ? [...stack.slice(cycleStart), callee] : [name, callee];
            const cycleKey = cycle.slice(0, -1).sort().join(",");
            if (!reported.has(cycleKey)) {
              reported.add(cycleKey);
              const targetDecl = this.preds.get(callee);
              if (targetDecl !== undefined) {
                this.emit(
                  "VRD-E107",
                  "type",
                  `Recursive predicate cycle detected: ${cycle.join(" -> ")}`,
                  targetDecl.span,
                  "Remove the recursive call cycle between pred declarations.",
                );
              }
            }
          } else {
            dfs(callee);
          }
        }
      }

      stack.pop();
      visiting.delete(name);
      visited.add(name);
    };

    for (const name of this.preds.keys()) {
      dfs(name);
    }
  }

  private checkPredBody(decl: PredDecl): void {
    const scope: Scope = {
      bindings: new Map(),
      narrowedStates: new Map(),
      approvalWitnessed: false,
      inTransaction: false,
      preTxReadModels: new Set(),
      txReadModels: new Set(),
      preTxReadVars: new Map(),
      txStaleGuardedModels: new Set(),
    };
    const inferredTypes: ValueType[] = [];

    for (const param of decl.params) {
      let type: ValueType;
      if (param.type !== undefined) {
        type = this.resolveTypeExpr(param.type);
      } else if (param.name === "actor") {
        type = AUTH_USER_TYPE;
      } else {
        const matchedModel = this.findModelCaseInsensitive(param.name);
        type =
          matchedModel !== undefined
            ? { kind: "model", name: matchedModel.name }
            : PRIMITIVE_UNKNOWN;
      }
      inferredTypes.push(type);
      scope.bindings.set(param.name, { type, taints: EMPTY_TAINTS });
    }

    this.predParamTypes.set(decl.name, inferredTypes);

    const res = this.checkExpr(decl.body, scope, undefined);
    if (!isUnknown(res.type) && !isBoolType(res.type)) {
      this.emit(
        "VRD-E104",
        "type",
        `Predicate '${decl.name}' must evaluate to Bool, got ${formatType(res.type)}`,
        decl.body.span,
        "Return a boolean expression from the pred body.",
      );
    }
  }

  private checkPolicy(decl: PolicyDecl): void {
    const model = this.models.get(decl.modelName);
    if (model === undefined) {
      this.emit(
        "VRD-E102",
        "type",
        `Policy '${decl.modelName}.${decl.action}' references undefined model '${decl.modelName}'`,
        decl.span,
        `Declare 'model ${decl.modelName} { ... }' first.`,
      );
      return;
    }

    if (model.policies.has(decl.action)) {
      this.emit(
        "VRD-E101",
        "type",
        `Duplicate policy '${decl.modelName}.${decl.action}'`,
        decl.span,
        `Rename or remove the duplicate policy for '${decl.modelName}.${decl.action}'.`,
      );
      return;
    }

    model.policies.set(decl.action, decl);

    const scope: Scope = {
      bindings: new Map(),
      narrowedStates: new Map(),
      approvalWitnessed: false,
      inTransaction: false,
      preTxReadModels: new Set(),
      txReadModels: new Set(),
      preTxReadVars: new Map(),
      txStaleGuardedModels: new Set(),
    };

    for (const param of decl.params) {
      let type: ValueType;
      if (param.type !== undefined) {
        type = this.resolveTypeExpr(param.type);
      } else if (param.name === "actor") {
        type = AUTH_USER_TYPE;
      } else if (param.name === "row") {
        type = { kind: "model", name: decl.modelName };
      } else {
        const matchedModel = this.findModelCaseInsensitive(param.name);
        type =
          matchedModel !== undefined
            ? { kind: "model", name: matchedModel.name }
            : PRIMITIVE_UNKNOWN;
      }
      scope.bindings.set(param.name, { type, taints: EMPTY_TAINTS });
    }

    const res = this.checkExpr(decl.body, scope, undefined);
    if (!isUnknown(res.type) && !isBoolType(res.type)) {
      this.emit(
        "VRD-E104",
        "type",
        `Policy '${decl.modelName}.${decl.action}' must evaluate to Bool, got ${formatType(res.type)}`,
        decl.body.span,
        "Return a boolean predicate from the policy body.",
      );
    }
  }

  private findModelCaseInsensitive(name: string): ModelInfo | undefined {
    const exact = this.models.get(name);
    if (exact !== undefined) {
      return exact;
    }
    const lower = name.toLowerCase();
    for (const modelInfo of this.models.values()) {
      if (modelInfo.name.toLowerCase() === lower) {
        return modelInfo;
      }
    }
    return undefined;
  }

  private validateExternType(
    type: ValueType,
    span: Span,
    role: "parameter" | "return",
  ): void {
    if (type === AUTH_USER_TYPE) {
      this.emit(
        "VRD-E105",
        "type",
        `AuthUser cannot be used in extern fn ${role} type`,
        span,
        "Project explicit scalar fields instead of passing or returning AuthUser.",
      );
      return;
    }
    switch (type.kind) {
      case "model":
        this.emit(
          "VRD-E201",
          "type",
          `Model types cannot cross extern fn boundaries; project explicit fields instead`,
          span,
          `Replace model '${type.name}' with an explicit object projection of the fields needed.`,
        );
        return;
      case "primitive":
        if (type.name === "Null" || type.name === "Unknown") {
          this.emit(
            "VRD-E104",
            "type",
            `Type '${type.name}' cannot be used in extern fn ${role} type`,
            span,
            "Use concrete types (Id, Int, String, Bool, State<...>, List<...>, Option<...>, or an object type).",
          );
        }
        return;
      case "state":
        return;
      case "list":
        this.validateExternType(type.element, span, role);
        return;
      case "option":
        this.validateExternType(type.inner, span, role);
        return;
      case "object":
        for (const fieldType of Object.values(type.fields)) {
          this.validateExternType(fieldType, span, role);
        }
        return;
      default: {
        const _exhaustive: never = type;
        void _exhaustive;
      }
    }
  }

  private registerExternFn(
    decl: ExternFnDecl,
    endpointNames: ReadonlySet<string>,
  ): void {
    if (PROTOTYPE_KEYS.has(decl.name)) {
      this.emit(
        "VRD-E101",
        "type",
        `Forbidden extern function name '${decl.name}'`,
        decl.span,
        "Rename the extern function to avoid prototype pollution.",
      );
      return;
    }
    if (
      BUILTIN_GLOBALS.has(decl.name) ||
      this.models.has(decl.name) ||
      this.preds.has(decl.name) ||
      endpointNames.has(decl.name)
    ) {
      this.emit(
        "VRD-E101",
        "type",
        `Extern function '${decl.name}' collides with an existing declaration or built-in`,
        decl.span,
        `Rename extern function '${decl.name}' to a unique identifier.`,
      );
      return;
    }
    if (this.externFns.has(decl.name)) {
      this.emit(
        "VRD-E101",
        "type",
        `Duplicate extern function '${decl.name}'`,
        decl.span,
        `Rename or remove the duplicate extern function '${decl.name}'.`,
      );
      return;
    }

    let isReadonly = false;
    let isPiiSink = false;
    for (const ann of decl.annotations) {
      if (ann.name === "readonly") {
        if (ann.args.length > 0) {
          this.emit(
            "VRD-E105",
            "type",
            `@readonly on extern function '${decl.name}' takes no arguments`,
            ann.span,
            "Use '@readonly' with no arguments.",
          );
        } else {
          isReadonly = true;
        }
      } else if (ann.name === "pii_sink") {
        if (ann.args.length > 0) {
          this.emit(
            "VRD-E105",
            "type",
            `@pii_sink on extern function '${decl.name}' takes no arguments`,
            ann.span,
            "Use '@pii_sink' with no arguments.",
          );
        } else {
          isPiiSink = true;
        }
      } else {
        this.emit(
          "VRD-E105",
          "type",
          `Unsupported annotation '@${ann.name}' on extern function '${decl.name}'`,
          ann.span,
          "Extern functions support only '@readonly' and '@pii_sink'.",
        );
      }
    }

    const params: ExternParamInfo[] = [];
    const paramTypes = new Map<string, ValueType>();
    const seenParams = new Set<string>();

    for (const param of decl.params) {
      if (PROTOTYPE_KEYS.has(param.name)) {
        this.emit(
          "VRD-E101",
          "type",
          `Forbidden parameter name '${param.name}' on extern function '${decl.name}'`,
          param.span,
          "Rename the parameter to avoid prototype pollution.",
        );
        continue;
      }
      if (seenParams.has(param.name)) {
        this.emit(
          "VRD-E101",
          "type",
          `Duplicate parameter '${param.name}' on extern function '${decl.name}'`,
          param.span,
          `Rename or remove the duplicate parameter '${param.name}'.`,
        );
        continue;
      }
      seenParams.add(param.name);

      let allowPii = false;
      let allowUntrusted = false;
      for (const ann of param.annotations ?? []) {
        if (ann.name === "secret" || ann.name === "allow_secret") {
          this.emit(
            "VRD-E301",
            "pii",
            "Secrets cannot be passed to extern functions",
            ann.span,
            `Remove '@${ann.name}' from parameter '${param.name}'.`,
          );
        } else if (ann.name === "allow_pii") {
          if (ann.args.length > 0) {
            this.emit(
              "VRD-E105",
              "type",
              `@allow_pii on parameter '${param.name}' takes no arguments`,
              ann.span,
              "Use '@allow_pii' with no arguments.",
            );
          } else {
            allowPii = true;
          }
        } else if (ann.name === "allow_untrusted") {
          if (ann.args.length > 0) {
            this.emit(
              "VRD-E105",
              "type",
              `@allow_untrusted on parameter '${param.name}' takes no arguments`,
              ann.span,
              "Use '@allow_untrusted' with no arguments.",
            );
          } else {
            allowUntrusted = true;
          }
        } else {
          this.emit(
            "VRD-E105",
            "type",
            `Unsupported annotation '@${ann.name}' on extern function parameter '${param.name}'`,
            ann.span,
            "Extern function parameters support only '@allow_pii' and '@allow_untrusted'.",
          );
        }
      }

      let resolvedType: ValueType = PRIMITIVE_UNKNOWN;
      if (param.type === undefined) {
        this.emit(
          "VRD-E104",
          "type",
          `Extern function parameter '${param.name}' on '${decl.name}' must have an explicit type annotation`,
          param.span,
          `Add an explicit type annotation, e.g. '${param.name}: String'.`,
        );
      } else {
        resolvedType = this.resolveTypeExpr(param.type);
        this.validateExternType(resolvedType, param.type.span, "parameter");
      }

      paramTypes.set(param.name, resolvedType);
      params.push({
        name: param.name,
        decl: param,
        type: resolvedType,
        allowPii,
        allowUntrusted,
      });
    }

    if (isPiiSink && !params.some((p) => p.allowPii)) {
      this.emit(
        "VRD-E105",
        "type",
        `@pii_sink on extern function '${decl.name}' requires at least one '@allow_pii' parameter`,
        decl.span,
        "Annotate the parameter receiving PII with '@allow_pii', or remove '@pii_sink'.",
      );
    }

    let returnType: ValueType | undefined;
    if (decl.returnType !== undefined) {
      returnType = this.resolveTypeExpr(decl.returnType);
      this.validateExternType(returnType, decl.returnType.span, "return");
    }

    this.externFns.set(decl.name, {
      name: decl.name,
      decl,
      annotations: collectAnnotations(decl.annotations),
      params,
      paramTypes,
      returnType,
      isReadonly,
      isPiiSink,
    });
  }

  private checkExternFnRequires(info: ExternFnInfo): void {
    const scope: Scope = {
      bindings: new Map(),
      narrowedStates: new Map(),
      approvalWitnessed: false,
      inTransaction: false,
      inExternRequires: true,
      preTxReadModels: new Set(),
      txReadModels: new Set(),
      preTxReadVars: new Map(),
      txStaleGuardedModels: new Set(),
    };
    for (const p of info.params) {
      scope.bindings.set(p.name, { type: p.type, taints: EMPTY_TAINTS });
    }
    for (const req of info.decl.requires) {
      const res = this.checkExpr(req, scope, undefined);
      if (!isUnknown(res.type) && !isBoolType(res.type)) {
        this.emit(
          "VRD-E104",
          "type",
          `'requires' clause on extern function '${info.name}' must be Bool, got ${formatType(res.type)}`,
          req.span,
          "Change the 'requires' clause to evaluate to a boolean condition.",
        );
      }
    }
  }

  private attachExternReturnTaints(
    type: ValueType,
  ): { type: ValueType; taints: ReadonlySet<TaintKind> } {
    switch (type.kind) {
      case "primitive":
        if (
          type.name === "String" ||
          type.name === "Id" ||
          type.name === "Unknown"
        ) {
          return { type, taints: new Set<TaintKind>(["untrusted"]) };
        }
        return { type, taints: EMPTY_TAINTS };
      case "state":
      case "model":
        return { type, taints: EMPTY_TAINTS };
      case "list": {
        const elem = this.attachExternReturnTaints(type.element);
        return {
          type: { kind: "list", element: elem.type },
          taints: elem.taints,
        };
      }
      case "option": {
        const inner = this.attachExternReturnTaints(type.inner);
        return {
          type: { kind: "option", inner: inner.type },
          taints: inner.taints,
        };
      }
      case "object": {
        const fields: Record<string, ValueType> = {};
        const fieldTaints: Record<string, ReadonlySet<TaintKind>> = {};
        for (const [k, v] of Object.entries(type.fields)) {
          const attached = this.attachExternReturnTaints(v);
          fields[k] = attached.type;
          if (attached.taints.size > 0) {
            fieldTaints[k] = attached.taints;
          }
        }
        const outType: ValueType =
          Object.keys(fieldTaints).length > 0
            ? { kind: "object", fields, fieldTaints }
            : { kind: "object", fields };
        return { type: outType, taints: EMPTY_TAINTS };
      }
      default: {
        const _exhaustive: never = type;
        return _exhaustive;
      }
    }
  }

  private mergeListObjectTypes(
    base: Extract<ValueType, { kind: "object" }>,
    next: Extract<ValueType, { kind: "object" }>,
  ): Extract<ValueType, { kind: "object" }> {
    const fields: Record<string, ValueType> = { ...base.fields };
    const fieldTaints: Record<string, ReadonlySet<TaintKind>> = {};
    if (base.fieldTaints !== undefined) {
      for (const [k, v] of Object.entries(base.fieldTaints)) {
        fieldTaints[k] = new Set(v);
      }
    }
    if (next.fieldTaints !== undefined) {
      for (const [k, v] of Object.entries(next.fieldTaints)) {
        const existing = fieldTaints[k];
        fieldTaints[k] =
          existing !== undefined ? unionTaints(existing, v) : new Set(v);
      }
    }
    for (const [k, nextField] of Object.entries(next.fields)) {
      const baseField = fields[k];
      if (baseField === undefined) {
        fields[k] = nextField;
        continue;
      }
      if (baseField.kind === "object" && nextField.kind === "object") {
        fields[k] = this.mergeListObjectTypes(baseField, nextField);
      } else if (
        baseField.kind === "list" &&
        nextField.kind === "list" &&
        baseField.element.kind === "object" &&
        nextField.element.kind === "object"
      ) {
        fields[k] = {
          kind: "list",
          element: this.mergeListObjectTypes(
            baseField.element,
            nextField.element,
          ),
        };
      } else if (
        baseField.kind === "option" &&
        nextField.kind === "option" &&
        baseField.inner.kind === "object" &&
        nextField.inner.kind === "object"
      ) {
        fields[k] = {
          kind: "option",
          inner: this.mergeListObjectTypes(baseField.inner, nextField.inner),
        };
      } else {
        const sameModel =
          baseField.kind === "model" &&
          nextField.kind === "model" &&
          baseField.name === nextField.name;
        if (!sameModel) {
          const deep = this.collectDeepTaints(nextField, EMPTY_TAINTS);
          if (deep.size > 0) {
            const existing = fieldTaints[k];
            fieldTaints[k] =
              existing !== undefined ? unionTaints(existing, deep) : deep;
          }
        }
      }
    }
    return Object.keys(fieldTaints).length > 0
      ? { kind: "object", fields, fieldTaints }
      : { kind: "object", fields };
  }

  private mergeFieldTaints(declared: ValueType, actual: ValueType): ValueType {
    if (declared.kind === "object" && actual.kind === "object") {
      const fields: Record<string, ValueType> = {};
      for (const [k, dField] of Object.entries(declared.fields)) {
        const aField = actual.fields[k];
        fields[k] =
          aField !== undefined ? this.mergeFieldTaints(dField, aField) : dField;
      }
      return actual.fieldTaints !== undefined
        ? { kind: "object", fields, fieldTaints: actual.fieldTaints }
        : { kind: "object", fields };
    }
    if (declared.kind === "option" && actual.kind === "option") {
      return {
        kind: "option",
        inner: this.mergeFieldTaints(declared.inner, actual.inner),
      };
    }
    if (declared.kind === "list" && actual.kind === "list") {
      return {
        kind: "list",
        element: this.mergeFieldTaints(declared.element, actual.element),
      };
    }
    return declared;
  }

  private checkEndpoint(decl: EndpointDecl): void {
    if (this.endpoints.has(decl.name)) {
      this.emit(
        "VRD-E101",
        "type",
        `Duplicate endpoint '${decl.name}'`,
        decl.span,
        `Rename or remove the duplicate endpoint '${decl.name}'.`,
      );
      return;
    }

    if (decl.name === "health") {
      this.emit(
        "VRD-E101",
        "type",
        `Endpoint name 'health' is reserved for the built-in health check route`,
        decl.span,
        "Rename the endpoint to something other than 'health'.",
      );
      return;
    }

    const annotations = collectAnnotations(decl.annotations);
    if (annotations.has("human_only") && annotations.has("agent_allowed")) {
      this.emit(
        "VRD-E603",
        "agentic_security",
        `Endpoint '${decl.name}' cannot declare both @human_only and @agent_allowed`,
        decl.span,
        "Remove either @human_only or @agent_allowed.",
      );
    }

    const effects = this.parseEffects(decl.effects);
    const allowedEgressOrigins = extractEgressOrigins(
      annotations.get("egress_allow"),
    );

    const declaredMutating =
      effects.dbWrite.size > 0 ||
      effects.dbDelete.size > 0 ||
      effects.hasPrivilegedExtern ||
      [...effects.httpMethods].some((m) => MUTATING_HTTP_METHODS.has(m));

    const paramTypes = new Map<string, ValueType>();
    const state: EndpointCheckState = {
      decl,
      annotations,
      effects,
      allowedEgressOrigins,
      hasEgressAllow: annotations.has("egress_allow"),
      hasRequireApproval: annotations.has("require_approval"),
      usesCryptoApproval: false,
      anyApprovalGuardSeen: false,
      emittedApprovalError: false,
      isMutating: declaredMutating,
      returnType:
        decl.returnType !== undefined
          ? this.resolveTypeExpr(decl.returnType)
          : undefined,
      bodyTopBindings: new Map(),
      paramTypes,
    };

    const rootScope: Scope = {
      bindings: new Map(),
      narrowedStates: new Map(),
      approvalWitnessed: false,
      inTransaction: false,
      preTxReadModels: new Set(),
      txReadModels: new Set(),
      preTxReadVars: new Map(),
      txStaleGuardedModels: new Set(),
    };

    const seenParams = new Set<string>();
    for (const param of decl.params) {
      if (param.name === "__proto__") {
        this.emit(
          "VRD-E101",
          "type",
          `Forbidden parameter name '__proto__' on endpoint '${decl.name}'`,
          param.span,
          "Rename the parameter to avoid prototype pollution.",
        );
        continue;
      }
      if (seenParams.has(param.name)) {
        this.emit(
          "VRD-E101",
          "type",
          `Duplicate parameter '${param.name}' on endpoint '${decl.name}'`,
          param.span,
          `Rename or remove the duplicate parameter '${param.name}'.`,
        );
        continue;
      }
      if (this.externFns.has(param.name)) {
        this.emit(
          "VRD-E101",
          "type",
          `Parameter '${param.name}' on endpoint '${decl.name}' cannot shadow extern function '${param.name}'`,
          param.span,
          `Rename parameter '${param.name}'.`,
        );
        continue;
      }
      seenParams.add(param.name);
      const resolved =
        param.type !== undefined
          ? this.resolveTypeExpr(param.type)
          : PRIMITIVE_UNKNOWN;
      paramTypes.set(param.name, resolved);
      rootScope.bindings.set(param.name, {
        type: resolved,
        taints: EMPTY_TAINTS,
      });
    }

    const requiresScope = cloneScope(rootScope);
    requiresScope.inRequires = true;
    for (const req of decl.requires) {
      const res = this.checkExpr(req, requiresScope, state);
      if (!isUnknown(res.type) && !isBoolType(res.type)) {
        this.emit(
          "VRD-E104",
          "type",
          `'requires' clause on endpoint '${decl.name}' must be Bool, got ${formatType(res.type)}`,
          req.span,
          "Change the 'requires' clause to evaluate to a boolean condition.",
        );
      }
    }

    this.checkStatements(decl.body, rootScope, state, true);

    const ensuresScope = cloneScope(rootScope);
    ensuresScope.inEnsures = true;
    for (const [name, binding] of state.bodyTopBindings) {
      ensuresScope.bindings.set(name, binding);
    }
    for (const ens of decl.ensures) {
      const res = this.checkExpr(ens, ensuresScope, state);
      if (!isUnknown(res.type) && !isBoolType(res.type)) {
        this.emit(
          "VRD-E104",
          "type",
          `'ensures' clause on endpoint '${decl.name}' must be Bool, got ${formatType(res.type)}`,
          ens.span,
          "Change the 'ensures' clause to evaluate to a boolean condition.",
        );
      }
    }

    this.checkRateLimit(state);
    this.checkAgentAllowed(state);

    if (
      state.hasRequireApproval &&
      !state.anyApprovalGuardSeen &&
      !state.emittedApprovalError
    ) {
      state.emittedApprovalError = true;
      this.emit(
        "VRD-E605",
        "agentic_security",
        `Endpoint '${decl.name}' is marked @require_approval but contains no approval guard`,
        decl.span,
        "Add 'guard approval.verify({ ... }) else deny(403)' before performing privileged operations.",
      );
    }

    this.endpoints.set(decl.name, {
      decl,
      annotations,
      paramTypes,
      isMutating: state.isMutating,
      allowedEgressOrigins,
      usesCryptoApproval: state.usesCryptoApproval,
    });
  }

  private parseEffects(effectDecls: EffectDecl[]): DeclaredEffects {
    const effects: DeclaredEffects = {
      dbRead: new Set(),
      dbWrite: new Set(),
      dbDelete: new Set(),
      hasLogWrite: false,
      httpMethods: new Set(),
      hasHttpAny: false,
      hasPrivilegedExtern: false,
      externNames: new Set(),
    };

    for (const eff of effectDecls) {
      const root = eff.path[0];
      const second = eff.path[1];
      if (root === "db" && (second === "read" || second === "write" || second === "delete")) {
        for (const arg of eff.args) {
          if (arg.kind !== "IdentExpr") {
            this.emit(
              "VRD-E105",
              "type",
              `Expected model name in effect 'db.${second}(...)'`,
              arg.span,
              `Pass a declared model name, e.g. 'db.${second}(Model)'.`,
            );
            continue;
          }
          if (!this.models.has(arg.name)) {
            this.emit(
              "VRD-E105",
              "type",
              `Unknown model '${arg.name}' in effect 'db.${second}(${arg.name})'`,
              arg.span,
              `Declare 'model ${arg.name} { ... }' or fix the model name in effects.`,
            );
            continue;
          }
          if (second === "read") {
            effects.dbRead.add(arg.name);
          } else if (second === "write") {
            effects.dbWrite.add(arg.name);
          } else {
            effects.dbDelete.add(arg.name);
          }
        }
      } else if (root === "log" && (second === undefined || second === "write")) {
        effects.hasLogWrite = true;
      } else if (root === "http") {
        if (second === undefined) {
          effects.hasHttpAny = true;
        } else {
          effects.httpMethods.add(second.toLowerCase());
        }
      } else if (root === "extern") {
        if (
          eff.path.length !== 2 ||
          second === undefined ||
          eff.args.length > 0
        ) {
          this.emit(
            "VRD-E105",
            "type",
            `Invalid extern effect '${eff.path.join(".")}'`,
            eff.span,
            "Declare extern effects as 'extern.<name>' with no arguments.",
          );
          continue;
        }
        const externFn = this.externFns.get(second);
        if (externFn === undefined) {
          this.emit(
            "VRD-E105",
            "type",
            `Unknown extern function '${second}' in effect 'extern.${second}'`,
            eff.span,
            `Declare 'extern fn ${second}(...)' or fix the name in effects.`,
          );
          continue;
        }
        effects.externNames.add(second);
        if (!externFn.isReadonly) {
          effects.hasPrivilegedExtern = true;
        }
      }
    }

    return effects;
  }

  private checkRateLimit(state: EndpointCheckState): void {
    const mustRateLimit =
      state.isMutating || state.annotations.has("agent_allowed");
    const ann = state.annotations.get("rate_limit");
    if (ann === undefined) {
      if (mustRateLimit) {
        this.emit(
          "VRD-E602",
          "agentic_security",
          `Endpoint '${state.decl.name}' must declare @rate_limit(max: N, per: "...")`,
          state.decl.span,
          'Add @rate_limit(max: 60, per: "1m") above the endpoint declaration.',
        );
      }
      return;
    }

    const maxArg = ann.args.find((a) => a.name === "max");
    const perArg = ann.args.find((a) => a.name === "per");
    const validMax =
      maxArg !== undefined &&
      maxArg.value.kind === "IntLit" &&
      maxArg.value.value > 0;
    const nonEmptyPer =
      perArg !== undefined &&
      perArg.value.kind === "StringLit" &&
      perArg.value.value.trim().length > 0;

    if (!validMax || !nonEmptyPer) {
      this.emit(
        "VRD-E602",
        "agentic_security",
        `Invalid @rate_limit on endpoint '${state.decl.name}'; expected positive integer 'max' and non-empty string 'per'`,
        ann.span,
        'Use @rate_limit(max: 60, per: "1m").',
      );
      return;
    }

    if (
      perArg.value.kind === "StringLit" &&
      !isValidDurationString(perArg.value.value)
    ) {
      this.emit(
        "VRD-E104",
        "type",
        `Invalid duration '${perArg.value.value}' in @rate_limit on endpoint '${state.decl.name}'`,
        perArg.span,
        'Use a valid duration string such as "10s", "1m", "1h", or "24h".',
      );
    }
  }

  private checkAgentAllowed(state: EndpointCheckState): void {
    const ann = state.annotations.get("agent_allowed");
    if (ann === undefined) {
      return;
    }

    const allowedArgNames = new Set(["scopes", "maxAmount", "maxTotal", "per"]);
    for (const arg of ann.args) {
      if (arg.name === undefined || !allowedArgNames.has(arg.name)) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Unknown argument '${arg.name ?? "<positional>"}' in @agent_allowed on endpoint '${state.decl.name}'`,
          arg.span,
          "Use only named arguments: scopes, maxAmount, maxTotal, per.",
        );
      }
    }

    const scopesArg = ann.args.find((a) => a.name === "scopes");
    if (scopesArg !== undefined) {
      const validScopes =
        scopesArg.value.kind === "ListExpr" &&
        scopesArg.value.elements.every(
          (el) => el.kind === "StringLit" && el.value.trim().length > 0,
        );
      if (!validScopes) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Invalid 'scopes' in @agent_allowed on endpoint '${state.decl.name}'; expected a list of non-empty strings`,
          scopesArg.span,
          'Use scopes: ["items:read", "items:write"].',
        );
      }
    }

    const maxAmountArg = ann.args.find((a) => a.name === "maxAmount");
    const maxTotalArg = ann.args.find((a) => a.name === "maxTotal");
    const perArg = ann.args.find((a) => a.name === "per");

    if (maxAmountArg !== undefined) {
      const validMaxAmount =
        maxAmountArg.value.kind === "IntLit" && maxAmountArg.value.value > 0;
      if (!validMaxAmount) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Invalid 'maxAmount' in @agent_allowed on endpoint '${state.decl.name}'; expected a positive integer`,
          maxAmountArg.span,
          "Set maxAmount to a positive integer, e.g. maxAmount: 500.",
        );
      }
      const amountType = state.paramTypes.get("amount");
      if (
        amountType === undefined ||
        (!isUnknown(amountType) && !isIntType(amountType))
      ) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Endpoint '${state.decl.name}' with @agent_allowed(maxAmount) must declare parameter 'amount: Int'`,
          ann.span,
          "Add parameter 'amount: Int' to the endpoint signature.",
        );
      }
    }

    if (maxTotalArg !== undefined || perArg !== undefined) {
      const validMaxTotal =
        maxTotalArg !== undefined &&
        maxTotalArg.value.kind === "IntLit" &&
        maxTotalArg.value.value > 0;
      const validPer =
        perArg !== undefined &&
        perArg.value.kind === "StringLit" &&
        isValidDurationString(perArg.value.value);

      if (!validMaxTotal || !validPer) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Invalid rolling budget on @agent_allowed for endpoint '${state.decl.name}'; expected positive integer 'maxTotal' and positive duration string 'per'`,
          ann.span,
          'Use @agent_allowed(maxTotal: 2000, per: "24h").',
        );
      }

      const amountType = state.paramTypes.get("amount");
      if (
        amountType === undefined ||
        (!isUnknown(amountType) && !isIntType(amountType))
      ) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Endpoint '${state.decl.name}' with @agent_allowed(maxTotal, per) must declare parameter 'amount: Int'`,
          ann.span,
          "Add parameter 'amount: Int' to the endpoint signature.",
        );
      }

      if (
        validMaxTotal &&
        maxAmountArg !== undefined &&
        maxAmountArg.value.kind === "IntLit" &&
        maxTotalArg.value.kind === "IntLit" &&
        maxAmountArg.value.value > maxTotalArg.value.value
      ) {
        this.emit(
          "VRD-E606",
          "agentic_security",
          `Invalid @agent_allowed on endpoint '${state.decl.name}': maxAmount (${maxAmountArg.value.value}) cannot exceed maxTotal (${maxTotalArg.value.value})`,
          ann.span,
          "Set maxAmount <= maxTotal.",
        );
      }
    }

    if (
      ann.args.length === 0 &&
      state.isMutating &&
      !state.annotations.has("idempotent") &&
      !state.annotations.has("require_approval")
    ) {
      this.emit(
        "VRD-E606",
        "agentic_security",
        `Unconstrained @agent_allowed on mutating endpoint '${state.decl.name}'`,
        ann.span,
        "Constrain @agent_allowed with 'scopes' or 'maxAmount', or add @idempotent / @require_approval.",
      );
    }
  }

  private checkStatements(
    stmts: Statement[],
    scope: Scope,
    endpoint: EndpointCheckState,
    isTopLevel: boolean,
  ): void {
    for (const stmt of stmts) {
      this.checkStatement(stmt, scope, endpoint, isTopLevel);
    }
  }

  private checkStatement(
    stmt: Statement,
    scope: Scope,
    endpoint: EndpointCheckState,
    isTopLevel: boolean,
  ): void {
    switch (stmt.kind) {
      case "LetStmt": {
        if (this.externFns.has(stmt.name)) {
          this.emit(
            "VRD-E101",
            "type",
            `Local variable '${stmt.name}' cannot shadow extern function '${stmt.name}'`,
            stmt.span,
            `Rename variable '${stmt.name}'.`,
          );
        }
        const val = this.checkExpr(stmt.value, scope, endpoint);
        let bindingType = val.type;
        if (stmt.type !== undefined) {
          const declared = this.resolveTypeExpr(stmt.type);
          if (!typesEqualOrCompatible(val.type, declared)) {
            this.emit(
              "VRD-E104",
              "type",
              `Type mismatch in 'let ${stmt.name}': expected ${formatType(declared)}, got ${formatType(val.type)}`,
              stmt.value.span,
              `Ensure the initializer evaluates to ${formatType(declared)}.`,
            );
          }
          if (!isUnknown(declared)) {
            bindingType = this.mergeFieldTaints(declared, val.type);
          }
        }
        for (const k of scope.narrowedStates.keys()) {
          if (k === stmt.name || k.startsWith(`${stmt.name}.`)) {
            scope.narrowedStates.delete(k);
          }
        }
        const directModel = extractDbReadModel(stmt.value);
        if (scope.inTransaction && directModel !== undefined) {
          scope.preTxReadVars.delete(stmt.name);
        } else {
          const deps = collectPreTxModelDeps(stmt.value, scope.preTxReadVars);
          if (!scope.inTransaction && directModel !== undefined) {
            deps.add(directModel);
          }
          if (deps.size > 0) {
            scope.preTxReadVars.set(stmt.name, deps);
          } else {
            scope.preTxReadVars.delete(stmt.name);
          }
        }
        const binding: Binding = {
          type: bindingType,
          taints: val.taints,
          ...(val.cryptoApproval === true && isBoolType(bindingType)
            ? { cryptoApproval: true }
            : {}),
          ...(val.fromExtern === true ? { fromExtern: true } : {}),
        };
        scope.bindings.set(stmt.name, binding);
        if (isTopLevel) {
          endpoint.bodyTopBindings.set(stmt.name, binding);
        }
        break;
      }
      case "GuardStmt": {
        const cond = this.checkExpr(stmt.condition, scope, endpoint);
        if (scope.inTransaction) {
          for (const m of collectPreTxModelDeps(
            stmt.condition,
            scope.preTxReadVars,
          )) {
            scope.txStaleGuardedModels.add(m);
          }
        }
        if (!isUnknown(cond.type) && !isBoolType(cond.type)) {
          this.emit(
            "VRD-E104",
            "type",
            `'guard' condition must be Bool, got ${formatType(cond.type)}`,
            stmt.condition.span,
            "Change the 'guard' condition to a boolean expression.",
          );
        }
        if (
          cond.taints.has("untrusted") &&
          containsApprovalIdent(stmt.condition)
        ) {
          this.emit(
            "VRD-E601",
            "agentic_security",
            "Untrusted input flows into approval guard condition without sanitize(...)",
            stmt.condition.span,
            "Pass untrusted input through sanitize(...) or rely on a trusted approval witness.",
          );
        }
        if (Array.isArray(stmt.otherwise)) {
          const elseScope = cloneScope(scope);
          this.checkStatements(stmt.otherwise, elseScope, endpoint, false);
        } else {
          this.checkExpr(stmt.otherwise, scope, endpoint);
        }
        if (!guardOtherwiseTerminates(stmt.otherwise)) {
          this.emit(
            "VRD-E104",
            "type",
            "Guard 'else' branch must terminate with 'deny(...)' or 'return'",
            Array.isArray(stmt.otherwise) ? stmt.span : stmt.otherwise.span,
            "Terminate the guard else branch with 'deny(403)' or 'return ...'.",
          );
        } else {
          this.applyPositiveNarrowing(stmt.condition, scope);
          if (isTopLevel) {
            for (const varName of extractNonNullVars(stmt.condition, false)) {
              const narrowed = scope.bindings.get(varName);
              if (narrowed !== undefined) {
                endpoint.bodyTopBindings.set(varName, narrowed);
              }
            }
          }
          if (exprGrantsApproval(stmt.condition, scope, this.externFns)) {
            scope.approvalWitnessed = true;
            endpoint.anyApprovalGuardSeen = true;
            if (
              endpoint.hasRequireApproval &&
              !exprUsesCryptoApproval(stmt.condition, scope)
            ) {
              this.emitWarning(
                "VRD-W605",
                "agentic_security",
                "@require_approval guard uses an unsigned boolean instead of 'approval.verify({ ... })'; a caller or agent can forge this flag.",
                stmt.condition.span,
                "Replace the boolean flag with 'guard approval.verify({ ... }) else deny(403)' bound to the sensitive arguments and verify a signed x-verdict-approval token.",
              );
            }
          }
        }
        break;
      }
      case "IfStmt":
        this.checkIfStmt(stmt, scope, endpoint);
        break;
      case "TransitionStmt":
        this.checkTransitionStmt(stmt, scope);
        break;
      case "TransactionStmt": {
        const txScope = cloneScope(scope);
        txScope.inTransaction = true;
        txScope.txReadModels = new Set();
        txScope.txStaleGuardedModels = new Set();
        this.checkStatements(stmt.body, txScope, endpoint, isTopLevel);
        break;
      }
      case "ReturnStmt": {
        if (stmt.value === undefined) {
          break;
        }
        const res = this.checkExpr(stmt.value, scope, endpoint);
        const effectiveTaints = this.collectDeepTaints(res.type, res.taints);
        if (effectiveTaints.has("secret")) {
          this.emit(
            "VRD-E301",
            "pii",
            "Secret value cannot be returned in endpoint response",
            stmt.value.span,
            "Remove the @secret field from the returned value.",
          );
        }
        if (effectiveTaints.has("pii")) {
          this.emit(
            "VRD-E302",
            "pii",
            "PII value cannot be returned without redact(...) or anonymize(...)",
            stmt.value.span,
            "Wrap the @pii value in redact(...) or anonymize(...), or omit it from the response.",
          );
        }
        if (endpoint.returnType !== undefined) {
          const emittedOptionError = this.checkReturnOptionMismatch(
            res.type,
            endpoint.returnType,
            stmt.value,
          );
          if (
            !emittedOptionError &&
            !typesEqualOrCompatible(res.type, endpoint.returnType)
          ) {
            this.emit(
              "VRD-E104",
              "type",
              `Return type mismatch: expected ${formatType(endpoint.returnType)}, got ${formatType(res.type)}`,
              stmt.value.span,
              `Return a value matching ${formatType(endpoint.returnType)}.`,
            );
          }
        }
        break;
      }
      case "ExprStmt":
        this.checkExpr(stmt.expr, scope, endpoint, true);
        break;
      default: {
        const _exhaustive: never = stmt;
        void _exhaustive;
      }
    }
  }

  private checkIfStmt(
    stmt: IfStmt,
    scope: Scope,
    endpoint: EndpointCheckState,
  ): void {
    const cond = this.checkExpr(stmt.condition, scope, endpoint);
    if (scope.inTransaction) {
      for (const m of collectPreTxModelDeps(
        stmt.condition,
        scope.preTxReadVars,
      )) {
        scope.txStaleGuardedModels.add(m);
      }
    }
    if (!isUnknown(cond.type) && !isBoolType(cond.type)) {
      this.emit(
        "VRD-E104",
        "type",
        `'if' condition must be Bool, got ${formatType(cond.type)}`,
        stmt.condition.span,
        "Change the 'if' condition to a boolean expression.",
      );
    }

    const grantsPos = exprGrantsApproval(stmt.condition, scope, this.externFns);
    const grantsNeg = exprDeniesApproval(stmt.condition, scope, this.externFns);
    const cryptoPos = exprUsesCryptoApproval(stmt.condition, scope);
    const cryptoNeg = exprDeniesCryptoApproval(stmt.condition, scope);

    if (
      cond.taints.has("untrusted") &&
      (grantsPos || grantsNeg || containsApprovalIdent(stmt.condition))
    ) {
      this.emit(
        "VRD-E601",
        "agentic_security",
        "Untrusted input flows into approval guard condition without sanitize(...)",
        stmt.condition.span,
        "Pass untrusted input through sanitize(...) or rely on a trusted approval witness.",
      );
    }

    let warnedUnsignedApproval = false;
    const maybeWarnUnsigned = (isCrypto: boolean): void => {
      if (
        !warnedUnsignedApproval &&
        endpoint.hasRequireApproval &&
        !isCrypto
      ) {
        warnedUnsignedApproval = true;
        this.emitWarning(
          "VRD-W605",
          "agentic_security",
          "@require_approval guard uses an unsigned boolean instead of 'approval.verify({ ... })'; a caller or agent can forge this flag.",
          stmt.condition.span,
          "Replace the boolean flag with 'guard approval.verify({ ... }) else deny(403)' bound to the sensitive arguments and verify a signed x-verdict-approval token.",
        );
      }
    };

    const thenScope = cloneScope(scope);
    this.applyPositiveNarrowing(stmt.condition, thenScope);
    if (grantsPos) {
      thenScope.approvalWitnessed = true;
      endpoint.anyApprovalGuardSeen = true;
      maybeWarnUnsigned(cryptoPos);
    }
    this.checkStatements(stmt.thenBranch, thenScope, endpoint, false);

    if (stmt.elseBranch !== undefined) {
      const elseScope = cloneScope(scope);
      this.applyNegativeNarrowing(stmt.condition, elseScope);
      if (grantsNeg) {
        elseScope.approvalWitnessed = true;
        endpoint.anyApprovalGuardSeen = true;
        maybeWarnUnsigned(cryptoNeg);
      }
      if (Array.isArray(stmt.elseBranch)) {
        this.checkStatements(stmt.elseBranch, elseScope, endpoint, false);
        const thenTerminates = blockAlwaysTerminates(stmt.thenBranch);
        const elseTerminates = blockAlwaysTerminates(stmt.elseBranch);
        if (elseTerminates && !thenTerminates) {
          this.applyPositiveNarrowing(stmt.condition, scope);
          if (grantsPos) {
            scope.approvalWitnessed = true;
            maybeWarnUnsigned(cryptoPos);
          }
        } else if (thenTerminates && !elseTerminates) {
          this.applyNegativeNarrowing(stmt.condition, scope);
          if (grantsNeg) {
            scope.approvalWitnessed = true;
            maybeWarnUnsigned(cryptoNeg);
          }
        } else if (!thenTerminates && !elseTerminates) {
          if (thenScope.approvalWitnessed && elseScope.approvalWitnessed) {
            scope.approvalWitnessed = true;
          }
        }
      } else {
        this.checkIfStmt(stmt.elseBranch, elseScope, endpoint);
        const thenTerminates = blockAlwaysTerminates(stmt.thenBranch);
        const elseTerminates = stmtAlwaysTerminates(stmt.elseBranch);
        if (elseTerminates && !thenTerminates) {
          this.applyPositiveNarrowing(stmt.condition, scope);
          if (grantsPos) {
            scope.approvalWitnessed = true;
            maybeWarnUnsigned(cryptoPos);
          }
        } else if (thenTerminates && !elseTerminates) {
          this.applyNegativeNarrowing(stmt.condition, scope);
          if (grantsNeg || elseScope.approvalWitnessed) {
            scope.approvalWitnessed = true;
            if (grantsNeg) {
              maybeWarnUnsigned(cryptoNeg);
            }
          }
        } else if (!thenTerminates && !elseTerminates) {
          if (thenScope.approvalWitnessed && elseScope.approvalWitnessed) {
            scope.approvalWitnessed = true;
          }
        }
      }
    } else if (blockAlwaysTerminates(stmt.thenBranch)) {
      this.applyNegativeNarrowing(stmt.condition, scope);
      if (grantsNeg) {
        scope.approvalWitnessed = true;
        endpoint.anyApprovalGuardSeen = true;
        maybeWarnUnsigned(cryptoNeg);
      }
    }
  }

  private checkReturnOptionMismatch(
    actual: ValueType,
    expected: ValueType,
    expr: Expr,
  ): boolean {
    const varHint = expr.kind === "IdentExpr" ? expr.name : undefined;
    if (
      actual.kind === "option" &&
      expected.kind !== "option" &&
      !isUnknown(expected)
    ) {
      this.emit(
        "VRD-E106",
        "type",
        `Cannot return optional value of type ${formatType(actual)} where ${formatType(expected)} is expected`,
        expr.span,
        optionalFixHint(varHint),
      );
      return true;
    }
    if (actual.kind === "object" && expected.kind === "object") {
      let emitted = false;
      for (const [key, expectedField] of Object.entries(expected.fields)) {
        const actualField = actual.fields[key];
        if (
          actualField !== undefined &&
          actualField.kind === "option" &&
          expectedField.kind !== "option" &&
          !isUnknown(expectedField)
        ) {
          const propExpr =
            expr.kind === "ObjectExpr"
              ? expr.properties.find((p) => p.key === key)?.value
              : undefined;
          const propVarHint =
            propExpr?.kind === "IdentExpr" ? propExpr.name : undefined;
          this.emit(
            "VRD-E106",
            "type",
            `Cannot return optional field '${key}' of type ${formatType(actualField)} where ${formatType(expectedField)} is expected`,
            propExpr?.span ?? expr.span,
            optionalFixHint(propVarHint),
          );
          emitted = true;
        }
      }
      return emitted;
    }
    return false;
  }

  private checkTransitionStmt(stmt: TransitionStmt, scope: Scope): void {
    if (stmt.target.kind !== "MemberExpr") {
      this.emit(
        "VRD-E502",
        "state_machine",
        "Transition target must be a State<...> field of a model",
        stmt.target.span,
        "Use 'transition record.status -> NextState'.",
      );
      return;
    }

    const objRes = this.checkExpr(stmt.target.object, scope, undefined);
    if (objRes.type.kind === "option") {
      const varHint =
        stmt.target.object.kind === "IdentExpr"
          ? stmt.target.object.name
          : undefined;
      this.emit(
        "VRD-E106",
        "type",
        `Cannot transition property '${stmt.target.property}' on optional value of type ${formatType(objRes.type)}`,
        stmt.target.span,
        optionalFixHint(varHint),
      );
      return;
    }
    if (objRes.type.kind !== "model") {
      this.emit(
        "VRD-E502",
        "state_machine",
        `Transition target '${memberPathKey(stmt.target) ?? stmt.target.property}' is not a field of a model`,
        stmt.target.span,
        "Transition a 'State<...>' field on a declared model instance.",
      );
      return;
    }

    const model = this.models.get(objRes.type.name);
    const field = model?.fields.get(stmt.target.property);
    const sm = model?.stateMachines.get(stmt.target.property);
    if (model === undefined || field === undefined || field.type.kind !== "state") {
      this.emit(
        "VRD-E502",
        "state_machine",
        `Field '${objRes.type.name}.${stmt.target.property}' is not a State<...> field`,
        stmt.target.span,
        `Declare '${stmt.target.property}: State<...>' on model '${objRes.type.name}'.`,
      );
      return;
    }

    if (sm === undefined) {
      this.emit(
        "VRD-E502",
        "state_machine",
        `No 'state ${model.name}.${field.name}' machine is declared`,
        stmt.target.span,
        `Add a 'state ${model.name}.${field.name} { ... }' declaration defining legal transitions.`,
      );
      return;
    }

    if (!sm.variants.has(stmt.toState) || !sm.allTargets.has(stmt.toState)) {
      this.emit(
        "VRD-E503",
        "state_machine",
        `State '${stmt.toState}' is not a valid target state for '${model.name}.${field.name}'`,
        stmt.span,
        `Transition to a reachable state defined in 'state ${model.name}.${field.name}'.`,
      );
      return;
    }

    const allowedFrom: string[] = [];
    for (const [fromState, targets] of sm.transitions) {
      if (targets.has(stmt.toState)) {
        allowedFrom.push(fromState);
      }
    }
    allowedFrom.sort();
    this.resolvedTransitions.set(stmt, {
      modelName: model.name,
      fieldName: field.name,
      allowedFrom,
      toState: stmt.toState,
    });

    const pathKey = memberPathKey(stmt.target);
    if (pathKey !== undefined) {
      const currentStates = scope.narrowedStates.get(pathKey);
      if (currentStates !== undefined && currentStates.size > 0) {
        let allowed = true;
        for (const cur of currentStates) {
          if (sm.transitions.get(cur)?.has(stmt.toState) !== true) {
            allowed = false;
            break;
          }
        }
        if (!allowed) {
          this.emit(
            "VRD-E504",
            "state_machine",
            `Illegal transition for '${model.name}.${field.name}': [${[...currentStates].join(" | ")}] -> ${stmt.toState}`,
            stmt.span,
            `Check the current state with a guard or follow a declared transition in 'state ${model.name}.${field.name}'.`,
          );
        }
      }
      scope.narrowedStates.set(pathKey, new Set([stmt.toState]));
    }
  }

  private applyNullNarrowing(
    expr: Expr,
    negated: boolean,
    scope: Scope,
  ): void {
    const vars = extractNonNullVars(expr, negated);
    for (const varName of vars) {
      const binding = scope.bindings.get(varName);
      if (binding !== undefined && binding.type.kind === "option") {
        scope.bindings.set(varName, {
          type: binding.type.inner,
          taints: binding.taints,
          ...(binding.fromExtern === true ? { fromExtern: true } : {}),
        });
      }
    }
  }

  private applyPositiveNarrowing(expr: Expr, scope: Scope): void {
    this.applyNullNarrowing(expr, false, scope);
    const map = this.extractStateConstraints(expr, false);
    for (const [key, allowed] of map) {
      const existing = scope.narrowedStates.get(key);
      if (existing === undefined) {
        scope.narrowedStates.set(key, new Set(allowed));
      } else {
        const intersected = new Set<string>();
        for (const s of existing) {
          if (allowed.has(s)) {
            intersected.add(s);
          }
        }
        scope.narrowedStates.set(key, intersected);
      }
    }
  }

  private applyNegativeNarrowing(expr: Expr, scope: Scope): void {
    this.applyNullNarrowing(expr, true, scope);
    if (expr.kind === "BinaryExpr" && expr.op === "==") {
      const pair = this.extractMemberStringEq(expr);
      if (pair !== undefined) {
        const existing = scope.narrowedStates.get(pair.key);
        if (existing !== undefined) {
          existing.delete(pair.value);
          return;
        }
        const variants = this.lookupStateVariants(pair.member, scope);
        if (variants !== undefined) {
          const remaining = new Set<string>(variants);
          remaining.delete(pair.value);
          scope.narrowedStates.set(pair.key, remaining);
        }
      }
      return;
    }
    if (expr.kind === "BinaryExpr" && expr.op === "!=") {
      this.applyPositiveNarrowing(
        { ...expr, op: "==" },
        scope,
      );
    }
  }

  private extractStateConstraints(
    expr: Expr,
    negated: boolean,
  ): Map<string, Set<string>> {
    const out = new Map<string, Set<string>>();
    if (expr.kind === "UnaryExpr" && expr.op === "!") {
      return this.extractStateConstraints(expr.operand, !negated);
    }
    if (expr.kind === "BinaryExpr") {
      if (expr.op === "&&" && !negated) {
        const left = this.extractStateConstraints(expr.left, false);
        const right = this.extractStateConstraints(expr.right, false);
        for (const [k, v] of left) {
          out.set(k, new Set(v));
        }
        for (const [k, v] of right) {
          const prev = out.get(k);
          if (prev === undefined) {
            out.set(k, new Set(v));
          } else {
            const inter = new Set<string>();
            for (const s of prev) {
              if (v.has(s)) inter.add(s);
            }
            out.set(k, inter);
          }
        }
        return out;
      }
      if (expr.op === "||" && !negated) {
        const left = this.extractStateConstraints(expr.left, false);
        const right = this.extractStateConstraints(expr.right, false);
        if (left.size === 1 && right.size === 1) {
          const leftEntry = [...left.entries()][0];
          const rightEntry = [...right.entries()][0];
          if (
            leftEntry !== undefined &&
            rightEntry !== undefined &&
            leftEntry[0] === rightEntry[0]
          ) {
            const union = new Set<string>(leftEntry[1]);
            for (const s of rightEntry[1]) {
              union.add(s);
            }
            out.set(leftEntry[0], union);
          }
        }
        return out;
      }
      if (
        (expr.op === "==" && !negated) ||
        (expr.op === "!=" && negated)
      ) {
        const pair = this.extractMemberStringEq(expr);
        if (pair !== undefined) {
          out.set(pair.key, new Set([pair.value]));
        }
      }
    }
    return out;
  }

  private extractMemberStringEq(
    expr: BinaryExpr,
  ): { key: string; value: string; member: MemberExpr } | undefined {
    if (expr.left.kind === "MemberExpr" && expr.right.kind === "StringLit") {
      const key = memberPathKey(expr.left);
      if (key !== undefined) {
        return { key, value: expr.right.value, member: expr.left };
      }
    }
    if (expr.right.kind === "MemberExpr" && expr.left.kind === "StringLit") {
      const key = memberPathKey(expr.right);
      if (key !== undefined) {
        return { key, value: expr.left.value, member: expr.right };
      }
    }
    return undefined;
  }

  private lookupStateVariants(
    member: MemberExpr,
    scope: Scope,
  ): string[] | undefined {
    const objKey = memberPathKey(member.object);
    if (objKey === undefined) {
      return undefined;
    }
    const parts = objKey.split(".");
    const rootName = parts[0];
    if (rootName === undefined) {
      return undefined;
    }
    let current = scope.bindings.get(rootName)?.type;
    if (current === undefined) {
      return undefined;
    }
    for (let i = 1; i < parts.length; i += 1) {
      const part = parts[i];
      if (part === undefined) {
        return undefined;
      }
      if (current.kind === "model") {
        current = this.models.get(current.name)?.fields.get(part)?.type;
      } else if (current.kind === "object") {
        current = current.fields[part];
      } else {
        return undefined;
      }
      if (current === undefined) {
        return undefined;
      }
    }
    if (current.kind === "model") {
      const fieldType = this.models
        .get(current.name)
        ?.fields.get(member.property)?.type;
      if (fieldType?.kind === "state") {
        return fieldType.variants;
      }
    }
    return undefined;
  }

  private findStateVariantOwners(variantName: string): string[] {
    const owners: string[] = [];
    for (const model of this.models.values()) {
      for (const field of model.fields.values()) {
        if (
          field.type.kind === "state" &&
          field.type.variants.includes(variantName)
        ) {
          owners.push(`${model.name}.${field.name}`);
        }
      }
    }
    return owners;
  }

  private checkExpr(
    expr: Expr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
    allowVoid = false,
  ): Binding {
    switch (expr.kind) {
      case "IntLit":
        return { type: PRIMITIVE_INT, taints: EMPTY_TAINTS };
      case "StringLit":
        return { type: PRIMITIVE_STRING, taints: EMPTY_TAINTS };
      case "BoolLit":
        return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS };
      case "NullLit":
        return { type: PRIMITIVE_NULL, taints: EMPTY_TAINTS };
      case "IdentExpr": {
        const binding = scope.bindings.get(expr.name);
        if (binding !== undefined) {
          return binding;
        }
        if (BUILTIN_GLOBALS.has(expr.name)) {
          if (scope.inExternRequires === true) {
            this.emit(
              "VRD-E104",
              "type",
              `Built-in '${expr.name}' cannot be referenced in extern fn 'requires' clause`,
              expr.span,
              "Reference only the extern function's own parameters in 'requires'.",
            );
          }
          return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
        }
        const variantOwners = this.findStateVariantOwners(expr.name);
        const isReturnFieldInEnsures =
          scope.inEnsures === true &&
          endpoint?.returnType?.kind === "object" &&
          Object.prototype.hasOwnProperty.call(endpoint.returnType.fields, expr.name);
        const fixHint =
          expr.name === "result" && scope.inEnsures === true
            ? "In 'ensures { ... }', reference endpoint parameters or local 'let' bindings directly (there is no implicit 'result' variable)."
            : isReturnFieldInEnsures
              ? `In 'ensures { ... }', return field '${expr.name}' is not in scope; bind the value with 'let' or reference endpoint parameters directly.`
              : expr.name === "extern"
                ? "Call extern functions directly by name (e.g. 'myExtern(...)') in endpoint bodies; 'extern.<name>' syntax is only used inside the endpoint's 'effects { ... }' block."
                : variantOwners.length > 0
                  ? `State variants are string literals in expressions (use "${expr.name}" instead of ${expr.name}, declared on ${variantOwners.slice(0, 3).join(", ")}), or declare '${expr.name}' as a variable.`
                  : `Declare '${expr.name}' as a parameter or with 'let ${expr.name} = ...'.`;
        this.emit(
          "VRD-E103",
          "type",
          `Undefined variable '${expr.name}'`,
          expr.span,
          fixHint,
        );
        return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
      }
      case "UnaryExpr":
        return this.checkUnaryExpr(expr, scope, endpoint);
      case "BinaryExpr":
        return this.checkBinaryExpr(expr, scope, endpoint);
      case "MemberExpr":
        return this.checkMemberExpr(expr, scope, endpoint);
      case "CallExpr":
        return this.checkCallExpr(expr, scope, endpoint, allowVoid);
      case "IndexExpr": {
        const obj = this.checkExpr(expr.object, scope, endpoint);
        const idx = this.checkExpr(expr.index, scope, endpoint);
        const taints = unionTaints(obj.taints, idx.taints);
        const externFlag =
          obj.fromExtern === true ? { fromExtern: true as const } : {};
        if (obj.type.kind === "list") {
          return { type: obj.type.element, taints, ...externFlag };
        }
        return { type: PRIMITIVE_UNKNOWN, taints, ...externFlag };
      }
      case "ListExpr": {
        const taintSets: ReadonlySet<TaintKind>[] = [];
        const elemResults: Binding[] = [];
        let fromExtern = false;
        let allObjects = expr.elements.length > 0;
        for (let i = 0; i < expr.elements.length; i += 1) {
          const elem = expr.elements[i];
          if (elem === undefined) {
            continue;
          }
          const res = this.checkExpr(elem, scope, endpoint);
          elemResults.push(res);
          taintSets.push(res.taints);
          if (res.fromExtern === true) {
            fromExtern = true;
          }
          if (res.type.kind !== "object") {
            allObjects = false;
          }
        }
        let elemType: ValueType = PRIMITIVE_UNKNOWN;
        if (allObjects && elemResults.length > 0) {
          let merged = elemResults[0]!.type as Extract<
            ValueType,
            { kind: "object" }
          >;
          for (let i = 1; i < elemResults.length; i += 1) {
            merged = this.mergeListObjectTypes(
              merged,
              elemResults[i]!.type as Extract<ValueType, { kind: "object" }>,
            );
          }
          elemType = merged;
        } else if (elemResults.length > 0) {
          elemType = elemResults[0]!.type;
          for (let i = 1; i < elemResults.length; i += 1) {
            const res = elemResults[i]!;
            const sameModel =
              elemType.kind === "model" &&
              res.type.kind === "model" &&
              elemType.name === res.type.name;
            if (!sameModel) {
              taintSets.push(this.collectDeepTaints(res.type, res.taints));
            }
          }
        }
        return {
          type: { kind: "list", element: elemType },
          taints: unionTaints(...taintSets),
          ...(fromExtern ? { fromExtern: true } : {}),
        };
      }
      case "ObjectExpr": {
        const fields: Record<string, ValueType> = {};
        const seenKeys = new Set<string>();
        const taintSets: ReadonlySet<TaintKind>[] = [];
        let fromExtern = false;
        for (const prop of expr.properties) {
          if (seenKeys.has(prop.key)) {
            this.emit(
              "VRD-E101",
              "type",
              `Duplicate property '${prop.key}' in object literal`,
              prop.span,
              `Remove or rename the duplicate property '${prop.key}'.`,
            );
          }
          seenKeys.add(prop.key);
          const res = this.checkExpr(prop.value, scope, endpoint);
          fields[prop.key] = res.type;
          taintSets.push(res.taints);
          if (res.fromExtern === true) {
            fromExtern = true;
          }
        }
        return {
          type: { kind: "object", fields },
          taints: unionTaints(...taintSets),
          ...(fromExtern ? { fromExtern: true } : {}),
        };
      }
      default: {
        const _exhaustive: never = expr;
        return _exhaustive;
      }
    }
  }

  private checkUnaryExpr(
    expr: UnaryExpr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    const operand = this.checkExpr(expr.operand, scope, endpoint);
    switch (expr.op) {
      case "!":
        if (!isUnknown(operand.type) && !isBoolType(operand.type)) {
          this.emit(
            "VRD-E104",
            "type",
            `Operator '!' requires Bool operand, got ${formatType(operand.type)}`,
            expr.span,
            "Apply '!' only to boolean expressions.",
          );
        }
        return {
          type: PRIMITIVE_BOOL,
          taints: operand.taints,
          ...(operand.fromExtern === true ? { fromExtern: true } : {}),
        };
      case "-":
        if (!isUnknown(operand.type) && !isIntType(operand.type)) {
          this.emit(
            "VRD-E104",
            "type",
            `Unary '-' requires Int operand, got ${formatType(operand.type)}`,
            expr.span,
            "Apply unary '-' only to integer expressions.",
          );
        }
        return {
          type: PRIMITIVE_INT,
          taints: operand.taints,
          ...(operand.fromExtern === true ? { fromExtern: true } : {}),
        };
      default: {
        const _exhaustive: never = expr.op;
        return _exhaustive;
      }
    }
  }

  private checkBinaryExpr(
    expr: BinaryExpr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    const left = this.checkExpr(expr.left, scope, endpoint);
    let rightScope = scope;
    if (expr.op === "&&" && extractNonNullVars(expr.left, false).size > 0) {
      rightScope = cloneScope(scope);
      this.applyNullNarrowing(expr.left, false, rightScope);
    }
    const right = this.checkExpr(expr.right, rightScope, endpoint);
    const taints = unionTaints(left.taints, right.taints);
    const fromExtern = left.fromExtern === true || right.fromExtern === true;
    const externFlag = fromExtern ? { fromExtern: true as const } : {};

    switch (expr.op) {
      case "||":
      case "&&":
        if (
          (!isUnknown(left.type) && !isBoolType(left.type)) ||
          (!isUnknown(right.type) && !isBoolType(right.type))
        ) {
          this.emit(
            "VRD-E104",
            "type",
            `Operator '${expr.op}' requires Bool operands, got ${formatType(left.type)} and ${formatType(right.type)}`,
            expr.span,
            `Ensure both sides of '${expr.op}' evaluate to Bool.`,
          );
        }
        return { type: PRIMITIVE_BOOL, taints, ...externFlag };
      case "<":
      case "<=":
      case ">":
      case ">=":
        if (
          (!isUnknown(left.type) && !isIntType(left.type)) ||
          (!isUnknown(right.type) && !isIntType(right.type))
        ) {
          this.emit(
            "VRD-E104",
            "type",
            `Operator '${expr.op}' requires Int operands, got ${formatType(left.type)} and ${formatType(right.type)}`,
            expr.span,
            `Ensure both sides of '${expr.op}' evaluate to Int.`,
          );
        }
        return { type: PRIMITIVE_BOOL, taints, ...externFlag };
      case "+":
      case "-":
      case "*":
      case "/":
        if (
          (!isUnknown(left.type) && !isIntType(left.type)) ||
          (!isUnknown(right.type) && !isIntType(right.type))
        ) {
          this.emit(
            "VRD-E104",
            "type",
            `Arithmetic operator '${expr.op}' requires Int operands, got ${formatType(left.type)} and ${formatType(right.type)}`,
            expr.span,
            `Ensure both sides of '${expr.op}' evaluate to Int.`,
          );
        }
        return { type: PRIMITIVE_INT, taints, ...externFlag };
      case "==":
      case "!=":
        if (!typesEqualOrCompatible(left.type, right.type)) {
          this.emit(
            "VRD-E104",
            "type",
            `Cannot compare ${formatType(left.type)} and ${formatType(right.type)} with '${expr.op}'`,
            expr.span,
            "Compare values of compatible types.",
          );
        }
        return { type: PRIMITIVE_BOOL, taints, ...externFlag };
      default: {
        const _exhaustive: never = expr.op;
        return _exhaustive;
      }
    }
  }

  private checkMemberExpr(
    expr: MemberExpr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    const obj = this.checkExpr(expr.object, scope, endpoint);

    if (obj.type.kind === "option") {
      const varHint =
        expr.object.kind === "IdentExpr" ? expr.object.name : undefined;
      this.emit(
        "VRD-E106",
        "type",
        `Cannot access property '${expr.property}' on optional value of type ${formatType(obj.type)}`,
        expr.span,
        optionalFixHint(varHint),
      );
      return { type: PRIMITIVE_UNKNOWN, taints: obj.taints };
    }

    if (obj.type.kind === "model") {
      const model = this.models.get(obj.type.name);
      const field = model?.fields.get(expr.property);
      if (field === undefined) {
        this.emit(
          "VRD-E103",
          "type",
          `Model '${obj.type.name}' has no field '${expr.property}'`,
          expr.span,
          `Use a declared field of model '${obj.type.name}'.`,
        );
        return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
      }
      return { type: field.type, taints: unionTaints(obj.taints, field.taints) };
    }

    if (obj.type.kind === "object") {
      const propType = obj.type.fields[expr.property];
      if (propType === undefined) {
        this.emit(
          "VRD-E103",
          "type",
          `Object type has no field '${expr.property}'`,
          expr.span,
          `Available fields: ${Object.keys(obj.type.fields).join(", ")}.`,
        );
        return {
          type: PRIMITIVE_UNKNOWN,
          taints: obj.taints,
          ...(obj.fromExtern === true ? { fromExtern: true } : {}),
        };
      }
      const fieldTaint = obj.type.fieldTaints?.[expr.property];
      const taints =
        fieldTaint !== undefined
          ? unionTaints(obj.taints, fieldTaint)
          : obj.taints;
      return {
        type: propType,
        taints,
        ...(obj.fromExtern === true ? { fromExtern: true } : {}),
      };
    }

    return { type: PRIMITIVE_UNKNOWN, taints: obj.taints };
  }

  private checkCallExpr(
    expr: CallExpr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
    allowVoid = false,
  ): Binding {
    if (expr.callee.kind === "IdentExpr") {
      const name = expr.callee.name;
      const externFn = this.externFns.get(name);
      if (externFn !== undefined) {
        return this.checkExternCall(expr, externFn, scope, endpoint, allowVoid);
      }
      if (name === "redact" || name === "anonymize") {
        const first = expr.args[0];
        if (first === undefined) {
          return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
        }
        const inner = this.checkExpr(first, scope, endpoint);
        for (let i = 1; i < expr.args.length; i += 1) {
          const extra = expr.args[i];
          if (extra !== undefined) {
            this.checkExpr(extra, scope, endpoint);
          }
        }
        return {
          type: inner.type,
          taints: withoutTaint(inner.taints, "pii"),
          ...(inner.fromExtern === true ? { fromExtern: true } : {}),
        };
      }
      if (name === "sanitize") {
        const first = expr.args[0];
        if (first === undefined) {
          return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
        }
        const inner = this.checkExpr(first, scope, endpoint);
        for (let i = 1; i < expr.args.length; i += 1) {
          const extra = expr.args[i];
          if (extra !== undefined) {
            this.checkExpr(extra, scope, endpoint);
          }
        }
        return {
          type: PRIMITIVE_STRING,
          taints: withoutTaint(
            this.collectDeepTaints(inner.type, inner.taints),
            "untrusted",
          ),
          ...(inner.fromExtern === true ? { fromExtern: true } : {}),
        };
      }
      if (name === "deny") {
        const argResults = expr.args.map((arg) =>
          this.checkExpr(arg, scope, endpoint),
        );
        if (expr.args.length < 1 || expr.args.length > 2) {
          this.emit(
            "VRD-E104",
            "type",
            `'deny' expects 1 or 2 arguments (status, optional message), got ${expr.args.length}`,
            expr.span,
            'Call deny(403) or deny(403, "Forbidden").',
          );
        } else {
          const statusRes = argResults[0];
          if (
            statusRes !== undefined &&
            !isUnknown(statusRes.type) &&
            !isIntType(statusRes.type)
          ) {
            this.emit(
              "VRD-E104",
              "type",
              `'deny' status code must be Int, got ${formatType(statusRes.type)}`,
              expr.args[0]!.span,
              "Pass an integer HTTP status code, e.g. deny(403).",
            );
          }
          const msgRes = argResults[1];
          if (
            msgRes !== undefined &&
            !isUnknown(msgRes.type) &&
            !(
              msgRes.type.kind === "primitive" && msgRes.type.name === "String"
            )
          ) {
            this.emit(
              "VRD-E104",
              "type",
              `'deny' message must be String, got ${formatType(msgRes.type)}`,
              expr.args[1]!.span,
              'Pass a string error message, e.g. deny(403, "Forbidden").',
            );
          }
        }
        return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
      }
      if (name === "log") {
        return this.checkLogCall(expr, scope, endpoint);
      }
      if (name === "project") {
        return this.checkProjectCall(expr, scope, endpoint);
      }
      const pred = this.preds.get(name);
      if (pred !== undefined) {
        const taintSets: ReadonlySet<TaintKind>[] = [];
        const argResults: Binding[] = [];
        let fromExtern = false;
        for (const arg of expr.args) {
          const res = this.checkExpr(arg, scope, endpoint);
          argResults.push(res);
          taintSets.push(this.collectDeepTaints(res.type, res.taints));
          if (res.fromExtern === true) {
            fromExtern = true;
          }
        }
        if (expr.args.length !== pred.params.length) {
          this.emit(
            "VRD-E104",
            "type",
            `Predicate '${name}' expects ${pred.params.length} argument(s), got ${expr.args.length}`,
            expr.span,
            `Pass ${pred.params.length} argument(s) to '${name}(...)'.`,
          );
        } else {
          for (let i = 0; i < pred.params.length; i += 1) {
            const p = pred.params[i]!;
            const argRes = argResults[i];
            if (p.type !== undefined && argRes !== undefined) {
              const expectedType = this.resolveTypeExpr(p.type);
              if (
                !isUnknown(expectedType) &&
                !isUnknown(argRes.type) &&
                !typesEqualOrCompatible(argRes.type, expectedType)
              ) {
                this.emit(
                  "VRD-E104",
                  "type",
                  `Argument '${p.name}' of predicate '${name}' expects ${formatType(expectedType)}, got ${formatType(argRes.type)}`,
                  expr.args[i]!.span,
                  `Pass a value of type ${formatType(expectedType)} to '${name}(...)'.`,
                );
              }
            }
          }
        }
        return {
          type: PRIMITIVE_BOOL,
          taints: unionTaints(...taintSets),
          ...(fromExtern ? { fromExtern: true } : {}),
        };
      }
    }

    if (
      expr.callee.kind === "MemberExpr" &&
      expr.callee.object.kind === "MemberExpr" &&
      expr.callee.object.object.kind === "IdentExpr" &&
      expr.callee.object.object.name === "db"
    ) {
      return this.checkDbCall(
        expr,
        expr.callee.object.property,
        expr.callee.property,
        scope,
        endpoint,
      );
    }

    if (
      expr.callee.kind === "MemberExpr" &&
      expr.callee.object.kind === "IdentExpr" &&
      expr.callee.object.name === "log"
    ) {
      return this.checkLogCall(expr, scope, endpoint);
    }

    if (
      expr.callee.kind === "MemberExpr" &&
      expr.callee.object.kind === "IdentExpr" &&
      expr.callee.object.name === "http"
    ) {
      return this.checkHttpCall(expr, expr.callee.property, scope, endpoint);
    }

    if (
      expr.callee.kind === "MemberExpr" &&
      expr.callee.object.kind === "IdentExpr" &&
      expr.callee.object.name === "clock" &&
      !scope.bindings.has("clock")
    ) {
      return this.checkClockCall(expr, expr.callee.property, scope, endpoint);
    }

    if (
      expr.callee.kind === "MemberExpr" &&
      expr.callee.object.kind === "IdentExpr" &&
      expr.callee.object.name === "approval" &&
      !scope.bindings.has("approval")
    ) {
      return this.checkApprovalCall(expr, expr.callee.property, scope, endpoint);
    }

    this.checkExpr(expr.callee, scope, endpoint);
    const taintSets: ReadonlySet<TaintKind>[] = [];
    for (const arg of expr.args) {
      taintSets.push(this.checkExpr(arg, scope, endpoint).taints);
    }
    return { type: PRIMITIVE_UNKNOWN, taints: unionTaints(...taintSets) };
  }

  private checkExternCall(
    expr: CallExpr,
    externFn: ExternFnInfo,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
    allowVoid: boolean,
  ): Binding {
    if (
      endpoint === undefined ||
      scope.inRequires === true ||
      scope.inEnsures === true
    ) {
      this.emit(
        "VRD-E104",
        "type",
        `Extern functions can only be called inside endpoint bodies`,
        expr.span,
        `Move the call to '${externFn.name}(...)' inside an endpoint body.`,
      );
    }

    if (externFn.returnType === undefined && !allowVoid) {
      this.emit(
        "VRD-E104",
        "type",
        `Void extern function '${externFn.name}' cannot be used as a value`,
        expr.span,
        `Call '${externFn.name}(...)' as a standalone statement instead of using its result.`,
      );
    }

    if (endpoint !== undefined) {
      if (!endpoint.effects.externNames.has(externFn.name)) {
        this.emit(
          "VRD-E510",
          "effect",
          `Undeclared effect 'extern.${externFn.name}' in endpoint '${endpoint.decl.name}'`,
          expr.span,
          `Add 'extern.${externFn.name}' to the endpoint's 'effects { ... }' clause.`,
        );
      }
      if (!externFn.isReadonly) {
        endpoint.isMutating = true;
        if (endpoint.hasRequireApproval && !scope.approvalWitnessed) {
          endpoint.emittedApprovalError = true;
          this.emit(
            "VRD-E605",
            "agentic_security",
            `Privileged call '${externFn.name}' on @require_approval endpoint '${endpoint.decl.name}' is not dominated by an approval guard`,
            expr.span,
            "Add 'guard approval.verify({ ... }) else deny(403)' before calling this extern function.",
          );
        }
        if (scope.inTransaction) {
          this.emitWarning(
            "VRD-W511",
            "effect",
            `Mutating extern call '${externFn.name}' inside 'transaction { ... }' will not roll back if the transaction aborts`,
            expr.span,
            `Move '${externFn.name}(...)' outside 'transaction { ... }' or mark it '@readonly' if it has no side effects.`,
          );
        }
      }
    }

    const argResults = expr.args.map((arg) =>
      this.checkExpr(arg, scope, endpoint),
    );

    if (expr.args.length !== externFn.params.length) {
      this.emit(
        "VRD-E104",
        "type",
        `Extern function '${externFn.name}' expects ${externFn.params.length} argument(s), got ${expr.args.length}`,
        expr.span,
        `Pass ${externFn.params.length} argument(s) to '${externFn.name}(...)'.`,
      );
    }

    let anyArgHasPii = false;
    for (let i = 0; i < argResults.length; i += 1) {
      const argRes = argResults[i]!;
      const argExpr = expr.args[i]!;
      const paramInfo = externFn.params[i];

      if (
        paramInfo !== undefined &&
        !isUnknown(paramInfo.type) &&
        !isUnknown(argRes.type) &&
        !typesEqualOrCompatible(argRes.type, paramInfo.type)
      ) {
        this.emit(
          "VRD-E104",
          "type",
          `Argument '${paramInfo.name}' of extern function '${externFn.name}' expects ${formatType(paramInfo.type)}, got ${formatType(argRes.type)}`,
          argExpr.span,
          `Pass a value compatible with ${formatType(paramInfo.type)}.`,
        );
      }

      const effectiveTaints = this.collectDeepTaints(argRes.type, argRes.taints);
      if (effectiveTaints.has("secret")) {
        this.emit(
          "VRD-E301",
          "pii",
          `Secret value cannot be passed to extern function '${externFn.name}'`,
          argExpr.span,
          "Remove the @secret value from the extern function call.",
        );
      }
      if (effectiveTaints.has("pii")) {
        anyArgHasPii = true;
        if (paramInfo !== undefined && !paramInfo.allowPii) {
          this.emit(
            "VRD-E302",
            "pii",
            `PII value cannot flow into parameter '${paramInfo.name}' of extern function '${externFn.name}' without @allow_pii`,
            argExpr.span,
            `Wrap the @pii value in redact(...) / anonymize(...), or annotate parameter '${paramInfo.name}' with @allow_pii.`,
          );
        }
      }
      if (
        effectiveTaints.has("untrusted") &&
        paramInfo !== undefined &&
        !paramInfo.allowUntrusted
      ) {
        this.emit(
          "VRD-E601",
          "agentic_security",
          `Untrusted input flows into parameter '${paramInfo.name}' of extern function '${externFn.name}' without sanitize(...)`,
          argExpr.span,
          `Wrap the untrusted value in sanitize(...), or annotate parameter '${paramInfo.name}' with @allow_untrusted.`,
        );
      }
    }

    if (externFn.returnType === undefined) {
      return {
        type: PRIMITIVE_NULL,
        taints: EMPTY_TAINTS,
        fromExtern: true,
      };
    }

    const attached = this.attachExternReturnTaints(externFn.returnType);
    const returnTaints =
      anyArgHasPii && !externFn.isPiiSink
        ? unionTaints(attached.taints, new Set<TaintKind>(["pii"]))
        : attached.taints;
    return {
      type: attached.type,
      taints: returnTaints,
      fromExtern: true,
    };
  }

  private checkDbCall(
    expr: CallExpr,
    modelName: string,
    op: string,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    const argResults = expr.args.map((arg) =>
      this.checkExpr(arg, scope, endpoint),
    );

    if (!this.models.has(modelName)) {
      this.emit(
        "VRD-E104",
        "type",
        `Unknown model '${modelName}' in db.${modelName}.${op}(...)`,
        expr.callee.span,
        `Declare 'model ${modelName} { ... }' or fix the model name.`,
      );
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    const isRead = op === "get" || op === "find" || op === "findFirst" || op === "list";
    const isWrite = op === "create" || op === "update" || op === "increment";
    const isDelete = op === "delete";

    if (endpoint !== undefined) {
      if (!scope.inTransaction && isRead) {
        scope.preTxReadModels.add(modelName);
      }
      if (scope.inTransaction && isRead) {
        scope.txReadModels.add(modelName);
      }
      if (
        scope.inTransaction &&
        (op === "update" || op === "delete" || op === "increment") &&
        scope.preTxReadModels.has(modelName) &&
        (!scope.txReadModels.has(modelName) ||
          expr.args.some((arg) =>
            collectPreTxModelDeps(arg, scope.preTxReadVars).has(modelName),
          ) ||
          scope.txStaleGuardedModels.has(modelName))
      ) {
        this.emitWarning(
          "VRD-W401",
          "invariant",
          `Record of model '${modelName}' was read before 'transaction { ... }' and mutated inside it (TOCTOU risk) in endpoint '${endpoint.decl.name}'`,
          expr.span,
          `Move 'db.${modelName}.get(...)' / 'find(...)' and its guards inside 'transaction { ... }' so reads and writes run atomically.`,
        );
      }
      if (isRead && !endpoint.effects.dbRead.has(modelName)) {
        this.emit(
          "VRD-E510",
          "effect",
          `Undeclared effect 'db.read(${modelName})' in endpoint '${endpoint.decl.name}'`,
          expr.span,
          `Add 'db.read(${modelName})' to the endpoint's 'effects { ... }' clause.`,
        );
      }
      if (isWrite) {
        endpoint.isMutating = true;
        if (!endpoint.effects.dbWrite.has(modelName)) {
          this.emit(
            "VRD-E510",
            "effect",
            `Undeclared effect 'db.write(${modelName})' in endpoint '${endpoint.decl.name}'`,
            expr.span,
            `Add 'db.write(${modelName})' to the endpoint's 'effects { ... }' clause.`,
          );
        }
        if (
          endpoint.hasRequireApproval &&
          !scope.approvalWitnessed &&
          endpoint.effects.httpMethods.size === 0 &&
          !endpoint.effects.hasHttpAny &&
          endpoint.effects.dbDelete.size === 0
        ) {
          endpoint.emittedApprovalError = true;
          this.emit(
            "VRD-E605",
            "agentic_security",
            `Privileged call 'db.${modelName}.${op}' on @require_approval endpoint '${endpoint.decl.name}' is not dominated by an approval guard`,
            expr.span,
            "Add 'guard approval.verify({ ... }) else deny(403)' before calling this operation.",
          );
        }
      }
      if (isDelete) {
        endpoint.isMutating = true;
        if (
          !endpoint.effects.dbDelete.has(modelName) &&
          !endpoint.effects.dbWrite.has(modelName)
        ) {
          this.emit(
            "VRD-E510",
            "effect",
            `Undeclared effect 'db.delete(${modelName})' in endpoint '${endpoint.decl.name}'`,
            expr.span,
            `Add 'db.delete(${modelName})' to the endpoint's 'effects { ... }' clause.`,
          );
        }
        if (endpoint.hasRequireApproval && !scope.approvalWitnessed) {
          endpoint.emittedApprovalError = true;
          this.emit(
            "VRD-E605",
            "agentic_security",
            `Privileged call 'db.${modelName}.delete' on @require_approval endpoint '${endpoint.decl.name}' is not dominated by an approval guard`,
            expr.span,
            "Add 'guard approval.verify({ ... }) else deny(403)' before calling this operation.",
          );
        }
      }
    }

    if (isWrite || isDelete) {
      for (let i = 0; i < argResults.length; i += 1) {
        const res = argResults[i];
        const argExpr = expr.args[i];
        if (res !== undefined && argExpr !== undefined) {
          const effectiveTaints = this.collectDeepTaints(res.type, res.taints);
          if (effectiveTaints.has("untrusted")) {
            this.emit(
              "VRD-E601",
              "agentic_security",
              `Untrusted input flows into 'db.${modelName}.${op}' without sanitize(...)`,
              argExpr.span,
              "Wrap the untrusted value in sanitize(...) before passing it to a database mutation.",
            );
          }
        }
      }
    }

    if (op === "list") {
      if (expr.args.length > 2) {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.list' accepts at most 2 arguments (filter, options), got ${expr.args.length}`,
          expr.span,
          `Call db.${modelName}.list(), db.${modelName}.list({ field: value }), or db.${modelName}.list({ ... }, { limit, offset }).`,
        );
      }
      const filterArg = expr.args[0];
      const model = this.models.get(modelName);
      if (filterArg !== undefined) {
        if (filterArg.kind !== "ObjectExpr") {
          this.emit(
            "VRD-E104",
            "type",
            `'db.${modelName}.list' filter must be an object literal`,
            filterArg.span,
            `Pass an object literal, e.g. db.${modelName}.list({ ownerId: actor.id }).`,
          );
        } else if (model !== undefined) {
          for (const prop of filterArg.properties) {
            if (!model.fields.has(prop.key)) {
              this.emit(
                "VRD-E103",
                "type",
                `Model '${modelName}' has no field '${prop.key}'`,
                prop.span,
                `Use a declared field of model '${modelName}' in the list filter.`,
              );
            }
          }
        }
      }
      const optionsArg = expr.args[1];
      const optionsRes = argResults[1];
      if (optionsArg !== undefined) {
        if (optionsArg.kind !== "ObjectExpr") {
          this.emit(
            "VRD-E104",
            "type",
            `'db.${modelName}.list' options must be an object literal`,
            optionsArg.span,
            `Pass an object literal with 'limit' and/or 'offset', e.g. { limit: 20, offset: 0 }.`,
          );
        } else {
          for (const prop of optionsArg.properties) {
            if (
              prop.key !== "limit" &&
              prop.key !== "offset" &&
              prop.key !== "orderBy"
            ) {
              this.emit(
                "VRD-E103",
                "type",
                `Unknown pagination option '${prop.key}' on 'db.${modelName}.list'`,
                prop.span,
                "Use only 'limit', 'offset', and 'orderBy' in list options.",
              );
              continue;
            }
            if (prop.key === "orderBy") {
              if (prop.value.kind !== "ObjectExpr") {
                this.emit(
                  "VRD-E104",
                  "type",
                  `List option 'orderBy' must be an object literal mapping field names to "asc" or "desc"`,
                  prop.value.span,
                  'Pass an object literal, e.g. orderBy: { createdAt: "desc" }.',
                );
              } else if (prop.value.properties.length === 0) {
                this.emit(
                  "VRD-E104",
                  "type",
                  "List option 'orderBy' must specify at least one field",
                  prop.value.span,
                  'Provide at least one field, e.g. orderBy: { id: "asc" }.',
                );
              } else {
                for (const orderProp of prop.value.properties) {
                  if (model !== undefined && !model.fields.has(orderProp.key)) {
                    this.emit(
                      "VRD-E103",
                      "type",
                      `Model '${modelName}' has no field '${orderProp.key}'`,
                      orderProp.span,
                      `Use a declared field of model '${modelName}' in orderBy.`,
                    );
                  }
                  if (
                    orderProp.value.kind !== "StringLit" ||
                    (orderProp.value.value !== "asc" &&
                      orderProp.value.value !== "desc")
                  ) {
                    this.emit(
                      "VRD-E104",
                      "type",
                      `Sort direction for '${modelName}.${orderProp.key}' must be "asc" or "desc"`,
                      orderProp.value.span,
                      'Use the string literal "asc" or "desc".',
                    );
                  }
                }
              }
              continue;
            }
            const valType =
              optionsRes?.type.kind === "object"
                ? optionsRes.type.fields[prop.key]
                : undefined;
            if (
              valType !== undefined &&
              !isUnknown(valType) &&
              !isIntType(valType)
            ) {
              this.emit(
                "VRD-E104",
                "type",
                `Pagination option '${prop.key}' must be Int, got ${formatType(valType)}`,
                prop.value.span,
                `Provide an Int expression for '${prop.key}'.`,
              );
            }
          }
        }
      }
      const rowTaints = new Set<TaintKind>();
      if (model !== undefined) {
        for (const field of model.fields.values()) {
          if (field.taints.has("pii")) {
            rowTaints.add("pii");
          }
          if (field.taints.has("secret")) {
            rowTaints.add("secret");
          }
          if (field.taints.has("untrusted")) {
            rowTaints.add("untrusted");
          }
        }
      }
      return {
        type: { kind: "list", element: { kind: "model", name: modelName } },
        taints: rowTaints,
      };
    }
    if (op === "create") {
      const model = this.models.get(modelName);
      if (expr.args.length !== 1) {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.create' expects 1 object argument, got ${expr.args.length}`,
          expr.span,
          `Call db.${modelName}.create({ ... }) with an object literal.`,
        );
      }
      const objArg = expr.args[0];
      const objResult = argResults[0];
      if (objArg !== undefined) {
        if (objArg.kind !== "ObjectExpr") {
          this.emit(
            "VRD-E104",
            "type",
            `'db.${modelName}.create' argument must be an object literal`,
            objArg.span,
            `Pass an object literal, e.g. db.${modelName}.create({ id: id, ... }).`,
          );
        } else if (model !== undefined) {
          for (const prop of objArg.properties) {
            const field = model.fields.get(prop.key);
            if (field === undefined) {
              this.emit(
                "VRD-E103",
                "type",
                `Model '${modelName}' has no field '${prop.key}'`,
                prop.span,
                `Use a declared field of model '${modelName}' in create(...).`,
              );
              continue;
            }
            const valType =
              objResult?.type.kind === "object"
                ? objResult.type.fields[prop.key]
                : undefined;
            if (
              valType !== undefined &&
              !typesEqualOrCompatible(valType, field.type)
            ) {
              this.emit(
                "VRD-E104",
                "type",
                `Type mismatch for field '${modelName}.${prop.key}': expected ${formatType(field.type)}, got ${formatType(valType)}`,
                prop.value.span,
                `Ensure '${prop.key}' evaluates to ${formatType(field.type)}.`,
              );
            }
          }
        }
      }
      return {
        type: { kind: "model", name: modelName },
        taints: EMPTY_TAINTS,
      };
    }
    if (op === "update") {
      const model = this.models.get(modelName);
      if (expr.args.length !== 2) {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.update' expects 2 arguments (id, patch), got ${expr.args.length}`,
          expr.span,
          `Call db.${modelName}.update(id, { ... }) with an object literal patch.`,
        );
      }
      const patchArg = expr.args[1];
      const patchResult = argResults[1];
      if (patchArg !== undefined && patchArg.kind !== "ObjectExpr") {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.update' patch argument must be an object literal`,
          patchArg.span,
          `Pass an object literal, e.g. db.${modelName}.update(id, { ... }).`,
        );
      } else if (patchArg !== undefined && patchArg.kind === "ObjectExpr" && model !== undefined) {
        for (const prop of patchArg.properties) {
          const field = model.fields.get(prop.key);
          if (field === undefined) {
            this.emit(
              "VRD-E103",
              "type",
              `Model '${modelName}' has no field '${prop.key}'`,
              prop.span,
              `Use a declared field of model '${modelName}' in update(...).`,
            );
            continue;
          }
          const valType =
            patchResult?.type.kind === "object"
              ? patchResult.type.fields[prop.key]
              : undefined;
          if (
            valType !== undefined &&
            !typesEqualOrCompatible(valType, field.type)
          ) {
            this.emit(
              "VRD-E104",
              "type",
              `Type mismatch for field '${modelName}.${prop.key}': expected ${formatType(field.type)}, got ${formatType(valType)}`,
              prop.value.span,
              `Ensure '${prop.key}' evaluates to ${formatType(field.type)}.`,
            );
          }
        }
      }
      return {
        type: { kind: "model", name: modelName },
        taints: EMPTY_TAINTS,
      };
    }
    if (op === "increment") {
      const model = this.models.get(modelName);
      if (expr.args.length !== 2) {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.increment' expects 2 arguments (id, deltas), got ${expr.args.length}`,
          expr.span,
          `Call db.${modelName}.increment(id, { field: delta }) with an object literal of integer deltas.`,
        );
      }
      const deltaArg = expr.args[1];
      const deltaResult = argResults[1];
      if (deltaArg !== undefined) {
        if (deltaArg.kind !== "ObjectExpr") {
          this.emit(
            "VRD-E104",
            "type",
            `'db.${modelName}.increment' deltas argument must be an object literal`,
            deltaArg.span,
            `Pass an object literal, e.g. db.${modelName}.increment(id, { balance: amount }).`,
          );
        } else if (deltaArg.properties.length === 0) {
          this.emit(
            "VRD-E104",
            "type",
            `'db.${modelName}.increment' deltas object must specify at least one Int field`,
            deltaArg.span,
            `Specify at least one Int field to increment on model '${modelName}'.`,
          );
        } else if (model !== undefined) {
          for (const prop of deltaArg.properties) {
            const field = model.fields.get(prop.key);
            if (field === undefined) {
              this.emit(
                "VRD-E103",
                "type",
                `Model '${modelName}' has no field '${prop.key}'`,
                prop.span,
                `Use a declared Int field of model '${modelName}' in increment(...).`,
              );
              continue;
            }
            if (!isIntType(field.type)) {
              this.emit(
                "VRD-E104",
                "type",
                `Cannot increment non-Int field '${modelName}.${prop.key}' of type ${formatType(field.type)}`,
                prop.span,
                `Only Int fields can be updated with db.${modelName}.increment(...).`,
              );
              continue;
            }
            const valType =
              deltaResult?.type.kind === "object"
                ? deltaResult.type.fields[prop.key]
                : undefined;
            if (
              valType !== undefined &&
              !isUnknown(valType) &&
              !isIntType(valType)
            ) {
              this.emit(
                "VRD-E104",
                "type",
                `Increment delta for '${modelName}.${prop.key}' must be Int, got ${formatType(valType)}`,
                prop.value.span,
                `Provide an Int expression for '${prop.key}'.`,
              );
            }
          }
        }
      }
      return {
        type: { kind: "object", fields: { updated: PRIMITIVE_BOOL } },
        taints: EMPTY_TAINTS,
      };
    }
    if (op === "find") {
      return {
        type: { kind: "option", inner: { kind: "model", name: modelName } },
        taints: EMPTY_TAINTS,
      };
    }
    if (op === "findFirst") {
      if (expr.args.length !== 1) {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.findFirst' expects 1 object filter argument, got ${expr.args.length}`,
          expr.span,
          `Call db.${modelName}.findFirst({ field: value }).`,
        );
      }
      const filterArg = expr.args[0];
      const filterRes = argResults[0];
      const model = this.models.get(modelName);
      if (filterArg !== undefined && filterArg.kind !== "ObjectExpr") {
        this.emit(
          "VRD-E104",
          "type",
          `'db.${modelName}.findFirst' filter must be an object literal`,
          filterArg.span,
          `Pass an object literal, e.g. db.${modelName}.findFirst({ ownerId: actor.id }).`,
        );
      } else if (filterArg?.kind === "ObjectExpr" && model !== undefined) {
        for (const prop of filterArg.properties) {
          const field = model.fields.get(prop.key);
          if (field === undefined) {
            this.emit(
              "VRD-E103",
              "type",
              `Model '${modelName}' has no field '${prop.key}'`,
              prop.span,
              `Use a declared field of model '${modelName}' in the findFirst filter.`,
            );
          } else {
            const valType =
              filterRes?.type.kind === "object"
                ? filterRes.type.fields[prop.key]
                : undefined;
            if (valType !== undefined && !typesEqualOrCompatible(valType, field.type)) {
              this.emit(
                "VRD-E104",
                "type",
                `Type mismatch for field '${modelName}.${prop.key}': expected ${formatType(field.type)}, got ${formatType(valType)}`,
                prop.value.span,
                `Provide a value compatible with ${formatType(field.type)}.`,
              );
            }
          }
        }
      }
      return {
        type: { kind: "option", inner: { kind: "model", name: modelName } },
        taints: EMPTY_TAINTS,
      };
    }
    if (op === "get" || isWrite) {
      return {
        type: { kind: "model", name: modelName },
        taints: EMPTY_TAINTS,
      };
    }
    if (isDelete) {
      return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS };
    }

    this.emit(
      "VRD-E103",
      "type",
      `Unknown database operation '${op}' on 'db.${modelName}'`,
      expr.callee.span,
      "Use one of: get, find, findFirst, list, create, update, increment, delete.",
    );
    return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
  }

  private checkProjectCall(
    expr: CallExpr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    const rowsArg = expr.args[0];
    const keysArg = expr.args[1];
    if (expr.args.length !== 2 || rowsArg === undefined || keysArg === undefined) {
      for (const arg of expr.args) {
        this.checkExpr(arg, scope, endpoint);
      }
      this.emit(
        "VRD-E104",
        "type",
        `'project' expects 2 arguments: project(rows, ["field1", "field2"])`,
        expr.span,
        'Call project(rows, ["id", "amount"]).',
      );
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    const rowsRes = this.checkExpr(rowsArg, scope, endpoint);
    if (keysArg.kind !== "ListExpr") {
      this.checkExpr(keysArg, scope, endpoint);
      this.emit(
        "VRD-E104",
        "type",
        `'project' second argument must be a list of string literal field names`,
        keysArg.span,
        'Pass a literal array of field names, e.g. ["id", "amount"].',
      );
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    if (isUnknown(rowsRes.type)) {
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    if (rowsRes.type.kind !== "list" || rowsRes.type.element.kind !== "model") {
      this.emit(
        "VRD-E104",
        "type",
        `'project' expects List<Model> as first argument, got ${formatType(rowsRes.type)}`,
        rowsArg.span,
        "Pass the result of db.<Model>.list(...) to project(...).",
      );
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    const modelName = rowsRes.type.element.name;
    const model = this.models.get(modelName);
    if (model === undefined) {
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    const projectedFields: Record<string, ValueType> = {};
    const taintSets: ReadonlySet<TaintKind>[] = [];
    if (rowsRes.taints.has("untrusted")) {
      taintSets.push(new Set<TaintKind>(["untrusted"]));
    }
    for (const elem of keysArg.elements) {
      if (elem.kind !== "StringLit") {
        this.emit(
          "VRD-E104",
          "type",
          `'project' field names must be string literals`,
          elem.span,
          `Replace with a string literal field name on model '${modelName}'.`,
        );
        continue;
      }
      const field = model.fields.get(elem.value);
      if (field === undefined) {
        this.emit(
          "VRD-E103",
          "type",
          `Model '${modelName}' has no field '${elem.value}'`,
          elem.span,
          `Use a declared field of model '${modelName}'.`,
        );
        continue;
      }
      projectedFields[elem.value] = field.type;
      taintSets.push(field.taints);
    }

    return {
      type: { kind: "list", element: { kind: "object", fields: projectedFields } },
      taints: unionTaints(...taintSets),
    };
  }

  private checkClockCall(
    expr: CallExpr,
    method: string,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    if (
      endpoint === undefined ||
      scope.inRequires === true ||
      scope.inEnsures === true
    ) {
      this.emit(
        "VRD-E104",
        "type",
        `'clock.${method}()' can only be called inside an endpoint body`,
        expr.span,
        `Bind the timestamp in the endpoint body with 'let now = clock.${method}()' instead of calling it in a predicate, policy, invariant, requires, or ensures clause.`,
      );
      return { type: PRIMITIVE_INT, taints: EMPTY_TAINTS };
    }
    for (const arg of expr.args) {
      this.checkExpr(arg, scope, endpoint);
    }
    if (method !== "now" && method !== "nowSeconds") {
      this.emit(
        "VRD-E103",
        "type",
        `Unknown clock method '${method}'`,
        expr.callee.span,
        "Use clock.now() or clock.nowSeconds().",
      );
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }
    if (expr.args.length !== 0) {
      this.emit(
        "VRD-E104",
        "type",
        `clock.${method}() expects 0 arguments`,
        expr.span,
        `Remove arguments from clock.${method}().`,
      );
    }
    return { type: PRIMITIVE_INT, taints: EMPTY_TAINTS };
  }

  private checkApprovalCall(
    expr: CallExpr,
    method: string,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    if (
      endpoint === undefined ||
      scope.inRequires === true ||
      scope.inEnsures === true
    ) {
      this.emit(
        "VRD-E104",
        "type",
        `'approval.verify()' can only be called inside an endpoint body`,
        expr.span,
        "Move 'guard approval.verify({ ... }) else deny(403)' inside the endpoint body.",
      );
      return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS };
    }
    if (method !== "verify") {
      for (const arg of expr.args) {
        this.checkExpr(arg, scope, endpoint);
      }
      this.emit(
        "VRD-E103",
        "type",
        `Unknown approval method '${method}'`,
        expr.callee.span,
        "Use approval.verify({ ... }).",
      );
      return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
    }

    if (expr.args.length !== 1) {
      for (const arg of expr.args) {
        this.checkExpr(arg, scope, endpoint);
      }
      this.emit(
        "VRD-E104",
        "type",
        `approval.verify() expects 1 object argument, got ${expr.args.length}`,
        expr.span,
        "Call approval.verify({ ... }) with an object literal bound to the sensitive arguments.",
      );
      return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS };
    }

    const argsObj = expr.args[0]!;
    if (argsObj.kind === "ObjectExpr") {
      if (argsObj.properties.length === 0) {
        this.emit(
          "VRD-E104",
          "type",
          "approval.verify({ ... }) must bind at least one argument property",
          argsObj.span,
          "Bind at least one sensitive argument in approval.verify({ id: id, ... }).",
        );
        return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS };
      }
      for (const prop of argsObj.properties) {
        const propRes = this.checkExpr(prop.value, scope, endpoint);
        const effectiveTaints = this.collectDeepTaints(propRes.type, propRes.taints);
        if (effectiveTaints.has("untrusted")) {
          this.emit(
            "VRD-E601",
            "agentic_security",
            `Untrusted input flows into 'approval.verify' argument '${prop.key}' without sanitize(...)`,
            prop.value.span,
            "Sanitize untrusted values with sanitize(...) before binding them to approval.verify({ ... }).",
          );
        }
        if (effectiveTaints.has("secret")) {
          this.emit(
            "VRD-E301",
            "pii",
            `Secret value cannot flow into 'approval.verify' argument '${prop.key}'`,
            prop.value.span,
            "Remove @secret fields from approval.verify({ ... }).",
          );
        }
        if (effectiveTaints.has("pii")) {
          this.emit(
            "VRD-E302",
            "pii",
            `PII value cannot flow into 'approval.verify' argument '${prop.key}' without redact(...) or anonymize(...)`,
            prop.value.span,
            "Wrap @pii values in redact(...) or anonymize(...) before binding them to approval.verify({ ... }).",
          );
        }
      }
    } else {
      const argRes = this.checkExpr(argsObj, scope, endpoint);
      let invalidShape = false;
      if (argRes.type.kind !== "object") {
        this.emit(
          "VRD-E104",
          "type",
          `approval.verify() argument must be an object, got ${formatType(argRes.type)}`,
          argsObj.span,
          "Pass an object literal or object value to approval.verify({ ... }).",
        );
        invalidShape = true;
      } else if (Object.keys(argRes.type.fields).length === 0) {
        this.emit(
          "VRD-E104",
          "type",
          "approval.verify({ ... }) must bind at least one argument property",
          argsObj.span,
          "Bind at least one sensitive argument in approval.verify({ id: id, ... }).",
        );
        invalidShape = true;
      }
      const effectiveTaints = this.collectDeepTaints(argRes.type, argRes.taints);
      if (effectiveTaints.has("untrusted")) {
        this.emit(
          "VRD-E601",
          "agentic_security",
          "Untrusted input flows into 'approval.verify' without sanitize(...)",
          argsObj.span,
          "Sanitize untrusted values with sanitize(...) before binding them to approval.verify({ ... }).",
        );
      }
      if (effectiveTaints.has("secret")) {
        this.emit(
          "VRD-E301",
          "pii",
          "Secret value cannot flow into 'approval.verify'",
          argsObj.span,
          "Remove @secret fields from approval.verify({ ... }).",
        );
      }
      if (effectiveTaints.has("pii")) {
        this.emit(
          "VRD-E302",
          "pii",
          "PII value cannot flow into 'approval.verify' without redact(...) or anonymize(...)",
          argsObj.span,
          "Wrap @pii values in redact(...) or anonymize(...) before binding them to approval.verify({ ... }).",
        );
      }
      if (invalidShape) {
        return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS };
      }
    }

    if (endpoint !== undefined) {
      endpoint.usesCryptoApproval = true;
    }

    return { type: PRIMITIVE_BOOL, taints: EMPTY_TAINTS, cryptoApproval: true };
  }

  private checkLogCall(
    expr: CallExpr,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    if (endpoint !== undefined && !endpoint.effects.hasLogWrite) {
      this.emit(
        "VRD-E510",
        "effect",
        `Undeclared effect 'log.write' in endpoint '${endpoint.decl.name}'`,
        expr.span,
        "Add 'log.write' to the endpoint's 'effects { ... }' clause.",
      );
    }

    for (const arg of expr.args) {
      const res = this.checkExpr(arg, scope, endpoint);
      const effectiveTaints = this.collectDeepTaints(res.type, res.taints);
      if (effectiveTaints.has("secret")) {
        this.emit(
          "VRD-E301",
          "pii",
          "Secret value cannot flow into log output",
          arg.span,
          "Remove the @secret value from the log call.",
        );
      }
      if (effectiveTaints.has("pii")) {
        this.emit(
          "VRD-E302",
          "pii",
          "PII value cannot flow into log output without redact(...) or anonymize(...)",
          arg.span,
          "Wrap the @pii value in redact(...) or anonymize(...) before logging.",
        );
      }
    }

    return { type: PRIMITIVE_UNKNOWN, taints: EMPTY_TAINTS };
  }

  private checkHttpCall(
    expr: CallExpr,
    rawMethod: string,
    scope: Scope,
    endpoint: EndpointCheckState | undefined,
  ): Binding {
    const method = rawMethod.toLowerCase();

    if (endpoint !== undefined) {
      if (MUTATING_HTTP_METHODS.has(method)) {
        endpoint.isMutating = true;
      }
      if (
        !endpoint.effects.hasHttpAny &&
        !endpoint.effects.httpMethods.has(method)
      ) {
        this.emit(
          "VRD-E510",
          "effect",
          `Undeclared effect 'http.${method}' in endpoint '${endpoint.decl.name}'`,
          expr.span,
          `Add 'http.${method}' to the endpoint's 'effects { ... }' clause.`,
        );
      }
      if (endpoint.hasRequireApproval && !scope.approvalWitnessed) {
        endpoint.emittedApprovalError = true;
        this.emit(
          "VRD-E605",
          "agentic_security",
          `Privileged call 'http.${method}' on @require_approval endpoint '${endpoint.decl.name}' is not dominated by an approval guard`,
          expr.span,
          "Add 'guard approval.verify({ ... }) else deny(403)' before making this HTTP call.",
        );
      }
    }

    const argResults = expr.args.map((arg) =>
      this.checkExpr(arg, scope, endpoint),
    );

    for (let i = 0; i < argResults.length; i += 1) {
      const res = argResults[i];
      const argExpr = expr.args[i];
      if (res === undefined || argExpr === undefined) {
        continue;
      }
      const effectiveTaints = this.collectDeepTaints(res.type, res.taints);
      if (effectiveTaints.has("secret")) {
        this.emit(
          "VRD-E301",
          "pii",
          `Secret value cannot flow into 'http.${method}'`,
          argExpr.span,
          "Remove the @secret value from the outbound HTTP call.",
        );
      }
      if (effectiveTaints.has("pii")) {
        this.emit(
          "VRD-E302",
          "pii",
          `PII value cannot flow into 'http.${method}' without redact(...) or anonymize(...)`,
          argExpr.span,
          "Wrap the @pii value in redact(...) or anonymize(...) before sending it externally.",
        );
      }
      if (effectiveTaints.has("untrusted")) {
        this.emit(
          "VRD-E601",
          "agentic_security",
          `Untrusted input flows into 'http.${method}' without sanitize(...)`,
          argExpr.span,
          "Sanitize the untrusted value with sanitize(...) before sending it to an external HTTP endpoint.",
        );
      }
    }

    this.checkEgressUrl(expr, method, endpoint);

    return { type: PRIMITIVE_UNKNOWN, taints: new Set<TaintKind>(["untrusted"]) };
  }

  private checkEgressUrl(
    expr: CallExpr,
    method: string,
    endpoint: EndpointCheckState | undefined,
  ): void {
    const urlArg = expr.args[0];
    if (endpoint !== undefined && !endpoint.hasEgressAllow) {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Outbound 'http.${method}' requires @egress_allow([...]) on endpoint '${endpoint.decl.name}'`,
        expr.span,
        'Add @egress_allow(["https://api.example.com"]) above the endpoint declaration.',
      );
      return;
    }

    if (urlArg === undefined || urlArg.kind !== "StringLit") {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Outbound 'http.${method}' URL must be a static HTTPS string literal`,
        urlArg?.span ?? expr.span,
        "Replace the dynamic URL with a static HTTPS literal matching @egress_allow.",
      );
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(urlArg.value);
    } catch {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Invalid URL '${urlArg.value}' in 'http.${method}'`,
        urlArg.span,
        "Provide a valid static HTTPS URL matching @egress_allow.",
      );
      return;
    }

    if (parsed.protocol !== "https:") {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Outbound 'http.${method}' must use https://, got '${parsed.protocol}'`,
        urlArg.span,
        "Change the URL scheme to 'https://'.",
      );
      return;
    }

    if (parsed.username !== "" || parsed.password !== "") {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Credentials/userinfo are not permitted in outbound URL in 'http.${method}'`,
        urlArg.span,
        "Remove embedded credentials from the outbound URL.",
      );
      return;
    }

    if (isBlockedHostname(parsed.hostname)) {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Blocked SSRF target hostname '${parsed.hostname}' in 'http.${method}'`,
        urlArg.span,
        "Do not call loopback, link-local metadata, or private RFC1918 hosts from endpoints.",
      );
      return;
    }

    if (
      endpoint !== undefined &&
      !endpoint.allowedEgressOrigins.includes(parsed.origin)
    ) {
      this.emit(
        "VRD-E604",
        "agentic_security",
        `Origin '${parsed.origin}' is not permitted by @egress_allow on endpoint '${endpoint.decl.name}'`,
        urlArg.span,
        `Add "${parsed.origin}" to @egress_allow([...]) or change the URL to an allowed origin.`,
      );
    }
  }
}

export function checkProgram(program: Program): CheckResult {
  const checker = new Checker();
  return checker.check(program);
}
