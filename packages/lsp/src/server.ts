import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import {
  compileWithResolver,
  createVerificationCache,
  parse,
  shutdownZ3,
  type CheckPipelineResult,
  type Declaration,
  type Diagnostic,
  type EndpointDecl,
  type Expr,
  type ExternFnDecl,
  type FieldDecl,
  type ModelDecl,
  type ModuleResolver,
  type Param,
  type PolicyDecl,
  type PredDecl,
  type SolverMode,
  type Span,
  type TypeExpr,
} from "@verdict-lang/compiler";
import {
  fsPathToUri,
  LspTransport,
  normalizeFsPathKey,
  uriToFsPath,
  type JsonRpcMessage,
  type LspCodeAction,
  type LspCompletionItem,
  type LspDiagnostic,
  type LspDocumentSymbol,
  type LspHover,
  type LspLocation,
  type LspPosition,
  type LspRange,
} from "./protocol.js";

export interface VerdictLspServerOptions {
  solver?: SolverMode;
  input?: Readable;
  output?: Writable;
  onExit?: (code: number) => void;
}

interface OpenDocument {
  uri: string;
  fsPath: string;
  key: string;
  text: string;
  version: number;
  generation: number;
  lastResult?: CheckPipelineResult;
}

const KNOWN_ANNOTATIONS: Array<{ name: string; detail: string; doc: string }> = [
  { name: "@pii", detail: "annotation", doc: "Marks a field as personally identifiable information; prevents raw logging and unauthorized exposure." },
  { name: "@secret", detail: "annotation", doc: "Marks a field as secret material; blocks logging and returning it from endpoints." },
  { name: "@untrusted", detail: "annotation", doc: "Marks an input parameter as untrusted data; requires sanitization before privileged sinks." },
  { name: "@ref", detail: "annotation", doc: "Declares a foreign-key reference to another model: `@ref(Model)`." },
  { name: "@unique", detail: "annotation", doc: "Emits a UNIQUE constraint on a model field or composite field list." },
  { name: "@index", detail: "annotation", doc: "Emits a database index on a model field or composite field list." },
  { name: "@rate_limit", detail: "annotation", doc: "Enforces endpoint rate limiting: `@rate_limit(max: N, per: \"1m\")`." },
  { name: "@human_only", detail: "annotation", doc: "Restricts an endpoint to human actors and rejects AI agent callers." },
  { name: "@agent_allowed", detail: "annotation", doc: "Permits AI agents to call an endpoint within scopes and budgets: `@agent_allowed(scopes: [...], maxTotal: N, per: \"1h\")`." },
  { name: "@require_approval", detail: "annotation", doc: "Requires an explicit approval guard before privileged writes, deletes, or HTTP calls." },
  { name: "@idempotent", detail: "annotation", doc: "Requires idempotency-key deduplication for mutating endpoints." },
  { name: "@egress_allow", detail: "annotation", doc: "Allowlists outbound HTTP origins for an endpoint: `@egress_allow([\"https://api.example.com\"])`." },
  { name: "@readonly", detail: "annotation", doc: "Marks an extern function as read-only (no side effects; permitted inside transactions without `VRD-W511` and does not trigger `@require_approval`)." },
  { name: "@pii_sink", detail: "annotation", doc: "Marks an extern function as a PII sink requiring at least one `@allow_pii` parameter; suppresses automatic `@pii` propagation onto the return value." },
  { name: "@allow_pii", detail: "annotation", doc: "Permits `@pii`-tainted arguments to pass into an extern function parameter." },
  { name: "@allow_untrusted", detail: "annotation", doc: "Permits `@untrusted`-tainted arguments to pass into an extern function parameter without `sanitize(...)`." },
];

const ANNOTATION_BY_NAME = new Map(KNOWN_ANNOTATIONS.map((a) => [a.name, a]));

const DB_METHODS: Array<{ name: string; detail: string }> = [
  { name: "get", detail: "(id: Id) -> Model" },
  { name: "find", detail: "(filter) -> Option<Model>" },
  { name: "findFirst", detail: "(filter, orderBy?) -> Option<Model>" },
  { name: "list", detail: "(filter?, pagination) -> List<Model>" },
  { name: "create", detail: "(data) -> Model" },
  { name: "update", detail: "(id: Id, data) -> Model" },
  { name: "increment", detail: "(id: Id, field, delta) -> Model" },
  { name: "delete", detail: "(id: Id) -> Void" },
];

const CLOCK_METHODS: Array<{ name: string; detail: string; doc: string }> = [
  { name: "now", detail: "() -> Int", doc: "Returns the trusted server Unix epoch timestamp in milliseconds." },
  { name: "nowSeconds", detail: "() -> Int", doc: "Returns the trusted server Unix epoch timestamp in seconds." },
];

const APPROVAL_METHODS: Array<{ name: string; detail: string; doc: string }> = [
  {
    name: "verify",
    detail: "(args: Object) -> Bool",
    doc: "Verifies a cryptographically signed, single-use `x-verdict-approval` token bound to this endpoint, actor, and sensitive arguments.",
  },
];

const KEYWORDS = [
  "model",
  "state",
  "pred",
  "policy",
  "endpoint",
  "extern",
  "fn",
  "import",
  "transaction",
  "guard",
  "transition",
  "return",
  "effects",
  "requires",
  "ensures",
];

const BUILTINS = ["sanitize", "redact", "anonymize", "project", "deny"];

const SYMBOL_KIND_CLASS = 5;
const SYMBOL_KIND_METHOD = 6;
const SYMBOL_KIND_FIELD = 8;
const SYMBOL_KIND_ENUM = 10;
const SYMBOL_KIND_FUNCTION = 12;

const COMPLETION_KIND_METHOD = 2;
const COMPLETION_KIND_FIELD = 5;
const COMPLETION_KIND_CLASS = 7;
const COMPLETION_KIND_KEYWORD = 14;
const COMPLETION_KIND_FUNCTION = 3;
const COMPLETION_KIND_EVENT = 23;

function spanToRange(span: Span): LspRange {
  const startLine = Math.max(0, span.startLine - 1);
  const startCol = Math.max(0, span.startCol - 1);
  const endLine = Math.max(startLine, span.endLine - 1);
  const endCol = endLine === startLine
    ? Math.max(startCol, span.endCol - 1)
    : Math.max(0, span.endCol - 1);
  return {
    start: { line: startLine, character: startCol },
    end: { line: endLine, character: endCol },
  };
}

function formatTypeExpr(type: TypeExpr): string {
  switch (type.kind) {
    case "NamedType":
      return type.name;
    case "DottedType":
      return type.parts.join(".");
    case "StateType":
      return `State<${type.variants.join(" | ")}>`;
    case "GenericType":
      return `${type.name}<${type.typeArgs.map(formatTypeExpr).join(", ")}>`;
    case "ObjectType":
      return `{ ${type.fields.map((f) => `${f.name}: ${formatTypeExpr(f.type)}`).join(", ")} }`;
  }
}

function formatParams(params: Param[]): string {
  return params
    .map((p) => {
      const anns =
        p.annotations !== undefined && p.annotations.length > 0
          ? `${p.annotations.map((a) => `@${a.name}`).join(" ")} `
          : "";
      const typed = p.type !== undefined ? `${p.name}: ${formatTypeExpr(p.type)}` : p.name;
      return `${anns}${typed}`;
    })
    .join(", ");
}

function formatExprSummary(expr: Expr): string {
  switch (expr.kind) {
    case "IntLit":
      return expr.raw;
    case "StringLit":
      return JSON.stringify(expr.value);
    case "BoolLit":
      return String(expr.value);
    case "NullLit":
      return "null";
    case "IdentExpr":
      return expr.name;
    case "UnaryExpr":
      return `${expr.op}${formatExprSummary(expr.operand)}`;
    case "BinaryExpr":
      return `${formatExprSummary(expr.left)} ${expr.op} ${formatExprSummary(expr.right)}`;
    case "MemberExpr":
      return `${formatExprSummary(expr.object)}.${expr.property}`;
    case "CallExpr":
      return `${formatExprSummary(expr.callee)}(${expr.args.map(formatExprSummary).join(", ")})`;
    case "IndexExpr":
      return `${formatExprSummary(expr.object)}[${formatExprSummary(expr.index)}]`;
    case "ListExpr":
      return `[${expr.elements.map(formatExprSummary).join(", ")}]`;
    case "ObjectExpr":
      return `{ ${expr.properties.map((p) => `${p.key}: ${formatExprSummary(p.value)}`).join(", ")} }`;
  }
}

function formatDiagnosticMessage(d: Diagnostic): string {
  const parts: string[] = [d.message];
  if (d.counterexample !== undefined) {
    const entries = Object.entries(d.counterexample);
    if (entries.length > 0) {
      parts.push(`Counterexample: ${entries.map(([k, v]) => `${k}=${v}`).join(", ")}`);
    }
  }
  if (d.fixHint.length > 0) {
    parts.push(`Hint: ${d.fixHint}`);
  }
  return parts.join("\n");
}

function toLspDiagnostic(d: Diagnostic): LspDiagnostic {
  return {
    range: spanToRange(d.span),
    severity: d.severity === "error" ? 1 : 2,
    code: d.code,
    source: "verdict",
    message: formatDiagnosticMessage(d),
    data: { code: d.code, fixHint: d.fixHint },
  };
}

function getLines(text: string): string[] {
  return text.split(/\r?\n/);
}

function getLine(text: string, line: number): string {
  const lines = getLines(text);
  return lines[line] ?? "";
}

function getWordOrAnnotationAt(
  text: string,
  pos: LspPosition,
): { token: string; range: LspRange } | undefined {
  const line = getLine(text, pos.line);
  if (line.length === 0) {
    return undefined;
  }
  let idx = Math.min(pos.character, line.length - 1);
  if (idx > 0 && !isWordChar(line.charAt(idx)) && isWordChar(line.charAt(idx - 1))) {
    idx -= 1;
  }
  if (!isWordChar(line.charAt(idx)) && line.charAt(idx) !== "@") {
    return undefined;
  }
  let start = idx;
  while (start > 0 && isWordChar(line.charAt(start - 1))) {
    start -= 1;
  }
  if (start > 0 && line.charAt(start - 1) === "@") {
    start -= 1;
  }
  let end = idx;
  if (line.charAt(end) === "@") {
    end += 1;
  }
  while (end < line.length && isWordChar(line.charAt(end))) {
    end += 1;
  }
  const token = line.slice(start, end);
  if (token.length === 0 || token === "@") {
    return undefined;
  }
  return {
    token,
    range: {
      start: { line: pos.line, character: start },
      end: { line: pos.line, character: end },
    },
  };
}

function isWordChar(ch: string): boolean {
  return /[A-Za-z0-9_]/.test(ch);
}

function formatModelHover(
  model: ModelDecl,
  policies: PolicyDecl[],
): string {
  const lines: string[] = [`\`\`\`verdict`, `model ${model.name}`];
  for (const field of model.fields) {
    lines.push(`  ${formatFieldSummary(field)}`);
  }
  lines.push(`\`\`\``);
  if (policies.length > 0) {
    const actions = policies.map((p) => p.action).join(", ");
    lines.push(`Policies: ${actions}`);
  }
  return lines.join("\n");
}

function formatFieldSummary(field: FieldDecl): string {
  const anns = field.annotations.map((a) => `@${a.name}`).join(" ");
  const prefix = anns.length > 0 ? `${anns} ` : "";
  const inv = field.invariant !== undefined ? " invariant ..." : "";
  return `${prefix}${field.name}: ${formatTypeExpr(field.type)}${inv}`;
}

function formatPredHover(pred: PredDecl): string {
  return `\`\`\`verdict\npred ${pred.name}(${formatParams(pred.params)})\n\`\`\``;
}

function formatExternFnHover(ext: ExternFnDecl): string {
  const lines: string[] = ["```verdict"];
  for (const ann of ext.annotations) {
    lines.push(`@${ann.name}`);
  }
  const ret = ext.returnType !== undefined ? ` -> ${formatTypeExpr(ext.returnType)}` : "";
  lines.push(`extern fn ${ext.name}(${formatParams(ext.params)})${ret}`);
  if (ext.requires.length > 0) {
    lines.push(`  requires { ${ext.requires.map(formatExprSummary).join(" && ")} }`);
  }
  lines.push("```");
  lines.push(
    "External function boundary (TCB). String/Id returns carry `@untrusted` taint and values are unconstrained in SMT.",
  );
  return lines.join("\n");
}

function formatEndpointHover(ep: EndpointDecl): string {
  const lines: string[] = ["```verdict"];
  for (const ann of ep.annotations) {
    lines.push(`@${ann.name}`);
  }
  const method = ep.method !== undefined ? `${ep.method} ` : "";
  const ret = ep.returnType !== undefined ? ` -> ${formatTypeExpr(ep.returnType)}` : "";
  lines.push(`endpoint ${method}${ep.name}(${formatParams(ep.params)})${ret}`);
  if (ep.effects.length > 0) {
    const effs = ep.effects
      .map((e) => {
        const name = e.path.join(".");
        return e.args.length > 0 ? `${name}(...)` : name;
      })
      .join(", ");
    lines.push(`  effects { ${effs} }`);
  }
  lines.push("```");
  return lines.join("\n");
}

function findDeclarationByName(
  declarations: Declaration[],
  name: string,
): ModelDecl | PredDecl | EndpointDecl | ExternFnDecl | undefined {
  for (const decl of declarations) {
    if (decl.kind === "ModelDecl" && decl.name === name) {
      return decl;
    }
    if (decl.kind === "PredDecl" && decl.name === name) {
      return decl;
    }
    if (decl.kind === "EndpointDecl" && decl.name === name) {
      return decl;
    }
    if (decl.kind === "ExternFnDecl" && decl.name === name) {
      return decl;
    }
  }
  return undefined;
}

function extractExternEffectNameAt(
  line: string,
  token: string,
  range: LspRange,
): string | undefined {
  if (token !== "extern") {
    return undefined;
  }
  const after = line.slice(range.end.character);
  const match = /^\.([A-Za-z_][A-Za-z0-9_]*)/.exec(after);
  return match?.[1];
}

function inferModelBindings(text: string): Map<string, string> {
  const bindings = new Map<string, string>();
  const re = /\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*db\.([A-Za-z_][A-Za-z0-9_]*)\./g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const varName = match[1];
    const modelName = match[2];
    if (varName !== undefined && modelName !== undefined) {
      bindings.set(varName, modelName);
    }
  }
  return bindings;
}

const MAX_REACHABLE_FILES = 64;
const ALLOWED_EFFECT_RE =
  /^(?:db\.(?:read|write|delete)\([A-Za-z_][A-Za-z0-9_]*\)|log\.write|http\.(?:get|post|put|patch|delete)|extern\.[A-Za-z_][A-Za-z0-9_]*)$/;

function collectReachableFiles(
  entryFsPath: string,
  resolver: ModuleResolver,
): Set<string> {
  const reachable = new Set<string>();
  const stack: string[] = [entryFsPath];

  while (stack.length > 0 && reachable.size < MAX_REACHABLE_FILES) {
    const current = stack.pop();
    if (current === undefined) {
      continue;
    }
    const key = normalizeFsPathKey(current);
    if (reachable.has(key)) {
      continue;
    }
    reachable.add(key);

    let source: string;
    try {
      source = resolver.read(current);
    } catch {
      continue;
    }
    const parsed = parse(source, current);
    if (parsed.program.imports === undefined) {
      continue;
    }
    for (const imp of parsed.program.imports) {
      try {
        stack.push(resolver.resolve(current, imp.path));
      } catch {
        continue;
      }
    }
  }

  return reachable;
}

function offsetToPosition(text: string, offset: number): LspPosition {
  let line = 0;
  let col = 0;
  const limit = Math.min(offset, text.length);
  for (let i = 0; i < limit; i += 1) {
    const ch = text.charCodeAt(i);
    if (ch === 10) {
      line += 1;
      col = 0;
    } else if (ch !== 13) {
      col += 1;
    }
  }
  return { line, character: col };
}

function lineStartOffset(text: string, targetLine: number): number {
  let line = 0;
  if (targetLine <= 0) {
    return 0;
  }
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      if (line === targetLine) {
        return i + 1;
      }
    }
  }
  return text.length;
}

function buildMissingEffectEdit(
  text: string,
  enclosingEndpoint: EndpointDecl | undefined,
  missingEffect: string,
): { range: LspRange; newText: string } | undefined {
  const searchStart =
    enclosingEndpoint !== undefined
      ? lineStartOffset(text, Math.max(0, enclosingEndpoint.span.startLine - 1))
      : 0;
  const searchEnd =
    enclosingEndpoint !== undefined && enclosingEndpoint.body.length > 0
      ? lineStartOffset(text, Math.max(0, enclosingEndpoint.body[0]!.span.startLine - 1))
      : enclosingEndpoint !== undefined
        ? lineStartOffset(text, enclosingEndpoint.span.endLine)
        : text.length;

  const slice = text.slice(searchStart, Math.max(searchStart, searchEnd));
  const effectsMatch = /\beffects\s*\{([^}]*)\}/.exec(slice);
  if (effectsMatch === null || effectsMatch[1] === undefined) {
    return undefined;
  }

  const inner = effectsMatch[1];
  const openBraceOffset = searchStart + effectsMatch.index + effectsMatch[0].indexOf("{");
  const closeBraceOffset = openBraceOffset + 1 + inner.length;

  if (inner.trim().length === 0) {
    const pos = offsetToPosition(text, closeBraceOffset);
    return {
      range: { start: pos, end: pos },
      newText: missingEffect,
    };
  }

  const trimmedEnd = inner.trimEnd().length;
  const insertOffset = openBraceOffset + 1 + trimmedEnd;
  const pos = offsetToPosition(text, insertOffset);
  return {
    range: { start: pos, end: pos },
    newText: `, ${missingEffect}`,
  };
}

function extractOptionalVarName(line: string, range: LspRange): string | undefined {
  const slice = line.slice(range.start.character, range.end.character);
  const sliceMember = /^([A-Za-z_][A-Za-z0-9_]*)\./.exec(slice);
  if (sliceMember?.[1] !== undefined) {
    return sliceMember[1];
  }
  const sliceIdent = /^([A-Za-z_][A-Za-z0-9_]*)$/.exec(slice);
  if (sliceIdent?.[1] !== undefined) {
    return sliceIdent[1];
  }
  const lineMember = /\b([A-Za-z_][A-Za-z0-9_]*)\.[A-Za-z_][A-Za-z0-9_]*/.exec(line);
  if (lineMember?.[1] !== undefined) {
    return lineMember[1];
  }
  return undefined;
}

function scanTextContext(
  text: string,
  position: LspPosition,
): { depth: number; inEffects: boolean } {
  const targetOffset = Math.min(
    text.length,
    lineStartOffset(text, position.line) + position.character,
  );
  let i = 0;
  let depth = 0;
  let inEffectsDepth = -1;
  let pendingEffects = false;

  while (i < targetOffset) {
    const ch = text.charAt(i);
    const next = text.charAt(i + 1);
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < targetOffset && text.charAt(i) !== "\n") {
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (
        i < targetOffset &&
        !(text.charAt(i) === "*" && text.charAt(i + 1) === "/")
      ) {
        i += 1;
      }
      i += 2;
      continue;
    }
    if (ch === '"') {
      i += 1;
      while (i < targetOffset) {
        if (text.charAt(i) === "\\") {
          i += 2;
          continue;
        }
        if (text.charAt(i) === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (isWordChar(ch)) {
      const start = i;
      while (i < targetOffset && isWordChar(text.charAt(i))) {
        i += 1;
      }
      const word = text.slice(start, i);
      if (word === "effects" && depth === 0) {
        pendingEffects = true;
      } else if (depth === 0) {
        pendingEffects = false;
      }
      continue;
    }
    if (ch === "{") {
      depth += 1;
      if (pendingEffects) {
        inEffectsDepth = depth;
        pendingEffects = false;
      }
    } else if (ch === "}") {
      if (depth === inEffectsDepth) {
        inEffectsDepth = -1;
      }
      depth = Math.max(0, depth - 1);
      pendingEffects = false;
    }
    i += 1;
  }

  return { depth, inEffects: inEffectsDepth !== -1 };
}

function declarationToSymbol(decl: Declaration): LspDocumentSymbol {
  const range = spanToRange(decl.span);
  const selectionRange: LspRange = {
    start: range.start,
    end: range.start,
  };

  switch (decl.kind) {
    case "ModelDecl": {
      const children: LspDocumentSymbol[] = decl.fields.map((f) => {
        const fRange = spanToRange(f.span);
        return {
          name: f.name,
          detail: formatTypeExpr(f.type),
          kind: SYMBOL_KIND_FIELD,
          range: fRange,
          selectionRange: { start: fRange.start, end: fRange.start },
        };
      });
      return {
        name: decl.name,
        kind: SYMBOL_KIND_CLASS,
        range,
        selectionRange,
        children,
      };
    }
    case "StateDecl":
      return {
        name: `${decl.modelName}.${decl.fieldName}`,
        kind: SYMBOL_KIND_ENUM,
        range,
        selectionRange,
      };
    case "PolicyDecl":
      return {
        name: `${decl.modelName}.${decl.action}`,
        kind: SYMBOL_KIND_METHOD,
        range,
        selectionRange,
      };
    case "PredDecl":
      return {
        name: decl.name,
        detail: `(${formatParams(decl.params)})`,
        kind: SYMBOL_KIND_FUNCTION,
        range,
        selectionRange,
      };
    case "EndpointDecl": {
      const method = decl.method !== undefined ? `${decl.method} ` : "";
      const ret = decl.returnType !== undefined ? ` -> ${formatTypeExpr(decl.returnType)}` : "";
      return {
        name: decl.name,
        detail: `${method}(${formatParams(decl.params)})${ret}`,
        kind: SYMBOL_KIND_METHOD,
        range,
        selectionRange,
      };
    }
    case "ExternFnDecl": {
      const ret = decl.returnType !== undefined ? ` -> ${formatTypeExpr(decl.returnType)}` : "";
      return {
        name: decl.name,
        detail: `(${formatParams(decl.params)})${ret}`,
        kind: SYMBOL_KIND_FUNCTION,
        range,
        selectionRange,
      };
    }
  }
}

export function createVerdictLspServer(options?: VerdictLspServerOptions): {
  transport: LspTransport;
  start: () => void;
  close: () => Promise<void>;
} {
  const solver: SolverMode = options?.solver ?? "builtin";
  const input = options?.input ?? process.stdin;
  const output = options?.output ?? process.stdout;
  const onExit = options?.onExit ?? ((code: number) => {
    process.exit(code);
  });

  const transport = new LspTransport(input, output);
  const documents = new Map<string, OpenDocument>();
  const cache = createVerificationCache();
  let initialized = false;
  let shutdownReceived = false;
  let workspaceRoots: string[] = [];

  const MAX_MODULE_BYTES = 2 * 1024 * 1024;

  function canonicalizeDir(dirPath: string): string {
    const resolved = path.resolve(dirPath);
    try {
      return existsSync(resolved) ? realpathSync(resolved) : resolved;
    } catch {
      return resolved;
    }
  }

  function isWithinAnyRoot(targetPath: string, roots: string[]): boolean {
    const abs = path.resolve(targetPath);
    const normAbs = process.platform === "win32" ? abs.toLowerCase() : abs;
    for (const root of roots) {
      const normRoot = process.platform === "win32" ? root.toLowerCase() : root;
      const rel = path.relative(normRoot, normAbs);
      if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
        return true;
      }
    }
    return false;
  }

  function createConfinedResolver(entryDir: string): ModuleResolver {
    const roots = workspaceRoots.length > 0 ? workspaceRoots : [canonicalizeDir(entryDir)];
    return {
      resolve(fromFile: string, specifier: string): string {
        if (!specifier.toLowerCase().endsWith(".vrd")) {
          throw new Error("Only '.vrd' module imports are allowed");
        }
        const candidate = path.resolve(path.dirname(fromFile), specifier);
        if (!isWithinAnyRoot(candidate, roots)) {
          throw new Error("Module import escapes workspace root");
        }
        return candidate;
      },
      read(resolvedFile: string): string {
        if (!isWithinAnyRoot(resolvedFile, roots)) {
          throw new Error("Module import escapes workspace root");
        }
        const openDoc = documents.get(normalizeFsPathKey(resolvedFile));
        if (openDoc !== undefined) {
          return openDoc.text;
        }
        const real = realpathSync(resolvedFile);
        if (!isWithinAnyRoot(real, roots)) {
          throw new Error("Module import escapes workspace root");
        }
        if (!real.toLowerCase().endsWith(".vrd")) {
          throw new Error("Only '.vrd' module imports are allowed");
        }
        const stat = statSync(real);
        if (!stat.isFile() || stat.size > MAX_MODULE_BYTES) {
          throw new Error("Module file is not a readable regular file within size limit");
        }
        return readFileSync(real, "utf8");
      },
    };
  }

  async function validateDocument(doc: OpenDocument): Promise<void> {
    const gen = doc.generation + 1;
    doc.generation = gen;
    const resolver = createConfinedResolver(path.dirname(doc.fsPath));
    const result = await compileWithResolver(doc.fsPath, resolver, {
      solver,
      cache,
    });
    if (doc.generation !== gen || !documents.has(doc.key)) {
      return;
    }
    doc.lastResult = result;
    const diagnostics = result.diagnostics
      .filter((d) => normalizeFsPathKey(d.span.file) === doc.key)
      .map(toLspDiagnostic);
    transport.notify("textDocument/publishDiagnostics", {
      uri: doc.uri,
      diagnostics,
    });
  }

  async function validateWithDependents(changedDoc: OpenDocument): Promise<void> {
    await validateDocument(changedDoc);
    const others = Array.from(documents.values()).filter((d) => d.key !== changedDoc.key);
    for (const other of others) {
      const resolver = createConfinedResolver(path.dirname(other.fsPath));
      const reachable = collectReachableFiles(other.fsPath, resolver);
      if (reachable.has(changedDoc.key)) {
        await validateDocument(other);
      }
    }
  }

  function getDeclarations(doc: OpenDocument): Declaration[] {
    if (doc.lastResult !== undefined) {
      return doc.lastResult.program.declarations;
    }
    return parse(doc.text, doc.fsPath).program.declarations;
  }

  function handleHover(params: { textDocument?: { uri?: string }; position?: LspPosition }): LspHover | null {
    const uri = params.textDocument?.uri;
    const position = params.position;
    if (typeof uri !== "string" || position === undefined) {
      return null;
    }
    const doc = documents.get(normalizeFsPathKey(uriToFsPath(uri)));
    if (doc === undefined) {
      return null;
    }
    const hit = getWordOrAnnotationAt(doc.text, position);
    if (hit === undefined) {
      return null;
    }

    if (hit.token.startsWith("@")) {
      const ann = ANNOTATION_BY_NAME.get(hit.token);
      if (ann === undefined) {
        return null;
      }
      return {
        contents: {
          kind: "markdown",
          value: `**${ann.name}**\n\n${ann.doc}`,
        },
        range: hit.range,
      };
    }

    const declarations = getDeclarations(doc);
    const line = getLine(doc.text, position.line);
    const externEffectTarget = extractExternEffectNameAt(line, hit.token, hit.range);
    const decl =
      externEffectTarget !== undefined
        ? declarations.find(
            (d): d is ExternFnDecl =>
              d.kind === "ExternFnDecl" && d.name === externEffectTarget,
          )
        : findDeclarationByName(declarations, hit.token);
    if (decl === undefined) {
      const beforeToken = line.slice(0, hit.range.start.character);
      if (hit.token === "clock") {
        return {
          contents: {
            kind: "markdown",
            value:
              "**`clock`**\n\nTrusted server-side clock namespace.\n\n- `clock.now(): Int` — Unix epoch in milliseconds\n- `clock.nowSeconds(): Int` — Unix epoch in seconds",
          },
          range: hit.range,
        };
      }
      if (/\bclock\.$/.test(beforeToken)) {
        const method = CLOCK_METHODS.find((m) => m.name === hit.token);
        if (method !== undefined) {
          return {
            contents: {
              kind: "markdown",
              value: `\`\`\`verdict\nclock.${method.name}${method.detail}\n\`\`\`\n\n${method.doc}`,
            },
            range: hit.range,
          };
        }
      }
      if (hit.token === "approval") {
        return {
          contents: {
            kind: "markdown",
            value:
              "**`approval`**\n\nCryptographic human-approval verification namespace.\n\n- `approval.verify({ ... }): Bool` — verifies a signed single-use `x-verdict-approval` token bound to this endpoint, actor, and arguments.",
          },
          range: hit.range,
        };
      }
      if (/\bapproval\.$/.test(beforeToken)) {
        const method = APPROVAL_METHODS.find((m) => m.name === hit.token);
        if (method !== undefined) {
          return {
            contents: {
              kind: "markdown",
              value: `\`\`\`verdict\napproval.${method.name}${method.detail}\n\`\`\`\n\n${method.doc}`,
            },
            range: hit.range,
          };
        }
      }
      return null;
    }

    if (decl.kind === "ModelDecl") {
      const policies = declarations.filter(
        (d): d is PolicyDecl => d.kind === "PolicyDecl" && d.modelName === decl.name,
      );
      return {
        contents: {
          kind: "markdown",
          value: formatModelHover(decl, policies),
        },
        range: hit.range,
      };
    }

    if (decl.kind === "PredDecl") {
      return {
        contents: {
          kind: "markdown",
          value: formatPredHover(decl),
        },
        range: hit.range,
      };
    }

    if (decl.kind === "ExternFnDecl") {
      return {
        contents: {
          kind: "markdown",
          value: formatExternFnHover(decl),
        },
        range: hit.range,
      };
    }

    return {
      contents: {
        kind: "markdown",
        value: formatEndpointHover(decl),
      },
      range: hit.range,
    };
  }

  function handleCompletion(params: { textDocument?: { uri?: string }; position?: LspPosition }): LspCompletionItem[] {
    const uri = params.textDocument?.uri;
    const position = params.position;
    if (typeof uri !== "string" || position === undefined) {
      return [];
    }
    const doc = documents.get(normalizeFsPathKey(uriToFsPath(uri)));
    if (doc === undefined) {
      return [];
    }
    const prefix = getLine(doc.text, position.line).slice(0, position.character);

    if (/@[A-Za-z0-9_]*$/.test(prefix)) {
      return KNOWN_ANNOTATIONS.map((a) => ({
        label: a.name,
        kind: COMPLETION_KIND_EVENT,
        detail: a.detail,
        documentation: a.doc,
        insertText: a.name.slice(1),
      }));
    }

    if (/\bdb\.[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_]*$/.test(prefix)) {
      return DB_METHODS.map((m) => ({
        label: m.name,
        kind: COMPLETION_KIND_METHOD,
        detail: m.detail,
      }));
    }

    if (/\bdb\.[A-Za-z0-9_]*$/.test(prefix)) {
      const modelNames = collectModelNames(doc);
      return modelNames.map((name) => ({
        label: name,
        kind: COMPLETION_KIND_CLASS,
        detail: "model",
      }));
    }

    if (/\bclock\.[A-Za-z0-9_]*$/.test(prefix)) {
      return CLOCK_METHODS.map((m) => ({
        label: m.name,
        kind: COMPLETION_KIND_METHOD,
        detail: m.detail,
        documentation: m.doc,
      }));
    }

    if (/\bapproval\.[A-Za-z0-9_]*$/.test(prefix)) {
      return APPROVAL_METHODS.map((m) => ({
        label: m.name,
        kind: COMPLETION_KIND_METHOD,
        detail: m.detail,
        documentation: m.doc,
      }));
    }

    const externFns = getDeclarations(doc).filter(
      (d): d is ExternFnDecl => d.kind === "ExternFnDecl",
    );

    if (/\bextern\.[A-Za-z0-9_]*$/.test(prefix)) {
      return externFns.map((ext) => ({
        label: ext.name,
        kind: COMPLETION_KIND_FUNCTION,
        detail: `(${formatParams(ext.params)})${ext.returnType !== undefined ? ` -> ${formatTypeExpr(ext.returnType)}` : ""}`,
        documentation: "Declared extern function effect.",
      }));
    }

    const ctx = scanTextContext(doc.text, position);
    if (ctx.inEffects) {
      return externFns.map((ext) => ({
        label: `extern.${ext.name}`,
        kind: COMPLETION_KIND_EVENT,
        detail: "extern fn effect",
        documentation: `Declares side effect for extern function '${ext.name}'.`,
      }));
    }

    const memberMatch = /([A-Za-z_][A-Za-z0-9_]*)\.[A-Za-z0-9_]*$/.exec(prefix);
    if (memberMatch?.[1] !== undefined) {
      const ident = memberMatch[1];
      const fields = collectModelFieldsForIdent(doc, ident);
      if (fields !== undefined) {
        return fields;
      }
    }

    const topLevelSnippets: LspCompletionItem[] =
      ctx.depth === 0
        ? [
            {
              label: "extern fn",
              kind: COMPLETION_KIND_KEYWORD,
              detail: "snippet",
              insertText: "extern fn ${1:name}(${2:param: String}) -> ${3:Int}",
              documentation: "Declares a typed external function boundary (TCB).",
            },
          ]
        : [];

    const bodyExternItems: LspCompletionItem[] =
      ctx.depth > 0
        ? externFns.map((ext) => ({
            label: ext.name,
            kind: COMPLETION_KIND_FUNCTION,
            detail: `extern fn (${formatParams(ext.params)})${ext.returnType !== undefined ? ` -> ${formatTypeExpr(ext.returnType)}` : ""}`,
            documentation: "Declared external function.",
          }))
        : [];

    return [
      ...topLevelSnippets,
      ...KEYWORDS.map((kw) => ({ label: kw, kind: COMPLETION_KIND_KEYWORD })),
      ...BUILTINS.map((fn) => ({ label: fn, kind: COMPLETION_KIND_FUNCTION })),
      ...bodyExternItems,
      {
        label: "clock",
        kind: COMPLETION_KIND_CLASS,
        detail: "namespace",
        documentation: "Trusted server-side clock (`clock.now()`, `clock.nowSeconds()`).",
      },
      {
        label: "approval",
        kind: COMPLETION_KIND_CLASS,
        detail: "namespace",
        documentation: "Cryptographic approval verification (`approval.verify({ ... })`).",
      },
    ];
  }

  function collectModelNames(doc: OpenDocument): string[] {
    if (doc.lastResult !== undefined && doc.lastResult.checked.models.size > 0) {
      return Array.from(doc.lastResult.checked.models.keys());
    }
    return getDeclarations(doc)
      .filter((d): d is ModelDecl => d.kind === "ModelDecl")
      .map((d) => d.name);
  }

  function collectModelFieldsForIdent(
    doc: OpenDocument,
    ident: string,
  ): LspCompletionItem[] | undefined {
    const declarations = getDeclarations(doc);
    const modelMap = new Map<string, ModelDecl>();
    for (const decl of declarations) {
      if (decl.kind === "ModelDecl") {
        modelMap.set(decl.name, decl);
      }
    }
    const bindings = inferModelBindings(doc.text);
    const modelName = modelMap.has(ident) ? ident : bindings.get(ident);
    if (modelName === undefined) {
      return undefined;
    }
    const modelDecl = modelMap.get(modelName);
    if (modelDecl === undefined) {
      return undefined;
    }
    return modelDecl.fields.map((f) => ({
      label: f.name,
      kind: COMPLETION_KIND_FIELD,
      detail: formatTypeExpr(f.type),
    }));
  }

  function handleDefinition(params: { textDocument?: { uri?: string }; position?: LspPosition }): LspLocation | null {
    const uri = params.textDocument?.uri;
    const position = params.position;
    if (typeof uri !== "string" || position === undefined) {
      return null;
    }
    const doc = documents.get(normalizeFsPathKey(uriToFsPath(uri)));
    if (doc === undefined) {
      return null;
    }
    const hit = getWordOrAnnotationAt(doc.text, position);
    if (hit === undefined || hit.token.startsWith("@")) {
      return null;
    }
    const declarations = getDeclarations(doc);
    const line = getLine(doc.text, position.line);
    const externEffectTarget = extractExternEffectNameAt(line, hit.token, hit.range);
    const decl =
      externEffectTarget !== undefined
        ? declarations.find(
            (d): d is ExternFnDecl =>
              d.kind === "ExternFnDecl" && d.name === externEffectTarget,
          )
        : findDeclarationByName(declarations, hit.token);
    if (decl === undefined) {
      return null;
    }
    return {
      uri: fsPathToUri(decl.span.file),
      range: spanToRange(decl.span),
    };
  }

  function handleDocumentSymbol(params: { textDocument?: { uri?: string } }): LspDocumentSymbol[] {
    const uri = params.textDocument?.uri;
    if (typeof uri !== "string") {
      return [];
    }
    const doc = documents.get(normalizeFsPathKey(uriToFsPath(uri)));
    if (doc === undefined) {
      return [];
    }
    const declarations = getDeclarations(doc);
    return declarations
      .filter((d) => normalizeFsPathKey(d.span.file) === doc.key)
      .map(declarationToSymbol);
  }

  function handleCodeAction(params: {
    textDocument?: { uri?: string };
    context?: { diagnostics?: LspDiagnostic[] };
  }): LspCodeAction[] {
    const uri = params.textDocument?.uri;
    const diagnostics = params.context?.diagnostics;
    if (typeof uri !== "string" || diagnostics === undefined || diagnostics.length === 0) {
      return [];
    }
    const doc = documents.get(normalizeFsPathKey(uriToFsPath(uri)));
    if (doc === undefined) {
      return [];
    }

    const actions: LspCodeAction[] = [];
    const lines = getLines(doc.text);
    const localEndpoints = getDeclarations(doc).filter(
      (d): d is EndpointDecl =>
        d.kind === "EndpointDecl" && normalizeFsPathKey(d.span.file) === doc.key,
    );

    for (const diag of diagnostics) {
      const code = String(diag.code ?? "");

      if (code === "VRD-E602") {
        if (diag.message.includes("Invalid @rate_limit")) {
          continue;
        }
        const targetLine = diag.range.start.line;
        const lineText = lines[targetLine] ?? "";
        const indent = /^\s*/.exec(lineText)?.[0] ?? "";
        actions.push({
          title: 'Add @rate_limit(max: 60, per: "1m")',
          kind: "quickfix",
          diagnostics: [diag],
          edit: {
            changes: {
              [doc.uri]: [
                {
                  range: {
                    start: { line: targetLine, character: 0 },
                    end: { line: targetLine, character: 0 },
                  },
                  newText: `${indent}@rate_limit(max: 60, per: "1m")\n`,
                },
              ],
            },
          },
        });
        continue;
      }

      if (code === "VRD-E106") {
        const targetLine = diag.range.start.line;
        const lineText = lines[targetLine] ?? "";
        const varName = extractOptionalVarName(lineText, diag.range);
        if (varName === undefined) {
          continue;
        }
        const indent = /^\s*/.exec(lineText)?.[0] ?? "";
        actions.push({
          title: `Add guard ${varName} != null else deny(404)`,
          kind: "quickfix",
          diagnostics: [diag],
          edit: {
            changes: {
              [doc.uri]: [
                {
                  range: {
                    start: { line: targetLine, character: 0 },
                    end: { line: targetLine, character: 0 },
                  },
                  newText: `${indent}guard ${varName} != null else deny(404)\n`,
                },
              ],
            },
          },
        });
        continue;
      }

      if (code === "VRD-E510") {
        const match =
          /Undeclared effect '([^']+)'/.exec(diag.message) ??
          /'([^']+)'/.exec(diag.message);
        const missingEffect = match?.[1];
        if (missingEffect === undefined || !ALLOWED_EFFECT_RE.test(missingEffect)) {
          continue;
        }
        const line1 = diag.range.start.line + 1;
        const enclosing = localEndpoints.find(
          (ep) => ep.span.startLine <= line1 && line1 <= ep.span.endLine,
        );
        if (enclosing === undefined) {
          continue;
        }
        const edit = buildMissingEffectEdit(doc.text, enclosing, missingEffect);
        if (edit === undefined) {
          continue;
        }
        actions.push({
          title: `Add effect '${missingEffect}'`,
          kind: "quickfix",
          diagnostics: [diag],
          edit: {
            changes: {
              [doc.uri]: [edit],
            },
          },
        });
        continue;
      }

      if (code === "VRD-E103") {
        const match = /use "([A-Za-z_][A-Za-z0-9_]*)" instead of \1\b/.exec(diag.message);
        const variant = match?.[1];
        if (variant !== undefined) {
          actions.push({
            title: `Quote state variant as "${variant}"`,
            kind: "quickfix",
            diagnostics: [diag],
            edit: {
              changes: {
                [doc.uri]: [
                  {
                    range: diag.range,
                    newText: `"${variant}"`,
                  },
                ],
              },
            },
          });
        }
        continue;
      }

      if (code === "VRD-E607") {
        const targetLine = diag.range.start.line;
        const lineText = lines[targetLine] ?? "";
        const indent = /^\s*/.exec(lineText)?.[0] ?? "";
        const hasOffset = /offset/i.test(diag.message);
        const hasLimit = /limit/i.test(diag.message);
        const guardExpr =
          hasOffset && !hasLimit
            ? "offset >= 0"
            : hasLimit && !hasOffset
              ? "limit >= 1 && limit <= 100"
              : "limit >= 1 && limit <= 100 && offset >= 0";
        actions.push({
          title: `Add guard ${guardExpr} else deny(400)`,
          kind: "quickfix",
          diagnostics: [diag],
          edit: {
            changes: {
              [doc.uri]: [
                {
                  range: {
                    start: { line: targetLine, character: 0 },
                    end: { line: targetLine, character: 0 },
                  },
                  newText: `${indent}guard ${guardExpr} else deny(400)\n`,
                },
              ],
            },
          },
        });
      }
    }

    return actions;
  }

  async function handleMessage(msg: JsonRpcMessage): Promise<void> {
    const method = msg.method;
    if (method === undefined) {
      return;
    }
    const id = msg.id;
    const params = (msg.params ?? {}) as Record<string, unknown>;

    try {
      if (method === "initialize") {
        if (initialized) {
          if (id !== undefined) {
            transport.respondError(id, -32600, "Server is already initialized");
          }
          return;
        }
        initialized = true;
        const extractedRoots: string[] = [];
        const seenRoots = new Set<string>();
        const addRoot = (raw: string, isUri: boolean): void => {
          try {
            const fsPath = isUri ? uriToFsPath(raw) : raw;
            const canonical = canonicalizeDir(fsPath);
            const key = normalizeFsPathKey(canonical);
            if (!seenRoots.has(key)) {
              seenRoots.add(key);
              extractedRoots.push(canonical);
            }
          } catch {
            return;
          }
        };
        if (Array.isArray(params.workspaceFolders)) {
          for (const folder of params.workspaceFolders as Array<{ uri?: unknown }>) {
            if (typeof folder?.uri === "string") {
              addRoot(folder.uri, true);
            }
          }
        }
        if (extractedRoots.length === 0 && typeof params.rootUri === "string") {
          addRoot(params.rootUri, true);
        }
        if (
          extractedRoots.length === 0 &&
          typeof params.rootPath === "string" &&
          params.rootPath.trim().length > 0
        ) {
          addRoot(params.rootPath, false);
        }
        workspaceRoots = extractedRoots;

        if (id !== undefined) {
          transport.respond(id, {
            capabilities: {
              textDocumentSync: 1,
              hoverProvider: true,
              completionProvider: { triggerCharacters: ["@", "."] },
              definitionProvider: true,
              documentSymbolProvider: true,
              codeActionProvider: true,
            },
            serverInfo: {
              name: "verdict-lsp",
              version: "0.8.0",
            },
          });
        }
        return;
      }

      if (method === "initialized") {
        return;
      }

      if (method === "shutdown") {
        shutdownReceived = true;
        if (id !== undefined) {
          transport.respond(id, null);
        }
        return;
      }

      if (method === "exit") {
        transport.close();
        await shutdownZ3();
        onExit(shutdownReceived ? 0 : 1);
        return;
      }

      if (method === "textDocument/didOpen") {
        const textDocument = params.textDocument as
          | { uri?: unknown; text?: unknown; version?: unknown }
          | undefined;
        if (typeof textDocument?.uri !== "string" || typeof textDocument.text !== "string") {
          return;
        }
        const fsPath = uriToFsPath(textDocument.uri);
        const key = normalizeFsPathKey(fsPath);
        const doc: OpenDocument = {
          uri: textDocument.uri,
          fsPath,
          key,
          text: textDocument.text,
          version: typeof textDocument.version === "number" ? textDocument.version : 0,
          generation: 0,
        };
        documents.set(key, doc);
        await validateWithDependents(doc);
        return;
      }

      if (method === "textDocument/didChange") {
        const textDocument = params.textDocument as
          | { uri?: unknown; version?: unknown }
          | undefined;
        const changes = params.contentChanges as Array<{ text?: unknown }> | undefined;
        if (typeof textDocument?.uri !== "string" || changes === undefined || changes.length === 0) {
          return;
        }
        const latest = changes[changes.length - 1];
        if (typeof latest?.text !== "string") {
          return;
        }
        const key = normalizeFsPathKey(uriToFsPath(textDocument.uri));
        const doc = documents.get(key);
        if (doc === undefined) {
          return;
        }
        doc.text = latest.text;
        if (typeof textDocument.version === "number") {
          doc.version = textDocument.version;
        }
        await validateWithDependents(doc);
        return;
      }

      if (method === "textDocument/didSave") {
        const textDocument = params.textDocument as { uri?: unknown } | undefined;
        if (typeof textDocument?.uri !== "string") {
          return;
        }
        const key = normalizeFsPathKey(uriToFsPath(textDocument.uri));
        const doc = documents.get(key);
        if (doc === undefined) {
          return;
        }
        if (typeof params.text === "string") {
          doc.text = params.text;
        }
        await validateWithDependents(doc);
        return;
      }

      if (method === "textDocument/didClose") {
        const textDocument = params.textDocument as { uri?: unknown } | undefined;
        if (typeof textDocument?.uri !== "string") {
          return;
        }
        const key = normalizeFsPathKey(uriToFsPath(textDocument.uri));
        documents.delete(key);
        transport.notify("textDocument/publishDiagnostics", {
          uri: textDocument.uri,
          diagnostics: [],
        });
        return;
      }

      if (method === "textDocument/hover") {
        if (id !== undefined) {
          transport.respond(
            id,
            handleHover(params as { textDocument?: { uri?: string }; position?: LspPosition }),
          );
        }
        return;
      }

      if (method === "textDocument/completion") {
        if (id !== undefined) {
          transport.respond(
            id,
            handleCompletion(params as { textDocument?: { uri?: string }; position?: LspPosition }),
          );
        }
        return;
      }

      if (method === "textDocument/definition") {
        if (id !== undefined) {
          transport.respond(
            id,
            handleDefinition(params as { textDocument?: { uri?: string }; position?: LspPosition }),
          );
        }
        return;
      }

      if (method === "textDocument/documentSymbol") {
        if (id !== undefined) {
          transport.respond(
            id,
            handleDocumentSymbol(params as { textDocument?: { uri?: string } }),
          );
        }
        return;
      }

      if (method === "textDocument/codeAction") {
        if (id !== undefined) {
          transport.respond(
            id,
            handleCodeAction(
              params as {
                textDocument?: { uri?: string };
                context?: { diagnostics?: LspDiagnostic[] };
              },
            ),
          );
        }
        return;
      }

      if (id !== undefined) {
        transport.respondError(id, -32601, `Method not found: ${method}`);
      }
    } catch (err: unknown) {
      if (id !== undefined) {
        transport.respondError(
          id,
          -32603,
          err instanceof Error ? err.message : String(err),
        );
      }
    }
  }

  transport.onMessage(handleMessage);

  return {
    transport,
    start(): void {
      transport.start();
    },
    async close(): Promise<void> {
      transport.close();
      await shutdownZ3();
    },
  };
}

export function startVerdictLspServer(options?: VerdictLspServerOptions): {
  transport: LspTransport;
  start: () => void;
  close: () => Promise<void>;
} {
  const server = createVerdictLspServer(options);
  server.start();
  return server;
}
