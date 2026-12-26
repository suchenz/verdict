import type {
  Annotation,
  EffectDecl,
  EndpointDecl,
  Expr,
  ExternFnDecl,
  FieldDecl,
  ModelDecl,
  Param,
  PolicyDecl,
  PredDecl,
  Program,
  StateDecl,
  TypeExpr,
} from "./ast.js";
import type { Diagnostic, Span } from "./diagnostics.js";

export interface CanonicalField {
  name: string;
  type: string;
  annotations: string[];
  invariant: string | null;
}

export interface CanonicalModel {
  name: string;
  annotations: string[];
  fields: CanonicalField[];
}

export interface CanonicalState {
  modelName: string;
  fieldName: string;
  transitions: Array<{ from: string; to: string[] }>;
}

export interface CanonicalPolicy {
  modelName: string;
  action: string;
  params: Array<{ name: string; type: string | null }>;
  body: string;
}

export interface CanonicalPred {
  name: string;
  params: Array<{ name: string; type: string | null }>;
  body: string;
}

export interface CanonicalEndpoint {
  name: string;
  method: string | null;
  annotations: string[];
  params: Array<{ name: string; type: string | null }>;
  returnType: string | null;
  effects: string[];
  requires: string[];
  ensures: string[];
}

export interface CanonicalExternParam {
  name: string;
  type: string;
  annotations: string[];
}

export interface CanonicalExternFn {
  name: string;
  annotations: string[];
  params: CanonicalExternParam[];
  returnType: string | null;
  requires: string[];
}

export interface CanonicalSpec {
  models: CanonicalModel[];
  states: CanonicalState[];
  policies: CanonicalPolicy[];
  endpoints: CanonicalEndpoint[];
  preds?: CanonicalPred[];
  externFns?: CanonicalExternFn[];
}

export interface SpecLockFile {
  version: "0.2.0" | "0.3.0" | "0.4.0" | "0.5.0" | "0.6.0" | "0.7.0" | "0.8.0";
  file: string;
  hash: string;
  scope?: "full" | "policy";
  spec: CanonicalSpec;
}

const SPEC_TAMPER_CODE = "VRD-E701";
const SPEC_TAMPER_HINT =
  "Restore the locked specification rule or have a human reviewer re-run 'verdict lock <file>' after approving the spec change.";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

export function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15] ?? 0;
      const w2 = w[i - 2] ?? 0;
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, "0"))
    .join("");
}

function cmpStr(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function assertNever(value: never): never {
  throw new Error(`Unhandled AST node: ${JSON.stringify(value)}`);
}

function serializeType(type: TypeExpr): string {
  switch (type.kind) {
    case "NamedType":
      return type.name;
    case "DottedType":
      return type.parts.join(".");
    case "StateType":
      return `State<${type.variants.join(" | ")}>`;
    case "GenericType":
      return `${type.name}<${type.typeArgs.map(serializeType).join(", ")}>`;
    case "ObjectType": {
      const fields = [...type.fields]
        .sort((a, b) => cmpStr(a.name, b.name))
        .map((f) => `${f.name}: ${serializeType(f.type)}`)
        .join(", ");
      return `{ ${fields} }`;
    }
    default:
      return assertNever(type);
  }
}

function serializeExpr(expr: Expr): string {
  switch (expr.kind) {
    case "IntLit":
      return String(expr.value);
    case "StringLit":
      return JSON.stringify(expr.value);
    case "BoolLit":
      return expr.value ? "true" : "false";
    case "NullLit":
      return "null";
    case "IdentExpr":
      return expr.name;
    case "UnaryExpr":
      return `(${expr.op}${serializeExpr(expr.operand)})`;
    case "BinaryExpr":
      return `(${serializeExpr(expr.left)} ${expr.op} ${serializeExpr(expr.right)})`;
    case "MemberExpr":
      return `${serializeExpr(expr.object)}.${expr.property}`;
    case "CallExpr":
      return `${serializeExpr(expr.callee)}(${expr.args.map(serializeExpr).join(", ")})`;
    case "IndexExpr":
      return `${serializeExpr(expr.object)}[${serializeExpr(expr.index)}]`;
    case "ListExpr":
      return `[${expr.elements.map(serializeExpr).join(", ")}]`;
    case "ObjectExpr": {
      const props = [...expr.properties]
        .sort((a, b) => cmpStr(a.key, b.key))
        .map((p) => `${p.key}: ${serializeExpr(p.value)}`)
        .join(", ");
      return `{ ${props} }`;
    }
    default:
      return assertNever(expr);
  }
}

function serializeAnnotation(ann: Annotation): string {
  if (ann.args.length === 0) {
    return `@${ann.name}`;
  }
  const allNamed = ann.args.every((a) => a.name !== undefined);
  const formattedArgs = (
    allNamed
      ? [...ann.args].sort((a, b) => cmpStr(a.name ?? "", b.name ?? ""))
      : ann.args
  ).map((arg) =>
    arg.name !== undefined
      ? `${arg.name}: ${serializeExpr(arg.value)}`
      : serializeExpr(arg.value),
  );
  return `@${ann.name}(${formattedArgs.join(", ")})`;
}

function serializeAnnotations(annotations: Annotation[]): string[] {
  return annotations.map(serializeAnnotation).sort(cmpStr);
}

function serializeParam(param: Param): { name: string; type: string | null } {
  return {
    name: param.name,
    type: param.type !== undefined ? serializeType(param.type) : null,
  };
}

function serializeEffect(effect: EffectDecl): string {
  const path = effect.path.join(".");
  if (effect.args.length === 0) {
    return path;
  }
  return `${path}(${effect.args.map(serializeExpr).join(", ")})`;
}

function canonicalizeModel(decl: ModelDecl): CanonicalModel {
  const fields: CanonicalField[] = decl.fields
    .map((field) => ({
      name: field.name,
      type: serializeType(field.type),
      annotations: serializeAnnotations(field.annotations),
      invariant:
        field.invariant !== undefined ? serializeExpr(field.invariant) : null,
    }))
    .sort((a, b) => cmpStr(a.name, b.name));

  return {
    name: decl.name,
    annotations: serializeAnnotations(decl.annotations),
    fields,
  };
}

function canonicalizeState(decl: StateDecl): CanonicalState {
  const transitions = decl.transitions
    .map((t) => ({
      from: t.from,
      to: [...t.to].sort(cmpStr),
    }))
    .sort((a, b) => {
      const fromCmp = cmpStr(a.from, b.from);
      if (fromCmp !== 0) return fromCmp;
      return cmpStr(a.to.join(","), b.to.join(","));
    });

  return {
    modelName: decl.modelName,
    fieldName: decl.fieldName,
    transitions,
  };
}

function canonicalizePolicy(decl: PolicyDecl): CanonicalPolicy {
  return {
    modelName: decl.modelName,
    action: decl.action,
    params: decl.params.map(serializeParam),
    body: serializeExpr(decl.body),
  };
}

function canonicalizePred(decl: PredDecl): CanonicalPred {
  return {
    name: decl.name,
    params: decl.params.map(serializeParam),
    body: serializeExpr(decl.body),
  };
}

function canonicalizeEndpoint(decl: EndpointDecl): CanonicalEndpoint {
  return {
    name: decl.name,
    method: decl.method ?? null,
    annotations: serializeAnnotations(decl.annotations),
    params: decl.params.map(serializeParam),
    returnType:
      decl.returnType !== undefined ? serializeType(decl.returnType) : null,
    effects: decl.effects.map(serializeEffect).sort(cmpStr),
    requires: decl.requires.map(serializeExpr).sort(cmpStr),
    ensures: decl.ensures.map(serializeExpr).sort(cmpStr),
  };
}

function canonicalizeExternFn(decl: ExternFnDecl): CanonicalExternFn {
  return {
    name: decl.name,
    annotations: serializeAnnotations(decl.annotations),
    params: decl.params.map((p) => ({
      name: p.name,
      type: p.type !== undefined ? serializeType(p.type) : "",
      annotations: serializeAnnotations(p.annotations ?? []),
    })),
    returnType:
      decl.returnType !== undefined ? serializeType(decl.returnType) : null,
    requires: decl.requires.map(serializeExpr).sort(cmpStr),
  };
}

export interface ExtractSpecLockOptions {
  scope?: "full" | "policy";
}

export function extractSpecLock(
  program: Program,
  options?: ExtractSpecLockOptions,
): SpecLockFile {
  const models: CanonicalModel[] = [];
  const states: CanonicalState[] = [];
  const policies: CanonicalPolicy[] = [];
  const preds: CanonicalPred[] = [];
  const endpoints: CanonicalEndpoint[] = [];
  const externFns: CanonicalExternFn[] = [];

  for (const decl of program.declarations) {
    switch (decl.kind) {
      case "ModelDecl":
        models.push(canonicalizeModel(decl));
        break;
      case "StateDecl":
        states.push(canonicalizeState(decl));
        break;
      case "PolicyDecl":
        policies.push(canonicalizePolicy(decl));
        break;
      case "PredDecl":
        preds.push(canonicalizePred(decl));
        break;
      case "EndpointDecl":
        endpoints.push(canonicalizeEndpoint(decl));
        break;
      case "ExternFnDecl":
        externFns.push(canonicalizeExternFn(decl));
        break;
      default:
        assertNever(decl);
    }
  }

  models.sort((a, b) => cmpStr(a.name, b.name));
  states.sort((a, b) =>
    cmpStr(`${a.modelName}.${a.fieldName}`, `${b.modelName}.${b.fieldName}`),
  );
  policies.sort((a, b) =>
    cmpStr(`${a.modelName}.${a.action}`, `${b.modelName}.${b.action}`),
  );
  preds.sort((a, b) => cmpStr(a.name, b.name));
  endpoints.sort((a, b) => cmpStr(a.name, b.name));
  externFns.sort((a, b) => cmpStr(a.name, b.name));

  const spec: CanonicalSpec = { models, states, policies, endpoints };
  if (preds.length > 0) {
    spec.preds = preds;
  }
  if (externFns.length > 0) {
    spec.externFns = externFns;
  }
  const hash = sha256Hex(JSON.stringify(spec));

  return {
    version: "0.8.0",
    file: program.file,
    hash,
    ...(options?.scope === "policy" ? { scope: "policy" as const } : {}),
    spec,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function expectRecord(value: unknown, path: string): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new Error(`Invalid spec lock: '${path}' must be an object.`);
  }
  return value;
}

function expectString(value: unknown, path: string): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid spec lock: '${path}' must be a string.`);
  }
  return value;
}

function expectNullableString(value: unknown, path: string): string | null {
  if (value === null) {
    return null;
  }
  if (typeof value !== "string") {
    throw new Error(`Invalid spec lock: '${path}' must be a string or null.`);
  }
  return value;
}

function expectArray(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) {
    throw new Error(`Invalid spec lock: '${path}' must be an array.`);
  }
  return value;
}

function expectStringArray(value: unknown, path: string): string[] {
  const arr = expectArray(value, path);
  return arr.map((item, i) => expectString(item, `${path}[${i}]`));
}

function parseParams(
  value: unknown,
  path: string,
): Array<{ name: string; type: string | null }> {
  const arr = expectArray(value, path);
  return arr.map((item, i) => {
    const obj = expectRecord(item, `${path}[${i}]`);
    return {
      name: expectString(obj["name"], `${path}[${i}].name`),
      type: expectNullableString(obj["type"], `${path}[${i}].type`),
    };
  });
}

function parseCanonicalField(value: unknown, path: string): CanonicalField {
  const obj = expectRecord(value, path);
  return {
    name: expectString(obj["name"], `${path}.name`),
    type: expectString(obj["type"], `${path}.type`),
    annotations: expectStringArray(obj["annotations"], `${path}.annotations`),
    invariant: expectNullableString(obj["invariant"], `${path}.invariant`),
  };
}

function parseCanonicalModel(value: unknown, path: string): CanonicalModel {
  const obj = expectRecord(value, path);
  const fieldsRaw = expectArray(obj["fields"], `${path}.fields`);
  return {
    name: expectString(obj["name"], `${path}.name`),
    annotations: expectStringArray(obj["annotations"], `${path}.annotations`),
    fields: fieldsRaw.map((f, i) =>
      parseCanonicalField(f, `${path}.fields[${i}]`),
    ),
  };
}

function parseCanonicalState(value: unknown, path: string): CanonicalState {
  const obj = expectRecord(value, path);
  const transitionsRaw = expectArray(obj["transitions"], `${path}.transitions`);
  const transitions = transitionsRaw.map((t, i) => {
    const tObj = expectRecord(t, `${path}.transitions[${i}]`);
    return {
      from: expectString(tObj["from"], `${path}.transitions[${i}].from`),
      to: expectStringArray(tObj["to"], `${path}.transitions[${i}].to`),
    };
  });
  return {
    modelName: expectString(obj["modelName"], `${path}.modelName`),
    fieldName: expectString(obj["fieldName"], `${path}.fieldName`),
    transitions,
  };
}

function parseCanonicalPolicy(value: unknown, path: string): CanonicalPolicy {
  const obj = expectRecord(value, path);
  return {
    modelName: expectString(obj["modelName"], `${path}.modelName`),
    action: expectString(obj["action"], `${path}.action`),
    params: parseParams(obj["params"], `${path}.params`),
    body: expectString(obj["body"], `${path}.body`),
  };
}

function parseCanonicalPred(value: unknown, path: string): CanonicalPred {
  const obj = expectRecord(value, path);
  return {
    name: expectString(obj["name"], `${path}.name`),
    params: parseParams(obj["params"], `${path}.params`),
    body: expectString(obj["body"], `${path}.body`),
  };
}

function parseCanonicalEndpoint(
  value: unknown,
  path: string,
): CanonicalEndpoint {
  const obj = expectRecord(value, path);
  return {
    name: expectString(obj["name"], `${path}.name`),
    method: expectNullableString(obj["method"], `${path}.method`),
    annotations: expectStringArray(obj["annotations"], `${path}.annotations`),
    params: parseParams(obj["params"], `${path}.params`),
    returnType: expectNullableString(obj["returnType"], `${path}.returnType`),
    effects: expectStringArray(obj["effects"], `${path}.effects`),
    requires: expectStringArray(obj["requires"], `${path}.requires`),
    ensures: expectStringArray(obj["ensures"], `${path}.ensures`),
  };
}

function parseCanonicalExternFn(
  value: unknown,
  path: string,
): CanonicalExternFn {
  const obj = expectRecord(value, path);
  const paramsRaw = expectArray(obj["params"], `${path}.params`);
  const params: CanonicalExternParam[] = paramsRaw.map((item, i) => {
    const pObj = expectRecord(item, `${path}.params[${i}]`);
    return {
      name: expectString(pObj["name"], `${path}.params[${i}].name`),
      type: expectString(pObj["type"], `${path}.params[${i}].type`),
      annotations: expectStringArray(
        pObj["annotations"],
        `${path}.params[${i}].annotations`,
      ),
    };
  });
  return {
    name: expectString(obj["name"], `${path}.name`),
    annotations: expectStringArray(obj["annotations"], `${path}.annotations`),
    params,
    returnType: expectNullableString(obj["returnType"], `${path}.returnType`),
    requires: expectStringArray(obj["requires"], `${path}.requires`),
  };
}

export function parseSpecLock(json: string): SpecLockFile {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid spec lock JSON: ${msg}`);
  }

  const root = expectRecord(parsed, "root");
  const version = expectString(root["version"], "version");
  if (
    version !== "0.2.0" &&
    version !== "0.3.0" &&
    version !== "0.4.0" &&
    version !== "0.5.0" &&
    version !== "0.6.0" &&
    version !== "0.7.0" &&
    version !== "0.8.0"
  ) {
    throw new Error(
      `Invalid spec lock: unsupported version '${version}' (expected '0.2.0', '0.3.0', '0.4.0', '0.5.0', '0.6.0', '0.7.0', or '0.8.0').`,
    );
  }

  const file = expectString(root["file"], "file");
  const hash = expectString(root["hash"], "hash");
  if (hash.length === 0) {
    throw new Error("Invalid spec lock: 'hash' must be a non-empty string.");
  }

  const specObj = expectRecord(root["spec"], "spec");
  const models = expectArray(specObj["models"], "spec.models").map((m, i) =>
    parseCanonicalModel(m, `spec.models[${i}]`),
  );
  const states = expectArray(specObj["states"], "spec.states").map((s, i) =>
    parseCanonicalState(s, `spec.states[${i}]`),
  );
  const policies = expectArray(specObj["policies"], "spec.policies").map(
    (p, i) => parseCanonicalPolicy(p, `spec.policies[${i}]`),
  );
  const endpoints = expectArray(specObj["endpoints"], "spec.endpoints").map(
    (e, i) => parseCanonicalEndpoint(e, `spec.endpoints[${i}]`),
  );
  const spec: CanonicalSpec = { models, states, policies, endpoints };
  if (specObj["preds"] !== undefined) {
    spec.preds = expectArray(specObj["preds"], "spec.preds").map((p, i) =>
      parseCanonicalPred(p, `spec.preds[${i}]`),
    );
  }
  if (specObj["externFns"] !== undefined) {
    spec.externFns = expectArray(specObj["externFns"], "spec.externFns").map(
      (e, i) => parseCanonicalExternFn(e, `spec.externFns[${i}]`),
    );
  }

  let scope: "full" | "policy" | undefined;
  if (root["scope"] !== undefined) {
    const rawScope = expectString(root["scope"], "scope");
    if (rawScope !== "full" && rawScope !== "policy") {
      throw new Error("Invalid spec lock: 'scope' must be 'full' or 'policy'.");
    }
    scope = rawScope;
  }

  return {
    version,
    file,
    hash,
    ...(scope !== undefined ? { scope } : {}),
    spec,
  };
}

function fallbackSpan(file: string): Span {
  return {
    file,
    startLine: 1,
    startCol: 1,
    endLine: 1,
    endCol: 1,
  };
}

function tamperDiag(
  message: string,
  span: Span,
  fixHint: string = SPEC_TAMPER_HINT,
): Diagnostic {
  return {
    code: SPEC_TAMPER_CODE,
    severity: "error",
    category: "spec_tamper",
    message,
    span,
    fixHint,
  };
}

function arraysEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function paramsEqual(
  a: Array<{ name: string; type: string | null }>,
  b: Array<{ name: string; type: string | null }>,
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const left = a[i];
    const right = b[i];
    if (left === undefined || right === undefined) return false;
    if (left.name !== right.name || left.type !== right.type) return false;
  }
  return true;
}

function formatParams(
  params: Array<{ name: string; type: string | null }>,
): string {
  return params
    .map((p) => (p.type !== null ? `${p.name}: ${p.type}` : p.name))
    .join(", ");
}

function formatTransitions(
  transitions: Array<{ from: string; to: string[] }>,
): string {
  return transitions.map((t) => `${t.from} -> [${t.to.join(", ")}]`).join("; ");
}

function transitionsEqual(
  a: Array<{ from: string; to: string[] }>,
  b: Array<{ from: string; to: string[] }>,
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const left = a[i];
    const right = b[i];
    if (left === undefined || right === undefined) return false;
    if (left.from !== right.from || !arraysEqual(left.to, right.to)) {
      return false;
    }
  }
  return true;
}

function formatList(items: string[]): string {
  return items.length === 0 ? "(none)" : items.join(", ");
}

function externParamsEqual(
  a: readonly CanonicalExternParam[],
  b: readonly CanonicalExternParam[],
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const left = a[i];
    const right = b[i];
    if (left === undefined || right === undefined) return false;
    if (
      left.name !== right.name ||
      left.type !== right.type ||
      !arraysEqual(left.annotations, right.annotations)
    ) {
      return false;
    }
  }
  return true;
}

function formatExternParams(params: readonly CanonicalExternParam[]): string {
  return params
    .map((p) => {
      const prefix =
        p.annotations.length > 0 ? `${p.annotations.join(" ")} ` : "";
      return `${prefix}${p.name}: ${p.type}`;
    })
    .join(", ");
}

interface DeclSpanIndex {
  models: Map<string, ModelDecl>;
  fields: Map<string, FieldDecl>;
  states: Map<string, StateDecl>;
  policies: Map<string, PolicyDecl>;
  preds: Map<string, PredDecl>;
  endpoints: Map<string, EndpointDecl>;
  externFns: Map<string, ExternFnDecl>;
}

function indexProgramDecls(program: Program): DeclSpanIndex {
  const index: DeclSpanIndex = {
    models: new Map(),
    fields: new Map(),
    states: new Map(),
    policies: new Map(),
    preds: new Map(),
    endpoints: new Map(),
    externFns: new Map(),
  };

  for (const decl of program.declarations) {
    switch (decl.kind) {
      case "ModelDecl":
        index.models.set(decl.name, decl);
        for (const field of decl.fields) {
          index.fields.set(`${decl.name}.${field.name}`, field);
        }
        break;
      case "StateDecl":
        index.states.set(`${decl.modelName}.${decl.fieldName}`, decl);
        break;
      case "PolicyDecl":
        index.policies.set(`${decl.modelName}.${decl.action}`, decl);
        break;
      case "PredDecl":
        index.preds.set(decl.name, decl);
        break;
      case "EndpointDecl":
        index.endpoints.set(decl.name, decl);
        break;
      case "ExternFnDecl":
        index.externFns.set(decl.name, decl);
        break;
      default:
        assertNever(decl);
    }
  }

  return index;
}

export function verifySpecLock(
  program: Program,
  lock: SpecLockFile,
): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  const rootSpan = fallbackSpan(program.file);

  const computedHash = sha256Hex(JSON.stringify(lock.spec));
  if (lock.hash !== computedHash) {
    diagnostics.push(
      tamperDiag(
        "Spec lock hash mismatch: lock file was modified manually.",
        rootSpan,
      ),
    );
  }

  const current = extractSpecLock(program);
  const spans = indexProgramDecls(program);

  const checkDuplicates = <T>(
    items: readonly T[],
    keyOf: (item: T) => string,
    label: string,
    source: string,
  ): void => {
    const seen = new Set<string>();
    for (const item of items) {
      const k = keyOf(item);
      if (seen.has(k)) {
        diagnostics.push(
          tamperDiag(`Duplicate ${label} '${k}' in ${source}.`, rootSpan),
        );
      } else {
        seen.add(k);
      }
    }
  };

  checkDuplicates(lock.spec.models, (m) => m.name, "model", "lock file");
  checkDuplicates(current.spec.models, (m) => m.name, "model", "spec");
  for (const m of lock.spec.models) {
    checkDuplicates(m.fields, (f) => `${m.name}.${f.name}`, "field", "lock file");
  }
  for (const m of current.spec.models) {
    checkDuplicates(m.fields, (f) => `${m.name}.${f.name}`, "field", "spec");
  }
  checkDuplicates(lock.spec.states, (s) => `${s.modelName}.${s.fieldName}`, "state machine", "lock file");
  checkDuplicates(current.spec.states, (s) => `${s.modelName}.${s.fieldName}`, "state machine", "spec");
  checkDuplicates(lock.spec.policies, (p) => `${p.modelName}.${p.action}`, "policy", "lock file");
  checkDuplicates(current.spec.policies, (p) => `${p.modelName}.${p.action}`, "policy", "spec");
  checkDuplicates(lock.spec.preds ?? [], (p) => p.name, "predicate", "lock file");
  checkDuplicates(current.spec.preds ?? [], (p) => p.name, "predicate", "spec");
  checkDuplicates(lock.spec.endpoints, (e) => e.name, "endpoint", "lock file");
  checkDuplicates(current.spec.endpoints, (e) => e.name, "endpoint", "spec");
  checkDuplicates(lock.spec.externFns ?? [], (e) => e.name, "extern function", "lock file");
  checkDuplicates(current.spec.externFns ?? [], (e) => e.name, "extern function", "spec");

  const lockedModels = new Map(lock.spec.models.map((m) => [m.name, m]));
  const currentModels = new Map(current.spec.models.map((m) => [m.name, m]));

  for (const [name, locked] of lockedModels) {
    const cur = currentModels.get(name);
    if (cur === undefined) {
      diagnostics.push(tamperDiag(`Locked model '${name}' was removed.`, rootSpan));
      continue;
    }
    const modelDecl = spans.models.get(name);
    const modelSpan = modelDecl?.span ?? rootSpan;

    if (!arraysEqual(locked.annotations, cur.annotations)) {
      diagnostics.push(
        tamperDiag(
          `Model '${name}' annotations changed from [${formatList(locked.annotations)}] to [${formatList(cur.annotations)}].`,
          modelSpan,
        ),
      );
    }

    const lockedFields = new Map(locked.fields.map((f) => [f.name, f]));
    const currentFields = new Map(cur.fields.map((f) => [f.name, f]));

    for (const [fieldName, lf] of lockedFields) {
      const cf = currentFields.get(fieldName);
      if (cf === undefined) {
        diagnostics.push(
          tamperDiag(
            `Locked field '${name}.${fieldName}' was removed.`,
            modelSpan,
          ),
        );
        continue;
      }
      const fieldDecl = spans.fields.get(`${name}.${fieldName}`);
      const fieldSpan = fieldDecl?.span ?? modelSpan;

      if (lf.type !== cf.type) {
        diagnostics.push(
          tamperDiag(
            `Field '${name}.${fieldName}' type changed from '${lf.type}' to '${cf.type}'.`,
            fieldSpan,
          ),
        );
      }
      if (!arraysEqual(lf.annotations, cf.annotations)) {
        diagnostics.push(
          tamperDiag(
            `Field '${name}.${fieldName}' annotations changed from [${formatList(lf.annotations)}] to [${formatList(cf.annotations)}].`,
            fieldSpan,
          ),
        );
      }
      if (lf.invariant !== cf.invariant) {
        diagnostics.push(
          tamperDiag(
            `Field '${name}.${fieldName}' invariant changed from '${lf.invariant ?? "(none)"}' to '${cf.invariant ?? "(none)"}'.`,
            fieldDecl?.invariant?.span ?? fieldSpan,
          ),
        );
      }
    }

    for (const fieldName of currentFields.keys()) {
      if (!lockedFields.has(fieldName)) {
        const fieldDecl = spans.fields.get(`${name}.${fieldName}`);
        diagnostics.push(
          tamperDiag(
            `Unlocked field '${name}.${fieldName}' was added.`,
            fieldDecl?.span ?? modelSpan,
          ),
        );
      }
    }
  }

  for (const name of currentModels.keys()) {
    if (!lockedModels.has(name)) {
      const modelDecl = spans.models.get(name);
      diagnostics.push(
        tamperDiag(`Unlocked model '${name}' was added.`, modelDecl?.span ?? rootSpan),
      );
    }
  }

  const lockedStates = new Map(
    lock.spec.states.map((s) => [`${s.modelName}.${s.fieldName}`, s]),
  );
  const currentStates = new Map(
    current.spec.states.map((s) => [`${s.modelName}.${s.fieldName}`, s]),
  );

  for (const [key, locked] of lockedStates) {
    const cur = currentStates.get(key);
    if (cur === undefined) {
      diagnostics.push(
        tamperDiag(`Locked state machine '${key}' was removed.`, rootSpan),
      );
      continue;
    }
    const stateSpan = spans.states.get(key)?.span ?? rootSpan;
    if (!transitionsEqual(locked.transitions, cur.transitions)) {
      diagnostics.push(
        tamperDiag(
          `State machine '${key}' transitions changed from '${formatTransitions(locked.transitions)}' to '${formatTransitions(cur.transitions)}'.`,
          stateSpan,
        ),
      );
    }
  }

  for (const key of currentStates.keys()) {
    if (!lockedStates.has(key)) {
      const stateSpan = spans.states.get(key)?.span ?? rootSpan;
      diagnostics.push(
        tamperDiag(`Unlocked state machine '${key}' was added.`, stateSpan),
      );
    }
  }

  const lockedPolicies = new Map(
    lock.spec.policies.map((p) => [`${p.modelName}.${p.action}`, p]),
  );
  const currentPolicies = new Map(
    current.spec.policies.map((p) => [`${p.modelName}.${p.action}`, p]),
  );

  for (const [key, locked] of lockedPolicies) {
    const cur = currentPolicies.get(key);
    if (cur === undefined) {
      diagnostics.push(tamperDiag(`Locked policy '${key}' was removed.`, rootSpan));
      continue;
    }
    const policyDecl = spans.policies.get(key);
    const policySpan = policyDecl?.span ?? rootSpan;

    if (!paramsEqual(locked.params, cur.params)) {
      diagnostics.push(
        tamperDiag(
          `Policy '${key}' parameters changed from (${formatParams(locked.params)}) to (${formatParams(cur.params)}).`,
          policySpan,
        ),
      );
    }
    if (locked.body !== cur.body) {
      diagnostics.push(
        tamperDiag(
          `Policy '${key}' predicate changed from '${locked.body}' to '${cur.body}'.`,
          policyDecl?.body.span ?? policySpan,
        ),
      );
    }
  }

  for (const key of currentPolicies.keys()) {
    if (!lockedPolicies.has(key)) {
      const policySpan = spans.policies.get(key)?.span ?? rootSpan;
      diagnostics.push(
        tamperDiag(`Unlocked policy '${key}' was added.`, policySpan),
      );
    }
  }

  const lockedPreds = new Map((lock.spec.preds ?? []).map((p) => [p.name, p]));
  const currentPreds = new Map(
    (current.spec.preds ?? []).map((p) => [p.name, p]),
  );

  for (const [name, locked] of lockedPreds) {
    const cur = currentPreds.get(name);
    if (cur === undefined) {
      diagnostics.push(
        tamperDiag(`Locked predicate '${name}' was removed.`, rootSpan),
      );
      continue;
    }
    const predDecl = spans.preds.get(name);
    const predSpan = predDecl?.span ?? rootSpan;

    if (!paramsEqual(locked.params, cur.params)) {
      diagnostics.push(
        tamperDiag(
          `Predicate '${name}' parameters changed from (${formatParams(locked.params)}) to (${formatParams(cur.params)}).`,
          predSpan,
        ),
      );
    }
    if (locked.body !== cur.body) {
      diagnostics.push(
        tamperDiag(
          `Predicate '${name}' body changed from '${locked.body}' to '${cur.body}'.`,
          predDecl?.body.span ?? predSpan,
        ),
      );
    }
  }

  for (const name of currentPreds.keys()) {
    if (!lockedPreds.has(name)) {
      const predSpan = spans.preds.get(name)?.span ?? rootSpan;
      diagnostics.push(
        tamperDiag(`Unlocked predicate '${name}' was added.`, predSpan),
      );
    }
  }

  const lockedEndpoints = new Map(lock.spec.endpoints.map((e) => [e.name, e]));
  const currentEndpoints = new Map(current.spec.endpoints.map((e) => [e.name, e]));

  const lockedExterns = new Map(
    (lock.spec.externFns ?? []).map((e) => [e.name, e]),
  );
  const currentExterns = new Map(
    (current.spec.externFns ?? []).map((e) => [e.name, e]),
  );

  if (
    lock.scope === "policy" &&
    (current.spec.endpoints.length > 0 || (current.spec.externFns?.length ?? 0) > 0)
  ) {
    diagnostics.push(
      tamperDiag(
        `Policy-only lockfile ('${lock.file}') cannot be passed directly to check a spec with ${current.spec.endpoints.length} endpoint(s) and ${current.spec.externFns?.length ?? 0} extern function(s).`,
        rootSpan,
        "This lockfile was created with 'verdict audit lock' (scope: policy). Reference it via 'policyLockFile' in audit.manifest.json and run 'verdict audit check', or generate a full lockfile with 'verdict lock <app.vrd>'.",
      ),
    );
    return diagnostics;
  }

  const legacyPolicyLockHint =
    "This lockfile locks models/policies only (0 locked endpoints). In shadow-audit mode, wire it via 'policyLockFile' in audit.manifest.json ('verdict audit lock') and run 'verdict audit check' instead of passing it to 'verdict check app.vrd --lock'.";

  for (const [name, locked] of lockedEndpoints) {
    const cur = currentEndpoints.get(name);
    if (cur === undefined) {
      diagnostics.push(
        tamperDiag(`Locked endpoint '${name}' was removed.`, rootSpan),
      );
      continue;
    }
    const endpointSpan = spans.endpoints.get(name)?.span ?? rootSpan;

    if (locked.method !== cur.method) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' HTTP method changed from '${locked.method ?? "(none)"}' to '${cur.method ?? "(none)"}'.`,
          endpointSpan,
        ),
      );
    }
    if (!arraysEqual(locked.annotations, cur.annotations)) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' annotations changed from [${formatList(locked.annotations)}] to [${formatList(cur.annotations)}].`,
          endpointSpan,
        ),
      );
    }
    if (!paramsEqual(locked.params, cur.params)) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' parameters changed from (${formatParams(locked.params)}) to (${formatParams(cur.params)}).`,
          endpointSpan,
        ),
      );
    }
    if (locked.returnType !== cur.returnType) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' return type changed from '${locked.returnType ?? "(none)"}' to '${cur.returnType ?? "(none)"}'.`,
          endpointSpan,
        ),
      );
    }
    if (!arraysEqual(locked.effects, cur.effects)) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' effects changed from [${formatList(locked.effects)}] to [${formatList(cur.effects)}].`,
          endpointSpan,
        ),
      );
    }
    if (!arraysEqual(locked.requires, cur.requires)) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' requires changed from [${formatList(locked.requires)}] to [${formatList(cur.requires)}].`,
          endpointSpan,
        ),
      );
    }
    if (!arraysEqual(locked.ensures, cur.ensures)) {
      diagnostics.push(
        tamperDiag(
          `Endpoint '${name}' ensures changed from [${formatList(locked.ensures)}] to [${formatList(cur.ensures)}].`,
          endpointSpan,
        ),
      );
    }
  }

  for (const name of currentEndpoints.keys()) {
    if (!lockedEndpoints.has(name)) {
      const endpointSpan = spans.endpoints.get(name)?.span ?? rootSpan;
      const hint =
        lockedEndpoints.size === 0 ? legacyPolicyLockHint : SPEC_TAMPER_HINT;
      diagnostics.push(
        tamperDiag(`Unlocked endpoint '${name}' was added.`, endpointSpan, hint),
      );
    }
  }

  for (const [name, locked] of lockedExterns) {
    const cur = currentExterns.get(name);
    if (cur === undefined) {
      diagnostics.push(
        tamperDiag(`Locked extern function '${name}' was removed.`, rootSpan),
      );
      continue;
    }
    const externSpan = spans.externFns.get(name)?.span ?? rootSpan;

    if (!arraysEqual(locked.annotations, cur.annotations)) {
      diagnostics.push(
        tamperDiag(
          `Extern function '${name}' annotations changed from [${formatList(locked.annotations)}] to [${formatList(cur.annotations)}].`,
          externSpan,
        ),
      );
    }
    if (!externParamsEqual(locked.params, cur.params)) {
      diagnostics.push(
        tamperDiag(
          `Extern function '${name}' parameters changed from (${formatExternParams(locked.params)}) to (${formatExternParams(cur.params)}).`,
          externSpan,
        ),
      );
    }
    if (locked.returnType !== cur.returnType) {
      diagnostics.push(
        tamperDiag(
          `Extern function '${name}' return type changed from '${locked.returnType ?? "(none)"}' to '${cur.returnType ?? "(none)"}'.`,
          externSpan,
        ),
      );
    }
    if (!arraysEqual(locked.requires, cur.requires)) {
      diagnostics.push(
        tamperDiag(
          `Extern function '${name}' requires changed from [${formatList(locked.requires)}] to [${formatList(cur.requires)}].`,
          externSpan,
        ),
      );
    }
  }

  for (const name of currentExterns.keys()) {
    if (!lockedExterns.has(name)) {
      const externSpan = spans.externFns.get(name)?.span ?? rootSpan;
      const hint =
        lockedEndpoints.size === 0 && lockedExterns.size === 0
          ? legacyPolicyLockHint
          : SPEC_TAMPER_HINT;
      diagnostics.push(
        tamperDiag(`Unlocked extern function '${name}' was added.`, externSpan, hint),
      );
    }
  }

  return diagnostics;
}
