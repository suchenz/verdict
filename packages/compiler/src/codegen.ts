import type {
  BinaryOp,
  CallExpr,
  EffectDecl,
  EndpointDecl,
  Expr,
  PredDecl,
  Program,
  Statement,
  TypeExpr,
} from "./ast.js";
import { generateMcpToolsTs } from "./agent-tools.js";
import type {
  CheckedProgram,
  EndpointInfo,
  ExternFnInfo,
  ModelInfo,
  ValueType,
} from "./checker.js";
import {
  generateOpenApiJson,
  parseAgentAllowed,
  parseRateLimit,
  type AgentAllowedConfig,
  type EndpointGuardrails,
  type RateLimitConfig,
} from "./openapi.js";
import type { VerificationResult } from "./verifier.js";

export type SqlDialect = "sqlite" | "postgres";

export interface GenerateArtifactsOptions {
  sqlDialect?: SqlDialect;
}

export interface GeneratedArtifacts {
  serverTs: string;
  clientTs: string;
  verdictJson: string;
  schemaSql: string;
  openapiJson: string;
  mcpToolsTs: string;
}

function capitalize(name: string): string {
  if (name.length === 0) {
    return name;
  }
  return name.slice(0, 1).toUpperCase() + name.slice(1);
}

function isValidIdentifier(name: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name);
}

function formatObjectKey(key: string): string {
  if (key === "__proto__") {
    return '["__proto__"]';
  }
  return isValidIdentifier(key) ? key : JSON.stringify(key);
}

function indentLines(lines: string[], spaces: number): string[] {
  const pad = " ".repeat(spaces);
  return lines.map((line) => (line.length === 0 ? "" : `${pad}${line}`));
}

function findActorParamName(endpoint: EndpointDecl): string | undefined {
  for (const param of endpoint.params) {
    if (param.name === "actor") {
      return param.name;
    }
  }
  for (const param of endpoint.params) {
    if (param.type?.kind === "NamedType" && param.type.name === "AuthUser") {
      return param.name;
    }
  }
  return undefined;
}

function isActorActiveMember(expr: Expr, actorParamName: string): boolean {
  return (
    expr.kind === "MemberExpr" &&
    expr.object.kind === "IdentExpr" &&
    expr.object.name === actorParamName &&
    expr.property === "isActive"
  );
}

function isPositiveActiveActorCheck(
  expr: Expr,
  actorParamName: string,
): boolean {
  if (isActorActiveMember(expr, actorParamName)) {
    return true;
  }
  if (expr.kind !== "BinaryExpr") {
    return false;
  }
  if (expr.op === "==") {
    if (expr.right.kind === "BoolLit" && expr.right.value) {
      return isActorActiveMember(expr.left, actorParamName);
    }
    if (expr.left.kind === "BoolLit" && expr.left.value) {
      return isActorActiveMember(expr.right, actorParamName);
    }
  }
  if (expr.op === "!=") {
    if (expr.right.kind === "BoolLit" && !expr.right.value) {
      return isActorActiveMember(expr.left, actorParamName);
    }
    if (expr.left.kind === "BoolLit" && !expr.left.value) {
      return isActorActiveMember(expr.right, actorParamName);
    }
  }
  return false;
}

function substitutePredArgExpr(
  expr: Expr,
  subst: ReadonlyMap<string, Expr>,
): Expr {
  switch (expr.kind) {
    case "IdentExpr":
      return subst.get(expr.name) ?? expr;
    case "UnaryExpr":
      return {
        ...expr,
        operand: substitutePredArgExpr(expr.operand, subst),
      };
    case "BinaryExpr":
      return {
        ...expr,
        left: substitutePredArgExpr(expr.left, subst),
        right: substitutePredArgExpr(expr.right, subst),
      };
    case "MemberExpr":
      return {
        ...expr,
        object: substitutePredArgExpr(expr.object, subst),
      };
    case "CallExpr":
      return {
        ...expr,
        callee: substitutePredArgExpr(expr.callee, subst),
        args: expr.args.map((a) => substitutePredArgExpr(a, subst)),
      };
    default:
      return expr;
  }
}

function hasTopLevelActiveActorConjunct(
  expr: Expr,
  actorParamName: string,
  preds?: ReadonlyMap<string, PredDecl>,
  visited?: Set<string>,
): boolean {
  if (
    expr.kind === "UnaryExpr" &&
    expr.op === "!" &&
    expr.operand.kind === "UnaryExpr" &&
    expr.operand.op === "!"
  ) {
    return hasTopLevelActiveActorConjunct(
      expr.operand.operand,
      actorParamName,
      preds,
      visited,
    );
  }
  if (isPositiveActiveActorCheck(expr, actorParamName)) {
    return true;
  }
  if (expr.kind === "BinaryExpr" && expr.op === "&&") {
    return (
      hasTopLevelActiveActorConjunct(expr.left, actorParamName, preds, visited) ||
      hasTopLevelActiveActorConjunct(expr.right, actorParamName, preds, visited)
    );
  }
  if (
    preds !== undefined &&
    expr.kind === "CallExpr" &&
    expr.callee.kind === "IdentExpr"
  ) {
    const predName = expr.callee.name;
    const pred = preds.get(predName);
    const seen = visited ?? new Set<string>();
    if (
      pred !== undefined &&
      !seen.has(predName) &&
      pred.params.length === expr.args.length
    ) {
      const subst = new Map<string, Expr>();
      for (let i = 0; i < pred.params.length; i += 1) {
        const param = pred.params[i]!;
        const arg = expr.args[i]!;
        subst.set(param.name, arg);
      }
      seen.add(predName);
      const inlined = substitutePredArgExpr(pred.body, subst);
      const matched = hasTopLevelActiveActorConjunct(
        inlined,
        actorParamName,
        preds,
        seen,
      );
      seen.delete(predName);
      return matched;
    }
  }
  return false;
}

function stripTopLevelActiveActorConjunct(
  expr: Expr,
  actorParamName: string,
): Expr | undefined {
  if (isPositiveActiveActorCheck(expr, actorParamName)) {
    return undefined;
  }
  if (expr.kind === "BinaryExpr" && expr.op === "&&") {
    const left = stripTopLevelActiveActorConjunct(expr.left, actorParamName);
    const right = stripTopLevelActiveActorConjunct(expr.right, actorParamName);
    if (left === undefined) {
      return right;
    }
    if (right === undefined) {
      return left;
    }
    if (left === expr.left && right === expr.right) {
      return expr;
    }
    return {
      ...expr,
      left,
      right,
    };
  }
  return expr;
}

function valueTypeToTs(type: ValueType): string {
  switch (type.kind) {
    case "primitive":
      switch (type.name) {
        case "Id":
        case "String":
          return "string";
        case "Int":
          return "number";
        case "Bool":
          return "boolean";
        case "Null":
          return "null";
        case "Unknown":
          return "unknown";
      }
    case "model":
      return type.name;
    case "state":
      return type.variants.map((v) => JSON.stringify(v)).join(" | ");
    case "list": {
      const inner = valueTypeToTs(type.element);
      return type.element.kind === "state" ? `Array<${inner}>` : `${inner}[]`;
    }
    case "object": {
      const entries = Object.entries(type.fields).map(
        ([k, v]) => `${formatObjectKey(k)}: ${valueTypeToTs(v)}`,
      );
      return entries.length === 0 ? "{}" : `{ ${entries.join("; ")} }`;
    }
    case "option":
      return `${valueTypeToTs(type.inner)} | null`;
  }
}

function typeExprToTs(typeExpr: TypeExpr, checked: CheckedProgram): string {
  switch (typeExpr.kind) {
    case "NamedType":
      switch (typeExpr.name) {
        case "Id":
        case "String":
          return "string";
        case "Int":
          return "number";
        case "Bool":
          return "boolean";
        case "AuthUser":
          return "AuthUser";
        default:
          return typeExpr.name;
      }
    case "DottedType": {
      const modelName = typeExpr.parts[0];
      const fieldName = typeExpr.parts[1];
      if (modelName !== undefined && fieldName !== undefined) {
        const fieldInfo = checked.models.get(modelName)?.fields.get(fieldName);
        if (fieldInfo !== undefined) {
          return valueTypeToTs(fieldInfo.type);
        }
      }
      return "unknown";
    }
    case "StateType":
      return typeExpr.variants.map((v) => JSON.stringify(v)).join(" | ");
    case "GenericType":
      if (typeExpr.name === "List" && typeExpr.typeArgs[0] !== undefined) {
        const inner = typeExprToTs(typeExpr.typeArgs[0], checked);
        return `Array<${inner}>`;
      }
      if (typeExpr.name === "Option" && typeExpr.typeArgs[0] !== undefined) {
        const inner = typeExprToTs(typeExpr.typeArgs[0], checked);
        return `${inner} | null`;
      }
      return "unknown";
    case "ObjectType": {
      const fields = typeExpr.fields.map(
        (f) => `${formatObjectKey(f.name)}: ${typeExprToTs(f.type, checked)}`,
      );
      return fields.length === 0 ? "{}" : `{ ${fields.join("; ")} }`;
    }
  }
}

function valueTypeToZod(
  type: ValueType,
  isQuery: boolean,
  checked?: CheckedProgram,
  seenModels?: Set<string>,
): string {
  switch (type.kind) {
    case "primitive":
      switch (type.name) {
        case "Id":
        case "String":
          return "z.string()";
        case "Int":
          return isQuery
            ? 'z.preprocess((v) => (typeof v === "string" && v.trim() === "" ? undefined : v), z.coerce.number().int().safe())'
            : "z.number().int().safe()";
        case "Bool":
          return isQuery
            ? 'z.union([z.boolean(), z.enum(["true", "false"]).transform((v) => v === "true")])'
            : "z.boolean()";
        case "Null":
          return "z.null()";
        case "Unknown":
          return "z.unknown()";
      }
    case "state":
      if (type.variants.length === 0) {
        return "z.string()";
      }
      return `z.enum([${type.variants.map((v) => JSON.stringify(v)).join(", ")}])`;
    case "list":
      return `z.array(${valueTypeToZod(type.element, false, checked, seenModels)})`;
    case "object": {
      const fields = Object.entries(type.fields).map(
        ([k, v]) =>
          `${formatObjectKey(k)}: ${valueTypeToZod(v, false, checked, seenModels)}`,
      );
      return `z.object({ ${fields.join(", ")} })`;
    }
    case "model": {
      const model = checked?.models.get(type.name);
      const seen = seenModels ?? new Set<string>();
      if (model === undefined || seen.has(type.name)) {
        return "z.object({}).strict()";
      }
      const nextSeen = new Set(seen);
      nextSeen.add(type.name);
      const fields = [...model.fields.values()].map(
        (f) =>
          `${formatObjectKey(f.name)}: ${valueTypeToZod(f.type, false, checked, nextSeen)}`,
      );
      return `z.object({ ${fields.join(", ")} }).strict()`;
    }
    case "option":
      return `${valueTypeToZod(type.inner, isQuery, checked, seenModels)}.nullable()`;
  }
}

function valueTypeToExternZod(type: ValueType): string {
  switch (type.kind) {
    case "primitive":
      switch (type.name) {
        case "Id":
        case "String":
          return "z.string()";
        case "Int":
          return "z.number().int().safe()";
        case "Bool":
          return "z.boolean()";
        case "Null":
          return "z.null()";
        case "Unknown":
          return "z.unknown()";
      }
    case "state":
      if (type.variants.length === 0) {
        return "z.string()";
      }
      return `z.enum([${type.variants.map((v) => JSON.stringify(v)).join(", ")}])`;
    case "list":
      return `z.array(${valueTypeToExternZod(type.element)})`;
    case "object": {
      const fields = Object.entries(type.fields).map(
        ([k, v]) => `${formatObjectKey(k)}: ${valueTypeToExternZod(v)}`,
      );
      return `z.object({ ${fields.join(", ")} }).strip()`;
    }
    case "model":
      return "z.never()";
    case "option":
      return `${valueTypeToExternZod(type.inner)}.nullable()`;
  }
}

function containsContainerType(type: ValueType): boolean {
  switch (type.kind) {
    case "object":
    case "list":
      return true;
    case "option":
      return containsContainerType(type.inner);
    case "primitive":
    case "state":
    case "model":
      return false;
  }
}

function emitExternRequiresExpr(
  expr: Expr,
  paramNames: ReadonlySet<string>,
): string {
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
      return paramNames.has(expr.name) ? `args.${expr.name}` : expr.name;
    case "UnaryExpr":
      return `${expr.op}(${emitExternRequiresExpr(expr.operand, paramNames)})`;
    case "BinaryExpr":
      return `(${emitExternRequiresExpr(expr.left, paramNames)} ${formatBinaryOp(expr.op)} ${emitExternRequiresExpr(expr.right, paramNames)})`;
    case "MemberExpr":
      return `${emitExternRequiresExpr(expr.object, paramNames)}.${expr.property}`;
    case "IndexExpr":
      return `${emitExternRequiresExpr(expr.object, paramNames)}[${emitExternRequiresExpr(expr.index, paramNames)}]`;
    case "ListExpr":
      return `[${expr.elements.map((e) => emitExternRequiresExpr(e, paramNames)).join(", ")}]`;
    case "ObjectExpr": {
      const props = expr.properties.map(
        (p) =>
          `${formatObjectKey(p.key)}: ${emitExternRequiresExpr(p.value, paramNames)}`,
      );
      return props.length === 0 ? "{}" : `{ ${props.join(", ")} }`;
    }
    case "CallExpr": {
      const callee = emitExternRequiresExpr(expr.callee, paramNames);
      const args = expr.args
        .map((a) => emitExternRequiresExpr(a, paramNames))
        .join(", ");
      return `${callee}(${args})`;
    }
  }
}

function formatExternVerdictExpr(expr: Expr): string {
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
      return expr.name;
    case "UnaryExpr":
      return `${expr.op}${formatExternVerdictExpr(expr.operand)}`;
    case "BinaryExpr":
      return `(${formatExternVerdictExpr(expr.left)} ${expr.op} ${formatExternVerdictExpr(expr.right)})`;
    case "MemberExpr":
      return `${formatExternVerdictExpr(expr.object)}.${expr.property}`;
    case "IndexExpr":
      return `${formatExternVerdictExpr(expr.object)}[${formatExternVerdictExpr(expr.index)}]`;
    case "ListExpr":
      return `[${expr.elements.map(formatExternVerdictExpr).join(", ")}]`;
    case "ObjectExpr":
      return `{ ${expr.properties.map((p) => `${p.key}: ${formatExternVerdictExpr(p.value)}`).join(", ")} }`;
    case "CallExpr":
      return `${formatExternVerdictExpr(expr.callee)}(${expr.args.map(formatExternVerdictExpr).join(", ")})`;
  }
}

function externArgsTsType(ext: ExternFnInfo): string {
  if (ext.params.length === 0) {
    return "undefined";
  }
  const fields = ext.params.map(
    (p) => `${formatObjectKey(p.name)}: ${valueTypeToTs(p.type)}`,
  );
  return `{ ${fields.join("; ")} }`;
}

function externReturnTsType(ext: ExternFnInfo): string {
  return ext.returnType === undefined ? "void" : valueTypeToTs(ext.returnType);
}

function formatBinaryOp(op: BinaryOp): string {
  if (op === "==") {
    return "===";
  }
  if (op === "!=") {
    return "!==";
  }
  return op;
}

function parseDbCall(
  expr: CallExpr,
): { modelName: string; op: string } | undefined {
  if (expr.callee.kind !== "MemberExpr") {
    return undefined;
  }
  const op = expr.callee.property;
  const obj = expr.callee.object;
  if (
    obj.kind !== "MemberExpr" ||
    obj.object.kind !== "IdentExpr" ||
    obj.object.name !== "db"
  ) {
    return undefined;
  }
  return { modelName: obj.property, op };
}

function parseMemberCall(
  expr: CallExpr,
): { root: string; method: string } | undefined {
  if (expr.callee.kind !== "MemberExpr") {
    return undefined;
  }
  if (expr.callee.object.kind !== "IdentExpr") {
    return undefined;
  }
  return { root: expr.callee.object.name, method: expr.callee.property };
}

interface PendingTransition {
  recordVar: string;
  idExpr: string | undefined;
  fieldName: string;
  allowedFrom: string[];
  toState: string;
}

interface EmitContext {
  httpClientName: string;
  isIdempotent: boolean;
  endpointName: string;
  actorAlias: string | undefined;
  dbExpr: string;
  txDepth: number;
  checked: CheckedProgram;
  fetchedRecordIds: Map<string, { modelName: string; idExpr: string }>;
  idAliases: Map<string, string>;
  pendingTransitions: Map<string, PendingTransition[]>;
  shadowed: Set<string>;
}

function cloneEmitContext(ctx: EmitContext): EmitContext {
  const pendingTransitions = new Map<string, PendingTransition[]>();
  for (const [modelName, entries] of ctx.pendingTransitions) {
    pendingTransitions.set(
      modelName,
      entries.map((e) => ({ ...e, allowedFrom: [...e.allowedFrom] })),
    );
  }
  return {
    ...ctx,
    fetchedRecordIds: new Map(ctx.fetchedRecordIds),
    idAliases: new Map(ctx.idAliases),
    pendingTransitions,
    shadowed: new Set(ctx.shadowed),
  };
}

function mergePendingTransitions(
  target: EmitContext,
  branch: EmitContext,
): void {
  for (const [modelName, entries] of branch.pendingTransitions) {
    const existingList = target.pendingTransitions.get(modelName) ?? [];
    for (const entry of entries) {
      const existing = existingList.find(
        (e) =>
          e.fieldName === entry.fieldName && e.recordVar === entry.recordVar,
      );
      if (existing !== undefined) {
        for (const state of entry.allowedFrom) {
          if (!existing.allowedFrom.includes(state)) {
            existing.allowedFrom.push(state);
          }
        }
        existing.toState = entry.toState;
      } else {
        existingList.push({ ...entry, allowedFrom: [...entry.allowedFrom] });
      }
    }
    if (existingList.length > 0) {
      target.pendingTransitions.set(modelName, existingList);
    }
  }
}

function consumePendingTransitions(
  ctx: EmitContext,
  modelName: string,
  op: "update" | "delete" | "increment",
  targetIdExpr: string | undefined,
  patchFields: ReadonlySet<string> | undefined,
): string | undefined {
  const entries = ctx.pendingTransitions.get(modelName);
  if (entries === undefined || entries.length === 0) {
    return undefined;
  }
  const resolvedTargetId =
    targetIdExpr !== undefined
      ? (ctx.idAliases.get(targetIdExpr) ?? targetIdExpr)
      : undefined;
  const matched: PendingTransition[] = [];
  const remaining: PendingTransition[] = [];
  for (const entry of entries) {
    const idMatches =
      targetIdExpr !== undefined &&
      (entry.idExpr === targetIdExpr ||
        entry.idExpr === resolvedTargetId ||
        `${entry.recordVar}.id` === targetIdExpr ||
        `${entry.recordVar}.id` === resolvedTargetId);
    const fallbackSingle =
      entries.length === 1 && entry.idExpr === undefined;
    const fieldMatches =
      op === "delete" ||
      op === "increment" ||
      patchFields === undefined ||
      patchFields.has(entry.fieldName);
    if ((idMatches || fallbackSingle) && fieldMatches) {
      matched.push(entry);
    } else {
      remaining.push(entry);
    }
  }
  if (matched.length === 0) {
    return undefined;
  }
  if (remaining.length === 0) {
    ctx.pendingTransitions.delete(modelName);
  } else {
    ctx.pendingTransitions.set(modelName, remaining);
  }
  const whereFields = matched.map((entry) => {
    const allowed = entry.allowedFrom.map((s) => JSON.stringify(s)).join(", ");
    return `${formatObjectKey(entry.fieldName)}: { in: [${allowed}] }`;
  });
  return `{ where: { ${whereFields.join(", ")} } }`;
}

function containsReturnStmt(stmts: Statement[]): boolean {
  for (const stmt of stmts) {
    switch (stmt.kind) {
      case "ReturnStmt":
        return true;
      case "IfStmt":
        if (containsReturnStmt(stmt.thenBranch)) {
          return true;
        }
        if (stmt.elseBranch !== undefined) {
          const elseStmts = Array.isArray(stmt.elseBranch)
            ? stmt.elseBranch
            : [stmt.elseBranch];
          if (containsReturnStmt(elseStmts)) {
            return true;
          }
        }
        break;
      case "GuardStmt":
        if (Array.isArray(stmt.otherwise) && containsReturnStmt(stmt.otherwise)) {
          return true;
        }
        break;
      case "TransactionStmt":
        if (containsReturnStmt(stmt.body)) {
          return true;
        }
        break;
      case "LetStmt":
      case "ExprStmt":
      case "TransitionStmt":
        break;
    }
  }
  return false;
}

function emitExpr(expr: Expr, ctx: EmitContext): string {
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
      if (ctx.actorAlias !== undefined && expr.name === ctx.actorAlias) {
        return "actor";
      }
      return expr.name;
    case "UnaryExpr":
      return `${expr.op}(${emitExpr(expr.operand, ctx)})`;
    case "BinaryExpr":
      return `(${emitExpr(expr.left, ctx)} ${formatBinaryOp(expr.op)} ${emitExpr(expr.right, ctx)})`;
    case "MemberExpr":
      return `${emitExpr(expr.object, ctx)}.${expr.property}`;
    case "IndexExpr":
      return `${emitExpr(expr.object, ctx)}[${emitExpr(expr.index, ctx)}]`;
    case "ListExpr":
      return `[${expr.elements.map((e) => emitExpr(e, ctx)).join(", ")}]`;
    case "ObjectExpr": {
      const props = expr.properties.map(
        (p) => `${formatObjectKey(p.key)}: ${emitExpr(p.value, ctx)}`,
      );
      return props.length === 0 ? "{}" : `{ ${props.join(", ")} }`;
    }
    case "CallExpr": {
      const dbCall = parseDbCall(expr);
      if (dbCall !== undefined) {
        const emittedArgs = expr.args.map((a) => emitExpr(a, ctx));
        if (
          dbCall.op === "update" ||
          dbCall.op === "delete" ||
          dbCall.op === "increment"
        ) {
          const patchArg = dbCall.op === "update" ? expr.args[1] : undefined;
          const patchFields =
            patchArg !== undefined && patchArg.kind === "ObjectExpr"
              ? new Set(patchArg.properties.map((p) => p.key))
              : undefined;
          const whereOpt = consumePendingTransitions(
            ctx,
            dbCall.modelName,
            dbCall.op,
            emittedArgs[0],
            patchFields,
          );
          if (whereOpt !== undefined) {
            emittedArgs.push(whereOpt);
          }
        }
        return `await ${ctx.dbExpr}.table<${dbCall.modelName}>(${JSON.stringify(dbCall.modelName)}).${dbCall.op}(${emittedArgs.join(", ")})`;
      }
      const memberCall = parseMemberCall(expr);
      if (memberCall !== undefined && memberCall.root === "log") {
        const args = expr.args.map((a) => emitExpr(a, ctx)).join(", ");
        return `logger.${memberCall.method}(${args})`;
      }
      if (memberCall !== undefined && memberCall.root === "http") {
        const args = expr.args.map((a) => emitExpr(a, ctx)).join(", ");
        return `await ${ctx.httpClientName}.${memberCall.method}(${args})`;
      }
      if (
        memberCall !== undefined &&
        memberCall.root === "clock" &&
        !ctx.shadowed.has("clock")
      ) {
        if (memberCall.method === "now") {
          return "Math.trunc(options.now ? options.now() : Date.now())";
        }
        if (memberCall.method === "nowSeconds") {
          return "Math.floor((options.now ? options.now() : Date.now()) / 1000)";
        }
      }
      if (
        memberCall !== undefined &&
        memberCall.root === "approval" &&
        memberCall.method === "verify" &&
        !ctx.shadowed.has("approval") &&
        expr.args[0] !== undefined
      ) {
        const argsExpr = emitExpr(expr.args[0], ctx);
        return `(await __verifyApproval({ endpoint: ${JSON.stringify(ctx.endpointName)}, actor, token: c.req.header("x-verdict-approval"), args: ${argsExpr} }))`;
      }
      if (
        expr.callee.kind === "IdentExpr" &&
        !ctx.shadowed.has(expr.callee.name)
      ) {
        const externFn = ctx.checked.externFns.get(expr.callee.name);
        if (externFn !== undefined) {
          if (externFn.params.length === 0) {
            return `(await __extern_${externFn.name}(undefined))`;
          }
          const pairs = externFn.params.map((p, i) => {
            const arg = expr.args[i];
            const emittedArg = arg !== undefined ? emitExpr(arg, ctx) : "undefined";
            return `${formatObjectKey(p.name)}: ${emittedArg}`;
          });
          return `(await __extern_${externFn.name}({ ${pairs.join(", ")} }))`;
        }
      }
      const callee = emitExpr(expr.callee, ctx);
      const args = expr.args.map((a) => emitExpr(a, ctx)).join(", ");
      return `${callee}(${args})`;
    }
  }
}

function emitStatements(stmts: Statement[], ctx: EmitContext): string[] {
  const lines: string[] = [];
  for (const stmt of stmts) {
    lines.push(...emitStatement(stmt, ctx));
  }
  return lines;
}

function emitStatement(stmt: Statement, ctx: EmitContext): string[] {
  switch (stmt.kind) {
    case "LetStmt": {
      const emitted = emitExpr(stmt.value, ctx);
      let isDbFetch = false;
      ctx.idAliases.delete(stmt.name);
      if (stmt.value.kind === "CallExpr") {
        const dbCall = parseDbCall(stmt.value);
        if (
          dbCall !== undefined &&
          (dbCall.op === "get" || dbCall.op === "find") &&
          stmt.value.args[0] !== undefined
        ) {
          isDbFetch = true;
          ctx.fetchedRecordIds.set(stmt.name, {
            modelName: dbCall.modelName,
            idExpr: emitExpr(stmt.value.args[0], ctx),
          });
        } else if (
          dbCall?.op === "findFirst" &&
          stmt.value.args[0]?.kind === "ObjectExpr"
        ) {
          const idProp = stmt.value.args[0].properties.find(
            (p) => p.key === "id",
          );
          if (idProp !== undefined) {
            isDbFetch = true;
            ctx.fetchedRecordIds.set(stmt.name, {
              modelName: dbCall.modelName,
              idExpr: emitExpr(idProp.value, ctx),
            });
          }
        }
      } else if (stmt.value.kind === "IdentExpr") {
        const existingFetched = ctx.fetchedRecordIds.get(stmt.value.name);
        if (existingFetched !== undefined) {
          isDbFetch = true;
          ctx.fetchedRecordIds.set(stmt.name, { ...existingFetched });
        } else {
          const existingAlias = ctx.idAliases.get(stmt.value.name);
          if (existingAlias !== undefined) {
            ctx.idAliases.set(stmt.name, existingAlias);
          }
        }
      } else if (
        stmt.value.kind === "MemberExpr" &&
        stmt.value.property === "id" &&
        stmt.value.object.kind === "IdentExpr"
      ) {
        const existingFetched = ctx.fetchedRecordIds.get(stmt.value.object.name);
        if (existingFetched !== undefined) {
          ctx.idAliases.set(stmt.name, existingFetched.idExpr);
        } else {
          ctx.idAliases.set(stmt.name, `${stmt.value.object.name}.id`);
        }
      }
      if (!isDbFetch) {
        ctx.fetchedRecordIds.delete(stmt.name);
      }
      if (stmt.name === "clock") {
        ctx.shadowed.add("clock");
      }
      if (stmt.name === "approval") {
        ctx.shadowed.add("approval");
      }
      return [`const ${stmt.name} = ${emitted};`];
    }
    case "GuardStmt": {
      const cond = emitExpr(stmt.condition, ctx);
      if (Array.isArray(stmt.otherwise)) {
        const inner = indentLines(
          emitStatements(stmt.otherwise, cloneEmitContext(ctx)),
          2,
        );
        return [`if (!(${cond})) {`, ...inner, "}"];
      }
      return [`if (!(${cond})) {`, `  ${emitExpr(stmt.otherwise, ctx)};`, "}"];
    }
    case "IfStmt": {
      const cond = emitExpr(stmt.condition, ctx);
      const thenCtx = cloneEmitContext(ctx);
      const thenLines = indentLines(
        emitStatements(stmt.thenBranch, thenCtx),
        2,
      );
      if (stmt.elseBranch === undefined) {
        mergePendingTransitions(ctx, thenCtx);
        return [`if (${cond}) {`, ...thenLines, "}"];
      }
      if (Array.isArray(stmt.elseBranch)) {
        const elseCtx = cloneEmitContext(ctx);
        const elseLines = indentLines(
          emitStatements(stmt.elseBranch, elseCtx),
          2,
        );
        mergePendingTransitions(ctx, thenCtx);
        mergePendingTransitions(ctx, elseCtx);
        return [`if (${cond}) {`, ...thenLines, "} else {", ...elseLines, "}"];
      }
      const elseIfCtx = cloneEmitContext(ctx);
      const elseIfLines = emitStatement(stmt.elseBranch, elseIfCtx);
      mergePendingTransitions(ctx, thenCtx);
      mergePendingTransitions(ctx, elseIfCtx);
      if (elseIfLines.length > 0) {
        const first = elseIfLines[0] ?? "";
        return [`if (${cond}) {`, ...thenLines, `} else ${first}`, ...elseIfLines.slice(1)];
      }
      return [`if (${cond}) {`, ...thenLines, "}"];
    }
    case "TransitionStmt": {
      const targetExpr = emitExpr(stmt.target, ctx);
      const info = ctx.checked.resolvedTransitions.get(stmt);
      if (info === undefined) {
        return [`${targetExpr} = ${JSON.stringify(stmt.toState)};`];
      }
      const allowedLiterals = info.allowedFrom
        .map((s) => JSON.stringify(s))
        .join(", ");
      const label = `${info.modelName}.${info.fieldName}`;
      if (
        stmt.target.kind === "MemberExpr" &&
        stmt.target.object.kind === "IdentExpr"
      ) {
        const recordVar = stmt.target.object.name;
        const list = ctx.pendingTransitions.get(info.modelName) ?? [];
        const existing = list.find(
          (entry) =>
            entry.recordVar === recordVar && entry.fieldName === info.fieldName,
        );
        if (existing !== undefined) {
          existing.toState = info.toState;
        } else {
          list.push({
            recordVar,
            idExpr: ctx.fetchedRecordIds.get(recordVar)?.idExpr,
            fieldName: info.fieldName,
            allowedFrom: [...info.allowedFrom],
            toState: info.toState,
          });
          ctx.pendingTransitions.set(info.modelName, list);
        }
      }
      return [
        `assertStateTransition(${targetExpr}, [${allowedLiterals}], ${JSON.stringify(stmt.toState)}, ${JSON.stringify(label)});`,
        `${targetExpr} = ${JSON.stringify(stmt.toState)};`,
      ];
    }
    case "TransactionStmt": {
      const txDbName = ctx.txDepth === 0 ? "txDb" : `txDb_${ctx.txDepth}`;
      const txCtx: EmitContext = {
        ...ctx,
        dbExpr: txDbName,
        txDepth: ctx.txDepth + 1,
        shadowed: new Set(ctx.shadowed),
      };
      const hasReturn = containsReturnStmt(stmt.body);
      const bodyLines = indentLines(emitStatements(stmt.body, txCtx), 2);
      if (!hasReturn) {
        return [
          `await runInTransaction(${ctx.dbExpr}, async (${txDbName}) => {`,
          ...bodyLines,
          "});",
        ];
      }
      const txResName = ctx.txDepth === 0 ? "__txRes" : `__txRes_${ctx.txDepth}`;
      const lines = [
        `const ${txResName} = await runInTransaction(${ctx.dbExpr}, async (${txDbName}) => {`,
        ...bodyLines,
        "  return { __returned: false as const };",
        "});",
      ];
      if (ctx.txDepth > 0) {
        lines.push(
          `if (${txResName}.__returned) {`,
          `  return { __returned: true as const, value: ${txResName}.value };`,
          "}",
        );
      } else if (ctx.isIdempotent) {
        lines.push(
          `if (${txResName}.__returned) {`,
          `  const __result = ${txResName}.value;`,
          "  if (__idempotencyScopeKey !== undefined) {",
          "    await idempotencyStore.set(__idempotencyScopeKey, { status: 200, body: __result, fingerprint: __idempotencyFingerprint });",
          "  }",
          "  return c.json(__result);",
          "}",
        );
      } else {
        lines.push(
          `if (${txResName}.__returned) {`,
          `  return c.json(${txResName}.value);`,
          "}",
        );
      }
      return lines;
    }
    case "ReturnStmt": {
      if (ctx.txDepth > 0) {
        const val = stmt.value === undefined ? "null" : emitExpr(stmt.value, ctx);
        return [`return { __returned: true as const, value: ${val} };`];
      }
      if (stmt.value === undefined) {
        if (ctx.isIdempotent) {
          return [
            "if (__idempotencyScopeKey !== undefined) {",
            "  await idempotencyStore.set(__idempotencyScopeKey, { status: 200, body: null, fingerprint: __idempotencyFingerprint });",
            "}",
            "return c.json(null);",
          ];
        }
        return ["return c.json(null);"];
      }
      const val = emitExpr(stmt.value, ctx);
      if (ctx.isIdempotent) {
        return [
          `const __result = ${val};`,
          "if (__idempotencyScopeKey !== undefined) {",
          "  await idempotencyStore.set(__idempotencyScopeKey, { status: 200, body: __result, fingerprint: __idempotencyFingerprint });",
          "}",
          "return c.json(__result);",
        ];
      }
      return [`return c.json(${val});`];
    }
    case "ExprStmt":
      return [`${emitExpr(stmt.expr, ctx)};`];
  }
}

function formatEffect(effect: EffectDecl): string {
  const path = effect.path.join(".");
  if (effect.args.length === 0) {
    return path;
  }
  const args = effect.args.map((arg) => {
    switch (arg.kind) {
      case "IdentExpr":
        return arg.name;
      case "StringLit":
        return JSON.stringify(arg.value);
      case "IntLit":
        return String(arg.value);
      case "BoolLit":
        return arg.value ? "true" : "false";
      case "NullLit":
        return "null";
      case "MemberExpr":
        return `${arg.object.kind === "IdentExpr" ? arg.object.name : "..."}.${arg.property}`;
      default:
        return "...";
    }
  });
  return `${path}(${args.join(", ")})`;
}

function exprHasMemberAccess(expr: Expr, identName: string): boolean {
  switch (expr.kind) {
    case "MemberExpr":
      if (expr.object.kind === "IdentExpr" && expr.object.name === identName) {
        return true;
      }
      return exprHasMemberAccess(expr.object, identName);
    case "UnaryExpr":
      return exprHasMemberAccess(expr.operand, identName);
    case "BinaryExpr":
      return (
        exprHasMemberAccess(expr.left, identName) ||
        exprHasMemberAccess(expr.right, identName)
      );
    case "CallExpr":
      return (
        exprHasMemberAccess(expr.callee, identName) ||
        expr.args.some((a) => exprHasMemberAccess(a, identName))
      );
    case "IndexExpr":
      return (
        exprHasMemberAccess(expr.object, identName) ||
        exprHasMemberAccess(expr.index, identName)
      );
    case "ListExpr":
      return expr.elements.some((e) => exprHasMemberAccess(e, identName));
    case "ObjectExpr":
      return expr.properties.some((p) =>
        exprHasMemberAccess(p.value, identName),
      );
    case "IdentExpr":
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return false;
  }
}

function predParamToTs(
  pred: PredDecl,
  index: number,
  checked: CheckedProgram,
): string {
  const param = pred.params[index];
  if (param === undefined) {
    return "unknown";
  }
  if (param.type !== undefined) {
    return typeExprToTs(param.type, checked);
  }
  if (param.name === "actor") {
    return "AuthUser";
  }
  const inferred = checked.predParamTypes.get(pred.name)?.[index];
  if (
    inferred !== undefined &&
    !(inferred.kind === "primitive" && inferred.name === "Unknown")
  ) {
    return valueTypeToTs(inferred);
  }
  if (exprHasMemberAccess(pred.body, param.name)) {
    return "Record<string, unknown>";
  }
  return "unknown";
}

function buildPredFunction(pred: PredDecl, checked: CheckedProgram): string[] {
  const params = pred.params
    .map((p, i) => `${p.name}: ${predParamToTs(pred, i, checked)}`)
    .join(", ");
  const shadowed = new Set<string>();
  for (const p of pred.params) {
    if (p.name === "clock") {
      shadowed.add("clock");
    }
    if (p.name === "approval") {
      shadowed.add("approval");
    }
  }
  const emitCtx: EmitContext = {
    httpClientName: "",
    isIdempotent: false,
    endpointName: "",
    actorAlias: undefined,
    dbExpr: "options.db",
    txDepth: 0,
    checked,
    fetchedRecordIds: new Map(),
    idAliases: new Map(),
    pendingTransitions: new Map(),
    shadowed,
  };
  return [
    `function ${pred.name}(${params}): boolean {`,
    `  return ${emitExpr(pred.body, emitCtx)};`,
    "}",
  ];
}

function buildModelType(model: ModelInfo): string[] {
  const lines: string[] = [`export type ${model.name} = {`];
  for (const field of model.fields.values()) {
    lines.push(`  ${formatObjectKey(field.name)}: ${valueTypeToTs(field.type)};`);
  }
  lines.push("};");
  return lines;
}

function buildModelInterface(model: ModelInfo): string[] {
  const lines: string[] = [`export interface ${model.name} {`];
  for (const field of model.fields.values()) {
    lines.push(`  ${formatObjectKey(field.name)}: ${valueTypeToTs(field.type)};`);
  }
  lines.push("}");
  return lines;
}

function buildGuardrails(
  endpoint: EndpointDecl,
  info: EndpointInfo,
): EndpointGuardrails {
  const method = endpoint.method ?? "POST";
  return {
    name: endpoint.name,
    method,
    rateLimit: parseRateLimit(info.annotations.get("rate_limit")),
    humanOnly: info.annotations.has("human_only"),
    agentAllowed: parseAgentAllowed(info.annotations.get("agent_allowed")),
    requireApproval: info.annotations.has("require_approval") || info.usesCryptoApproval,
    idempotent: info.annotations.has("idempotent"),
    egressAllow: [...info.allowedEgressOrigins],
    effects: endpoint.effects.map(formatEffect),
  };
}

function generateServerTs(
  program: Program,
  checked: CheckedProgram,
): string {
  const endpoints: Array<{ decl: EndpointDecl; info: EndpointInfo }> = [];
  for (const decl of program.declarations) {
    if (decl.kind !== "EndpointDecl") {
      continue;
    }
    const info = checked.endpoints.get(decl.name);
    if (info !== undefined) {
      endpoints.push({ decl, info });
    }
  }

  const anyUsesApprovalHelper = endpoints.some(
    (e) => e.info.usesCryptoApproval || e.info.annotations.has("require_approval"),
  );
  const externList = [...checked.externFns.values()];
  const hasExterns = externList.length > 0;

  const lines: string[] = [
    'import { Hono } from "hono";',
    'import { z } from "zod";',
    "import {",
    "  type AgentBudgetStore,",
    "  type AgentBudgetStoreFactoryContext,",
    ...(anyUsesApprovalHelper ? ["  type ApprovalVerificationRequest,"] : []),
    "  type ApprovalVerifier,",
    "  type AuthUser,",
    "  type IdempotencyStore,",
    "  type IdempotencyStoreFactoryContext,",
    "  type RateLimiter,",
    "  type RateLimiterFactoryContext,",
    "  type VerdictDbAdapter,",
    "  VerdictHttpError,",
    "  type VerdictLogger,",
    "  anonymize,",
    "  assertStateTransition,",
    "  canonicalJson,",
    "  createAgentBudgetStore,",
    ...(hasExterns ? ["  createExternCaller,"] : []),
    "  createIdempotencyStore,",
    "  createRateLimiter,",
    "  createSafeHttpClient,",
    "  deny,",
    "  noopLogger,",
    "  parseDurationMs,",
    "  project,",
    "  redact,",
    "  runInTransaction,",
    "  sanitize,",
    '} from "@verdict-lang/runtime";',
    "",
  ];

  for (const model of checked.models.values()) {
    lines.push(...buildModelType(model));
    lines.push("");
  }

  for (const pred of checked.preds.values()) {
    lines.push(...buildPredFunction(pred, checked));
    lines.push("");
  }

  if (hasExterns) {
    lines.push("export interface VerdictExterns {");
    for (const ext of externList) {
      const retTs = externReturnTsType(ext);
      if (ext.params.length === 0) {
        lines.push(
          `  ${formatObjectKey(ext.name)}: () => ${retTs} | Promise<${retTs}>;`,
        );
      } else {
        const argsTs = externArgsTsType(ext);
        lines.push(
          `  ${formatObjectKey(ext.name)}: (args: ${argsTs}) => ${retTs} | Promise<${retTs}>;`,
        );
      }
    }
    lines.push("}", "");
  }

  lines.push(
    "export interface VerdictAppOptions {",
    "  db: VerdictDbAdapter;",
    "  getActor: (req: Request) => AuthUser | Promise<AuthUser>;",
    ...(hasExterns ? ["  externs: VerdictExterns;"] : []),
    "  fetchImpl?: typeof fetch;",
    "  logger?: VerdictLogger;",
    "  now?: () => number;",
    "  createRateLimiter?: (ctx: RateLimiterFactoryContext) => RateLimiter;",
    "  createIdempotencyStore?: (ctx: IdempotencyStoreFactoryContext) => IdempotencyStore;",
    "  createAgentBudgetStore?: (ctx: AgentBudgetStoreFactoryContext) => AgentBudgetStore;",
    "  verifyApproval?: ApprovalVerifier;",
    "}",
    "",
    "export function createVerdictApp(options: VerdictAppOptions): Hono {",
    "  const app = new Hono();",
    "  const logger = options.logger ?? noopLogger;",
    ...(hasExterns
      ? [
          "",
          '  if (options.externs === null || options.externs === undefined || typeof options.externs !== "object") {',
          '    throw new Error("options.externs is required");',
          "  }",
          ...externList.flatMap((ext) => {
            const nameJson = JSON.stringify(ext.name);
            const argsType = externArgsTsType(ext);
            const returnType = externReturnTsType(ext);
            const hasArgs = ext.params.length > 0;
            const hasReturn = ext.returnType !== undefined;
            const needsClone = ext.params.some((p) =>
              containsContainerType(p.type),
            );
            const paramNames = new Set(ext.params.map((p) => p.name));
            const out: string[] = [
              `  if (!Object.hasOwn(options.externs, ${nameJson}) || typeof options.externs.${ext.name} !== "function") {`,
              `    throw new Error("Missing required extern function '${ext.name}'");`,
              "  }",
            ];
            if (hasArgs) {
              const fields = ext.params.map(
                (p) => `${formatObjectKey(p.name)}: ${valueTypeToExternZod(p.type)}`,
              );
              out.push(
                `  const __externArgsSchema_${ext.name} = z.object({ ${fields.join(", ")} }).strict();`,
              );
            }
            if (hasReturn && ext.returnType !== undefined) {
              out.push(
                `  const __externReturnSchema_${ext.name} = ${valueTypeToExternZod(ext.returnType)};`,
              );
            }
            out.push(
              `  const __extern_${ext.name} = createExternCaller<${argsType}, ${returnType}>({`,
              `    name: ${nameJson},`,
              hasArgs
                ? `    fn: (args) => options.externs.${ext.name}(args),`
                : `    fn: () => options.externs.${ext.name}(),`,
              hasArgs
                ? `    parseArgs: (raw) => { const r = __externArgsSchema_${ext.name}.safeParse(raw); return r.success ? { success: true, data: r.data } : { success: false }; },`
                : '    parseArgs: (raw) => (raw === undefined ? { success: true, data: undefined } : { success: false }),',
              hasReturn
                ? `    parseReturn: (raw) => { const r = __externReturnSchema_${ext.name}.safeParse(raw); return r.success ? { success: true, data: r.data } : { success: false }; },`
                : "    parseReturn: (raw) => (raw === undefined || raw === null ? { success: true, data: undefined } : { success: false }),",
              ...(ext.decl.requires.length > 0
                ? [
                    `    checkRequires: (args) => ${ext.decl.requires.map((req) => `(${emitExternRequiresExpr(req, paramNames)})`).join(" && ")},`,
                  ]
                : []),
              ...(needsClone ? ["    cloneArgs: true,"] : []),
              "    logger,",
              "  });",
            );
            return out;
          }),
        ]
      : []),
    ...(anyUsesApprovalHelper
      ? [
          "",
          "  async function __verifyApproval(req: ApprovalVerificationRequest): Promise<boolean> {",
          "    if (options.verifyApproval === undefined) {",
          '      throw new VerdictHttpError(500, "Approval verifier is not configured for @require_approval endpoint");',
          "    }",
          "    try {",
          "      return Boolean(await options.verifyApproval(req));",
          "    } catch (err) {",
          "      if (err instanceof VerdictHttpError) {",
          "        throw err;",
          "      }",
          '      throw new VerdictHttpError(500, "Approval verification failed");',
          "    }",
          "  }",
        ]
      : []),
    "",
    '  app.use("*", async (c, next) => {',
    "    await next();",
    '    c.header("x-content-type-options", "nosniff");',
    "  });",
    "",
    "  app.onError((err) => {",
    "    if (err instanceof VerdictHttpError) {",
    "      return new Response(JSON.stringify({ error: err.message }), {",
    "        status: err.status,",
    '        headers: { "content-type": "application/json", "x-content-type-options": "nosniff" },',
    "      });",
    "    }",
    '    logger.error("Unhandled error", err);',
    '    return new Response(JSON.stringify({ error: "Internal server error" }), {',
    "      status: 500,",
    '      headers: { "content-type": "application/json", "x-content-type-options": "nosniff" },',
    "    });",
    "  });",
    "",
    `  app.get("/health", (c) => c.json({ ok: true, service: "verdict", endpoints: [${endpoints.map((e) => JSON.stringify(e.decl.name)).join(", ")}] }));`,
    "",
  );

  for (const { decl, info } of endpoints) {
    const method = decl.method ?? "POST";
    const honoMethod = method.toLowerCase();
    const isQuery = method === "GET";
    const actorParamName = findActorParamName(decl);
    const inputParams = decl.params.filter((p) => p.name !== actorParamName);
    const rateLimit = parseRateLimit(info.annotations.get("rate_limit"));
    const isHumanOnly = info.annotations.has("human_only");
    const agentAllowed = parseAgentAllowed(info.annotations.get("agent_allowed"));
    const isIdempotent = info.annotations.has("idempotent");
    const hasHttpEffect = decl.effects.some((e) => e.path[0] === "http");
    const limiterVar = `rateLimiter_${decl.name}`;
    const idempotencyVar = `idempotencyStore_${decl.name}`;
    const agentBudgetVar = `agentBudgetStore_${decl.name}`;
    const hasAgentRollingBudget =
      agentAllowed?.maxTotal !== undefined &&
      agentAllowed.per !== undefined &&
      inputParams.some((p) => p.name === "amount");
    const httpClientVar = `httpClient_${decl.name}`;
    const schemaVar = `inputSchema_${decl.name}`;

    const zodFields = inputParams.map((p) => {
      const pType = info.paramTypes.get(p.name) ?? {
        kind: "primitive" as const,
        name: "Unknown" as const,
      };
      return `${formatObjectKey(p.name)}: ${valueTypeToZod(pType, isQuery, checked)}`;
    });

    lines.push(
      `  const ${schemaVar} = z.object({ ${zodFields.join(", ")} });`,
    );
    if (rateLimit !== null) {
      lines.push(
        `  const ${limiterVar} = options.createRateLimiter`,
        "    ? options.createRateLimiter({",
        `        endpoint: ${JSON.stringify(decl.name)},`,
        `        max: ${rateLimit.max},`,
        `        windowMs: parseDurationMs(${JSON.stringify(rateLimit.per)}),`,
        `        per: ${JSON.stringify(rateLimit.per)},`,
        "        ...(options.now !== undefined ? { now: options.now } : {}),",
        "      })",
        `    : createRateLimiter(${rateLimit.max}, parseDurationMs(${JSON.stringify(rateLimit.per)}), options.now);`,
      );
    }
    if (isIdempotent) {
      lines.push(
        `  const ${idempotencyVar} = options.createIdempotencyStore`,
        `    ? options.createIdempotencyStore({ endpoint: ${JSON.stringify(decl.name)} })`,
        "    : createIdempotencyStore();",
      );
    }
    if (
      hasAgentRollingBudget &&
      agentAllowed?.maxTotal !== undefined &&
      agentAllowed.per !== undefined
    ) {
      lines.push(
        `  const ${agentBudgetVar} = options.createAgentBudgetStore`,
        "    ? options.createAgentBudgetStore({",
        `        endpoint: ${JSON.stringify(decl.name)},`,
        `        maxTotal: ${agentAllowed.maxTotal},`,
        `        windowMs: parseDurationMs(${JSON.stringify(agentAllowed.per)}),`,
        `        per: ${JSON.stringify(agentAllowed.per)},`,
        "        ...(options.now !== undefined ? { now: options.now } : {}),",
        "      })",
        `    : createAgentBudgetStore(${agentAllowed.maxTotal}, parseDurationMs(${JSON.stringify(agentAllowed.per)}), options.now);`,
      );
    }
    if (hasHttpEffect) {
      const originsLiteral = info.allowedEgressOrigins
        .map((o) => JSON.stringify(o))
        .join(", ");
      lines.push(
        `  const ${httpClientVar} = createSafeHttpClient([${originsLiteral}], options.fetchImpl);`,
      );
    }

    lines.push(`  app.${honoMethod}(${JSON.stringify(`/${decl.name}`)}, async (c) => {`);
    const handlerLines: string[] = [];

    handlerLines.push("const actor = await options.getActor(c.req.raw);");

    if (rateLimit !== null) {
      handlerLines.push(
        `if (!(await ${limiterVar}.check(\`\${actor.id}\`))) {`,
        '  deny(429, "Rate limit exceeded");',
        "}",
      );
    }

    const enforcesActiveActor =
      actorParamName !== undefined &&
      decl.requires.some((req) =>
        hasTopLevelActiveActorConjunct(req, actorParamName, checked.preds),
      );
    if (enforcesActiveActor) {
      handlerLines.push(
        "if (!actor.isActive) {",
        '  deny(403, "Inactive actor");',
        "}",
      );
    }

    if (isHumanOnly) {
      handlerLines.push(
        'if (actor.kind === "agent") {',
        '  deny(403, "Agent access forbidden");',
        "}",
      );
    }

    if (agentAllowed !== null && agentAllowed.scopes !== undefined) {
      const scopesLiteral = agentAllowed.scopes
        .map((s) => JSON.stringify(s))
        .join(", ");
      handlerLines.push(
        'if (actor.kind === "agent") {',
        `  const requiredScopes: readonly string[] = [${scopesLiteral}];`,
        "  const actorScopes = actor.scopes ?? [];",
        "  if (!requiredScopes.every((scope) => actorScopes.includes(scope))) {",
        '    deny(403, "Missing agent scope");',
        "  }",
        "}",
      );
    }

    if (isQuery) {
      handlerLines.push("const rawInput: unknown = c.req.query();");
    } else if (inputParams.length === 0) {
      handlerLines.push(
        "const rawInput: unknown = await c.req.json().catch(() => ({}));",
      );
    } else {
      handlerLines.push(
        "const rawInput: unknown = await c.req.json().catch(() => null);",
      );
    }

    handlerLines.push(
      `const parsed = ${schemaVar}.safeParse(rawInput);`,
      "if (!parsed.success) {",
      '  return c.json({ error: "Invalid input", details: parsed.error.issues }, 400);',
      "}",
    );

    if (inputParams.length > 0) {
      const names = inputParams.map((p) => p.name).join(", ");
      handlerLines.push(`const { ${names} } = parsed.data;`);
    }

    if (
      agentAllowed !== null &&
      agentAllowed.maxAmount !== undefined &&
      inputParams.some((p) => p.name === "amount")
    ) {
      handlerLines.push(
        `if (actor.kind === "agent" && (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount < 0 || amount > ${agentAllowed.maxAmount})) {`,
        '  deny(403, "Agent amount cap exceeded");',
        "}",
      );
    }

    const shadowed = new Set<string>();
    for (const p of decl.params) {
      if (p.name === "clock") {
        shadowed.add("clock");
      }
      if (p.name === "approval") {
        shadowed.add("approval");
      }
    }
    const emitCtx: EmitContext = {
      httpClientName: httpClientVar,
      isIdempotent,
      endpointName: decl.name,
      actorAlias:
        actorParamName !== undefined && actorParamName !== "actor"
          ? actorParamName
          : undefined,
      dbExpr: "options.db",
      txDepth: 0,
      checked,
      fetchedRecordIds: new Map(),
      idAliases: new Map(),
      pendingTransitions: new Map(),
      shadowed,
    };

    for (const req of decl.requires) {
      const remaining =
        enforcesActiveActor && actorParamName !== undefined
          ? stripTopLevelActiveActorConjunct(req, actorParamName)
          : req;
      if (remaining === undefined) {
        continue;
      }
      handlerLines.push(
        `if (!(${emitExpr(remaining, emitCtx)})) {`,
        '  throw new VerdictHttpError(400, "Precondition failed");',
        "}",
      );
    }

    if (isIdempotent) {
      handlerLines.push(
        `const idempotencyStore = ${idempotencyVar};`,
        'const __rawIdempotencyKey = c.req.header("idempotency-key");',
        "if (__rawIdempotencyKey !== undefined && __rawIdempotencyKey.length > 256) {",
        '  return c.json({ error: "Idempotency key too long (max 256 characters)" }, 400);',
        "}",
        "const __idempotencyScopeKey =",
        "  __rawIdempotencyKey !== undefined && __rawIdempotencyKey.length > 0",
        "    ? JSON.stringify([actor.id, __rawIdempotencyKey])",
        "    : undefined;",
        "const __idempotencyFingerprint = canonicalJson(parsed.data);",
        "if (__idempotencyScopeKey !== undefined) {",
        "  const cached = await idempotencyStore.get(__idempotencyScopeKey);",
        "  if (cached !== undefined) {",
        "    if (",
        "      cached.fingerprint === undefined ||",
        "      cached.fingerprint !== __idempotencyFingerprint",
        "    ) {",
        "      return new Response(",
        "        JSON.stringify({",
        '          error: "Idempotency key reused with different request payload",',
        "        }),",
        "        {",
        "          status: 409,",
        "          headers: {",
        '            "content-type": "application/json",',
        '            "x-content-type-options": "nosniff",',
        "          },",
        "        },",
        "      );",
        "    }",
        "    return new Response(JSON.stringify(cached.body), {",
        "      status: cached.status,",
        "      headers: {",
        '        "content-type": "application/json",',
        '        "x-content-type-options": "nosniff",',
        "      },",
        "    });",
        "  }",
        "}",
      );
    }

    const needsFailClosedApprovalCheck =
      info.annotations.has("require_approval") && !info.usesCryptoApproval;
    if (needsFailClosedApprovalCheck) {
      handlerLines.push(
        `if (!(await __verifyApproval({ endpoint: ${JSON.stringify(decl.name)}, actor, token: c.req.header("x-verdict-approval"), args: parsed.data }))) {`,
        '  deny(403, "Approval required");',
        "}",
      );
    }

    if (hasAgentRollingBudget) {
      handlerLines.push(
        "let __agentBudgetConsumed = false;",
        'if (actor.kind === "agent") {',
        `  __agentBudgetConsumed = await ${agentBudgetVar}.consume(\`\${actor.id}\`, amount);`,
        "  if (!__agentBudgetConsumed) {",
        '    deny(403, "Agent rolling budget exceeded");',
        "  }",
        "}",
        "try {",
        ...indentLines(emitStatements(decl.body, emitCtx), 2),
        "} catch (__budgetErr) {",
        "  if (__agentBudgetConsumed) {",
        `    await (${agentBudgetVar} as { refund?: (actorId: string, amount: number) => unknown }).refund?.(actor.id, amount);`,
        "  }",
        "  throw __budgetErr;",
        "}",
      );
    } else {
      handlerLines.push(...emitStatements(decl.body, emitCtx));
    }

    lines.push(...indentLines(handlerLines, 4));
    lines.push("  });", "");
  }

  lines.push("  return app;", "}", "");
  return lines.join("\n");
}

function generateClientTs(
  program: Program,
  checked: CheckedProgram,
): string {
  const endpoints: Array<{ decl: EndpointDecl; info: EndpointInfo }> = [];
  for (const decl of program.declarations) {
    if (decl.kind !== "EndpointDecl") {
      continue;
    }
    const info = checked.endpoints.get(decl.name);
    if (info !== undefined) {
      endpoints.push({ decl, info });
    }
  }

  const lines: string[] = [];

  for (const model of checked.models.values()) {
    lines.push(...buildModelInterface(model));
    lines.push("");
  }

  for (const { decl, info } of endpoints) {
    const typePrefix = capitalize(decl.name);
    const actorParamName = findActorParamName(decl);
    const inputParams = decl.params.filter((p) => p.name !== actorParamName);
    lines.push(`export interface ${typePrefix}Input {`);
    for (const param of inputParams) {
      const pType = info.paramTypes.get(param.name) ?? {
        kind: "primitive" as const,
        name: "Unknown" as const,
      };
      lines.push(`  ${formatObjectKey(param.name)}: ${valueTypeToTs(pType)};`);
    }
    lines.push("}");
    const outputTs =
      decl.returnType !== undefined
        ? typeExprToTs(decl.returnType, checked)
        : "unknown";
    lines.push(`export type ${typePrefix}Output = ${outputTs};`, "");
  }

  lines.push(
    "export interface VerdictClientOptions {",
    "  baseUrl: string;",
    "  fetch?: typeof fetch;",
    "  getHeaders?: () => Record<string, string> | Promise<Record<string, string>>;",
    "}",
    "",
    "export class VerdictClientError extends Error {",
    "  readonly status: number;",
    "  readonly body: unknown;",
    "",
    "  constructor(status: number, body: unknown, message?: string) {",
    '    super(message ?? `Request failed with status ${status}`);',
    '    this.name = "VerdictClientError";',
    "    this.status = status;",
    "    this.body = body;",
    "  }",
    "}",
    "",
    "export function createVerdictClient(options: VerdictClientOptions) {",
    "  const fetchImpl = options.fetch ?? globalThis.fetch;",
    '  const baseUrl = options.baseUrl.replace(/\\/+$/, "");',
    "",
    "  async function request<T>(",
    "    method: string,",
    "    route: string,",
    "    input: Record<string, unknown>,",
    "    callOptions?: { idempotencyKey?: string; approvalToken?: string },",
    "  ): Promise<T> {",
    "    const customHeaders = options.getHeaders ? await options.getHeaders() : {};",
    "    const headers = new Headers(customHeaders);",
    '    if (callOptions?.idempotencyKey !== undefined && callOptions.idempotencyKey.length > 0) {',
    '      headers.set("idempotency-key", callOptions.idempotencyKey);',
    "    }",
    '    if (callOptions?.approvalToken !== undefined && callOptions.approvalToken.length > 0) {',
    '      headers.set("x-verdict-approval", callOptions.approvalToken);',
    "    }",
    "    let url = `${baseUrl}${route}`;",
    "    const init: RequestInit = { method, headers };",
    '    if (method === "GET") {',
    "      const params = new URLSearchParams();",
    "      for (const [key, value] of Object.entries(input)) {",
    "        if (value !== undefined) {",
    "          params.set(key, String(value));",
    "        }",
    "      }",
    "      const qs = params.toString();",
    "      if (qs.length > 0) {",
    "        url = `${url}?${qs}`;",
    "      }",
    "    } else {",
    '      headers.set("content-type", "application/json");',
    "      init.body = JSON.stringify(input);",
    "    }",
    "    const res = await fetchImpl(url, init);",
    '    const contentType = res.headers.get("content-type") ?? "";',
    '    const body: unknown = contentType.includes("application/json")',
    "      ? await res.json()",
    "      : await res.text();",
    "    if (!res.ok) {",
    "      throw new VerdictClientError(res.status, body);",
    "    }",
    "    return body as T;",
    "  }",
    "",
    "  return {",
  );

  for (const { decl, info } of endpoints) {
    const typePrefix = capitalize(decl.name);
    const method = decl.method ?? "POST";
    const isIdempotent = info.annotations.has("idempotent");
    const usesApproval =
      info.usesCryptoApproval || info.annotations.has("require_approval");
    const route = `/${decl.name}`;
    const actorParamName = findActorParamName(decl);
    const inputParams = decl.params.filter((p) => p.name !== actorParamName);
    const hasInputs = inputParams.length > 0;
    const inputArg = hasInputs
      ? `input: ${typePrefix}Input`
      : `input: ${typePrefix}Input = {}`;

    if (isIdempotent || usesApproval) {
      const optFields: string[] = [];
      if (isIdempotent) {
        optFields.push("idempotencyKey?: string");
      }
      if (usesApproval) {
        optFields.push("approvalToken?: string");
      }
      lines.push(
        `    async ${decl.name}(${inputArg}, callOptions?: { ${optFields.join("; ")} }): Promise<${typePrefix}Output> {`,
        `      return request<${typePrefix}Output>(${JSON.stringify(method)}, ${JSON.stringify(route)}, { ...input }, callOptions);`,
        "    },",
      );
    } else {
      lines.push(
        `    async ${decl.name}(${inputArg}): Promise<${typePrefix}Output> {`,
        `      return request<${typePrefix}Output>(${JSON.stringify(method)}, ${JSON.stringify(route)}, { ...input });`,
        "    },",
      );
    }
  }

  lines.push("  };", "}", "");
  return lines.join("\n");
}

function generateVerdictJson(
  program: Program,
  checked: CheckedProgram,
  verification: VerificationResult,
): string {
  const guardrails: EndpointGuardrails[] = [];
  for (const decl of program.declarations) {
    if (decl.kind !== "EndpointDecl") {
      continue;
    }
    const info = checked.endpoints.get(decl.name);
    if (info !== undefined) {
      guardrails.push(buildGuardrails(decl, info));
    }
  }

  const hasErrors = verification.diagnostics.some(
    (d) => d.severity === "error",
  );
  const warnings = verification.diagnostics.filter(
    (d) => d.severity === "warning",
  );

  const externList = [...checked.externFns.values()];
  const hasExterns = externList.length > 0;
  const externFnsSummary = externList.map((ext) => ({
    name: ext.name,
    readonly: ext.isReadonly,
    piiSink: ext.isPiiSink,
    allowPiiParams: ext.params.filter((p) => p.allowPii).map((p) => p.name),
    allowUntrustedParams: ext.params
      .filter((p) => p.allowUntrusted)
      .map((p) => p.name),
    requires: ext.decl.requires.map(formatExternVerdictExpr),
  }));

  const certificate = {
    version: "0.8.0",
    file: program.file,
    status: hasErrors ? "failed" : "verified",
    ...(warnings.length > 0
      ? {
          warningCount: warnings.length,
          warnings: warnings.map((w) => ({
            code: w.code,
            message: w.message,
          })),
        }
      : {}),
    provedClaims: verification.provedClaims,
    guardrails,
    ...(hasExterns ? { externFns: externFnsSummary } : {}),
    trustedComputingBase: [
      "Specification accuracy: Verdict proves properties against the declared models, policies, invariants, and contracts.",
      "Verdict compiler and Z3 SMT solver used for static checking and formal verification.",
      "Execution runtime (Node.js/Bun/Cloudflare Workers), Hono router, and Zod schema validation.",
      "Database adapter isolation, transactional integrity, and row-level enforcement.",
      "Authentication boundary implemented by the caller-supplied getActor(req) callback.",
      ...(hasExterns
        ? [
            `Extern function host implementations (outside SMT proof): ${externList.map((e) => e.name).join(", ")}.`,
          ]
        : []),
    ],
  };

  return JSON.stringify(certificate, null, 2);
}

function quoteSqlIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function quoteSqlString(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function collectExprIdents(expr: Expr, out = new Set<string>()): Set<string> {
  switch (expr.kind) {
    case "IdentExpr":
      out.add(expr.name);
      return out;
    case "UnaryExpr":
      return collectExprIdents(expr.operand, out);
    case "BinaryExpr":
      collectExprIdents(expr.left, out);
      collectExprIdents(expr.right, out);
      return out;
    case "MemberExpr":
      return collectExprIdents(expr.object, out);
    case "IndexExpr":
      collectExprIdents(expr.object, out);
      collectExprIdents(expr.index, out);
      return out;
    case "CallExpr":
      collectExprIdents(expr.callee, out);
      for (const arg of expr.args) {
        collectExprIdents(arg, out);
      }
      return out;
    case "ListExpr":
      for (const elem of expr.elements) {
        collectExprIdents(elem, out);
      }
      return out;
    case "ObjectExpr":
      for (const prop of expr.properties) {
        collectExprIdents(prop.value, out);
      }
      return out;
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return out;
  }
}

function emitSqlInvariant(
  expr: Expr,
  model: ModelInfo,
  sqlDialect: SqlDialect,
): string | undefined {
  switch (expr.kind) {
    case "IntLit":
      return String(expr.value);
    case "BoolLit":
      if (sqlDialect === "postgres") {
        return expr.value ? "TRUE" : "FALSE";
      }
      return expr.value ? "1" : "0";
    case "StringLit":
      return quoteSqlString(expr.value);
    case "IdentExpr":
      if (!model.fields.has(expr.name)) {
        return undefined;
      }
      return quoteSqlIdent(expr.name);
    case "UnaryExpr": {
      const inner = emitSqlInvariant(expr.operand, model, sqlDialect);
      if (inner === undefined) {
        return undefined;
      }
      if (expr.op === "!") {
        return `(NOT (${inner}))`;
      }
      return `(-(${inner}))`;
    }
    case "BinaryExpr": {
      const left = emitSqlInvariant(expr.left, model, sqlDialect);
      const right = emitSqlInvariant(expr.right, model, sqlDialect);
      if (left === undefined || right === undefined) {
        return undefined;
      }
      let sqlOp: string;
      switch (expr.op) {
        case "&&":
          sqlOp = "AND";
          break;
        case "||":
          sqlOp = "OR";
          break;
        case "==":
          sqlOp = "=";
          break;
        case "!=":
          sqlOp = "<>";
          break;
        case "<":
        case "<=":
        case ">":
        case ">=":
        case "+":
        case "-":
        case "*":
        case "/":
          sqlOp = expr.op;
          break;
      }
      return `(${left} ${sqlOp} ${right})`;
    }
    case "NullLit":
    case "MemberExpr":
    case "CallExpr":
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
      return undefined;
  }
}

function generateSchemaSql(
  checked: CheckedProgram,
  sqlDialect: SqlDialect = "sqlite",
): string {
  const statements: string[] = [];

  for (const model of checked.models.values()) {
    const clauses: string[] = [];
    const tableConstraints: string[] = [];
    const indexCols: string[][] = [];

    for (const field of model.fields.values()) {
      const col = quoteSqlIdent(field.name);
      const parts: string[] = [col];

      if (field.name === "id") {
        if (field.type.kind === "primitive" && field.type.name === "Int") {
          parts.push("INTEGER PRIMARY KEY");
        } else {
          parts.push("TEXT PRIMARY KEY");
        }
      } else {
        let typeCheck: string | undefined;
        switch (field.type.kind) {
          case "primitive":
            switch (field.type.name) {
              case "Int":
                parts.push("INTEGER NOT NULL");
                break;
              case "Bool":
                if (sqlDialect === "postgres") {
                  parts.push("BOOLEAN NOT NULL");
                } else {
                  parts.push("INTEGER NOT NULL");
                  typeCheck = `CHECK (${col} IN (0, 1))`;
                }
                break;
              case "Id":
              case "String":
              case "Null":
              case "Unknown":
                parts.push("TEXT NOT NULL");
                break;
            }
            break;
          case "state":
            parts.push("TEXT NOT NULL");
            if (field.type.variants.length > 0) {
              const allowed = field.type.variants.map(quoteSqlString).join(", ");
              typeCheck = `CHECK (${col} IN (${allowed}))`;
            }
            break;
          case "model":
          case "list":
          case "object":
            parts.push("TEXT NOT NULL");
            break;
          case "option":
            parts.push("TEXT");
            break;
        }
        if (field.isUnique === true) {
          parts.push("UNIQUE");
        }
        if (typeCheck !== undefined) {
          parts.push(typeCheck);
        }
      }

      if (field.decl.invariant !== undefined) {
        const conjuncts: Expr[] = [];
        const splitConjuncts = (e: Expr): void => {
          if (e.kind === "BinaryExpr" && e.op === "&&") {
            splitConjuncts(e.left);
            splitConjuncts(e.right);
          } else {
            conjuncts.push(e);
          }
        };
        splitConjuncts(field.decl.invariant);
        for (const conjunct of conjuncts) {
          const sqlCheck = emitSqlInvariant(conjunct, model, sqlDialect);
          if (sqlCheck !== undefined) {
            const checkExpr =
              sqlCheck.startsWith("(") && sqlCheck.endsWith(")")
                ? sqlCheck
                : `(${sqlCheck})`;
            const refs = collectExprIdents(conjunct);
            const onlySelf =
              refs.size === 0 || (refs.size === 1 && refs.has(field.name));
            if (onlySelf) {
              parts.push(`CHECK ${checkExpr}`);
            } else {
              tableConstraints.push(`CHECK ${checkExpr}`);
            }
          }
        }
      }

      clauses.push(parts.join(" "));

      if (field.refModel !== undefined) {
        tableConstraints.push(
          `FOREIGN KEY (${col}) REFERENCES ${quoteSqlIdent(field.refModel)}("id")`,
        );
      }

      if (field.isIndexed === true) {
        indexCols.push([field.name]);
      }
    }

    const seenUnique = new Set<string>();
    for (const cols of model.uniqueConstraints) {
      const key = cols.join("\0");
      if (seenUnique.has(key)) {
        continue;
      }
      seenUnique.add(key);
      tableConstraints.push(`UNIQUE (${cols.map(quoteSqlIdent).join(", ")})`);
    }

    const allClauses = [...clauses, ...tableConstraints];
    const body = allClauses.map((c) => `  ${c}`).join(",\n");
    statements.push(
      `CREATE TABLE IF NOT EXISTS ${quoteSqlIdent(model.name)} (\n${body}\n);`,
    );

    const seenIndex = new Set<string>();
    for (const cols of [...indexCols, ...model.indexes]) {
      const key = cols.join("\0");
      if (seenIndex.has(key)) {
        continue;
      }
      seenIndex.add(key);
      const indexName = quoteSqlIdent(`idx_${model.name}_${cols.join("_")}`);
      const colList = cols.map(quoteSqlIdent).join(", ");
      statements.push(
        `CREATE INDEX IF NOT EXISTS ${indexName} ON ${quoteSqlIdent(model.name)} (${colList});`,
      );
    }
  }

  return statements.length === 0 ? "" : `${statements.join("\n\n")}\n`;
}

export function generateArtifacts(
  program: Program,
  checked: CheckedProgram,
  verification: VerificationResult,
  options?: GenerateArtifactsOptions,
): GeneratedArtifacts {
  const sqlDialect: SqlDialect = options?.sqlDialect ?? "sqlite";
  return {
    serverTs: generateServerTs(program, checked),
    clientTs: generateClientTs(program, checked),
    verdictJson: generateVerdictJson(program, checked, verification),
    schemaSql: generateSchemaSql(checked, sqlDialect),
    openapiJson: generateOpenApiJson(program, checked),
    mcpToolsTs: generateMcpToolsTs(program, checked),
  };
}
