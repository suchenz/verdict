import type {
  Annotation,
  EffectDecl,
  EndpointDecl,
  Expr,
  Program,
  TypeExpr,
} from "./ast.js";
import type { CheckedProgram, EndpointInfo, ModelInfo, ValueType } from "./checker.js";

export type JsonSchema = Record<string, unknown>;

export interface OpenApiOptions {
  title?: string;
  version?: string;
}

export interface RateLimitConfig {
  max: number;
  per: string;
}

export interface AgentAllowedConfig {
  scopes?: string[];
  maxAmount?: number;
  maxTotal?: number;
  per?: string;
}

export interface EndpointGuardrails {
  name: string;
  method: string;
  rateLimit: RateLimitConfig | null;
  humanOnly: boolean;
  agentAllowed: AgentAllowedConfig | null;
  requireApproval: boolean;
  idempotent: boolean;
  egressAllow: string[];
  effects: string[];
}

export interface JsonSchemaOptions {
  inlineModels?: boolean;
  seenModels?: Set<string>;
}

function getNamedAnnotationArg(
  ann: Annotation,
  name: string,
): Expr | undefined {
  for (const arg of ann.args) {
    if (arg.name === name) {
      return arg.value;
    }
  }
  return undefined;
}

export function parseRateLimit(
  ann: Annotation | undefined,
): RateLimitConfig | null {
  if (ann === undefined) {
    return null;
  }
  const maxExpr = getNamedAnnotationArg(ann, "max") ?? ann.args[0]?.value;
  const perExpr = getNamedAnnotationArg(ann, "per") ?? ann.args[1]?.value;
  if (
    maxExpr === undefined ||
    maxExpr.kind !== "IntLit" ||
    perExpr === undefined ||
    perExpr.kind !== "StringLit"
  ) {
    return null;
  }
  return { max: maxExpr.value, per: perExpr.value };
}

export function parseAgentAllowed(
  ann: Annotation | undefined,
): AgentAllowedConfig | null {
  if (ann === undefined) {
    return null;
  }
  const config: AgentAllowedConfig = {};
  const scopesExpr = getNamedAnnotationArg(ann, "scopes");
  if (scopesExpr !== undefined && scopesExpr.kind === "ListExpr") {
    const scopes: string[] = [];
    for (const elem of scopesExpr.elements) {
      if (elem.kind === "StringLit") {
        scopes.push(elem.value);
      }
    }
    config.scopes = scopes;
  }
  const maxAmountExpr = getNamedAnnotationArg(ann, "maxAmount");
  if (maxAmountExpr !== undefined && maxAmountExpr.kind === "IntLit") {
    config.maxAmount = maxAmountExpr.value;
  }
  const maxTotalExpr = getNamedAnnotationArg(ann, "maxTotal");
  if (maxTotalExpr !== undefined && maxTotalExpr.kind === "IntLit") {
    config.maxTotal = maxTotalExpr.value;
  }
  const perExpr = getNamedAnnotationArg(ann, "per");
  if (perExpr !== undefined && perExpr.kind === "StringLit") {
    config.per = perExpr.value;
  }
  return config;
}

export function findActorParamName(endpoint: EndpointDecl): string | undefined {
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

export function extractEgressOrigins(info: EndpointInfo): string[] {
  return [...info.allowedEgressOrigins];
}

export function formatEffect(effect: EffectDecl): string {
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

export function buildEndpointGuardrails(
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
    egressAllow: extractEgressOrigins(info),
    effects: endpoint.effects.map(formatEffect),
  };
}

function buildModelObjectSchema(
  model: ModelInfo,
  checked: CheckedProgram,
  options?: JsonSchemaOptions,
): JsonSchema {
  const properties: Record<string, JsonSchema> = {};
  const required: string[] = [];

  for (const field of model.fields.values()) {
    const fieldSchema = valueTypeToJsonSchema(field.type, checked, options);
    if (field.taints.size > 0) {
      fieldSchema["x-verdict-taint"] = [...field.taints].sort();
      if (field.taints.has("secret")) {
        fieldSchema["writeOnly"] = true;
      }
    }
    properties[field.name] = fieldSchema;
    if (field.type.kind !== "option") {
      required.push(field.name);
    }
  }

  return {
    type: "object",
    properties,
    required,
    additionalProperties: false,
  };
}

export function valueTypeToJsonSchema(
  type: ValueType,
  checked: CheckedProgram,
  options?: JsonSchemaOptions,
): JsonSchema {
  switch (type.kind) {
    case "primitive":
      switch (type.name) {
        case "Id":
        case "String":
          return { type: "string" };
        case "Int":
          return { type: "integer" };
        case "Bool":
          return { type: "boolean" };
        case "Null":
          return { type: "null" };
        case "Unknown":
          return {};
      }
    case "state":
      return { type: "string", enum: [...type.variants] };
    case "model": {
      if (options?.inlineModels === true) {
        const seen = options.seenModels ?? new Set<string>();
        if (seen.has(type.name)) {
          return { type: "object" };
        }
        const model = checked.models.get(type.name);
        if (model === undefined) {
          return { type: "object" };
        }
        const nextSeen = new Set(seen);
        nextSeen.add(type.name);
        return buildModelObjectSchema(model, checked, {
          inlineModels: true,
          seenModels: nextSeen,
        });
      }
      return { $ref: `#/components/schemas/${type.name}` };
    }
    case "list":
      return {
        type: "array",
        items: valueTypeToJsonSchema(type.element, checked, options),
      };
    case "option":
      return {
        anyOf: [
          valueTypeToJsonSchema(type.inner, checked, options),
          { type: "null" },
        ],
      };
    case "object": {
      const properties: Record<string, JsonSchema> = {};
      const required: string[] = [];
      for (const [key, val] of Object.entries(type.fields)) {
        properties[key] = valueTypeToJsonSchema(val, checked, options);
        if (val.kind !== "option") {
          required.push(key);
        }
      }
      return {
        type: "object",
        properties,
        required,
        additionalProperties: false,
      };
    }
  }
}

function isOptionTypeExpr(typeExpr: TypeExpr, checked: CheckedProgram): boolean {
  if (typeExpr.kind === "GenericType" && typeExpr.name === "Option") {
    return true;
  }
  if (typeExpr.kind === "DottedType") {
    const modelName = typeExpr.parts[0];
    const fieldName = typeExpr.parts[1];
    if (modelName !== undefined && fieldName !== undefined) {
      const fieldInfo = checked.models.get(modelName)?.fields.get(fieldName);
      return fieldInfo?.type.kind === "option";
    }
  }
  return false;
}

export function typeExprToJsonSchema(
  typeExpr: TypeExpr,
  checked: CheckedProgram,
  options?: JsonSchemaOptions,
): JsonSchema {
  switch (typeExpr.kind) {
    case "NamedType":
      switch (typeExpr.name) {
        case "Id":
        case "String":
          return { type: "string" };
        case "Int":
          return { type: "integer" };
        case "Bool":
          return { type: "boolean" };
        case "Null":
          return { type: "null" };
        default:
          if (checked.models.has(typeExpr.name)) {
            return valueTypeToJsonSchema(
              { kind: "model", name: typeExpr.name },
              checked,
              options,
            );
          }
          return {};
      }
    case "DottedType": {
      const modelName = typeExpr.parts[0];
      const fieldName = typeExpr.parts[1];
      if (modelName !== undefined && fieldName !== undefined) {
        const fieldInfo = checked.models.get(modelName)?.fields.get(fieldName);
        if (fieldInfo !== undefined) {
          return valueTypeToJsonSchema(fieldInfo.type, checked, options);
        }
      }
      return {};
    }
    case "StateType":
      return { type: "string", enum: [...typeExpr.variants] };
    case "GenericType":
      if (typeExpr.name === "List" && typeExpr.typeArgs[0] !== undefined) {
        return {
          type: "array",
          items: typeExprToJsonSchema(typeExpr.typeArgs[0], checked, options),
        };
      }
      if (typeExpr.name === "Option" && typeExpr.typeArgs[0] !== undefined) {
        return {
          anyOf: [
            typeExprToJsonSchema(typeExpr.typeArgs[0], checked, options),
            { type: "null" },
          ],
        };
      }
      return {};
    case "ObjectType": {
      const properties: Record<string, JsonSchema> = {};
      const required: string[] = [];
      for (const field of typeExpr.fields) {
        properties[field.name] = typeExprToJsonSchema(field.type, checked, options);
        if (!isOptionTypeExpr(field.type, checked)) {
          required.push(field.name);
        }
      }
      return {
        type: "object",
        properties,
        required,
        additionalProperties: false,
      };
    }
  }
}

function hasDbEffect(decl: EndpointDecl, ops: readonly string[]): boolean {
  return decl.effects.some(
    (e) =>
      e.path[0] === "db" &&
      e.path[1] !== undefined &&
      ops.includes(e.path[1]),
  );
}

function errorResponse(description: string): JsonSchema {
  return {
    description,
    content: {
      "application/json": {
        schema: { $ref: "#/components/schemas/ErrorResponse" },
      },
    },
  };
}

export function generateOpenApiJson(
  program: Program,
  checked: CheckedProgram,
  options?: OpenApiOptions,
): string {
  const schemas: Record<string, JsonSchema> = {
    ErrorResponse: {
      type: "object",
      properties: {
        error: { type: "string" },
        details: { type: "array", items: {} },
      },
      required: ["error"],
    },
  };

  for (const model of checked.models.values()) {
    schemas[model.name] = buildModelObjectSchema(model, checked);
  }

  const paths: Record<string, Record<string, JsonSchema>> = {
    "/health": {
      get: {
        operationId: "health",
        responses: {
          "200": {
            description: "OK",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    ok: { type: "boolean" },
                    service: { type: "string" },
                    endpoints: { type: "array", items: { type: "string" } },
                  },
                  required: ["ok", "service", "endpoints"],
                  additionalProperties: false,
                },
              },
            },
          },
        },
      },
    },
  };

  for (const decl of program.declarations) {
    if (decl.kind !== "EndpointDecl") {
      continue;
    }
    const info = checked.endpoints.get(decl.name);
    if (info === undefined) {
      continue;
    }

    const guardrails = buildEndpointGuardrails(decl, info);
    const method = guardrails.method.toLowerCase();
    const actorParamName = findActorParamName(decl);
    const inputParams = decl.params.filter((p) => p.name !== actorParamName);

    const parameters: JsonSchema[] = [];
    if (guardrails.idempotent) {
      parameters.push({
        name: "Idempotency-Key",
        in: "header",
        required: false,
        schema: { type: "string" },
      });
    }
    if (guardrails.requireApproval) {
      parameters.push({
        name: "x-verdict-approval",
        in: "header",
        required: false,
        schema: { type: "string" },
        description: "Signed single-use approval token bound to this endpoint, actor, and arguments.",
      });
    }

    const operation: JsonSchema = {
      operationId: decl.name,
      security: [{ bearerAuth: [] }],
    };

    if (method === "get") {
      for (const param of inputParams) {
        const pType: ValueType = info.paramTypes.get(param.name) ?? {
          kind: "primitive",
          name: "Unknown",
        };
        parameters.push({
          name: param.name,
          in: "query",
          required: pType.kind !== "option",
          schema: valueTypeToJsonSchema(pType, checked),
        });
      }
    } else if (inputParams.length > 0) {
      const properties: Record<string, JsonSchema> = {};
      const required: string[] = [];
      for (const param of inputParams) {
        const pType: ValueType = info.paramTypes.get(param.name) ?? {
          kind: "primitive",
          name: "Unknown",
        };
        properties[param.name] = valueTypeToJsonSchema(pType, checked);
        if (pType.kind !== "option") {
          required.push(param.name);
        }
      }
      operation["requestBody"] = {
        required: true,
        content: {
          "application/json": {
            schema: {
              type: "object",
              properties,
              required,
              additionalProperties: false,
            },
          },
        },
      };
    }

    if (parameters.length > 0) {
      operation["parameters"] = parameters;
    }

    const responseSchema =
      decl.returnType !== undefined
        ? typeExprToJsonSchema(decl.returnType, checked)
        : {};
    const responses: Record<string, JsonSchema> = {
      "200": {
        description: "OK",
        content: {
          "application/json": {
            schema: responseSchema,
          },
        },
      },
      "400": errorResponse("Bad Request"),
      "401": errorResponse("Unauthorized"),
      "403": errorResponse("Forbidden"),
    };

    if (hasDbEffect(decl, ["read"])) {
      responses["404"] = errorResponse("Not Found");
    }
    if (guardrails.idempotent || hasDbEffect(decl, ["write", "delete"])) {
      responses["409"] = errorResponse("Conflict");
    }
    if (guardrails.rateLimit !== null) {
      responses["429"] = errorResponse("Too Many Requests");
    }

    operation["responses"] = responses;
    operation["x-verdict-guardrails"] = {
      rateLimit: guardrails.rateLimit,
      humanOnly: guardrails.humanOnly,
      agentAllowed: guardrails.agentAllowed,
      requireApproval: guardrails.requireApproval,
      idempotent: guardrails.idempotent,
      egressAllow: guardrails.egressAllow,
      effects: guardrails.effects,
    };

    const route = `/${decl.name}`;
    const pathItem = paths[route] ?? {};
    pathItem[method] = operation;
    paths[route] = pathItem;
  }

  const doc = {
    openapi: "3.1.0",
    info: {
      title: options?.title ?? program.file,
      version: options?.version ?? "0.8.0",
      "x-verdict-source": program.file,
    },
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "JWT",
        },
      },
      schemas,
    },
    paths,
  };

  return `${JSON.stringify(doc, null, 2)}\n`;
}
