import type { EndpointDecl, Program } from "./ast.js";
import type { CheckedProgram, ValueType } from "./checker.js";
import {
  buildEndpointGuardrails,
  findActorParamName,
  valueTypeToJsonSchema,
  type EndpointGuardrails,
  type JsonSchema,
} from "./openapi.js";

interface AgentToolEntry {
  decl: EndpointDecl;
  guardrails: EndpointGuardrails;
  usesApproval: boolean;
  inputParams: EndpointDecl["params"];
  inputSchema: JsonSchema;
  description: string;
}

function capitalize(name: string): string {
  if (name.length === 0) {
    return name;
  }
  return name.slice(0, 1).toUpperCase() + name.slice(1);
}

function formatToolDescription(
  decl: EndpointDecl,
  guardrails: EndpointGuardrails,
): string {
  const parts: string[] = [`${guardrails.method} /${decl.name}`];
  if (guardrails.requireApproval) {
    parts.push("requires human approval (x-verdict-approval token header)");
  }
  if (guardrails.idempotent) {
    parts.push("idempotent");
  }
  if (guardrails.agentAllowed !== null) {
    if (
      guardrails.agentAllowed.scopes !== undefined &&
      guardrails.agentAllowed.scopes.length > 0
    ) {
      parts.push(`scopes: ${guardrails.agentAllowed.scopes.join(", ")}`);
    }
    if (guardrails.agentAllowed.maxAmount !== undefined) {
      parts.push(`maxAmount: ${guardrails.agentAllowed.maxAmount}`);
    }
    if (
      guardrails.agentAllowed.maxTotal !== undefined &&
      guardrails.agentAllowed.per !== undefined
    ) {
      parts.push(
        `maxTotal: ${guardrails.agentAllowed.maxTotal}/${guardrails.agentAllowed.per}`,
      );
    }
  }
  if (guardrails.effects.length > 0) {
    parts.push(`effects: ${guardrails.effects.join(", ")}`);
  }
  return parts.join("; ");
}

export function generateMcpToolsTs(
  program: Program,
  checked: CheckedProgram,
): string {
  const agentCallable: AgentToolEntry[] = [];
  const excludedHumanOnly: string[] = [];

  for (const decl of program.declarations) {
    if (decl.kind !== "EndpointDecl") {
      continue;
    }
    const info = checked.endpoints.get(decl.name);
    if (info === undefined) {
      continue;
    }

    const guardrails = buildEndpointGuardrails(decl, info);
    if (guardrails.humanOnly) {
      excludedHumanOnly.push(decl.name);
      continue;
    }

    const actorParamName = findActorParamName(decl);
    const inputParams = decl.params.filter((p) => p.name !== actorParamName);
    const properties: Record<string, JsonSchema> = {};
    const required: string[] = [];

    for (const param of inputParams) {
      const pType: ValueType = info.paramTypes.get(param.name) ?? {
        kind: "primitive",
        name: "Unknown",
      };
      properties[param.name] = valueTypeToJsonSchema(pType, checked, {
        inlineModels: true,
        seenModels: new Set(),
      });
      if (pType.kind !== "option") {
        required.push(param.name);
      }
    }

    const inputSchema: JsonSchema = {
      type: "object",
      properties,
      required,
      additionalProperties: false,
    };

    agentCallable.push({
      decl,
      guardrails,
      usesApproval: guardrails.requireApproval || info.usesCryptoApproval,
      inputParams,
      inputSchema,
      description: formatToolDescription(decl, guardrails),
    });
  }

  const inputTypeImports: string[] = [];
  const seenImports = new Set<string>();
  for (const entry of agentCallable) {
    if (entry.inputParams.length > 0) {
      const typeName = `${capitalize(entry.decl.name)}Input`;
      if (!seenImports.has(typeName)) {
        seenImports.add(typeName);
        inputTypeImports.push(typeName);
      }
    }
  }

  const importList = ["createVerdictClient", ...inputTypeImports].join(", ");
  const toolNameType =
    agentCallable.length === 0
      ? "never"
      : agentCallable.map((e) => JSON.stringify(e.decl.name)).join(" | ");

  const lines: string[] = [
    `import type { ${importList} } from "./client.js";`,
    "",
    "export type VerdictClient = ReturnType<typeof createVerdictClient>;",
    "",
    `export type VerdictToolName = ${toolNameType};`,
    "",
    "export interface VerdictToolGuardrails {",
    "  agentAllowed: {",
    "    scopes?: string[];",
    "    maxAmount?: number;",
    "    maxTotal?: number;",
    "    per?: string;",
    "  } | null;",
    "  requireApproval: boolean;",
    "  idempotent: boolean;",
    "  rateLimit: { max: number; per: string } | null;",
    "  egressAllow: string[];",
    "  effects: string[];",
    "}",
    "",
    "export interface VerdictToolDefinition {",
    "  name: VerdictToolName;",
    "  method: string;",
    "  route: string;",
    "  description: string;",
    "  inputSchema: Record<string, unknown>;",
    "  guardrails: VerdictToolGuardrails;",
    "}",
    "",
    `export const verdictExcludedHumanOnlyEndpoints: readonly string[] = ${JSON.stringify(excludedHumanOnly)};`,
    "",
  ];

  if (agentCallable.length === 0) {
    lines.push(
      "export const verdictToolDefinitions: readonly VerdictToolDefinition[] = [];",
    );
  } else {
    const defObjects = agentCallable.map((entry) => ({
      name: entry.decl.name,
      method: entry.guardrails.method,
      route: `/${entry.decl.name}`,
      description: entry.description,
      inputSchema: entry.inputSchema,
      guardrails: {
        agentAllowed: entry.guardrails.agentAllowed,
        requireApproval: entry.guardrails.requireApproval,
        idempotent: entry.guardrails.idempotent,
        rateLimit: entry.guardrails.rateLimit,
        egressAllow: entry.guardrails.egressAllow,
        effects: entry.guardrails.effects,
      },
    }));
    lines.push(
      `export const verdictToolDefinitions: readonly VerdictToolDefinition[] = ${JSON.stringify(defObjects, null, 2)};`,
    );
  }

  lines.push(
    "",
    "export interface VerdictToolCallOptions {",
    "  idempotencyKey?: string;",
    "  approvalToken?: string;",
    "}",
    "",
    "export interface VerdictToolExecutor {",
    "  readonly tools: readonly VerdictToolDefinition[];",
    "  call(",
    "    name: string,",
    "    args?: Record<string, unknown>,",
    "    options?: VerdictToolCallOptions,",
    "  ): Promise<unknown>;",
    "}",
    "",
    "export function createVerdictToolExecutor(",
    "  client: VerdictClient,",
    "): VerdictToolExecutor {",
    "  function validateToolArgs(tool: VerdictToolDefinition, payload: Record<string, unknown>): void {",
    "    const schema = tool.inputSchema;",
    '    const properties = (typeof schema.properties === "object" && schema.properties !== null ? schema.properties : {}) as Record<string, Record<string, unknown>>;',
    "    const required = Array.isArray(schema.required) ? schema.required.filter((r): r is string => typeof r === 'string') : [];",
    "    for (const key of Object.keys(payload)) {",
    "      if (!Object.prototype.hasOwnProperty.call(properties, key)) {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: unexpected property '${key}'`);",
    "      }",
    "    }",
    "    for (const reqKey of required) {",
    "      if (!Object.prototype.hasOwnProperty.call(payload, reqKey) || payload[reqKey] === undefined) {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: missing required property '${reqKey}'`);",
    "      }",
    "    }",
    "    for (const [key, propSchema] of Object.entries(properties)) {",
    "      if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;",
    "      const val = payload[key];",
    "      const expectedType = propSchema.type;",
    "      if (expectedType === 'string' && typeof val !== 'string') {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: '${key}' must be a string`);",
    "      } else if (expectedType === 'integer' && (typeof val !== 'number' || !Number.isSafeInteger(val))) {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: '${key}' must be a safe integer`);",
    "      } else if (expectedType === 'boolean' && typeof val !== 'boolean') {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: '${key}' must be a boolean`);",
    "      } else if (expectedType === 'array' && !Array.isArray(val)) {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: '${key}' must be an array`);",
    "      } else if (expectedType === 'null' && val !== null) {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: '${key}' must be null`);",
    "      } else if (expectedType === 'object' && (typeof val !== 'object' || val === null || Array.isArray(val) || (Object.getPrototypeOf(val) !== Object.prototype && Object.getPrototypeOf(val) !== null))) {",
    "        throw new Error(`Invalid arguments for tool ${tool.name}: '${key}' must be a plain object`);",
    "      }",
    "    }",
    "  }",
    "  return {",
    "    tools: verdictToolDefinitions,",
    "    async call(",
    "      name: string,",
    "      args?: Record<string, unknown>,",
    "      options?: VerdictToolCallOptions,",
    "    ): Promise<unknown> {",
    '      if (args !== undefined && (typeof args !== "object" || args === null || Array.isArray(args) || (Object.getPrototypeOf(args) !== Object.prototype && Object.getPrototypeOf(args) !== null))) {',
    '        throw new Error(`Invalid arguments for tool ${name}: expected a plain object`);',
    "      }",
    "      const payload: Record<string, unknown> = args ?? {};",
    "      const toolDef = verdictToolDefinitions.find((t) => t.name === name);",
    "      if (toolDef === undefined) {",
    "        throw new Error(`Tool not permitted or unknown: ${name}`);",
    "      }",
    "      validateToolArgs(toolDef, payload);",
  );

  if (agentCallable.length === 0) {
    lines.push(
      "      void client;",
      "      void payload;",
      "      void options;",
      "      throw new Error(`Tool not permitted or unknown: ${name}`);",
    );
  } else {
    const usesPayload = agentCallable.some((e) => e.inputParams.length > 0);
    const usesOptions = agentCallable.some(
      (e) => e.guardrails.idempotent || e.usesApproval,
    );
    if (!usesPayload) {
      lines.push("      void payload;");
    }
    if (!usesOptions) {
      lines.push("      void options;");
    }
    lines.push("      switch (name) {");
    for (const entry of agentCallable) {
      const fnName = entry.decl.name;
      const hasInputs = entry.inputParams.length > 0;
      const inputType = `${capitalize(fnName)}Input`;
      const argExpr = hasInputs ? `payload as unknown as ${inputType}` : "{}";
      if (entry.guardrails.idempotent && entry.usesApproval) {
        lines.push(
          `        case ${JSON.stringify(fnName)}: {`,
          "          const callOpts =",
          "            options?.idempotencyKey !== undefined || options?.approvalToken !== undefined",
          "              ? {",
          "                  ...(options?.idempotencyKey !== undefined ? { idempotencyKey: options.idempotencyKey } : {}),",
          "                  ...(options?.approvalToken !== undefined ? { approvalToken: options.approvalToken } : {}),",
          "                }",
          "              : undefined;",
          `          return client.${fnName}(${argExpr}, callOpts);`,
          "        }",
        );
      } else if (entry.guardrails.idempotent) {
        lines.push(
          `        case ${JSON.stringify(fnName)}:`,
          `          return client.${fnName}(${argExpr}, options?.idempotencyKey !== undefined ? { idempotencyKey: options.idempotencyKey } : undefined);`,
        );
      } else if (entry.usesApproval) {
        lines.push(
          `        case ${JSON.stringify(fnName)}:`,
          `          return client.${fnName}(${argExpr}, options?.approvalToken !== undefined ? { approvalToken: options.approvalToken } : undefined);`,
        );
      } else if (hasInputs) {
        lines.push(
          `        case ${JSON.stringify(fnName)}:`,
          `          return client.${fnName}(payload as unknown as ${inputType});`,
        );
      } else {
        lines.push(
          `        case ${JSON.stringify(fnName)}:`,
          `          return client.${fnName}();`,
        );
      }
    }
    lines.push(
      "        default:",
      "          throw new Error(`Tool not permitted or unknown: ${name}`);",
      "      }",
    );
  }

  lines.push("    },", "  };", "}", "");
  return lines.join("\n");
}
