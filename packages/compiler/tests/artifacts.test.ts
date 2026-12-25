import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import {
  compileAndCheck,
  generateArtifacts,
  generateMcpToolsTs,
  generateOpenApiJson,
  shutdownZ3,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

interface OpenApiSchema {
  type?: string;
  enum?: string[];
  anyOf?: OpenApiSchema[];
  items?: OpenApiSchema;
  properties?: Record<string, OpenApiSchema>;
  required?: string[];
  additionalProperties?: boolean;
  writeOnly?: boolean;
  $ref?: string;
  "x-verdict-taint"?: string[];
}

interface OpenApiParameter {
  name: string;
  in: string;
  required: boolean;
  schema: OpenApiSchema;
}

interface OpenApiOperation {
  operationId: string;
  security?: Array<Record<string, string[]>>;
  parameters?: OpenApiParameter[];
  requestBody?: {
    required: boolean;
    content: {
      "application/json": {
        schema: OpenApiSchema;
      };
    };
  };
  responses: Record<string, unknown>;
  "x-verdict-guardrails"?: {
    rateLimit: { max: number; per: string } | null;
    humanOnly: boolean;
    agentAllowed: {
      scopes?: string[];
      maxAmount?: number;
      maxTotal?: number;
      per?: string;
    } | null;
    requireApproval: boolean;
    idempotent: boolean;
    egressAllow: string[];
    effects: string[];
  };
}

interface OpenApiDoc {
  openapi: string;
  info: {
    title: string;
    version: string;
    "x-verdict-source": string;
  };
  components: {
    securitySchemes: Record<string, unknown>;
    schemas: Record<string, OpenApiSchema>;
  };
  paths: Record<string, Record<string, OpenApiOperation>>;
}

const CUSTOM_MIXED_SPEC = `model Case {
  id: Id
  ownerId: Id
  @pii contactEmail: String
  @secret apiToken: String
  notes: Option<String>
  amount: Int invariant { amount >= 0 }
  status: State<Open | Closed>
}

state Case.status {
  Open -> Closed
}

policy Case.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

policy Case.update(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

policy Case.delete(actor, row) {
  actor.isActive && actor.role == "admin"
}

@rate_limit(max: 60, per: "1m")
endpoint GET getCase(actor: AuthUser, id: Id, verbose: Option<Bool>) -> { id: Id, status: Case.status, notes: Option<String> }
  effects { db.read(Case) }
  requires { actor.isActive }
{
  let item = db.Case.get(id)
  guard actor.id == item.ownerId || actor.role == "admin" else deny(403)
  return { id: item.id, status: item.status, notes: item.notes }
}

@idempotent
@agent_allowed(scopes: ["cases:refund"], maxAmount: 500, maxTotal: 2000, per: "1h")
@rate_limit(max: 10, per: "1m")
endpoint POST issueCaseRefund(actor: AuthUser, id: Id, amount: Int, note: Option<String>) -> { id: Id, status: Case.status }
  effects { db.read(Case), db.write(Case) }
  requires { actor.isActive }
{
  guard amount >= 0 else deny(400)
  let item = db.Case.get(id)
  guard actor.id == item.ownerId || actor.role == "admin" else deny(403)
  transition item.status -> Closed
  db.Case.update(id, { status: "Closed" })
  return { id: item.id, status: item.status }
}

@human_only
@rate_limit(max: 5, per: "1m")
endpoint DELETE purgeCase(actor: AuthUser, id: Id) -> { deleted: Bool }
  effects { db.read(Case), db.delete(Case) }
  requires { actor.isActive }
{
  let item = db.Case.get(id)
  guard actor.role == "admin" else deny(403)
  db.Case.delete(id)
  return { deleted: true }
}
`;

const ALL_HUMAN_ONLY_SPEC = `model SecretRecord {
  id: Id
  @secret token: String
}

policy SecretRecord.delete(actor, row) {
  actor.isActive && actor.role == "admin"
}

@human_only
@rate_limit(max: 5, per: "1m")
endpoint DELETE wipeSecret(actor: AuthUser, id: Id) -> { wiped: Bool }
  effects { db.read(SecretRecord), db.delete(SecretRecord) }
  requires { actor.isActive }
{
  let rec = db.SecretRecord.get(id)
  guard actor.role == "admin" else deny(403)
  db.SecretRecord.delete(id)
  return { wiped: true }
}
`;

function collectRefKeys(value: unknown, out: string[] = []): string[] {
  if (Array.isArray(value)) {
    for (const item of value) {
      collectRefKeys(item, out);
    }
    return out;
  }
  if (typeof value === "object" && value !== null) {
    for (const [k, v] of Object.entries(value)) {
      if (k === "$ref") {
        out.push(String(v));
      } else {
        collectRefKeys(v, out);
      }
    }
  }
  return out;
}

describe("OpenAPI 3.1.0 and MCP tools codegen", () => {
  afterAll(async () => {
    await shutdownZ3();
  });

  it("generates OpenAPI 3.1.0 and mcp-tools.ts for saas-invoices", async () => {
    const source = readFileSync(
      path.join(repoRoot, "examples/saas-invoices/app.vrd"),
      "utf8",
    );
    const compiled = await compileAndCheck(
      source,
      "examples/saas-invoices/app.vrd",
    );
    expect(compiled.diagnostics.filter((d) => d.severity === "error")).toEqual(
      [],
    );

    const artifacts = generateArtifacts(compiled.program, compiled.checked, {
      diagnostics: compiled.diagnostics,
      provedClaims: compiled.provedClaims,
    });
    const doc = JSON.parse(artifacts.openapiJson) as OpenApiDoc;
    expect(doc.openapi).toBe("3.1.0");
    expect(doc.info.version).toBe("0.8.0");
    expect(doc.info["x-verdict-source"]).toBe("examples/saas-invoices/app.vrd");
    expect(doc.components.securitySchemes["bearerAuth"]).toEqual({
      type: "http",
      scheme: "bearer",
      bearerFormat: "JWT",
    });
    expect(doc.components.schemas["ErrorResponse"]).toBeDefined();
    expect(doc.components.schemas["Invoice"]?.properties?.["taxId"]?.["x-verdict-taint"]).toEqual(["pii"]);
    expect(doc.components.schemas["Invoice"]?.properties?.["status"]?.enum).toEqual([
      "Draft",
      "Issued",
      "Paid",
      "Cancelled",
    ]);
    expect(doc.paths["/health"]?.["get"]?.operationId).toBe("health");
    expect(doc.paths["/getInvoice"]?.["get"]?.parameters).toEqual([
      {
        name: "id",
        in: "query",
        required: true,
        schema: { type: "string" },
      },
    ]);
    expect(doc.paths["/deleteInvoice"]?.["delete"]?.["x-verdict-guardrails"]?.humanOnly).toBe(true);

    expect(artifacts.mcpToolsTs).toContain(
      'export const verdictExcludedHumanOnlyEndpoints: readonly string[] = ["deleteInvoice"];',
    );
    expect(artifacts.mcpToolsTs).toContain('export type VerdictToolName = "getInvoice";');
    expect(artifacts.mcpToolsTs).not.toContain('case "deleteInvoice":');
  });

  it("generates OpenAPI 3.1.0 and self-contained mcp-tools.ts for ai-support-agent", async () => {
    const source = readFileSync(
      path.join(repoRoot, "examples/ai-support-agent/app.vrd"),
      "utf8",
    );
    const compiled = await compileAndCheck(
      source,
      "examples/ai-support-agent/app.vrd",
    );
    expect(compiled.diagnostics.filter((d) => d.severity === "error")).toEqual(
      [],
    );

    const openapiJson = generateOpenApiJson(compiled.program, compiled.checked, {
      title: "AI Support Agent",
      version: "0.8.0",
    });
    const doc = JSON.parse(openapiJson) as OpenApiDoc;
    expect(doc.openapi).toBe("3.1.0");
    expect(doc.info.title).toBe("AI Support Agent");
    const op = doc.paths["/handleTicket"]?.["post"];
    expect(op?.["x-verdict-guardrails"]).toEqual({
      rateLimit: { max: 30, per: "1m" },
      humanOnly: false,
      agentAllowed: { scopes: ["tickets:reply"] },
      requireApproval: true,
      idempotent: false,
      egressAllow: ["https://api.stripe.com"],
      effects: ["db.read(Ticket)", "db.write(Ticket)", "log.write", "http.post"],
    });
    expect(op?.responses["404"]).toBeDefined();
    expect(op?.responses["409"]).toBeDefined();
    expect(op?.responses["429"]).toBeDefined();
    expect(op?.parameters).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          name: "x-verdict-approval",
          in: "header",
          required: false,
          schema: { type: "string" },
        }),
      ]),
    );

    const mcpToolsTs = generateMcpToolsTs(compiled.program, compiled.checked);
    expect(mcpToolsTs).toContain('export type VerdictToolName = "handleTicket";');
    expect(mcpToolsTs).not.toContain("$ref");
  });

  it("handles @secret, @pii, Option, State, @idempotent, @agent_allowed maxTotal/per, and @human_only exclusion", async () => {
    const compiled = await compileAndCheck(CUSTOM_MIXED_SPEC, "mixed.vrd");
    expect(compiled.diagnostics.filter((d) => d.severity === "error")).toEqual(
      [],
    );

    const artifacts = generateArtifacts(compiled.program, compiled.checked, {
      diagnostics: compiled.diagnostics,
      provedClaims: compiled.provedClaims,
    });
    const doc = JSON.parse(artifacts.openapiJson) as OpenApiDoc;

    const caseSchema = doc.components.schemas["Case"];
    expect(caseSchema?.additionalProperties).toBe(false);
    expect(caseSchema?.properties?.["apiToken"]).toEqual({
      type: "string",
      "x-verdict-taint": ["secret"],
      writeOnly: true,
    });
    expect(caseSchema?.properties?.["contactEmail"]).toEqual({
      type: "string",
      "x-verdict-taint": ["pii"],
    });
    expect(caseSchema?.properties?.["notes"]).toEqual({
      anyOf: [{ type: "string" }, { type: "null" }],
    });
    expect(caseSchema?.properties?.["status"]).toEqual({
      type: "string",
      enum: ["Open", "Closed"],
    });
    expect(caseSchema?.required).toEqual([
      "id",
      "ownerId",
      "contactEmail",
      "apiToken",
      "amount",
      "status",
    ]);

    const getCaseOp = doc.paths["/getCase"]?.["get"];
    expect(getCaseOp?.parameters).toEqual([
      { name: "id", in: "query", required: true, schema: { type: "string" } },
      {
        name: "verbose",
        in: "query",
        required: false,
        schema: { anyOf: [{ type: "boolean" }, { type: "null" }] },
      },
    ]);
    expect(getCaseOp?.responses["404"]).toBeDefined();
    expect(getCaseOp?.responses["409"]).toBeUndefined();
    expect(getCaseOp?.responses["429"]).toBeDefined();

    const refundOp = doc.paths["/issueCaseRefund"]?.["post"];
    expect(refundOp?.parameters).toEqual([
      {
        name: "Idempotency-Key",
        in: "header",
        required: false,
        schema: { type: "string" },
      },
    ]);
    const reqSchema =
      refundOp?.requestBody?.content["application/json"].schema;
    expect(reqSchema?.additionalProperties).toBe(false);
    expect(reqSchema?.required).toEqual(["id", "amount"]);
    expect(reqSchema?.properties?.["note"]).toEqual({
      anyOf: [{ type: "string" }, { type: "null" }],
    });
    expect(refundOp?.["x-verdict-guardrails"]?.agentAllowed).toEqual({
      scopes: ["cases:refund"],
      maxAmount: 500,
      maxTotal: 2000,
      per: "1h",
    });
    expect(refundOp?.["x-verdict-guardrails"]?.idempotent).toBe(true);
    expect(refundOp?.responses["409"]).toBeDefined();

    expect(artifacts.mcpToolsTs).toContain(
      'export const verdictExcludedHumanOnlyEndpoints: readonly string[] = ["purgeCase"];',
    );
    expect(artifacts.mcpToolsTs).toContain(
      'export type VerdictToolName = "getCase" | "issueCaseRefund";',
    );
    expect(artifacts.mcpToolsTs).not.toContain('case "purgeCase":');
    expect(artifacts.mcpToolsTs).not.toContain('"$ref"');

    const match = /export const verdictToolDefinitions: readonly VerdictToolDefinition\[\] = (\[[\s\S]*?\n\]);/.exec(
      artifacts.mcpToolsTs,
    );
    expect(match).not.toBeNull();
    const defs = JSON.parse(match?.[1] ?? "[]") as Array<{
      name: string;
      inputSchema: unknown;
      guardrails: { agentAllowed: { maxTotal?: number; per?: string } | null };
    }>;
    expect(defs.map((d) => d.name)).toEqual(["getCase", "issueCaseRefund"]);
    expect(collectRefKeys(defs)).toEqual([]);
    expect(defs[1]?.guardrails.agentAllowed?.maxTotal).toBe(2000);
    expect(defs[1]?.guardrails.agentAllowed?.per).toBe("1h");
  });

  it("handles an all-@human_only spec with empty tools and never VerdictToolName", async () => {
    const compiled = await compileAndCheck(ALL_HUMAN_ONLY_SPEC, "admin.vrd");
    expect(compiled.diagnostics.filter((d) => d.severity === "error")).toEqual(
      [],
    );

    const mcpToolsTs = generateMcpToolsTs(compiled.program, compiled.checked);
    expect(mcpToolsTs).toContain("export type VerdictToolName = never;");
    expect(mcpToolsTs).toContain(
      'export const verdictExcludedHumanOnlyEndpoints: readonly string[] = ["wipeSecret"];',
    );
    expect(mcpToolsTs).toContain(
      "export const verdictToolDefinitions: readonly VerdictToolDefinition[] = [];",
    );
    expect(mcpToolsTs).not.toContain('case "wipeSecret":');
  });

  it("propagates approval.verify(...) without @require_approval to openapi.json and mcp-tools.ts, and deduplicates mixed-case headers in client.ts", async () => {
    const spec = `
model Item { id: Id }

@rate_limit(max: 10, per: "1m")
endpoint DELETE purgeItem(actor: AuthUser, id: Id)
  effects { db.delete(Item) }
{
  guard approval.verify({ id: id }) else deny(403)
  db.Item.delete(id)
}
`;
    const compiled = await compileAndCheck(spec, "crypto-approval.vrd");
    expect(compiled.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    const artifacts = generateArtifacts(compiled.program, compiled.checked, {
      diagnostics: compiled.diagnostics,
      provedClaims: compiled.provedClaims,
    });

    const openapi = JSON.parse(artifacts.openapiJson) as {
      paths: Record<
        string,
        Record<
          string,
          {
            parameters?: Array<{ name: string }>;
            "x-verdict-guardrails"?: { requireApproval: boolean };
          }
        >
      >;
    };
    const op = openapi.paths["/purgeItem"]?.["delete"];
    expect(op?.["x-verdict-guardrails"]?.requireApproval).toBe(true);
    expect(op?.parameters?.some((p) => p.name === "x-verdict-approval")).toBe(true);
    expect(artifacts.mcpToolsTs).toContain('"requireApproval": true');
    expect(artifacts.clientTs).toContain("new Headers(customHeaders)");
    expect(artifacts.clientTs).toContain('headers.set("x-verdict-approval", callOptions.approvalToken)');
  });
});
