import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

interface TextContentItem {
  type: string;
  text: string;
}

function parseToolJson<T>(result: {
  content?: unknown;
  isError?: unknown;
}): T {
  const items = Array.isArray(result.content)
    ? (result.content as TextContentItem[])
    : [];
  const first = items.find((item) => item.type === "text");
  if (first === undefined) {
    throw new Error("Expected text content in MCP tool result.");
  }
  return JSON.parse(first.text) as T;
}

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const BIN_PATH = path.resolve(TEST_DIR, "../dist/bin.js");

const VULNERABLE_IDOR_SOURCE = `model Invoice {
  id: Id
  ownerId: Id
  amount: Int
}

policy Invoice.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

@rate_limit(max: 60, per: "1m")
endpoint GET getInvoice(actor: AuthUser, id: Id) -> { id: Id, amount: Int }
  effects { db.read(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  return { id: inv.id, amount: inv.amount }
}
`;

describe("@verdict-lang/mcp stdio server", () => {
  let client: Client;
  let transport: StdioClientTransport;
  let orgProjectsSource = "";

  beforeAll(async () => {
    transport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN_PATH],
      stderr: "pipe",
    });
    client = new Client(
      { name: "verdict-mcp-test", version: "0.2.0" },
      { capabilities: {} },
    );
    await client.connect(transport);
  }, 30_000);

  afterAll(async () => {
    await client.close();
  }, 15_000);

  it("lists all 9 Verdict MCP tools", async () => {
    const res = await client.listTools();
    const names = res.tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "verdict_audit",
      "verdict_build",
      "verdict_check",
      "verdict_diff",
      "verdict_examples",
      "verdict_explain",
      "verdict_import",
      "verdict_lock",
      "verdict_migrate",
    ]);
  });

  it("explains known diagnostic codes", async () => {
    const res = await client.callTool({
      name: "verdict_explain",
      arguments: { code: "VRD-E202" },
    });
    const body = parseToolJson<{
      found: boolean;
      code: string;
      category: string;
      title: string;
      threat: string;
      fixPattern: string;
    }>(res);
    expect(body.found).toBe(true);
    expect(body.code).toBe("VRD-E202");
    expect(body.category).toBe("access_control");
    expect(body.threat.length).toBeGreaterThan(0);
    expect(body.fixPattern.length).toBeGreaterThan(0);
  });

  it("explains VRD-W401 TOCTOU transaction warning and VRD-A101 drift code", async () => {
    const res = await client.callTool({
      name: "verdict_explain",
      arguments: { code: "VRD-W401" },
    });
    const body = parseToolJson<{
      found: boolean;
      code: string;
      category: string;
    }>(res);
    expect(body.found).toBe(true);
    expect(body.code).toBe("VRD-W401");
    expect(body.category).toBe("invariant");

    const driftRes = await client.callTool({
      name: "verdict_explain",
      arguments: { code: "VRD-A101" },
    });
    const driftBody = parseToolJson<{
      found: boolean;
      code: string;
      category: string;
    }>(driftRes);
    expect(driftBody.found).toBe(true);
    expect(driftBody.code).toBe("VRD-A101");
    expect(driftBody.category).toBe("audit_drift");

    const w511Res = await client.callTool({
      name: "verdict_explain",
      arguments: { code: "VRD-W511" },
    });
    const w511Body = parseToolJson<{
      found: boolean;
      code: string;
      category: string;
      title: string;
      threat: string;
      fixPattern: string;
    }>(w511Res);
    expect(w511Body.found).toBe(true);
    expect(w511Body.code).toBe("VRD-W511");
    expect(w511Body.category).toBe("effect");
    expect(w511Body.title).toBe("Mutating extern function called inside transaction");
    expect(w511Body.threat.length).toBeGreaterThan(0);
    expect(w511Body.fixPattern.length).toBeGreaterThan(0);

    for (const code of ["VRD-A201", "VRD-A202", "VRD-A203", "VRD-A204", "VRD-A205", "VRD-A206", "VRD-A207", "VRD-A208", "VRD-A209", "VRD-A210", "VRD-A211", "VRD-A212", "VRD-A213", "VRD-A214"]) {
      const authRes = await client.callTool({
        name: "verdict_explain",
        arguments: { code },
      });
      const authBody = parseToolJson<{
        found: boolean;
        code: string;
        category: string;
      }>(authRes);
      expect(authBody.found).toBe(true);
      expect(authBody.code).toBe(code);
      expect(authBody.category).toBe("auth_flow");
    }
  });

  it("lists all 7 examples and reads org-projects, modular-saas, and auth-token-flow", async () => {
    const listRes = await client.callTool({
      name: "verdict_examples",
      arguments: {},
    });
    const listBody = parseToolJson<{
      examples: Array<{ name: string; summary: string }>;
    }>(listRes);
    expect(listBody.examples.map((e) => e.name)).toEqual([
      "saas-invoices",
      "wallet-transfer",
      "ai-support-agent",
      "org-projects",
      "modular-saas",
      "fullstack-demo",
      "auth-token-flow",
    ]);

    const getRes = await client.callTool({
      name: "verdict_examples",
      arguments: { name: "org-projects" },
    });
    const getBody = parseToolJson<{
      name: string;
      file: string;
      source: string;
    }>(getRes);
    expect(getBody.name).toBe("org-projects");
    expect(getBody.source).toContain("model Project");
    orgProjectsSource = getBody.source;

    const modRes = await client.callTool({
      name: "verdict_examples",
      arguments: { name: "modular-saas" },
    });
    const modBody = parseToolJson<{
      name: string;
      file: string;
      source: string;
      files?: Record<string, string>;
    }>(modRes);
    expect(modBody.name).toBe("modular-saas");
    expect(modBody.files?.["./models.vrd"]).toContain("model Org");
    expect(modBody.files?.["./policies.vrd"]).toContain("pred isOrgMember");

    const authFlowRes = await client.callTool({
      name: "verdict_examples",
      arguments: { name: "auth-token-flow" },
    });
    const authFlowBody = parseToolJson<{
      name: string;
      file: string;
      source: string;
    }>(authFlowRes);
    expect(authFlowBody.name).toBe("auth-token-flow");
    expect(authFlowBody.source).toContain("model ResetToken");
  });

  it("rejects vulnerable IDOR source with VRD-E201 and counterexample", async () => {
    const res = await client.callTool({
      name: "verdict_check",
      arguments: { source: VULNERABLE_IDOR_SOURCE, file: "idor.vrd" },
    });
    const body = parseToolJson<{
      ok: boolean;
      errorCount: number;
      diagnostics: Array<{
        code: string;
        counterexample?: Record<string, string | number | boolean>;
      }>;
    }>(res);
    expect(body.ok).toBe(false);
    expect(body.errorCount).toBeGreaterThan(0);
    const idor = body.diagnostics.find((d) => d.code === "VRD-E201");
    expect(idor).toBeDefined();
    expect(idor?.counterexample).toBeDefined();
    expect(Object.keys(idor?.counterexample ?? {}).length).toBeGreaterThan(0);
  }, 30_000);

  it("verifies clean org-projects with provedClaims", async () => {
    const res = await client.callTool({
      name: "verdict_check",
      arguments: { source: orgProjectsSource, file: "org-projects.vrd" },
    });
    const body = parseToolJson<{
      ok: boolean;
      version: string;
      errorCount: number;
      provedClaims: unknown[];
    }>(res);
    expect(body.ok).toBe(true);
    expect(body.version).toBe("0.8.1");
    expect(body.errorCount).toBe(0);
    expect(body.provedClaims.length).toBeGreaterThan(0);
  }, 30_000);

  it("detects weakened policy against spec lock with VRD-E701", async () => {
    const lockRes = await client.callTool({
      name: "verdict_lock",
      arguments: { source: orgProjectsSource, file: "org-projects.vrd" },
    });
    const lockBody = parseToolJson<{
      ok: boolean;
      hash: string;
      lockJson: string;
    }>(lockRes);
    expect(lockBody.ok).toBe(true);
    expect(lockBody.hash.length).toBeGreaterThan(0);

    const weakened = orgProjectsSource.replace(
      'actor.isActive && (actor.role == "admin" || (membership.userId == actor.id && membership.orgId == row.orgId && membership.active))',
      "true",
    );
    expect(weakened).not.toBe(orgProjectsSource);

    const checkRes = await client.callTool({
      name: "verdict_check",
      arguments: {
        source: weakened,
        file: "org-projects.vrd",
        lockJson: lockBody.lockJson,
      },
    });
    const checkBody = parseToolJson<{
      ok: boolean;
      diagnostics: Array<{ code: string }>;
    }>(checkRes);
    expect(checkBody.ok).toBe(false);
    expect(checkBody.diagnostics.some((d) => d.code === "VRD-E701")).toBe(true);
  }, 30_000);

  it("builds artifacts for clean org-projects", async () => {
    const res = await client.callTool({
      name: "verdict_build",
      arguments: { source: orgProjectsSource, file: "org-projects.vrd" },
    });
    const body = parseToolJson<{
      ok: boolean;
      serverTs: string;
      clientTs: string;
      schemaSql: string;
      verdictJson: string;
      openapiJson: string;
      mcpToolsTs: string;
    }>(res);
    expect(body.ok).toBe(true);
    expect(body.serverTs.length).toBeGreaterThan(0);
    expect(body.clientTs.length).toBeGreaterThan(0);
    expect(body.schemaSql.length).toBeGreaterThan(0);
    expect(body.verdictJson.length).toBeGreaterThan(0);
    const openapi = JSON.parse(body.openapiJson) as { openapi: string };
    expect(openapi.openapi).toBe("3.1.0");
    expect(body.mcpToolsTs).toContain("verdictToolDefinitions");
    expect(body.mcpToolsTs).toContain("createVerdictToolExecutor");
  }, 30_000);

  it("verifies multi-file modular-saas from disk file path and inline source with file", async () => {
    const entryFile = path.join(REPO_ROOT, "examples", "modular-saas", "app.vrd");
    const diskRes = await client.callTool({
      name: "verdict_check",
      arguments: { file: entryFile, solver: "builtin" },
    });
    const diskBody = parseToolJson<{
      ok: boolean;
      errorCount: number;
      solverUsed?: string;
      provedClaims: unknown[];
    }>(diskRes);
    expect(diskBody.ok).toBe(true);
    expect(diskBody.errorCount).toBe(0);
    expect(diskBody.solverUsed).toBe("builtin");
    expect(diskBody.provedClaims.length).toBeGreaterThan(0);

    const inlineWithImports = `import "./models.vrd"
import "./policies.vrd"

@rate_limit(max: 60, per: "1m")
endpoint GET getProjectOnly(actor: AuthUser, projectId: Id, membershipId: Id) -> { id: Id }
  effects { db.read(Project), db.read(Membership) }
  requires { actor.isActive }
{
  let project = db.Project.get(projectId)
  let membership = db.Membership.get(membershipId)
  guard actor.role == "admin" || isOrgMember(actor, membership, project.orgId) else deny(403)
  return { id: project.id }
}
`;
    const inlineRes = await client.callTool({
      name: "verdict_check",
      arguments: { file: entryFile, source: inlineWithImports, solver: "builtin" },
    });
    const inlineBody = parseToolJson<{
      ok: boolean;
      errorCount: number;
    }>(inlineRes);
    expect(inlineBody.ok).toBe(true);
    expect(inlineBody.errorCount).toBe(0);
  }, 30_000);

  it("supports virtual files map with lock and postgres dialect build without disk paths", async () => {
    const models = `model Org {
  id: Id
  active: Bool
}
model Note {
  id: Id
  @ref(Org) orgId: Id
  ownerId: Id
  title: String
}`;
    const policies = `import "./models.vrd"
policy Note.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}`;
    const app = `import "./models.vrd"
import "./policies.vrd"
@rate_limit(max: 30, per: "1m")
endpoint GET getNote(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Note) }
  requires { actor.isActive }
{
  let note = db.Note.get(id)
  guard actor.id == note.ownerId else deny(403)
  return { id: note.id, title: note.title }
}`;
    const files = { "./models.vrd": models, "./policies.vrd": policies };

    const lockRes = await client.callTool({
      name: "verdict_lock",
      arguments: { source: app, files, solver: "builtin" },
    });
    const lockBody = parseToolJson<{
      ok: boolean;
      lockJson: string;
    }>(lockRes);
    expect(lockBody.ok).toBe(true);

    const buildRes = await client.callTool({
      name: "verdict_build",
      arguments: {
        source: app,
        files,
        lockJson: lockBody.lockJson,
        solver: "builtin",
        dialect: "postgres",
      },
    });
    const buildBody = parseToolJson<{
      ok: boolean;
      dialect: string;
      solverUsed?: string;
      schemaSql: string;
    }>(buildRes);
    expect(buildBody.ok).toBe(true);
    expect(buildBody.dialect).toBe("postgres");
    expect(buildBody.solverUsed).toBe("builtin");
    expect(buildBody.schemaSql).toContain("BOOLEAN NOT NULL");

    const tamperedPolicies = policies.replace(
      "actor.isActive && actor.id == row.ownerId",
      "true",
    );
    const tamperRes = await client.callTool({
      name: "verdict_check",
      arguments: {
        source: app,
        files: { "./models.vrd": models, "./policies.vrd": tamperedPolicies },
        lockJson: lockBody.lockJson,
      },
    });
    const tamperBody = parseToolJson<{
      ok: boolean;
      diagnostics: Array<{ code: string }>;
    }>(tamperRes);
    expect(tamperBody.ok).toBe(false);
    expect(tamperBody.diagnostics.some((d) => d.code === "VRD-E701")).toBe(true);
  }, 30_000);

  it("fails closed when both source and file are omitted or non-.vrd paths are requested", async () => {
    const emptyRes = await client.callTool({
      name: "verdict_check",
      arguments: {},
    });
    expect(emptyRes.isError).toBe(true);
    const emptyBody = parseToolJson<{ ok: boolean }>(emptyRes);
    expect(emptyBody.ok).toBe(false);

    const pkgFile = path.join(REPO_ROOT, "package.json");
    const nonVrdRes = await client.callTool({
      name: "verdict_check",
      arguments: { file: pkgFile },
    });
    const nonVrdBody = parseToolJson<{
      ok: boolean;
      diagnostics: Array<{ code: string }>;
    }>(nonVrdRes);
    expect(nonVrdBody.ok).toBe(false);
    expect(nonVrdBody.diagnostics.some((d) => d.code === "VRD-E021")).toBe(true);

    const entryFile = path.join(REPO_ROOT, "examples", "modular-saas", "app.vrd");
    const importNonVrdRes = await client.callTool({
      name: "verdict_check",
      arguments: {
        file: entryFile,
        source: 'import "../../package.json"\nmodel A { id: Id }\n',
      },
    });
    const importNonVrdBody = parseToolJson<{
      ok: boolean;
      diagnostics: Array<{ code: string }>;
    }>(importNonVrdRes);
    expect(importNonVrdBody.ok).toBe(false);
    expect(importNonVrdBody.diagnostics.some((d) => d.code === "VRD-E021")).toBe(
      true,
    );
  }, 30_000);

  it("confines disk reads and relative imports to VERDICT_MCP_ROOT", async () => {
    const modularDir = path.join(REPO_ROOT, "examples", "modular-saas");
    const rootTransport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN_PATH],
      env: { ...process.env, VERDICT_MCP_ROOT: modularDir },
      stderr: "pipe",
    });
    const rootClient = new Client(
      { name: "verdict-mcp-root-test", version: "0.8.0" },
      { capabilities: {} },
    );
    await rootClient.connect(rootTransport);
    try {
      const okRes = await rootClient.callTool({
        name: "verdict_check",
        arguments: { file: path.join(modularDir, "app.vrd"), solver: "builtin" },
      });
      const okBody = parseToolJson<{ ok: boolean }>(okRes);
      expect(okBody.ok).toBe(true);

      const escapeFileRes = await rootClient.callTool({
        name: "verdict_check",
        arguments: {
          file: path.join(REPO_ROOT, "examples", "org-projects", "app.vrd"),
        },
      });
      const escapeFileBody = parseToolJson<{
        ok: boolean;
        diagnostics: Array<{ code: string; message: string }>;
      }>(escapeFileRes);
      expect(escapeFileBody.ok).toBe(false);
      expect(escapeFileBody.diagnostics.some((d) => d.code === "VRD-E021")).toBe(
        true,
      );
      expect(
        escapeFileBody.diagnostics.some((d) =>
          d.message.includes("escapes configured root directory"),
        ),
      ).toBe(true);

      const escapeImportRes = await rootClient.callTool({
        name: "verdict_check",
        arguments: {
          file: path.join(modularDir, "app.vrd"),
          source: 'import "../org-projects/app.vrd"\nmodel Local { id: Id }\n',
        },
      });
      const escapeImportBody = parseToolJson<{
        ok: boolean;
        diagnostics: Array<{ code: string; message: string }>;
      }>(escapeImportRes);
      expect(escapeImportBody.ok).toBe(false);
      expect(escapeImportBody.diagnostics.some((d) => d.code === "VRD-E021")).toBe(
        true,
      );
      expect(
        escapeImportBody.diagnostics.some((d) =>
          d.message.includes("escapes configured root directory"),
        ),
      ).toBe(true);

      const escapeAuditRes = await rootClient.callTool({
        name: "verdict_audit",
        arguments: {
          path: path.join(REPO_ROOT, "examples", "existing-saas-audit"),
        },
      });
      const escapeAuditBody = parseToolJson<{ ok: boolean; error: string }>(escapeAuditRes);
      expect(escapeAuditBody.ok).toBe(false);
      expect(escapeAuditBody.error).toContain("escapes configured root directory");

      const escapeDiffRes = await rootClient.callTool({
        name: "verdict_diff",
        arguments: {
          oldFile: path.join(modularDir, "app.vrd"),
          newFile: path.join(REPO_ROOT, "examples", "org-projects", "app.vrd"),
        },
      });
      expect(escapeDiffRes.isError).toBe(true);
      const escapeDiffBody = parseToolJson<{ ok: boolean; error: string }>(escapeDiffRes);
      expect(escapeDiffBody.ok).toBe(false);
      expect(escapeDiffBody.error).toContain("escapes configured root directory");
    } finally {
      await rootClient.close();
    }
  }, 30_000);

  it("imports SQL and OpenAPI via verdict_import and verifies result with verdict_check", async () => {
    const importRes = await client.callTool({
      name: "verdict_import",
      arguments: {
        sql: `CREATE TABLE accounts (id uuid PRIMARY KEY, owner_id uuid NOT NULL, balance integer NOT NULL CHECK (balance >= 0), email text NOT NULL);`,
        openapi: `
openapi: 3.0.3
paths:
  /accounts/{id}:
    get:
      operationId: getAccount
`,
      },
    });
    const imported = parseToolJson<{
      ok: boolean;
      modelsVrd: string;
      policiesVrd: string;
      appVrd: string;
    }>(importRes);
    expect(imported.ok).toBe(true);
    expect(imported.modelsVrd).toContain("model Account");
    expect(imported.modelsVrd).toContain("@pii email: String");
    expect(imported.modelsVrd).toContain("balance: Int invariant { balance >= 0 }");

    const checkRes = await client.callTool({
      name: "verdict_check",
      arguments: {
        file: "app.vrd",
        source: imported.appVrd,
        files: {
          "./models.vrd": imported.modelsVrd,
          "./policies.vrd": imported.policiesVrd,
        },
        solver: "builtin",
      },
    });
    const checked = parseToolJson<{ ok: boolean; errorCount: number }>(checkRes);
    expect(checked.ok).toBe(true);
    expect(checked.errorCount).toBe(0);
  }, 30_000);

  it("audits examples/existing-saas-audit cleanly via verdict_audit", async () => {
    const res = await client.callTool({
      name: "verdict_audit",
      arguments: {
        path: path.join(REPO_ROOT, "examples", "existing-saas-audit"),
        strict: true,
        discover: true,
        solver: "builtin",
      },
    });
    const body = parseToolJson<{
      ok: boolean;
      errorCount: number;
      coverage: { total: number; verified: number; percent: number };
    }>(res);
    expect(body.ok).toBe(true);
    expect(body.errorCount).toBe(0);
    expect(body.coverage.percent).toBe(100);
    expect(body.coverage.verified).toBe(body.coverage.total);
  }, 30_000);

  it("generates additive migrations and blocks destructive diffs via verdict_migrate", async () => {
    const v1 = `model Item {
  id: Id
  title: String
}`;
    const v2Additive = `model Item {
  id: Id
  title: String
  notes: Option<String>
}`;
    const v2Destructive = `model Item {
  id: Id
}`;

    const lockRes = await client.callTool({
      name: "verdict_lock",
      arguments: { source: v1, file: "item.vrd", solver: "builtin" },
    });
    const lockBody = parseToolJson<{ ok: boolean; lockJson: string }>(lockRes);
    expect(lockBody.ok).toBe(true);

    const addRes = await client.callTool({
      name: "verdict_migrate",
      arguments: {
        source: v2Additive,
        file: "item.vrd",
        fromLockJson: lockBody.lockJson,
        dialect: "sqlite",
      },
    });
    expect(addRes.isError).toBeUndefined();
    const addBody = parseToolJson<{
      ok: boolean;
      hasChanges: boolean;
      upSql: string;
    }>(addRes);
    expect(addBody.ok).toBe(true);
    expect(addBody.hasChanges).toBe(true);
    expect(addBody.upSql).toContain('ALTER TABLE "Item" ADD COLUMN "notes" TEXT;');

    const blockedRes = await client.callTool({
      name: "verdict_migrate",
      arguments: {
        source: v2Destructive,
        file: "item.vrd",
        fromLockJson: lockBody.lockJson,
        dialect: "sqlite",
      },
    });
    expect(blockedRes.isError).toBe(true);
    const blockedBody = parseToolJson<{
      ok: boolean;
      blockedReasons: string[];
      upSql: string;
    }>(blockedRes);
    expect(blockedBody.ok).toBe(false);
    expect(blockedBody.blockedReasons.length).toBeGreaterThan(0);
    expect(blockedBody.upSql).toBe("");

    const allowedRes = await client.callTool({
      name: "verdict_migrate",
      arguments: {
        source: v2Destructive,
        file: "item.vrd",
        fromLockJson: lockBody.lockJson,
        dialect: "sqlite",
        allowDestructive: true,
      },
    });
    expect(allowedRes.isError).toBeUndefined();
    const allowedBody = parseToolJson<{ ok: boolean; upSql: string }>(allowedRes);
    expect(allowedBody.ok).toBe(true);
    expect(allowedBody.upSql).toContain('ALTER TABLE "Item" DROP COLUMN "title";');
  }, 30_000);

  it("rejects verdict_audit manifest.rootDir escaping VERDICT_MCP_ROOT", async () => {
    const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "verdict-mcp-root-escape-"));
    const verdictDir = path.join(tmpRoot, ".verdict");
    mkdirSync(verdictDir, { recursive: true });
    writeFileSync(path.join(verdictDir, "app.vrd"), "model Item { id: Id }\n", "utf8");
    writeFileSync(
      path.join(verdictDir, "audit.manifest.json"),
      JSON.stringify(
        {
          version: "1.0.0",
          rootDir: "../../..",
          specEntry: ".verdict/app.vrd",
          schemaSources: [],
          endpoints: [],
        },
        null,
        2,
      ),
      "utf8",
    );

    const rootTransport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN_PATH],
      env: { ...process.env, VERDICT_MCP_ROOT: tmpRoot },
      stderr: "pipe",
    });
    const rootClient = new Client({ name: "verdict-mcp-audit-escape", version: "0.8.0" });
    try {
      await rootClient.connect(rootTransport);
      const res = await rootClient.callTool({
        name: "verdict_audit",
        arguments: { path: tmpRoot, solver: "builtin" },
      });
      expect(res.isError).toBe(true);
      const body = parseToolJson<{ ok: boolean; error: string }>(res);
      expect(body.ok).toBe(false);
      expect(body.error).toMatch(/escapes project root/i);
    } finally {
      await rootClient.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  }, 30_000);

  it("supports authChecks toggle on verdict_audit", async () => {
    const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "verdict-mcp-auth-checks-"));
    const verdictDir = path.join(tmpRoot, ".verdict");
    const srcDir = path.join(tmpRoot, "src");
    mkdirSync(verdictDir, { recursive: true });
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(path.join(verdictDir, "app.vrd"), "model Item { id: Id }\n", "utf8");
    writeFileSync(
      path.join(verdictDir, "audit.manifest.json"),
      JSON.stringify(
        {
          version: "1.0.0",
          rootDir: ".",
          specEntry: ".verdict/app.vrd",
          schemaSources: [],
          endpoints: [],
        },
        null,
        2,
      ),
      "utf8",
    );
    writeFileSync(
      path.join(srcDir, "auth.ts"),
      `import { createHash } from "node:crypto";
export function register(router: any) {
  router.post("/login", async (req: any, res: any) => {
    const h = createHash("md5").update(req.body.password).digest("hex");
    res.cookie("session", h);
    return res.json({ ok: true });
  });
}
`,
      "utf8",
    );

    try {
      const enabledRes = await client.callTool({
        name: "verdict_audit",
        arguments: { path: tmpRoot, solver: "builtin" },
      });
      expect(enabledRes.isError).toBeUndefined();
      const enabledBody = parseToolJson<{
        ok: boolean;
        auditDiagnostics: Array<{ code: string; category: string }>;
      }>(enabledRes);
      expect(enabledBody.ok).toBe(true);
      const codes = enabledBody.auditDiagnostics.map((d) => d.code);
      expect(codes).toContain("VRD-A201");
      expect(codes).toContain("VRD-A202");
      expect(codes).toContain("VRD-A204");

      const disabledRes = await client.callTool({
        name: "verdict_audit",
        arguments: { path: tmpRoot, solver: "builtin", authChecks: false },
      });
      expect(disabledRes.isError).toBeUndefined();
      const disabledBody = parseToolJson<{
        ok: boolean;
        auditDiagnostics: Array<{ code: string; category: string }>;
      }>(disabledRes);
      expect(disabledBody.ok).toBe(true);
      expect(disabledBody.auditDiagnostics.some((d) => d.category === "auth_flow")).toBe(false);
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  }, 30_000);

  it("diffs inline sources and lockfiles via verdict_diff and rejects tampered locks", async () => {
    const oldSource = `
model Project {
  id: Id
  ownerId: Id
}
policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`;
    const wideSource = `
model Project {
  id: Id
  ownerId: Id
}
policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin" || actor.role == "contractor"
}
`;

    const diffRes = await client.callTool({
      name: "verdict_diff",
      arguments: { oldSource, newSource: wideSource, solver: "builtin" },
    });
    expect(diffRes.isError).toBeUndefined();
    const diffBody = parseToolJson<{
      ok: boolean;
      hasWidening: boolean;
      items: Array<{
        kind: string;
        target: string;
        classification: string;
        wideningCounterexample?: Record<string, string | number | boolean>;
      }>;
    }>(diffRes);
    expect(diffBody.ok).toBe(false);
    expect(diffBody.hasWidening).toBe(true);
    const pol = diffBody.items.find((i) => i.target === "Project.read");
    expect(pol?.classification).toBe("widening");
    expect(pol?.wideningCounterexample?.["actor.role"]).toBe("contractor");

    // Extract lock via verdict_lock, then diff lock vs markdown
    const lockRes = await client.callTool({
      name: "verdict_lock",
      arguments: { source: oldSource, solver: "builtin" },
    });
    const lockBody = parseToolJson<{ ok: boolean; lockJson: string }>(lockRes);
    expect(lockBody.ok).toBe(true);

    const mdRes = await client.callTool({
      name: "verdict_diff",
      arguments: {
        oldLock: lockBody.lockJson,
        newSource: wideSource,
        format: "markdown",
      },
    });
    expect(mdRes.isError).toBeUndefined();
    const mdItems = mdRes.content as TextContentItem[];
    expect(mdItems[0]?.text).toContain("## Verdict Semantic Diff:");
    expect(mdItems[0]?.text).toContain("`widening`");

    // Tampered lockfile fails closed
    const tamperedObj = JSON.parse(lockBody.lockJson) as {
      spec: { policies: Array<{ body: string }> };
    };
    tamperedObj.spec.policies[0]!.body = "true";
    const tamperedRes = await client.callTool({
      name: "verdict_diff",
      arguments: {
        oldLock: JSON.stringify(tamperedObj),
        newSource: oldSource,
      },
    });
    expect(tamperedRes.isError).toBe(true);
    const tamperedBody = parseToolJson<{ ok: boolean; error: string }>(tamperedRes);
    expect(tamperedBody.ok).toBe(false);
    expect(tamperedBody.error).toMatch(/hash mismatch/i);
  }, 30_000);

  it("supports virtual files map in verdict_diff when VERDICT_MCP_ROOT is set while still blocking disk escapes", async () => {
    const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "verdict-mcp-diff-virtual-"));
    const rootTransport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN_PATH],
      env: { ...process.env, VERDICT_MCP_ROOT: tmpRoot },
      stderr: "pipe",
    });
    const rootClient = new Client({ name: "verdict-mcp-diff-virtual", version: "0.8.0" });
    try {
      await rootClient.connect(rootTransport);
      const oldVrd = `
model Project {
  id: Id
  ownerId: Id
}
policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`;
      const newVrd = `
model Project {
  id: Id
  ownerId: Id
}
policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin" || actor.role == "contractor"
}
`;
      const virtualRes = await rootClient.callTool({
        name: "verdict_diff",
        arguments: {
          oldFile: "old.vrd",
          newFile: "new.vrd",
          files: { "old.vrd": oldVrd, "new.vrd": newVrd },
          solver: "builtin",
        },
      });
      expect(virtualRes.isError).toBeUndefined();
      const virtualBody = parseToolJson<{
        ok: boolean;
        hasWidening: boolean;
        items: Array<{ target: string; classification: string }>;
      }>(virtualRes);
      expect(virtualBody.ok).toBe(false);
      expect(virtualBody.hasWidening).toBe(true);
      expect(virtualBody.items.find((i) => i.target === "Project.read")?.classification).toBe("widening");

      // Virtual lockfile works too
      const lockRes = await rootClient.callTool({
        name: "verdict_lock",
        arguments: { source: oldVrd, file: "old.vrd", solver: "builtin" },
      });
      const lockBody = parseToolJson<{ ok: boolean; lockJson: string }>(lockRes);
      expect(lockBody.ok).toBe(true);

      const lockDiffRes = await rootClient.callTool({
        name: "verdict_diff",
        arguments: {
          oldFile: "old.lock.json",
          newFile: "new.vrd",
          files: { "old.lock.json": lockBody.lockJson, "new.vrd": newVrd },
          solver: "builtin",
        },
      });
      expect(lockDiffRes.isError).toBeUndefined();
      const lockDiffBody = parseToolJson<{
        ok: boolean;
        hasWidening: boolean;
        items: Array<{ target: string; classification: string }>;
      }>(lockDiffRes);
      expect(lockDiffBody.hasWidening).toBe(true);
      expect(lockDiffBody.items.find((i) => i.target === "Project.read")?.classification).toBe("widening");

      // Disk escape outside rootDir still fails closed
      const escapeRes = await rootClient.callTool({
        name: "verdict_diff",
        arguments: {
          oldFile: path.join(REPO_ROOT, "examples", "org-projects", "app.vrd"),
          newFile: "new.vrd",
          files: { "new.vrd": newVrd },
        },
      });
      expect(escapeRes.isError).toBe(true);
      const escapeBody = parseToolJson<{ ok: boolean; error: string }>(escapeRes);
      expect(escapeBody.ok).toBe(false);
      expect(escapeBody.error).toContain("escapes configured root directory");
    } finally {
      await rootClient.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  }, 30_000);

  it("verdict_diff resolves virtual subdirectory entry keys against cwd and does not fall back to disk", async () => {
    const subDir = path.join(REPO_ROOT, "tmp-r3-mcp-sub-check");
    mkdirSync(subDir, { recursive: true });
    const diskPath = path.join(subDir, "app.vrd");
    writeFileSync(
      diskPath,
      `model Project { id: Id ownerId: Id }
policy Project.read(actor, row) { true }
`,
      "utf8",
    );
    try {
      const relKey = path.relative(process.cwd(), diskPath).replaceAll("\\", "/");
      const virtualOld = `model Project { id: Id ownerId: Id }
policy Project.read(actor, row) { actor.id == row.ownerId }
`;
      const virtualNew = `model Project { id: Id ownerId: Id }
policy Project.read(actor, row) { actor.id == row.ownerId }
`;
      const res = await client.callTool({
        name: "verdict_diff",
        arguments: {
          oldFile: relKey,
          newFile: "new-virtual.vrd",
          files: {
            [relKey]: virtualOld,
            "new-virtual.vrd": virtualNew,
          },
          solver: "builtin",
        },
      });
      expect(res.isError).toBeUndefined();
      const body = parseToolJson<{
        ok: boolean;
        hasWidening: boolean;
        items: Array<{ target: string; classification: string }>;
      }>(res);
      expect(body.ok).toBe(true);
      expect(body.hasWidening).toBe(false);
      expect(body.items.find((i) => i.target === "Project.read")?.classification).toBe("unchanged");
    } finally {
      rmSync(subDir, { recursive: true, force: true });
    }
  }, 30_000);

  it("enforces maxFileBytes on lockJson and verdict_import, maxFiles on virtual map, and validates VERDICT_MCP_ROOT", async () => {
    const oversized = "x".repeat(1_048_577);
    const lockRes = await client.callTool({
      name: "verdict_check",
      arguments: { source: "model A { id: Id }", lockJson: oversized },
    });
    expect(lockRes.isError).toBe(true);
    expect(parseToolJson<{ error: string }>(lockRes).error).toMatch(/exceeds maximum allowed size/i);

    const importRes = await client.callTool({
      name: "verdict_import",
      arguments: { sql: oversized },
    });
    expect(importRes.isError).toBe(true);
    expect(parseToolJson<{ error: string }>(importRes).error).toMatch(/exceeds maximum allowed size/i);

    const manyFiles: Record<string, string> = {};
    for (let i = 0; i < 65; i += 1) {
      manyFiles[`./m${i}.vrd`] = `model M${i} { id: Id }`;
    }
    const capRes = await client.callTool({
      name: "verdict_check",
      arguments: { source: 'import "./m0.vrd"\nmodel A { id: Id }', files: manyFiles },
    });
    expect(capRes.isError).toBe(true);
    expect(parseToolJson<{ error: string }>(capRes).error).toMatch(/module limit exceeded/i);

    const tmpFile = path.join(os.tmpdir(), `verdict-mcp-notdir-${Date.now()}.txt`);
    writeFileSync(tmpFile, "hi", "utf8");
    const badRootTransport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN_PATH],
      env: { ...process.env, VERDICT_MCP_ROOT: tmpFile },
      stderr: "pipe",
    });
    const badRootClient = new Client({ name: "verdict-mcp-bad-root", version: "0.8.0" });
    try {
      await expect(badRootClient.connect(badRootTransport)).rejects.toThrow();
    } finally {
      await badRootClient.close().catch(() => {});
      rmSync(tmpFile, { force: true });
    }
  }, 30_000);

  it("bundles all 7 canonical examples into packages/mcp/examples and serves them via verdict_examples", async () => {
    const canonical = [
      "saas-invoices",
      "wallet-transfer",
      "ai-support-agent",
      "org-projects",
      "modular-saas",
      "fullstack-demo",
      "auth-token-flow",
    ];
    const bundledRoot = path.resolve(TEST_DIR, "../examples");
    for (const name of canonical) {
      expect(existsSync(path.join(bundledRoot, name, "app.vrd"))).toBe(true);
      const res = await client.callTool({
        name: "verdict_examples",
        arguments: { name },
      });
      expect(res.isError).not.toBe(true);
      const body = parseToolJson<{ name: string; source: string }>(res);
      expect(body.name).toBe(name);
      expect(body.source.length).toBeGreaterThan(0);
    }
    expect(existsSync(path.join(bundledRoot, "modular-saas", "models.vrd"))).toBe(true);
    expect(existsSync(path.join(bundledRoot, "modular-saas", "policies.vrd"))).toBe(true);
  }, 30_000);

  it("infers the entry file from a virtual files map when file and source are omitted, and errors clearly when ambiguous", async () => {
    const files = {
      "./models.vrd": `model Note {
  id: Id
  ownerId: Id
  title: String
}`,
      "./policies.vrd": `import "./models.vrd"
policy Note.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}`,
      "./app.vrd": `import "./models.vrd"
import "./policies.vrd"
@rate_limit(max: 30, per: "1m")
endpoint GET getNote(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Note) }
  requires { actor.isActive }
{
  let note = db.Note.get(id)
  guard actor.id == note.ownerId else deny(403)
  return { id: note.id, title: note.title }
}`,
    };

    const checkRes = await client.callTool({
      name: "verdict_check",
      arguments: { files, solver: "builtin" },
    });
    expect(checkRes.isError).not.toBe(true);
    const checkBody = parseToolJson<{ ok: boolean; file: string; errorCount: number }>(checkRes);
    expect(checkBody.ok).toBe(true);
    expect(checkBody.file).toBe("./app.vrd");
    expect(checkBody.errorCount).toBe(0);

    const lockRes = await client.callTool({
      name: "verdict_lock",
      arguments: { files, solver: "builtin" },
    });
    expect(lockRes.isError).not.toBe(true);
    expect(parseToolJson<{ ok: boolean }>(lockRes).ok).toBe(true);

    const buildRes = await client.callTool({
      name: "verdict_build",
      arguments: { files, solver: "builtin" },
    });
    expect(buildRes.isError).not.toBe(true);
    expect(parseToolJson<{ ok: boolean }>(buildRes).ok).toBe(true);

    const ambiguousRes = await client.callTool({
      name: "verdict_check",
      arguments: {
        files: {
          "./a.vrd": "model A { id: Id }",
          "./b.vrd": "model B { id: Id }",
        },
        solver: "builtin",
      },
    });
    expect(ambiguousRes.isError).toBe(true);
    const ambBody = parseToolJson<{ ok: boolean; error: string }>(ambiguousRes);
    expect(ambBody.ok).toBe(false);
    expect(ambBody.error).toContain("Ambiguous virtual 'files' map");
    expect(ambBody.error).toContain("./a.vrd");
    expect(ambBody.error).toContain("./b.vrd");
  }, 30_000);

  it("supports hidePending on verdict_audit to omit pending VRD-A103 reminders while keeping coverage counts", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-mcp-hide-pending-"));
    try {
      mkdirSync(path.join(tmpDir, ".verdict"), { recursive: true });
      mkdirSync(path.join(tmpDir, "src"), { recursive: true });
      writeFileSync(path.join(tmpDir, "src", "r.ts"), `app.get("/hello", () => "hi");\n`, "utf8");
      writeFileSync(path.join(tmpDir, ".verdict", "app.vrd"), `model Item { id: Id }\n`, "utf8");
      writeFileSync(
        path.join(tmpDir, ".verdict", "audit.manifest.json"),
        JSON.stringify({
          version: "1.0.0",
          rootDir: "..",
          specEntry: ".verdict/app.vrd",
          schemaSources: [],
          endpoints: [
            {
              verdictEndpoint: "getHello",
              method: "GET",
              route: "/hello",
              sourceFile: "src/r.ts",
              sourceSha256: "3d8c6a38f9f1a6b78f84e3d2b9a9c8f1e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5",
              status: "pending",
            },
          ],
        }),
        "utf8",
      );

      const res = await client.callTool({
        name: "verdict_audit",
        arguments: {
          path: tmpDir,
          solver: "builtin",
          authChecks: false,
          hidePending: true,
        },
      });
      const body = parseToolJson<{
        coverage: { pending: number };
        omittedPendingCount?: number;
        auditDiagnostics: Array<{ code: string }>;
      }>(res);
      expect(body.coverage.pending).toBe(1);
      expect(body.omittedPendingCount).toBe(1);
      expect(body.auditDiagnostics.filter((d) => d.code === "VRD-A103")).toEqual([]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 30_000);
});
