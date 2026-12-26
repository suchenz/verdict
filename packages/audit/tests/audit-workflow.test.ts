import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compileWithResolver, extractSpecLock, type ModuleResolver } from "@verdict-lang/compiler";
import { afterEach, describe, expect, it } from "vitest";
import {
  evaluateAuditDrift,
  formatAuditReportMarkdown,
  formatAuditReportSarif,
  initAuditProject,
  parseAuditManifest,
  runAuditCheck,
  syncAuditManifest,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, "../../cli/dist/cli.js");

const tmpDirs: string[] = [];

function createFixtureDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "verdict-audit-test-"));
  tmpDirs.push(dir);
  mkdirSync(path.join(dir, "db"), { recursive: true });
  mkdirSync(path.join(dir, "src", "routes"), { recursive: true });
  mkdirSync(path.join(dir, "api"), { recursive: true });

  writeFileSync(
    path.join(dir, "db", "schema.sql"),
    `CREATE TABLE invoices (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL,
  amount integer NOT NULL CHECK (amount >= 0),
  customer_email text NOT NULL
);
`,
    "utf8",
  );

  writeFileSync(
    path.join(dir, "src", "routes", "invoices.ts"),
    `export function register(router: any) {
  router.get("/invoices/:id", async (req: any) => req.params.id);
}
`,
    "utf8",
  );

  writeFileSync(
    path.join(dir, "api", "billing.py"),
    `@router.post("/billing/charge")
def charge():
    return {"ok": True}
`,
    "utf8",
  );

  return dir;
}

function diskResolver(root: string): ModuleResolver {
  return {
    resolve(fromFile: string, specifier: string): string {
      return path.resolve(path.dirname(fromFile), specifier);
    },
    read(resolvedFile: string): string {
      return readFileSync(resolvedFile, "utf8");
    },
  };
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("shadow-audit end-to-end lifecycle", () => {
  it("runs init -> lock policies -> verify -> drift -> schema drift -> new route -> IDOR -> policy tamper -> sync fail-closed", async () => {
    const dir = createFixtureDir();

    const init = await initAuditProject({ rootDir: dir });
    expect(init.compileErrors).toEqual([]);
    expect(init.manifest.schemaSources).toHaveLength(1);
    expect(init.manifest.endpoints).toHaveLength(2);

    const policiesAbs = path.join(dir, ".verdict", "policies.vrd");
    const policyCompiled = await compileWithResolver(policiesAbs, diskResolver(dir), { solver: "builtin" });
    const policyLock = extractSpecLock(policyCompiled.program);
    writeFileSync(
      path.join(dir, ".verdict", "policies.vrd.lock.json"),
      JSON.stringify(policyLock, null, 2),
      "utf8",
    );

    const manifestWithLock = JSON.parse(readFileSync(init.manifestPath, "utf8"));
    manifestWithLock.policyLockFile = ".verdict/policies.vrd.lock.json";
    writeFileSync(init.manifestPath, JSON.stringify(manifestWithLock, null, 2), "utf8");

    const pendingCheck = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(pendingCheck.ok).toBe(true);
    expect(pendingCheck.coverage.pending).toBe(2);
    expect(pendingCheck.auditDiagnostics.some((d) => d.code === "VRD-A103")).toBe(true);

    const strictPending = await runAuditCheck({ target: dir, solver: "builtin", strict: true });
    expect(strictPending.ok).toBe(false);

    const invoiceEp = manifestWithLock.endpoints.find((e: { route: string }) => e.route === "/invoices/:id").verdictEndpoint;
    const chargeEp = manifestWithLock.endpoints.find((e: { route: string }) => e.route === "/billing/charge").verdictEndpoint;

    const cleanAppVrd = `import "./models.vrd"
import "./policies.vrd"

@rate_limit(max: 60, per: "1m")
endpoint GET ${invoiceEp}(actor: AuthUser, id: Id) -> { id: Id, amount: Int }
  effects { db.read(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  guard actor.role == "admin" || inv.ownerId == actor.id else deny(403)
  return { id: inv.id, amount: inv.amount }
}

@rate_limit(max: 30, per: "1m")
endpoint POST ${chargeEp}(actor: AuthUser, amount: Int) -> { charged: Bool }
  effects { }
  requires { actor.isActive && amount > 0 }
{
  return { charged: true }
}
`;
    writeFileSync(path.join(dir, ".verdict", "app.vrd"), cleanAppVrd, "utf8");

    const syncOk = await syncAuditManifest({ target: dir, markVerified: true, solver: "builtin" });
    expect(syncOk.ok).toBe(true);

    const cleanStrict = await runAuditCheck({ target: dir, strict: true, discover: true, solver: "builtin" });
    expect(cleanStrict.ok).toBe(true);
    expect(cleanStrict.coverage).toMatchObject({ total: 2, verified: 2, pending: 0, stale: 0, percent: 100 });

    writeFileSync(
      path.join(dir, "src", "routes", "invoices.ts"),
      `export function register(router: any) {
  router.get("/invoices/:id", async (req: any) => "modified");
}
`,
      "utf8",
    );
    const driftCheck = await runAuditCheck({ target: dir, strict: true, solver: "builtin" });
    expect(driftCheck.ok).toBe(false);
    expect(driftCheck.auditDiagnostics.some((d) => d.code === "VRD-A101")).toBe(true);
    expect(driftCheck.staleEndpoints).toContain(invoiceEp);

    writeFileSync(
      path.join(dir, "db", "schema.sql"),
      `CREATE TABLE invoices (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL,
  amount integer NOT NULL CHECK (amount >= 0),
  customer_email text NOT NULL,
  notes text
);
`,
      "utf8",
    );
    const schemaDrift = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(schemaDrift.ok).toBe(false);
    expect(schemaDrift.auditDiagnostics.some((d) => d.code === "VRD-A102")).toBe(true);

    writeFileSync(
      path.join(dir, "src", "routes", "admin.ts"),
      `export function register(router: any) {
  router.delete("/admin/wipe", async () => "boom");
}
`,
      "utf8",
    );
    const discoverCheck = await runAuditCheck({ target: dir, discover: true, solver: "builtin" });
    expect(discoverCheck.ok).toBe(false);
    expect(discoverCheck.auditDiagnostics.some((d) => d.code === "VRD-A105")).toBe(true);

    const idorAppVrd = cleanAppVrd.replace(
      '  guard actor.role == "admin" || inv.ownerId == actor.id else deny(403)\n',
      "",
    );
    writeFileSync(path.join(dir, ".verdict", "app.vrd"), idorAppVrd, "utf8");

    const idorCheck = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(idorCheck.ok).toBe(false);
    expect(idorCheck.verdictDiagnostics.some((d) => d.code === "VRD-E201")).toBe(true);

    const refusedSyncIdor = await syncAuditManifest({ target: dir, markVerified: true, solver: "builtin" });
    expect(refusedSyncIdor.ok).toBe(false);

    writeFileSync(path.join(dir, ".verdict", "app.vrd"), cleanAppVrd, "utf8");
    const weakenedPolicies = readFileSync(policiesAbs, "utf8").replace(
      'actor.isActive && (actor.role == "admin" || row.ownerId == actor.id)',
      "actor.isActive",
    );
    writeFileSync(policiesAbs, weakenedPolicies, "utf8");

    const tamperCheck = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(tamperCheck.ok).toBe(false);
    expect(tamperCheck.verdictDiagnostics.some((d) => d.code === "VRD-E701")).toBe(true);

    const refusedSyncTamper = await syncAuditManifest({ target: dir, markVerified: true, solver: "builtin" });
    expect(refusedSyncTamper.ok).toBe(false);
  }, 30_000);

  it("rejects path traversal inside audit.manifest.json", async () => {
    const dir = createFixtureDir();
    const init = await initAuditProject({ rootDir: dir });
    const manifest = JSON.parse(readFileSync(init.manifestPath, "utf8"));
    manifest.endpoints[0].sourceFile = "../../outside.ts";
    writeFileSync(init.manifestPath, JSON.stringify(manifest, null, 2), "utf8");

    await expect(runAuditCheck({ target: dir, solver: "builtin" })).rejects.toThrow(
      /escapes project root/i,
    );
  });

  it("rejects manifest.rootDir escaping default base or confinedRoot", async () => {
    const dir = createFixtureDir();
    const init = await initAuditProject({ rootDir: dir });
    const manifest = JSON.parse(readFileSync(init.manifestPath, "utf8"));
    manifest.rootDir = "../../..";
    writeFileSync(init.manifestPath, JSON.stringify(manifest, null, 2), "utf8");

    await expect(runAuditCheck({ target: dir, solver: "builtin" })).rejects.toThrow(
      /escapes project root/i,
    );
    await expect(
      runAuditCheck({ target: dir, confinedRoot: dir, solver: "builtin" }),
    ).rejects.toThrow(/escapes project root/i);
  });

  it("caps walkProjectFiles recursion depth without overflowing stack", async () => {
    const dir = createFixtureDir();
    let deepDir = path.join(dir, "deep");
    for (let i = 0; i < 40; i += 1) {
      deepDir = path.join(deepDir, `d${i}`);
    }
    mkdirSync(deepDir, { recursive: true });
    writeFileSync(
      path.join(deepDir, "hidden.ts"),
      `export function r(router: any) { router.get("/too/deep", () => "ok"); }\n`,
      "utf8",
    );
    await initAuditProject({ rootDir: dir });
    const checked = await runAuditCheck({ target: dir, discover: true, solver: "builtin" });
    expect(checked.newRoutes.some((r) => r.includes("/too/deep"))).toBe(false);
  });

  it("supports CLI verdict import and verdict audit init/check/sync", () => {
    const dir = createFixtureDir();
    const importOut = path.join(dir, ".imported");
    const impText = execFileSync(
      process.execPath,
      [CLI_PATH, "import", "--from", dir, "--out", importOut],
      { encoding: "utf8" },
    );
    expect(impText).toContain("IMPORTED:");

    const initText = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "init", dir],
      { encoding: "utf8" },
    );
    expect(initText).toContain("AUDIT INIT:");

    const jsonText = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "check", dir, "--solver", "builtin", "--format", "json"],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(jsonText);
    expect(parsed.ok).toBe(true);
    expect(parsed.coverage.total).toBe(2);
  }, 30_000);

  it("strips UTF-8 BOM in parseAuditManifest and respects .gitignore and --exclude", async () => {
    const dir = createFixtureDir();
    mkdirSync(path.join(dir, "ignored-by-git"), { recursive: true });
    mkdirSync(path.join(dir, "custom-skip"), { recursive: true });
    mkdirSync(path.join(dir, "_skills"), { recursive: true });

    writeFileSync(path.join(dir, ".gitignore"), "ignored-by-git/\n", "utf8");
    writeFileSync(
      path.join(dir, "ignored-by-git", "routes.ts"),
      `export function r(app: any) { app.get("/ignored-route", () => "x"); }\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "custom-skip", "routes.ts"),
      `export function r(app: any) { app.get("/skipped-route", () => "x"); }\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "_skills", "routes.ts"),
      `export function r(app: any) { app.get("/skill-route", () => "x"); }\n`,
      "utf8",
    );

    const init = await initAuditProject({ rootDir: dir, exclude: ["custom-skip"] });
    const routes = init.manifest.endpoints.map((e) => e.route);
    expect(routes).not.toContain("/ignored-route");
    expect(routes).not.toContain("/skipped-route");
    expect(routes).not.toContain("/skill-route");
    expect(routes).toContain("/invoices/:id");

    const bomRaw = `\uFEFF${readFileSync(init.manifestPath, "utf8")}`;
    expect(() => parseAuditManifest(bomRaw)).not.toThrow();
    writeFileSync(init.manifestPath, bomRaw, "utf8");

    const check = await runAuditCheck({
      target: dir,
      discover: true,
      exclude: ["custom-skip"],
      solver: "builtin",
    });
    expect(check.ok).toBe(true);
    expect(check.newRoutes).toEqual([]);
  }, 30_000);

  it("persists exclude in audit.manifest.json, skips non-migration SQL dumps, and supports audit sync --exclude", async () => {
    const dir = createFixtureDir();
    mkdirSync(path.join(dir, "supabase"), { recursive: true });
    mkdirSync(path.join(dir, "docs-site"), { recursive: true });
    writeFileSync(
      path.join(dir, "supabase", "cron_dump.sql"),
      `CREATE TABLE cron_jobs (id uuid PRIMARY KEY);\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "docs-site", "routes.ts"),
      `export function r(app: any) { app.get("/docs-only", () => "x"); }\n`,
      "utf8",
    );

    const init = await initAuditProject({ rootDir: dir, exclude: ["docs-site"] });
    expect(init.manifest.exclude).toEqual(["docs-site"]);
    expect(init.manifest.schemaSources.some((s) => s.path.includes("cron_dump.sql"))).toBe(false);

    const checkWithoutFlag = await runAuditCheck({
      target: dir,
      discover: true,
      solver: "builtin",
    });
    expect(checkWithoutFlag.ok).toBe(true);
    expect(checkWithoutFlag.newRoutes).toEqual([]);

    mkdirSync(path.join(dir, "extra-skip"), { recursive: true });
    writeFileSync(
      path.join(dir, "extra-skip", "routes.ts"),
      `export function r(app: any) { app.get("/extra-skipped", () => "x"); }\n`,
      "utf8",
    );
    const syncOut = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "sync", dir, "--discover", "--exclude", "extra-skip", "--solver", "builtin"],
      { encoding: "utf8" },
    );
    expect(syncOut).toContain("routes added: 0");
  }, 30_000);

  it("supports verdict audit lock, sync --mark-declared, and SARIF/Markdown report formats", async () => {
    const dir = createFixtureDir();
    const init = await initAuditProject({ rootDir: dir });

    const lockOut = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "lock", dir, "--solver", "builtin"],
      { encoding: "utf8" },
    );
    expect(lockOut).toContain("AUDIT LOCK OK:");
    const lockedManifest = parseAuditManifest(readFileSync(init.manifestPath, "utf8"));
    expect(lockedManifest.policyLockFile).toBe(".verdict/policies.vrd.lock.json");

    const invoiceEp = lockedManifest.endpoints.find((e) => e.route === "/invoices/:id")!.verdictEndpoint;
    writeFileSync(
      path.join(dir, ".verdict", "app.vrd"),
      `import "./models.vrd"
import "./policies.vrd"

@rate_limit(max: 60, per: "1m")
endpoint GET ${invoiceEp}(actor: AuthUser, id: Id) -> { id: Id, amount: Int }
  effects { db.read(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  guard actor.role == "admin" || inv.ownerId == actor.id else deny(403)
  return { id: inv.id, amount: inv.amount }
}
`,
      "utf8",
    );

    const syncOut = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "sync", dir, "--mark-declared", "--solver", "builtin"],
      { encoding: "utf8" },
    );
    expect(syncOut).toContain("AUDIT SYNC OK:");
    const syncedManifest = parseAuditManifest(readFileSync(init.manifestPath, "utf8"));
    expect(syncedManifest.endpoints.find((e) => e.verdictEndpoint === invoiceEp)?.status).toBe("verified");
    expect(syncedManifest.endpoints.find((e) => e.verdictEndpoint !== invoiceEp)?.status).toBe("pending");

    const sarifRaw = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "check", dir, "--solver", "builtin", "--format", "sarif"],
      { encoding: "utf8" },
    );
    const sarif = JSON.parse(sarifRaw) as {
      version: string;
      runs: Array<{ tool: { driver: { rules: unknown[] } }; results: Array<{ ruleId: string }> }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.rules.length).toBeGreaterThan(0);
    expect(sarif.runs[0]?.results.some((r) => r.ruleId === "VRD-A103")).toBe(true);

    const mdRaw = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "check", dir, "--solver", "builtin", "--format", "markdown"],
      { encoding: "utf8" },
    );
    expect(mdRaw).toContain("## Verdict Shadow Audit (PASS)");
    expect(mdRaw).toContain("| Coverage | 1/2 (50%)");
    expect(mdRaw).toContain("`VRD-A103`");

    const checked = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(JSON.parse(formatAuditReportSarif(checked)).version).toBe("2.1.0");
    expect(formatAuditReportMarkdown(checked)).toContain("## Verdict Shadow Audit (PASS)");
  }, 30_000);

  it("auto-discovers Supabase database.types.ts and skips temp/SELECT-only SQL helper files", async () => {
    const dir = createFixtureDir();
    mkdirSync(path.join(dir, "src", "types"), { recursive: true });
    mkdirSync(path.join(dir, "scripts"), { recursive: true });
    mkdirSync(path.join(dir, "supabase", "migrations"), { recursive: true });

    writeFileSync(
      path.join(dir, "scripts", "inspect_columns.sql"),
      `SELECT table_name, column_name FROM information_schema.columns;\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "supabase", "migrations", "temp_scratch.sql"),
      `CREATE TABLE temp_noise (id uuid PRIMARY KEY);\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "src", "types", "database.types.ts"),
      `export type Database = {
  public: {
    Tables: {
      customer_profiles: {
        Row: {
          id: string
          client_phone: string | null
          price_cents: number
        }
        Insert: { id?: string }
        Update: { id?: string }
        Relationships: []
      }
    }
    Enums: {}
  }
}
`,
      "utf8",
    );

    const init = await initAuditProject({ rootDir: dir });
    expect(
      init.manifest.schemaSources.some(
        (s) => s.kind === "supabase-types" && s.path === "src/types/database.types.ts",
      ),
    ).toBe(true);
    expect(init.manifest.schemaSources.some((s) => s.path.includes("inspect_columns.sql"))).toBe(false);
    expect(init.manifest.schemaSources.some((s) => s.path.includes("temp_scratch.sql"))).toBe(false);
    const modelsVrd = readFileSync(init.modelsPath, "utf8");
    expect(modelsVrd).toContain("model CustomerProfile");
    expect(modelsVrd).toContain("@pii clientPhone: String");
  }, 30_000);

  it("auto-discovers embedded SQLite DDL and Next.js Server Actions while ignoring prose mentions", async () => {
    const dir = createFixtureDir();
    mkdirSync(path.join(dir, "shared"), { recursive: true });
    mkdirSync(path.join(dir, "src", "app", "actions"), { recursive: true });

    writeFileSync(
      path.join(dir, "shared", "store.py"),
      `_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  level TEXT NOT NULL
);
"""
`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "shared", "notes.py"),
      `ERR = "Failed to CREATE TABLE"\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "src", "app", "actions", "customer.actions.ts"),
      `'use server';
export async function deleteCustomerData(customerId: string) {
  await supabase.from("events").delete().eq("id", customerId);
  return { ok: true };
}
`,
      "utf8",
    );

    const init = await initAuditProject({ rootDir: dir });
    expect(
      init.manifest.schemaSources.some(
        (s) => s.kind === "embedded-sql" && s.path === "shared/store.py",
      ),
    ).toBe(true);
    expect(init.manifest.schemaSources.some((s) => s.path.includes("notes.py"))).toBe(false);
    expect(readFileSync(init.modelsPath, "utf8")).toContain("model Event");
    expect(
      init.manifest.endpoints.some(
        (e) =>
          e.route === "/_actions/customer/deleteCustomerData" &&
          e.verdictEndpoint === "deleteCustomerData",
      ),
    ).toBe(true);
  }, 30_000);

  it("flags duplicate routes in separate files with VRD-A105, escapes markdown cells, and confines initAuditProject outDir", async () => {
    const dir = createFixtureDir();
    await initAuditProject({ rootDir: dir });

    writeFileSync(
      path.join(dir, "src", "routes", "invoices-dup.ts"),
      `export function register(router: any) {
  router.get("/invoices/:id", async (req: any) => req.params.id);
}
`,
      "utf8",
    );
    const dupCheck = await runAuditCheck({ target: dir, discover: true, solver: "builtin" });
    expect(dupCheck.auditDiagnostics.some((d) => d.code === "VRD-A105" && d.span.file.includes("invoices-dup.ts"))).toBe(true);

    const md = formatAuditReportMarkdown({
      ...dupCheck,
      specEntry: "app`<script>\r.vrd",
    });
    expect(md).toContain("\\`");
    expect(md).toContain("&lt;script&gt;");
    expect(md).not.toContain("<script>");

    const outsideOut = path.resolve(dir, "..", `${path.basename(dir)}-outside`);
    await expect(initAuditProject({ rootDir: dir, outDir: outsideOut })).rejects.toThrow(
      /escapes project root/i,
    );
  }, 30_000);

  it("includes method-change hint on VRD-A105 when route exists under another HTTP method", () => {
    const result = evaluateAuditDrift({
      manifest: {
        version: "1.0.0",
        rootDir: ".",
        specEntry: ".verdict/app.vrd",
        schemaSources: [],
        endpoints: [
          {
            verdictEndpoint: "postGetUsageQuota",
            method: "POST",
            route: "/functions/v1/get-usage-quota",
            sourceFile: "supabase/functions/get-usage-quota/index.ts",
            sourceSha256: "abc123",
            status: "verified",
          },
        ],
      },
      manifestFile: ".verdict/audit.manifest.json",
      declaredEndpoints: ["postGetUsageQuota"],
      currentSourceHashes: new Map([
        ["supabase/functions/get-usage-quota/index.ts", "abc123"],
      ]),
      currentSchemaHashes: new Map(),
      discoveredRoutes: [
        {
          name: "getGetUsageQuota",
          method: "GET",
          route: "/functions/v1/get-usage-quota",
          sourceFile: "supabase/functions/get-usage-quota/index.ts",
          sourceLine: 1,
        },
      ],
    });

    const a105 = result.diagnostics.filter((d) => d.code === "VRD-A105");
    expect(a105).toHaveLength(1);
    expect(a105[0]?.fixHint).toBe(
      "Manifest already tracks '/functions/v1/get-usage-quota' as POST (postGetUsageQuota). Update the method to GET in audit.manifest.json and .verdict/app.vrd, or run 'verdict audit sync --discover' to add the new route.",
    );
  });

  it("does not emit method-change hint on VRD-A105 when existing REST method is still discovered", () => {
    const result = evaluateAuditDrift({
      manifest: {
        version: "1.0.0",
        rootDir: ".",
        specEntry: ".verdict/app.vrd",
        schemaSources: [],
        endpoints: [
          {
            verdictEndpoint: "getItems",
            method: "GET",
            route: "/items",
            sourceFile: "src/routes/items.ts",
            sourceSha256: "abc123",
            status: "verified",
          },
        ],
      },
      manifestFile: ".verdict/audit.manifest.json",
      declaredEndpoints: ["getItems"],
      currentSourceHashes: new Map([["src/routes/items.ts", "abc123"]]),
      currentSchemaHashes: new Map(),
      discoveredRoutes: [
        {
          name: "getItems",
          method: "GET",
          route: "/items",
          sourceFile: "src/routes/items.ts",
          sourceLine: 1,
        },
        {
          name: "postItems",
          method: "POST",
          route: "/items",
          sourceFile: "src/routes/items.ts",
          sourceLine: 5,
        },
      ],
    });

    const a105 = result.diagnostics.filter((d) => d.code === "VRD-A105");
    expect(a105).toHaveLength(1);
    expect(a105[0]?.message).toContain("POST /items");
    expect(a105[0]?.fixHint).toBe(
      "Run 'verdict audit sync --discover' to track it as pending, then model and verify it in Verdict.",
    );
  });

  it("rejects symlinked .vrd module imports pointing to non-.vrd files inside the project root", async () => {
    const dir = createFixtureDir();
    await initAuditProject({ rootDir: dir });

    writeFileSync(path.join(dir, ".env"), "SECRET_KEY=supersecret\n", "utf8");
    const symlinkPath = path.join(dir, ".verdict", "secret.vrd");
    try {
      symlinkSync(path.join(dir, ".env"), symlinkPath);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EPERM") return;
      throw e;
    }

    writeFileSync(
      path.join(dir, ".verdict", "app.vrd"),
      `import "./models.vrd"\nimport "./policies.vrd"\nimport "./secret.vrd"\n`,
      "utf8",
    );

    const checked = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(checked.ok).toBe(false);
    expect(
      checked.verdictDiagnostics.some(
        (d) =>
          d.code === "VRD-E021" &&
          d.message.includes("Only '.vrd' module imports are allowed"),
      ),
    ).toBe(true);
  });

  it("appends newly added SQL migrations (including function-only) on audit sync --discover, supports CLI --help, and marks policy locks with scope: policy", async () => {
    const dir = createFixtureDir();
    mkdirSync(path.join(dir, "supabase", "migrations"), { recursive: true });
    writeFileSync(
      path.join(dir, "supabase", "migrations", "001_init.sql"),
      `CREATE TABLE public.items (id uuid PRIMARY KEY, org_id uuid NOT NULL);\n`,
      "utf8",
    );

    const init = await initAuditProject({ rootDir: dir });
    const helpAudit = execFileSync(process.execPath, [CLI_PATH, "audit", "--help"], {
      encoding: "utf8",
    });
    expect(helpAudit).toContain("verdict audit init");
    const helpAuditCheck = execFileSync(process.execPath, [CLI_PATH, "audit", "check", "--help"], {
      encoding: "utf8",
    });
    expect(helpAuditCheck).toContain("--discover-rpcs");
    const helpCheck = execFileSync(process.execPath, [CLI_PATH, "check", "--help"], {
      encoding: "utf8",
    });
    expect(helpCheck).toContain("verdict check");

    execFileSync(process.execPath, [CLI_PATH, "audit", "lock", dir, "--solver", "builtin"], {
      encoding: "utf8",
    });
    const policyLockRaw = JSON.parse(
      readFileSync(path.join(dir, ".verdict", "policies.vrd.lock.json"), "utf8"),
    ) as { scope?: string };
    expect(policyLockRaw.scope).toBe("policy");

    writeFileSync(
      path.join(dir, "supabase", "migrations", "002_new_table.sql"),
      `CREATE TABLE public.notes (id uuid PRIMARY KEY, org_id uuid NOT NULL);\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "supabase", "migrations", "003_fn_only.sql"),
      `CREATE OR REPLACE FUNCTION public.my_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
REVOKE EXECUTE ON FUNCTION public.my_rpc(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.my_rpc(uuid) TO authenticated;
`,
      "utf8",
    );

    const syncOut = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "sync", dir, "--discover", "--solver", "builtin"],
      { encoding: "utf8" },
    );
    expect(syncOut).toContain("schemas added: 2");
    const syncedManifest = parseAuditManifest(readFileSync(init.manifestPath, "utf8"));
    const paths = syncedManifest.schemaSources.map((s) => s.path);
    expect(paths).toContain("supabase/migrations/002_new_table.sql");
    expect(paths).toContain("supabase/migrations/003_fn_only.sql");

    const rpcSyncOut = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "sync", dir, "--discover", "--discover-rpcs", "--solver", "builtin"],
      { encoding: "utf8" },
    );
    expect(rpcSyncOut).toContain("routes added: 1");
    const rpcManifest = parseAuditManifest(readFileSync(init.manifestPath, "utf8"));
    expect(rpcManifest.endpoints.some((e) => e.method === "POST" && e.route === "/rpc/my_rpc")).toBe(true);
  }, 30_000);

  it("supports --no-pending, skips VRD-A105 for methodAgnostic Edge Functions, sorts by risk, and emits SARIF security-severity", async () => {
    const dir = createFixtureDir();
    const init = await initAuditProject({ rootDir: dir });

    const hidden = await runAuditCheck({
      target: dir,
      solver: "builtin",
      hidePending: true,
    });
    expect(hidden.ok).toBe(true);
    expect(hidden.coverage.pending).toBe(2);
    expect(hidden.omittedPendingCount).toBe(2);
    expect(hidden.auditDiagnostics.filter((d) => d.code === "VRD-A103")).toEqual([]);

    const cliNoPending = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "check", dir, "--solver", "builtin", "--no-pending"],
      { encoding: "utf8" },
    );
    expect(cliNoPending).toContain("pending endpoint reminder(s) omitted (--no-pending)");

    const agnosticDrift = evaluateAuditDrift({
      manifest: {
        version: "1.0.0",
        rootDir: ".",
        specEntry: ".verdict/app.vrd",
        schemaSources: [],
        endpoints: [
          {
            verdictEndpoint: "postGetUsageQuota",
            method: "POST",
            route: "/functions/v1/get-usage-quota",
            sourceFile: "supabase/functions/get-usage-quota/index.ts",
            sourceSha256: "abc123",
            status: "verified",
          },
        ],
      },
      manifestFile: ".verdict/audit.manifest.json",
      declaredEndpoints: ["postGetUsageQuota"],
      currentSourceHashes: new Map([
        ["supabase/functions/get-usage-quota/index.ts", "abc123"],
      ]),
      currentSchemaHashes: new Map(),
      discoveredRoutes: [
        {
          name: "getGetUsageQuota",
          method: "GET",
          route: "/functions/v1/get-usage-quota",
          sourceFile: "supabase/functions/get-usage-quota/index.ts",
          sourceLine: 1,
          methodAgnostic: true,
        },
      ],
    });
    expect(agnosticDrift.diagnostics.filter((d) => d.code === "VRD-A105")).toEqual([]);

    const mismatchDrift = evaluateAuditDrift({
      manifest: {
        version: "1.0.0",
        rootDir: ".",
        specEntry: ".verdict/app.vrd",
        schemaSources: [],
        endpoints: [
          {
            verdictEndpoint: "postGetUsageQuota",
            method: "POST",
            route: "/functions/v1/get-usage-quota",
            sourceFile: "supabase/functions/get-usage-quota/index.ts",
            sourceSha256: "abc123",
            status: "verified",
          },
        ],
      },
      manifestFile: ".verdict/audit.manifest.json",
      declaredEndpoints: ["postGetUsageQuota"],
      currentSourceHashes: new Map([
        ["supabase/functions/get-usage-quota/index.ts", "abc123"],
      ]),
      currentSchemaHashes: new Map(),
      discoveredRoutes: [
        {
          name: "getGetUsageQuota",
          method: "GET",
          route: "/functions/v1/get-usage-quota",
          sourceFile: "supabase/functions/get-usage-quota/index.ts",
          sourceLine: 1,
        },
      ],
    });
    expect(mismatchDrift.diagnostics[0]?.message).toContain("Route HTTP method mismatch");

    const mixedReport = {
      ...hidden,
      auditDiagnostics: [
        {
          code: "VRD-A103" as const,
          severity: "warning" as const,
          risk: "info" as const,
          subcode: "pending_coverage",
          category: "audit_drift" as const,
          message: "pending item",
          span: { file: "a.ts", startLine: 1, startCol: 1, endLine: 1, endCol: 1 },
          fixHint: "model it",
        },
        {
          code: "VRD-A206" as const,
          severity: "warning" as const,
          risk: "critical" as const,
          subcode: "unauth_service_role",
          category: "auth_flow" as const,
          message: "critical unauth",
          span: { file: "b.ts", startLine: 1, startCol: 1, endLine: 1, endCol: 1 },
          fixHint: "enable jwt",
        },
      ],
    };
    const md = formatAuditReportMarkdown(mixedReport);
    expect(md).toContain("| Severity | Risk | Code |");
    expect(md.indexOf("critical unauth")).toBeLessThan(md.indexOf("pending item"));
    const sarif = JSON.parse(formatAuditReportSarif(mixedReport)) as {
      runs: Array<{ results: Array<{ properties?: Record<string, string> }> }>;
    };
    expect(sarif.runs[0]?.results[0]?.properties?.["security-severity"]).toBe("9.5");
    expect(sarif.runs[0]?.results[0]?.properties?.["subcode"]).toBe("unauth_service_role");
    expect(init.manifest.endpoints).toHaveLength(2);
  }, 30_000);

  it("supports glob --exclude patterns, tracks verificationSource (declared vs manual), and keeps shared snapshot scans accurate", async () => {
    const dir = createFixtureDir();
    mkdirSync(path.join(dir, "scripts"), { recursive: true });
    mkdirSync(path.join(dir, "supabase", "migrations"), { recursive: true });
    writeFileSync(
      path.join(dir, "scripts", "legacy_open.sql"),
      `CREATE TABLE public.legacy_tbl (id uuid PRIMARY KEY, org_id uuid NOT NULL);
CREATE POLICY "legacy_open" ON public.legacy_tbl FOR ALL TO authenticated USING (true);
`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "scripts", "extra.ts"),
      `export function reg(app: any) { app.get("/scripts/ping", () => "pong"); }\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "supabase", "migrations", "001_rpc.sql"),
      `CREATE FUNCTION public.exposed_demo_rpc() RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END; $$;
`,
      "utf8",
    );

    const init = await initAuditProject({ rootDir: dir, exclude: ["scripts/*.sql"] });
    expect(init.manifest.schemaSources.some((s) => s.path.includes("legacy_open.sql"))).toBe(false);
    expect(init.manifest.endpoints.some((e) => e.route === "/scripts/ping")).toBe(true);

    const checked = await runAuditCheck({
      target: dir,
      solver: "builtin",
      discover: true,
      discoverRpcs: true,
      authChecks: true,
    });
    expect(checked.auditDiagnostics.some((d) => d.code === "VRD-A208" && d.span.file.includes("legacy_open.sql"))).toBe(false);
    expect(checked.newRoutes.some((r) => r.route === "/rpc/exposed_demo_rpc")).toBe(true);

    const invoiceEp = init.manifest.endpoints.find((e) => e.route === "/invoices/:id")!.verdictEndpoint;
    const chargeEp = init.manifest.endpoints.find((e) => e.route === "/billing/charge")!.verdictEndpoint;
    writeFileSync(
      path.join(dir, ".verdict", "app.vrd"),
      `import "./models.vrd"
import "./policies.vrd"

@rate_limit(max: 60, per: "1m")
endpoint GET ${invoiceEp}(actor: AuthUser, id: Id) -> { id: Id, amount: Int }
  effects { db.read(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  guard actor.role == "admin" || inv.ownerId == actor.id else deny(403)
  return { id: inv.id, amount: inv.amount }
}

@rate_limit(max: 30, per: "1m")
endpoint POST ${chargeEp}(actor: AuthUser, amount: Int) -> { charged: Bool }
  effects { }
  requires { actor.isActive && amount > 0 }
{
  return { charged: true }
}
`,
      "utf8",
    );

    await syncAuditManifest({ target: dir, markDeclared: true, solver: "builtin" });
    const afterDeclared = parseAuditManifest(readFileSync(init.manifestPath, "utf8"));
    expect(afterDeclared.endpoints.find((e) => e.verdictEndpoint === invoiceEp)?.verificationSource).toBe("declared");

    const declaredReport = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(declaredReport.coverage.declaredOnly).toBe(2);
    expect(formatAuditReportMarkdown(declaredReport)).toContain("declared-only");

    await syncAuditManifest({
      target: dir,
      endpoint: invoiceEp,
      markVerified: true,
      solver: "builtin",
    });
    const afterManual = parseAuditManifest(readFileSync(init.manifestPath, "utf8"));
    expect(afterManual.endpoints.find((e) => e.verdictEndpoint === invoiceEp)?.verificationSource).toBe("manual");
  }, 30_000);
});
