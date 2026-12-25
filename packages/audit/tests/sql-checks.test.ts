import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  findOpenRlsPolicyFindings,
  findSqlSecurityFindings,
  importSqlDdl,
  mergeAuditIRs,
  scanAuthFlowInDir,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "verdict-sql-checks-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("sql security checks (VRD-A208 / VRD-A209)", () => {
  it("flags SELECT USING (true) on tenant, PII, and secret tables while skipping public and privileged-role policies", () => {
    const sql = `
      CREATE TABLE public.orders (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        total integer NOT NULL
      );
      CREATE TABLE public.customers (
        id uuid PRIMARY KEY,
        email text NOT NULL
      );
      CREATE TABLE public.api_configs (
        id uuid PRIMARY KEY,
        api_key text NOT NULL
      );
      CREATE TABLE public.public_announcements (
        id uuid PRIMARY KEY,
        body text NOT NULL
      );
      CREATE POLICY "Open orders read" ON public.orders FOR SELECT USING (true);
      CREATE POLICY "Open customers read" ON public.customers FOR SELECT TO authenticated USING (true);
      CREATE POLICY "Open configs read" ON public.api_configs FOR SELECT TO anon USING (true);
      CREATE POLICY "Public announcements read" ON public.public_announcements FOR SELECT USING (true);
      CREATE POLICY "Service orders read" ON public.orders FOR SELECT TO service_role USING (true);
      CREATE POLICY "Postgres orders read" ON public.orders FOR SELECT TO postgres USING (true);
    `;
    const ir = importSqlDdl(sql, "schema.sql");
    const findings = findOpenRlsPolicyFindings(ir.rlsHints, ir.models);
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.code === "VRD-A208")).toBe(true);
    const names = findings.map((f) => f.message);
    expect(names.some((m) => m.includes("Open orders read"))).toBe(true);
    expect(names.some((m) => m.includes("Open customers read"))).toBe(true);
    expect(names.some((m) => m.includes("Open configs read"))).toBe(true);
    expect(names.some((m) => m.includes("Public announcements read"))).toBe(false);
    expect(findings.every((f) => f.span.startLine > 1)).toBe(true);
  });

  it("drops SELECT USING (true) finding when a later migration runs DROP POLICY and honors SQL verdict-ignore", () => {
    const dir = makeTempDir();
    mkdirSync(path.join(dir, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dir, "migrations", "001_init.sql"),
      `CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount integer NOT NULL
);
CREATE POLICY "tmp_open_read" ON public.invoices FOR SELECT USING (true);
CREATE POLICY "kept_open_read" ON public.invoices FOR SELECT USING (true);
`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "migrations", "002_fix.sql"),
      `DROP POLICY "tmp_open_read" ON public.invoices;\n`,
      "utf8",
    );

    const findings = scanAuthFlowInDir(dir).filter((f) => f.code === "VRD-A208");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("kept_open_read");

    const dirIgnored = makeTempDir();
    mkdirSync(path.join(dirIgnored, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dirIgnored, "migrations", "001_init.sql"),
      `CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL
);
-- verdict-ignore VRD-A208: intentionally public fixture table
CREATE POLICY "kept_open_read" ON public.invoices FOR SELECT USING (true);
`,
      "utf8",
    );
    expect(scanAuthFlowInDir(dirIgnored).filter((f) => f.code === "VRD-A208")).toEqual([]);
  });

  it("parses dollar-quoted SECURITY DEFINER functions and flags missing REVOKE FROM PUBLIC and SET search_path", () => {
    const m1 = importSqlDdl(
      `CREATE OR REPLACE FUNCTION public.unsafe_admin_fn(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $body$
BEGIN
  PERFORM 1;
  -- GRANT SELECT ON fake_table TO public;
  UPDATE public.accounts SET active = false WHERE id = p_id;
END;
$body$;

CREATE FUNCTION public.safe_admin_fn(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM 1;
  PERFORM 2;
END;
$$;
`,
      "migrations/001_fns.sql",
    );
    const m2 = importSqlDdl(
      `REVOKE EXECUTE ON FUNCTION public.safe_admin_fn(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.safe_admin_fn(uuid) TO authenticated;
`,
      "migrations/002_grants.sql",
    );

    const merged = mergeAuditIRs([m1, m2]);
    expect(merged.sqlFunctions).toHaveLength(2);
    expect(merged.sqlPrivilegeOps?.some((o) => o.targetName === "fake_table")).toBe(false);

    const findings = findSqlSecurityFindings(merged);
    const unsafeFindings = findings.filter(
      (f) => f.code === "VRD-A209" && f.message.includes("unsafe_admin_fn"),
    );
    expect(unsafeFindings).toHaveLength(2);
    expect(unsafeFindings.some((f) => f.message.includes("REVOKE EXECUTE"))).toBe(true);
    expect(unsafeFindings.some((f) => f.message.includes("SET search_path"))).toBe(true);

    const safeFindings = findings.filter((f) => f.message.includes("'safe_admin_fn'"));
    expect(safeFindings).toEqual([]);
  });

  it("detects grant clobbering across migrations and @secret column exposure via GRANT", () => {
    const m1 = importSqlDdl(
      `CREATE TABLE public.integrations (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  api_key text NOT NULL
);
REVOKE SELECT (api_key) ON TABLE public.integrations FROM authenticated;
`,
      "migrations/001_integrations.sql",
    );
    const m2 = importSqlDdl(
      `GRANT SELECT ON TABLE public.integrations TO authenticated;
`,
      "migrations/002_grant_clobber.sql",
    );

    const merged = mergeAuditIRs([m1, m2]);
    const findings = findSqlSecurityFindings(merged);
    expect(
      findings.some(
        (f) =>
          f.code === "VRD-A209" &&
          f.message.includes("silently restores") &&
          f.message.includes("api_key"),
      ),
    ).toBe(true);
    expect(
      findings.some(
        (f) =>
          f.code === "VRD-A209" &&
          f.message.includes("exposes @secret column") &&
          f.message.includes("api_key"),
      ),
    ).toBe(true);

    const safeGrant = importSqlDdl(
      `CREATE TABLE public.integrations (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  api_key text NOT NULL
);
GRANT SELECT ON TABLE public.integrations TO authenticated;
REVOKE SELECT (api_key) ON TABLE public.integrations FROM authenticated;
`,
      "migrations/001_safe.sql",
    );
    expect(findSqlSecurityFindings(safeGrant)).toEqual([]);
  });

  it("detects security token tables missing expiration columns and honors -- verdict-ignore VRD-A209", () => {
    const ir = importSqlDdl(
      `CREATE TABLE public.session_tokens (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL
);
CREATE TABLE public.share_tokens (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL
);
CREATE TABLE public.invite_tokens (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL
);
`,
      "schema.sql",
    );
    const findings = findSqlSecurityFindings(ir);
    expect(findings.filter((f) => f.message.includes("session_tokens"))).toHaveLength(1);
    expect(findings.filter((f) => f.message.includes("share_tokens"))).toHaveLength(1);
    expect(findings.filter((f) => f.message.includes("invite_tokens"))).toEqual([]);

    const dir = makeTempDir();
    writeFileSync(
      path.join(dir, "grants.sql"),
      `-- verdict-ignore-file VRD-A209: managed by DBA bootstrap script
CREATE FUNCTION public.legacy_fn()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  PERFORM 1;
END;
$$;
`,
      "utf8",
    );
    expect(scanAuthFlowInDir(dir).filter((f) => f.code === "VRD-A209")).toEqual([]);
  });

  it("deduplicates CREATE OR REPLACE FUNCTION across migrations and tracks ALTER/DROP FUNCTION and later GRANT TO PUBLIC", () => {
    const dirReplace = makeTempDir();
    mkdirSync(path.join(dirReplace, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dirReplace, "migrations", "001_v1.sql"),
      `CREATE OR REPLACE FUNCTION public.my_definer()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dirReplace, "migrations", "002_v2.sql"),
      `CREATE OR REPLACE FUNCTION public.my_definer()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 2; END; $$;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dirReplace, "migrations", "003_v3.sql"),
      `CREATE OR REPLACE FUNCTION public.my_definer()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 3; END; $$;
`,
      "utf8",
    );
    const deduped = scanAuthFlowInDir(dirReplace).filter(
      (f) => f.code === "VRD-A209" && f.message.includes("my_definer"),
    );
    expect(deduped).toHaveLength(2);
    expect(deduped.every((f) => f.span.file === "migrations/003_v3.sql")).toBe(true);

    writeFileSync(
      path.join(dirReplace, "migrations", "003_v3.sql"),
      `CREATE OR REPLACE FUNCTION public.my_definer()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 3; END; $$;
`,
      "utf8",
    );
    const afterPin = scanAuthFlowInDir(dirReplace).filter(
      (f) => f.code === "VRD-A209" && f.message.includes("my_definer"),
    );
    expect(afterPin).toHaveLength(1);
    expect(afterPin[0]?.message).toContain("REVOKE EXECUTE");

    const dirAlterPin = makeTempDir();
    mkdirSync(path.join(dirAlterPin, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dirAlterPin, "migrations", "001_fn.sql"),
      `CREATE FUNCTION public.alter_pinned(p uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
REVOKE EXECUTE ON FUNCTION public.alter_pinned(uuid) FROM PUBLIC;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dirAlterPin, "migrations", "002_harden.sql"),
      `ALTER FUNCTION public.alter_pinned(uuid) SET search_path = pg_catalog, public;
`,
      "utf8",
    );
    expect(scanAuthFlowInDir(dirAlterPin).filter((f) => f.code === "VRD-A209")).toEqual([]);

    const dirAlterInvoker = makeTempDir();
    mkdirSync(path.join(dirAlterInvoker, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dirAlterInvoker, "migrations", "001_fn.sql"),
      `CREATE FUNCTION public.now_invoker(p uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dirAlterInvoker, "migrations", "002_invoker.sql"),
      `ALTER FUNCTION public.now_invoker(uuid) SECURITY INVOKER;
`,
      "utf8",
    );
    expect(scanAuthFlowInDir(dirAlterInvoker).filter((f) => f.code === "VRD-A209")).toEqual([]);

    const dirDrop = makeTempDir();
    mkdirSync(path.join(dirDrop, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dirDrop, "migrations", "001_fn.sql"),
      `CREATE FUNCTION public.dropped_fn()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dirDrop, "migrations", "002_drop.sql"),
      `DROP FUNCTION IF EXISTS public.dropped_fn();
`,
      "utf8",
    );
    expect(scanAuthFlowInDir(dirDrop).filter((f) => f.code === "VRD-A209")).toEqual([]);

    const dirRegrant = makeTempDir();
    mkdirSync(path.join(dirRegrant, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dirRegrant, "migrations", "001_fn.sql"),
      `CREATE FUNCTION public.regranted_fn()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
REVOKE EXECUTE ON FUNCTION public.regranted_fn() FROM PUBLIC;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dirRegrant, "migrations", "002_regrant.sql"),
      `GRANT EXECUTE ON FUNCTION public.regranted_fn() TO PUBLIC;
`,
      "utf8",
    );
    const regrantFindings = scanAuthFlowInDir(dirRegrant).filter((f) => f.code === "VRD-A209");
    expect(regrantFindings).toHaveLength(1);
    expect(regrantFindings[0]?.message).toContain("REVOKE EXECUTE");
  });

  it("reports FOR ALL USING (true) as unrestricted read and mutation access, parses dynamic format() ON public.%1$I, and exempts RETURNS TRIGGER from REVOKE EXECUTE", () => {
    const sqlForAll = `
      CREATE TABLE public.tenant_docs (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        title text NOT NULL
      );
      CREATE POLICY "Auth manage all" ON public.tenant_docs FOR ALL TO authenticated USING (true);
    `;
    const irForAll = importSqlDdl(sqlForAll, "rls.sql");
    const forAllFindings = findOpenRlsPolicyFindings(irForAll.rlsHints, irForAll.models);
    expect(forAllFindings).toHaveLength(1);
    expect(forAllFindings[0]?.code).toBe("VRD-A208");
    expect(forAllFindings[0]?.message).toContain("unrestricted read and mutation access");
    expect(forAllFindings[0]?.message).not.toContain("SELECT access");

    const sqlDynamic = `
      DO $$
      DECLARE
        t text;
      BEGIN
        FOREACH t IN ARRAY ARRAY['notes', 'tasks'] LOOP
          EXECUTE format('CREATE POLICY "Authenticated can manage %1$s" ON public.%1$I FOR ALL TO authenticated USING (true);', t);
        END LOOP;
      END $$;
    `;
    const irDynamic = importSqlDdl(sqlDynamic, "dynamic_rls.sql");
    const dynamicFindings = findOpenRlsPolicyFindings(irDynamic.rlsHints);
    expect(dynamicFindings).toHaveLength(1);
    expect(dynamicFindings[0]?.code).toBe("VRD-A208");
    expect(dynamicFindings[0]?.message).toContain("'public.%1$I'");
    expect(dynamicFindings[0]?.message).toContain("[TO authenticated]");
    expect(dynamicFindings[0]?.message).not.toContain("'public'");
    expect(dynamicFindings[0]?.message).not.toContain("[TO PUBLIC]");

    const sqlTrigger = `
      CREATE OR REPLACE FUNCTION public.audit_row_trigger()
      RETURNS TRIGGER
      LANGUAGE plpgsql
      SECURITY DEFINER
      AS $$
      BEGIN
        RETURN NEW;
      END;
      $$;
    `;
    const irTrigger = importSqlDdl(sqlTrigger, "triggers.sql");
    expect(irTrigger.sqlFunctions?.[0]?.returnsTrigger).toBe(true);
    const triggerFindings = findSqlSecurityFindings(irTrigger);
    expect(triggerFindings).toHaveLength(2);
    expect(triggerFindings.every((f) => f.code === "VRD-A209")).toBe(true);
    expect(triggerFindings.some((f) => f.message.includes("SET search_path"))).toBe(true);
    expect(
      triggerFindings.some((f) =>
        f.message.includes(
          "SECURITY DEFINER trigger function 'audit_row_trigger' is missing 'REVOKE EXECUTE ON FUNCTION audit_row_trigger FROM PUBLIC' (not callable via PostgREST RPC, but invocable in direct SQL via CREATE TEMP TABLE + CREATE TRIGGER unless revoked).",
        ),
      ),
    ).toBe(true);
  });

  it("resets ACL on DROP+CREATE, isolates overloaded functions, detects RESET search_path, and drops dynamic EXECUTE format policies", () => {
    const dropRecreate1 = importSqlDdl(
      `CREATE FUNCTION public.rebuilt_fn(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
REVOKE EXECUTE ON FUNCTION public.rebuilt_fn(uuid) FROM PUBLIC;
DROP FUNCTION public.rebuilt_fn(uuid);
`,
      "migrations/001.sql",
    );
    const dropRecreate2 = importSqlDdl(
      `CREATE FUNCTION public.rebuilt_fn(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 2; END; $$;
`,
      "migrations/002.sql",
    );
    const rebuiltFindings = findSqlSecurityFindings(mergeAuditIRs([dropRecreate1, dropRecreate2]));
    expect(rebuiltFindings).toHaveLength(1);
    expect(rebuiltFindings[0]?.code).toBe("VRD-A209");
    expect(rebuiltFindings[0]?.message).toContain("rebuilt_fn");
    expect(rebuiltFindings[0]?.message).toContain("REVOKE EXECUTE");

    const overloadIr = importSqlDdl(
      `CREATE FUNCTION public.do_work(a int)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
CREATE FUNCTION public.do_work(a text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 2; END; $$;
REVOKE EXECUTE ON FUNCTION public.do_work(integer) FROM PUBLIC;
`,
      "migrations/003_overloads.sql",
    );
    const overloadFindings = findSqlSecurityFindings(overloadIr);
    expect(overloadFindings).toHaveLength(1);
    expect(overloadFindings[0]?.message).toContain("do_work");
    expect(overloadFindings[0]?.message).toContain("REVOKE EXECUTE");

    const resetSp1 = importSqlDdl(
      `CREATE FUNCTION public.reset_sp()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
REVOKE EXECUTE ON FUNCTION public.reset_sp() FROM PUBLIC;
`,
      "migrations/004.sql",
    );
    const resetSp2 = importSqlDdl(
      `ALTER FUNCTION public.reset_sp() RESET search_path;
`,
      "migrations/005.sql",
    );
    const resetFindings = findSqlSecurityFindings(mergeAuditIRs([resetSp1, resetSp2]));
    expect(resetFindings).toHaveLength(1);
    expect(resetFindings[0]?.code).toBe("VRD-A209");
    expect(resetFindings[0]?.message).toContain("SET search_path");

    const dynCreate = importSqlDdl(
      `DO $$
BEGIN
  EXECUTE format('CREATE POLICY "Open %1$s" ON public.%1$I FOR ALL TO authenticated USING (true);', 'notes');
END $$;
`,
      "migrations/006_create.sql",
    );
    const dynDrop = importSqlDdl(
      `DO $$
BEGIN
  EXECUTE format('DROP POLICY "Open %1$s" ON public.%1$I;', 'notes');
END $$;
`,
      "migrations/007_drop.sql",
    );
    expect(dynDrop.droppedRlsPolicies).toEqual([
      { tableName: "public.%1$I", policyName: "Open %1$s" },
    ]);
    const mergedDyn = mergeAuditIRs([dynCreate, dynDrop]);
    expect(findOpenRlsPolicyFindings(mergedDyn.rlsHints)).toEqual([]);
  });
});
