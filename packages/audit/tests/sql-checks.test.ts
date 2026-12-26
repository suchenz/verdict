import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  discoverExposedPostgrestRpcs,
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
    expect(dynamicFindings).toHaveLength(2);
    expect(dynamicFindings.every((f) => f.code === "VRD-A208" && f.risk === "high")).toBe(true);
    expect(dynamicFindings.map((f) => f.message).some((m) => m.includes("'notes'"))).toBe(true);
    expect(dynamicFindings.map((f) => f.message).some((m) => m.includes("'tasks'"))).toBe(true);
    expect(dynamicFindings.every((f) => f.message.includes("[TO authenticated]"))).toBe(true);

    const dropOneStatic = importSqlDdl(
      `DROP POLICY "Authenticated can manage notes" ON public.notes;\n`,
      "drop_notes.sql",
    );
    const afterPartialDrop = findOpenRlsPolicyFindings(
      mergeAuditIRs([irDynamic, dropOneStatic]).rlsHints,
    );
    expect(afterPartialDrop).toHaveLength(1);
    expect(afterPartialDrop[0]?.message).toContain("'tasks'");

    const sqlTrulyDynamic = `
      DO $$
      BEGIN
        EXECUTE format('CREATE POLICY "Authenticated can manage %1$s" ON public.%1$I FOR ALL TO authenticated USING (true);', dyn_tbl);
      END $$;
    `;
    const irTrulyDynamic = importSqlDdl(sqlTrulyDynamic, "truly_dynamic.sql");
    const trulyDynamicFindings = findOpenRlsPolicyFindings(irTrulyDynamic.rlsHints);
    expect(trulyDynamicFindings).toHaveLength(1);
    expect(trulyDynamicFindings[0]?.code).toBe("VRD-A208");
    expect(trulyDynamicFindings[0]?.message).toContain("'public.%1$I'");
    expect(trulyDynamicFindings[0]?.message).toContain("[TO authenticated]");
    expect(trulyDynamicFindings[0]?.message).not.toContain("'public'");
    expect(trulyDynamicFindings[0]?.message).not.toContain("[TO PUBLIC]");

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

  it("normalizes PostgreSQL type aliases (TIMESTAMPTZ, float8, timestamp without time zone, numeric, text[]) across REVOKE and DROP FUNCTION", () => {
    const m1 = importSqlDdl(
      `CREATE FUNCTION public.sync_slot(p_at timestamp with time zone, p_amt decimal(10,2), p_tags text[])
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
CREATE FUNCTION public.old_calc(p_x double precision, p_ts timestamp without time zone)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
      "migrations/001_alias.sql",
    );
    const m2 = importSqlDdl(
      `REVOKE EXECUTE ON FUNCTION public.sync_slot(TIMESTAMPTZ, NUMERIC, TEXT ARRAY) FROM PUBLIC;
DROP FUNCTION public.old_calc(float8, timestamp);
`,
      "migrations/002_revoke_drop.sql",
    );
    const findings = findSqlSecurityFindings(mergeAuditIRs([m1, m2]));
    expect(findings).toEqual([]);
  });

  it("expands static DO $$ FOREACH ... EXECUTE format(...) REVOKE blocks while leaving dynamic or unlisted functions flagged", () => {
    const sql = `
      CREATE FUNCTION public.fn_a(p_id uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
      CREATE FUNCTION public.fn_b()
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
      CREATE FUNCTION public.fn_unlisted()
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
      CREATE FUNCTION public.fn_dyn()
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;

      DO $$
      DECLARE
        fn_sigs text[] := ARRAY['public.fn_a(uuid)', 'public.fn_b()'];
        fn_sig text;
      BEGIN
        FOREACH fn_sig IN ARRAY fn_sigs LOOP
          EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', fn_sig);
        END LOOP;
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', get_dynamic_fn_name());
      END $$;
    `;
    const ir = importSqlDdl(sql, "migrations/001_do_revoke.sql");
    const findings = findSqlSecurityFindings(ir);
    const flaggedNames = findings.map((f) => f.message);
    expect(flaggedNames.some((m) => m.includes("fn_a"))).toBe(false);
    expect(flaggedNames.some((m) => m.includes("fn_b"))).toBe(false);
    expect(flaggedNames.some((m) => m.includes("fn_unlisted"))).toBe(true);
    expect(flaggedNames.some((m) => m.includes("fn_dyn"))).toBe(true);

    const inlineForeachSql = `
      CREATE FUNCTION public.inline_revoked(p_id uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
      DO $$
      DECLARE
        sig text;
      BEGIN
        FOREACH sig IN ARRAY ARRAY['public.inline_revoked(uuid)']::text[] LOOP
          EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', sig);
        END LOOP;
      END $$;
    `;
    expect(findSqlSecurityFindings(importSqlDdl(inlineForeachSql, "migrations/002_inline.sql"))).toEqual([]);
  });

  it("suppresses VRD-A208 only when table-level privileges are revoked from all effective non-privileged roles and not re-granted", () => {
    const dir = makeTempDir();
    mkdirSync(path.join(dir, "migrations"), { recursive: true });
    writeFileSync(
      path.join(dir, "migrations", "001_init.sql"),
      `CREATE TABLE public.internal_notes (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  body text NOT NULL
);
CREATE TABLE public.partial_revoke (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL
);
CREATE TABLE public.regranted_notes (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL
);
CREATE POLICY "notes_open" ON public.internal_notes FOR SELECT USING (true);
CREATE POLICY "partial_open" ON public.partial_revoke FOR SELECT USING (true);
CREATE POLICY "regranted_open" ON public.regranted_notes FOR SELECT USING (true);
`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "migrations", "002_revoke.sql"),
      `REVOKE ALL ON TABLE public.internal_notes FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.partial_revoke FROM PUBLIC;
REVOKE ALL ON TABLE public.regranted_notes FROM PUBLIC, anon, authenticated;
`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "migrations", "003_regrant.sql"),
      `GRANT SELECT ON TABLE public.regranted_notes TO authenticated;
`,
      "utf8",
    );

    const a208 = scanAuthFlowInDir(dir).filter((f) => f.code === "VRD-A208");
    const msgs = a208.map((f) => f.message);
    expect(msgs.some((m) => m.includes("internal_notes"))).toBe(false);
    expect(msgs.some((m) => m.includes("partial_revoke"))).toBe(true);
    expect(msgs.some((m) => m.includes("regranted_notes"))).toBe(true);
  });

  it("discovers exposed public non-trigger PostgREST RPCs and excludes triggers, dropped, non-public, and fully revoked functions", () => {
    const ir = mergeAuditIRs([
      importSqlDdl(
        `CREATE FUNCTION public.open_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END; $$;
CREATE FUNCTION public.auth_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END; $$;
CREATE FUNCTION public.private_rpc()
RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END; $$;
CREATE FUNCTION public.row_trig()
RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
CREATE FUNCTION internal.hidden_rpc()
RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END; $$;
CREATE FUNCTION public.dropped_rpc()
RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END; $$;
`,
        "migrations/001.sql",
      ),
      importSqlDdl(
        `REVOKE EXECUTE ON FUNCTION public.auth_rpc(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_rpc(uuid) TO authenticated;
REVOKE EXECUTE ON FUNCTION public.private_rpc() FROM PUBLIC, anon, authenticated;
DROP FUNCTION public.dropped_rpc();
`,
        "migrations/002.sql",
      ),
    ]);
    const rpcs = discoverExposedPostgrestRpcs(ir);
    expect(rpcs.map((r) => r.route).sort()).toEqual(["/rpc/auth_rpc", "/rpc/open_rpc"]);
    expect(rpcs.every((r) => r.method === "POST")).toBe(true);
  });

  it("assigns risk and subcode tiers to VRD-A208 (INSERT-only low vs FOR ALL/SELECT high) and VRD-A209", () => {
    const ir = importSqlDdl(
      `CREATE TABLE public.error_logs (id uuid PRIMARY KEY, body text NOT NULL);
CREATE TABLE public.tenant_items (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, secret_token text NOT NULL);
CREATE POLICY "anon_insert_logs" ON public.error_logs FOR INSERT TO anon WITH CHECK (true);
CREATE POLICY "open_tenant_all" ON public.tenant_items FOR ALL TO authenticated USING (true);
GRANT SELECT ON TABLE public.tenant_items TO authenticated;
CREATE FUNCTION public.my_trig() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN NEW; END; $$;
CREATE FUNCTION public.my_rpc() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
      "migrations/001_risks.sql",
    );
    const a208 = findOpenRlsPolicyFindings(ir.rlsHints, ir.models);
    expect(a208.find((f) => f.message.includes("anon_insert_logs"))).toMatchObject({
      code: "VRD-A208",
      risk: "low",
      subcode: "open_rls_insert_only",
    });
    expect(a208.find((f) => f.message.includes("open_tenant_all"))).toMatchObject({
      code: "VRD-A208",
      risk: "high",
      subcode: "open_rls_read_or_mutate",
    });

    const a209 = findSqlSecurityFindings(ir);
    expect(a209.find((f) => f.subcode === "secret_column_grant")?.risk).toBe("high");
    expect(a209.find((f) => f.subcode === "definer_rpc_public")?.risk).toBe("high");
    expect(a209.find((f) => f.subcode === "definer_trigger_public")?.risk).toBe("low");
    expect(a209.find((f) => f.subcode === "definer_search_path")?.risk).toBe("medium");
  });

  it("reconciles cross-file out-of-order ALTER FUNCTION / REVOKE without leaking onto later CREATE OR REPLACE or DROP+CREATE", () => {
    const sameDayFixed = mergeAuditIRs([
      importSqlDdl(
        `ALTER FUNCTION public.same_day_rpc(uuid) SET search_path = pg_catalog, public;
REVOKE EXECUTE ON FUNCTION public.same_day_rpc(uuid) FROM PUBLIC;
`,
        "migrations/20250301_add_search_path.sql",
      ),
      importSqlDdl(
        `CREATE FUNCTION public.same_day_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
        "migrations/20250301_create_rpc.sql",
      ),
    ]);
    expect(findSqlSecurityFindings(sameDayFixed)).toEqual([]);

    const consumedNoLeak = mergeAuditIRs([
      importSqlDdl(
        `ALTER FUNCTION public.replaced_rpc(uuid) SET search_path = pg_catalog, public;
REVOKE EXECUTE ON FUNCTION public.replaced_rpc(uuid) FROM PUBLIC;
`,
        "migrations/20250301_add_search_path.sql",
      ),
      importSqlDdl(
        `CREATE FUNCTION public.replaced_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
`,
        "migrations/20250301_create_rpc.sql",
      ),
      importSqlDdl(
        `CREATE OR REPLACE FUNCTION public.replaced_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 2; END; $$;
`,
        "migrations/20250302_replace.sql",
      ),
    ]);
    const replaceFindings = findSqlSecurityFindings(consumedNoLeak);
    expect(replaceFindings).toHaveLength(1);
    expect(replaceFindings[0]?.subcode).toBe("definer_search_path");

    const dropRecreate = mergeAuditIRs([
      importSqlDdl(
        `CREATE FUNCTION public.recreated_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN PERFORM 1; END; $$;
REVOKE EXECUTE ON FUNCTION public.recreated_rpc(uuid) FROM PUBLIC;
`,
        "migrations/20250301_init.sql",
      ),
      importSqlDdl(
        `DROP FUNCTION public.recreated_rpc(uuid);`,
        "migrations/20250302_drop.sql",
      ),
      importSqlDdl(
        `CREATE FUNCTION public.recreated_rpc(p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 2; END; $$;
`,
        "migrations/20250303_recreate.sql",
      ),
    ]);
    const recreateFindings = findSqlSecurityFindings(dropRecreate);
    expect(recreateFindings.some((f) => f.subcode === "definer_rpc_public")).toBe(true);
    expect(recreateFindings.some((f) => f.subcode === "definer_search_path")).toBe(true);
  });
});
