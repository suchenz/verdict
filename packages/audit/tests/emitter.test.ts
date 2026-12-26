import { compileWithResolver, type ModuleResolver } from "@verdict-lang/compiler";
import { describe, expect, it } from "vitest";
import {
  emitVerdictSpec,
  importOpenApiSpec,
  importPrismaSchema,
  importSqlDdl,
  mergeAuditIRs,
} from "../src/index.js";

function memoryResolver(files: Record<string, string>): ModuleResolver {
  return {
    resolve(_fromFile: string, specifier: string): string {
      return specifier.replace(/^\.\//, "");
    },
    read(resolvedFile: string): string {
      const content = files[resolvedFile];
      if (content === undefined) {
        throw new Error(`Missing virtual file: ${resolvedFile}`);
      }
      return content;
    },
  };
}

async function compileEmitted(files: {
  modelsVrd: string;
  policiesVrd: string;
  appVrd: string;
}) {
  const resolver = memoryResolver({
    "models.vrd": files.modelsVrd,
    "policies.vrd": files.policiesVrd,
    "app.vrd": files.appVrd,
  });
  return compileWithResolver("app.vrd", resolver, { solver: "builtin" });
}

describe("emitVerdictSpec", () => {
  it("emits valid multi-file .vrd specs from SQL with relational Membership policy", async () => {
    const sql = `
      CREATE TYPE project_status AS ENUM ('active', 'archived');
      CREATE TABLE orgs (
        id uuid PRIMARY KEY,
        name text NOT NULL
      );
      CREATE TABLE memberships (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL,
        org_id uuid NOT NULL REFERENCES orgs(id),
        active boolean NOT NULL
      );
      CREATE TABLE projects (
        id uuid PRIMARY KEY,
        org_id uuid NOT NULL REFERENCES orgs(id),
        budget integer NOT NULL CHECK (budget >= 0),
        contact_email text NOT NULL,
        status project_status NOT NULL
      );
      CREATE POLICY "member_read" ON projects FOR SELECT USING (true);
    `;

    const ir = importSqlDdl(sql, "schema.sql");
    const emitted = emitVerdictSpec(ir);

    expect(emitted.policiesVrd).toContain("pred isOrgMember(");
    expect(emitted.policiesVrd).toContain("policy Project.read(actor, row, membership: Membership)");
    expect(emitted.policiesVrd).toContain("// RLS hint (read, \"member_read\")");
    expect(emitted.policiesVrd).not.toMatch(/\{\s*true\s*\}/);
    expect(emitted.modelsVrd).toContain("@pii contactEmail: String");
    expect(emitted.modelsVrd).toContain("budget: Int invariant { budget >= 0 }");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("emits fail-closed admin-only policy when no owner/tenant/org column exists", async () => {
    const sql = `
      CREATE TABLE audit_logs (
        id uuid PRIMARY KEY,
        payload text NOT NULL
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.policiesVrd).toContain('actor.isActive && actor.role == "admin"');
    expect(emitted.policiesVrd).toContain("TODO(verdict-audit)");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("emits valid .vrd specs from merged Prisma and OpenAPI inputs", async () => {
    const prisma = `
      model TenantDoc {
        id       String @id @default(uuid())
        tenantId String
        title    String
        apiKey   String
      }
    `;
    const openapi = JSON.stringify({
      openapi: "3.0.3",
      paths: {
        "/docs/{docId}": {
          get: {
            operationId: "getDoc",
            parameters: [{ name: "docId", in: "path", schema: { type: "string", format: "uuid" } }],
          },
        },
      },
    });

    const merged = mergeAuditIRs([importPrismaSchema(prisma), importOpenApiSpec(openapi)]);
    const emitted = emitVerdictSpec(merged);
    expect(emitted.modelsVrd).toContain("@secret apiKey: String");
    expect(emitted.policiesVrd).toContain("row.tenantId == actor.tenantId");
    expect(emitted.appVrd).toContain("endpoint GET getDoc");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("neutralizes comment breakout newlines and escapes import paths", () => {
    const emitted = emitVerdictSpec(
      {
        models: [
          {
            name: "Doc",
            tableName: "docs",
            fields: [{ name: "id", originalName: "id", type: "Id", taints: [], unique: true }],
          },
        ],
        endpoints: [
          {
            name: "getDoc\nendpoint POST evil",
            method: "GET",
            route: "/docs\nendpoint DELETE wipe",
            sourceFile: "src/app.ts\n@human_only",
            sourceLine: 1,
          },
        ],
        rlsHints: [
          {
            tableName: "docs",
            policyName: "p1\npolicy Doc.read(a, r) { true }",
            action: "read",
            rawExpr: "USING (true)\npolicy Doc.write(a, r) { true }",
          },
        ],
        warnings: [],
      },
      {
        modelsFileName: './models.vrd"\npolicy Fake.read(a, r) { true }\n//',
        policiesFileName: './policies.vrd"\nendpoint GET x() {}\n//',
      },
    );

    expect(emitted.policiesVrd).not.toMatch(/\npolicy Doc\.read\(a, r\) \{ true \}/);
    expect(emitted.policiesVrd).not.toMatch(/\npolicy Doc\.write\(a, r\) \{ true \}/);
    expect(emitted.policiesVrd).not.toMatch(/\npolicy Fake\.read/);
    expect(emitted.policiesVrd).toContain("import ");
    expect(emitted.appVrd).not.toMatch(/\nendpoint POST evil/);
    expect(emitted.appVrd).not.toMatch(/\nendpoint DELETE wipe/);
    expect(emitted.appVrd).not.toMatch(/\nendpoint GET x/);
    expect(emitted.appVrd).not.toMatch(/\n@human_only/);
  });

  it("keeps non-lifecycle CHECK IN enums as String and defaults sensitive models to admin-only", async () => {
    const sql = `
      CREATE TABLE api_keys (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        key_hash text NOT NULL,
        role text NOT NULL CHECK (role IN ('admin', 'manager', 'viewer')),
        type text NOT NULL CHECK (type IN ('stripe', 'webhook')),
        status text NOT NULL CHECK (status IN ('active', 'revoked'))
      );
      CREATE TABLE subscriptions (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        plan text NOT NULL CHECK (plan IN ('free', 'pro'))
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.modelsVrd).toContain("@secret keyHash: String");
    expect(emitted.modelsVrd).toContain("role: String");
    expect(emitted.modelsVrd).toContain("type: String");
    expect(emitted.modelsVrd).toContain("plan: String");
    expect(emitted.modelsVrd).toContain("status: State<Active | Revoked>");
    expect(emitted.modelsVrd).not.toContain("state ApiKey.role");
    expect(emitted.modelsVrd).not.toContain("state ApiKey.type");
    expect(emitted.modelsVrd).not.toContain("state Subscription.plan");
    expect(emitted.modelsVrd).toContain("state ApiKey.status");
    expect(emitted.policiesVrd).toContain("Sensitive model ApiKey defaults fail-closed to admin only");
    expect(emitted.policiesVrd).toContain("Sensitive model Subscription defaults fail-closed to admin only");
    expect(emitted.policiesVrd).not.toContain("row.tenantId == actor.tenantId");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("handles compound non-lifecycle enums, compound sensitive models, and admin-only OrgMember mutations", async () => {
    const sql = `
      CREATE TABLE org_members (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        user_id uuid NOT NULL,
        role text NOT NULL CHECK (role IN ('owner', 'admin', 'editor')),
        report_type text NOT NULL CHECK (report_type IN ('weekly', 'monthly')),
        ui_language text NOT NULL CHECK (ui_language IN ('en', 'de')),
        plan_tier text NOT NULL CHECK (plan_tier IN ('free', 'pro')),
        timeframe text NOT NULL CHECK (timeframe IN ('day', 'week')),
        sentiment text NOT NULL CHECK (sentiment IN ('positive', 'negative'))
      );
      CREATE TABLE org_subscriptions (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL
      );
      CREATE TABLE mcp_access_tokens (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL
      );
      CREATE TABLE access_audit_logs (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL
      );
      CREATE TABLE stripe_webhook_logs (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    for (const field of [
      "reportType: String",
      "uiLanguage: String",
      "planTier: String",
      "timeframe: String",
      "sentiment: String",
    ]) {
      expect(emitted.modelsVrd).toContain(field);
    }
    expect(emitted.modelsVrd).not.toContain("state OrgMember.");
    for (const sensitive of [
      "OrgSubscription",
      "McpAccessToken",
      "AccessAuditLog",
      "StripeWebhookLog",
    ]) {
      expect(emitted.policiesVrd).toContain(
        `Sensitive model ${sensitive} defaults fail-closed to admin only`,
      );
    }
    expect(emitted.policiesVrd).toMatch(
      /policy OrgMember\.write\(actor, row\) \{\s*actor\.isActive && actor\.role == "admin"\s*\}/,
    );
    expect(emitted.policiesVrd).toMatch(
      /policy OrgMember\.delete\(actor, row\) \{\s*actor\.isActive && actor\.role == "admin"\s*\}/,
    );

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("includes inferred tables and effects in commented endpoint stubs", () => {
    const emitted = emitVerdictSpec({
      models: [],
      rlsHints: [],
      warnings: [],
      endpoints: [
        {
          name: "createBooking",
          method: "POST",
          route: "/api/bookings",
          sourceFile: "src/routes/api/bookings/+server.ts",
          sourceLine: 1,
          inferredTables: ["Booking"],
          inferredEffects: ["db.read(Booking)", "db.write(Booking)"],
        },
      ],
    });
    expect(emitted.appVrd).toContain("// Tables referenced: Booking");
    expect(emitted.appVrd).toContain("//   effects { db.read(Booking), db.write(Booking) }");
  });

  it("prints TO roles in RLS hints and warns on USING (true) without TO service_role", () => {
    const sql = `
      CREATE TABLE secrets_tbl (id uuid PRIMARY KEY);
      CREATE TABLE leaky_tbl (id uuid PRIMARY KEY);
      CREATE POLICY "srv_only" ON secrets_tbl FOR ALL TO service_role USING (true);
      CREATE POLICY "open_all" ON leaky_tbl FOR ALL USING (true);
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.policiesVrd).toContain('[TO service_role]: USING (true)');
    expect(emitted.policiesVrd).not.toContain('WARNING(verdict-audit): RLS policy "srv_only"');
    expect(emitted.policiesVrd).toContain('[TO PUBLIC]: USING (true)');
    expect(emitted.policiesVrd).toContain(
      'WARNING(verdict-audit): RLS policy "open_all" uses USING (true) without TO service_role',
    );
  });

  it("branches lifecycle state transitions to failure variants without exiting terminal normal states", async () => {
    const sql = `
      CREATE TYPE log_status AS ENUM ('running', 'completed', 'error');
      CREATE TYPE msg_status AS ENUM ('pending', 'sent', 'delivered', 'failed', 'cancelled');
      CREATE TABLE process_logs (
        id uuid PRIMARY KEY,
        status log_status NOT NULL
      );
      CREATE TABLE outbox_msgs (
        id uuid PRIMARY KEY,
        status msg_status NOT NULL
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.modelsVrd).toContain("Running -> Completed | Error");
    expect(emitted.modelsVrd).not.toContain("Completed -> Error");
    expect(emitted.modelsVrd).toContain("Pending -> Sent | Failed | Cancelled");
    expect(emitted.modelsVrd).toContain("Sent -> Delivered | Failed | Cancelled");
    expect(emitted.modelsVrd).not.toContain("Delivered -> Failed");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("keeps create/write/delete fail-closed admin-only when RLS restricts mutations to service_role or admin", async () => {
    const sql = `
      CREATE TABLE usage_credits (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL,
        balance integer NOT NULL CHECK (balance >= 0)
      );
      CREATE POLICY "Users read own credits" ON usage_credits FOR SELECT USING (auth.uid() = user_id);
      CREATE POLICY "Service writes credits" ON usage_credits FOR INSERT TO service_role WITH CHECK (true);
      CREATE POLICY "Service updates credits" ON usage_credits FOR UPDATE TO service_role USING (true) WITH CHECK (true);
      CREATE POLICY "Admin deletes credits" ON usage_credits FOR DELETE USING (is_admin(auth.uid()));
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.policiesVrd).toMatch(
      /policy UsageCredit\.read\(actor, row\) \{\s*actor\.isActive && \(actor\.role == "admin" \|\| row\.userId == actor\.id\)\s*\}/,
    );
    expect(emitted.policiesVrd).toMatch(
      /policy UsageCredit\.create\(actor, row\) \{\s*actor\.isActive && actor\.role == "admin"\s*\}/,
    );
    expect(emitted.policiesVrd).toMatch(
      /policy UsageCredit\.write\(actor, row\) \{\s*actor\.isActive && actor\.role == "admin"\s*\}/,
    );
    expect(emitted.policiesVrd).toMatch(
      /policy UsageCredit\.delete\(actor, row\) \{\s*actor\.isActive && actor\.role == "admin"\s*\}/,
    );

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("tags code_hash as @secret, maps stripe_*_id to String, keeps bucket/direction as String, and locks billing models", async () => {
    const sql = `
      CREATE TABLE mcp_oauth_codes (
        id uuid PRIMARY KEY,
        code_hash text UNIQUE NOT NULL
      );
      CREATE TABLE client_subscriptions (
        id uuid PRIMARY KEY,
        org_id uuid NOT NULL,
        stripe_subscription_id text,
        bucket text CHECK (bucket IN ('standard', 'archive')),
        direction text CHECK (direction IN ('inbound', 'outbound'))
      );
      CREATE TABLE org_billing_accounts (
        id uuid PRIMARY KEY,
        org_id uuid NOT NULL,
        stripe_customer_id text
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.modelsVrd).toContain("@secret @unique codeHash: String");
    expect(emitted.modelsVrd).toContain("stripeSubscriptionId: String");
    expect(emitted.modelsVrd).toContain("stripeCustomerId: String");
    expect(emitted.modelsVrd).toContain("bucket: String");
    expect(emitted.modelsVrd).toContain("direction: String");
    expect(emitted.policiesVrd).toContain("Sensitive model ClientSubscription defaults fail-closed to admin only");
    expect(emitted.policiesVrd).toContain("Sensitive model OrgBillingAccount defaults fail-closed to admin only");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("keeps snapshot and cancelledBy enums as String instead of generating fake state machines", async () => {
    const sql = `
      CREATE TYPE item_category AS ENUM ('hardware', 'software', 'service');
      CREATE TYPE cancelled_by AS ENUM ('customer', 'support');
      CREATE TYPE account_status AS ENUM ('standard', 'enterprise', 'suspended');
      CREATE TABLE order_items (
        id uuid PRIMARY KEY,
        item_category_snapshot item_category NOT NULL,
        cancelled_by cancelled_by,
        account_status_snapshot account_status
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.modelsVrd).toContain("itemCategorySnapshot: String");
    expect(emitted.modelsVrd).toContain("cancelledBy: String");
    expect(emitted.modelsVrd).toContain("accountStatusSnapshot: String");
    expect(emitted.modelsVrd).not.toContain("state OrderItem.");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("emits commented extern fn stubs that compile cleanly both commented and uncommented", async () => {
    const emitted = emitVerdictSpec({
      models: [
        {
          name: "stripeGetInvoice",
          tableName: "stripe_get_invoices",
          fields: [{ name: "id", originalName: "id", type: "Id", taints: [], unique: true }],
        },
      ],
      rlsHints: [],
      warnings: [],
      endpoints: [
        {
          name: "postRefunds",
          method: "POST",
          route: "/refunds",
          sourceFile: "src/routes/refunds.ts",
          sourceLine: 1,
          inferredEffects: [
            "extern.stripeCreateRefund",
            "extern.resendSendEmail",
            "extern.openaiGenerate",
          ],
          inferredExterns: [
            {
              name: "stripeCreateRefund",
              sdk: "stripe",
              operation: "refunds.create",
              params: [
                { name: "chargeId", type: "String" },
                { name: "amountCents", type: "Int" },
              ],
              returnType: "{ id: String }",
              requires: "amountCents > 0",
            },
            {
              name: "resendSendEmail",
              sdk: "resend",
              operation: "emails.send",
              piiSink: true,
              params: [
                { name: "to", type: "String", allowPii: true },
                { name: "subject", type: "String" },
              ],
              returnType: "{ id: String }",
            },
            {
              name: "openaiGenerate",
              sdk: "openai",
              operation: "responses.create",
              readonly: true,
              params: [{ name: "prompt", type: "String", allowUntrusted: true }],
              returnType: "{ text: String }",
            },
            {
              name: "stripeGetInvoice",
              sdk: "stripe",
              operation: "invoices.retrieve",
              readonly: true,
              params: [{ name: "invoiceId", type: "String" }],
              returnType: "{ id: String }",
            },
          ],
        },
      ],
    });

    expect(emitted.appVrd).toContain("// Heuristic external SDK call suggestions (commented out by default; review, remove any non-SDK matches, and uncomment alongside endpoints):");
    expect(emitted.appVrd).toContain("// @readonly\n// extern fn openaiGenerate(@allow_untrusted prompt: String) -> { text: String }");
    expect(emitted.appVrd).toContain("// @pii_sink\n// extern fn resendSendEmail(@allow_pii to: String, subject: String) -> { id: String }");
    expect(emitted.appVrd).toContain("// extern fn stripeCreateRefund(chargeId: String, amountCents: Int) -> { id: String }\n//   requires { amountCents > 0 }");
    expect(emitted.appVrd).toContain("//   effects { extern.stripeCreateRefund, extern.resendSendEmail, extern.openaiGenerate }");
    expect(emitted.appVrd).toContain("WARNING(verdict-audit): Skipped inferred extern 'stripeGetInvoice'");
    expect(emitted.warnings.some((w) => w.includes("stripeGetInvoice"))).toBe(true);

    const commentedResult = await compileEmitted(emitted);
    expect(commentedResult.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const uncommentedAppVrd = emitted.appVrd
      .split("\n")
      .map((line) => {
        if (
          /^\/\/ (?:@readonly|@pii_sink|extern fn |  requires \{ |@rate_limit\(|endpoint |  effects \{|  requires \{|\{|  return |\}$)/.test(
            line,
          )
        ) {
          return line.slice(3);
        }
        return line;
      })
      .join("\n");

    const uncommentedResult = await compileEmitted({
      ...emitted,
      appVrd: uncommentedAppVrd,
    });
    expect(uncommentedResult.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("skips extern stubs colliding with endpoint names, builtins, prototype keys, invalid params, or piiSink without allowPii and strips dangling effects", async () => {
    const emitted = emitVerdictSpec({
      models: [],
      rlsHints: [],
      warnings: [],
      endpoints: [
        {
          name: "stripeCreatePaymentIntent",
          method: "POST",
          route: "/payments",
          sourceFile: "src/routes/payments.ts",
          sourceLine: 1,
          inferredEffects: [
            "extern.stripeCreatePaymentIntent",
            "extern.clock",
            "extern.approval",
            "extern.__proto__",
            "extern.badParam",
            "extern.dupParam",
            "extern.badPiiSink",
            "extern.validCall",
          ],
          inferredExterns: [
            {
              name: "stripeCreatePaymentIntent",
              sdk: "stripe",
              operation: "paymentIntents.create",
              params: [{ name: "amountCents", type: "Int" }],
            },
            {
              name: "clock",
              sdk: "custom",
              operation: "now",
              params: [],
            },
            {
              name: "approval",
              sdk: "custom",
              operation: "request",
              params: [],
            },
            {
              name: "__proto__",
              sdk: "custom",
              operation: "pollute",
              params: [],
            },
            {
              name: "badParam",
              sdk: "custom",
              operation: "bad",
              params: [{ name: "return", type: "String" }],
            },
            {
              name: "dupParam",
              sdk: "custom",
              operation: "dup",
              params: [
                { name: "x", type: "String" },
                { name: "x", type: "Int" },
              ],
            },
            {
              name: "badPiiSink",
              sdk: "custom",
              operation: "send",
              piiSink: true,
              params: [{ name: "to", type: "String" }],
            },
            {
              name: "validCall",
              sdk: "custom",
              operation: "ok",
              params: [{ name: "value", type: "String" }],
              returnType: "{ ok: Bool }",
            },
          ],
        },
      ],
    });

    for (const skipped of [
      "stripeCreatePaymentIntent",
      "clock",
      "approval",
      "__proto__",
      "badParam",
      "dupParam",
      "badPiiSink",
    ]) {
      expect(emitted.appVrd).toContain(`WARNING(verdict-audit): Skipped inferred extern '${skipped}'`);
      expect(emitted.appVrd).not.toContain(`// extern fn ${skipped}(`);
      expect(emitted.appVrd).not.toContain(`extern.${skipped}`);
    }
    expect(emitted.appVrd).toContain("// extern fn validCall(value: String) -> { ok: Bool }");
    expect(emitted.appVrd).toContain("//   effects { extern.validCall }");

    const uncommentedAppVrd = emitted.appVrd
      .split("\n")
      .map((line) => {
        if (
          /^\/\/ (?:@readonly|@pii_sink|extern fn |  requires \{ |@rate_limit\(|endpoint |  effects \{|  requires \{|\{|  return |\}$)/.test(
            line,
          )
        ) {
          return line.slice(3);
        }
        return line;
      })
      .join("\n");

    const uncommentedResult = await compileEmitted({
      ...emitted,
      appVrd: uncommentedAppVrd,
    });
    expect(uncommentedResult.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("maps public_id/event_id text to String (uuid to Id) and keeps direction/action/result enums as String", async () => {
    const sql = `
      CREATE TABLE webhook_deliveries (
        id uuid PRIMARY KEY,
        public_id text,
        event_id text,
        direction text NOT NULL CHECK (direction IN ('inbound', 'outbound')),
        action text NOT NULL CHECK (action IN ('create', 'update', 'delete'))
      );
      CREATE TABLE deployment_checks (
        id uuid PRIMARY KEY,
        event_id uuid NOT NULL,
        result text NOT NULL CHECK (result IN ('pass', 'fail'))
      );
    `;
    const emitted = emitVerdictSpec(importSqlDdl(sql));
    expect(emitted.modelsVrd).toContain("publicId: String");
    expect(emitted.modelsVrd).toMatch(/model WebhookDelivery \{[\s\S]*?eventId: String/);
    expect(emitted.modelsVrd).toMatch(/model DeploymentCheck \{[\s\S]*?eventId: Id/);
    expect(emitted.modelsVrd).toContain("direction: String");
    expect(emitted.modelsVrd).toContain("action: String");
    expect(emitted.modelsVrd).toContain("result: String");
    expect(emitted.modelsVrd).not.toContain("state WebhookDelivery.");
    expect(emitted.modelsVrd).not.toContain("state DeploymentCheck.");

    const result = await compileEmitted(emitted);
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });
});
