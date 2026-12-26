import { describe, expect, it } from "vitest";
import {
  discoverRoutesInSource,
  emitVerdictSpec,
  importDrizzleSchema,
  importEmbeddedSqlDdl,
  importOpenApiSpec,
  importPrismaSchema,
  importSqlDdl,
  importSupabaseTypes,
  mergeAuditIRs,
  singularizeWord,
} from "../src/index.js";

describe("importers", () => {
  describe("importSqlDdl", () => {
    it("parses Postgres/Supabase tables, enums, FKs, CHECK invariants, indexes, and RLS policies", () => {
      const sql = `
        -- Schema for multi-tenant SaaS
        CREATE TYPE invoice_status AS ENUM ('draft', 'sent', 'paid');

        CREATE TABLE public.orgs (
          id uuid PRIMARY KEY,
          name text NOT NULL
        );

        CREATE TABLE public.memberships (
          id uuid PRIMARY KEY,
          user_id uuid NOT NULL,
          org_id uuid NOT NULL REFERENCES public.orgs(id),
          active boolean NOT NULL DEFAULT true
        );

        CREATE TABLE public.invoices (
          id uuid PRIMARY KEY,
          org_id uuid NOT NULL REFERENCES public.orgs(id),
          owner_email text UNIQUE NOT NULL,
          api_secret text NOT NULL,
          amount integer NOT NULL CHECK (amount >= 0),
          status invoice_status NOT NULL,
          "return" text,
          CHECK (amount <= 1000000)
        );

        CREATE INDEX idx_invoices_org ON public.invoices (org_id);

        CREATE POLICY "invoices_tenant_read" ON public.invoices
          FOR SELECT
          USING (org_id IN (SELECT org_id FROM memberships WHERE user_id = auth.uid()));
      `;

      const ir = importSqlDdl(sql, "db/schema.sql");
      expect(ir.models.map((m) => m.name)).toEqual(["Org", "Membership", "Invoice"]);

      const invoice = ir.models.find((m) => m.name === "Invoice")!;
      expect(invoice.fields.find((f) => f.name === "orgId")).toMatchObject({
        type: "Id",
        refModel: "Org",
        indexed: true,
      });
      expect(invoice.fields.find((f) => f.name === "ownerEmail")).toMatchObject({
        taints: ["pii"],
        unique: true,
      });
      expect(invoice.fields.find((f) => f.name === "apiSecret")).toMatchObject({
        taints: ["secret"],
      });
      expect(invoice.fields.find((f) => f.name === "amount")).toMatchObject({
        type: "Int",
        invariant: "amount >= 0",
      });
      expect(invoice.fields.find((f) => f.name === "status")).toMatchObject({
        type: "State",
        stateVariants: ["Draft", "Sent", "Paid"],
      });
      expect(invoice.fields.find((f) => f.name === "returnField")).toBeDefined();

      expect(ir.rlsHints).toHaveLength(1);
      expect(ir.rlsHints[0]).toMatchObject({
        tableName: "invoices",
        policyName: "invoices_tenant_read",
        action: "read",
      });
    });

    it("parses SQLite CHECK IN state variants and table-level FOREIGN KEY", () => {
      const sql = `
        CREATE TABLE users (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE
        );
        CREATE TABLE tickets (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          state TEXT NOT NULL CHECK (state IN ('open', 'in_progress', 'closed')),
          FOREIGN KEY (user_id) REFERENCES users(id)
        );
      `;

      const ir = importSqlDdl(sql, "schema.sql");
      const ticket = ir.models.find((m) => m.name === "Ticket")!;
      expect(ticket.fields.find((f) => f.name === "userId")).toMatchObject({
        type: "Id",
        refModel: "User",
      });
      expect(ticket.fields.find((f) => f.name === "stateField")).toMatchObject({
        originalName: "state",
        type: "State",
        stateVariants: ["Open", "InProgress", "Closed"],
      });
    });

    it("handles ALTER TABLE ADD COLUMN, DROP POLICY, cross-file @ref, and expanded @secret/@pii taints", () => {
      const m1 = importSqlDdl(
        `
        CREATE TABLE public.tenants (
          id uuid PRIMARY KEY,
          name text NOT NULL
        );
        CREATE TABLE public.bookings (
          id uuid PRIMARY KEY,
          tenant_id uuid NOT NULL REFERENCES public.tenants(id),
          amount numeric(10, 2) NOT NULL
        );
        CREATE POLICY "old_read" ON public.bookings FOR SELECT USING (true);
        `,
        "001_init.sql",
      );
      expect(m1.warnings.some((w) => w.includes("numeric(10, 2)"))).toBe(true);

      const m2 = importSqlDdl(
        `
        ALTER TABLE public.bookings
          ADD COLUMN IF NOT EXISTS session_token text,
          ADD COLUMN customer_name text,
          ADD COLUMN webhook_token text;
        CREATE TABLE public.reviews (
          id uuid PRIMARY KEY,
          tenant_id uuid NOT NULL REFERENCES public.tenants(id),
          booking_id uuid NOT NULL REFERENCES public.bookings(id),
          recipient text
        );
        DROP POLICY IF EXISTS "old_read" ON public.bookings;
        CREATE POLICY "new_read" ON public.bookings FOR SELECT USING (tenant_id = auth.uid());
        `,
        "002_alter.sql",
      );

      const merged = mergeAuditIRs([m1, m2]);
      const booking = merged.models.find((m) => m.name === "Booking")!;
      expect(booking.fields.find((f) => f.name === "sessionToken")?.taints).toEqual(["secret"]);
      expect(booking.fields.find((f) => f.name === "webhookToken")?.taints).toEqual(["secret"]);
      expect(booking.fields.find((f) => f.name === "customerName")?.taints).toEqual(["pii"]);

      const review = merged.models.find((m) => m.name === "Review")!;
      expect(review.fields.find((f) => f.name === "tenantId")?.refModel).toBe("Tenant");
      expect(review.fields.find((f) => f.name === "bookingId")?.refModel).toBe("Booking");
      expect(review.fields.find((f) => f.name === "recipient")?.taints).toEqual(["pii"]);

      expect(merged.rlsHints.map((h) => h.policyName)).toEqual(["new_read"]);

      const hashModel = importSqlDdl(
        `CREATE TABLE mcp_clients (id uuid PRIMARY KEY, token_hash text, client_secret_hash text);`,
        "003_mcp.sql",
      );
      const mcp = hashModel.models.find((m) => m.name === "McpClient")!;
      expect(mcp.fields.find((f) => f.name === "tokenHash")?.taints).toEqual(["secret"]);
      expect(mcp.fields.find((f) => f.name === "clientSecretHash")?.taints).toEqual(["secret"]);
    });
  });

  describe("importPrismaSchema", () => {
    it("parses enums, models, relations, unique/index, and PII/secret heuristics", () => {
      const prisma = `
        enum ProjectStatus {
          ACTIVE
          ARCHIVED
        }

        model Org {
          id       String    @id @default(uuid())
          name     String
          projects Project[]
        }

        model Project {
          id           String        @id @default(uuid())
          orgId        String
          org          Org           @relation(fields: [orgId], references: [id])
          contactEmail String        @unique
          webhookSecret String
          budget       Int
          status       ProjectStatus
          @@index([orgId])
        }
      `;

      const ir = importPrismaSchema(prisma, "prisma/schema.prisma");
      expect(ir.models.map((m) => m.name)).toEqual(["Org", "Project"]);

      const project = ir.models.find((m) => m.name === "Project")!;
      expect(project.fields.find((f) => f.name === "org")).toBeUndefined();
      expect(project.fields.find((f) => f.name === "orgId")).toMatchObject({
        type: "Id",
        refModel: "Org",
        indexed: true,
      });
      expect(project.fields.find((f) => f.name === "contactEmail")).toMatchObject({
        taints: ["pii"],
        unique: true,
      });
      expect(project.fields.find((f) => f.name === "webhookSecret")).toMatchObject({
        taints: ["secret"],
      });
      expect(project.fields.find((f) => f.name === "status")).toMatchObject({
        type: "State",
        stateVariants: ["Active", "Archived"],
      });
    });
  });

  describe("importOpenApiSpec", () => {
    it("parses OpenAPI 3.x JSON schemas and operations", () => {
      const spec = JSON.stringify({
        openapi: "3.0.3",
        components: {
          schemas: {
            Invoice: {
              type: "object",
              required: ["id", "ownerId", "amount"],
              properties: {
                id: { type: "string", format: "uuid" },
                ownerId: { type: "string", format: "uuid" },
                amount: { type: "integer", minimum: 0 },
                status: { type: "string", enum: ["draft", "paid"] },
                customerEmail: { type: "string" },
              },
            },
          },
        },
        paths: {
          "/invoices/{invoiceId}": {
            get: {
              operationId: "getInvoice",
              parameters: [
                {
                  name: "invoiceId",
                  in: "path",
                  schema: { type: "string", format: "uuid" },
                },
              ],
            },
          },
        },
      });

      const ir = importOpenApiSpec(spec, "openapi.json");
      expect(ir.models).toHaveLength(1);
      expect(ir.models[0]?.fields.find((f) => f.name === "amount")).toMatchObject({
        type: "Int",
        invariant: "amount >= 0",
      });
      expect(ir.models[0]?.fields.find((f) => f.name === "customerEmail")?.taints).toEqual(["pii"]);
      expect(ir.endpoints).toHaveLength(1);
      expect(ir.endpoints[0]).toMatchObject({
        name: "getInvoice",
        method: "GET",
        route: "/invoices/{invoiceId}",
      });
      expect(ir.endpoints[0]?.params).toEqual([{ name: "invoiceId", type: "Id" }]);
    });

    it("parses OpenAPI YAML subset without external dependencies", () => {
      const yaml = `
openapi: 3.0.3
components:
  schemas:
    Account:
      type: object
      properties:
        id:
          type: string
          format: uuid
        balance:
          type: integer
          minimum: 0
        email:
          type: string
paths:
  /accounts:
    get:
      operationId: listAccounts
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
`;

      const ir = importOpenApiSpec(yaml, "openapi.yaml");
      expect(ir.models.map((m) => m.name)).toEqual(["Account"]);
      expect(ir.models[0]?.fields.find((f) => f.name === "balance")?.invariant).toBe("balance >= 0");
      expect(ir.endpoints).toHaveLength(1);
      expect(ir.endpoints[0]).toMatchObject({
        name: "listAccounts",
        method: "GET",
        route: "/accounts",
      });
    });
  });

  describe("discoverRoutesInSource", () => {
    it("discovers Next.js App Router, Hono/Express, FastAPI/Flask, Go, and @verdict-endpoint directives", () => {
      const nextSrc = `
        export async function GET(req: Request) { return Response.json({}); }
        export const POST = async () => Response.json({});
      `;
      const nextRoutes = discoverRoutesInSource(nextSrc, "src/app/api/invoices/[id]/route.ts");
      expect(nextRoutes.map((r) => `${r.method} ${r.route}`)).toEqual([
        "GET /api/invoices/[id]",
        "POST /api/invoices/[id]",
      ]);

      const expressSrc = `
        router.get("/projects/:id", handler);
        app.delete('/projects/:id', removeHandler);
      `;
      expect(discoverRoutesInSource(expressSrc, "src/routes.ts").map((r) => `${r.method} ${r.route}`)).toEqual([
        "GET /projects/:id",
        "DELETE /projects/:id",
      ]);

      const pySrc = `
        @app.get("/billing/invoices")
        def list_invoices(): pass
        @router.route("/health", methods=["GET", "POST"])
        def health(): pass
      `;
      expect(discoverRoutesInSource(pySrc, "api/billing.py").map((r) => `${r.method} ${r.route}`)).toEqual([
        "GET /billing/invoices",
        "GET /health",
        "POST /health",
      ]);

      const goSrc = `
        r.Get("/orgs/{id}", getOrg)
        http.HandleFunc("DELETE /orgs/{id}", delOrg)
      `;
      expect(discoverRoutesInSource(goSrc, "cmd/server.go").map((r) => `${r.method} ${r.route}`)).toEqual([
        "GET /orgs/{id}",
        "DELETE /orgs/{id}",
      ]);

      const directiveSrc = `
        # @verdict-endpoint POST /internal/refund refundPayment
        def do_refund(): pass
      `;
      const directiveRoutes = discoverRoutesInSource(directiveSrc, "app/refunds.rb");
      expect(directiveRoutes).toHaveLength(1);
      expect(directiveRoutes[0]).toMatchObject({
        name: "refundPayment",
        method: "POST",
        route: "/internal/refund",
      });

      const edgeFnSrc = `Deno.serve(async (req) => new Response("ok"));`;
      const callbackRoutes = discoverRoutesInSource(
        edgeFnSrc,
        "supabase/functions/oauth-auth-callback/index.ts",
      );
      expect(callbackRoutes).toHaveLength(1);
      expect(callbackRoutes[0]).toMatchObject({
        method: "GET",
        route: "/functions/v1/oauth-auth-callback",
      });

      const sharedRoutes = discoverRoutesInSource(
        edgeFnSrc,
        "supabase/functions/_shared/index.ts",
      );
      expect(sharedRoutes).toEqual([]);

      const feedRoutes = discoverRoutesInSource(
        `export async function GET() { return new Response(""); }`,
        "app/[locale]/blog/feed.xml/route.ts",
      );
      expect(feedRoutes[0]?.name).toBe("getByLocaleBlogFeedXml");
      const robotsRoutes = discoverRoutesInSource(
        `export async function GET() { return new Response(""); }`,
        "app/robots.txt/route.ts",
      );
      expect(robotsRoutes[0]?.name).toBe("getRobotsTxt");

      const svelteRoutes = discoverRoutesInSource(
        `export async function GET({ locals }) {
          const { data } = await locals.supabase.from("bookings").select("id");
          return new Response(JSON.stringify(data));
        }
        export async function POST({ locals }) {
          await locals.supabase.from("bookings").insert({ status: "pending" });
          await fetch("https://api.example.com/notify", { method: "POST" });
          return new Response("ok");
        }`,
        "src/routes/(app)/api/bookings/[id]/+server.ts",
      );
      expect(svelteRoutes.map((r) => `${r.method} ${r.route}`)).toEqual([
        "GET /api/bookings/[id]",
        "POST /api/bookings/[id]",
      ]);
      expect(svelteRoutes[0]?.inferredTables).toContain("Booking");
      expect(svelteRoutes[0]?.inferredEffects).toEqual(["db.read(Booking)"]);
      expect(svelteRoutes[1]?.inferredTables).toContain("Booking");
      expect(svelteRoutes[1]?.inferredEffects).toContain("db.write(Booking)");
      expect(svelteRoutes[1]?.inferredEffects).toContain("http.post");
    });

    it("parses Drizzle ORM pgTable/sqliteTable schemas with refs, taints, and safe timing", () => {
      const drizzleSrc = `
        import { pgTable, uuid, text, integer, boolean } from "drizzle-orm/pg-core";

        export const orgs = pgTable("orgs", {
          id: uuid("id").primaryKey(),
          name: text("name").notNull(),
        });

        export const apiKeys = sqliteTable("api_keys", {
          id: uuid("id").primaryKey(),
          orgId: uuid("org_id").notNull().references(() => orgs.id),
          keyHash: text("key_hash").notNull().unique(),
          ownerEmail: text("owner_email"),
          quota: integer("quota").notNull(),
          active: boolean("active").notNull(),
        });
      `;
      const ir = importDrizzleSchema(drizzleSrc, "db/schema.ts");
      expect(ir.models.map((m) => m.name)).toEqual(["Org", "ApiKey"]);
      const apiKey = ir.models.find((m) => m.name === "ApiKey")!;
      expect(apiKey.fields.find((f) => f.name === "orgId")).toMatchObject({
        type: "Id",
        refModel: "Org",
      });
      expect(apiKey.fields.find((f) => f.name === "keyHash")).toMatchObject({
        taints: ["secret"],
        unique: true,
      });
      expect(apiKey.fields.find((f) => f.name === "ownerEmail")).toMatchObject({
        taints: ["pii"],
        nullable: true,
      });
      expect(apiKey.fields.find((f) => f.name === "quota")?.type).toBe("Int");
      expect(apiKey.fields.find((f) => f.name === "active")?.type).toBe("Bool");

      const evil = `export const x = pgTable("x", { ${"{".repeat(5000)}`;
      const t0 = performance.now();
      importDrizzleSchema(evil, "evil.ts");
      expect(performance.now() - t0).toBeLessThan(200);
    });

    it("neutralizes newlines in SQL policy names and avoids ReDoS/stack overflow on adversarial inputs", () => {
      const sqlWithNewline = `
        CREATE TABLE docs (id uuid PRIMARY KEY);
        CREATE POLICY "bad\npolicy" ON docs FOR SELECT USING (true);
      `;
      const ir = importSqlDdl(sqlWithNewline, "schema.sql");
      expect(ir.rlsHints).toHaveLength(1);
      expect(ir.rlsHints[0]?.policyName).not.toMatch(/[\r\n]/);

      const evilSql = `CREATE POLICY p ON t USING (${"(".repeat(50_000)}`;
      const t0 = performance.now();
      importSqlDdl(evilSql, "evil.sql");
      expect(performance.now() - t0).toBeLessThan(200);

      const evilFlask = `@app.route("/x", ${"a".repeat(50_000)}`;
      const t1 = performance.now();
      discoverRoutesInSource(evilFlask, "evil.py");
      expect(performance.now() - t1).toBeLessThan(200);

      const evilPrisma = `model A { id String @id }\nmodel B { id String @id\n  a A @relation(${" ".repeat(50_000)}`;
      const t2 = performance.now();
      importPrismaSchema(evilPrisma, "evil.prisma");
      expect(performance.now() - t2).toBeLessThan(200);

      const deepYaml = Array.from({ length: 120 }, (_, i) => `${"  ".repeat(i)}k${i}:`).join("\n");
      expect(() => importOpenApiSpec(deepYaml, "deep.yaml")).not.toThrow();
    });

    it("singularizes -zes/-ses nouns cleanly without truncating -ize/-ase/-ese words", () => {
      expect(singularizeWord("sizes")).toBe("size");
      expect(singularizeWord("cases")).toBe("case");
      expect(singularizeWord("bases")).toBe("base");
      expect(singularizeWord("databases")).toBe("database");
      expect(singularizeWord("responses")).toBe("response");
      expect(singularizeWord("prizes")).toBe("prize");
      expect(singularizeWord("statuses")).toBe("status");
      expect(singularizeWord("addresses")).toBe("address");
      expect(singularizeWord("aliases")).toBe("alias");
      expect(singularizeWord("batches")).toBe("batch");
      expect(singularizeWord("taxes")).toBe("tax");
      expect(singularizeWord("quizzes")).toBe("quiz");
    });

    it("scopes inferred tables and effects per route handler in multi-method route files", () => {
      const nextRoute = `
export async function GET() {
  const { data } = await supabase.from("project_items").select("*");
  return Response.json(data);
}

export async function POST(req: Request) {
  await supabase.from("project_events").insert({ amount: 10 });
  return Response.json({ ok: true });
}

export async function DELETE() {
  await supabase.from("project_tags").delete().eq("id", "1");
  return Response.json({ ok: true });
}
`;
      const eps = discoverRoutesInSource(nextRoute, "src/app/api/projects/route.ts");
      expect(eps).toHaveLength(3);
      const getEp = eps.find((e) => e.method === "GET")!;
      const postEp = eps.find((e) => e.method === "POST")!;
      const delEp = eps.find((e) => e.method === "DELETE")!;
      expect(getEp.inferredEffects).toEqual(["db.read(ProjectItem)"]);
      expect(getEp.inferredTables).toEqual(["ProjectItem"]);
      expect(postEp.inferredEffects).toEqual(["db.write(ProjectEvent)"]);
      expect(delEp.inferredEffects).toEqual(["db.delete(ProjectTag)"]);
    });

    it("captures SQL RLS TO roles and keeps external provider string IDs as String", () => {
      const sql = `
        CREATE TABLE public.messages (
          id uuid PRIMARY KEY,
          last_message_id text,
          provider_message_id text,
          org_id uuid NOT NULL
        );
        CREATE POLICY "Service role only" ON public.messages FOR ALL TO service_role USING (true);
        CREATE POLICY "Open leak" ON public.messages FOR SELECT USING (true);
      `;
      const ir = importSqlDdl(sql, "schema.sql");
      const msg = ir.models.find((m) => m.name === "Message")!;
      expect(msg.fields.find((f) => f.name === "lastMessageId")?.type).toBe("String");
      expect(msg.fields.find((f) => f.name === "providerMessageId")?.type).toBe("String");
      expect(msg.fields.find((f) => f.name === "orgId")?.type).toBe("Id");

      const serviceRoleHint = ir.rlsHints.find(
        (h) => h.policyName === "Service role only" && h.action === "read",
      );
      expect(serviceRoleHint?.roles).toEqual(["service_role"]);

      const openHint = ir.rlsHints.find((h) => h.policyName === "Open leak");
      expect(openHint?.roles).toBeUndefined();
    });

    it("imports Supabase database.types.ts tables, enums, relationships, and PII taints", () => {
      const sbTypes = `
export type Json = string | number | boolean | null | { [key: string]: Json | undefined } | Json[]
export type Database = {
  __InternalSupabase: { PostgrestVersion: "13.0.5" }
  public: {
    Tables: {
      support_tickets: {
        Row: {
          id: string
          org_id: string
          provider_message_id: string | null
          client_phone: string | null
          billing_address: string | null
          fee_cents: number
          active: boolean
          status: Database["public"]["Enums"]["ticket_status"]
          channel: Database["public"]["Enums"]["notify_channel"]
        }
        Insert: { id?: string }
        Update: { id?: string }
        Relationships: [
          {
            foreignKeyName: "ticket_org_fkey"
            columns: ["org_id"]
            isOneToOne: false
            referencedRelation: "orgs"
            referencedColumns: ["id"]
          }
        ]
      }
      orgs: {
        Row: { id: string }
        Insert: { id?: string }
        Update: { id?: string }
        Relationships: []
      }
    }
    Enums: {
      notify_channel: "EMAIL" | "SMS"
      ticket_status:
        | "OPEN"
        | "PROCESSING"
        | "COMPLETED"
        | "ERROR"
    }
  }
}
`;
      const ir = importSupabaseTypes(sbTypes, "src/types/database.types.ts");
      expect(ir.models.map((m) => m.name)).toEqual(["SupportTicket", "Org"]);
      const ticket = ir.models.find((m) => m.name === "SupportTicket")!;
      expect(ticket.fields.find((f) => f.name === "orgId")).toMatchObject({
        type: "Id",
        refModel: "Org",
      });
      expect(ticket.fields.find((f) => f.name === "providerMessageId")?.type).toBe("String");
      expect(ticket.fields.find((f) => f.name === "clientPhone")?.taints).toContain("pii");
      expect(ticket.fields.find((f) => f.name === "billingAddress")?.taints).toContain("pii");
      expect(ticket.fields.find((f) => f.name === "feeCents")?.type).toBe("Int");
      expect(ticket.fields.find((f) => f.name === "active")?.type).toBe("Bool");
      expect(ticket.fields.find((f) => f.name === "status")).toMatchObject({
        type: "State",
        stateVariants: ["Open", "Processing", "Completed", "Error"],
      });
      expect(ticket.fields.find((f) => f.name === "channel")).toMatchObject({
        type: "State",
        stateVariants: ["Email", "Sms"],
      });
    });

    it("classifies contact PII fields, external Stripe/media IDs, and keeps >6 inferred effects", () => {
      const sql = `
        CREATE TABLE public.media_orders (
          id uuid PRIMARY KEY,
          stripe_customer_id text,
          stripe_session_id text,
          video_id text,
          asset_id text,
          customer_name text,
          recipient text,
          billing_address text,
          ip_hash text
        );
      `;
      const ir = importSqlDdl(sql, "schema.sql");
      const order = ir.models.find((m) => m.name === "MediaOrder")!;
      for (const col of ["stripeCustomerId", "stripeSessionId", "videoId", "assetId"]) {
        expect(order.fields.find((f) => f.name === col)?.type).toBe("String");
      }
      for (const piiCol of ["customerName", "recipient", "billingAddress", "ipHash"]) {
        expect(order.fields.find((f) => f.name === piiCol)?.taints).toContain("pii");
      }

      const bigHandler = `Deno.serve(async () => {
        await db.from("t1").select("*");
        await db.from("t2").select("*");
        await db.from("t3").select("*");
        await db.from("t4").select("*");
        await db.from("t5").select("*");
        await db.from("t6").select("*");
        await db.from("t7").select("*");
        await db.from("t8").select("*");
        return new Response("ok");
      });`;
      const eps = discoverRoutesInSource(bigHandler, "supabase/functions/stripe-webhook/index.ts");
      expect(eps[0]?.inferredEffects).toHaveLength(8);
      expect(eps[0]?.inferredEffects).toContain("db.read(T8)");
    });

    it("discovers Next.js Server Actions with per-action hints and infers GET for read-only Edge Functions", () => {
      const serverActionSrc = `// Leading comment
'use server';

export async function deleteCustomerData(customerId: string) {
  await supabase.from("customers").delete().eq("id", customerId);
  return { ok: true };
}

export const listCustomers = async () => {
  const { data } = await supabase.from("customers").select("*");
  return data;
};
`;
      const actions = discoverRoutesInSource(
        serverActionSrc,
        "src/app/actions/customer.actions.ts",
      );
      expect(actions.map((a) => `${a.method} ${a.route} (${a.name})`)).toEqual([
        "POST /_actions/customer/deleteCustomerData (deleteCustomerData)",
        "POST /_actions/customer/listCustomers (listCustomers)",
      ]);
      expect(actions[0]?.inferredEffects).toEqual(["db.delete(Customer)"]);
      expect(actions[1]?.inferredEffects).toEqual(["db.read(Customer)"]);

      const regularModule = `export async function helperFn() { return 1; }`;
      expect(discoverRoutesInSource(regularModule, "src/lib/helper.ts")).toEqual([]);

      const sitemapFn = `Deno.serve(async () => {
        return new Response("<urlset />", { headers: { "content-type": "application/xml" } });
      });`;
      const sitemapEp = discoverRoutesInSource(
        sitemapFn,
        "supabase/functions/serve-sitemap/index.ts",
      );
      expect(sitemapEp[0]?.method).toBe("GET");
      expect(sitemapEp[0]?.route).toBe("/functions/v1/serve-sitemap");

      const checkoutFn = `Deno.serve(async (req) => {
        const body = await req.json();
        return Response.json({ ok: Boolean(body) });
      });`;
      const checkoutEp = discoverRoutesInSource(
        checkoutFn,
        "supabase/functions/create-checkout/index.ts",
      );
      expect(checkoutEp[0]?.method).toBe("POST");

      const usageFn = `Deno.serve(async () => Response.json({ quota: 100 }));`;
      const usageEp = discoverRoutesInSource(
        usageFn,
        "supabase/functions/get-usage-quota/index.ts",
      );
      expect(usageEp[0]?.method).toBe("POST");
      expect(usageEp[0]?.methodAgnostic).toBe(true);
    });

    it("extracts embedded SQLite/SQL DDL from Python and Node strings while ignoring prose", () => {
      const pySource = `
# CREATE TABLE ignored_comment (id INTEGER PRIMARY KEY)
msg = "Failed to CREATE TABLE because disk is full"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  level TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS job_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  duration_seconds INTEGER
);
"""
`;
      const pyIr = importEmbeddedSqlDdl(pySource, "shared/store.py");
      expect(pyIr.models.map((m) => m.name)).toEqual(["Event", "JobRun"]);
      expect(pyIr.models[0]?.fields.map((f) => f.name)).toEqual(["id", "deviceId", "level"]);

      const nodeSource = `
db.exec(\`
  CREATE TABLE IF NOT EXISTS local_items (
    id TEXT PRIMARY KEY,
    owner_email TEXT NOT NULL,
    count INTEGER NOT NULL
  );
\`);
`;
      const nodeIr = importEmbeddedSqlDdl(nodeSource, "src/db/local.ts");
      expect(nodeIr.models.map((m) => m.name)).toEqual(["LocalItem"]);
      expect(nodeIr.models[0]?.fields.find((f) => f.name === "ownerEmail")?.taints).toContain("pii");

      expect(importEmbeddedSqlDdl('const note = "Failed to CREATE TABLE";', "note.ts").models).toEqual([]);
    });

    it("ignores DROP POLICY inside SQL strings, disables # comments in JS/TS embedded SQL, blocks YAML prototype keys, and handles escaped backslashes", () => {
      const sqlIr = importSqlDdl(
        `CREATE TABLE items (id uuid PRIMARY KEY, owner_id uuid NOT NULL);
INSERT INTO audit_log(msg) VALUES ('DROP POLICY "open_all" ON items;');
CREATE POLICY "open_all" ON items FOR UPDATE USING (true);`,
        "schema.sql",
      );
      expect(sqlIr.droppedRlsPolicies).toBeUndefined();
      expect(sqlIr.rlsHints.some((h) => h.policyName === "open_all")).toBe(true);

      const jsEmbedded = `class Store {
  #db = null;
  init() { const q = \`CREATE TABLE widgets (id TEXT PRIMARY KEY, name TEXT NOT NULL);\`; return q; }
}`;
      expect(importEmbeddedSqlDdl(jsEmbedded, "src/store.ts").models.map((m) => m.name)).toEqual(["Widget"]);
      const sameLineHash = `const x = this.#db; db.exec(\`CREATE TABLE gadgets (id TEXT PRIMARY KEY);\`);`;
      expect(importEmbeddedSqlDdl(sameLineHash, "src/store.ts").models.map((m) => m.name)).toEqual(["Gadget"]);

      const pollutedOpenApi = `
openapi: 3.0.3
__proto__:
  polluted: true
constructor:
  prototype:
    bad: true
paths:
  /safe:
    get:
      operationId: getSafe
`;
      const oaIr = importOpenApiSpec(pollutedOpenApi, "openapi.yaml");
      expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
      expect(oaIr.endpoints.map((e) => e.name)).toEqual(["getSafe"]);

      const drizzleIr = importDrizzleSchema(`
export const docs = pgTable("docs", {
  id: uuid("id").primaryKey(),
  label: text("label").default("path\\\\"),
  ownerId: uuid("owner_id").notNull(),
});`);
      expect(drizzleIr.models[0]?.fields.map((f) => f.name)).toEqual(["id", "label", "ownerId"]);

      const prismaIr = importPrismaSchema(`
model Doc {
  id String @id @default("\\\\") // trailing comment
  title String
}`);
      expect(prismaIr.models[0]?.fields.map((f) => f.name)).toEqual(["id", "title"]);
    });

    it("infers external SDK extern hints across Express, Next.js, Supabase Edge, and Python FastAPI routes while ignoring comments and column names", () => {
      const expressSrc = `
        app.post("/refunds", async (req, res) => {
          // stripe.charges.create({ amount: 500 })
          /* resend.emails.send({ to: "a@b.com" }) */
          const customer = req.body.stripe_customer_id;
          await stripe.refunds.create({ charge: req.body.chargeId, amount: 500 });
          await resend.emails.send({ to: req.body.email, subject: "Refund" });
          return res.json({ customer });
        });
      `;
      const expressEps = discoverRoutesInSource(expressSrc, "src/routes/billing.ts");
      expect(expressEps).toHaveLength(1);
      expect(expressEps[0]?.inferredEffects).toEqual([
        "extern.stripeCreateRefund",
        "extern.resendSendEmail",
      ]);
      expect(expressEps[0]?.inferredExterns?.map((e) => e.name)).toEqual([
        "stripeCreateRefund",
        "resendSendEmail",
      ]);
      expect(expressEps[0]?.inferredExterns?.find((e) => e.name === "stripeCreateRefund")).toMatchObject({
        sdk: "stripe",
        requires: "amountCents > 0",
      });
      expect(expressEps[0]?.inferredExterns?.find((e) => e.name === "resendSendEmail")).toMatchObject({
        piiSink: true,
        params: [
          { name: "to", type: "String", allowPii: true },
          { name: "subject", type: "String" },
        ],
      });

      const nextSrc = `
        export async function POST(req: Request) {
          const out1 = await openai.responses.create({ input: "hi" });
          const out2 = await anthropic.messages.create({ messages: [] });
          const out3 = await genAI.generateContent("hi");
          await s3.putObject({ Key: "a.txt", Body: "x" });
          return Response.json({ out1, out2, out3 });
        }
      `;
      const nextEps = discoverRoutesInSource(nextSrc, "src/app/api/ai/route.ts");
      expect(nextEps[0]?.inferredExterns?.map((e) => e.name)).toEqual([
        "openaiGenerate",
        "anthropicGenerate",
        "aiGenerateContent",
        "s3PutObject",
      ]);
      expect(nextEps[0]?.inferredEffects).toEqual([
        "extern.openaiGenerate",
        "extern.anthropicGenerate",
        "extern.aiGenerateContent",
        "extern.s3PutObject",
      ]);

      const edgeSrc = `
        Deno.serve(async (req) => {
          await s3Client.send(new DeleteObjectCommand({ Bucket: "b", Key: "k" }));
          await twilioClient.messages.create({ to: "+1", body: "hi" });
          return new Response("ok");
        });
      `;
      const edgeEps = discoverRoutesInSource(edgeSrc, "supabase/functions/cleanup/index.ts");
      expect(edgeEps[0]?.inferredEffects).toEqual([
        "extern.twilioSendSms",
        "extern.s3DeleteObject",
      ]);

      const pySrc = `
        @app.post("/pay")
        def pay():
            # stripe.Refund.create(charge="ch_1")
            pi = stripe.PaymentIntent.create(amount=1000, currency="usd", idempotency_key="k1")
            return {"id": pi.id}
      `;
      const pyEps = discoverRoutesInSource(pySrc, "api/pay.py");
      expect(pyEps[0]?.inferredEffects).toEqual(["extern.stripeCreatePaymentIntent"]);
      expect(pyEps[0]?.inferredExterns?.map((e) => e.name)).toEqual(["stripeCreatePaymentIntent"]);

      const colOnlySrc = `
        router.get("/billing", async (req, res) => {
          const row = await db.query("SELECT stripe_customer_id FROM orgs");
          return res.json(row);
        });
      `;
      const colOnlyEps = discoverRoutesInSource(colOnlySrc, "src/routes/orgs.ts");
      expect(colOnlyEps[0]?.inferredExterns).toBeUndefined();
      expect(colOnlyEps[0]?.inferredEffects).toBeUndefined();
    });

    it("handles regex literals, nested template literals, Python docstrings, Ruby # comments, and non-SDK property accesses", () => {
      const regexSrc = `
        app.post("/parse", async (req, res) => {
          const urlRe = /https?:\\/\\//;
          const commentChars = /[/*]/;
          const cleaned = req.body.text.replace(urlRe, "").replace(commentChars, "");
          await stripe.refunds.create({ charge: cleaned, amount: 500 });
          return res.json({ ok: true });
        });
      `;
      const regexEps = discoverRoutesInSource(regexSrc, "src/routes/parse.ts");
      expect(regexEps[0]?.inferredEffects).toEqual(["extern.stripeCreateRefund"]);
      expect(regexEps[0]?.inferredExterns?.map((e) => e.name)).toEqual(["stripeCreateRefund"]);

      const nestedTplSrc = `
        app.post("/template", async (req, res) => {
          const label = \`a \${req.body.x.replace("\`", "")} b\`;
          await resend.emails.send({ to: req.body.email, subject: label });
          return res.json({ ok: true });
        });
      `;
      const nestedTplEps = discoverRoutesInSource(nestedTplSrc, "src/routes/template.ts");
      expect(nestedTplEps[0]?.inferredEffects).toEqual(["extern.resendSendEmail"]);
      expect(nestedTplEps[0]?.inferredExterns?.map((e) => e.name)).toEqual(["resendSendEmail"]);

      const pyDocstringSrc = `
        @app.post("/doc-refund")
        def doc_refund():
            """Example: stripe.refunds.create(charge="ch_fake")"""
            return {"ok": True}
      `;
      const pyDocOnlyEps = discoverRoutesInSource(pyDocstringSrc, "api/doc_refund.py");
      expect(pyDocOnlyEps[0]?.inferredExterns).toBeUndefined();
      expect(pyDocOnlyEps[0]?.inferredEffects).toBeUndefined();

      const pyDocThenRealSrc = `
        @app.post("/real-pay")
        def real_pay():
            """Mentions stripe.refunds.create(charge="ch_fake")"""
            pi = stripe.PaymentIntent.create(amount=1000, currency="usd", idempotency_key="k1")
            return {"id": pi.id}
      `;
      const pyDocRealEps = discoverRoutesInSource(pyDocThenRealSrc, "api/real_pay.py");
      expect(pyDocRealEps[0]?.inferredEffects).toEqual(["extern.stripeCreatePaymentIntent"]);
      expect(pyDocRealEps[0]?.inferredExterns?.map((e) => e.name)).toEqual(["stripeCreatePaymentIntent"]);

      const rbSrc = `
        # @verdict-endpoint POST /rb-refund rbRefund
        def rb_refund
          # stripe.refunds.create(charge: "ch_commented")
          { ok: true }
        end
      `;
      const rbEps = discoverRoutesInSource(rbSrc, "app/refunds.rb");
      expect(rbEps).toHaveLength(1);
      expect(rbEps[0]?.inferredExterns).toBeUndefined();
      expect(rbEps[0]?.inferredEffects).toBeUndefined();

      const nonSdkSrc = `
        app.post("/local-objs", async (req, res) => {
          await obj.model.generateContent("hi");
          await obj.models.generateContent("hi");
          await viewModel.model.generateContent("hi");
          await foo.mailer.sendMail({ to: "a@b.com" });
          await mock.s3.putObject({ Key: "a.txt" });
          return res.json({ ok: true });
        });
      `;
      const nonSdkEps = discoverRoutesInSource(nonSdkSrc, "src/routes/local.ts");
      expect(nonSdkEps[0]?.inferredExterns).toBeUndefined();
      expect(nonSdkEps[0]?.inferredEffects).toBeUndefined();

      const genaiSrc = `
        export async function POST(req: Request) {
          const out = await ai.models.generateContent({ model: "gemini-3.8-flash", contents: "hi" });
          return Response.json({ out });
        }
      `;
      const genaiEps = discoverRoutesInSource(genaiSrc, "src/app/api/genai/route.ts");
      expect(genaiEps[0]?.inferredEffects).toEqual(["extern.aiGenerateContent"]);
      expect(genaiEps[0]?.inferredExterns?.map((e) => e.name)).toEqual(["aiGenerateContent"]);
    });

    it("keeps extern.<name> in inferredEffects even with 16+ db.* accesses and merges duplicate routeKey metadata", () => {
      const dbCalls = Array.from({ length: 17 }, (_, idx) => `await db.from("tbl_${idx + 1}").select("*");`).join("\n        ");
      const heavySrc = `
        app.post("/heavy", async (req, res) => {
          ${dbCalls}
          await stripe.charges.create({ amount: 500, currency: "usd" });
          return res.json({ ok: true });
        });
      `;
      const heavyEps = discoverRoutesInSource(heavySrc, "src/routes/heavy.ts");
      expect(heavyEps[0]?.inferredExterns?.map((e) => e.name)).toEqual(["stripeCreateCharge"]);
      expect(heavyEps[0]?.inferredEffects).toContain("extern.stripeCreateCharge");

      const merged = mergeAuditIRs([
        {
          models: [],
          rlsHints: [],
          warnings: [],
          endpoints: [
            {
              name: "postBilling",
              method: "POST",
              route: "/billing",
              sourceFile: "src/billing.ts",
              inferredTables: ["Invoice"],
              inferredEffects: ["db.read(Invoice)", "extern.stripeCreateCharge"],
              inferredExterns: [
                {
                  name: "stripeCreateCharge",
                  sdk: "stripe",
                  operation: "charges.create",
                  params: [{ name: "amountCents", type: "Int" }],
                },
              ],
            },
          ],
        },
        {
          models: [],
          rlsHints: [],
          warnings: [],
          endpoints: [
            {
              name: "postBilling",
              method: "POST",
              route: "/billing",
              sourceFile: "src/billing.ts",
              inferredTables: ["Invoice", "Refund"],
              inferredEffects: ["db.write(Refund)", "extern.stripeCreateCharge", "extern.stripeCreateRefund"],
              inferredExterns: [
                {
                  name: "stripeCreateCharge",
                  sdk: "stripe",
                  operation: "charges.create",
                  params: [{ name: "amountCents", type: "Int" }],
                },
                {
                  name: "stripeCreateRefund",
                  sdk: "stripe",
                  operation: "refunds.create",
                  params: [{ name: "chargeId", type: "String" }],
                },
              ],
            },
          ],
        },
      ]);

      expect(merged.endpoints).toHaveLength(1);
      expect(merged.endpoints[0]?.inferredTables).toEqual(["Invoice", "Refund"]);
      expect(merged.endpoints[0]?.inferredEffects).toEqual([
        "db.read(Invoice)",
        "extern.stripeCreateCharge",
        "db.write(Refund)",
        "extern.stripeCreateRefund",
      ]);
      expect(merged.endpoints[0]?.inferredExterns?.map((e) => e.name)).toEqual([
        "stripeCreateCharge",
        "stripeCreateRefund",
      ]);
    });

    it("detects multiplexed actions on Edge Functions and emits a review comment", () => {
      const eps = discoverRoutesInSource(
        `Deno.serve(async (req) => {
  const { action } = await req.json();
  switch (action) {
    case "create_checkout":
      return Response.json({ ok: true });
    case "refund":
      return Response.json({ ok: true });
    default:
      return new Response("bad", { status: 400 });
  }
});`,
        "supabase/functions/billing/index.ts",
      );
      expect(eps).toHaveLength(1);
      expect(eps[0]?.inferredActions).toEqual(["create_checkout", "refund"]);

      const emitted = emitVerdictSpec({
        models: [],
        rlsHints: [],
        endpoints: eps,
        warnings: [],
      });
      expect(emitted.appVrd).toContain(
        "// Multiplexed actions detected: create_checkout, refund (verify auth and rate limits per action)",
      );
    });
  });
});
