export type TemplateName = "minimal" | "saas" | "agent-api" | "workers";

export const VALID_TEMPLATES: readonly TemplateName[] = [
  "minimal",
  "saas",
  "agent-api",
  "workers",
];

export interface TemplateFile {
  path: string;
  content: string;
}

export const STARTER_APP = `model Item {
  id: Id
  ownerId: Id
  title: String
  status: State<Draft | Published>
}

state Item.status {
  Draft -> Published
}

policy Item.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

@rate_limit(max: 60, per: "1m")
endpoint GET getItem(actor: AuthUser, id: Id) -> { id: Id, title: String, status: Item.status }
  effects { db.read(Item) }
  requires { actor.isActive }
{
  let item = db.Item.get(id)
  guard actor.id == item.ownerId || actor.role == "admin" else deny(403)
  return { id: item.id, title: item.title, status: item.status }
}
`;

function saasFiles(projectName: string): TemplateFile[] {
  const pkg = {
    name: projectName,
    version: "0.1.0",
    private: true,
    type: "module",
    scripts: {
      check: "verdict check spec/app.vrd --solver auto --format json",
      lock: "verdict lock spec/app.vrd --out spec/app.vrd.lock.json",
      migrate:
        "verdict migrate spec/app.vrd --from spec/app.vrd.lock.json --dialect sqlite --out migrations",
      build: "verdict build spec/app.vrd --dialect sqlite --out src/generated",
    },
    dependencies: {
      "@verdict-lang/runtime": "^0.8.1",
      hono: "^4.12.23",
      zod: "^4.6.7",
    },
    devDependencies: {
      "@verdict-lang/cli": "^0.8.1",
    },
  };

  return [
    {
      path: "spec/models.vrd",
      content: `model Org {
  id: Id
  name: String
  @unique slug: String
}

@unique(["orgId", "userId"])
@index(["userId"])
model Membership {
  id: Id
  @ref(Org) orgId: Id
  userId: Id
  role: String
  active: Bool
}

@unique(["orgId", "slug"])
@index(["orgId", "status"])
model Project {
  id: Id
  @ref(Org) orgId: Id
  slug: String
  name: String
  status: State<Active | Archived>
}

state Project.status {
  Active -> Archived
}
`,
    },
    {
      path: "spec/policies.vrd",
      content: `import "./models.vrd"

pred isOrgMember(actor, m, orgId) {
  m.userId == actor.id && m.orgId == orgId && m.active
}

policy Membership.read(actor, row) {
  actor.isActive && (row.userId == actor.id || actor.role == "admin")
}

policy Project.read(actor, row, m: Membership) {
  actor.isActive && (actor.role == "admin" || isOrgMember(actor, m, row.orgId))
}

policy Project.write(actor, row, m: Membership) {
  actor.isActive && (actor.role == "admin" || (isOrgMember(actor, m, row.orgId) && m.role == "owner"))
}
`,
    },
    {
      path: "spec/app.vrd",
      content: `import "./models.vrd"
import "./policies.vrd"

@rate_limit(max: 60, per: "1m")
endpoint GET listProjects(actor: AuthUser, orgId: Id, limit: Int, offset: Int) -> List<{ id: Id, orgId: Id, slug: String, name: String, status: Project.status }>
  effects { db.read(Membership), db.read(Project) }
  requires { actor.isActive }
{
  guard limit >= 1 && limit <= 100 && offset >= 0 else deny(400)
  let membership = db.Membership.findFirst({ orgId: orgId, userId: actor.id })
  guard membership != null else deny(403)
  guard isOrgMember(actor, membership, orgId) else deny(403)
  let rows = db.Project.list({ orgId: membership.orgId }, { limit: limit, offset: offset, orderBy: { name: "asc", id: "asc" } })
  return project(rows, ["id", "orgId", "slug", "name", "status"])
}

@idempotent
@rate_limit(max: 30, per: "1m")
endpoint POST archiveProject(actor: AuthUser, orgId: Id, slug: String) -> { id: Id, status: Project.status }
  effects { db.read(Membership), db.read(Project), db.write(Project) }
  requires { actor.isActive }
{
  transaction {
    let membership = db.Membership.findFirst({ orgId: orgId, userId: actor.id })
    guard membership != null else deny(403)
    guard isOrgMember(actor, membership, orgId) && membership.role == "owner" else deny(403)
    let proj = db.Project.findFirst({ orgId: orgId, slug: slug })
    guard proj != null else deny(404)
    guard proj.orgId == orgId else deny(403)
    transition proj.status -> Archived
    let saved = db.Project.update(proj.id, { status: "Archived" })
    return { id: saved.id, status: saved.status }
  }
}
`,
    },
    {
      path: "src/server.ts",
      content: `import { createApiKeyActorResolver, type ApiKeyRecord } from "@verdict-lang/runtime/auth";
import {
  createSqliteDb,
  createSqliteIdempotencyStore,
  createSqliteRateLimiter,
} from "@verdict-lang/runtime/sqlite";
import { createVerdictApp } from "./generated/server.js";

const apiKeyRecords = new Map<string, ApiKeyRecord>();
const apiKeyPepper = process.env["API_KEY_PEPPER"];
if (!apiKeyPepper) {
  throw new Error("Missing required environment variable API_KEY_PEPPER.");
}

export const sqliteDb = createSqliteDb(process.env["DATABASE_URL"] ?? "./data.sqlite", {
  tables: {
    Org: ["id", "name", "slug"],
    Membership: ["id", "orgId", "userId", "role", "active"],
    Project: ["id", "orgId", "slug", "name", "status"],
  },
  booleanColumns: {
    Membership: ["active"],
  },
  foreignKeys: true,
});

export const app = createVerdictApp({
  db: sqliteDb,
  getActor: createApiKeyActorResolver({
    pepper: apiKeyPepper,
    lookupByHash: (keyHash) => apiKeyRecords.get(keyHash),
  }),
  createRateLimiter: (ctx) =>
    createSqliteRateLimiter(sqliteDb.db, {
      endpoint: ctx.endpoint,
      max: ctx.max,
      windowMs: ctx.windowMs,
      now: ctx.now,
    }),
  createIdempotencyStore: (ctx) =>
    createSqliteIdempotencyStore(sqliteDb.db, {
      endpoint: ctx.endpoint,
    }),
});
`,
    },
    {
      path: "package.json",
      content: `${JSON.stringify(pkg, null, 2)}\n`,
    },
    {
      path: "README.md",
      content: `# ${projectName}

Modular multi-tenant SaaS backend specified with Verdict.

## Files

- \`spec/models.vrd\` defines \`Org\`, \`Membership\`, and \`Project\` models with \`@ref\`, \`@unique\`, \`@index\`, and state machine.
- \`spec/policies.vrd\` defines the shared \`isOrgMember\` predicate and model access policies.
- \`spec/app.vrd\` defines the verified \`listProjects\` and transactional \`archiveProject\` endpoints.
- \`src/server.ts\` configures the Hono server with SQLite durable stores and API key authentication.

## Commands

\`\`\`bash
npm run check
npm run lock
npm run build
npm run migrate
\`\`\`
`,
    },
  ];
}

function agentApiFiles(projectName: string): TemplateFile[] {
  const pkg = {
    name: projectName,
    version: "0.1.0",
    private: true,
    type: "module",
    scripts: {
      check: "verdict check spec/app.vrd --solver auto --format json",
      lock: "verdict lock spec/app.vrd --out spec/app.vrd.lock.json",
      migrate:
        "verdict migrate spec/app.vrd --from spec/app.vrd.lock.json --dialect sqlite --out migrations",
      build: "verdict build spec/app.vrd --dialect sqlite --out src/generated",
    },
    dependencies: {
      "@verdict-lang/runtime": "^0.8.1",
      hono: "^4.12.23",
      zod: "^4.6.7",
    },
    devDependencies: {
      "@verdict-lang/cli": "^0.8.1",
    },
  };

  return [
    {
      path: "spec/app.vrd",
      content: `@index(["status"])
model Ticket {
  id: Id
  ownerId: Id
  @untrusted body: String
  @pii customerEmail: String
  @secret internalToken: String
  amount: Int invariant { amount >= 0 }
  resolution: String
  status: State<Open | Resolved>
}

state Ticket.status {
  Open -> Resolved
}

policy Ticket.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "support" || actor.role == "agent")
}

policy Ticket.write(actor, row) {
  actor.isActive && (actor.role == "support" || actor.role == "agent")
}

policy Ticket.delete(actor, row) {
  actor.isActive && actor.role == "admin"
}

@agent_allowed(scopes: ["tickets:resolve"], maxAmount: 500, maxTotal: 2000, per: "24h")
@require_approval
@idempotent
@egress_allow(["https://api.stripe.com"])
@rate_limit(max: 30, per: "1m")
endpoint POST resolveTicket(actor: AuthUser, id: Id, amount: Int, resolution: String) -> { id: Id, status: Ticket.status }
  effects { db.read(Ticket), db.write(Ticket), log.write, http.post }
  requires { actor.isActive && amount >= 0 && amount <= 500 }
{
  transaction {
    let ticket = db.Ticket.get(id)
    guard actor.role == "support" || actor.role == "agent" else deny(403)
    let cleanBody = sanitize(ticket.body)
    let maskedEmail = redact(ticket.customerEmail)
    log.info("resolving ticket", maskedEmail)
    if amount > 0 {
      guard approval.verify({ ticketId: ticket.id, amount: amount }) else deny(403)
      http.post("https://api.stripe.com/v1/refunds", { ticketId: ticket.id, amount: amount, note: cleanBody })
    }
    transition ticket.status -> Resolved
    let saved = db.Ticket.update(id, { status: "Resolved", resolution: resolution })
    return { id: saved.id, status: saved.status }
  }
}

@human_only
@rate_limit(max: 10, per: "1m")
endpoint DELETE purgeTicket(actor: AuthUser, id: Id) -> { deleted: Bool }
  effects { db.write(Ticket) }
  requires { actor.isActive }
{
  transaction {
    guard actor.role == "admin" else deny(403)
    db.Ticket.delete(id)
    return { deleted: true }
  }
}
`,
    },
    {
      path: "src/server.ts",
      content: `import {
  createApiKeyActorResolver,
  createHmacApprovalVerifier,
  type ApiKeyRecord,
} from "@verdict-lang/runtime/auth";
import {
  createSqliteAgentBudgetStore,
  createSqliteDb,
  createSqliteIdempotencyStore,
  createSqliteRateLimiter,
} from "@verdict-lang/runtime/sqlite";
import { createVerdictApp } from "./generated/server.js";

export {
  createVerdictToolExecutor,
  verdictToolDefinitions,
} from "./generated/mcp-tools.js";

const apiKeyRecords = new Map<string, ApiKeyRecord>();
const apiKeyPepper = process.env["API_KEY_PEPPER"];
if (!apiKeyPepper) {
  throw new Error("Missing required environment variable API_KEY_PEPPER.");
}
const approvalSecret = process.env["APPROVAL_SECRET"];
if (!approvalSecret) {
  throw new Error("Missing required environment variable APPROVAL_SECRET.");
}

export const sqliteDb = createSqliteDb(process.env["DATABASE_URL"] ?? "./data.sqlite", {
  tables: {
    Ticket: [
      "id",
      "ownerId",
      "body",
      "customerEmail",
      "internalToken",
      "amount",
      "resolution",
      "status",
    ],
  },
  foreignKeys: true,
});

export const app = createVerdictApp({
  db: sqliteDb,
  getActor: createApiKeyActorResolver({
    pepper: apiKeyPepper,
    lookupByHash: (keyHash) => apiKeyRecords.get(keyHash),
  }),
  verifyApproval: createHmacApprovalVerifier({
    secret: approvalSecret,
  }),
  createRateLimiter: (ctx) =>
    createSqliteRateLimiter(sqliteDb.db, {
      endpoint: ctx.endpoint,
      max: ctx.max,
      windowMs: ctx.windowMs,
      now: ctx.now,
    }),
  createIdempotencyStore: (ctx) =>
    createSqliteIdempotencyStore(sqliteDb.db, {
      endpoint: ctx.endpoint,
    }),
  createAgentBudgetStore: (ctx) =>
    createSqliteAgentBudgetStore(sqliteDb.db, {
      endpoint: ctx.endpoint,
      maxTotal: ctx.maxTotal,
      windowMs: ctx.windowMs,
      now: ctx.now,
    }),
});
`,
    },
    {
      path: "package.json",
      content: `${JSON.stringify(pkg, null, 2)}\n`,
    },
    {
      path: "README.md",
      content: `# ${projectName}

Hardened AI agent API specified with Verdict.

## Highlights

- \`@untrusted\`, \`@pii\`, and \`@secret\` field taint tracking with \`sanitize\` and \`redact\`.
- \`@agent_allowed\` with per-call cap, rolling 24h budget, \`@require_approval\`, \`@idempotent\`, and \`@egress_allow\`.
- \`@human_only\` \`purgeTicket\` endpoint automatically excluded from \`src/generated/mcp-tools.ts\`.
- Durable SQLite rate limit, idempotency, and agent budget stores.

## Commands

\`\`\`bash
npm run check
npm run lock
npm run build
npm run migrate
\`\`\`
`,
    },
  ];
}

function workersFiles(projectName: string): TemplateFile[] {
  const pkg = {
    name: projectName,
    version: "0.1.0",
    private: true,
    type: "module",
    scripts: {
      check: "verdict check spec/app.vrd --solver auto --format json",
      lock: "verdict lock spec/app.vrd --out spec/app.vrd.lock.json",
      migrate:
        "verdict migrate spec/app.vrd --from spec/app.vrd.lock.json --dialect postgres --out migrations",
      build: "verdict build spec/app.vrd --dialect postgres --out src/generated",
    },
    dependencies: {
      "@verdict-lang/runtime": "^0.8.1",
      hono: "^4.12.23",
      zod: "^4.6.7",
    },
    devDependencies: {
      "@verdict-lang/cli": "^0.8.1",
    },
  };

  const wrangler = `{
  "name": ${JSON.stringify(projectName)},
  "main": "src/worker.ts",
  "compatibility_date": "2026-01-01",
  "vars": {
    "JWKS_URI": "https://auth.example.com/.well-known/jwks.json",
    "JWT_ISSUER": "https://auth.example.com/",
    "JWT_AUDIENCE": "verdict-api"
  }
}
`;

  return [
    {
      path: "spec/app.vrd",
      content: `@unique(["tenantId", "slug"])
@index(["tenantId"])
model Document {
  id: Id
  tenantId: Id
  slug: String
  title: String
  body: String
}

policy Document.read(actor, row) {
  actor.isActive && (actor.role == "admin" || actor.tenantId == row.tenantId)
}

policy Document.create(actor, row) {
  actor.isActive && (actor.role == "admin" || actor.tenantId == row.tenantId)
}

@rate_limit(max: 60, per: "1m")
endpoint GET getDocumentBySlug(actor: AuthUser, tenantId: Id, slug: String) -> { id: Id, tenantId: Id, slug: String, title: String, body: String }
  effects { db.read(Document) }
  requires { actor.isActive }
{
  let doc = db.Document.findFirst({ tenantId: tenantId, slug: slug })
  guard doc != null else deny(404)
  guard actor.role == "admin" || actor.tenantId == doc.tenantId else deny(403)
  return { id: doc.id, tenantId: doc.tenantId, slug: doc.slug, title: doc.title, body: doc.body }
}

@idempotent
@rate_limit(max: 30, per: "1m")
endpoint POST createDocument(actor: AuthUser, tenantId: Id, slug: String, title: String, body: String) -> { id: Id, tenantId: Id, slug: String, title: String }
  effects { db.write(Document) }
  requires { actor.isActive }
{
  guard actor.role == "admin" || actor.tenantId == tenantId else deny(403)
  let created = db.Document.create({ tenantId: tenantId, slug: slug, title: title, body: body })
  return { id: created.id, tenantId: created.tenantId, slug: created.slug, title: created.title }
}
`,
    },
    {
      path: "src/worker.ts",
      content: `import {
  createJwksVerifier,
  createJwtActorResolver,
} from "@verdict-lang/runtime/auth";
import {
  createPostgresDb,
  createPostgresIdempotencyStore,
  createPostgresRateLimiter,
  type PgQueryable,
} from "@verdict-lang/runtime/postgres";
import { createVerdictApp } from "./generated/server.js";

export interface WorkerEnv {
  DB: PgQueryable;
  JWKS_URI: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
}

let cachedVerifierKey: string | undefined;
let cachedVerifier: ReturnType<typeof createJwksVerifier> | undefined;

function getJwksVerifier(env: WorkerEnv): ReturnType<typeof createJwksVerifier> {
  const key = \`\${env.JWKS_URI}|\${env.JWT_ISSUER}|\${env.JWT_AUDIENCE}\`;
  if (cachedVerifier === undefined || cachedVerifierKey !== key) {
    cachedVerifier = createJwksVerifier({
      jwksUri: env.JWKS_URI,
      issuer: env.JWT_ISSUER,
      audience: env.JWT_AUDIENCE,
    });
    cachedVerifierKey = key;
  }
  return cachedVerifier;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const db = createPostgresDb(env.DB, {
      tables: {
        Document: ["id", "tenantId", "slug", "title", "body"],
      },
    });
    const verifier = getJwksVerifier(env);
    const app = createVerdictApp({
      db,
      getActor: createJwtActorResolver({ verifier }),
      createRateLimiter: (ctx) =>
        createPostgresRateLimiter(env.DB, {
          endpoint: ctx.endpoint,
          max: ctx.max,
          windowMs: ctx.windowMs,
          now: ctx.now,
        }),
      createIdempotencyStore: (ctx) =>
        createPostgresIdempotencyStore(env.DB, {
          endpoint: ctx.endpoint,
        }),
    });
    return app.fetch(request);
  },
};
`,
    },
    {
      path: "wrangler.jsonc",
      content: wrangler,
    },
    {
      path: "package.json",
      content: `${JSON.stringify(pkg, null, 2)}\n`,
    },
    {
      path: "README.md",
      content: `# ${projectName}

Browser-pure Cloudflare Workers starter specified with Verdict.

## Highlights

- Zero \`node:*\` imports in \`src/worker.ts\`.
- JWT/JWKS verification via Web Crypto (\`@verdict-lang/runtime/auth\`).
- PostgreSQL adapter with advisory-locked durable rate limit and idempotency stores (\`@verdict-lang/runtime/postgres\`).

## Commands

\`\`\`bash
npm run check
npm run lock
npm run build
npm run migrate
\`\`\`
`,
    },
  ];
}

export function getTemplateFiles(
  template: TemplateName,
  projectName: string,
): TemplateFile[] {
  switch (template) {
    case "minimal":
      return [{ path: "app.vrd", content: STARTER_APP }];
    case "saas":
      return saasFiles(projectName);
    case "agent-api":
      return agentApiFiles(projectName);
    case "workers":
      return workersFiles(projectName);
  }
}
