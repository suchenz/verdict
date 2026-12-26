# Verdict Guide (v0.8)

## Multi-file layout for coding agents

Split specs into locked policies and freely editable endpoints:

- `models.vrd` — data models, `@ref` links, invariants, state graphs
- `policies.vrd` — reusable `pred` helpers and `policy` declarations
- `app.vrd` — imports `models.vrd` and `policies.vrd`, defines endpoints and `transaction { ... }` blocks

See [examples/modular-saas/](../examples/modular-saas/app.vrd).

## Commands

Requires Node.js 22+. When working inside this monorepo from source, replace `npx --yes @verdict-lang/cli` with `node packages/cli/dist/cli.js`.

```bash
npx --yes @verdict-lang/cli init my-api
npx --yes @verdict-lang/cli init my-api --template saas
npx --yes @verdict-lang/cli check examples/modular-saas/app.vrd --solver auto
npx --yes @verdict-lang/cli lock examples/org-projects/app.vrd
npx --yes @verdict-lang/cli check examples/org-projects/app.vrd --lock examples/org-projects/app.vrd.lock.json
npx --yes @verdict-lang/cli diff examples/org-projects/app.vrd.lock.json examples/org-projects/app.vrd --format markdown --fail-on-widening
npx --yes @verdict-lang/cli build examples/modular-saas/app.vrd --dialect postgres --out dist
npx --yes @verdict-lang/cli lsp --solver auto
npx --yes @verdict-lang/cli mcp
pnpm demo
pnpm bench
```

## Fail-closed soundness (`VRD-E403`) and TOCTOU warnings (`VRD-W401`)

Verdict never silently accepts an unproved path or `unknown` solver result. If a formula exceeds the built-in `QF_LIA` solver or the 32-path limit per endpoint, the compiler emits `VRD-E403` and exits `1`. Try `--solver z3` for non-linear obligations, or simplify nested branching.

Move `db.<Model>.get(...)` / `find(...)` / `findFirst(...)` and its guards inside `transaction { ... }` so reads and writes run atomically without `VRD-W401`. For cross-tenant credit transfers without exposing counterparty balances, use `db.<Model>.increment(toId, { balance: amount })` paired with `policy <Model>.credit`.

## Queries, schema constraints, and rolling agent budgets

- `db.<Model>.findFirst({ ownerId: actor.id, slug: slug })` returns `Option<Model>` and binds filter equalities into SMT upon `!= null` narrowing.
- `db.<Model>.list({ orgId: orgId }, { limit: 20, offset: 0, orderBy: { priority: "desc", id: "asc" } })` sorts with `NULLS LAST` before pagination and allowlists column names against SQL injection.
- Add `@unique` / `@index` on fields or `@unique(["orgId", "slug"])` / `@index(["orgId", "status"])` above a `model` to emit SQL `UNIQUE` constraints and `CREATE INDEX IF NOT EXISTS` statements (locked by `spec-lock`).
- Outbound `http.*` responses are tainted `@untrusted`; pass derived values through `sanitize(res.body)` (accepts `unknown`, returns `String`) before writes or outbound calls.
- Use `clock.now()` (ms) or `clock.nowSeconds()` (s) instead of accepting timestamps from callers; both return trusted, non-negative `Int` values wired to `options.now ?? Date.now`.
- On `@require_approval` endpoints, replace unsigned boolean flags (`humanApproved: Bool`, emits `VRD-W605`) with `guard approval.verify({ ... }) else deny(403)` bound to the sensitive arguments, backed by `createHmacApprovalVerifier` from `@verdict-lang/runtime/auth` and the `x-verdict-approval` header.
- Add `@agent_allowed(maxAmount: 500, maxTotal: 2000, per: "24h")` on endpoints with `amount: Int` to block rolling salami-slicing spend (`403`) after `@idempotent` replay and `requires` checks.

## External functions (`extern fn`)

Declare host integrations (Stripe billing, email delivery, PDF generation) as typed `extern fn` boundaries instead of weakening models or skipping verification:

```text
extern fn chargeCard(customerId: Id, amountCents: Int) -> { chargeId: String }
  requires { amountCents > 0 }

@pii_sink
extern fn sendReceiptEmail(@allow_pii to: String, @allow_untrusted subject: String) -> { messageId: String }

@readonly
extern fn renderInvoicePdf(invoiceId: Id) -> { url: String }
```

- Endpoints must list `extern.<name>` in `effects { ... }` (`VRD-E510`).
- Keep non-`@readonly` calls outside `transaction { ... }` to avoid `VRD-W511` (external side effects cannot roll back if the DB transaction aborts).
- String/Id fields returned by an `extern fn` carry `@untrusted` taint; pass them through `sanitize(...)` before DB writes, outbound HTTP calls, or approval guards (`VRD-E601`).
- Non-`@pii_sink` extern functions auto-propagate `@pii` taint onto their return value when any argument carries `@pii`. `Model`, `AuthUser`, `Unknown`, and `Null` cannot cross `extern fn` boundaries.

When a spec declares any `extern fn`, generated `server.ts` exports `VerdictExterns` and requires `options.externs` in `createVerdictApp`:

```ts
import { createVerdictApp } from "./server.js";

const app = createVerdictApp({
  db,
  getActor,
  externs: {
    chargeCard: async ({ customerId, amountCents }) => ({
      chargeId: await stripeCharge(customerId, amountCents),
    }),
    sendReceiptEmail: async ({ to, subject }) => ({
      messageId: await mailer.send({ to, subject }),
    }),
    renderInvoicePdf: async ({ invoiceId }) => ({
      url: await pdfService.render(invoiceId),
    }),
  },
});
```

Each extern call runs through `createExternCaller` with strict Zod validation for arguments and returns, `structuredClone` for container arguments, runtime `requires` enforcement (`500`), and a 30s default timeout (`502`).

## MCP multi-file modes

`verdict_check`, `verdict_lock`, and `verdict_build` accept optional `file`, `source`, `files` (virtual map), `solver` (`auto`, `builtin`, `z3`), and `dialect` (`sqlite`, `postgres` on `verdict_build`). Set `VERDICT_MCP_ROOT` to confine disk reads to a project directory. Only `.vrd` files are readable.

## Incremental verification cache

Pass `createVerificationCache()` to `compileAndCheck` / `verifyProgram` in tooling or watch loops. Editing 1 endpoint re-verifies only that endpoint while editing any `model`, `state`, `policy`, or `pred` invalidates all endpoints.

## Database adapters and pluggable stores

- **`@verdict-lang/runtime/auth`** (browser-pure Web Crypto: `signHmacWebhook`, `verifyHmacWebhook`, `verifyStripeStyleWebhook`, `computeApprovalArgsHash`, `signApprovalToken`, `verifyApprovalToken`, `createHmacApprovalVerifier`, `hashApiKey`, `verifyApiKeyHash`, `createApiKeyActorResolver`, `verifyJwt`, `createJwksVerifier`, `createJwtActorResolver` with optional `isRevoked`, `requiredAmr`, and `requiredAcr` step-up hooks).
- **`@verdict-lang/runtime/sqlite`** (`node:sqlite`, `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` async transactions, exposed `db: DatabaseSync` handle, conditional `{ where }` updates/deletes, atomic `increment`, `findFirst`, `orderBy`, bound `LIMIT ? OFFSET ?`, plus durable `createSqliteRateLimiter`, `createSqliteIdempotencyStore`, `createSqliteAgentBudgetStore`, and `createSqliteApprovalStore`).
- **`@verdict-lang/runtime/postgres`** (browser-pure, driver-agnostic `PgQueryable`, optional `connect()` for `pg.Pool` client checkout with `finally release()`, `$1/$2` placeholders, `RETURNING *`, conditional `{ where }` updates/deletes, atomic `increment`, `findFirst`, `orderBy`, `LIMIT $k OFFSET $m`, plus advisory-locked durable `createPostgresRateLimiter`, `createPostgresIdempotencyStore`, `createPostgresAgentBudgetStore`, and `createPostgresApprovalStore`).
- **Injectable stores and verifiers in `VerdictAppOptions`**: pass `createRateLimiter`, `createIdempotencyStore`, `createAgentBudgetStore`, and `verifyApproval` backed by SQLite, Postgres, Redis, or KV. Store errors or an unconfigured `verifyApproval` on an endpoint calling `approval.verify(...)` fail closed (`500`).

## Schema migrations (`verdict migrate`) and build artifacts (`openapi.json`, `mcp-tools.ts`)

```bash
node packages/cli/dist/cli.js migrate app.vrd --from app.vrd.lock.json --dialect postgres --out migrations --name add_priority
```

- `verdict migrate` fails closed (exit `1`, no files written) on destructive changes (`drop_table`, `drop_column`, `alter_column`, `alter_invariant`, `drop_unique`, `drop_index`) unless `--allow-destructive` is passed.
- `verdict build` writes 6 artifacts: `server.ts`, `client.ts`, `schema.sql`, `verdict.json`, `openapi.json` (OpenAPI 3.1.0), and `mcp-tools.ts` (typed tool definitions and dispatcher excluding `@human_only` endpoints).

## Shadow audit for existing SaaS / web apps (`@verdict-lang/audit`)

Attach Verdict beside any existing backend (TypeScript, Python, Go, Ruby, PHP, etc.) without rewriting it:

```bash
# Import SQL (Postgres/Supabase RLS/SQLite/MySQL), Supabase database.types.ts, embedded SQLite/SQL DDL, Drizzle ORM, Prisma, OpenAPI, and routes (including Next.js App Router & Server Actions, SvelteKit +server.ts, and Supabase Edge Functions) into .verdict/
node packages/cli/dist/cli.js audit init ./my-saas

# Lock models, invariants, predicates, and fail-closed policies and wire policyLockFile into audit.manifest.json
node packages/cli/dist/cli.js audit lock ./my-saas

# Check specs, locks, source/schema SHA-256 drift, and newly added routes (human, json, sarif, or markdown)
node packages/cli/dist/cli.js audit check ./my-saas --strict --discover --format json
node packages/cli/dist/cli.js audit check ./my-saas --discover --format sarif

# Mark every declared endpoint in .verdict/app.vrd as verified and advance manifest hashes (fails closed on errors)
node packages/cli/dist/cli.js audit sync ./my-saas --mark-declared
```

See [examples/existing-saas-audit/](../examples/existing-saas-audit/README.md). Use `# @verdict-endpoint GET /path name` (or `//`, `/*`, `--`) to register routes in any language.

For GitHub Actions CI, copy [docs/ci/verdict-audit.yml](./ci/verdict-audit.yml) to `.github/workflows/verdict-audit.yml` in a target repository. The workflow uploads SARIF 2.1.0 findings to GitHub Code Scanning, writes the Markdown summary to `$GITHUB_STEP_SUMMARY`, and fails the job on errors or drift.

`verdict audit check` also emits heuristic static `auth_flow` and SQL security advisory warnings (`VRD-A201`..`VRD-A213`) for weak password hashing, insecure auth/session cookies, potential account enumeration, missing auth-route rate limits, OAuth/OIDC callbacks missing `state` or PKCE, unauthenticated `verify_jwt = false` Supabase Edge Functions, `NaN`-bypassable webhook replay checks, unguarded `process.env.*` secret comparisons (`Bearer undefined` bypass), overly permissive RLS policies (`USING (true)` / `WITH CHECK (true)` without `TO service_role`), SQL `SECURITY DEFINER`/privilege/token-expiry flaws, fail-open crypto/SSRF/webhook-idempotency guards, unverified or offline JWT decoding, raw query/filter interpolation and authenticated wildcard CORS, and unsafe payment SDK calls. Suppress an individual justified advisory warning with `// verdict-ignore VRD-A2xx: <reason>` (or `// verdict-ignore-file VRD-A2xx: <reason>` on lines 1 to 3); formal `VRD-E*` compiler errors can never be ignored. Pass `--no-auth-checks` (CLI) or `authChecks: false` (API / `verdict_audit` MCP tool) to disable all `auth_flow` checks. These advisory warnings are separate from formal compiler proofs. For a verified single-use token lifecycle paired with `@verdict-lang/runtime/auth` revocation and MFA hooks, see [examples/auth-token-flow/](../examples/auth-token-flow/README.md).

## Playground hosting

Default builds (`pnpm --filter @verdict-lang/playground build`) target static hosts with a 25 MiB per-file limit (such as Cloudflare Pages) using the builtin `QF_LIA` solver without bundling `z3-built.wasm`. Set `VITE_ENABLE_Z3=1` when building for hosts that allow larger WASM assets (for example Vercel) or local development with Z3 WASM. `packages/playground/index.html` no longer loads `z3-built.js` eagerly. Z3 WASM loads lazily only when enabled and selected or required on an `unknown` fallback. `public/_headers` and `vercel.json` provide the required COOP/COEP headers for Z3 WASM.
