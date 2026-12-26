# Verdict technical reference (v0.8)

A backend specification and verification language that catches authorization bugs, data leaks, broken invariants, cross-tenant list leaks, nullable dereferences, unbounded pagination, spec tampering, and agentic AI attack vectors before code runs.

Verdict (`v0.8`) targets any web frontend (React, Next.js, Vue, Svelte, Astro). You split models, reusable predicates, access policies, and endpoints across `.vrd` modules. A built-in zero-allocation `QF_LIA` solver verifies obligations in milliseconds with automatic fallback to Z3 WASM, failing closed (`VRD-E403`) on unproved paths. The compiler emits 6 artifacts: Hono/Zod `server.ts`, zero-dependency typed `client.ts`, `schema.sql` (SQLite or PostgreSQL), `verdict.json` proof certificate, OpenAPI 3.1 `openapi.json`, and typed AI agent `mcp-tools.ts` (excluding `@human_only` endpoints).

## Modular example (`examples/modular-saas/`)

```text
// models.vrd
model Org {
  id: Id
  name: String
}

model Membership {
  id: Id
  userId: Id
  @ref(Org) orgId: Id
  role: String
  active: Bool
}

model Project {
  id: Id
  @ref(Org) orgId: Id
  name: String
  status: State<Active | Archived>
}

// policies.vrd
import "./models.vrd"

pred isOrgMember(actor, membership, orgId) {
  actor.isActive && (actor.role == "admin" || (membership.userId == actor.id && membership.orgId == orgId && membership.active))
}

policy Project.read(actor, row, membership) {
  isOrgMember(actor, membership, row.orgId)
}

// app.vrd
import "./models.vrd"
import "./policies.vrd"

@rate_limit(max: 60, per: "1m")
endpoint GET listOrgProjects(actor: AuthUser, membershipId: Id, limit: Int, offset: Int)
  -> List<{ id: Id, orgId: Id, name: String, status: Project.status }>
  effects { db.read(Project), db.read(Membership) }
  requires { actor.isActive }
{
  let membership = db.Membership.get(membershipId)
  guard membership.userId == actor.id && membership.active else deny(403)
  guard limit >= 1 && limit <= 100 && offset >= 0 else deny(400)
  let projects = db.Project.list({ orgId: membership.orgId }, { limit: limit, offset: offset })
  return project(projects, ["id", "orgId", "name", "status"])
}
```

## Benchmarks (`pnpm bench`, `pnpm bench:stress`)

Measured on Node.js v22.23.1 (`solver: "builtin"`, mutating 1 of N endpoints with `VerificationCache`):

| Endpoints | Cold run (ms) | Warm incremental (ms) | Cache hit | Speedup | Codegen (ms) |
|---:|---:|---:|---:|---:|---:|
| 10 | 51.8 | 9.6 | 9/10 | 5.41x | 8.3 |
| 50 | 70.6 | 27.0 | 49/50 | 2.62x | 3.9 |
| 100 | 110.9 | 23.8 | 99/100 | 4.66x | 5.3 |

## Guarantees in v0.8

1. **Fail-closed soundness (`VRD-E403`).** Solver `unknown` outcomes and path-limit overflows (`> 32` paths) fail compilation instead of passing silently.
2. **Block-scoped atomic transactions (`transaction { ... }`, `VRD-W401`).** Compiles to `runInTransaction(...)` (in-memory snapshot rollback, SQLite `BEGIN IMMEDIATE`, PostgreSQL `PgPoolClient` checkout with `BEGIN`/`COMMIT`/`ROLLBACK` and `finally release()`). Transaction bindings stay inside the block (`VRD-E103`). Reading a model before a transaction and calling `update` or `delete` on it inside emits `VRD-W401`.
3. **Runtime state-machine enforcement (`409 Conflict`).** Generated handlers call `assertStateTransition(...)` before changing state fields and pass conditional `{ where: { <field>: { in: [...] } } }` checks to `update` and `delete`. `db.<Model>.update` also validates keys (`VRD-E103`) and field types (`VRD-E104`).
4. **Blind atomic numeric deltas (`increment` and `Model.credit`).** `db.<Model>.increment(id, { field: delta })` executes an atomic SQL delta, proves invariants (`VRD-E401`), returns `{ updated: Bool }` without exposing the row, and enforces `Model.debit ?? Model.write` for potentially negative deltas or `Model.credit ?? Model.write ?? Model.debit` for provably non-negative deltas.
5. **Reusable predicates (`pred`, `VRD-E107`).** Inlined cleanly into both solvers and emitted as typed helpers in `server.ts`, with cycle detection and spec-lock coverage.
6. **Strict `CreateRecordInput<T>`, `@unique`/`@index` DDL, and bounded ordered pagination (`VRD-E607`).** `db.<Model>.create(...)` accepts an optional `id` for auto-UUID generation while requiring all other fields without index signatures. Field- and model-level `@unique` and `@index` emit SQL `UNIQUE` constraints and `CREATE INDEX IF NOT EXISTS` statements and are frozen in `spec-lock`. `db.<Model>.list(filter, { limit, offset, orderBy })` proves `1 <= limit <= 100` and `offset >= 0`, validates `orderBy` columns (`NULLS LAST`), and emits bound `LIMIT`/`OFFSET` params in SQLite and PostgreSQL.
7. **Multi-file modules and confined MCP tools (`VRD-E020`, `VRD-E021`).** Browser-pure `loader.ts` and `compileWithResolver` resolve relative imports in topological order with diamond DAG deduplication. MCP tools accept `file`, `source`, virtual `files`, `solver`, and `dialect`, restrict disk reads to `.vrd` files, enforce module count and byte limits, and confine paths to `VERDICT_MCP_ROOT`.
8. **Access control, `findFirst`, list scoping, and null safety (`VRD-E106`, `VRD-E201`, `VRD-E202`).** Single-record, relational multi-model, `create`, and `increment` policies, scoped list queries, `db.<Model>.findFirst(filter)` with SMT filter assumptions and `VRD-W401` TOCTOU tracking, and flow-sensitive `Option<T>` narrowing after `find` and `findFirst`.
9. **PII/secret taint, durable stores, and agentic AI defense (`VRD-E301`..`VRD-E302`, `VRD-E601`..`VRD-E607`, `VRD-W605`).** Deep taint tracking blocks `@secret` leaks, unredacted `@pii`, and indirect prompt injection from `@untrusted` (including all `http.*` responses until passed through `sanitize(value: unknown): string`). Enforces terminating `guard` branches, SSRF/IPv6/CGNAT/userinfo allowlists (`@egress_allow`), `@rate_limit`, `@human_only`, cryptographically bound `@require_approval` via `approval.verify({ ... })` and `x-verdict-approval` tokens (warning `VRD-W605` on legacy unsigned boolean flags), and rolling agent budgets (`@agent_allowed(maxTotal, per)`). Provides a trusted server-side clock (`clock.now()`, `clock.nowSeconds()`). `VerdictAppOptions` accepts injectable async `createRateLimiter`, `createIdempotencyStore`, `createAgentBudgetStore`, and `verifyApproval` factories (fail-closed on store errors or missing approval verifier), with built-in durable SQLite and PostgreSQL implementations in `@verdict-lang/runtime/sqlite` and `@verdict-lang/runtime/postgres`.
10. **Spec-lock anti-tampering, semantic diff (`verdict diff`), and fail-closed migrations (`VRD-E701`, `verdict migrate`).** Pure-TS SHA-256 lockfiles freeze models, `@unique`/`@index` annotations, invariants, state graphs, predicates, policies, and endpoint security headers. v0.8 emits `0.8.0` lockfiles and accepts `0.2.0` through `0.7.0` lockfiles. `verdict diff` and `verdict_diff` compare lockfiles or `.vrd` specs semantically via `light-solver` + Z3 (`unchanged`, `equivalent`, `narrowing`, `widening`, `incomparable`, `added`, `removed`, `unknown` with decoded counterexamples), plus structural diffs for state machines, taint annotations, and endpoint guardrails (`--fail-on-widening`, `human|json|markdown`). `verdict migrate` and `verdict_migrate` verify lockfile SHA-256 integrity, diff lockfile snapshots into SQLite/PostgreSQL migrations, and block destructive operations unless `--allow-destructive` is passed.
11. **Browser-pure auth, approval tokens, and webhook verification (`@verdict-lang/runtime/auth`).** Web Crypto helpers for constant-time HMAC webhooks (`verifyHmacWebhook`, `verifyStripeStyleWebhook`), peppered API keys (`createApiKeyActorResolver`), single-use signed approval tokens bound to canonical argument hashes (`computeApprovalArgsHash`, `signApprovalToken`, `verifyApprovalToken`, `createHmacApprovalVerifier` backed by `createApprovalStore` / `createSqliteApprovalStore` / `createPostgresApprovalStore`), and JWT/JWKS verification (`verifyJwt`, `createJwksVerifier`, `createJwtActorResolver` with optional `isRevoked`, `requiredAmr`, and `requiredAcr` step-up hooks) with algorithm-confusion and SSRF protections.
12. **OpenAPI 3.1 and safe AI agent tools (`openapi.json`, `mcp-tools.ts`).** Every `verdict build` emits OpenAPI 3.1.0 with `x-verdict-taint` (`writeOnly: true` for `@secret`) and `x-verdict-guardrails`, plus self-contained `mcp-tools.ts` excluding `@human_only` endpoints from tool definitions and runtime dispatch.
13. **Language Server, VS Code extension, and starter templates (`@verdict-lang/lsp`, `editor/vscode`, `verdict init`).** Zero-dependency `verdict lsp` provides live multi-file diagnostics, hover, completion, go-to-definition, document symbols, and quick-fix code actions (`VRD-E103`, `VRD-E106`, `VRD-E510`, `VRD-E602`, `VRD-E607`) with workspace/symlink/frame confinement. The `editor/vscode` extension ships LSP integration and TextMate highlighting. `verdict init --template minimal|saas|agent-api|workers` scaffolds verified project starters.
14. **Universal shadow audit (`@verdict-lang/audit`).** Attach Verdict beside existing apps without rewriting them. Imports SQL (including Postgres/Supabase RLS `TO <role>`), Supabase `database.types.ts`, embedded SQLite/SQL DDL, Drizzle ORM, Prisma, and OpenAPI schemas; discovers Next.js App Router & Server Actions (`"use server"`), SvelteKit `+server.ts`, Supabase Edge Functions, exposed PostgREST RPCs (`--discover-rpcs`), Express/Hono, FastAPI/Flask, and Go routes with per-handler inferred `effects` and SDK `extern fn` stub emission (Stripe, Resend, SendGrid, SMTP, Twilio, OpenAI, Anthropic, Gemini, S3/R2); locks policies (`audit lock`); detects drift (`VRD-A101`..`VRD-A105`); reports static `auth_flow` and SQL advisories (`VRD-A201`..`VRD-A214`, with `critical`/`high`/`medium`/`low`/`info` risk levels, `--no-pending` triage filtering, and `// verdict-ignore VRD-A2xx: <reason>` suppression); and emits SARIF 2.1.0 and Markdown CI summaries (see [ci/verdict-audit.yml](ci/verdict-audit.yml)).
15. **Typed external functions (`extern fn` and `VerdictExterns`, `VRD-W511`).** Declare host integrations (Stripe, email, PDF) with `@readonly`, `@pii_sink`, `@allow_pii`, `@allow_untrusted`, and `requires` clauses. Recursive bans keep `Model`, `AuthUser`, `Unknown`, and `Null` out of extern signatures; `String`/`Id` returns carry `@untrusted` taint; non-`@readonly` calls inside `transaction { ... }` warn `VRD-W511`; `spec-lock` and `verdict diff` track extern contracts; and generated `server.ts` exports `VerdictExterns` wrapped in `createExternCaller` (Zod validation, runtime `requires`, 30s timeout).

## Developer CLI and build commands

Requires Node.js 22+. Published npm users can run `npx --yes @verdict-lang/cli <command>` instead of `node packages/cli/dist/cli.js <command>`. Contributing from source also requires pnpm.

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
pnpm demo
pnpm bench
pnpm bench:stress

# Check a multi-file modular spec (auto uses builtin QF_LIA first, falls back to Z3)
node packages/cli/dist/cli.js check examples/modular-saas/app.vrd --solver auto

# Lock, verify, and semantically diff specs against agent tampering
node packages/cli/dist/cli.js lock examples/org-projects/app.vrd
node packages/cli/dist/cli.js check examples/org-projects/app.vrd --lock examples/org-projects/app.vrd.lock.json
node packages/cli/dist/cli.js diff examples/org-projects/app.vrd.lock.json examples/org-projects/app.vrd --format markdown --fail-on-widening

# Build for SQLite or PostgreSQL (fails closed on errors)
node packages/cli/dist/cli.js build examples/modular-saas/app.vrd --dialect postgres --out dist/modular-saas

# Generate fail-closed SQL schema migrations from spec-lock diffs
node packages/cli/dist/cli.js migrate examples/modular-saas/app.vrd --from examples/modular-saas/app.vrd.lock.json --dialect postgres --out migrations --name init

# Audit an existing SaaS or web app without rewriting it (SQL, Supabase types, embedded SQLite, Drizzle, Prisma, OpenAPI, multi-language routes)
node packages/cli/dist/cli.js audit init examples/existing-saas-audit
node packages/cli/dist/cli.js audit lock examples/existing-saas-audit
node packages/cli/dist/cli.js audit check examples/existing-saas-audit --strict --discover --format markdown
node packages/cli/dist/cli.js audit check examples/existing-saas-audit --discover --format sarif

# Scaffold a verified starter project
node packages/cli/dist/cli.js init my-api --template minimal|saas|agent-api|workers

# Run the native LSP server for editors and VS Code
node packages/cli/dist/cli.js lsp --solver auto

# Run the native MCP stdio server for AI coding agents
node packages/cli/dist/cli.js mcp

# Start the interactive browser playground (lazy Z3 WASM + incremental cache)
pnpm --filter @verdict-lang/playground dev
```

## Related docs

- [README](../README.md)
- [Guide](GUIDE.md)
- [Language specification](SPEC.md)
- [Threat model](THREAT_MODEL.md)
- [Comparison](COMPARISON.md)
- [GitHub Actions audit workflow](ci/verdict-audit.yml)
