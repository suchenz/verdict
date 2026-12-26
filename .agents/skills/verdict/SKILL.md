---
name: verdict
description: Write, check, lock, migrate, build, and fix Verdict (.vrd) v0.8 backend specifications with multi-file modules, reusable pred, block-scoped atomic transactions, blind increment with Model.credit, runtime 409 state-machine guards, findFirst, orderBy, @unique/@index DDL, HTTP @untrusted taint, @agent_allowed(maxTotal, per) rolling budgets, durable SQLite/Postgres stores, @verdict-lang/runtime/auth (HMAC/API keys/JWT/JWKS), OpenAPI 3.1 + mcp-tools.ts codegen, bounded pagination, builtin QF_LIA + Z3 verification, LSP server (verdict lsp), starter templates (verdict init --template), and multi-file MCP tools.
license: Apache-2.0
---

# Verdict (v0.8)

Verdict compiles single- and multi-file `.vrd` specs into verified Hono/Zod servers (`server.ts`), zero-dependency typed clients (`client.ts`), SQL DDL (`schema.sql` for SQLite or PostgreSQL), `verdict.json` proof certificates, OpenAPI 3.1.0 (`openapi.json`), and typed AI agent tool dispatchers (`mcp-tools.ts`, excluding `@human_only` endpoints).

## Agent loop

1. Organize larger apps into `models.vrd`, `policies.vrd` (shared `pred` + `policy`), and `app.vrd` (endpoints importing them).
2. Prefer MCP tools (`verdict_check`, `verdict_build`, `verdict_lock`, `verdict_diff`, `verdict_migrate`, `verdict_explain`, `verdict_examples`, `verdict_import`, `verdict_audit`) when connected. Pass `file` for disk multi-file specs, `files` for virtual module maps, `solver` (`auto`, `builtin`, `z3`), and `dialect` (`sqlite`, `postgres` on `verdict_build` and `verdict_migrate`). Or run:
   ```bash
   node packages/cli/dist/cli.js check <file.vrd> --solver auto --format json
   ```
   Pass `--lock <file.vrd.lock.json>` when a lockfile exists (`0.2.0` through `0.8.0` lockfiles accepted). Use `verdict diff <old> <new> [--format human|json|markdown] [--solver auto|builtin|z3] [--fail-on-widening]` for semantic policy/invariant diffs with counterexamples, `verdict migrate <file.vrd> --from <lockfile> --dialect sqlite|postgres --out <dir>` for fail-closed schema migrations, `verdict init [dir] --template minimal|saas|agent-api|workers` for verified project starters, and `verdict lsp [--solver auto|builtin|z3]` for editor LSP integration.
   For existing SaaS or web apps (any language/framework), run shadow-audit mode without rewriting the backend:
   ```bash
   node packages/cli/dist/cli.js audit init <app-dir> [--exclude "scripts/*.sql"]
   node packages/cli/dist/cli.js audit lock <app-dir>
   node packages/cli/dist/cli.js audit check <app-dir> --strict --discover --no-pending --discover-rpcs --format json
   node packages/cli/dist/cli.js audit sync <app-dir> --discover --mark-declared
   ```
   `--exclude` supports exact names, directory prefixes, and file globs (`*`, `**`, `?`). `--mark-declared` records `verificationSource: "declared"` (reported separately from manual `--mark-verified` endpoints as `declared-only`). When extending a project whose `models.vrd`/`policies.vrd` are frozen by `policyLockFile`, put supplemental hand-authored models in a separate `.vrd` module imported by `app.vrd` or ask a human reviewer to re-run `verdict audit lock`.
3. Never weaken a `policy`, `pred`, `invariant`, `@pii`, `@secret`, `@untrusted`, `@ref`, `@unique`, `@index`, `@rate_limit`, `@human_only`, `@require_approval`, `@agent_allowed`, or `@egress_allow` rule.
4. Fix `VRD-E403` by simplifying branching or running `--solver z3`. Bound list pagination (`limit >= 1 && limit <= 100 && offset >= 0`) and pass declared fields with `"asc"`/`"desc"` in `orderBy`. Put `db.<Model>.get`/`find`/`findFirst`, guards, updates, and `return` inside `transaction { ... }` to avoid `VRD-W401`. Use `db.<Model>.increment(id, { field: delta })` with `policy <Model>.credit` for write-only cross-tenant numeric deltas. Pass `http.*` and `extern fn` `String`/`Id` returns through `sanitize(...)` before writes or outbound calls (`VRD-E601`). Use `extern fn` (with `@readonly`, `@pii_sink`, `@allow_pii`, `@allow_untrusted`, and `requires`) for host integrations, declare `extern.<name>` in `effects { ... }` (`VRD-E510`), keep mutating extern calls outside `transaction { ... }` (`VRD-W511`), and wire `options.externs` (`VerdictExterns`) in `createVerdictApp`. Use `clock.now()` / `clock.nowSeconds()` for trusted server timestamps instead of accepting caller-supplied time. On `@require_approval` endpoints, use `guard approval.verify({ ... }) else deny(403)` bound to sensitive arguments instead of unsigned boolean flags (`VRD-W605`).
5. Generated `server.ts` enforces state transitions at runtime with `assertStateTransition` and conditional `{ where: { <field>: { in: [...] } } }` (`409 Conflict`). `CreateRecordInput<T>` keeps `id` optional while requiring all other fields. Pass `createRateLimiter`, `createIdempotencyStore`, `createAgentBudgetStore`, and `verifyApproval` in `VerdictAppOptions` for durable SQLite/PostgreSQL stores (`@verdict-lang/runtime/sqlite`, `@verdict-lang/runtime/postgres`) and signed single-use approval verification (`createHmacApprovalVerifier`). Use `@verdict-lang/runtime/auth` for Web Crypto HMAC webhooks, approval tokens, API keys, and JWT/JWKS actor resolvers (including `isRevoked`, `requiredAmr`, and `requiredAcr` hooks on `createJwtActorResolver`).
6. Run `verdict build` (with `--dialect postgres` for PostgreSQL DDL) once `ok` is `true` and `errorCount` is `0`.

## Diagnostic map

- `VRD-E001`..`VRD-E013` — lexer and parser errors.
- `VRD-E020` / `VRD-E021` — circular, missing, non-`.vrd`, or out-of-root module import.
- `VRD-E101`..`VRD-E105` — duplicate symbols, undefined refs, type mismatches (including `findFirst`, `orderBy`, `update`, and `increment`), invalid `@ref`/`@unique`/`@index`.
- `VRD-E106` — unnarrowed `Option<T>` after `db.<Model>.find(...)` or `db.<Model>.findFirst(...)`.
- `VRD-E107` — recursive `pred` cycle.
- `VRD-E201` / `VRD-E202` — access control bypass (`get`, `find`, `findFirst`, `create`, `increment` with `credit`/`debit`, relational chains, `list`).
- `VRD-E301` / `VRD-E302` — `@secret` or `@pii` leak.
- `VRD-E401` / `VRD-E402` — invariant or `ensures` counterexample.
- `VRD-E403` — fail-closed incomplete verification (`unknown` or `> 32` paths).
- `VRD-W401` — warning for pre-transaction read mutated inside `transaction { ... }` (TOCTOU risk).
- `VRD-E501`..`VRD-E504` / `VRD-E510` — state machine or effect error (including missing `extern.<name>`).
- `VRD-W511` — warning when a non-`@readonly` `extern fn` is called inside `transaction { ... }` (external side effects do not roll back).
- `VRD-E601`..`VRD-E607` — agentic security violations (`@untrusted`, `@rate_limit`, `@human_only`, SSRF, `@require_approval`, unbounded `@agent_allowed`, unbounded pagination).
- `VRD-W605` — warning for `@require_approval` guard using an unsigned boolean flag instead of `approval.verify({ ... })`.
- `VRD-E701` — spec-lock anti-tampering failure.
- `VRD-A101`..`VRD-A105` — shadow-audit drift errors/warnings (`sourceFile` changed, schema changed, pending/missing mapping, unmapped `.vrd` endpoint, newly discovered route or HTTP method mismatch; use `--no-pending` to suppress individual pending `VRD-A103` reminders while keeping coverage counts, and `--discover-rpcs` to include exposed public PostgREST `/rpc/<fn>` functions; method-agnostic Supabase Edge Functions avoid false `VRD-A105` mismatches).
- `VRD-A201`..`VRD-A214` — advisory static security warnings in `@verdict-lang/audit` with optional `risk` (`critical`/`high`/`medium`/`low`/`info`) and `subcode` triage fields (sorted by severity and risk; SARIF emits `properties["security-severity"]`): weak password hashing, insecure auth cookies, account enumeration, missing auth route rate limits and serverless in-memory `Map`/`Set` rate limiters, OAuth callback missing `state`/PKCE, unauthenticated `verify_jwt = false` Edge Functions / webhook replay `NaN` bypass / spoofable `Origin`/`Referer` auth bypass / query-string secrets, unguarded `process.env.*` secret comparisons like `Bearer undefined`, permissive RLS `USING (true)` (mutations/reads `high`, INSERT-only `low`), SQL `SECURITY DEFINER`/privilege clobbering/`@secret` exposure/token-expiry flaws (static `DO $$ ... $$` `REVOKE`/`CREATE POLICY`/`DROP POLICY`, PG type aliases, and cross-file out-of-order `ALTER`/`REVOKE` supported), fail-open crypto/SSRF (including sync URL checks beside DNS SSRF guards)/webhook-idempotency guards/`NaN` numeric guards (`<= 0`/`< 0` without `Number.isFinite`/`isNaN`), unverified or offline JWT decoding, raw query/filter interpolation (safe `Date.toISOString()`, local `const` sanitizers, cross-file helpers, and numeric/calendar bounds allowed), authenticated wildcard CORS, state-changing `GET` handlers, unsafe payment SDK calls (missing idempotency keys, email-based Stripe customer lookups, unthrottled routes or action branches), and PII/secret values written to server logs (`VRD-A214`). Suppress per finding with `// verdict-ignore VRD-A2xx: <reason>` or `-- verdict-ignore VRD-A20x: <reason>` or disable with `--no-auth-checks`; emit CI reports with `--format sarif|markdown`.

## Feedback reports (opt-in only)

Never auto-send, upload, or transmit diagnostics, source code, or reports anywhere. Only when the user explicitly asks to draft feedback for Verdict after a scan or build, generate a concise, anonymized Markdown report containing the mode (existing-project audit or new build), Verdict version, generic stack (framework, ORM, database), counts per diagnostic code (`VRD-E*`, `VRD-W*`, `VRD-A*`), real catches, suspected false positives, missed checks, and UX friction. Exclude all user source code, project/company/domain/repo names, table or column names, secrets, URLs, emails, and PII, and replace file paths with generic patterns (such as `app/api/*/route.ts`). Ask the user to review the report and share the submission link: `https://github.com/suchenz/verdict/issues/new?template=feedback.yml`.
