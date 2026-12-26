# Changelog

All notable changes to Verdict are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.1] - 2026-12-26

### Added
- Risk levels (`critical` / `high` / `medium` / `low` / `info`), `subcode` classification, `Risk summary`, Markdown `Risk` column, SARIF `security-severity`, and `--no-pending` (`hidePending`) triage filtering in `@verdict-lang/audit`, CLI, and MCP.
- 7 new static security checks: serverless in-memory `Map`/`Set` rate limiters (`VRD-A204`), spoofable `Origin`/`Referer` auth and query-string secret tokens (`VRD-A206`), sync URL validation beside DNS SSRF helper and `NaN`-bypassable numeric guards (`VRD-A210`), state-changing `GET` routes (`VRD-A212`), and PII/secret writes to server logs (`VRD-A214`, plus `verdict_explain` and `verdict-ignore` support).
- Cross-file helper tracking (`ProjectHelperIndex`) for shared auth/rate-limit/sanitizer utilities, multi-action Supabase Edge Function branch discovery (`inferredActions`), PostgREST exposed RPC discovery (`--discover-rpcs`, `discoverExposedPostgrestRpcs`), and file-level glob support in `--exclude` / `audit.manifest.json`.
- Policy-only lockfile `scope: "policy"` metadata in `spec-lock` for clear `VRD-E701` guidance, targeted `VRD-E010` parser hint for `@untrusted`/`@pii`/`@secret` on endpoint parameters, `verdict audit --help`, and automatic entry-file inference when MCP `verdict_check` receives `files` without `file`.

### Fixed
- SQL migration analysis in `@verdict-lang/audit`: PostgreSQL type-alias normalization (`TIMESTAMPTZ` / `timestamp with time zone`, `FLOAT8`, `DECIMAL`, `TEXT ARRAY`, etc.), static `DO $$ FOREACH ... EXECUTE format(...) $$` expansion for grants/revokes/alters/policies, table-level `REVOKE ALL` suppression for `VRD-A208`, and cross-file out-of-order `ALTER FUNCTION`/`REVOKE` reconciliation for same-day migration prefixes.
- Reduced false positives on `VRD-A212` (safe `Date.toISOString()`/`.getTime()`, numeric/calendar bounds, local sanitizer bindings while rejecting HTML-only sanitizers), `VRD-A105` (method-agnostic Supabase Edge Functions and clearer `"Route HTTP method mismatch"` messaging), `VRD-A208` (INSERT-only telemetry policies downgraded to `low`), and `VRD-A209` (triggers/RPCs/column grants separated by risk and `subcode`).
- `verdict audit sync --discover` now appends newly discovered SQL migrations to `schemaSources`, `--mark-declared` tracks `verificationSource: "declared"` separately from manually verified routes, and `runAuditCheck` shares a single `ProjectScanSnapshot` to cut redundant file scans.

## [0.8.0] - 2026-12-23

### Added
- Typed foreign-function interface `extern fn` (`@readonly`, `@pii_sink`, `@allow_pii`, `@allow_untrusted`, optional `-> ReturnType`, `requires { ... }`, endpoint `effects { extern.<name> }`, and `VRD-W511` warning for mutating externs inside `transaction { ... }`). Enforces recursive bans on `Model`/`AuthUser`/`Unknown`/`Null`, unconditional `@secret` blocking (`VRD-E301`), auto-inherited `@pii` unless `@pii_sink`, leaf-typed `@untrusted` via `fieldTaints`, eager `Model.read` checks, havoc SMT modeling, `fromExtern` approval-forgery protection, `VerdictExterns` codegen with browser-pure `createExternCaller` (`structuredClone`, Zod `.strip()`/`.strict()`, timeout, masked `502` errors), `trustedComputingBase` output in `verdict.json`, `spec-lock`/`verdict diff` governance, and LSP/MCP/VS Code support.
- Static `auth_flow` and SQL security advisory rules `VRD-A201`..`VRD-A213` in `@verdict-lang/audit` (weak password hashing, insecure auth cookies, account enumeration including password-reset divergence, missing auth-route rate limits, OAuth/OIDC missing `state`/PKCE and query-string code redirects, unauthenticated `verify_jwt = false` Edge Functions / weak `if (!apikey && !authHeader)` guards / `NaN`-bypassable webhook replay checks, unguarded `process.env.*` secret comparisons like `Bearer undefined`, permissive mutating RLS policies without `TO service_role`, SQL `SECURITY DEFINER` / column-grant / token-expiry checks in `sql-checks.ts`, fail-open crypto/SSRF/webhook idempotency checks, unverified JWT decode detection, raw SQL/PostgREST query interpolation, unsafe wildcard CORS on authenticated/credentialed endpoints, and unsafe payment SDK calls missing idempotency keys, using email-based Stripe customer lookup, or lacking route rate limiting). Includes SDK `extern fn` inference and stub emission in `app.vrd` (Stripe, Resend, SendGrid, SMTP, Twilio, OpenAI, Anthropic, Gemini, S3/R2). Supports `--no-auth-checks`, MCP `authChecks`, `verdict_explain`, and per-finding `// verdict-ignore VRD-A2xx: <reason>` directives.
- `verdict diff` / `verdict_diff` semantic policy diffing (two-query SMT equivalence + structural checks for state graphs, taint annotations, and endpoint guardrails).
- Trusted server clock (`clock.now()`, `clock.nowSeconds()`) and cryptographically bound `@require_approval` (`approval.verify(...)`, `x-verdict-approval` single-use HMAC-SHA256 tokens, `VRD-W605` warning on legacy unsigned booleans).
- `verdict audit lock`, `verdict audit sync --mark-declared`, `--format sarif|markdown` CI reporting, persisted `exclude` patterns in `audit.manifest.json`, and reusable GitHub Actions template [docs/ci/verdict-audit.yml](docs/ci/verdict-audit.yml).
- Browser-pure Supabase `database.types.ts` (`importSupabaseTypes`), Drizzle ORM (`importDrizzleSchema`), and embedded SQLite/SQL DDL (`extractEmbeddedSqlDdl` / `importEmbeddedSqlDdl`) importers in `@verdict-lang/audit`.
- Next.js Server Actions (`"use server"`), SvelteKit `+server.ts`, and Supabase Edge Functions (`Deno.serve` / `serve`) route discovery with per-handler inferred `Tables referenced` and `effects`, plus read-only Edge Function `GET` inference.
- Optional `isRevoked`, `requiredAmr`, and `requiredAcr` step-up hooks in `@verdict-lang/runtime/auth`, plus the verified reference spec `examples/auth-token-flow/`.
- Disconnected-component union-find partitioning in `solveLight` for wide tables, LSP quick fixes for `VRD-E103` (unquoted `State<...>` variants) and `VRD-E607` (unbounded pagination guards), and contextual `VRD-E103` hints in `ensures { ... }`.
- Zero-dependency `@verdict-lang/lsp` Language Server Protocol package with multi-file open-buffer overlay, live diagnostics, hover, completion, go-to-definition, document symbols, and quick-fix code actions (`VRD-E602`, `VRD-E106`, `VRD-E510`), plus the `verdict lsp [--solver auto|builtin|z3]` CLI subcommand.
- Upgraded `editor/vscode` extension configuration and TextMate grammar for Verdict LSP integration.
- `verdict init [dir] --template minimal|saas|agent-api|workers` project starter templates with zero-error, zero-warning verified specs.
- `openapi.json` and `mcp-tools.ts` output tabs and a rolling-budget preset in `@verdict-lang/playground`.
- Per-package `README.md` and `LICENSE` files, `.gitattributes`, `editor/vscode/.vscodeignore`, standardized npm publish metadata, hardened `.github/workflows/release.yml` gates, `.github/dependabot.yml`, and `CODE_OF_CONDUCT.md`.
- `spec-lock` `0.8.0` format with backwards compatibility for `0.2.0` through `0.7.0` lockfiles.

### Security
- Audit hardening across compiler, runtime, and tooling: fail-closed `runInTransaction` and runtime `assertStateTransition` conditional updates, fail-closed `SpecLockFile.hash` enforcement in `diffSpecs` and `diffSpecMigrations`, SSRF/redirect/IPv6/CGNAT/trailing-dot defenses in `createSafeHttpClient` and `createJwksVerifier`, constant-time HMAC/API-key verification, strict MCP/LSP/audit path and symlink confinement, bounded parser/loader/verifier resource limits, playground CSP/security headers, and SHA-pinned GitHub Actions workflows.
- Enforced `checkFetchedReadPolicies` in the verifier so `db.<Model>.get(...)` used only inside `guard` checks cannot bypass `read` policies (`VRD-E201`).
- Defaulted mutating policies (`create`, `write`, `delete`) fail-closed to `admin` when SQL RLS restricts mutations to `service_role`/`admin` or defines read-only policies, while preserving `TO <role>` clauses in `// RLS hint` comments and emitting `WARNING(verdict-audit)` for `USING (true)` outside `TO service_role`.
- Expanded `@pii`, `@secret`, and external provider string ID heuristics (hashed secrets/codes, Stripe resource IDs, webhook/messaging event IDs, and contact PII).
- Confined `manifest.rootDir` in `@verdict-lang/audit` and MCP (`confinedRoot` / `VERDICT_MCP_ROOT`) so audit manifests cannot escape the project root.
- Hardened LSP `ModuleResolver` with workspace root, symlink, and 2 MiB file confinement, plus header (`8 KiB`) and frame (`16 MiB`) size bounds.
- Neutralized comment and import injection in the `.vrd` emitter (`@verdict-lang/audit`).
- Added fail-closed `SpecLockFile.hash` SHA-256 integrity verification and SQL comment sanitization in `diffSpecMigrations`.
- Replaced backtracking regexes in `@verdict-lang/audit` importers with O(N) parsing and added directory and YAML depth caps.
- Rejected JWT tokens with unsupported `crit` headers, hardened `createJwksVerifier` (timeout, 256 KiB response cap, 64-key cap, `inflightRefresh` deduplication, non-sticky cold-start failures), and rejected empty `pepper` values (`500`).
- Expanded `isBlockedHostname` SSRF blocks (`metadata.google.internal`, `metadata.goog`, `metadata.google`, unbracketed IPv6, NAT64, multicast, and IPv4 `>= 224`).

### Fixed
- Preserved non-blocking checker errors alongside verifier policy checks instead of early-stopping before `VRD-E301`/`VRD-E302`.
- Fixed `singularizeWord` handling of `-zes`/`-ses` nouns (`sizes` -> `size`, `cases` -> `case`, `bases` -> `base`, `quizzes` -> `quiz`), filtered non-lifecycle enum fields (`snapshot`, `direction`, `action`, `result`, `bucket`, `cancelledBy`, `canceledBy`), and branched lifecycle `state` graphs to failure variants without exiting terminal normal states.
- Filtered non-migration SQL dumps, temp/backup SQL files, and DDL-free diagnostic scripts during automatic `audit init` discovery.
- `VerificationCache` now tracks `endpointSpan` so shifting lines above a failing endpoint re-verifies exact diagnostic line/column spans while preserving cache hits and rebasing `provedClaims` spans for passing endpoints.
- LSP server now replies with JSON-RPC `-32603` errors on malformed URIs or unhandled handler exceptions.

### Changed
- Upgraded devDependency `vitest` from `3.2.7` to `4.1.12` (clearing all `pnpm audit` advisories).

## [0.7.0] - 2026-12-20

### Added
- Browser-pure SQL schema migration planner `diffSpecMigrations` (`packages/compiler/src/migrate.ts`), `verdict migrate` CLI command, and `verdict_migrate` MCP tool with fail-closed blocking of destructive changes unless `--allow-destructive` is passed.
- Browser-pure `@verdict-lang/runtime/auth` Web Crypto helpers for constant-time HMAC webhook verification (`signHmacWebhook`, `verifyHmacWebhook`, `verifyStripeStyleWebhook`), peppered API key hashing and actor resolution (`hashApiKey`, `verifyApiKeyHash`, `createApiKeyActorResolver`), and JWT/JWKS authentication (`verifyJwt`, `createJwksVerifier`, `createJwtActorResolver`) with algorithm-confusion and SSRF protections.
- OpenAPI 3.1.0 (`openapi.json`) and typed AI agent tools (`mcp-tools.ts`) code generators wired into `generateArtifacts`, `verdict build`, and `verdict_build`, with strict exclusion of `@human_only` endpoints from tool definitions and dispatch.
- `spec-lock` v0.7.0 format with backwards compatibility for `0.2.0` through `0.6.0` lockfiles.

## [0.6.0] - 2026-12-20

### Added
- `@untrusted` taint on all `http.*` outbound response values and widened `sanitize(value: unknown): string` contract aligned between checker and runtime.
- `db.<Model>.findFirst(filter)` returning `Option<Model>` with SMT filter equality assumptions, policy enforcement (`VRD-E201`), null narrowing (`VRD-E106`), and `VRD-W401` TOCTOU tracking.
- Typed `orderBy` sorting (`"asc" | "desc"`, `NULLS LAST`, SQLi-safe column allowlisting) in `db.<Model>.list(filter, { limit, offset, orderBy })`.
- Field-level `@unique` / `@index` and composite model-level `@unique([...])` / `@index([...])` annotations generating SQL constraints and indexes (SQLite and PostgreSQL) and captured in `spec-lock`.
- Rolling agent budgets via `@agent_allowed(maxTotal, per)` (`VRD-E606`, `403` enforcement after `@idempotent` replay and `requires`).
- Durable SQLite (`createSqliteRateLimiter`, `createSqliteIdempotencyStore`, `createSqliteAgentBudgetStore`) and browser-pure advisory-locked PostgreSQL (`createPostgresRateLimiter`, `createPostgresIdempotencyStore`, `createPostgresAgentBudgetStore`) stores.
- Universal shadow-audit package `@verdict-lang/audit` with SQL, Prisma, OpenAPI, and multi-language route importers, drift detection (`VRD-A101`..`VRD-A105`), and `examples/existing-saas-audit/`.

## [0.5.0] - 2026-12-19

### Added
- `CreateRecordInput<T>` with optional `id` and strict required non-`id` fields, plus active-actor deduplication in generated handlers.
- Runtime state-machine guards (`assertStateTransition`, `409 Conflict`) and atomic conditional `{ where }` writes, plus `db.<Model>.update` key/type validation.
- Multi-file MCP resolution (`file`, virtual `files`, `solver`, `dialect`) with `.vrd`-only, size/count limits, and `VERDICT_MCP_ROOT` `realpathSync` confinement.
- Block-scoped `transaction { ... }` with `VRD-W401` TOCTOU warnings, `PgPoolClient` checkout/release, and injectable async `RateLimiter` / `IdempotencyStore` factories.
- Blind atomic `db.<Model>.increment(id, { field: delta })` with `policy <Model>.credit` / `debit`.
- Cross-platform CI (`ubuntu-latest` + `windows-latest`) with browser-purity and `SKILL.md` sync checks.

## [0.4.0] - 2026-12-18

### Added
- Multi-file `.vrd` module imports with diamond DAG deduplication and cycle detection (`VRD-E020`, `VRD-E021`).
- Reusable non-recursive predicates (`pred`, `VRD-E107`), bounded pagination (`VRD-E607`), incremental `VerificationCache`, and browser-pure `@verdict-lang/runtime/postgres` adapter.
- Fail-closed `VRD-E403` verification for `unknown` solver outcomes and `> 32` path limits.

## [0.3.0] - 2026-12-17

### Added
- Built-in zero-allocation `QF_LIA` solver with automatic Z3 WASM fallback and parity tests.
- Relational multi-model policies, `Option<T>` narrowing (`VRD-E106`), `create` policies, and `node:sqlite` runtime adapter (`@verdict-lang/runtime/sqlite`).

## [0.2.0] - 2026-12-16

### Added
- Pure-TS SHA-256 `spec-lock` anti-tampering (`VRD-E701`), `@verdict-lang/mcp` stdio server, and interactive browser playground with lazy Z3 WASM loading.

## [0.1.0] - 2026-12-15

### Added
- Initial Verdict language parser, type/taint checker, Z3 WASM verifier, Hono/Zod codegen, CLI, and core runtime helpers.
