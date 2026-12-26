# Verdict Language Specification (v0.8)

This document defines the syntax, verification contract, and diagnostic codes for Verdict (`.vrd`) in v0.8.

## 1. Modules and declarations

```text
Program      := ImportDecl* Declaration*
ImportDecl   := "import" StringLit
              | "import" "{" Ident ("," Ident)* ","? "}" "from" StringLit
Declaration  := Annotation* (ModelDecl | StateDecl | PredDecl | PolicyDecl | EndpointDecl | ExternFnDecl)
ExternFnDecl := "extern" "fn" Ident "(" ExternParamList? ")" ("->" TypeExpr)? ("requires" "{" Expr "}")*
ExternParam  := ("@allow_pii" | "@allow_untrusted")* Ident ":" TypeExpr
```

`from` is matched contextually inside `import` so local variables named `from` remain valid.

### Key constructs

- `model Name { ... }` — fields with optional `@pii`, `@secret`, `@untrusted`, `@ref(Target)`, `@unique`, `@index`, and `invariant { Expr }`. Model declarations also accept composite `@unique(["field1", "field2"])` and `@index(["field1", "field2"])` annotations (`VRD-E103` on unknown fields, `VRD-E105` on invalid/duplicate specs), emitted as SQL `UNIQUE` constraints and `CREATE INDEX IF NOT EXISTS` statements and captured in `spec-lock`.
- `state Model.field { From -> To1 | To2 }` — allowed state machine edges.
- `pred name(params) { BoolExpr }` — reusable non-recursive predicate expanded in both solvers and generated `server.ts`.
- `policy Model.action(actor, row, ...witnesses) { Expr }` — supports `read`, `create`, `debit`, `credit`, `write`, `delete`, and `reply`.
- `endpoint [GET|POST|PUT|PATCH|DELETE] name(...) [-> TypeExpr] [effects|requires|ensures]* { ... }`.
- `extern fn name(param: Type, ...) [-> ReturnType] [requires { Expr }]*` — typed external function boundary (TCB) for calling host integrations (Stripe, email, PDF, etc.). Supports declaration annotations `@readonly` (no side effects; suppresses `VRD-W511` and `@require_approval` gating) and `@pii_sink` (requires at least one `@allow_pii` parameter; suppresses automatic `@pii` propagation onto the return value), and parameter annotations `@allow_pii` and `@allow_untrusted` (`@secret`/`@allow_secret` are forbidden with `VRD-E301`). `effects` and `ensures` clauses are disallowed on `extern fn` (`VRD-E012`); `requires` expressions must be `Bool` (`VRD-E104`), are proved statically at call sites (`VRD-E402`), and are re-checked at runtime via `checkRequires` (`500`).
  - **Type restrictions (recursive across `List`, `Option`, and object fields):** `Model` (`VRD-E201`), `AuthUser` (`VRD-E105`), `Unknown` (`VRD-E104`), and `Null` (`VRD-E104`) cannot cross `extern fn` boundaries; project explicit scalar/object fields instead. Every parameter requires an explicit type annotation (`VRD-E104`).
  - **Taint and SMT semantics:** Return values are unconstrained in SMT. Leaf `String` and `Id` (and `Unknown`) positions in the return type carry `@untrusted` taint (propagated inside `List`, `Option`, and per-field on objects). Passing any `@secret` argument fails `VRD-E301`; passing `@pii` without `@allow_pii` fails `VRD-E302`; passing `@untrusted` without `@allow_untrusted` fails `VRD-E601`. If any argument carries `@pii` and the extern is not `@pii_sink`, the return value auto-inherits `@pii` taint.
  - **Effects, approvals, and transactions:** Calling `name(...)` from an endpoint requires `extern.<name>` in `effects { ... }` (`VRD-E510`). Non-`@readonly` calls mark the endpoint mutating, require a dominating `approval.verify({ ... })` guard on `@require_approval` endpoints (`VRD-E605`), and emit warning `VRD-W511` when called inside `transaction { ... }` because external side effects do not roll back on abort.
- `transaction { stmt* }` — block-scoped atomic execution compiled to `runInTransaction(options.db, async (txDb) => ...)`. Variables declared inside `transaction` do not leak outside (`VRD-E103`). Reading a model before `transaction` and calling `update` or `delete` on it inside emits `VRD-W401`.

## 2. Database operations and pagination

- `db.<Model>.get(id)` returns `Model` (404 at runtime if absent).
- `db.<Model>.find(id)` returns `Option<Model>` (requires null narrowing before member access, transition, or non-optional return; `VRD-E106`).
- `db.<Model>.findFirst(filter)` returns `Option<Model>` for an object-literal field filter (`VRD-E103`/`VRD-E104` on unknown/mismatched fields). Null narrowing binds filter equalities into SMT, returning an unnarrowed or unguarded result fails `VRD-E201`, and pre-transaction reads mutated in `transaction { ... }` warn `VRD-W401`.
- `db.<Model>.list(filter?, { limit?, offset?, orderBy? })` returns `List<Model>` (requires `VRD-E202` policy scoping and `VRD-E607` bounds `1 <= limit <= 100` / `offset >= 0` when specified). `orderBy` takes a non-empty object literal mapping declared model fields to `"asc"` or `"desc"` (`VRD-E103`/`VRD-E104`), sorted `NULLS LAST` before slicing.
- `db.<Model>.create(obj)` requires `db.write(Model)`, checks keys/types, invariants (`VRD-E401`), and `policy <Model>.create` (`VRD-E201`). Generated `CreateRecordInput<T>` makes `id` optional while keeping all other model fields required.
- `db.<Model>.update(id, patch)` requires `db.write(Model)`, validates keys (`VRD-E103`) and field types (`VRD-E104`), and emits conditional `{ where: { <field>: { in: [...] } } }` checks after `transition` statements (`409 Conflict` on race or illegal source state).
- `db.<Model>.increment(id, { field: delta })` requires `db.write(Model)` (not `db.read`), validates `Int` fields and deltas (`VRD-E103`, `VRD-E104`), rejects `@untrusted` deltas (`VRD-E601`), proves field invariants (`VRD-E401`), returns `{ updated: Bool }` (write-only, never exposing the row), and enforces `Model.debit ?? Model.write` when deltas may be negative or `Model.credit ?? Model.write ?? Model.debit` when deltas are provably non-negative (`VRD-E201`).
- `project(rows, ["id", "name"])` selects safe fields from `List<Model>`, stripping `@pii`/`@secret` taint from omitted fields.
- `http.<method>(...)` responses carry `@untrusted` taint. Pass derived values through `sanitize(value)` (accepting `unknown` and returning `String` at both compile time and runtime) before passing them to database writes, outbound HTTP calls, or approval guards (`VRD-E601`).
- `clock.now()` (Unix epoch ms) and `clock.nowSeconds()` (Unix epoch s) return trusted, untainted `Int` server timestamps requiring zero arguments (`VRD-E104` on args, `VRD-E103` on unknown method) and no `effects`. The verifier models each call as a fresh non-negative `Int` variable with per-unit monotonicity along each path.
- `approval.verify({ ... })` verifies a signed, single-use `x-verdict-approval` token bound to the endpoint, actor, and canonical hash of the provided object literal, returning an untainted `Bool` (`VRD-E103` on unknown method, `VRD-E104` on missing/non-object arg, `VRD-E601` on `@untrusted` values, `VRD-E301` on `@secret` values). Guards on `@require_approval` endpoints that rely on an unsigned boolean flag instead of `approval.verify(...)` emit warning `VRD-W605`.
- `@agent_allowed(scopes: [...], maxAmount: N, maxTotal: M, per: "1h")` allows only those named arguments (`VRD-E606`). When `maxTotal` or `per` is present, `maxTotal` must be a positive `Int`, `per` must be a positive duration string (`ms|s|m|h|d`), the endpoint must declare `amount: Int`, and `maxAmount <= maxTotal` when both are set. Generated handlers enforce the rolling agent budget (`403`) after `@idempotent` replay and `requires` checks.

## 3. Diagnostic codes

| Code | Category | Meaning |
|---|---|---|
| `VRD-E001`..`VRD-E003` | `syntax` | Lexer errors |
| `VRD-E010`..`VRD-E013` | `syntax` | Parser errors |
| `VRD-E020` | `syntax` | Circular module import |
| `VRD-E021` | `syntax` | Missing or unreadable imported module |
| `VRD-E101`..`VRD-E105` | `type` | Duplicate symbols, undefined refs, type mismatches, unknown `@ref` |
| `VRD-E106` | `type` | Unnarrowed `Option<T>` dereference after `db.<Model>.find(...)` or `db.<Model>.findFirst(...)` |
| `VRD-E107` | `type` | Recursive `pred` call cycle |
| `VRD-E201` | `access_control` | Single-record, relational multi-model, or `create` policy bypass |
| `VRD-E202` | `access_control` | Unscoped or under-filtered `db.<Model>.list(...)` leaking rows |
| `VRD-E301` | `pii` | `@secret` value leaked to log, egress, or response |
| `VRD-E302` | `pii` | `@pii` value leaked without `redact`, `anonymize`, or `project` omission |
| `VRD-E401` | `invariant` | Model field invariant violated on `create` or `update` |
| `VRD-E402` | `invariant` | Endpoint `ensures` postcondition violated at `return` |
| `VRD-E403` | `invariant` | Fail-closed incomplete verification (`unknown` solver result or path limit `> 32`) |
| `VRD-W401` | `invariant` | Warning when a model read before `transaction { ... }` is updated or deleted inside it (TOCTOU risk) |
| `VRD-E501`..`VRD-E504` | `state_machine` | Invalid state machine declaration or illegal transition |
| `VRD-E510` | `effect` | Undeclared side effect (including missing `extern.<name>`) |
| `VRD-W511` | `effect` | Warning when a non-`@readonly` `extern fn` is called inside `transaction { ... }` (external side effects will not roll back) |
| `VRD-E601`..`VRD-E606` | `agentic_security` | Prompt injection (`@untrusted`), `@rate_limit`, `@human_only`, SSRF, `@require_approval`, unbounded `@agent_allowed` |
| `VRD-W605` | `agentic_security` | Warning when a `@require_approval` guard relies on an unsigned boolean instead of `approval.verify({ ... })` |
| `VRD-E607` | `agentic_security` | Unbounded pagination (`limit` outside `[1, 100]` or negative `offset`) |
| `VRD-E701` | `spec_tamper` | Locked specification hash or rule changed compared to `--lock` lockfile |

## 4. Migrations, semantic diff, auth runtime, tooling, and build artifacts (v0.8)

- `verdict build` emits 6 artifacts: `server.ts`, `client.ts`, `schema.sql`, `verdict.json`, OpenAPI 3.1.0 `openapi.json` (`x-verdict-taint`, `writeOnly: true` for `@secret`, `x-verdict-guardrails`, optional `x-verdict-approval` header on `@require_approval` endpoints), and typed `mcp-tools.ts` (self-contained inline JSON Schemas excluding `@human_only` endpoints). When `extern fn` declarations are present, `server.ts` exports a `VerdictExterns` interface, requires `options.externs` in `createVerdictApp` (throwing on missing functions at startup), and wraps each host call with `createExternCaller` (strict Zod arg/return validation, `structuredClone` for container args, runtime `checkRequires` returning `500` on failure, and a 30s default timeout returning `502` on timeout or error).
- `verdict diff` / `verdict_diff` (`diffSpecs`) verifies `SpecLockFile.hash` integrity fail-closed, aligns parameters positionally, inlines predicates, and runs two-query SMT checks (`new && !old` for widening, `old && !new` for narrowing) across policies and invariants, plus structural diffs for state machines, taint annotations, endpoint guardrails, and `extern fn` declarations (`unchanged`, `equivalent`, `narrowing`, `widening`, `incomparable`, `added`, `removed`, `unknown`). For `extern fn`, adding a declaration or adding `@readonly`, `@pii_sink`, `@allow_pii`, or `@allow_untrusted` is `widening`; removing them is `narrowing`; signature/type changes are `incomparable`; and `requires` clauses are compared via SMT. With `--fail-on-widening`, exits `1` on `widening`, `incomparable`, `removed`, or `unknown`.
- `verdict migrate` / `verdict_migrate` (`diffSpecMigrations`) verifies `SpecLockFile.hash` SHA-256 integrity fail-closed, sanitizes SQL comments, and diffs two `spec-lock` snapshots (`0.8.0` emitted; `0.2.0` through `0.7.0` accepted) into SQLite or PostgreSQL DDL inside `BEGIN; ... COMMIT;`. Destructive operations (`drop_table`, `drop_column`, `alter_column`, `alter_invariant`, `drop_unique`, `drop_index`) fail closed unless `allowDestructive` / `--allow-destructive` is set. `spec-lock` also canonicalizes `extern fn` signatures, annotations, and `requires` under `spec.externFns` (`VRD-E701` on tampering).
- `verdict lsp` (`@verdict-lang/lsp`) serves zero-dependency LSP diagnostics, hover, completion, go-to-definition, document symbols, and quick fixes, and `verdict init --template minimal|saas|agent-api|workers` scaffolds verified project templates.
- `@verdict-lang/runtime/auth` provides browser-pure Web Crypto helpers for constant-time HMAC webhooks, signed single-use approval tokens (`signApprovalToken`, `verifyApprovalToken`, `createHmacApprovalVerifier`), API key hashing/resolution, and JWT/JWKS authentication.
