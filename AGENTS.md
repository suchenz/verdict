# Working with Verdict

Verdict (`.vrd`, v0.8) is a compile-time verified web backend specification language. Read [skills/verdict/SKILL.md](skills/verdict/SKILL.md) before authoring or editing `.vrd` files, and consult [docs/SPEC.md](docs/SPEC.md) for the exact grammar.

## Commands

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
pnpm demo
pnpm bench
pnpm bench:stress

node packages/cli/dist/cli.js check <file.vrd> --solver auto --format json
node packages/cli/dist/cli.js check <file.vrd> --lock <file.vrd.lock.json> --format json
node packages/cli/dist/cli.js build <file.vrd> --dialect postgres --out <dir>
node packages/cli/dist/cli.js lock <file.vrd>
node packages/cli/dist/cli.js mcp
```

## Workspace Layout

- `packages/compiler` — lexer, parser, checker, `light-solver`, Z3 WASM wrapper, verifier, `spec-lock`, module `loader`, incremental `cache`, `migrate`, `openapi`, `agent-tools`, and codegen (browser-pure).
- `packages/runtime` — core runtime helpers (`createMemoryDb`, `canonicalJson`, `createIdempotencyStore`, `createRateLimiter`, `createAgentBudgetStore`, `createSafeHttpClient`, `redact`, `anonymize`, `sanitize`), `./auth` (browser-pure Web Crypto HMAC/API keys/JWT/JWKS), `./sqlite` (`node:sqlite` DB and durable rate-limit/idempotency/budget stores), and `./postgres` (browser-pure DB and advisory-locked durable stores).
- `packages/audit` — universal shadow-audit, schema/route importers, and drift detection (`verdict import`, `verdict audit`).
- `packages/cli` — `verdict` CLI (`init`, `check`, `build`, `lock`, `diff`, `migrate`, `import`, `audit`, `lsp`, `mcp`, `ast`).
- `packages/lsp` — stdio Language Server Protocol server with no external LSP-framework dependencies (`verdict lsp`).
- `packages/mcp` — stdio MCP server exposing `verdict_check`, `verdict_build`, `verdict_lock`, `verdict_diff`, `verdict_migrate`, `verdict_explain`, `verdict_examples`, `verdict_import`, `verdict_audit`.
- `packages/playground` — Vite + React browser UI with lazy Z3 loading and incremental cache.
- `examples/` — 6 verified reference specs including runnable `fullstack-demo`.
- `docs/` — `GUIDE.md`, `SPEC.md`, `THREAT_MODEL.md`, `COMPARISON.md`.
- `scripts/` — `bench.mjs` and `stress-bench.mjs`.
- `.agents/skills/verdict/` — workspace-discovered Antigravity skill (kept in sync with `skills/verdict/`).

## Rules for agents

- Never weaken a `policy`, `pred`, `invariant`, `requires`, `ensures`, or security annotation to silence a check.
- Always fix `VRD-E403` (fail-closed incomplete verification) instead of bypassing it.
- Wrap multi-write mutations in `transaction { ... }`, bound pagination (`1 <= limit <= 100`, `offset >= 0`), and keep `*.lock.json` untouched without human approval.
- Keep `packages/compiler/src/*`, `packages/runtime/src/index.ts`, `packages/runtime/src/postgres.ts`, and `packages/runtime/src/auth.ts` free of `node:*` imports.
- Keep `pnpm build`, `pnpm typecheck`, `pnpm test`, `pnpm demo`, `pnpm bench`, and `pnpm bench:stress` green before committing.
