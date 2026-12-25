# Existing SaaS Shadow Audit Example

This fixture demonstrates attaching Verdict to an existing mixed-stack SaaS (PostgreSQL/Supabase SQL + TypeScript routes + Python billing handler) without rewriting any application code.

## Layout

- `db/schema.sql` — existing database DDL and RLS policy hint.
- `src/routes/projects.ts` — existing TypeScript router handlers.
- `api/billing.py` — existing Python handler annotated with `@verdict-endpoint`.
- `.verdict/models.vrd`, `.verdict/policies.vrd`, `.verdict/policies.vrd.lock.json` — locked domain models and fail-closed policies.
- `.verdict/app.vrd` — verified Verdict shadow specs matching each real handler.
- `.verdict/audit.manifest.json` — source/schema SHA-256 drift manifest.

## Commands

```bash
# Run strict shadow-audit verification with route discovery
node ../../packages/cli/dist/cli.js audit check . --strict --discover

# JSON output for CI pipelines or AI coding agents
node ../../packages/cli/dist/cli.js audit check . --strict --discover --format json
```
