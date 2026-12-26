# @verdict-lang/audit

Universal shadow-audit, schema/route importers, drift detection, and static security advisories for existing SaaS and web applications without rewriting them.

## Features

- Schema importers for SQL (`CREATE TABLE`, PostgreSQL/Supabase RLS with `TO <role>`, SQLite, MySQL), Supabase `database.types.ts`, embedded SQLite/SQL DDL, Drizzle ORM, Prisma schemas, and OpenAPI 3.x/Swagger 2.0 specs.
- Route discovery for Next.js App Router and Server Actions (`"use server"`), SvelteKit `+server.ts`, Supabase Edge Functions, Express/Hono, FastAPI/Flask, Go, and multi-language `# @verdict-endpoint` directives, with per-handler inferred `effects` and SDK `extern fn` stub emission.
- Manifest SHA-256 tracking for source files and schemas (`VRD-A101`..`VRD-A105`), `audit lock`, `--mark-declared`, and SARIF 2.1.0 / Markdown CI reports.
- Heuristic static `auth_flow` and SQL security advisory checks (`VRD-A201`..`VRD-A213`), suppressible per finding with `// verdict-ignore VRD-A2xx: <reason>`.

## License

Apache-2.0. See the [Verdict repository](https://github.com/suchenz/verdict).
