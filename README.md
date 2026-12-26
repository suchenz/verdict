# Verdict

AI coding tools build working web apps fast, and attackers know it. Vibecoded backends tend to fail in the same predictable ways: missing ownership checks, wide-open Supabase RLS rules, leaked secret fields, broken webhook checks, and unbounded database queries.

If you ask an AI model to audit its own code, you usually end up in an endless loop. It spots a bug in one endpoint and skips the exact same mistake in ten others. When it fixes one issue, it breaks two more, or quietly weakens an auth check just to make an error disappear.

I built Verdict after spending more than a year building many web projects with AI. When I ran Verdict's audit against every single one of those projects, it found real problems in all of them. Even the apps that had already gone through multiple audit rounds with the latest AI models had bugs hiding inside.

The design draws on the idea behind Anthropic's Rattle: instead of trying to read every line an AI writes, you define strict rules and let a verifier reject anything that breaks them before the code ships. Rattle targets low-level x86-64 Linux programs. Verdict brings that same rule-first approach to everyday web backends.

Verdict does not solve every security problem. It will not stop a leaked `.env` file, a misconfigured cloud bucket, or a DDoS attack. What it does is take a big chunk of repetitive backend auditing off your plate so you can fix whole classes of bugs quickly and move on.

You do not have to learn `.vrd` syntax or run every command by hand. Pair Verdict's MCP server with the included agent skill ([skills/verdict/SKILL.md](skills/verdict/SKILL.md), mirrored at `.agents/skills/verdict/SKILL.md`), and your AI coding agent can audit existing apps, draft `.vrd` specs, run checks, and build verified backend code on its own. Your job stays simple: review the rules and lock them.

Try the live browser playground (runs the builtin `QF_LIA` verifier locally in your browser): [playground.verdict-lang.workers.dev](https://playground.verdict-lang.workers.dev).

## Two ways to use Verdict

You can run Verdict beside an app you already built, or use it to generate a verified backend from scratch.

### 1. Audit an existing project (no rewrite)

Already have a working app in Next.js, Supabase, Express, Hono, SvelteKit, FastAPI, Flask, or Go? Attach Verdict beside it in a `.verdict/` folder without rewriting your code.

It reads SQL (including Postgres and Supabase RLS policies), `database.types.ts`, embedded SQLite schemas, Drizzle, Prisma, and OpenAPI files. It discovers routes, Next.js Server Actions, SvelteKit `+server.ts` handlers, and Supabase Edge Functions, then warns you about common backend bugs: wide-open RLS rules (`USING (true)`), unauthenticated `verify_jwt = false` Edge Functions, weak password hashing, missing login rate limits, OAuth callbacks missing `state` or PKCE, broken `process.env` secret comparisons, raw query interpolation, unsafe webhook replay checks, and risky payment SDK calls. It also tracks SHA-256 hashes of your routes and schemas so you immediately see when code drifts out of sync.

#### Limitations of auditing existing projects

Know what this mode does and where it stops:

- Static code checks (`VRD-A201` through `VRD-A213`) are pattern-based heuristic warnings, not mathematical proofs. They catch common mistakes fast, occasionally trigger false positives (silence a justified one with `// verdict-ignore VRD-A2xx: <reason>`), and can miss unusual custom business-logic bugs.
- Formal compiler proofs (`VRD-E*`) verify the rules you mirror inside `.verdict/`. Verdict does not mathematically prove every line of your hand-written TypeScript, Python, or Go route handlers. Instead, it flags drift whenever your source files or schemas change so you know what needs another look.
- Automatic route discovery covers Next.js App Router and Server Actions, SvelteKit, Supabase Edge Functions, Express, Hono, FastAPI, Flask, and Go. If you use a custom router or another language (Ruby, PHP, Java), mark routes with a one-line comment tag such as `# @verdict-endpoint GET /path name`.
- Neither mode covers live infrastructure security. You still need separate checks for leaked `.env` secrets, cloud IAM permissions, DNS, TLS headers, DDoS protection, and browser XSS outside the generated client.

### 2. Build a new backend with Verdict (full guarantees)

Starting a fresh project? Describe your data models, permissions, and endpoints in short `.vrd` files, or let your AI agent write them through Verdict's MCP server while you review the rules.

Before any code runs, Verdict checks every path through each endpoint and stops the build if something fails. It blocks missing access checks, leaked `@secret` fields, unredacted `@pii` data, invalid state transitions, unbounded list queries, and broken numeric rules such as a balance going negative.

When verification passes, Verdict generates your backend files: a Hono/Zod `server.ts`, a zero-dependency typed `client.ts` (for React, Next.js, Vue, Svelte, or Astro), `schema.sql` (SQLite or PostgreSQL), `openapi.json`, a `verdict.json` proof certificate, and typed `mcp-tools.ts` for AI agents (with `@human_only` routes excluded).

Lock your rules with `verdict lock`. If an AI agent later tries to loosen a permission check or invariant to clear a build error, Verdict rejects the change and prints the exact security diff with `verdict diff`.

## Quickstart

You need Node.js 22+ and `pnpm`.

```bash
pnpm install
pnpm build
```

Audit an existing app:

```bash
node packages/cli/dist/cli.js audit init ./my-app
node packages/cli/dist/cli.js audit lock ./my-app
node packages/cli/dist/cli.js audit check ./my-app --strict --discover --format markdown
```

Start a new verified backend:

```bash
node packages/cli/dist/cli.js init my-api --template saas
node packages/cli/dist/cli.js check my-api/app.vrd --solver auto
node packages/cli/dist/cli.js lock my-api/app.vrd
node packages/cli/dist/cli.js build my-api/app.vrd --dialect postgres --out dist/my-api
```

Connect Verdict to Cursor, Claude Code, or another MCP-capable coding agent by running `node packages/cli/dist/cli.js mcp`, and point the agent to [AGENTS.md](AGENTS.md) and [skills/verdict/SKILL.md](skills/verdict/SKILL.md). To try Verdict in the browser, open [playground.verdict-lang.workers.dev](https://playground.verdict-lang.workers.dev) or run `pnpm --filter @verdict-lang/playground dev` locally.

## Share anonymized feedback

Verdict runs locally on your machine. It sends zero telemetry, source code, or project metadata anywhere.

If you want to help improve Verdict after scanning an existing app or building a new one, paste this prompt into your AI coding agent. It drafts a short, anonymized report that you review and post yourself to the [Verdict feedback issue form](https://github.com/suchenz/verdict/issues/new?template=feedback.yml).

```text
Prepare an anonymized feedback report about my recent Verdict run so I can review it and submit it to https://github.com/suchenz/verdict/issues/new?template=feedback.yml.

Include:
1. Mode (existing-project audit or new backend build), Verdict version, and generic stack (framework, ORM, database).
2. Counts of each diagnostic code triggered (VRD-E*, VRD-W*, VRD-A*).
3. Real bugs Verdict caught, suspected false positives, and bugs Verdict missed (described in generic terms).
4. Setup friction, confusing error messages, or missing framework/schema support.

Privacy rules (strict):
- Include zero source code snippets from my project.
- Include zero project, company, domain, repo, table, or column names.
- Replace specific file paths with generic patterns (for example, app/api/*/route.ts).
- Remove all secrets, tokens, URLs, emails, and personal data.

Output the report as concise Markdown ready to paste into the GitHub feedback form, and ask me to review it before posting.
```

## Technical details and documentation

Looking for solver architecture, all 15 v0.8 guarantees, diagnostic codes, benchmarks, and the full CLI reference? Read the [Technical Reference](docs/TECHNICAL.md).

- [Guide](docs/GUIDE.md)
- [Language specification](docs/SPEC.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Comparison](docs/COMPARISON.md)
- [Existing SaaS audit example](examples/existing-saas-audit/README.md)
- [Full-stack demo](examples/fullstack-demo/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [AI agent instructions](AGENTS.md) and [skill](skills/verdict/SKILL.md)
- [License (Apache 2.0)](LICENSE)
