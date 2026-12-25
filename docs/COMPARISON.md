# Comparison with related tools

| Tool | Primary focus | Verification timing | Agentic AI guardrails | Output |
|---|---|---|---|---|
| **Verdict** | Web backend logic, auth, PII, invariants, state machines, agentic defense | Compile time (static + Z3 SMT WASM) | Built in (`@untrusted`, `@human_only`, `@agent_allowed`, `@require_approval`, `@rate_limit`, `@egress_allow`) | Hono/Zod `server.ts`, typed `client.ts`, `schema.sql`, `verdict.json`, `openapi.json`, `mcp-tools.ts` |
| **AWS Cedar** | Fine-grained authorization policies | Policy validation + runtime eval | Policy rules only | Authorization decision library |
| **ZenStack / Supabase RLS** | Database access control policies | Runtime | No | ORM / PostgREST hooks |
| **Dafny** | General-purpose verified algorithms | Compile time (Z3) | No | C#, JS, Go, Python, Rust |
| **Rattle** | Systems programming down to x86-64 Linux | Compile time (AnTT) | No | x86-64 Linux binaries |
| **TypeScript + Zod** | Schema validation and developer ergonomics | Runtime (Zod) + structural types | No | JS/TS |

## When to use Verdict vs others

- Use **Verdict** when you want backend contracts, access policies, invariants, PII rules, and AI-agent guardrails checked before code runs, with a generated client for any web frontend.
- Pair **Verdict** with external runtime scanning (for example, OWASP ZAP, Nuclei, or external TLS/DNS scanners) to cover DNS, TLS ciphers, HTTP headers, exposed services, and live deployment drift that no compiler sees.
- Use **Cedar** if you already have a large backend and only want a standalone authorization engine.
- Use **Rattle** or **Verus** if you are writing low-level systems code, codecs, or OS components where memory layout and machine code proofs matter.
