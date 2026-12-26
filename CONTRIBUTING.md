# Contributing to Verdict

Thank you for helping improve Verdict.

## Local setup

Requires Node.js 22+ and pnpm.

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
```

## Expectations

- Keep `strict: true` and `noUncheckedIndexedAccess: true` clean across every package.
- Avoid `as any`, `eval`, `new Function`, and raw SQL/HTML string concatenation.
- Keep `@verdict-lang/compiler` free of `node:*` imports so the browser playground stays self-contained.
- Every new diagnostic code (`VRD-E...`) needs a negative test proving the vulnerable case fails, plus a positive test showing the fixed case passes.
- Do not weaken existing `policy`, `invariant`, or agentic guardrail rules in `examples/`.

## Pull requests

1. Open an issue describing the bug or language change.
2. Add tests covering positive and negative cases.
3. Confirm `pnpm build`, `pnpm typecheck`, and `pnpm test` exit 0.
