# @verdict-lang/mcp

Stdio Model Context Protocol (MCP) server exposing Verdict verification, code generation, spec-lock, semantic diffing, migration planning, shadow-audit, diagnostics, and bundled examples to AI coding agents.

## Tools

- `verdict_check`
- `verdict_build` (returns `serverTs`, `clientTs`, `schemaSql`, `verdictJson`, `openapiJson`, `mcpToolsTs`)
- `verdict_lock`
- `verdict_diff` (semantic SMT policy/invariant diffing plus structural state, taint, and guardrail checks)
- `verdict_migrate`
- `verdict_explain`
- `verdict_examples`
- `verdict_import`
- `verdict_audit`

Set `VERDICT_MCP_ROOT` to confine disk reads and relative `.vrd` imports via `realpathSync`.

## Usage

```bash
npx --yes --package @verdict-lang/mcp verdict-mcp
```

## License

Apache-2.0. See the [Verdict repository](https://github.com/suchenz/verdict).
