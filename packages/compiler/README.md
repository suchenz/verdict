# @verdict-lang/compiler

Browser-pure compiler, formal verifier, spec-lock engine, semantic policy differ, schema migration planner, and code generator for Verdict (`.vrd`) backend specifications.

## Main API

- Parsing and module loading: `tokenize`, `parse`, `loadProgram`, `compileAndCheck`, `compileWithResolver`.
- Checking and verification: `checkProgram`, `verifyProgram`, `createVerificationCache` (exact-span safe), `solveLight`, `configureZ3`, `shutdownZ3`.
- Anti-tampering, diffing, and migrations: `extractSpecLock`, `parseSpecLock`, `verifySpecLock`, `diffSpecs`, `formatSpecDiffHuman`, `formatSpecDiffMarkdown`, `diffSpecMigrations`.
- Code generation: `generateArtifacts`, `generateOpenApiJson` (OpenAPI 3.1.0), `generateMcpToolsTs` (typed tool definitions and dispatcher excluding `@human_only` endpoints), and typed `extern fn` / `VerdictExterns` host boundaries.

Contains zero `node:*` imports and runs identically in Node.js, browsers, and edge runtimes.

## License

Apache-2.0. See the [Verdict repository](https://github.com/suchenz/verdict).
