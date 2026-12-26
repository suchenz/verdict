# @verdict-lang/cli

Command-line interface for Verdict (`.vrd`) backend specifications.

## Install / Quickstart

Run directly with `npx` (no global install needed):

```bash
npx --yes @verdict-lang/cli audit init .
```

Or add it as a devDependency:

```bash
npm install -D @verdict-lang/cli
```

## Commands

```bash
verdict init [dir] [--template minimal|saas|agent-api|workers] [--force]
verdict check <file> [--lock <lockfile>] [--solver auto|builtin|z3] [--format human|json]
verdict lock <file> [--out <lockfile>]
verdict diff <old> <new> [--format human|json|markdown] [--solver auto|builtin|z3] [--fail-on-widening]
verdict migrate <file> [--from <lockfile>] [--dialect sqlite|postgres] [--out <dir>] [--name <label>] [--allow-destructive] [--format human|json]
verdict build <file> [--out <dir>] [--lock <lockfile>] [--solver auto|builtin|z3] [--dialect sqlite|postgres] [--format human|json]
verdict import [--from <dir>] [--sql <file>...] [--prisma <file>] [--openapi <file>] [--exclude <path>...] [--out <dir>] [--force]
verdict audit init [dir] [--out <dir>] [--sql <file>...] [--prisma <file>] [--openapi <file>] [--exclude <path>...] [--discover-rpcs] [--force]
verdict audit lock [manifest|dir] [--out <lockfile>] [--solver auto|builtin|z3]
verdict audit check [manifest|dir] [--lock <lockfile>] [--solver auto|builtin|z3] [--strict] [--discover] [--discover-rpcs] [--no-auth-checks] [--no-pending] [--exclude <path>...] [--format human|json|sarif|markdown]
verdict audit sync [manifest|dir] [--endpoint <name>] [--mark-verified] [--mark-declared] [--discover] [--discover-rpcs] [--exclude <path>...] [--lock <lockfile>] [--solver auto|builtin|z3]
verdict mcp
verdict lsp [--solver auto|builtin|z3]
verdict ast <file>
```

Requires Node.js 22+.

## License

Apache-2.0. See the [Verdict repository](https://github.com/suchenz/verdict).
