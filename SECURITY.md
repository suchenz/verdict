# Security Policy

Verdict is a v0.8 developer-tooling project. Do not rely on it as your sole security control in high-risk production systems. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the exact scope and trusted base.

## Reporting a vulnerability

If you find a soundness bug (vulnerable `.vrd` code accepted without error), a compiler crash, a runtime bypass in `@verdict-lang/runtime`, or a playground issue:

- Do not open a public issue with a working exploit against downstream deployments.
- Use GitHub Private Vulnerability Reporting under the repository's **Security** tab (`Security advisories -> Report a vulnerability`). Repository maintainers enable this feature before public launch.
- Include the minimal `.vrd` snippet, Verdict version, solver mode (`auto`, `builtin`, or `z3`), expected diagnostic code, and actual output.

## Supported versions

| Version | Supported |
|---|---|
| `0.8.x` | Yes |
