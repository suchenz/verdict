# @verdict-lang/lsp

Stdio Language Server Protocol (LSP) server for Verdict (`.vrd`) backend specifications with no external LSP-framework dependencies (depends only on `@verdict-lang/compiler`).

## Usage

```bash
verdict lsp [--solver builtin|auto|z3]
```

Or run the standalone binary directly:

```bash
verdict-lsp --stdio --solver builtin
```

## Capabilities

- Live diagnostics with counterexamples and fix hints (including multi-file open-buffer overlays without saving to disk)
- Hover docs for `model`, `pred`, `extern fn`, `endpoint`, `clock`, `approval`, and `@annotations`
- Context-aware completion after `@`, `db.`, `db.<Model>.`, and `<var>.`
- Go-to-definition across imported `.vrd` files
- Document symbols (models with field children, states, policies, predicates, extern functions, endpoints)
- Quick-fix code actions for `VRD-E103`, `VRD-E106`, `VRD-E510`, `VRD-E602`, and `VRD-E607`

## License

Apache-2.0. See the [Verdict repository](https://github.com/suchenz/verdict).
