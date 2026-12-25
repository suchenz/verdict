# Verdict Editor Extension

Syntax highlighting, comment toggling, bracket matching, and LSP integration for `.vrd` specifications.

## Features

- TextMate grammar with keywords (`import`, `from`, `pred`, `extern`, `fn`, `transaction`), built-ins (`db`, `http`, `log`, `clock`, `approval`, `sanitize`, `redact`, `anonymize`, `project`), and `Option`
- Live diagnostics with counterexamples and fix hints via `verdict lsp`
- Multi-file open-buffer verification without saving imported files to disk
- Hover documentation, context-aware completion (`@`, `db.`, `db.<Model>.`, `<var>.`), go-to-definition, document symbols, and quick-fix code actions (`VRD-E103`, `VRD-E106`, `VRD-E510`, `VRD-E602`, `VRD-E607`)

## VS Code & Cursor

Copy or symlink this folder into your extensions directory:

- Windows: `%USERPROFILE%\.vscode\extensions\verdict-language`
- macOS / Linux: `~/.vscode/extensions/verdict-language`
- Cursor: `~/.cursor/extensions/verdict-language`

Make sure `verdict` is on your `PATH` (or configure `verdict.lsp.command` and `verdict.lsp.args`). The extension ships with a built-in stdio JSON-RPC LSP client so live diagnostics, hover, completion, go-to-definition, symbols, and quick fixes work out of the box with zero npm installs. If `vscode-languageclient` is installed in the extension directory, the extension uses it automatically. If `verdict` is not found on `PATH`, it falls back cleanly to syntax-highlighting mode.

Settings:

- `verdict.lsp.enabled` (`true`)
- `verdict.lsp.command` (`"verdict"`)
- `verdict.lsp.args` (`["lsp"]`)
- `verdict.lsp.solver` (`"builtin" | "auto" | "z3"`, default `"builtin"`)

## Neovim (`nvim-lspconfig`)

```lua
vim.api.nvim_create_autocmd("FileType", {
  pattern = "verdict",
  callback = function()
    vim.lsp.start({
      name = "verdict",
      cmd = { "verdict", "lsp", "--solver", "builtin" },
      root_dir = vim.fs.root(0, { ".git", "package.json" }),
    })
  end,
})
```

## Helix (`~/.config/helix/languages.toml`)

```toml
[[language]]
name = "verdict"
scope = "source.verdict"
file-types = ["vrd"]
roots = [".git", "package.json"]
language-servers = ["verdict-lsp"]

[language-server.verdict-lsp]
command = "verdict"
args = ["lsp", "--solver", "builtin"]
```
