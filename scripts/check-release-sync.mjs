import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

const errors = [];

function readJson(relPath) {
  const full = path.join(root, relPath);
  const raw = readFileSync(full, "utf8");
  return JSON.parse(raw);
}

const rootPkg = readJson("package.json");
const expectedVersion = rootPkg.version;
if (typeof expectedVersion !== "string" || expectedVersion.length === 0) {
  errors.push("Root package.json is missing a valid version.");
}

const packageJsonPaths = [
  "packages/audit/package.json",
  "packages/cli/package.json",
  "packages/compiler/package.json",
  "packages/lsp/package.json",
  "packages/mcp/package.json",
  "packages/playground/package.json",
  "packages/runtime/package.json",
  "editor/vscode/package.json",
];

for (const relPath of packageJsonPaths) {
  try {
    const pkg = readJson(relPath);
    if (pkg.version !== expectedVersion) {
      errors.push(`${relPath} version '${pkg.version}' !== '${expectedVersion}'`);
    }
  } catch (err) {
    errors.push(`Failed to parse ${relPath}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

const versionChecks = [
  { file: "packages/cli/src/cli.ts", re: /const VERSION = "([^"]+)";/ },
  { file: "packages/mcp/src/server.ts", re: /const VERSION = "([^"]+)";/ },
  { file: "packages/lsp/src/server.ts", re: /name:\s*"verdict-lsp",\s*version:\s*"([^"]+)"/ },
];

for (const { file, re } of versionChecks) {
  const src = readFileSync(path.join(root, file), "utf8");
  const match = re.exec(src);
  if (match === null) {
    errors.push(`${file} is missing expected version constant matching ${re}`);
  } else if (match[1] !== expectedVersion) {
    errors.push(`${file} version '${match[1]}' !== '${expectedVersion}'`);
  }
}

const vscodeJsonFiles = [
  "editor/vscode/language-configuration.json",
  "editor/vscode/verdict.tmLanguage.json",
];

for (const relPath of vscodeJsonFiles) {
  try {
    readJson(relPath);
  } catch (err) {
    errors.push(`Invalid JSON in ${relPath}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

const extCheck = spawnSync(
  process.execPath,
  ["--check", path.join(root, "editor/vscode/extension.js")],
  { encoding: "utf8" },
);
if (extCheck.status !== 0) {
  errors.push(`editor/vscode/extension.js syntax check failed:\n${extCheck.stderr || extCheck.stdout}`);
}

if (errors.length > 0) {
  console.error("Release sync check failed:");
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(`OK: versions (${expectedVersion}) and VS Code extension assets are in sync.`);
