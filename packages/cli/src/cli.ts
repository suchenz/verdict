#!/usr/bin/env node
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import {
  formatAuditReportHuman,
  formatAuditReportJson,
  formatAuditReportMarkdown,
  formatAuditReportSarif,
  importProjectFromDisk,
  initAuditProject,
  lockAuditPolicies,
  runAuditCheck,
  syncAuditManifest,
} from "@verdict-lang/audit";
import {
  compileAndCheck,
  compileWithResolver,
  diffSpecMigrations,
  diffSpecs,
  extractSpecLock,
  formatDiagnosticHuman,
  formatDiagnosticsJson,
  formatSpecDiffHuman,
  formatSpecDiffJson,
  formatSpecDiffMarkdown,
  generateArtifacts,
  loadProgram,
  parse,
  parseSpecLock,
  shutdownZ3,
  type CheckPipelineResult,
  type CompileCheckOptions,
  type Diagnostic,
  type ModuleResolver,
  type Program,
  type SolverMode,
  type SpecLockFile,
  type SqlDialect,
} from "@verdict-lang/compiler";
import { startVerdictLspServer } from "@verdict-lang/lsp";
import { startVerdictMcpServer } from "@verdict-lang/mcp";
import {
  VALID_TEMPLATES,
  getTemplateFiles,
  type TemplateName,
} from "./templates.js";

const VERSION = "0.8.1";

const USAGE = `Usage:
  verdict check <file> [--lock <lockfile>] [--format human|json] [--solver auto|builtin|z3]
  verdict build <file> [--out <dir>] [--lock <lockfile>] [--format human|json] [--solver auto|builtin|z3] [--dialect sqlite|postgres]
  verdict lock <file> [--out <lockfile>]
  verdict diff <old> <new> [--format human|json|markdown] [--solver auto|builtin|z3] [--fail-on-widening]
  verdict migrate <file> [--from <lockfile>] [--dialect sqlite|postgres] [--out <dir>] [--name <label>] [--allow-destructive] [--format human|json]
  verdict import [--from <dir>] [--sql <file>...] [--prisma <file>] [--openapi <file>] [--exclude <path>...] [--out <dir>] [--force]
  verdict audit init [dir] [--out <dir>] [--sql <file>...] [--prisma <file>] [--openapi <file>] [--exclude <path>...] [--discover-rpcs] [--force]
  verdict audit lock [manifest|dir] [--out <lockfile>] [--solver auto|builtin|z3]
  verdict audit check [manifest|dir] [--lock <lockfile>] [--solver auto|builtin|z3] [--strict] [--discover] [--discover-rpcs] [--no-auth-checks] [--no-pending] [--exclude <path>...] [--format human|json|sarif|markdown]
  verdict audit sync [manifest|dir] [--endpoint <name>] [--mark-verified] [--mark-declared] [--discover] [--discover-rpcs] [--exclude <path>...] [--lock <lockfile>] [--solver auto|builtin|z3]
  verdict mcp
  verdict lsp [--solver auto|builtin|z3]
  verdict init [dir] [--template minimal|saas|agent-api|workers] [--force]
  verdict ast <file>
  verdict --help | -h
  verdict --version | -v`;

const AUDIT_USAGE = `Usage:
  verdict audit init [dir] [--out <dir>] [--sql <file>...] [--prisma <file>] [--openapi <file>] [--exclude <path>...] [--discover-rpcs] [--force]
  verdict audit lock [manifest|dir] [--out <lockfile>] [--solver auto|builtin|z3]
  verdict audit check [manifest|dir] [--lock <lockfile>] [--solver auto|builtin|z3] [--strict] [--discover] [--discover-rpcs] [--no-auth-checks] [--no-pending] [--exclude <path>...] [--format human|json|sarif|markdown]
  verdict audit sync [manifest|dir] [--endpoint <name>] [--mark-verified] [--mark-declared] [--discover] [--discover-rpcs] [--exclude <path>...] [--lock <lockfile>] [--solver auto|builtin|z3]
  verdict audit --help | -h`;

function readSource(
  fileArg: string,
): { file: string; source: string } | undefined {
  const resolved = path.resolve(fileArg);
  try {
    return { file: fileArg, source: readFileSync(resolved, "utf8") };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error reading '${fileArg}': ${msg}\n`);
    return undefined;
  }
}

const MAX_MODULE_BYTES = 4 * 1024 * 1024;

function pathExistsOrSymlink(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return true;
  } catch {
    return false;
  }
}

const nodeModuleResolver: ModuleResolver = {
  resolve(fromFile: string, specifier: string): string {
    if (!specifier.toLowerCase().endsWith(".vrd")) {
      throw new Error(`Only '.vrd' module imports are allowed (got '${specifier}').`);
    }
    return path.resolve(path.dirname(fromFile), specifier);
  },
  read(resolvedFile: string): string {
    if (!resolvedFile.toLowerCase().endsWith(".vrd")) {
      throw new Error(`Only '.vrd' module files are allowed (got '${resolvedFile}').`);
    }
    const stat = statSync(resolvedFile);
    if (!stat.isFile()) {
      throw new Error(`Expected a regular '.vrd' file: '${resolvedFile}'.`);
    }
    if (stat.size > MAX_MODULE_BYTES) {
      throw new Error(
        `Module '${resolvedFile}' exceeds maximum allowed size (${MAX_MODULE_BYTES} bytes).`,
      );
    }
    return readFileSync(resolvedFile, "utf8");
  },
};

function sourceForDiagnostic(
  diag: Diagnostic,
  entryFile: string,
  entrySource: string,
  cache: Map<string, string | undefined>,
): string | undefined {
  const target = diag.span.file;
  if (target === entryFile || target === path.resolve(entryFile)) {
    return entrySource;
  }
  if (cache.has(target)) {
    return cache.get(target);
  }
  try {
    const content = readFileSync(target, "utf8");
    cache.set(target, content);
    return content;
  } catch {
    cache.set(target, undefined);
    return undefined;
  }
}

function writeHumanDiagnostics(
  diagnostics: Diagnostic[],
  entryFile: string,
  entrySource: string,
  stream: NodeJS.WriteStream,
): void {
  const cache = new Map<string, string | undefined>();
  for (const d of diagnostics) {
    const src = sourceForDiagnostic(d, entryFile, entrySource, cache);
    stream.write(`${formatDiagnosticHuman(d, src)}\n\n`);
  }
}

async function compileEntry(
  file: string,
  source: string,
  options?: CompileCheckOptions,
): Promise<CheckPipelineResult> {
  const parsed = parse(source, file);
  if ((parsed.program.imports?.length ?? 0) === 0) {
    return compileAndCheck(source, file, options);
  }
  return compileWithResolver(path.resolve(file), nodeModuleResolver, options);
}

function loadEntryAst(
  file: string,
  source: string,
): { program: Program; diagnostics: Diagnostic[] } {
  const parsed = parse(source, file);
  if ((parsed.program.imports?.length ?? 0) === 0) {
    return parsed;
  }
  const loaded = loadProgram(path.resolve(file), nodeModuleResolver);
  return { program: loaded.program, diagnostics: loaded.diagnostics };
}

function loadSpecLock(lockArg: string): SpecLockFile | undefined {
  const resolved = path.resolve(lockArg);
  let raw: string;
  try {
    raw = readFileSync(resolved, "utf8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error reading lockfile '${lockArg}': ${msg}\n`);
    return undefined;
  }
  try {
    return parseSpecLock(raw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error parsing lockfile '${lockArg}': ${msg}\n`);
    return undefined;
  }
}

function parseSolverMode(value: string | undefined): SolverMode | undefined {
  if (value === "auto" || value === "builtin" || value === "z3") {
    return value;
  }
  return undefined;
}

function parseSqlDialect(value: string | undefined): SqlDialect | undefined {
  if (value === "sqlite" || value === "postgres") {
    return value;
  }
  return undefined;
}

async function runCheck(args: string[]): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let format: "human" | "json" = "human";
  let lockArg: string | undefined;
  let solver: SolverMode = "auto";
  let fileArg: string | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--format") {
      const next = args[i + 1];
      if (next !== "human" && next !== "json") {
        process.stderr.write("Error: --format must be 'human' or 'json'.\n");
        return 1;
      }
      format = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--format=")) {
      const value = arg.slice("--format=".length);
      if (value !== "human" && value !== "json") {
        process.stderr.write("Error: --format must be 'human' or 'json'.\n");
        return 1;
      }
      format = value;
      continue;
    }

    if (arg === "--lock") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --lock requires a lockfile path.\n");
        return 1;
      }
      lockArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--lock=")) {
      const value = arg.slice("--lock=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --lock requires a lockfile path.\n");
        return 1;
      }
      lockArg = value;
      continue;
    }

    if (arg === "--solver") {
      const parsed = parseSolverMode(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --solver must be 'auto', 'builtin', or 'z3'.\n",
        );
        return 1;
      }
      solver = parsed;
      i += 1;
      continue;
    }

    if (arg.startsWith("--solver=")) {
      const parsed = parseSolverMode(arg.slice("--solver=".length));
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --solver must be 'auto', 'builtin', or 'z3'.\n",
        );
        return 1;
      }
      solver = parsed;
      continue;
    }

    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }

    if (fileArg !== undefined) {
      process.stderr.write(
        `Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`,
      );
      return 1;
    }
    fileArg = arg;
  }

  if (fileArg === undefined) {
    process.stderr.write(`Error: Missing input file.\n${USAGE}\n`);
    return 1;
  }

  const input = readSource(fileArg);
  if (input === undefined) {
    return 1;
  }

  let lock: SpecLockFile | undefined;
  if (lockArg !== undefined) {
    lock = loadSpecLock(lockArg);
    if (lock === undefined) {
      return 1;
    }
  }

  try {
    const checkOptions: { lock?: SpecLockFile; solver: SolverMode } = {
      solver,
    };
    if (lock !== undefined) {
      checkOptions.lock = lock;
    }
    const result = await compileEntry(input.file, input.source, checkOptions);
    const errorCount = result.diagnostics.filter(
      (d) => d.severity === "error",
    ).length;

    if (format === "json") {
      process.stdout.write(
        `${formatDiagnosticsJson(input.file, result.diagnostics)}\n`,
      );
    } else {
      const solverSuffix =
        result.solverUsed !== undefined ? ` (solver: ${result.solverUsed})` : "";
      writeHumanDiagnostics(
        result.diagnostics,
        input.file,
        input.source,
        process.stdout,
      );
      if (errorCount === 0) {
        const claimCount = result.provedClaims.length;
        process.stdout.write(
          `OK: ${input.file} verified cleanly (0 errors, ${claimCount} claim${claimCount === 1 ? "" : "s"} proved)${solverSuffix}.\n`,
        );
      } else {
        process.stdout.write(
          `FAILED: ${input.file} has ${errorCount} error${errorCount === 1 ? "" : "s"}${solverSuffix}.\n`,
        );
      }
    }

    return errorCount === 0 ? 0 : 1;
  } finally {
    await shutdownZ3();
  }
}

async function runBuild(args: string[]): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let format: "human" | "json" = "human";
  let outArg: string | undefined;
  let lockArg: string | undefined;
  let solver: SolverMode = "auto";
  let dialect: SqlDialect = "sqlite";
  let fileArg: string | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--format") {
      const next = args[i + 1];
      if (next !== "human" && next !== "json") {
        process.stderr.write("Error: --format must be 'human' or 'json'.\n");
        return 1;
      }
      format = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--format=")) {
      const value = arg.slice("--format=".length);
      if (value !== "human" && value !== "json") {
        process.stderr.write("Error: --format must be 'human' or 'json'.\n");
        return 1;
      }
      format = value;
      continue;
    }

    if (arg === "--out") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --out requires a directory path.\n");
        return 1;
      }
      outArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--out=")) {
      const value = arg.slice("--out=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --out requires a directory path.\n");
        return 1;
      }
      outArg = value;
      continue;
    }

    if (arg === "--lock") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --lock requires a lockfile path.\n");
        return 1;
      }
      lockArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--lock=")) {
      const value = arg.slice("--lock=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --lock requires a lockfile path.\n");
        return 1;
      }
      lockArg = value;
      continue;
    }

    if (arg === "--solver") {
      const parsed = parseSolverMode(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --solver must be 'auto', 'builtin', or 'z3'.\n",
        );
        return 1;
      }
      solver = parsed;
      i += 1;
      continue;
    }

    if (arg.startsWith("--solver=")) {
      const parsed = parseSolverMode(arg.slice("--solver=".length));
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --solver must be 'auto', 'builtin', or 'z3'.\n",
        );
        return 1;
      }
      solver = parsed;
      continue;
    }

    if (arg === "--dialect") {
      const parsed = parseSqlDialect(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --dialect must be 'sqlite' or 'postgres'.\n",
        );
        return 1;
      }
      dialect = parsed;
      i += 1;
      continue;
    }

    if (arg.startsWith("--dialect=")) {
      const parsed = parseSqlDialect(arg.slice("--dialect=".length));
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --dialect must be 'sqlite' or 'postgres'.\n",
        );
        return 1;
      }
      dialect = parsed;
      continue;
    }

    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }

    if (fileArg !== undefined) {
      process.stderr.write(
        `Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`,
      );
      return 1;
    }
    fileArg = arg;
  }

  if (fileArg === undefined) {
    process.stderr.write(`Error: Missing input file.\n${USAGE}\n`);
    return 1;
  }

  const input = readSource(fileArg);
  if (input === undefined) {
    return 1;
  }

  let lock: SpecLockFile | undefined;
  if (lockArg !== undefined) {
    lock = loadSpecLock(lockArg);
    if (lock === undefined) {
      return 1;
    }
  }

  try {
    const buildOptions: { lock?: SpecLockFile; solver: SolverMode } = {
      solver,
    };
    if (lock !== undefined) {
      buildOptions.lock = lock;
    }
    const result = await compileEntry(input.file, input.source, buildOptions);
    const errorCount = result.diagnostics.filter(
      (d) => d.severity === "error",
    ).length;

    if (errorCount > 0) {
      if (format === "json") {
        process.stdout.write(
          `${formatDiagnosticsJson(input.file, result.diagnostics)}\n`,
        );
      } else {
        writeHumanDiagnostics(
          result.diagnostics,
          input.file,
          input.source,
          process.stdout,
        );
        process.stdout.write(
          `FAILED: ${input.file} has ${errorCount} error${errorCount === 1 ? "" : "s"}. No artifacts written.\n`,
        );
      }
      return 1;
    }

    const outDir =
      outArg !== undefined
        ? path.resolve(outArg)
        : path.join(path.dirname(path.resolve(input.file)), "dist");

    const artifacts = generateArtifacts(
      result.program,
      result.checked,
      {
        diagnostics: result.diagnostics,
        provedClaims: result.provedClaims,
      },
      { sqlDialect: dialect },
    );

    mkdirSync(outDir, { recursive: true });
    const serverPath = path.join(outDir, "server.ts");
    const clientPath = path.join(outDir, "client.ts");
    const schemaPath = path.join(outDir, "schema.sql");
    const certPath = path.join(outDir, "verdict.json");
    const openapiPath = path.join(outDir, "openapi.json");
    const mcpToolsPath = path.join(outDir, "mcp-tools.ts");

    writeFileSync(serverPath, artifacts.serverTs, "utf8");
    writeFileSync(clientPath, artifacts.clientTs, "utf8");
    writeFileSync(schemaPath, artifacts.schemaSql, "utf8");
    writeFileSync(certPath, artifacts.verdictJson, "utf8");
    writeFileSync(openapiPath, artifacts.openapiJson, "utf8");
    writeFileSync(mcpToolsPath, artifacts.mcpToolsTs, "utf8");

    const files = [
      "server.ts",
      "client.ts",
      "schema.sql",
      "verdict.json",
      "openapi.json",
      "mcp-tools.ts",
    ];
    if (format === "json") {
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: true,
            outDir,
            files,
            provedClaims: result.provedClaims,
          },
          null,
          2,
        )}\n`,
      );
    } else {
      const claimCount = result.provedClaims.length;
      process.stdout.write(
        `BUILT: ${input.file} -> ${outDir} (${files.join(", ")}, ${claimCount} claim${claimCount === 1 ? "" : "s"} proved).\n`,
      );
    }

    return 0;
  } finally {
    await shutdownZ3();
  }
}

async function runLock(args: string[]): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let outArg: string | undefined;
  let fileArg: string | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--out") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --out requires a lockfile path.\n");
        return 1;
      }
      outArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--out=")) {
      const value = arg.slice("--out=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --out requires a lockfile path.\n");
        return 1;
      }
      outArg = value;
      continue;
    }

    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }

    if (fileArg !== undefined) {
      process.stderr.write(
        `Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`,
      );
      return 1;
    }
    fileArg = arg;
  }

  if (fileArg === undefined) {
    process.stderr.write(`Error: Missing input file.\n${USAGE}\n`);
    return 1;
  }

  const input = readSource(fileArg);
  if (input === undefined) {
    return 1;
  }

  try {
    const result = await compileEntry(input.file, input.source);
    const errorCount = result.diagnostics.filter(
      (d) => d.severity === "error",
    ).length;

    if (errorCount > 0) {
      writeHumanDiagnostics(
        result.diagnostics,
        input.file,
        input.source,
        process.stdout,
      );
      process.stdout.write(
        `FAILED: ${input.file} has ${errorCount} error${errorCount === 1 ? "" : "s"}. No lockfile written.\n`,
      );
      return 1;
    }

    const lock = extractSpecLock(result.program);
    const lockPath =
      outArg !== undefined
        ? path.resolve(outArg)
        : path.resolve(`${fileArg}.lock.json`);

    mkdirSync(path.dirname(lockPath), { recursive: true });
    writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`, "utf8");
    process.stdout.write(
      `LOCKED: ${input.file} -> ${lockPath} (sha256: ${lock.hash}).\n`,
    );
    return 0;
  } finally {
    await shutdownZ3();
  }
}

function sanitizeMigrationName(label: string | undefined): string {
  const cleaned = (label ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "")
    .slice(0, 64)
    .replace(/[_-]+$/g, "");
  return cleaned.length > 0 ? cleaned : "migration";
}

function nextMigrationSeq(dir: string): string {
  let maxSeq = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.toLowerCase().endsWith(".sql")) {
      continue;
    }
    const match = /^(\d+)_/.exec(entry.name);
    if (match?.[1] !== undefined) {
      const value = Number.parseInt(match[1], 10);
      if (Number.isFinite(value) && value > maxSeq) {
        maxSeq = value;
      }
    }
  }
  return String(maxSeq + 1).padStart(4, "0");
}

function runMigrate(args: string[]): number {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let format: "human" | "json" = "human";
  let fromArg: string | undefined;
  let outArg: string | undefined;
  let nameArg: string | undefined;
  let dialect: SqlDialect = "sqlite";
  let allowDestructive = false;
  let fileArg: string | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--format") {
      const next = args[i + 1];
      if (next !== "human" && next !== "json") {
        process.stderr.write("Error: --format must be 'human' or 'json'.\n");
        return 1;
      }
      format = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--format=")) {
      const value = arg.slice("--format=".length);
      if (value !== "human" && value !== "json") {
        process.stderr.write("Error: --format must be 'human' or 'json'.\n");
        return 1;
      }
      format = value;
      continue;
    }

    if (arg === "--from") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --from requires a lockfile path.\n");
        return 1;
      }
      fromArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--from=")) {
      const value = arg.slice("--from=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --from requires a lockfile path.\n");
        return 1;
      }
      fromArg = value;
      continue;
    }

    if (arg === "--out") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --out requires a directory path.\n");
        return 1;
      }
      outArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--out=")) {
      const value = arg.slice("--out=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --out requires a directory path.\n");
        return 1;
      }
      outArg = value;
      continue;
    }

    if (arg === "--name") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --name requires a label.\n");
        return 1;
      }
      nameArg = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--name=")) {
      const value = arg.slice("--name=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --name requires a label.\n");
        return 1;
      }
      nameArg = value;
      continue;
    }

    if (arg === "--dialect") {
      const parsed = parseSqlDialect(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --dialect must be 'sqlite' or 'postgres'.\n",
        );
        return 1;
      }
      dialect = parsed;
      i += 1;
      continue;
    }

    if (arg.startsWith("--dialect=")) {
      const parsed = parseSqlDialect(arg.slice("--dialect=".length));
      if (parsed === undefined) {
        process.stderr.write(
          "Error: --dialect must be 'sqlite' or 'postgres'.\n",
        );
        return 1;
      }
      dialect = parsed;
      continue;
    }

    if (arg === "--allow-destructive") {
      allowDestructive = true;
      continue;
    }

    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }

    if (fileArg !== undefined) {
      process.stderr.write(
        `Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`,
      );
      return 1;
    }
    fileArg = arg;
  }

  if (fileArg === undefined) {
    process.stderr.write(`Error: Missing input file.\n${USAGE}\n`);
    return 1;
  }

  const input = readSource(fileArg);
  if (input === undefined) {
    return 1;
  }

  const { program, diagnostics } = loadEntryAst(input.file, input.source);
  const errorCount = diagnostics.filter((d) => d.severity === "error").length;
  if (errorCount > 0) {
    if (format === "json") {
      process.stdout.write(`${formatDiagnosticsJson(input.file, diagnostics)}\n`);
    } else {
      writeHumanDiagnostics(diagnostics, input.file, input.source, process.stderr);
      process.stderr.write(
        `FAILED: ${input.file} has ${errorCount} error${errorCount === 1 ? "" : "s"}. No migration generated.\n`,
      );
    }
    return 1;
  }

  let fromLock: SpecLockFile | null = null;
  if (fromArg !== undefined) {
    const loaded = loadSpecLock(fromArg);
    if (loaded === undefined) {
      return 1;
    }
    fromLock = loaded;
  } else {
    const defaultLockPath = path.resolve(`${fileArg}.lock.json`);
    if (existsSync(defaultLockPath)) {
      const loaded = loadSpecLock(defaultLockPath);
      if (loaded === undefined) {
        return 1;
      }
      fromLock = loaded;
    }
  }

  const plan = diffSpecMigrations(fromLock, extractSpecLock(program), {
    dialect,
    allowDestructive,
  });

  if (!plan.ok) {
    if (format === "json") {
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: false,
            version: VERSION,
            dialect: plan.dialect,
            hasChanges: plan.hasChanges,
            operations: plan.operations,
            destructiveOperations: plan.destructiveOperations,
            blockedReasons: plan.blockedReasons,
            warnings: plan.warnings,
            upSql: plan.upSql,
          },
          null,
          2,
        )}\n`,
      );
    } else {
      process.stderr.write(
        `BLOCKED: Destructive migration requires --allow-destructive.\n`,
      );
      for (const reason of plan.blockedReasons) {
        process.stderr.write(`  - ${reason}\n`);
      }
    }
    return 1;
  }

  let writtenFile: string | undefined;
  if (outArg !== undefined && plan.hasChanges) {
    const outDir = path.resolve(outArg);
    mkdirSync(outDir, { recursive: true });
    const seq = nextMigrationSeq(outDir);
    const slug = sanitizeMigrationName(nameArg);
    writtenFile = path.join(outDir, `${seq}_${slug}.sql`);
    writeFileSync(writtenFile, plan.upSql, "utf8");
  }

  if (format === "json") {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          version: VERSION,
          dialect: plan.dialect,
          hasChanges: plan.hasChanges,
          ...(writtenFile !== undefined ? { file: writtenFile } : {}),
          operations: plan.operations,
          destructiveOperations: plan.destructiveOperations,
          blockedReasons: plan.blockedReasons,
          warnings: plan.warnings,
          upSql: plan.upSql,
        },
        null,
        2,
      )}\n`,
    );
  } else if (!plan.hasChanges) {
    process.stdout.write(`NO CHANGES: ${input.file} matches baseline spec.\n`);
  } else {
    if (writtenFile !== undefined) {
      process.stdout.write(
        `MIGRATED: ${plan.operations.length} operation(s) -> ${writtenFile}\n`,
      );
    } else {
      process.stdout.write(
        `MIGRATION PLAN (${plan.dialect}): ${plan.operations.length} operation(s)\n`,
      );
    }
    for (const w of plan.warnings) {
      process.stderr.write(`warning: ${w}\n`);
    }
    process.stdout.write(plan.upSql);
  }

  return 0;
}

function parseTemplateName(value: string | undefined): TemplateName | undefined {
  if (
    value !== undefined &&
    (VALID_TEMPLATES as readonly string[]).includes(value)
  ) {
    return value as TemplateName;
  }
  return undefined;
}

function sanitizeProjectName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned.length > 0 ? cleaned : "verdict-app";
}

function runInit(args: string[]): number {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let dirArg: string | undefined;
  let template: TemplateName = "minimal";
  let force = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--template" || arg === "-t") {
      const parsed = parseTemplateName(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write(
          `Error: --template must be one of ${VALID_TEMPLATES.join(", ")}.\n`,
        );
        return 1;
      }
      template = parsed;
      i += 1;
      continue;
    }

    if (arg.startsWith("--template=")) {
      const parsed = parseTemplateName(arg.slice("--template=".length));
      if (parsed === undefined) {
        process.stderr.write(
          `Error: --template must be one of ${VALID_TEMPLATES.join(", ")}.\n`,
        );
        return 1;
      }
      template = parsed;
      continue;
    }

    if (arg === "--force") {
      force = true;
      continue;
    }

    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }

    if (dirArg !== undefined) {
      process.stderr.write(
        `Error: 'init' accepts at most one directory argument.\n${USAGE}\n`,
      );
      return 1;
    }
    dirArg = arg;
  }

  const targetDir = path.resolve(dirArg ?? ".");
  const projectName = sanitizeProjectName(path.basename(targetDir));
  const files = getTemplateFiles(template, projectName);
  const targets = files.map((file) => ({
    file,
    fullPath: path.join(targetDir, file.path),
  }));

  if (!force) {
    const conflicts = targets.filter((t) => pathExistsOrSymlink(t.fullPath));
    if (conflicts.length > 0) {
      process.stderr.write(
        `Error: '${conflicts[0]!.fullPath}' already exists. Refusing to overwrite (use --force to overwrite).\n`,
      );
      return 1;
    }
  }

  for (const target of targets) {
    mkdirSync(path.dirname(target.fullPath), { recursive: true });
    writeFileSync(target.fullPath, target.file.content, "utf8");
  }

  const entryFile = template === "minimal" ? "app.vrd" : "spec/app.vrd";
  const dialect = template === "workers" ? "postgres" : "sqlite";
  process.stdout.write(
    `Initialized Verdict '${template}' project in ${targetDir}:\n`,
  );
  for (const target of targets) {
    process.stdout.write(`  - ${target.fullPath}\n`);
  }
  process.stdout.write(
    `Next steps:\n  verdict check ${path.join(targetDir, entryFile)} --solver auto\n  verdict build ${path.join(targetDir, entryFile)} --dialect ${dialect} --out ${path.join(targetDir, "src", "generated")}\n`,
  );
  return 0;
}

function runAst(args: string[]): number {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (args.length !== 1 || args[0] === undefined || args[0].startsWith("-")) {
    process.stderr.write(
      `Error: 'ast' expects exactly one file argument.\n${USAGE}\n`,
    );
    return 1;
  }

  const input = readSource(args[0]);
  if (input === undefined) {
    return 1;
  }

  const { program, diagnostics } = loadEntryAst(input.file, input.source);
  const errorCount = diagnostics.filter((d) => d.severity === "error").length;

  process.stdout.write(`${JSON.stringify(program, null, 2)}\n`);
  if (errorCount > 0) {
    writeHumanDiagnostics(
      diagnostics,
      input.file,
      input.source,
      process.stderr,
    );
    return 1;
  }
  return 0;
}

async function runImport(args: string[]): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let rootDir: string | undefined;
  let outDir: string | undefined;
  const sqlFiles: string[] = [];
  let prismaFile: string | undefined;
  let openapiFile: string | undefined;
  const exclude: string[] = [];
  let force = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--from") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --from requires a directory path.\n");
        return 1;
      }
      rootDir = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--from=")) {
      const value = arg.slice("--from=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --from requires a directory path.\n");
        return 1;
      }
      rootDir = value;
      continue;
    }
    if (arg === "--out") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --out requires a directory path.\n");
        return 1;
      }
      outDir = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--out=")) {
      const value = arg.slice("--out=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --out requires a directory path.\n");
        return 1;
      }
      outDir = value;
      continue;
    }
    if (arg === "--sql") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --sql requires a file path.\n");
        return 1;
      }
      sqlFiles.push(next);
      i += 1;
      continue;
    }
    if (arg.startsWith("--sql=")) {
      const value = arg.slice("--sql=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --sql requires a file path.\n");
        return 1;
      }
      sqlFiles.push(value);
      continue;
    }
    if (arg === "--prisma") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --prisma requires a file path.\n");
        return 1;
      }
      prismaFile = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--prisma=")) {
      const value = arg.slice("--prisma=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --prisma requires a file path.\n");
        return 1;
      }
      prismaFile = value;
      continue;
    }
    if (arg === "--openapi") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --openapi requires a file path.\n");
        return 1;
      }
      openapiFile = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--openapi=")) {
      const value = arg.slice("--openapi=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --openapi requires a file path.\n");
        return 1;
      }
      openapiFile = value;
      continue;
    }
    if (arg === "--exclude") {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) {
        process.stderr.write("Error: --exclude requires a path or directory name.\n");
        return 1;
      }
      exclude.push(next);
      i += 1;
      continue;
    }
    if (arg.startsWith("--exclude=")) {
      const value = arg.slice("--exclude=".length);
      if (value.length === 0) {
        process.stderr.write("Error: --exclude requires a path or directory name.\n");
        return 1;
      }
      exclude.push(value);
      continue;
    }
    if (arg === "--force") {
      force = true;
      continue;
    }
    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }
    if (rootDir === undefined) {
      rootDir = arg;
    } else {
      process.stderr.write(`Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`);
      return 1;
    }
  }

  const effectiveRoot = rootDir ?? (sqlFiles.length === 0 && prismaFile === undefined && openapiFile === undefined ? "." : undefined);
  const imported = importProjectFromDisk({
    ...(effectiveRoot !== undefined ? { rootDir: effectiveRoot } : {}),
    ...(sqlFiles.length > 0 ? { sqlFiles } : {}),
    ...(prismaFile !== undefined ? { prismaFile } : {}),
    ...(openapiFile !== undefined ? { openapiFile } : {}),
    ...(exclude.length > 0 ? { exclude } : {}),
    discoverRoutes: effectiveRoot !== undefined,
  });

  const targetDir = path.resolve(outDir ?? path.join(effectiveRoot ?? ".", ".verdict"));
  const modelsPath = path.join(targetDir, "models.vrd");
  const policiesPath = path.join(targetDir, "policies.vrd");
  const appPath = path.join(targetDir, "app.vrd");

  if (!force) {
    for (const p of [modelsPath, policiesPath, appPath]) {
      if (pathExistsOrSymlink(p)) {
        process.stderr.write(`Error: '${p}' already exists. Pass --force to overwrite.\n`);
        return 1;
      }
    }
  }

  mkdirSync(targetDir, { recursive: true });
  writeFileSync(modelsPath, imported.modelsVrd, "utf8");
  writeFileSync(policiesPath, imported.policiesVrd, "utf8");
  writeFileSync(appPath, imported.appVrd, "utf8");

  for (const w of imported.warnings) {
    process.stderr.write(`warning: ${w}\n`);
  }
  process.stdout.write(
    `IMPORTED: ${imported.ir.models.length} model(s), ${imported.ir.endpoints.length} endpoint(s) -> ${targetDir} (models.vrd, policies.vrd, app.vrd).\n`,
  );
  return 0;
}

async function runAudit(args: string[]): Promise<number> {
  const sub = args[0];
  const rest = args.slice(1);

  if (sub === undefined || sub === "--help" || sub === "-h") {
    process.stdout.write(`${AUDIT_USAGE}\n`);
    return 0;
  }

  if (rest.includes("--help") || rest.includes("-h")) {
    process.stdout.write(`${AUDIT_USAGE}\n`);
    return 0;
  }

  if (sub === "init") {
    let rootDir: string | undefined;
    let outDir: string | undefined;
    const sqlFiles: string[] = [];
    let prismaFile: string | undefined;
    let openapiFile: string | undefined;
    const exclude: string[] = [];
    let discoverRpcs = false;
    let force = false;

    for (let i = 0; i < rest.length; i += 1) {
      const arg = rest[i];
      if (arg === undefined) continue;
      if (arg === "--out") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --out requires a directory path.\n");
          return 1;
        }
        outDir = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--out=")) {
        const value = arg.slice("--out=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --out requires a directory path.\n");
          return 1;
        }
        outDir = value;
        continue;
      }
      if (arg === "--sql") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --sql requires a file path.\n");
          return 1;
        }
        sqlFiles.push(next);
        i += 1;
        continue;
      }
      if (arg.startsWith("--sql=")) {
        const value = arg.slice("--sql=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --sql requires a file path.\n");
          return 1;
        }
        sqlFiles.push(value);
        continue;
      }
      if (arg === "--prisma") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --prisma requires a file path.\n");
          return 1;
        }
        prismaFile = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--prisma=")) {
        const value = arg.slice("--prisma=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --prisma requires a file path.\n");
          return 1;
        }
        prismaFile = value;
        continue;
      }
      if (arg === "--openapi") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --openapi requires a file path.\n");
          return 1;
        }
        openapiFile = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--openapi=")) {
        const value = arg.slice("--openapi=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --openapi requires a file path.\n");
          return 1;
        }
        openapiFile = value;
        continue;
      }
      if (arg === "--exclude") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --exclude requires a path or directory name.\n");
          return 1;
        }
        exclude.push(next);
        i += 1;
        continue;
      }
      if (arg.startsWith("--exclude=")) {
        const value = arg.slice("--exclude=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --exclude requires a path or directory name.\n");
          return 1;
        }
        exclude.push(value);
        continue;
      }
      if (arg === "--discover-rpcs") {
        discoverRpcs = true;
        continue;
      }
      if (arg === "--force") {
        force = true;
        continue;
      }
      if (arg.startsWith("-")) {
        process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
        return 1;
      }
      if (rootDir === undefined) {
        rootDir = arg;
      } else {
        process.stderr.write(`Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`);
        return 1;
      }
    }

    try {
      const result = await initAuditProject({
        rootDir: rootDir ?? ".",
        ...(outDir !== undefined ? { outDir } : {}),
        ...(sqlFiles.length > 0 ? { sqlFiles } : {}),
        ...(prismaFile !== undefined ? { prismaFile } : {}),
        ...(openapiFile !== undefined ? { openapiFile } : {}),
        ...(exclude.length > 0 ? { exclude } : {}),
        ...(discoverRpcs ? { discoverRpcs: true } : {}),
        force,
      });
      for (const w of result.warnings) {
        process.stderr.write(`warning: ${w}\n`);
      }
      if (result.compileErrors.length > 0) {
        for (const d of result.compileErrors) {
          process.stderr.write(`${formatDiagnosticHuman(d)}\n\n`);
        }
        process.stderr.write(
          `AUDIT INIT: generated with ${result.compileErrors.length} compile error(s) in ${result.outDir}.\n`,
        );
        return 1;
      }
      process.stdout.write(
        `AUDIT INIT: created ${result.outDir} (models.vrd, policies.vrd, app.vrd, audit.manifest.json).\n`,
      );
      process.stdout.write(
        `Tracked ${result.manifest.schemaSources.length} schema source(s) and ${result.manifest.endpoints.length} endpoint(s).\n`,
      );
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${msg}\n`);
      return 1;
    } finally {
      await shutdownZ3();
    }
  }

  if (sub === "check") {
    let target: string | undefined;
    let lockFile: string | undefined;
    let solver: SolverMode = "auto";
    let strict = false;
    let discover = false;
    let discoverRpcs = false;
    let authChecks = true;
    let hidePending = false;
    const exclude: string[] = [];
    let format: "human" | "json" | "sarif" | "markdown" = "human";

    for (let i = 0; i < rest.length; i += 1) {
      const arg = rest[i];
      if (arg === undefined) continue;
      if (arg === "--format") {
        const next = rest[i + 1];
        if (next !== "human" && next !== "json" && next !== "sarif" && next !== "markdown") {
          process.stderr.write("Error: --format must be 'human', 'json', 'sarif', or 'markdown'.\n");
          return 1;
        }
        format = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--format=")) {
        const val = arg.slice("--format=".length);
        if (val !== "human" && val !== "json" && val !== "sarif" && val !== "markdown") {
          process.stderr.write("Error: --format must be 'human', 'json', 'sarif', or 'markdown'.\n");
          return 1;
        }
        format = val;
        continue;
      }
      if (arg === "--lock") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --lock requires a lockfile path.\n");
          return 1;
        }
        lockFile = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--lock=")) {
        const value = arg.slice("--lock=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --lock requires a lockfile path.\n");
          return 1;
        }
        lockFile = value;
        continue;
      }
      if (arg === "--solver") {
        const parsed = parseSolverMode(rest[i + 1]);
        if (parsed === undefined) {
          process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
          return 1;
        }
        solver = parsed;
        i += 1;
        continue;
      }
      if (arg.startsWith("--solver=")) {
        const parsed = parseSolverMode(arg.slice("--solver=".length));
        if (parsed === undefined) {
          process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
          return 1;
        }
        solver = parsed;
        continue;
      }
      if (arg === "--strict") {
        strict = true;
        continue;
      }
      if (arg === "--discover") {
        discover = true;
        continue;
      }
      if (arg === "--discover-rpcs") {
        discoverRpcs = true;
        continue;
      }
      if (arg === "--no-auth-checks") {
        authChecks = false;
        continue;
      }
      if (arg === "--no-pending") {
        hidePending = true;
        continue;
      }
      if (arg === "--exclude") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --exclude requires a path or directory name.\n");
          return 1;
        }
        exclude.push(next);
        i += 1;
        continue;
      }
      if (arg.startsWith("--exclude=")) {
        const value = arg.slice("--exclude=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --exclude requires a path or directory name.\n");
          return 1;
        }
        exclude.push(value);
        continue;
      }
      if (arg.startsWith("-")) {
        process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
        return 1;
      }
      if (target === undefined) {
        target = arg;
      } else {
        process.stderr.write(`Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`);
        return 1;
      }
    }

    try {
      const report = await runAuditCheck({
        ...(target !== undefined ? { target } : {}),
        ...(lockFile !== undefined ? { lockFile } : {}),
        solver,
        strict,
        discover,
        ...(discoverRpcs ? { discoverRpcs: true } : {}),
        authChecks,
        ...(hidePending ? { hidePending: true } : {}),
        ...(exclude.length > 0 ? { exclude } : {}),
      });
      const payload = {
        ok: report.ok,
        version: report.version,
        manifest: report.manifest,
        specEntry: report.specEntry,
        errorCount: report.errorCount,
        warningCount: report.warningCount,
        ...(report.solverUsed !== undefined ? { solverUsed: report.solverUsed } : {}),
        coverage: report.coverage,
        staleEndpoints: report.staleEndpoints,
        changedSchemas: report.changedSchemas,
        newRoutes: report.newRoutes,
        verdictDiagnostics: report.verdictDiagnostics,
        auditDiagnostics: report.auditDiagnostics,
        provedClaimCount: report.provedClaimCount,
        ...(report.omittedPendingCount !== undefined
          ? { omittedPendingCount: report.omittedPendingCount }
          : {}),
      };
      if (format === "json") {
        process.stdout.write(`${formatAuditReportJson(payload)}\n`);
      } else if (format === "sarif") {
        process.stdout.write(`${formatAuditReportSarif(payload)}\n`);
      } else if (format === "markdown") {
        process.stdout.write(`${formatAuditReportMarkdown(payload)}\n`);
      } else {
        process.stdout.write(`${formatAuditReportHuman(payload)}\n`);
      }
      return report.ok ? 0 : 1;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${msg}\n`);
      return 1;
    } finally {
      await shutdownZ3();
    }
  }

  if (sub === "lock") {
    let target: string | undefined;
    let outFile: string | undefined;
    let solver: SolverMode = "auto";

    for (let i = 0; i < rest.length; i += 1) {
      const arg = rest[i];
      if (arg === undefined) continue;
      if (arg === "--out") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --out requires a lockfile path.\n");
          return 1;
        }
        outFile = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--out=")) {
        const value = arg.slice("--out=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --out requires a lockfile path.\n");
          return 1;
        }
        outFile = value;
        continue;
      }
      if (arg === "--solver") {
        const parsed = parseSolverMode(rest[i + 1]);
        if (parsed === undefined) {
          process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
          return 1;
        }
        solver = parsed;
        i += 1;
        continue;
      }
      if (arg.startsWith("--solver=")) {
        const parsed = parseSolverMode(arg.slice("--solver=".length));
        if (parsed === undefined) {
          process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
          return 1;
        }
        solver = parsed;
        continue;
      }
      if (arg.startsWith("-")) {
        process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
        return 1;
      }
      if (target === undefined) {
        target = arg;
      } else {
        process.stderr.write(`Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`);
        return 1;
      }
    }

    try {
      const result = await lockAuditPolicies({
        ...(target !== undefined ? { target } : {}),
        ...(outFile !== undefined ? { outFile } : {}),
        solver,
      });
      if (!result.ok) {
        for (const d of result.verdictDiagnostics) {
          process.stderr.write(`${formatDiagnosticHuman(d)}\n\n`);
        }
        process.stderr.write(`AUDIT LOCK FAILED: ${result.error ?? "Locking failed."}\n`);
        return 1;
      }
      process.stdout.write(
        `AUDIT LOCK OK: ${result.lockPath} (sha256: ${result.hash}, manifest updated: ${result.manifestPath}).\n`,
      );
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${msg}\n`);
      return 1;
    } finally {
      await shutdownZ3();
    }
  }

  if (sub === "sync") {
    let target: string | undefined;
    let endpoint: string | undefined;
    let markVerified = false;
    let markDeclared = false;
    let discover = false;
    let discoverRpcs = false;
    const exclude: string[] = [];
    let lockFile: string | undefined;
    let solver: SolverMode = "auto";

    for (let i = 0; i < rest.length; i += 1) {
      const arg = rest[i];
      if (arg === undefined) continue;
      if (arg === "--endpoint") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --endpoint requires an endpoint name.\n");
          return 1;
        }
        endpoint = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--endpoint=")) {
        const value = arg.slice("--endpoint=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --endpoint requires an endpoint name.\n");
          return 1;
        }
        endpoint = value;
        continue;
      }
      if (arg === "--lock") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --lock requires a lockfile path.\n");
          return 1;
        }
        lockFile = next;
        i += 1;
        continue;
      }
      if (arg.startsWith("--lock=")) {
        const value = arg.slice("--lock=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --lock requires a lockfile path.\n");
          return 1;
        }
        lockFile = value;
        continue;
      }
      if (arg === "--solver") {
        const parsed = parseSolverMode(rest[i + 1]);
        if (parsed === undefined) {
          process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
          return 1;
        }
        solver = parsed;
        i += 1;
        continue;
      }
      if (arg.startsWith("--solver=")) {
        const parsed = parseSolverMode(arg.slice("--solver=".length));
        if (parsed === undefined) {
          process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
          return 1;
        }
        solver = parsed;
        continue;
      }
      if (arg === "--mark-verified") {
        markVerified = true;
        continue;
      }
      if (arg === "--mark-declared") {
        markDeclared = true;
        continue;
      }
      if (arg === "--discover") {
        discover = true;
        continue;
      }
      if (arg === "--discover-rpcs") {
        discoverRpcs = true;
        continue;
      }
      if (arg === "--exclude") {
        const next = rest[i + 1];
        if (next === undefined || next.startsWith("-")) {
          process.stderr.write("Error: --exclude requires a path or directory name.\n");
          return 1;
        }
        exclude.push(next);
        i += 1;
        continue;
      }
      if (arg.startsWith("--exclude=")) {
        const value = arg.slice("--exclude=".length);
        if (value.length === 0) {
          process.stderr.write("Error: --exclude requires a path or directory name.\n");
          return 1;
        }
        exclude.push(value);
        continue;
      }
      if (arg.startsWith("-")) {
        process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
        return 1;
      }
      if (target === undefined) {
        target = arg;
      } else {
        process.stderr.write(`Error: Unexpected extra argument '${arg}'.\n${USAGE}\n`);
        return 1;
      }
    }

    try {
      const result = await syncAuditManifest({
        ...(target !== undefined ? { target } : {}),
        ...(endpoint !== undefined ? { endpoint } : {}),
        ...(lockFile !== undefined ? { lockFile } : {}),
        ...(exclude.length > 0 ? { exclude } : {}),
        solver,
        markVerified,
        markDeclared,
        discover,
        ...(discoverRpcs ? { discoverRpcs: true } : {}),
      });
      if (!result.ok) {
        for (const d of result.verdictDiagnostics) {
          process.stderr.write(`${formatDiagnosticHuman(d)}\n\n`);
        }
        process.stderr.write(`AUDIT SYNC FAILED: ${result.error ?? "Verification failed."}\n`);
        return 1;
      }
      const endpointSummary = markDeclared
        ? `declared endpoints marked verified: ${result.updatedEndpoints.length}`
        : `endpoints updated: ${result.updatedEndpoints.length}`;
      process.stdout.write(
        `AUDIT SYNC OK: ${result.manifestPath} (${endpointSummary}, schemas updated: ${result.updatedSchemas.length}, schemas added: ${result.addedSchemas.length}, routes added: ${result.addedRoutes.length}).\n`,
      );
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${msg}\n`);
      return 1;
    } finally {
      await shutdownZ3();
    }
  }

  process.stderr.write(
    `Error: Unknown audit subcommand '${sub ?? ""}'. Expected 'init', 'lock', 'check', or 'sync'.\n${USAGE}\n`,
  );
  return 1;
}

function loadDiffInput(fileArg: string): SpecLockFile | Program | undefined {
  const lower = fileArg.toLowerCase();
  if (lower.endsWith(".lock.json") || lower.endsWith(".json")) {
    return loadSpecLock(fileArg);
  }
  const input = readSource(fileArg);
  if (input === undefined) {
    return undefined;
  }
  const loaded = loadEntryAst(input.file, input.source);
  const errors = loaded.diagnostics.filter((d) => d.severity === "error");
  if (errors.length > 0) {
    writeHumanDiagnostics(loaded.diagnostics, input.file, input.source, process.stderr);
    return undefined;
  }
  return loaded.program;
}

async function runDiff(args: string[]): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let format: "human" | "json" | "markdown" = "human";
  let solver: SolverMode = "auto";
  let failOnWidening = false;
  const positional: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === "--format") {
      const next = args[i + 1];
      if (next !== "human" && next !== "json" && next !== "markdown") {
        process.stderr.write("Error: --format must be 'human', 'json', or 'markdown'.\n");
        return 1;
      }
      format = next;
      i += 1;
      continue;
    }

    if (arg.startsWith("--format=")) {
      const value = arg.slice("--format=".length);
      if (value !== "human" && value !== "json" && value !== "markdown") {
        process.stderr.write("Error: --format must be 'human', 'json', or 'markdown'.\n");
        return 1;
      }
      format = value;
      continue;
    }

    if (arg === "--solver") {
      const parsed = parseSolverMode(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
        return 1;
      }
      solver = parsed;
      i += 1;
      continue;
    }

    if (arg.startsWith("--solver=")) {
      const parsed = parseSolverMode(arg.slice("--solver=".length));
      if (parsed === undefined) {
        process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
        return 1;
      }
      solver = parsed;
      continue;
    }

    if (arg === "--fail-on-widening") {
      failOnWidening = true;
      continue;
    }

    if (arg.startsWith("-")) {
      process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
      return 1;
    }

    positional.push(arg);
  }

  if (positional.length !== 2) {
    process.stderr.write(`Error: 'verdict diff' requires <old> and <new> arguments.\n${USAGE}\n`);
    return 1;
  }

  const oldArg = positional[0];
  const newArg = positional[1];
  if (oldArg === undefined || newArg === undefined) {
    process.stderr.write(`Error: 'verdict diff' requires <old> and <new> arguments.\n${USAGE}\n`);
    return 1;
  }

  const oldInput = loadDiffInput(oldArg);
  if (oldInput === undefined) {
    return 1;
  }
  const newInput = loadDiffInput(newArg);
  if (newInput === undefined) {
    return 1;
  }

  try {
    const result = await diffSpecs(oldInput, newInput, { solver });
    if (format === "json") {
      process.stdout.write(`${formatSpecDiffJson(result)}\n`);
    } else if (format === "markdown") {
      process.stdout.write(`${formatSpecDiffMarkdown(result)}\n`);
    } else {
      process.stdout.write(`${formatSpecDiffHuman(result)}\n`);
    }
    if (failOnWidening && (result.hasWidening || result.hasUnknown)) {
      return 1;
    }
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${msg}\n`);
    return 1;
  } finally {
    await shutdownZ3();
  }
}

function runLsp(args: string[]): number {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let solver: SolverMode = "builtin";
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined || arg === "--stdio") continue;
    if (arg === "--solver") {
      const parsed = parseSolverMode(args[i + 1]);
      if (parsed === undefined) {
        process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
        return 1;
      }
      solver = parsed;
      i += 1;
      continue;
    }
    if (arg.startsWith("--solver=")) {
      const parsed = parseSolverMode(arg.slice("--solver=".length));
      if (parsed === undefined) {
        process.stderr.write("Error: --solver must be 'auto', 'builtin', or 'z3'.\n");
        return 1;
      }
      solver = parsed;
      continue;
    }
    process.stderr.write(`Error: Unknown option '${arg}'.\n${USAGE}\n`);
    return 1;
  }
  startVerdictLspServer({ solver });
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const cmd = argv[0];
  if (cmd === undefined || cmd === "--help" || cmd === "-h") {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (cmd === "--version" || cmd === "-v") {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (cmd === "check") {
    return runCheck(argv.slice(1));
  }
  if (cmd === "build") {
    return runBuild(argv.slice(1));
  }
  if (cmd === "lock") {
    return runLock(argv.slice(1));
  }
  if (cmd === "diff") {
    return runDiff(argv.slice(1));
  }
  if (cmd === "migrate") {
    return runMigrate(argv.slice(1));
  }
  if (cmd === "import") {
    return runImport(argv.slice(1));
  }
  if (cmd === "audit") {
    return runAudit(argv.slice(1));
  }
  if (cmd === "mcp") {
    await startVerdictMcpServer();
    return 0;
  }
  if (cmd === "lsp") {
    return runLsp(argv.slice(1));
  }
  if (cmd === "init") {
    return runInit(argv.slice(1));
  }
  if (cmd === "ast") {
    return runAst(argv.slice(1));
  }

  process.stderr.write(`Error: Unknown command '${cmd}'.\n${USAGE}\n`);
  return 1;
}

function scheduleZombieExit(code: number): void {
  const cmd = process.argv[2];
  if (cmd === "mcp" || cmd === "lsp") return;
  let retries = 0;
  const maxRetries = 20;
  const checkAndExit = (): void => {
    if (
      (process.stdout.writableLength > 0 || process.stderr.writableLength > 0) &&
      retries < maxRetries
    ) {
      retries += 1;
      const next = setTimeout(checkAndExit, 250);
      next.unref();
      return;
    }
    process.exit(code);
  };
  const t = setTimeout(checkAndExit, 250);
  t.unref();
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
    scheduleZombieExit(code);
  },
  (err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Fatal error: ${msg}\n`);
    process.exitCode = 1;
    scheduleZombieExit(1);
  },
);
