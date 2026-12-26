import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import {
  compileWithResolver,
  extractSpecLock,
  parseSpecLock,
  type CheckPipelineResult,
  type Diagnostic,
  type ModuleResolver,
  type SolverMode,
  type SpecLockFile,
} from "@verdict-lang/compiler";
import {
  buildProjectHelperIndex,
  findOpenRlsPolicyFindings,
  isAuthFlowDiagnosticSuppressed,
  parseAuthFlowIgnores,
  scanSourceForAuthFlowFindings,
  scanSupabaseConfigAuthFindings,
} from "./auth-checks.js";
import {
  discoverExposedPostgrestRpcs,
  findSqlSecurityFindings,
} from "./sql-checks.js";
import { emitVerdictSpec } from "./emitter.js";
import { importDrizzleSchema } from "./importers/drizzle.js";
import { importOpenApiSpec } from "./importers/openapi.js";
import { importPrismaSchema } from "./importers/prisma.js";
import { discoverRoutesInSource } from "./importers/routes.js";
import { importEmbeddedSqlDdl, importSqlDdl } from "./importers/sql.js";
import { importSupabaseTypes } from "./importers/supabase-types.js";
import {
  emptyAuditIR,
  mergeAuditIRs,
  type AuditIR,
  type ImportedEndpoint,
} from "./ir.js";
import {
  evaluateAuditDrift,
  hashNormalizedContent,
  parseAuditManifest,
  type AuditCoverage,
  type AuditDiagnostic,
  type AuditEndpointMapping,
  type AuditManifest,
  type AuditReportPayload,
  type AuditSchemaSource,
} from "./manifest.js";

const IGNORED_DIRS = new Set<string>([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".verdict",
  "venv",
  ".venv",
  "__pycache__",
  "target",
  "vendor",
  "coverage",
  ".turbo",
  ".cache",
  "out",
  "_skills",
  ".agents",
  ".claude",
  ".cursor",
  ".vercel",
]);

const ROUTE_SOURCE_EXTS = new Set<string>([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rb",
  ".php",
  ".java",
  ".rs",
  ".cs",
]);

const MAX_SCAN_FILE_BYTES = 2_097_152;
const MAX_SCAN_FILES = 2_000;
const MAX_SCAN_DIRS = 5_000;
const MAX_SCAN_DEPTH = 32;

export function toPosixRelative(fromDir: string, targetPath: string): string {
  return path.relative(fromDir, targetPath).replaceAll("\\", "/");
}

function normKey(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === "win32"
    ? resolved.replaceAll("\\", "/").toLowerCase()
    : resolved;
}

function assertPathWithinRoot(
  targetPath: string,
  canonicalRoot: string,
  label: string,
): string {
  const abs = path.resolve(targetPath);
  const rel = path.relative(canonicalRoot, abs);
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(`${label} '${targetPath}' escapes project root '${canonicalRoot}'.`);
  }
  let isSymlink = false;
  try {
    isSymlink = lstatSync(abs).isSymbolicLink();
  } catch {
    isSymlink = false;
  }
  if (isSymlink) {
    let realLink: string;
    try {
      realLink = realpathSync(abs);
    } catch {
      throw new Error(`${label} '${targetPath}' is a dangling symlink.`);
    }
    const linkRel = path.relative(canonicalRoot, realLink);
    if (linkRel === ".." || linkRel.startsWith(`..${path.sep}`) || path.isAbsolute(linkRel)) {
      throw new Error(`${label} '${targetPath}' resolves via symlink outside project root.`);
    }
    return realLink;
  }
  let current = abs;
  const tail: string[] = [];
  while (!existsSync(current)) {
    const parent = path.dirname(current);
    if (parent === current) break;
    tail.push(path.basename(current));
    current = parent;
  }
  if (existsSync(current)) {
    const realAncestor = realpathSync(current);
    const resolvedTarget =
      tail.length > 0 ? path.join(realAncestor, ...tail.reverse()) : realAncestor;
    const realRel = path.relative(canonicalRoot, resolvedTarget);
    if (realRel === ".." || realRel.startsWith(`..${path.sep}`) || path.isAbsolute(realRel)) {
      throw new Error(`${label} '${targetPath}' resolves via symlink outside project root.`);
    }
    return resolvedTarget;
  }
  return abs;
}

function createConfinedModuleResolver(canonicalRoot: string): ModuleResolver {
  return {
    resolve(fromFile: string, specifier: string): string {
      if (!specifier.toLowerCase().endsWith(".vrd")) {
        throw new Error(`Only '.vrd' module imports are allowed (got '${specifier}').`);
      }
      const candidate = path.resolve(path.dirname(fromFile), specifier);
      assertPathWithinRoot(candidate, canonicalRoot, "Module import");
      return candidate;
    },
    read(resolvedFile: string): string {
      const real = assertPathWithinRoot(resolvedFile, canonicalRoot, "Module import");
      if (!real.toLowerCase().endsWith(".vrd")) {
        throw new Error(`Only '.vrd' module imports are allowed (got '${resolvedFile}').`);
      }
      const stat = statSync(real);
      if (!stat.isFile()) {
        throw new Error(`Module import '${resolvedFile}' is not a regular file.`);
      }
      if (stat.size > MAX_SCAN_FILE_BYTES) {
        throw new Error(
          `Module import '${resolvedFile}' exceeds maximum allowed size (${MAX_SCAN_FILE_BYTES} bytes).`,
        );
      }
      return readFileSync(real, "utf8");
    },
  };
}

function parseSimpleGitignoreEntries(rootDir: string): string[] {
  const gitignorePath = path.join(rootDir, ".gitignore");
  const text = safeReadText(gitignorePath);
  if (text === undefined) return [];
  const entries: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#") || line.startsWith("!")) continue;
    if (/[*?[\]]/.test(line)) continue;
    const normalized = line.replace(/^\/+/, "").replace(/\/+$/, "").replaceAll("\\", "/");
    if (normalized.length > 0 && !normalized.startsWith("..")) {
      entries.push(normalized);
    }
  }
  return entries;
}

function globToRegExp(pattern: string): RegExp | undefined {
  const normalized = pattern
    .replaceAll("\\", "/")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "")
    .replace(/\*{3,}/g, "**");
  if (normalized.length === 0 || normalized.length > 256) {
    return undefined;
  }
  const escaped = normalized
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\//g, "\0GLOBSTAR_SLASH\0")
    .replace(/\*\*/g, "\0GLOBSTAR\0")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/\0GLOBSTAR_SLASH\0/g, "(?:.+/)?")
    .replace(/\0GLOBSTAR\0/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

interface ExcludeMatchers {
  names: Set<string>;
  prefixes: string[];
  pathGlobs: RegExp[];
  nameGlobs: RegExp[];
}

function buildExcludeMatchers(rootDir: string, extraExcludes?: string[]): ExcludeMatchers {
  const names = new Set<string>(IGNORED_DIRS);
  const prefixes: string[] = [];
  const pathGlobs: RegExp[] = [];
  const nameGlobs: RegExp[] = [];
  const combined = [
    ...parseSimpleGitignoreEntries(rootDir),
    ...(extraExcludes ?? []),
  ];
  for (const raw of combined) {
    const cleaned = raw.trim().replace(/^\/+/, "").replace(/\/+$/, "").replaceAll("\\", "/");
    if (cleaned.length === 0) continue;
    if (/[*?]/.test(cleaned)) {
      const rx = globToRegExp(cleaned);
      if (rx === undefined) continue;
      if (cleaned.includes("/")) {
        pathGlobs.push(rx);
      } else {
        nameGlobs.push(rx);
      }
    } else if (cleaned.includes("/")) {
      prefixes.push(cleaned.toLowerCase());
    } else {
      names.add(cleaned);
    }
  }
  return { names, prefixes, pathGlobs, nameGlobs };
}

function isExcludedRelPath(
  relPosix: string,
  entryName: string,
  matchers: ExcludeMatchers,
): boolean {
  if (matchers.names.has(entryName)) return true;
  for (const rx of matchers.nameGlobs) {
    if (rx.test(entryName)) return true;
  }
  const lower = relPosix.toLowerCase();
  for (const prefix of matchers.prefixes) {
    if (lower === prefix || lower.startsWith(`${prefix}/`)) return true;
  }
  for (const rx of matchers.pathGlobs) {
    if (rx.test(relPosix)) return true;
  }
  return false;
}

function walkProjectFiles(
  rootDir: string,
  extraExcludes?: string[],
): { files: string[]; truncated: boolean } {
  const matchers = buildExcludeMatchers(rootDir, extraExcludes);
  const results: string[] = [];
  const stack: Array<{ dir: string; depth: number }> = [{ dir: rootDir, depth: 0 }];
  let visitedDirs = 0;
  let truncated = false;

  while (stack.length > 0 && results.length < MAX_SCAN_FILES && visitedDirs < MAX_SCAN_DIRS) {
    const { dir: current, depth } = stack.pop()!;
    visitedDirs += 1;
    let entries;
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      const rel = toPosixRelative(rootDir, fullPath);
      if (isExcludedRelPath(rel, entry.name, matchers)) continue;
      if (entry.isDirectory()) {
        if (depth < MAX_SCAN_DEPTH) {
          stack.push({ dir: fullPath, depth: depth + 1 });
        } else {
          truncated = true;
        }
      } else if (entry.isFile()) {
        results.push(fullPath);
        if (results.length >= MAX_SCAN_FILES) {
          truncated = true;
          break;
        }
      }
    }
  }

  if (visitedDirs >= MAX_SCAN_DIRS && stack.length > 0) {
    truncated = true;
  }

  return { files: results.sort(), truncated };
}

function isOpenApiCandidate(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    /^(?:openapi|swagger)(?:[._-][a-z0-9]+)?\.(?:json|ya?ml)$/.test(lower)
  );
}

function safeReadText(filePath: string): string | undefined {
  try {
    const stat = statSync(filePath);
    if (!stat.isFile() || stat.size > MAX_SCAN_FILE_BYTES) return undefined;
    return readFileSync(filePath, "utf8");
  } catch {
    return undefined;
  }
}

interface ProjectScanSnapshot {
  files: string[];
  truncated: boolean;
  readText: (absFile: string) => string | undefined;
  getRoutes: (absFile: string, rel: string, text: string) => ImportedEndpoint[];
}

function createProjectScanSnapshot(
  canonicalRoot: string,
  extraExcludes?: string[],
): ProjectScanSnapshot {
  const { files, truncated } = walkProjectFiles(canonicalRoot, extraExcludes);
  const textCache = new Map<string, string | undefined>();
  const routesCache = new Map<string, ImportedEndpoint[]>();

  return {
    files,
    truncated,
    readText(absFile: string): string | undefined {
      if (textCache.has(absFile)) {
        return textCache.get(absFile);
      }
      const text = safeReadText(absFile);
      textCache.set(absFile, text);
      return text;
    },
    getRoutes(absFile: string, rel: string, text: string): ImportedEndpoint[] {
      const cached = routesCache.get(absFile);
      if (cached !== undefined) {
        return cached;
      }
      const found = discoverRoutesInSource(text, rel);
      routesCache.set(absFile, found);
      return found;
    },
  };
}

function discoverRoutesInDirInternal(
  rootDir: string,
  extraExcludes?: string[],
  snapshot?: ProjectScanSnapshot,
): { endpoints: ImportedEndpoint[]; truncated: boolean } {
  const canonicalRoot = realpathSync(path.resolve(rootDir));
  const scan = snapshot ?? createProjectScanSnapshot(canonicalRoot, extraExcludes);
  const endpoints: ImportedEndpoint[] = [];
  const seen = new Set<string>();
  const usedNames = new Set<string>();

  for (const absFile of scan.files) {
    const ext = path.extname(absFile).toLowerCase();
    if (!ROUTE_SOURCE_EXTS.has(ext)) continue;
    const text = scan.readText(absFile);
    if (text === undefined) continue;
    const rel = toPosixRelative(canonicalRoot, absFile);
    const found = scan.getRoutes(absFile, rel, text);
    for (const ep of found) {
      const key = `${ep.method}|${ep.route}|${ep.sourceFile ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);

      let uniqueName = ep.name;
      let counter = 2;
      while (usedNames.has(uniqueName)) {
        uniqueName = `${ep.name}${counter}`;
        counter += 1;
      }
      usedNames.add(uniqueName);
      endpoints.push({ ...ep, name: uniqueName });
    }
  }

  return { endpoints, truncated: scan.truncated };
}

export function discoverRoutesInDir(
  rootDir: string,
  extraExcludes?: string[],
): ImportedEndpoint[] {
  return discoverRoutesInDirInternal(rootDir, extraExcludes).endpoints;
}

function mergeExcludes(a?: string[], b?: string[]): string[] | undefined {
  const out = new Set<string>([...(a ?? []), ...(b ?? [])]);
  return out.size > 0 ? [...out] : undefined;
}

function isIgnoredSqlHelperFile(canonicalRoot: string, absFile: string): boolean {
  const rel = toPosixRelative(canonicalRoot, absFile).toLowerCase();
  if (/(?:^|\/)(?:temp_|tmp_)[^/]*\.sql$/i.test(rel) || /\.bak\.sql$/i.test(rel)) {
    return true;
  }
  if (rel.includes("/migrations/") || rel.startsWith("migrations/")) {
    return false;
  }
  return /(?:^|\/)[^/]*dump[^/]*\.sql$/i.test(rel);
}

function hasSchemaDdl(sql: string): boolean {
  return /\b(?:CREATE\s+(?:TABLE|TYPE|UNIQUE\s+INDEX|INDEX|POLICY)|ALTER\s+TABLE|DROP\s+POLICY)\b/i.test(
    sql,
  );
}

function hasAuditableSql(sql: string): boolean {
  return (
    hasSchemaDdl(sql) ||
    /\b(?:CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION|ALTER\s+FUNCTION|DROP\s+FUNCTION|GRANT\s+|REVOKE\s+)\b/i.test(
      sql,
    )
  );
}

function isSupabaseTypesCandidate(fileName: string): boolean {
  return /^(?:database|supabase|db)(?:[._-]database)?\.types\.ts$|^(?:database|supabase)\.d\.ts$/i.test(
    fileName,
  );
}

function isEmbeddedSqlCandidate(relPosix: string): boolean {
  const lower = relPosix.toLowerCase();
  if (lower.endsWith(".d.ts") || /\.(?:test|spec)\.[^.]+$/.test(lower)) return false;
  if (/(?:^|\/)(?:tests?|__tests__|mocks?|fixtures?)\//.test(lower)) return false;
  return /\.(?:ts|mts|js|mjs|py|go|rs)$/.test(lower);
}

const EMBEDDED_SQL_PATH_RE = /(?:db|store|schema|sqlite|database|migration|repo|storage)/i;
const EMBEDDED_SQL_LIB_RE = /\b(?:sqlite3|node:sqlite|better-sqlite3|DatabaseSync)\b/;

const SAFE_SUPABASE_FN_NAME_RE = /^[A-Za-z0-9_-]+$/;

function discoverExposedRpcsInDir(
  canonicalRoot: string,
  extraExcludes?: string[],
  snapshot?: ProjectScanSnapshot,
): { endpoints: ImportedEndpoint[]; truncated: boolean } {
  const scan = snapshot ?? createProjectScanSnapshot(canonicalRoot, extraExcludes);
  const sqlIrs: AuditIR[] = [];
  for (const absFile of scan.files) {
    if (path.extname(absFile).toLowerCase() !== ".sql") continue;
    if (isIgnoredSqlHelperFile(canonicalRoot, absFile)) continue;
    const text = scan.readText(absFile);
    if (text === undefined || !hasAuditableSql(text)) continue;
    const rel = toPosixRelative(canonicalRoot, absFile);
    sqlIrs.push(importSqlDdl(text, rel));
  }
  if (sqlIrs.length === 0) {
    return { endpoints: [], truncated: scan.truncated };
  }
  return {
    endpoints: discoverExposedPostgrestRpcs(mergeAuditIRs(sqlIrs)),
    truncated: scan.truncated,
  };
}

function discoverSchemaSourcesInDir(
  canonicalRoot: string,
  extraExcludes?: string[],
): { schemaSources: AuditSchemaSource[]; truncated: boolean } {
  const { files, truncated } = walkProjectFiles(canonicalRoot, extraExcludes);
  const schemaSources: AuditSchemaSource[] = [];
  const seen = new Set<string>();

  const record = (absFile: string, kind: AuditSchemaSource["kind"], text: string): void => {
    const key = normKey(absFile);
    if (seen.has(key)) return;
    seen.add(key);
    schemaSources.push({
      path: toPosixRelative(canonicalRoot, absFile),
      kind,
      sha256: hashNormalizedContent(text),
    });
  };

  for (const absFile of files) {
    const ext = path.extname(absFile).toLowerCase();
    const base = path.basename(absFile);
    const baseLower = base.toLowerCase();
    if (ext === ".sql" && !isIgnoredSqlHelperFile(canonicalRoot, absFile)) {
      const text = safeReadText(absFile);
      if (text !== undefined && hasAuditableSql(text)) {
        record(absFile, "sql", text);
      }
      continue;
    }
    if (isSupabaseTypesCandidate(base)) {
      const text = safeReadText(absFile);
      if (
        text !== undefined &&
        /\bexport\s+(?:type|interface)\s+Database\b/.test(text) &&
        /\bTables\s*:\s*\{/.test(text) &&
        /\bRow\s*:\s*\{/.test(text)
      ) {
        record(absFile, "supabase-types", text);
      }
      continue;
    }
    if (baseLower === "schema.prisma") {
      const text = safeReadText(absFile);
      if (text !== undefined) record(absFile, "prisma", text);
      continue;
    }
    if (isOpenApiCandidate(base)) {
      const text = safeReadText(absFile);
      if (text !== undefined) record(absFile, "openapi", text);
      continue;
    }
    if (ext === ".ts" || ext === ".js" || ext === ".mts" || ext === ".mjs") {
      const rel = toPosixRelative(canonicalRoot, absFile);
      const relLower = rel.toLowerCase();
      const isCandidateLoc =
        baseLower.includes("schema") ||
        relLower.startsWith("db/") ||
        relLower.includes("/db/") ||
        relLower.startsWith("drizzle/") ||
        relLower.includes("/drizzle/");
      if (isCandidateLoc) {
        const text = safeReadText(absFile);
        if (text !== undefined && /\b(?:pgTable|sqliteTable|mysqlTable)\s*\(/.test(text)) {
          record(absFile, "drizzle", text);
          continue;
        }
      }
    }
    const rel = toPosixRelative(canonicalRoot, absFile);
    if (isEmbeddedSqlCandidate(rel)) {
      const text = safeReadText(absFile);
      if (
        text !== undefined &&
        /\bCREATE\s+TABLE\b/i.test(text) &&
        (EMBEDDED_SQL_PATH_RE.test(rel) || EMBEDDED_SQL_LIB_RE.test(text))
      ) {
        const embIr = importEmbeddedSqlDdl(text, rel);
        if (embIr.models.length > 0) {
          record(absFile, "embedded-sql", text);
        }
      }
    }
  }

  return { schemaSources, truncated };
}

function scanAuthFlowInDirInternal(
  rootDir: string,
  extraExcludes?: string[],
  snapshot?: ProjectScanSnapshot,
): { findings: AuditDiagnostic[]; truncated: boolean } {
  const canonicalRoot = realpathSync(path.resolve(rootDir));
  const scan = snapshot ?? createProjectScanSnapshot(canonicalRoot, extraExcludes);
  const findings: AuditDiagnostic[] = [];

  const sqlIrs: AuditIR[] = [];
  const sqlIgnoresByFile = new Map<string, ReturnType<typeof parseAuthFlowIgnores>>();
  const sourceFiles: Array<{ absFile: string; relativePath: string; source: string }> = [];
  for (const absFile of scan.files) {
    const ext = path.extname(absFile).toLowerCase();
    if (ext === ".sql") {
      if (isIgnoredSqlHelperFile(canonicalRoot, absFile)) continue;
      const text = scan.readText(absFile);
      if (text === undefined || !hasAuditableSql(text)) continue;
      const rel = toPosixRelative(canonicalRoot, absFile);
      sqlIgnoresByFile.set(rel, parseAuthFlowIgnores(text.split(/\r?\n/)));
      sqlIrs.push(importSqlDdl(text, rel));
      continue;
    }
    if (!ROUTE_SOURCE_EXTS.has(ext)) continue;
    const text = scan.readText(absFile);
    if (text === undefined) continue;
    const rel = toPosixRelative(canonicalRoot, absFile);
    sourceFiles.push({ absFile, relativePath: rel, source: text });
  }

  const helperIndex = buildProjectHelperIndex(sourceFiles);
  for (const file of sourceFiles) {
    const routes = scan.getRoutes(file.absFile, file.relativePath, file.source);
    findings.push(
      ...scanSourceForAuthFlowFindings(file.source, file.relativePath, helperIndex, routes),
    );
  }

  if (sqlIrs.length > 0) {
    const mergedSql = mergeAuditIRs(sqlIrs);
    const sqlFindings = [
      ...findOpenRlsPolicyFindings(
        mergedSql.rlsHints,
        mergedSql.models,
        mergedSql.sqlPrivilegeOps,
      ),
      ...findSqlSecurityFindings(mergedSql),
    ];
    for (const diag of sqlFindings) {
      const ignores = sqlIgnoresByFile.get(diag.span.file);
      if (
        ignores !== undefined &&
        isAuthFlowDiagnosticSuppressed(diag, ignores.lineIgnores, ignores.fileIgnores)
      ) {
        continue;
      }
      findings.push(diag);
    }
  }

  const configPath = assertPathWithinRoot(
    path.join(canonicalRoot, "supabase", "config.toml"),
    canonicalRoot,
    "supabase/config.toml",
  );
  const configToml = safeReadText(configPath);
  if (configToml !== undefined) {
    findings.push(
      ...scanSupabaseConfigAuthFindings(configToml, (fnName) => {
        if (!SAFE_SUPABASE_FN_NAME_RE.test(fnName)) {
          return undefined;
        }
        for (const ext of ["ts", "mts", "js", "mjs"]) {
          let abs: string;
          try {
            abs = assertPathWithinRoot(
              path.join(canonicalRoot, "supabase", "functions", fnName, `index.${ext}`),
              canonicalRoot,
              `Supabase function '${fnName}'`,
            );
          } catch {
            continue;
          }
          const src = scan.readText(abs);
          if (src !== undefined) {
            return { relPath: toPosixRelative(canonicalRoot, abs), source: src };
          }
        }
        return undefined;
      }),
    );
  }

  return { findings, truncated: scan.truncated };
}

export function scanAuthFlowInDir(
  rootDir: string,
  extraExcludes?: string[],
): AuditDiagnostic[] {
  return scanAuthFlowInDirInternal(rootDir, extraExcludes).findings;
}

export interface ImportFromDiskOptions {
  rootDir?: string;
  sqlFiles?: string[];
  prismaFile?: string;
  openapiFile?: string;
  discoverRoutes?: boolean;
  discoverRpcs?: boolean;
  exclude?: string[];
}

export interface ImportFromDiskResult {
  ir: AuditIR;
  schemaSources: AuditSchemaSource[];
  modelsVrd: string;
  policiesVrd: string;
  appVrd: string;
  warnings: string[];
}

export function importProjectFromDisk(
  options: ImportFromDiskOptions,
): ImportFromDiskResult {
  const baseDir = path.resolve(options.rootDir ?? ".");
  const canonicalRoot = existsSync(baseDir) ? realpathSync(baseDir) : baseDir;
  const irs: AuditIR[] = [];
  const schemaSources: AuditSchemaSource[] = [];
  const seenSchemaPaths = new Set<string>();

  let sqlPaths = (options.sqlFiles ?? []).map((p) => path.resolve(p));
  let prismaPath = options.prismaFile !== undefined ? path.resolve(options.prismaFile) : undefined;
  let openapiPath = options.openapiFile !== undefined ? path.resolve(options.openapiFile) : undefined;
  let drizzlePaths: string[] = [];
  let supabaseTypesPaths: string[] = [];
  let embeddedSqlPaths: string[] = [];
  const autoDiscoveredSql = sqlPaths.length === 0;

  const scanWarnings: string[] = [];
  if (options.rootDir !== undefined && existsSync(canonicalRoot)) {
    const walk = walkProjectFiles(canonicalRoot, options.exclude);
    if (walk.truncated) {
      scanWarnings.push(
        `File scan hit MAX_SCAN_FILES (${MAX_SCAN_FILES}) or MAX_SCAN_DIRS (${MAX_SCAN_DIRS}) limit; pass --exclude to narrow the scan.`,
      );
    }
    const allFiles = walk.files;
    if (sqlPaths.length === 0) {
      sqlPaths = allFiles.filter(
        (f) =>
          path.extname(f).toLowerCase() === ".sql" &&
          !isIgnoredSqlHelperFile(canonicalRoot, f),
      );
    }
    if (prismaPath === undefined) {
      prismaPath = allFiles.find((f) => path.basename(f).toLowerCase() === "schema.prisma");
    }
    if (openapiPath === undefined) {
      openapiPath = allFiles.find((f) => isOpenApiCandidate(path.basename(f)));
    }
    supabaseTypesPaths = allFiles.filter((f) => {
      if (!isSupabaseTypesCandidate(path.basename(f))) return false;
      const text = safeReadText(f);
      return (
        text !== undefined &&
        /\bexport\s+(?:type|interface)\s+Database\b/.test(text) &&
        /\bTables\s*:\s*\{/.test(text) &&
        /\bRow\s*:\s*\{/.test(text)
      );
    });
    drizzlePaths = allFiles.filter((f) => {
      const ext = path.extname(f).toLowerCase();
      if (ext !== ".ts" && ext !== ".js" && ext !== ".mts" && ext !== ".mjs") return false;
      const rel = toPosixRelative(canonicalRoot, f).toLowerCase();
      const base = path.basename(rel);
      const isCandidateLoc =
        base.includes("schema") ||
        rel.startsWith("db/") ||
        rel.includes("/db/") ||
        rel.startsWith("drizzle/") ||
        rel.includes("/drizzle/");
      if (!isCandidateLoc) return false;
      const text = safeReadText(f);
      return text !== undefined && /\b(?:pgTable|sqliteTable|mysqlTable)\s*\(/.test(text);
    });
    embeddedSqlPaths = allFiles.filter((f) => {
      const rel = toPosixRelative(canonicalRoot, f);
      if (!isEmbeddedSqlCandidate(rel)) return false;
      const text = safeReadText(f);
      if (text === undefined || !/\bCREATE\s+TABLE\b/i.test(text)) return false;
      return EMBEDDED_SQL_PATH_RE.test(rel) || EMBEDDED_SQL_LIB_RE.test(text);
    });
  }

  const recordSchema = (absFile: string, kind: AuditSchemaSource["kind"], text: string): string => {
    const rel = toPosixRelative(canonicalRoot, absFile);
    const key = normKey(absFile);
    if (!seenSchemaPaths.has(key)) {
      seenSchemaPaths.add(key);
      schemaSources.push({
        path: rel,
        kind,
        sha256: hashNormalizedContent(text),
      });
    }
    return rel;
  };

  const sqlIrs: AuditIR[] = [];
  for (const sqlAbs of sqlPaths) {
    const text = safeReadText(sqlAbs);
    if (text === undefined) {
      const ir = emptyAuditIR();
      ir.warnings.push(`Could not read SQL file '${sqlAbs}'.`);
      irs.push(ir);
      continue;
    }
    if (autoDiscoveredSql && !hasAuditableSql(text)) {
      continue;
    }
    const rel = recordSchema(sqlAbs, "sql", text);
    const sqlIr = importSqlDdl(text, rel);
    sqlIrs.push(sqlIr);
    irs.push(sqlIr);
  }

  for (const sbTypesAbs of supabaseTypesPaths) {
    const text = safeReadText(sbTypesAbs);
    if (text === undefined) continue;
    const rel = recordSchema(sbTypesAbs, "supabase-types", text);
    irs.push(importSupabaseTypes(text, rel));
  }

  if (prismaPath !== undefined) {
    const text = safeReadText(prismaPath);
    if (text === undefined) {
      const ir = emptyAuditIR();
      ir.warnings.push(`Could not read Prisma file '${prismaPath}'.`);
      irs.push(ir);
    } else {
      const rel = recordSchema(prismaPath, "prisma", text);
      irs.push(importPrismaSchema(text, rel));
    }
  }

  if (openapiPath !== undefined) {
    const text = safeReadText(openapiPath);
    if (text === undefined) {
      const ir = emptyAuditIR();
      ir.warnings.push(`Could not read OpenAPI file '${openapiPath}'.`);
      irs.push(ir);
    } else {
      const rel = recordSchema(openapiPath, "openapi", text);
      irs.push(importOpenApiSpec(text, rel));
    }
  }

  for (const drizzleAbs of drizzlePaths) {
    const text = safeReadText(drizzleAbs);
    if (text === undefined) continue;
    const rel = recordSchema(drizzleAbs, "drizzle", text);
    irs.push(importDrizzleSchema(text, rel));
  }

  for (const embAbs of embeddedSqlPaths) {
    const text = safeReadText(embAbs);
    if (text === undefined) continue;
    const rel = toPosixRelative(canonicalRoot, embAbs);
    const embIr = importEmbeddedSqlDdl(text, rel);
    if (embIr.models.length > 0) {
      recordSchema(embAbs, "embedded-sql", text);
      irs.push(embIr);
    }
  }

  if (options.discoverRoutes !== false && existsSync(canonicalRoot)) {
    const routeScan = discoverRoutesInDirInternal(canonicalRoot, options.exclude);
    if (routeScan.truncated) {
      scanWarnings.push(
        `Route scan hit limit (MAX_SCAN_FILES=${MAX_SCAN_FILES}, MAX_SCAN_DIRS=${MAX_SCAN_DIRS}, or MAX_SCAN_DEPTH=${MAX_SCAN_DEPTH}); pass --exclude to narrow the scan.`,
      );
    }
    if (routeScan.endpoints.length > 0) {
      const routeIr = emptyAuditIR();
      routeIr.endpoints.push(...routeScan.endpoints);
      irs.push(routeIr);
    }
  }

  if (options.discoverRpcs === true && sqlIrs.length > 0) {
    const rpcEndpoints = discoverExposedPostgrestRpcs(mergeAuditIRs(sqlIrs));
    if (rpcEndpoints.length > 0) {
      const rpcIr = emptyAuditIR();
      rpcIr.endpoints.push(...rpcEndpoints);
      irs.push(rpcIr);
    }
  }

  const merged = mergeAuditIRs(irs);
  const emitted = emitVerdictSpec(merged);

  return {
    ir: merged,
    schemaSources,
    modelsVrd: emitted.modelsVrd,
    policiesVrd: emitted.policiesVrd,
    appVrd: emitted.appVrd,
    warnings: [...scanWarnings, ...emitted.warnings],
  };
}

export interface InitAuditOptions {
  rootDir: string;
  outDir?: string;
  sqlFiles?: string[];
  prismaFile?: string;
  openapiFile?: string;
  force?: boolean;
  exclude?: string[];
  discoverRpcs?: boolean;
}

export interface InitAuditResult {
  outDir: string;
  manifestPath: string;
  modelsPath: string;
  policiesPath: string;
  appPath: string;
  manifest: AuditManifest;
  warnings: string[];
  compileErrors: Diagnostic[];
}

export async function initAuditProject(
  options: InitAuditOptions,
): Promise<InitAuditResult> {
  const canonicalRoot = realpathSync(path.resolve(options.rootDir));
  const outDir = assertPathWithinRoot(
    options.outDir !== undefined
      ? path.resolve(options.outDir)
      : path.join(canonicalRoot, ".verdict"),
    canonicalRoot,
    "outDir",
  );

  const modelsPath = assertPathWithinRoot(path.join(outDir, "models.vrd"), canonicalRoot, "models.vrd");
  const policiesPath = assertPathWithinRoot(path.join(outDir, "policies.vrd"), canonicalRoot, "policies.vrd");
  const appPath = assertPathWithinRoot(path.join(outDir, "app.vrd"), canonicalRoot, "app.vrd");
  const manifestPath = assertPathWithinRoot(
    path.join(outDir, "audit.manifest.json"),
    canonicalRoot,
    "audit.manifest.json",
  );

  if (!options.force) {
    for (const candidate of [modelsPath, policiesPath, appPath, manifestPath]) {
      if (existsSync(candidate)) {
        throw new Error(
          `File '${candidate}' already exists. Pass --force to overwrite.`,
        );
      }
    }
  }

  const imported = importProjectFromDisk({
    rootDir: canonicalRoot,
    ...(options.sqlFiles !== undefined ? { sqlFiles: options.sqlFiles } : {}),
    ...(options.prismaFile !== undefined ? { prismaFile: options.prismaFile } : {}),
    ...(options.openapiFile !== undefined ? { openapiFile: options.openapiFile } : {}),
    ...(options.exclude !== undefined ? { exclude: options.exclude } : {}),
    ...(options.discoverRpcs === true ? { discoverRpcs: true } : {}),
    discoverRoutes: true,
  });

  const endpoints: AuditEndpointMapping[] = [];
  for (const ep of imported.ir.endpoints) {
    if (ep.sourceFile === undefined) continue;
    const absSrc = path.resolve(canonicalRoot, ep.sourceFile);
    if (!existsSync(absSrc)) continue;
    const text = safeReadText(absSrc);
    if (text === undefined) continue;
    endpoints.push({
      verdictEndpoint: ep.name,
      method: ep.method,
      route: ep.route,
      sourceFile: ep.sourceFile,
      ...(ep.sourceLine !== undefined ? { sourceLine: ep.sourceLine } : {}),
      ...(ep.sourceSymbol !== undefined ? { sourceSymbol: ep.sourceSymbol } : {}),
      sourceSha256: hashNormalizedContent(text),
      status: "pending",
    });
  }

  const manifest: AuditManifest = {
    version: "1.0.0",
    rootDir: ".",
    specEntry: toPosixRelative(canonicalRoot, appPath),
    policiesEntry: toPosixRelative(canonicalRoot, policiesPath),
    schemaSources: imported.schemaSources,
    endpoints,
    ...(options.exclude !== undefined && options.exclude.length > 0
      ? { exclude: [...options.exclude] }
      : {}),
    ...(options.discoverRpcs === true ? { discoverRpcs: true } : {}),
  };

  mkdirSync(outDir, { recursive: true });
  writeFileSync(modelsPath, imported.modelsVrd, "utf8");
  writeFileSync(policiesPath, imported.policiesVrd, "utf8");
  writeFileSync(appPath, imported.appVrd, "utf8");
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

  const resolver = createConfinedModuleResolver(canonicalRoot);
  const compiled = await compileWithResolver(appPath, resolver, { solver: "builtin" });
  const compileErrors = compiled.diagnostics.filter((d) => d.severity === "error");

  return {
    outDir,
    manifestPath,
    modelsPath,
    policiesPath,
    appPath,
    manifest,
    warnings: imported.warnings,
    compileErrors,
  };
}

export function resolveManifestLocation(
  targetArg?: string,
  confinedRoot?: string,
): {
  manifestPath: string;
  projectRoot: string;
} {
  const target = path.resolve(targetArg ?? ".");
  let manifestPath: string;
  if (existsSync(target) && statSync(target).isDirectory()) {
    const nested = path.join(target, ".verdict", "audit.manifest.json");
    const direct = path.join(target, "audit.manifest.json");
    if (existsSync(nested)) {
      manifestPath = nested;
    } else if (existsSync(direct)) {
      manifestPath = direct;
    } else {
      throw new Error(
        `No audit.manifest.json found in '${target}' or '${path.join(target, ".verdict")}'. Run 'verdict audit init' first.`,
      );
    }
  } else {
    manifestPath = target;
  }

  if (!existsSync(manifestPath)) {
    throw new Error(`Audit manifest not found: '${manifestPath}'.`);
  }

  const realManifest = realpathSync(manifestPath);
  const manifestDir = path.dirname(realManifest);
  const defaultBase =
    path.basename(manifestDir) === ".verdict"
      ? path.dirname(manifestDir)
      : manifestDir;
  const effectiveBoundary =
    confinedRoot !== undefined
      ? realpathSync(path.resolve(confinedRoot))
      : realpathSync(defaultBase);

  if (confinedRoot !== undefined) {
    assertPathWithinRoot(realManifest, effectiveBoundary, "Audit manifest");
  }

  const raw = readFileSync(realManifest, "utf8");
  const manifest = parseAuditManifest(raw);

  const rootCandidate =
    path.basename(manifestDir) === ".verdict" && manifest.rootDir === "."
      ? path.dirname(manifestDir)
      : path.resolve(manifestDir, manifest.rootDir);

  assertPathWithinRoot(rootCandidate, effectiveBoundary, "Manifest rootDir");

  if (!existsSync(rootCandidate)) {
    throw new Error(`Manifest rootDir '${rootCandidate}' does not exist.`);
  }
  const projectRoot = realpathSync(rootCandidate);
  return { manifestPath: realManifest, projectRoot };
}

function declaredEndpointNames(result: CheckPipelineResult): string[] {
  const names: string[] = [];
  for (const decl of result.program.declarations) {
    if (decl.kind === "EndpointDecl") {
      names.push(decl.name);
    }
  }
  return names;
}

function loadOptionalLock(
  lockAbsPath: string,
  canonicalRoot: string,
  label: string,
): SpecLockFile {
  const realLock = assertPathWithinRoot(lockAbsPath, canonicalRoot, label);
  if (!existsSync(realLock)) {
    throw new Error(`${label} not found: '${lockAbsPath}'.`);
  }
  return parseSpecLock(readFileSync(realLock, "utf8"));
}

export interface AuditCheckOptions {
  target?: string;
  confinedRoot?: string;
  lockFile?: string;
  solver?: SolverMode;
  strict?: boolean;
  discover?: boolean;
  discoverRpcs?: boolean;
  authChecks?: boolean;
  hidePending?: boolean;
  exclude?: string[];
}

export interface AuditCheckResult extends AuditReportPayload {
  manifestPath: string;
  projectRoot: string;
  manifestData: AuditManifest;
  declaredEndpoints: string[];
  currentSourceHashes: Map<string, string | null>;
  currentSchemaHashes: Map<string, string | null>;
  warnings?: string[];
}

export async function runAuditCheck(
  options: AuditCheckOptions,
): Promise<AuditCheckResult> {
  const { manifestPath, projectRoot } = resolveManifestLocation(
    options.target,
    options.confinedRoot,
  );
  const manifest = parseAuditManifest(readFileSync(manifestPath, "utf8"));
  const resolver = createConfinedModuleResolver(projectRoot);
  const solver: SolverMode = options.solver ?? "auto";

  const verdictDiagnostics: Diagnostic[] = [];
  const provedClaims: CheckPipelineResult["provedClaims"] = [];

  if (manifest.policyLockFile !== undefined && manifest.policiesEntry !== undefined) {
    const policiesAbs = assertPathWithinRoot(
      path.resolve(projectRoot, manifest.policiesEntry),
      projectRoot,
      "policiesEntry",
    );
    const policyLock = loadOptionalLock(
      path.resolve(projectRoot, manifest.policyLockFile),
      projectRoot,
      "policyLockFile",
    );
    const policyRes = await compileWithResolver(policiesAbs, resolver, {
      solver,
      lock: policyLock,
    });
    verdictDiagnostics.push(...policyRes.diagnostics);
  }

  const specAbs = assertPathWithinRoot(
    path.resolve(projectRoot, manifest.specEntry),
    projectRoot,
    "specEntry",
  );
  const lockPathOverride = options.lockFile ?? manifest.lockFile;
  const lockBoundary =
    options.confinedRoot !== undefined
      ? realpathSync(path.resolve(options.confinedRoot))
      : projectRoot;
  const specLock =
    lockPathOverride !== undefined
      ? loadOptionalLock(
          path.resolve(options.lockFile !== undefined ? process.cwd() : projectRoot, lockPathOverride),
          options.lockFile !== undefined ? lockBoundary : projectRoot,
          "lockFile",
        )
      : undefined;

  const specRes = await compileWithResolver(specAbs, resolver, {
    solver,
    ...(specLock !== undefined ? { lock: specLock } : {}),
  });
  verdictDiagnostics.push(...specRes.diagnostics);
  provedClaims.push(...specRes.provedClaims);

  const currentSourceHashes = new Map<string, string | null>();
  for (const mapping of manifest.endpoints) {
    const absFile = assertPathWithinRoot(
      path.resolve(projectRoot, mapping.sourceFile),
      projectRoot,
      `Endpoint '${mapping.verdictEndpoint}' sourceFile`,
    );
    const text = safeReadText(absFile);
    currentSourceHashes.set(
      mapping.sourceFile,
      text !== undefined ? hashNormalizedContent(text) : null,
    );
  }

  const currentSchemaHashes = new Map<string, string | null>();
  for (const schema of manifest.schemaSources) {
    const absFile = assertPathWithinRoot(
      path.resolve(projectRoot, schema.path),
      projectRoot,
      `Schema source '${schema.path}'`,
    );
    const text = safeReadText(absFile);
    currentSchemaHashes.set(
      schema.path,
      text !== undefined ? hashNormalizedContent(text) : null,
    );
  }

  const effectiveExcludes = mergeExcludes(manifest.exclude, options.exclude);
  const effectiveDiscoverRpcs = options.discoverRpcs ?? manifest.discoverRpcs ?? false;
  const declared = declaredEndpointNames(specRes);
  const scanWarnings: string[] = [];
  const snapshot =
    options.discover || options.authChecks !== false
      ? createProjectScanSnapshot(projectRoot, effectiveExcludes)
      : undefined;
  let discoveredRoutes: ImportedEndpoint[] | undefined;
  if (options.discover) {
    const routeScan = discoverRoutesInDirInternal(projectRoot, effectiveExcludes, snapshot);
    discoveredRoutes = [...routeScan.endpoints];
    if (routeScan.truncated) {
      scanWarnings.push(
        `Route scan hit limit (MAX_SCAN_FILES=${MAX_SCAN_FILES}, MAX_SCAN_DIRS=${MAX_SCAN_DIRS}, or MAX_SCAN_DEPTH=${MAX_SCAN_DEPTH}); pass --exclude to narrow the scan.`,
      );
    }
    if (effectiveDiscoverRpcs) {
      const rpcScan = discoverExposedRpcsInDir(projectRoot, effectiveExcludes, snapshot);
      const seenKeys = new Set<string>(
        discoveredRoutes.map((ep) => `${ep.method}|${ep.route}`),
      );
      for (const rpc of rpcScan.endpoints) {
        const key = `${rpc.method}|${rpc.route}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          discoveredRoutes.push(rpc);
        }
      }
    }
  }

  const drift = evaluateAuditDrift({
    manifest,
    manifestFile: toPosixRelative(projectRoot, manifestPath),
    declaredEndpoints: declared,
    currentSourceHashes,
    currentSchemaHashes,
    ...(discoveredRoutes !== undefined ? { discoveredRoutes } : {}),
    strict: options.strict ?? false,
    hidePending: options.hidePending ?? false,
  });

  const auditDiagnostics: AuditDiagnostic[] = [...drift.diagnostics];
  if (options.authChecks !== false) {
    const authScan = scanAuthFlowInDirInternal(projectRoot, effectiveExcludes, snapshot);
    auditDiagnostics.push(...authScan.findings);
    if (authScan.truncated && !scanWarnings.some((w) => w.includes("MAX_SCAN_DEPTH"))) {
      scanWarnings.push(
        `Auth-flow scan hit limit (MAX_SCAN_FILES=${MAX_SCAN_FILES}, MAX_SCAN_DIRS=${MAX_SCAN_DIRS}, or MAX_SCAN_DEPTH=${MAX_SCAN_DEPTH}); pass --exclude to narrow the scan.`,
      );
    }
  }
  const verdictErrors = verdictDiagnostics.filter((d) => d.severity === "error").length;
  const verdictWarnings = verdictDiagnostics.filter((d) => d.severity === "warning").length;
  const auditErrors = auditDiagnostics.filter((d) => d.severity === "error").length;
  const auditWarnings = auditDiagnostics.filter((d) => d.severity === "warning").length;
  const errorCount = verdictErrors + auditErrors;
  const warningCount = verdictWarnings + auditWarnings;

  const coverage: AuditCoverage = drift.coverage;

  return {
    ok: errorCount === 0,
    version: "1.0.0",
    manifest: toPosixRelative(projectRoot, manifestPath),
    specEntry: manifest.specEntry,
    errorCount,
    warningCount,
    ...(specRes.solverUsed !== undefined ? { solverUsed: specRes.solverUsed } : {}),
    coverage,
    staleEndpoints: drift.staleEndpoints,
    changedSchemas: drift.changedSchemas,
    newRoutes: drift.newRoutes,
    verdictDiagnostics,
    auditDiagnostics,
    provedClaimCount: provedClaims.length,
    ...(drift.omittedPendingCount !== undefined
      ? { omittedPendingCount: drift.omittedPendingCount }
      : {}),
    manifestPath,
    projectRoot,
    manifestData: manifest,
    declaredEndpoints: declared,
    currentSourceHashes,
    currentSchemaHashes,
    ...(scanWarnings.length > 0 ? { warnings: scanWarnings } : {}),
  };
}

export interface LockAuditOptions {
  target?: string;
  confinedRoot?: string;
  outFile?: string;
  solver?: SolverMode;
}

export interface LockAuditResult {
  ok: boolean;
  manifestPath: string;
  policiesPath: string;
  lockPath: string;
  hash: string;
  errorCount: number;
  verdictDiagnostics: Diagnostic[];
  error?: string;
}

export async function lockAuditPolicies(
  options: LockAuditOptions,
): Promise<LockAuditResult> {
  const { manifestPath, projectRoot } = resolveManifestLocation(
    options.target,
    options.confinedRoot,
  );
  const manifest = parseAuditManifest(readFileSync(manifestPath, "utf8"));
  if (manifest.policiesEntry === undefined) {
    return {
      ok: false,
      manifestPath,
      policiesPath: "",
      lockPath: "",
      hash: "",
      errorCount: 1,
      verdictDiagnostics: [],
      error: "Audit manifest has no 'policiesEntry'. Set 'policiesEntry' in audit.manifest.json first.",
    };
  }

  const policiesAbs = assertPathWithinRoot(
    path.resolve(projectRoot, manifest.policiesEntry),
    projectRoot,
    "policiesEntry",
  );
  const lockAbs =
    options.outFile !== undefined
      ? assertPathWithinRoot(path.resolve(options.outFile), projectRoot, "outFile")
      : assertPathWithinRoot(`${policiesAbs}.lock.json`, projectRoot, "policyLockFile");

  const resolver = createConfinedModuleResolver(projectRoot);
  const compiled = await compileWithResolver(policiesAbs, resolver, {
    solver: options.solver ?? "auto",
  });
  const errorCount = compiled.diagnostics.filter((d) => d.severity === "error").length;
  if (errorCount > 0) {
    return {
      ok: false,
      manifestPath,
      policiesPath: policiesAbs,
      lockPath: lockAbs,
      hash: "",
      errorCount,
      verdictDiagnostics: compiled.diagnostics,
      error: `Refusing to lock policies: ${errorCount} compile error(s) found.`,
    };
  }

  const lock = extractSpecLock(compiled.program, { scope: "policy" });
  mkdirSync(path.dirname(lockAbs), { recursive: true });
  writeFileSync(lockAbs, `${JSON.stringify(lock, null, 2)}\n`, "utf8");

  const nextManifest: AuditManifest = {
    ...manifest,
    policyLockFile: toPosixRelative(projectRoot, lockAbs),
    schemaSources: manifest.schemaSources.map((s) => ({ ...s })),
    endpoints: manifest.endpoints.map((e) => ({ ...e })),
  };
  writeFileSync(manifestPath, `${JSON.stringify(nextManifest, null, 2)}\n`, "utf8");

  return {
    ok: true,
    manifestPath,
    policiesPath: policiesAbs,
    lockPath: lockAbs,
    hash: lock.hash,
    errorCount: 0,
    verdictDiagnostics: compiled.diagnostics,
  };
}

export interface SyncAuditOptions {
  target?: string;
  confinedRoot?: string;
  endpoint?: string;
  markVerified?: boolean;
  markDeclared?: boolean;
  discover?: boolean;
  discoverRpcs?: boolean;
  lockFile?: string;
  solver?: SolverMode;
  exclude?: string[];
}

export interface SyncAuditResult {
  ok: boolean;
  manifestPath: string;
  updatedEndpoints: string[];
  updatedSchemas: string[];
  addedRoutes: string[];
  addedSchemas: string[];
  errorCount: number;
  verdictDiagnostics: Diagnostic[];
  error?: string;
}

export async function syncAuditManifest(
  options: SyncAuditOptions,
): Promise<SyncAuditResult> {
  const check = await runAuditCheck({
    ...(options.target !== undefined ? { target: options.target } : {}),
    ...(options.confinedRoot !== undefined ? { confinedRoot: options.confinedRoot } : {}),
    ...(options.lockFile !== undefined ? { lockFile: options.lockFile } : {}),
    ...(options.solver !== undefined ? { solver: options.solver } : {}),
    ...(options.exclude !== undefined ? { exclude: options.exclude } : {}),
    discover: false,
    strict: false,
  });

  const verdictErrorCount = check.verdictDiagnostics.filter(
    (d) => d.severity === "error",
  ).length;
  if (verdictErrorCount > 0) {
    return {
      ok: false,
      manifestPath: check.manifestPath,
      updatedEndpoints: [],
      updatedSchemas: [],
      addedRoutes: [],
      addedSchemas: [],
      errorCount: verdictErrorCount,
      verdictDiagnostics: check.verdictDiagnostics,
      error: `Refusing to sync audit manifest: Verdict specification has ${verdictErrorCount} error(s). Fix spec or lock failures first.`,
    };
  }

  const declaredSet = new Set<string>(check.declaredEndpoints);
  const now = new Date().toISOString();
  const updatedEndpoints: string[] = [];
  const updatedSchemas: string[] = [];
  const addedRoutes: string[] = [];
  const addedSchemas: string[] = [];

  const nextManifest: AuditManifest = {
    ...check.manifestData,
    schemaSources: check.manifestData.schemaSources.map((s) => ({ ...s })),
    endpoints: check.manifestData.endpoints.map((e) => ({ ...e })),
  };

  for (const mapping of nextManifest.endpoints) {
    if (options.endpoint !== undefined && mapping.verdictEndpoint !== options.endpoint) {
      continue;
    }
    const newHash = check.currentSourceHashes.get(mapping.sourceFile);
    if (newHash === undefined || newHash === null) {
      continue;
    }
    if (mapping.sourceSha256 !== newHash) {
      mapping.sourceSha256 = newHash;
      updatedEndpoints.push(mapping.verdictEndpoint);
    }
    if (options.markVerified === true) {
      if (!declaredSet.has(mapping.verdictEndpoint)) {
        return {
          ok: false,
          manifestPath: check.manifestPath,
          updatedEndpoints: [],
          updatedSchemas: [],
          addedRoutes: [],
          addedSchemas: [],
          errorCount: 1,
          verdictDiagnostics: [],
          error: `Cannot mark '${mapping.verdictEndpoint}' as verified: endpoint is not declared in ${nextManifest.specEntry}.`,
        };
      }
      mapping.status = "verified";
      mapping.verificationSource = "manual";
      mapping.lastVerifiedAt = now;
      if (!updatedEndpoints.includes(mapping.verdictEndpoint)) {
        updatedEndpoints.push(mapping.verdictEndpoint);
      }
    } else if (options.markDeclared === true && declaredSet.has(mapping.verdictEndpoint)) {
      if (mapping.status !== "verified") {
        mapping.status = "verified";
        mapping.verificationSource = "declared";
        mapping.lastVerifiedAt = now;
        if (!updatedEndpoints.includes(mapping.verdictEndpoint)) {
          updatedEndpoints.push(mapping.verdictEndpoint);
        }
      }
    }
  }

  if (options.endpoint === undefined) {
    for (const schema of nextManifest.schemaSources) {
      const newHash = check.currentSchemaHashes.get(schema.path);
      if (newHash !== undefined && newHash !== null && schema.sha256 !== newHash) {
        schema.sha256 = newHash;
        updatedSchemas.push(schema.path);
      }
    }
  }

  if (options.discover === true) {
    const effectiveExcludes = mergeExcludes(check.manifestData.exclude, options.exclude);
    const effectiveDiscoverRpcs = options.discoverRpcs ?? check.manifestData.discoverRpcs ?? false;
    const discoveredSchemas = discoverSchemaSourcesInDir(
      check.projectRoot,
      effectiveExcludes,
    );
    const existingSchemaKeys = new Set<string>(
      nextManifest.schemaSources.map((s) => normKey(path.resolve(check.projectRoot, s.path))),
    );
    for (const schema of discoveredSchemas.schemaSources) {
      const schemaKey = normKey(path.resolve(check.projectRoot, schema.path));
      if (existingSchemaKeys.has(schemaKey)) continue;
      existingSchemaKeys.add(schemaKey);
      nextManifest.schemaSources.push(schema);
      addedSchemas.push(schema.path);
    }

    const discovered = [...discoverRoutesInDir(check.projectRoot, effectiveExcludes)];
    if (effectiveDiscoverRpcs) {
      const rpcScan = discoverExposedRpcsInDir(check.projectRoot, effectiveExcludes);
      const seenRouteKeys = new Set<string>(
        discovered.map((r) => `${r.method}|${r.route}`),
      );
      for (const rpc of rpcScan.endpoints) {
        const key = `${rpc.method}|${rpc.route}`;
        if (!seenRouteKeys.has(key)) {
          seenRouteKeys.add(key);
          discovered.push(rpc);
        }
      }
    }
    const existingExactKeys = new Set<string>();
    const existingLooseKeys = new Set<string>();
    const existingNames = new Set<string>();
    for (const e of nextManifest.endpoints) {
      existingExactKeys.add(`${e.method}|${e.sourceFile}|${e.route}`);
      if (e.sourceFile === "") {
        existingLooseKeys.add(`${e.method}|${e.route}`);
      }
      existingNames.add(e.verdictEndpoint);
    }
    for (const route of discovered) {
      if (route.sourceFile === undefined) continue;
      const exactKey = `${route.method}|${route.sourceFile}|${route.route}`;
      const looseKey = `${route.method}|${route.route}`;
      if (
        existingExactKeys.has(exactKey) ||
        (route.sourceFile === "" && existingLooseKeys.has(looseKey)) ||
        existingLooseKeys.has(looseKey)
      ) {
        continue;
      }
      const absFile = assertPathWithinRoot(
        path.resolve(check.projectRoot, route.sourceFile),
        check.projectRoot,
        "Discovered route file",
      );
      const text = safeReadText(absFile);
      if (text === undefined) continue;
      let uniqueName = route.name;
      let counter = 2;
      while (existingNames.has(uniqueName)) {
        uniqueName = `${route.name}${counter}`;
        counter += 1;
      }
      existingNames.add(uniqueName);
      existingExactKeys.add(exactKey);
      nextManifest.endpoints.push({
        verdictEndpoint: uniqueName,
        method: route.method,
        route: route.route,
        sourceFile: route.sourceFile,
        ...(route.sourceLine !== undefined ? { sourceLine: route.sourceLine } : {}),
        ...(route.sourceSymbol !== undefined ? { sourceSymbol: route.sourceSymbol } : {}),
        sourceSha256: hashNormalizedContent(text),
        status: "pending",
      });
      addedRoutes.push(`${route.method} ${route.route} (${route.sourceFile})`);
    }
  }

  writeFileSync(check.manifestPath, `${JSON.stringify(nextManifest, null, 2)}\n`, "utf8");

  return {
    ok: true,
    manifestPath: check.manifestPath,
    updatedEndpoints,
    updatedSchemas,
    addedRoutes,
    addedSchemas,
    errorCount: 0,
    verdictDiagnostics: check.verdictDiagnostics,
  };
}
