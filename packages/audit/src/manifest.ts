import { sha256Hex, type Diagnostic, type Span } from "@verdict-lang/compiler";
import type { ImportedEndpoint, ImportedHttpMethod } from "./ir.js";

export type AuditDiagnosticCode =
  | "VRD-A101"
  | "VRD-A102"
  | "VRD-A103"
  | "VRD-A104"
  | "VRD-A105"
  | "VRD-A201"
  | "VRD-A202"
  | "VRD-A203"
  | "VRD-A204"
  | "VRD-A205"
  | "VRD-A206"
  | "VRD-A207"
  | "VRD-A208"
  | "VRD-A209"
  | "VRD-A210"
  | "VRD-A211"
  | "VRD-A212"
  | "VRD-A213"
  | "VRD-A214";

export type AuditDiagnosticCategory = "audit_drift" | "auth_flow";

export type AuditRiskLevel = "critical" | "high" | "medium" | "low" | "info";

export interface AuditDiagnostic {
  code: AuditDiagnosticCode;
  severity: "error" | "warning";
  risk?: AuditRiskLevel;
  subcode?: string;
  category: AuditDiagnosticCategory;
  message: string;
  span: Span;
  fixHint: string;
}

export interface AuditSchemaSource {
  path: string;
  kind: "sql" | "prisma" | "openapi" | "drizzle" | "supabase-types" | "embedded-sql";
  sha256: string;
}

export type AuditEndpointStatus = "verified" | "pending";

export interface AuditEndpointMapping {
  verdictEndpoint: string;
  method: ImportedHttpMethod;
  route: string;
  sourceFile: string;
  sourceLine?: number;
  sourceSymbol?: string;
  sourceSha256: string;
  status: AuditEndpointStatus;
  lastVerifiedAt?: string;
  verificationSource?: "manual" | "declared";
}

export interface AuditManifest {
  version: "1.0.0";
  rootDir: string;
  specEntry: string;
  policiesEntry?: string;
  lockFile?: string;
  policyLockFile?: string;
  schemaSources: AuditSchemaSource[];
  endpoints: AuditEndpointMapping[];
  exclude?: string[];
  discoverRpcs?: boolean;
}

export interface AuditCoverage {
  total: number;
  verified: number;
  declaredOnly?: number;
  pending: number;
  stale: number;
  unmapped: number;
  percent: number;
}

export interface DriftEvaluationInput {
  manifest: AuditManifest;
  manifestFile: string;
  declaredEndpoints: string[];
  currentSourceHashes: Map<string, string | null>;
  currentSchemaHashes: Map<string, string | null>;
  discoveredRoutes?: ImportedEndpoint[];
  strict?: boolean;
  hidePending?: boolean;
}

export interface DriftEvaluationResult {
  diagnostics: AuditDiagnostic[];
  coverage: AuditCoverage;
  staleEndpoints: string[];
  changedSchemas: string[];
  newRoutes: ImportedEndpoint[];
  omittedPendingCount?: number;
}

export interface AuditReportPayload {
  ok: boolean;
  version: "1.0.0";
  manifest: string;
  specEntry: string;
  errorCount: number;
  warningCount: number;
  solverUsed?: "builtin" | "z3";
  coverage: AuditCoverage;
  staleEndpoints: string[];
  changedSchemas: string[];
  newRoutes: ImportedEndpoint[];
  verdictDiagnostics: Diagnostic[];
  auditDiagnostics: AuditDiagnostic[];
  provedClaimCount: number;
  omittedPendingCount?: number;
}

export function normalizeContentForHash(content: string): string {
  return content.replaceAll("\r\n", "\n");
}

export function hashNormalizedContent(content: string): string {
  return sha256Hex(normalizeContentForHash(content));
}

function makeSpan(file: string, line = 1): Span {
  return {
    file,
    startLine: line,
    startCol: 1,
    endLine: line,
    endCol: 1,
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const VALID_HTTP_METHODS = new Set<string>(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const VALID_SCHEMA_KINDS = new Set<string>([
  "sql",
  "prisma",
  "openapi",
  "drizzle",
  "supabase-types",
  "embedded-sql",
]);
const VALID_STATUSES = new Set<string>(["verified", "pending"]);

export function parseAuditManifest(rawJson: string): AuditManifest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson.replace(/^\uFEFF/, ""));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid audit manifest JSON: ${msg}`);
  }

  if (!isObject(parsed)) {
    throw new Error("Audit manifest must be a JSON object.");
  }
  if (parsed["version"] !== "1.0.0") {
    throw new Error(`Unsupported audit manifest version '${String(parsed["version"])}'. Expected '1.0.0'.`);
  }
  if (typeof parsed["rootDir"] !== "string" || parsed["rootDir"].trim().length === 0) {
    throw new Error("Audit manifest 'rootDir' must be a non-empty string.");
  }
  if (typeof parsed["specEntry"] !== "string" || parsed["specEntry"].trim().length === 0) {
    throw new Error("Audit manifest 'specEntry' must be a non-empty string.");
  }
  if (!Array.isArray(parsed["schemaSources"])) {
    throw new Error("Audit manifest 'schemaSources' must be an array.");
  }
  if (!Array.isArray(parsed["endpoints"])) {
    throw new Error("Audit manifest 'endpoints' must be an array.");
  }

  const schemaSources: AuditSchemaSource[] = [];
  for (const raw of parsed["schemaSources"]) {
    if (!isObject(raw)) {
      throw new Error("Each schemaSources entry must be an object.");
    }
    const p = raw["path"];
    const k = raw["kind"];
    const h = raw["sha256"];
    if (typeof p !== "string" || typeof h !== "string" || typeof k !== "string" || !VALID_SCHEMA_KINDS.has(k)) {
      throw new Error("Invalid schemaSources entry; expected { path, kind, sha256 }.");
    }
    schemaSources.push({ path: p, kind: k as AuditSchemaSource["kind"], sha256: h });
  }

  const endpoints: AuditEndpointMapping[] = [];
  for (const raw of parsed["endpoints"]) {
    if (!isObject(raw)) {
      throw new Error("Each endpoints entry must be an object.");
    }
    const verdictEndpoint = raw["verdictEndpoint"];
    const method = raw["method"];
    const route = raw["route"];
    const sourceFile = raw["sourceFile"];
    const sourceSha256 = raw["sourceSha256"];
    const status = raw["status"];
    if (
      typeof verdictEndpoint !== "string" ||
      typeof method !== "string" ||
      !VALID_HTTP_METHODS.has(method) ||
      typeof route !== "string" ||
      typeof sourceFile !== "string" ||
      typeof sourceSha256 !== "string" ||
      typeof status !== "string" ||
      !VALID_STATUSES.has(status)
    ) {
      throw new Error(
        "Invalid endpoint mapping entry; expected verdictEndpoint, method, route, sourceFile, sourceSha256, status.",
      );
    }
    endpoints.push({
      verdictEndpoint,
      method: method as ImportedHttpMethod,
      route,
      sourceFile,
      sourceSha256,
      status: status as AuditEndpointStatus,
      ...(typeof raw["sourceLine"] === "number" ? { sourceLine: raw["sourceLine"] } : {}),
      ...(typeof raw["sourceSymbol"] === "string" ? { sourceSymbol: raw["sourceSymbol"] } : {}),
      ...(typeof raw["lastVerifiedAt"] === "string" ? { lastVerifiedAt: raw["lastVerifiedAt"] } : {}),
      ...(raw["verificationSource"] === "manual" || raw["verificationSource"] === "declared"
        ? { verificationSource: raw["verificationSource"] }
        : {}),
    });
  }

  const rawExclude = parsed["exclude"];
  const exclude =
    Array.isArray(rawExclude) &&
    rawExclude.every((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
      ? rawExclude
      : undefined;

  const manifest: AuditManifest = {
    version: "1.0.0",
    rootDir: parsed["rootDir"],
    specEntry: parsed["specEntry"],
    schemaSources,
    endpoints,
    ...(typeof parsed["policiesEntry"] === "string" ? { policiesEntry: parsed["policiesEntry"] } : {}),
    ...(typeof parsed["lockFile"] === "string" ? { lockFile: parsed["lockFile"] } : {}),
    ...(typeof parsed["policyLockFile"] === "string" ? { policyLockFile: parsed["policyLockFile"] } : {}),
    ...(exclude !== undefined && exclude.length > 0 ? { exclude } : {}),
    ...(parsed["discoverRpcs"] === true ? { discoverRpcs: true } : {}),
  };

  return manifest;
}

export function evaluateAuditDrift(input: DriftEvaluationInput): DriftEvaluationResult {
  const {
    manifest,
    manifestFile,
    declaredEndpoints,
    currentSourceHashes,
    currentSchemaHashes,
    discoveredRoutes,
    strict = false,
    hidePending = false,
  } = input;

  const diagnostics: AuditDiagnostic[] = [];
  const staleEndpoints: string[] = [];
  const changedSchemas: string[] = [];
  const newRoutes: ImportedEndpoint[] = [];
  const declaredSet = new Set<string>(declaredEndpoints);
  const mappedNames = new Set<string>();
  const mappedExactKeys = new Set<string>();
  const mappedLooseKeys = new Set<string>();
  const mappedByFileAndRoute = new Map<string, AuditEndpointMapping[]>();
  const mappedByRoute = new Map<string, AuditEndpointMapping[]>();

  let verifiedCount = 0;
  let declaredOnlyCount = 0;
  let pendingCount = 0;
  let omittedPendingCount = 0;

  for (const schema of manifest.schemaSources) {
    const currentHash = currentSchemaHashes.get(schema.path);
    if (currentHash === undefined || currentHash === null) {
      changedSchemas.push(schema.path);
      diagnostics.push({
        code: "VRD-A102",
        severity: "error",
        risk: "high",
        subcode: "schema_drift",
        category: "audit_drift",
        message: `Tracked schema source '${schema.path}' is missing or unreadable.`,
        span: makeSpan(schema.path),
        fixHint:
          "Restore the schema file or re-run 'verdict audit init' / update schemaSources in audit.manifest.json.",
      });
    } else if (currentHash !== schema.sha256) {
      changedSchemas.push(schema.path);
      diagnostics.push({
        code: "VRD-A102",
        severity: "error",
        risk: "high",
        subcode: "schema_drift",
        category: "audit_drift",
        message: `Schema source '${schema.path}' changed since last Verdict sync.`,
        span: makeSpan(schema.path),
        fixHint:
          "Update models.vrd and policies.vrd to reflect schema changes, verify with 'verdict audit check', then run 'verdict audit sync'.",
      });
    }
  }

  for (const mapping of manifest.endpoints) {
    mappedNames.add(mapping.verdictEndpoint);
    mappedExactKeys.add(`${mapping.method}|${mapping.sourceFile}|${mapping.route}`);
    if (mapping.sourceFile === "") {
      mappedLooseKeys.add(`${mapping.method}|${mapping.route}`);
    }
    const fileRouteKey = `${mapping.sourceFile}|${mapping.route}`;
    const byFileRoute = mappedByFileAndRoute.get(fileRouteKey);
    if (byFileRoute !== undefined) byFileRoute.push(mapping);
    else mappedByFileAndRoute.set(fileRouteKey, [mapping]);

    const byRoute = mappedByRoute.get(mapping.route);
    if (byRoute !== undefined) byRoute.push(mapping);
    else mappedByRoute.set(mapping.route, [mapping]);

    const currentHash = currentSourceHashes.get(mapping.sourceFile);
    if (currentHash === undefined || currentHash === null) {
      staleEndpoints.push(mapping.verdictEndpoint);
      diagnostics.push({
        code: "VRD-A103",
        severity: "error",
        risk: "high",
        subcode: "mapping_broken",
        category: "audit_drift",
        message: `Mapped source file '${mapping.sourceFile}' for endpoint '${mapping.verdictEndpoint}' is missing.`,
        span: makeSpan(mapping.sourceFile, mapping.sourceLine ?? 1),
        fixHint:
          "Update the sourceFile path in audit.manifest.json or remove the deleted endpoint mapping.",
      });
      continue;
    }

    const isDrifted = currentHash !== mapping.sourceSha256;
    if (isDrifted) {
      staleEndpoints.push(mapping.verdictEndpoint);
      diagnostics.push({
        code: "VRD-A101",
        severity: "error",
        risk: "high",
        subcode: "source_drift",
        category: "audit_drift",
        message: `Source file '${mapping.sourceFile}' changed since endpoint '${mapping.verdictEndpoint}' was last verified.`,
        span: makeSpan(mapping.sourceFile, mapping.sourceLine ?? 1),
        fixHint: `Re-check '${mapping.sourceFile}' against '${mapping.verdictEndpoint}' in ${manifest.specEntry}, then run 'verdict audit sync --endpoint ${mapping.verdictEndpoint} --mark-verified'.`,
      });
    }

    if (mapping.status === "verified") {
      if (!declaredSet.has(mapping.verdictEndpoint)) {
        pendingCount += 1;
        diagnostics.push({
          code: "VRD-A103",
          severity: "error",
          risk: "high",
          subcode: "mapping_broken",
          category: "audit_drift",
          message: `Endpoint '${mapping.verdictEndpoint}' is marked verified in audit.manifest.json but is not declared in ${manifest.specEntry}.`,
          span: makeSpan(manifestFile),
          fixHint: `Define endpoint '${mapping.verdictEndpoint}' in ${manifest.specEntry} or set its status to 'pending'.`,
        });
      } else if (!isDrifted) {
        verifiedCount += 1;
        if (mapping.verificationSource === "declared") {
          declaredOnlyCount += 1;
        }
      }
    } else {
      pendingCount += 1;
      if (hidePending && !strict) {
        omittedPendingCount += 1;
      } else {
        diagnostics.push({
          code: "VRD-A103",
          severity: strict ? "error" : "warning",
          risk: "info",
          subcode: "pending_coverage",
          category: "audit_drift",
          message: `Endpoint '${mapping.verdictEndpoint}' (${mapping.method} ${mapping.route}) is pending shadow-spec verification.`,
          span: makeSpan(mapping.sourceFile, mapping.sourceLine ?? 1),
          fixHint: `Translate '${mapping.sourceFile}' into endpoint '${mapping.verdictEndpoint}' in ${manifest.specEntry} and run 'verdict audit sync --endpoint ${mapping.verdictEndpoint} --mark-verified'.`,
        });
      }
    }
  }

  let unmappedCount = 0;
  for (const name of declaredEndpoints) {
    if (!mappedNames.has(name)) {
      unmappedCount += 1;
      diagnostics.push({
        code: "VRD-A104",
        severity: strict ? "error" : "warning",
        risk: "low",
        subcode: "unmapped_spec",
        category: "audit_drift",
        message: `Verdict endpoint '${name}' is declared in ${manifest.specEntry} but not mapped to any source file in audit.manifest.json.`,
        span: makeSpan(manifestFile),
        fixHint: `Add an entry for '${name}' to audit.manifest.json so drift detection tracks its source file.`,
      });
    }
  }

  if (discoveredRoutes !== undefined) {
    const discoveredExactKeys = new Set<string>();
    const discoveredLooseKeys = new Set<string>();
    for (const route of discoveredRoutes) {
      discoveredExactKeys.add(`${route.method}|${route.sourceFile ?? ""}|${route.route}`);
      discoveredLooseKeys.add(`${route.method}|${route.route}`);
    }
    const isMappingStillPresent = (m: AuditEndpointMapping): boolean =>
      m.sourceFile !== ""
        ? discoveredExactKeys.has(`${m.method}|${m.sourceFile}|${m.route}`)
        : discoveredLooseKeys.has(`${m.method}|${m.route}`);

    for (const route of discoveredRoutes) {
      const exactKey = `${route.method}|${route.sourceFile ?? ""}|${route.route}`;
      const looseKey = `${route.method}|${route.route}`;
      const existingAtSameFileRoute =
        mappedByFileAndRoute.get(`${route.sourceFile ?? ""}|${route.route}`) ?? [];
      const isMapped =
        mappedExactKeys.has(exactKey) ||
        mappedLooseKeys.has(looseKey) ||
        (route.methodAgnostic === true && existingAtSameFileRoute.length > 0);
      if (!isMapped) {
        newRoutes.push(route);
        const sameFileMatches = existingAtSameFileRoute.filter(
          (m) => m.method !== route.method && !isMappingStillPresent(m),
        );
        const matches =
          sameFileMatches.length > 0
            ? sameFileMatches
            : (mappedByRoute.get(route.route) ?? []).filter(
                (m) => m.method !== route.method && !isMappingStillPresent(m),
              );
        const isMethodMismatch = matches.length > 0;
        const fixHint = isMethodMismatch
          ? `Manifest already tracks '${route.route}' as ${matches.map((m) => `${m.method} (${m.verdictEndpoint})`).join(", ")}. Update the method to ${route.method} in audit.manifest.json and ${manifest.specEntry}, or run 'verdict audit sync --discover' to add the new route.`
          : "Run 'verdict audit sync --discover' to track it as pending, then model and verify it in Verdict.";
        diagnostics.push({
          code: "VRD-A105",
          severity: "error",
          risk: "medium",
          subcode: isMethodMismatch ? "method_mismatch" : "new_route",
          category: "audit_drift",
          message: isMethodMismatch
            ? `Route HTTP method mismatch: discovered ${route.method} ${route.route} (${route.sourceFile ?? "unknown"}), but manifest tracks it as ${matches.map((m) => m.method).join(", ")}.`
            : `Unmapped route discovered: ${route.method} ${route.route} (${route.sourceFile ?? "unknown"}).`,
          span: makeSpan(route.sourceFile ?? manifestFile, route.sourceLine ?? 1),
          fixHint,
        });
      }
    }
  }

  const total = manifest.endpoints.length;
  const percent = total === 0 ? 100 : Math.round((verifiedCount / total) * 100);

  return {
    diagnostics,
    coverage: {
      total,
      verified: verifiedCount,
      ...(declaredOnlyCount > 0 ? { declaredOnly: declaredOnlyCount } : {}),
      pending: pendingCount,
      stale: staleEndpoints.length,
      unmapped: unmappedCount,
      percent,
    },
    staleEndpoints,
    changedSchemas,
    newRoutes,
    ...(omittedPendingCount > 0 ? { omittedPendingCount } : {}),
  };
}

const RISK_ORDER: Record<AuditRiskLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const RISK_LEVEL_DISPLAY_ORDER: readonly AuditRiskLevel[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

const RISK_TO_SARIF_SCORE: Record<AuditRiskLevel, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "1.0",
};

function sortAuditDiagnostics(diags: readonly AuditDiagnostic[]): AuditDiagnostic[] {
  return [...diags].sort((a, b) => {
    if (a.severity !== b.severity) {
      return a.severity === "error" ? -1 : 1;
    }
    const ra = a.risk !== undefined ? RISK_ORDER[a.risk] : 0;
    const rb = b.risk !== undefined ? RISK_ORDER[b.risk] : 0;
    if (ra !== rb) return rb - ra;
    if (a.span.file !== b.span.file) {
      return a.span.file < b.span.file ? -1 : 1;
    }
    return a.span.startLine - b.span.startLine;
  });
}

function summarizeRisks(diags: readonly AuditDiagnostic[]): string | undefined {
  const counts: Record<AuditRiskLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  let total = 0;
  for (const d of diags) {
    if (d.risk !== undefined) {
      counts[d.risk] += 1;
      total += 1;
    }
  }
  if (total === 0) return undefined;
  return RISK_LEVEL_DISPLAY_ORDER.filter((lvl) => counts[lvl] > 0)
    .map((lvl) => `${lvl}=${counts[lvl]}`)
    .join(", ");
}

export function formatAuditReportHuman(report: AuditReportPayload): string {
  const lines: string[] = [];

  for (const d of report.verdictDiagnostics) {
    lines.push(`${d.severity}[${d.code}]: ${d.message}`);
    lines.push(`  --> ${d.span.file}:${d.span.startLine}:${d.span.startCol}`);
    lines.push(`  fix: ${d.fixHint}`);
    lines.push("");
  }

  const sortedAudit = sortAuditDiagnostics(report.auditDiagnostics);
  for (const d of sortedAudit) {
    const tag = d.risk !== undefined ? `${d.code}/${d.risk}` : d.code;
    lines.push(`${d.severity}[${tag}]: ${d.message}`);
    lines.push(`  --> ${d.span.file}:${d.span.startLine}:${d.span.startCol}`);
    lines.push(`  fix: ${d.fixHint}`);
    lines.push("");
  }

  const solverSuffix = report.solverUsed !== undefined ? ` (solver: ${report.solverUsed})` : "";
  const cov = report.coverage;
  const declaredSuffix =
    (cov.declaredOnly ?? 0) > 0 ? ` (${cov.declaredOnly} declared-only)` : "";
  const covLine = `Coverage: ${cov.verified}/${cov.total} verified${declaredSuffix} (${cov.percent}%), ${cov.pending} pending, ${cov.stale} stale, ${cov.unmapped} unmapped.`;

  if (report.ok) {
    lines.push(
      `AUDIT OK: ${report.specEntry} verified (${report.provedClaimCount} claims proved, 0 errors, ${report.warningCount} warning${report.warningCount === 1 ? "" : "s"})${solverSuffix}.`,
    );
  } else {
    lines.push(
      `AUDIT FAILED: ${report.errorCount} error${report.errorCount === 1 ? "" : "s"}, ${report.warningCount} warning${report.warningCount === 1 ? "" : "s"}${solverSuffix}.`,
    );
  }
  const riskSummary = summarizeRisks(sortedAudit);
  if (riskSummary !== undefined) {
    lines.push(`Risk summary: ${riskSummary}.`);
  }
  lines.push(covLine);
  if ((report.omittedPendingCount ?? 0) > 0) {
    lines.push(
      `Note: ${report.omittedPendingCount} pending endpoint reminder(s) omitted (--no-pending).`,
    );
  }
  return lines.join("\n");
}

export function formatAuditReportJson(report: AuditReportPayload): string {
  return JSON.stringify(report, null, 2);
}

function escapeMarkdownCell(text: string): string {
  return text
    .replaceAll("\r\n", " ")
    .replaceAll("\r", " ")
    .replaceAll("\n", " ")
    .replaceAll("|", "\\|")
    .replaceAll("`", "\\`")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .trim();
}

export function formatAuditReportSarif(report: AuditReportPayload): string {
  const allDiags: Array<Diagnostic | AuditDiagnostic> = [
    ...report.verdictDiagnostics,
    ...sortAuditDiagnostics(report.auditDiagnostics),
  ];
  const ruleMap = new Map<
    string,
    { id: string; shortDescription: { text: string }; help: { text: string } }
  >();
  for (const d of allDiags) {
    if (!ruleMap.has(d.code)) {
      ruleMap.set(d.code, {
        id: d.code,
        shortDescription: { text: d.category },
        help: { text: d.fixHint },
      });
    }
  }
  const results = allDiags.map((d) => {
    const risk = "risk" in d ? d.risk : undefined;
    const subcode = "subcode" in d ? d.subcode : undefined;
    const hasProps = risk !== undefined || subcode !== undefined;
    return {
      ruleId: d.code,
      level: d.severity === "error" ? "error" : "warning",
      message: { text: `${d.message} Fix: ${d.fixHint}` },
      ...(hasProps
        ? {
            properties: {
              ...(risk !== undefined ? { "security-severity": RISK_TO_SARIF_SCORE[risk] } : {}),
              ...(subcode !== undefined ? { subcode } : {}),
            },
          }
        : {}),
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: d.span.file.replaceAll("\\", "/") },
            region: {
              startLine: Math.max(1, d.span.startLine),
              startColumn: Math.max(1, d.span.startCol),
            },
          },
        },
      ],
    };
  });
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Verdict",
            version: "0.8.1",
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function formatAuditReportMarkdown(report: AuditReportPayload): string {
  const status = report.ok ? "PASS" : "FAILED";
  const solver = report.solverUsed ?? "auto";
  const cov = report.coverage;
  const sortedAudit = sortAuditDiagnostics(report.auditDiagnostics);
  const riskSummary = summarizeRisks(sortedAudit);
  const declaredSuffix =
    (cov.declaredOnly ?? 0) > 0 ? ` (${cov.declaredOnly} declared-only)` : "";
  const lines: string[] = [
    `## Verdict Shadow Audit (${status})`,
    "",
    "| Metric | Value |",
    "| --- | --- |",
    `| Spec | \`${escapeMarkdownCell(report.specEntry)}\` |`,
    `| Solver | \`${solver}\` |`,
    `| Claims proved | ${report.provedClaimCount} |`,
    `| Errors | ${report.errorCount} |`,
    `| Warnings | ${report.warningCount} |`,
    ...(riskSummary !== undefined ? [`| Risk summary | ${escapeMarkdownCell(riskSummary)} |`] : []),
    `| Coverage | ${cov.verified}/${cov.total} (${cov.percent}%)${declaredSuffix}, ${cov.pending} pending, ${cov.stale} stale, ${cov.unmapped} unmapped |`,
  ];

  const allDiags: Array<Diagnostic | AuditDiagnostic> = [
    ...report.verdictDiagnostics,
    ...sortedAudit,
  ];
  if (allDiags.length > 0) {
    lines.push("");
    lines.push("| Severity | Risk | Code | Location | Message | Fix |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const d of allDiags) {
      const loc = `${d.span.file.replaceAll("\\", "/")}:${d.span.startLine}`;
      const riskLabel = "risk" in d && d.risk !== undefined ? d.risk : "-";
      lines.push(
        `| ${d.severity} | ${riskLabel} | \`${d.code}\` | \`${escapeMarkdownCell(loc)}\` | ${escapeMarkdownCell(d.message)} | ${escapeMarkdownCell(d.fixHint)} |`,
      );
    }
  }
  if ((report.omittedPendingCount ?? 0) > 0) {
    lines.push("");
    lines.push(
      `Note: ${report.omittedPendingCount} pending endpoint reminder(s) omitted (\`--no-pending\`).`,
    );
  }
  return lines.join("\n");
}
