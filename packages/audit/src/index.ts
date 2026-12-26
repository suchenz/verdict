export type {
  AuditIR,
  ImportedEndpoint,
  ImportedExternHint,
  ImportedExternParam,
  ImportedField,
  ImportedFieldType,
  ImportedHttpMethod,
  ImportedModel,
  ImportedParam,
  ImportedRlsHint,
  ImportedSqlFunction,
  ImportedSqlPrivilegeOp,
  ImportedTaint,
} from "./ir.js";
export {
  classifyFieldTaints,
  emptyAuditIR,
  isExternalStringIdColumn,
  mergeAuditIRs,
  normalizeEndpointName,
  normalizeTableKey,
  singularizeWord,
  toCamelIdentifier,
  toPascalIdentifier,
  VERDICT_BUILTINS,
  VERDICT_KEYWORDS,
} from "./ir.js";

export {
  extractEmbeddedSqlDdl,
  importEmbeddedSqlDdl,
  importSqlDdl,
} from "./importers/sql.js";
export { importSupabaseTypes } from "./importers/supabase-types.js";
export { importDrizzleSchema } from "./importers/drizzle.js";
export { importPrismaSchema } from "./importers/prisma.js";
export { importOpenApiSpec } from "./importers/openapi.js";
export { discoverRoutesInSource } from "./importers/routes.js";

export type { EmitOptions, EmittedVerdictFiles } from "./emitter.js";
export { emitVerdictSpec } from "./emitter.js";

export type {
  AuditCoverage,
  AuditDiagnostic,
  AuditDiagnosticCategory,
  AuditDiagnosticCode,
  AuditEndpointMapping,
  AuditEndpointStatus,
  AuditManifest,
  AuditReportPayload,
  AuditRiskLevel,
  AuditSchemaSource,
  DriftEvaluationInput,
  DriftEvaluationResult,
} from "./manifest.js";
export {
  evaluateAuditDrift,
  formatAuditReportHuman,
  formatAuditReportJson,
  formatAuditReportMarkdown,
  formatAuditReportSarif,
  hashNormalizedContent,
  normalizeContentForHash,
  parseAuditManifest,
} from "./manifest.js";

export type {
  AuditCheckOptions,
  AuditCheckResult,
  ImportFromDiskOptions,
  ImportFromDiskResult,
  InitAuditOptions,
  InitAuditResult,
  LockAuditOptions,
  LockAuditResult,
  SyncAuditOptions,
  SyncAuditResult,
} from "./fs-audit.js";
export type { ProjectHelperIndex } from "./auth-checks.js";
export {
  buildProjectHelperIndex,
  findOpenRlsPolicyFindings,
  isAuthFlowDiagnosticSuppressed,
  parseAuthFlowIgnores,
  scanSourceForAuthFlowFindings,
  scanSupabaseConfigAuthFindings,
} from "./auth-checks.js";
export {
  discoverExposedPostgrestRpcs,
  findSqlSecurityFindings,
} from "./sql-checks.js";
export {
  discoverRoutesInDir,
  importProjectFromDisk,
  initAuditProject,
  lockAuditPolicies,
  resolveManifestLocation,
  runAuditCheck,
  scanAuthFlowInDir,
  syncAuditManifest,
  toPosixRelative,
} from "./fs-audit.js";
