import type { Span } from "@verdict-lang/compiler";
import {
  normalizeEndpointName,
  type AuditIR,
  type ImportedEndpoint,
  type ImportedSqlFunction,
  type ImportedSqlPrivilegeOp,
} from "./ir.js";
import type { AuditDiagnostic } from "./manifest.js";

const BROAD_NON_ADMIN_ROLES = new Set<string>([
  "public",
  "anon",
  "authenticated",
  "app_user",
  "readonly",
]);

const TOKEN_TABLE_RE =
  /(?:^|_)(?:session|access|share|reset|invite|api|verification|magic|refresh)_tokens?$/i;
const EXPIRY_FIELD_RE = /^(?:expires?_?at|valid_?until|expired_?at|ttl|exp|expiry)$/i;

function makeSpan(file: string, line: number): Span {
  return {
    file,
    startLine: line,
    startCol: 1,
    endLine: line,
    endCol: 1,
  };
}

function hasPriv(privs: string[], target: string): boolean {
  return privs.includes("ALL") || privs.includes(target);
}

interface TrackedSqlFunction extends ImportedSqlFunction {
  schemaKey: string;
  nameKey: string;
  sigKey: string | undefined;
  revokedFromPublic: boolean;
  anonAccess: "default" | "granted" | "revoked";
  authenticatedAccess: "default" | "granted" | "revoked";
}

type SqlTimelineEvent =
  | { seq: number; order: number; kind: "fn"; fn: ImportedSqlFunction }
  | { seq: number; order: number; kind: "op"; op: ImportedSqlPrivilegeOp };

function fnMapKey(schema: string, name: string, argSignature: string | undefined): string {
  return `${schema.toLowerCase()}|${name.toLowerCase()}|${argSignature ?? ""}`;
}

function findMatchingFunctionKeys(
  effectiveFunctions: Map<string, TrackedSqlFunction>,
  schema: string,
  name: string,
  argSignature: string | undefined,
): string[] {
  const schemaLower = schema.toLowerCase();
  const nameLower = name.toLowerCase();
  if (argSignature !== undefined) {
    const exactKey = fnMapKey(schemaLower, nameLower, argSignature);
    if (effectiveFunctions.has(exactKey)) {
      return [exactKey];
    }
    const untypedMatches: string[] = [];
    for (const [key, tracked] of effectiveFunctions) {
      if (
        tracked.schemaKey === schemaLower &&
        tracked.nameKey === nameLower &&
        tracked.sigKey === undefined
      ) {
        untypedMatches.push(key);
      }
    }
    return untypedMatches.length === 1 ? untypedMatches : [];
  }

  const matches: string[] = [];
  for (const [key, tracked] of effectiveFunctions) {
    if (tracked.schemaKey === schemaLower && tracked.nameKey === nameLower) {
      matches.push(key);
    }
  }
  return matches;
}

function buildEffectiveSqlFunctions(ir: AuditIR): TrackedSqlFunction[] {
  const functions = ir.sqlFunctions ?? [];
  const ops = ir.sqlPrivilegeOps ?? [];

  const timeline: SqlTimelineEvent[] = [];
  let order = 0;
  for (const fn of functions) {
    timeline.push({ seq: fn.seq ?? order, order, kind: "fn", fn });
    order += 1;
  }
  for (const op of ops) {
    timeline.push({ seq: op.seq ?? order, order, kind: "op", op });
    order += 1;
  }
  timeline.sort((a, b) => a.seq - b.seq || a.order - b.order);

  const effectiveFunctions = new Map<string, TrackedSqlFunction>();
  const seenOrDroppedNames = new Set<string>();
  const pendingAlters: ImportedSqlFunction[] = [];
  const pendingOps: ImportedSqlPrivilegeOp[] = [];

  const matchesPendingTarget = (
    pSchema: string,
    pName: string,
    pSig: string | undefined,
    pSource: string | undefined,
    fnSchema: string,
    fnName: string,
    fnSig: string | undefined,
    fnSource: string | undefined,
  ): boolean => {
    if (pSource !== undefined && fnSource !== undefined && pSource === fnSource) {
      return false;
    }
    if (pSchema !== fnSchema || pName.toLowerCase() !== fnName.toLowerCase()) {
      return false;
    }
    if (pSig === undefined || fnSig === undefined) {
      return true;
    }
    return pSig === fnSig;
  };

  for (const event of timeline) {
    if (event.kind === "fn") {
      const fn = event.fn;
      const schema = (fn.schema ?? "public").toLowerCase();
      const bareNameKey = `${schema}|${fn.name.toLowerCase()}`;
      if (fn.action === "drop") {
        seenOrDroppedNames.add(bareNameKey);
        const keys = findMatchingFunctionKeys(
          effectiveFunctions,
          schema,
          fn.name,
          fn.argSignature,
        );
        for (const k of keys) {
          effectiveFunctions.delete(k);
        }
        continue;
      }
      if (fn.action === "alter") {
        const keys = findMatchingFunctionKeys(
          effectiveFunctions,
          schema,
          fn.name,
          fn.argSignature,
        );
        if (keys.length === 0) {
          if (fn.securityDefiner === true) {
            const key = fnMapKey(schema, fn.name, fn.argSignature);
            effectiveFunctions.set(key, {
              ...fn,
              schemaKey: schema,
              nameKey: fn.name.toLowerCase(),
              sigKey: fn.argSignature,
              revokedFromPublic: false,
              anonAccess: "default",
              authenticatedAccess: "default",
            });
          } else if (!seenOrDroppedNames.has(bareNameKey)) {
            pendingAlters.push(fn);
          }
          continue;
        }
        for (const k of keys) {
          const existing = effectiveFunctions.get(k)!;
          if (fn.resetSearchPath === true) {
            existing.hasSearchPath = false;
          }
          if (fn.hasSearchPath) {
            existing.hasSearchPath = true;
          }
          if (fn.securityInvoker === true) {
            existing.securityDefiner = false;
          } else if (fn.securityDefiner) {
            existing.securityDefiner = true;
            if (fn.source !== undefined) existing.source = fn.source;
            if (fn.line !== undefined) existing.line = fn.line;
          }
        }
        continue;
      }
      seenOrDroppedNames.add(bareNameKey);
      const key = fnMapKey(schema, fn.name, fn.argSignature);
      const prev = effectiveFunctions.get(key);
      const tracked: TrackedSqlFunction = {
        ...fn,
        schemaKey: schema,
        nameKey: fn.name.toLowerCase(),
        sigKey: fn.argSignature,
        revokedFromPublic: prev?.revokedFromPublic ?? false,
        anonAccess: prev?.anonAccess ?? "default",
        authenticatedAccess: prev?.authenticatedAccess ?? "default",
      };
      if (prev === undefined) {
        for (let i = pendingAlters.length - 1; i >= 0; i -= 1) {
          const pa = pendingAlters[i]!;
          const paSchema = (pa.schema ?? "public").toLowerCase();
          if (
            matchesPendingTarget(
              paSchema,
              pa.name,
              pa.argSignature,
              pa.source,
              schema,
              fn.name,
              fn.argSignature,
              fn.source,
            )
          ) {
            if (pa.resetSearchPath === true) tracked.hasSearchPath = false;
            if (pa.hasSearchPath) tracked.hasSearchPath = true;
            if (pa.securityInvoker === true) tracked.securityDefiner = false;
            pendingAlters.splice(i, 1);
          }
        }
        for (let i = pendingOps.length - 1; i >= 0; i -= 1) {
          const po = pendingOps[i]!;
          const poSchema = (po.targetSchema ?? "public").toLowerCase();
          if (
            matchesPendingTarget(
              poSchema,
              po.targetName,
              po.targetArgSignature,
              po.source,
              schema,
              fn.name,
              fn.argSignature,
              fn.source,
            )
          ) {
            if (po.roles.includes("public")) {
              tracked.revokedFromPublic = po.kind === "revoke";
            }
            if (po.roles.includes("anon")) {
              tracked.anonAccess = po.kind === "grant" ? "granted" : "revoked";
            }
            if (po.roles.includes("authenticated")) {
              tracked.authenticatedAccess = po.kind === "grant" ? "granted" : "revoked";
            }
            pendingOps.splice(i, 1);
          }
        }
      }
      effectiveFunctions.set(key, tracked);
      continue;
    }

    const op = event.op;
    if (op.targetKind === "function" && hasPriv(op.privileges, "EXECUTE")) {
      const schema = (op.targetSchema ?? "public").toLowerCase();
      const bareNameKey = `${schema}|${op.targetName.toLowerCase()}`;
      const keys = findMatchingFunctionKeys(
        effectiveFunctions,
        schema,
        op.targetName,
        op.targetArgSignature,
      );
      if (keys.length === 0) {
        if (!seenOrDroppedNames.has(bareNameKey)) {
          pendingOps.push(op);
        }
        continue;
      }
      for (const k of keys) {
        const tracked = effectiveFunctions.get(k)!;
        if (op.roles.includes("public")) {
          tracked.revokedFromPublic = op.kind === "revoke";
        }
        if (op.roles.includes("anon")) {
          tracked.anonAccess = op.kind === "grant" ? "granted" : "revoked";
        }
        if (op.roles.includes("authenticated")) {
          tracked.authenticatedAccess = op.kind === "grant" ? "granted" : "revoked";
        }
      }
    }
  }

  return [...effectiveFunctions.values()];
}

export function discoverExposedPostgrestRpcs(ir: AuditIR): ImportedEndpoint[] {
  const effective = buildEffectiveSqlFunctions(ir);
  const seen = new Set<string>();
  const endpoints: ImportedEndpoint[] = [];

  for (const fn of effective) {
    if (fn.schemaKey !== "public") continue;
    if (fn.returnsTrigger === true) continue;
    const isExposed =
      !fn.revokedFromPublic ||
      fn.anonAccess === "granted" ||
      fn.authenticatedAccess === "granted";
    if (!isExposed) continue;
    if (seen.has(fn.nameKey)) continue;
    seen.add(fn.nameKey);

    const route = `/rpc/${fn.name}`;
    endpoints.push({
      name: normalizeEndpointName("POST", route),
      method: "POST",
      route,
      ...(fn.source !== undefined ? { sourceFile: fn.source } : {}),
      ...(fn.line !== undefined ? { sourceLine: fn.line } : {}),
      sourceSymbol: fn.name,
    });
  }

  return endpoints;
}

export function findSqlSecurityFindings(ir: AuditIR): AuditDiagnostic[] {
  const findings: AuditDiagnostic[] = [];
  const ops = ir.sqlPrivilegeOps ?? [];
  const effectiveFunctions = buildEffectiveSqlFunctions(ir);

  for (const fn of effectiveFunctions) {
    if (!fn.securityDefiner) continue;
    if (!fn.revokedFromPublic) {
      const message =
        fn.returnsTrigger === true
          ? `SECURITY DEFINER trigger function '${fn.name}' is missing 'REVOKE EXECUTE ON FUNCTION ${fn.name} FROM PUBLIC' (not callable via PostgREST RPC, but invocable in direct SQL via CREATE TEMP TABLE + CREATE TRIGGER unless revoked).`
          : `SECURITY DEFINER function '${fn.name}' is missing 'REVOKE EXECUTE ON FUNCTION ${fn.name} FROM PUBLIC'.`;
      findings.push({
        code: "VRD-A209",
        severity: "warning",
        risk: fn.returnsTrigger === true ? "low" : "high",
        subcode: fn.returnsTrigger === true ? "definer_trigger_public" : "definer_rpc_public",
        category: "auth_flow",
        message,
        span: makeSpan(fn.source ?? "schema.sql", fn.line ?? 1),
        fixHint: `Add 'REVOKE ALL ON FUNCTION ${fn.name}(...) FROM PUBLIC;' and explicitly GRANT EXECUTE only to intended privileged roles.`,
      });
    }
    if (!fn.hasSearchPath) {
      findings.push({
        code: "VRD-A209",
        severity: "warning",
        risk: "medium",
        subcode: "definer_search_path",
        category: "auth_flow",
        message: `SECURITY DEFINER function '${fn.name}' does not pin 'SET search_path', risking search_path hijacking.`,
        span: makeSpan(fn.source ?? "schema.sql", fn.line ?? 1),
        fixHint:
          "Add 'SET search_path = pg_catalog, public' (via CREATE OR REPLACE or ALTER FUNCTION ... SET search_path = pg_catalog, public), or DROP FUNCTION if it is an unused legacy function.",
      });
    }
  }

  const revokedCols = new Map<string, Set<string>>();
  for (const op of ops) {
    if (op.targetKind !== "table") continue;
    const tableKey = op.targetName.toLowerCase();
    if (!hasPriv(op.privileges, "SELECT")) continue;

    if (op.kind === "revoke" && op.columns !== undefined && op.columns.length > 0) {
      for (const role of op.roles) {
        const key = `${tableKey}|${role}`;
        let colSet = revokedCols.get(key);
        if (colSet === undefined) {
          colSet = new Set<string>();
          revokedCols.set(key, colSet);
        }
        for (const col of op.columns) {
          colSet.add(col.toLowerCase());
        }
      }
      continue;
    }

    if (op.kind === "grant" && (op.columns === undefined || op.columns.length === 0)) {
      for (const role of op.roles) {
        const clobberedCols = new Set<string>();
        const keysToClear: string[] = [];
        for (const [key, cols] of revokedCols) {
          const sep = key.indexOf("|");
          const kTable = key.slice(0, sep);
          const kRole = key.slice(sep + 1);
          if (kTable !== tableKey) continue;
          if (kRole === role || kRole === "public" || role === "public") {
            for (const col of cols) clobberedCols.add(col);
            keysToClear.push(key);
          }
        }
        if (clobberedCols.size > 0) {
          const colList = [...clobberedCols].sort().join(", ");
          findings.push({
            code: "VRD-A209",
            severity: "warning",
            risk: "high",
            subcode: "grant_clobber",
            category: "auth_flow",
            message: `Table-level GRANT on '${op.targetName}' TO ${role} silently restores previously revoked column privilege(s): ${colList}.`,
            span: makeSpan(op.source ?? "schema.sql", op.line ?? 1),
            fixHint:
              "Grant only non-sensitive columns explicitly (e.g. GRANT SELECT (id, name) ON ...), or re-apply column-level REVOKE statements after the table-level GRANT.",
          });
          for (const key of keysToClear) {
            revokedCols.delete(key);
          }
        }
      }
    }
  }

  const secretColsByTable = new Map<string, string[]>();
  for (const model of ir.models) {
    const secretCols = model.fields
      .filter((f) => f.taints.includes("secret"))
      .map((f) => f.originalName);
    if (secretCols.length > 0) {
      secretColsByTable.set(model.tableName.toLowerCase(), secretCols);
    }
  }

  for (let i = 0; i < ops.length; i += 1) {
    const op = ops[i]!;
    if (
      op.kind !== "grant" ||
      op.targetKind !== "table" ||
      (op.columns !== undefined && op.columns.length > 0) ||
      !hasPriv(op.privileges, "SELECT")
    ) {
      continue;
    }
    const tableKey = op.targetName.toLowerCase();
    const secretCols = secretColsByTable.get(tableKey);
    if (secretCols === undefined || secretCols.length === 0) continue;

    for (const role of op.roles) {
      if (!BROAD_NON_ADMIN_ROLES.has(role)) continue;
      let fullyRevoked = false;
      const revokedSecretCols = new Set<string>();
      for (let j = i + 1; j < ops.length; j += 1) {
        const later = ops[j]!;
        if (
          later.kind !== "revoke" ||
          later.targetKind !== "table" ||
          later.targetName.toLowerCase() !== tableKey ||
          !hasPriv(later.privileges, "SELECT")
        ) {
          continue;
        }
        const roleMatches = later.roles.includes(role) || later.roles.includes("public");
        if (!roleMatches) continue;
        if (later.columns === undefined || later.columns.length === 0) {
          fullyRevoked = true;
          break;
        }
        for (const col of later.columns) {
          revokedSecretCols.add(col.toLowerCase());
        }
      }
      if (fullyRevoked) continue;
      const exposed = secretCols.filter((c) => !revokedSecretCols.has(c.toLowerCase()));
      if (exposed.length > 0) {
        findings.push({
          code: "VRD-A209",
          severity: "warning",
          risk: "high",
          subcode: "secret_column_grant",
          category: "auth_flow",
          message: `Table-level GRANT on '${op.targetName}' TO ${role} exposes @secret column(s): ${exposed.join(", ")}.`,
          span: makeSpan(op.source ?? "schema.sql", op.line ?? 1),
          fixHint:
            "Use column-level GRANT SELECT (...) excluding secret columns, or follow the GRANT with REVOKE SELECT (<secret_cols>) FROM the role.",
        });
      }
    }
  }

  for (const model of ir.models) {
    if (!TOKEN_TABLE_RE.test(model.tableName.toLowerCase())) continue;
    const hasExpiry = model.fields.some(
      (f) => EXPIRY_FIELD_RE.test(f.originalName) || EXPIRY_FIELD_RE.test(f.name),
    );
    if (!hasExpiry) {
      findings.push({
        code: "VRD-A209",
        severity: "warning",
        risk: "medium",
        subcode: "token_no_expiry",
        category: "auth_flow",
        message: `Security token table '${model.tableName}' has no expiration column (e.g. expires_at, valid_until, ttl).`,
        span: makeSpan(model.source ?? "schema.sql", 1),
        fixHint:
          "Add a NOT NULL 'expires_at' timestamp column and enforce expiry checks on every token lookup and cleanup job.",
      });
    }
  }

  return findings;
}
