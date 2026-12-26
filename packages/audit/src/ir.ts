export type ImportedFieldType = "Id" | "Int" | "String" | "Bool" | "State";

export type ImportedTaint = "pii" | "secret" | "untrusted";

export type ImportedHttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface ImportedField {
  name: string;
  originalName: string;
  type: ImportedFieldType;
  stateVariants?: string[];
  refModel?: string;
  taints: ImportedTaint[];
  invariant?: string;
  unique?: boolean;
  indexed?: boolean;
  nullable?: boolean;
}

export interface ImportedModel {
  name: string;
  tableName: string;
  fields: ImportedField[];
  source?: string;
}

export interface ImportedRlsHint {
  tableName: string;
  policyName: string;
  action: "read" | "create" | "write" | "delete";
  rawExpr: string;
  roles?: string[];
  source?: string;
  line?: number;
}

export interface ImportedSqlFunction {
  name: string;
  schema?: string;
  argSignature?: string;
  securityDefiner: boolean;
  hasSearchPath: boolean;
  resetSearchPath?: boolean;
  returnsTrigger?: boolean;
  action?: "create" | "alter" | "drop";
  securityInvoker?: boolean;
  source?: string;
  line?: number;
  seq?: number;
}

export interface ImportedSqlPrivilegeOp {
  kind: "grant" | "revoke";
  targetKind: "table" | "function";
  targetName: string;
  targetSchema?: string;
  targetArgSignature?: string;
  privileges: string[];
  columns?: string[];
  roles: string[];
  source?: string;
  line?: number;
  seq?: number;
}

export interface ImportedParam {
  name: string;
  type: "Id" | "Int" | "String" | "Bool";
}

export interface ImportedExternParam {
  name: string;
  type: "Id" | "Int" | "String" | "Bool";
  allowPii?: boolean;
  allowUntrusted?: boolean;
}

export interface ImportedExternHint {
  name: string;
  sdk: string;
  operation: string;
  readonly?: boolean;
  piiSink?: boolean;
  params: ImportedExternParam[];
  returnType?: string;
  requires?: string;
}

export interface ImportedEndpoint {
  name: string;
  method: ImportedHttpMethod;
  route: string;
  sourceFile?: string;
  sourceLine?: number;
  sourceSymbol?: string;
  params?: ImportedParam[];
  summary?: string;
  inferredEffects?: string[];
  inferredTables?: string[];
  inferredExterns?: ImportedExternHint[];
  inferredActions?: string[];
  methodAgnostic?: boolean;
}

export interface DroppedRlsPolicy {
  tableName: string;
  policyName: string;
}

export interface PendingTableRef {
  modelName: string;
  fieldName: string;
  targetTable: string;
}

export interface AuditIR {
  models: ImportedModel[];
  rlsHints: ImportedRlsHint[];
  endpoints: ImportedEndpoint[];
  warnings: string[];
  droppedRlsPolicies?: DroppedRlsPolicy[];
  pendingRefs?: PendingTableRef[];
  sqlFunctions?: ImportedSqlFunction[];
  sqlPrivilegeOps?: ImportedSqlPrivilegeOp[];
}

export const VERDICT_KEYWORDS = new Set<string>([
  "model",
  "state",
  "policy",
  "pred",
  "endpoint",
  "import",
  "effects",
  "requires",
  "ensures",
  "invariant",
  "let",
  "guard",
  "else",
  "deny",
  "if",
  "transition",
  "transaction",
  "return",
  "true",
  "false",
  "null",
]);

export const VERDICT_BUILTINS = new Set<string>([
  "db",
  "log",
  "http",
  "clock",
  "approval",
  "redact",
  "anonymize",
  "sanitize",
  "deny",
  "project",
]);

const RESERVED_IDENTIFIERS = new Set<string>([
  ...VERDICT_KEYWORDS,
  ...VERDICT_BUILTINS,
]);

const RESERVED_TYPE_NAMES = new Set<string>([
  "Id",
  "Int",
  "String",
  "Bool",
  "AuthUser",
  "List",
  "Option",
  "State",
]);

const SECRET_PATTERNS = new Set<string>([
  "password",
  "passwordhash",
  "hashedpassword",
  "passwd",
  "pwd",
  "secret",
  "secretkey",
  "apikey",
  "apikeyhash",
  "keyhash",
  "tokenhash",
  "codehash",
  "authcodehash",
  "oauthcodehash",
  "verificationcodehash",
  "secrethash",
  "clientsecrethash",
  "credentials",
  "privatekey",
  "accesstoken",
  "refreshtoken",
  "clientsecret",
  "signingkey",
  "webhooksecret",
  "encryptionkey",
  "sessiontoken",
  "authtoken",
  "bearertoken",
  "webhooktoken",
  "oauthtoken",
  "verificationtoken",
  "resettoken",
  "invitetoken",
  "totpsecret",
  "mfasecret",
]);

const PII_PATTERNS = new Set<string>([
  "email",
  "emailaddress",
  "useremail",
  "phone",
  "phonenumber",
  "mobile",
  "mobilenumber",
  "ssn",
  "taxid",
  "nip",
  "pesel",
  "vatid",
  "address",
  "streetaddress",
  "homeaddress",
  "billingaddress",
  "shippingaddress",
  "deliveryaddress",
  "dob",
  "dateofbirth",
  "birthdate",
  "ipaddress",
  "clientip",
  "fullname",
  "firstname",
  "lastname",
  "recipient",
  "customername",
  "clientname",
  "contactname",
  "guestname",
  "patientname",
  "membername",
  "iphash",
  "passport",
  "nationalid",
  "driverlicense",
]);

function stripQuotesAndSchema(raw: string): string {
  const cleaned = raw.trim().replaceAll("`", "").replaceAll('"', "").replaceAll("[", "").replaceAll("]", "");
  const parts = cleaned.split(".");
  return (parts[parts.length - 1] ?? cleaned).trim();
}

function splitWords(raw: string): string[] {
  const stripped = stripQuotesAndSchema(raw)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2");
  return stripped
    .split(/[^a-zA-Z0-9]+/)
    .map((w) => w.trim())
    .filter((w) => w.length > 0);
}

function capitalize(word: string): string {
  if (word.length === 0) return "";
  return word[0]!.toUpperCase() + word.slice(1).toLowerCase();
}

export function singularizeWord(word: string): string {
  if (word.length <= 3) return word;
  const lower = word.toLowerCase();
  if (
    lower.endsWith("ss") ||
    lower.endsWith("us") ||
    lower.endsWith("is") ||
    lower.endsWith("status") ||
    lower.endsWith("address") ||
    lower.endsWith("access")
  ) {
    return word;
  }
  if (lower.endsWith("ies") && word.length > 4) {
    return `${word.slice(0, -3)}y`;
  }
  if (lower === "quizzes") {
    return word.slice(0, -3);
  }
  if (
    (lower.endsWith("ches") ||
      lower.endsWith("shes") ||
      lower.endsWith("xes") ||
      lower.endsWith("sses") ||
      lower.endsWith("zzes") ||
      /(?:status|alias|bonus|campus|virus|bus)es$/i.test(lower)) &&
    word.length > 4
  ) {
    return word.slice(0, -2);
  }
  if (lower.endsWith("s") && !lower.endsWith("ss")) {
    return word.slice(0, -1);
  }
  return word;
}

export function toPascalIdentifier(
  raw: string,
  options?: { singularize?: boolean; suffix?: string },
): string {
  const words = splitWords(raw);
  if (words.length === 0) {
    return "Item";
  }
  const processed = words.map((w, idx) =>
    options?.singularize === true && idx === words.length - 1
      ? capitalize(singularizeWord(w))
      : capitalize(w),
  );
  let result = processed.join("");
  if (/^[0-9]/.test(result)) {
    result = `Model${result}`;
  }
  if (RESERVED_TYPE_NAMES.has(result) || RESERVED_IDENTIFIERS.has(result)) {
    result = `${result}${options?.suffix ?? "Record"}`;
  }
  return result;
}

export function toCamelIdentifier(
  raw: string,
  suffix = "Field",
): string {
  const words = splitWords(raw);
  if (words.length === 0) {
    return "value";
  }
  let result = words
    .map((w, idx) => (idx === 0 ? w.toLowerCase() : capitalize(w)))
    .join("");
  if (/^[0-9]/.test(result)) {
    result = `f${result}`;
  }
  if (RESERVED_IDENTIFIERS.has(result)) {
    result = `${result}${suffix}`;
  }
  return result;
}

const EXTERNAL_STRING_ID_RE =
  /(?:^|_)(?:last_message|provider_message|external|provider|stripe(?:_[a-z0-9_]+)?|video|media|asset|webhook|correlation|trace|twilio|slack|page|chat|channel|message|payment_intent|checkout_session|public|event)_id$/i;

export function isExternalStringIdColumn(colName: string): boolean {
  const normalized = splitWords(colName).join("_").toLowerCase();
  return EXTERNAL_STRING_ID_RE.test(normalized);
}

export function classifyFieldTaints(fieldName: string): ImportedTaint[] {
  const normalized = splitWords(fieldName).join("").toLowerCase();
  const taints: ImportedTaint[] = [];
  if (
    SECRET_PATTERNS.has(normalized) ||
    normalized.endsWith("password") ||
    normalized.endsWith("passwordhash") ||
    normalized.endsWith("secret") ||
    normalized.endsWith("secretkey") ||
    normalized.endsWith("privatekey") ||
    normalized.endsWith("apikey") ||
    normalized.endsWith("keyhash") ||
    normalized.endsWith("tokenhash") ||
    normalized.endsWith("codehash") ||
    normalized.endsWith("secrethash") ||
    normalized.endsWith("credentials") ||
    normalized.endsWith("refreshtoken") ||
    normalized.endsWith("accesstoken") ||
    normalized.endsWith("token")
  ) {
    taints.push("secret");
  }
  if (
    PII_PATTERNS.has(normalized) ||
    normalized.endsWith("email") ||
    normalized.endsWith("emailaddress") ||
    normalized.endsWith("phonenumber") ||
    normalized.endsWith("phone") ||
    normalized.endsWith("address") ||
    normalized.endsWith("taxid") ||
    normalized.endsWith("ipaddress") ||
    normalized.endsWith("customername") ||
    normalized.endsWith("clientname")
  ) {
    if (!taints.includes("secret")) {
      taints.push("pii");
    }
  }
  return taints;
}

export function normalizeEndpointName(
  method: ImportedHttpMethod,
  route: string,
  rawOperationId?: string,
): string {
  if (rawOperationId !== undefined && rawOperationId.trim().length > 0) {
    return toCamelIdentifier(rawOperationId, "Endpoint");
  }
  const cleanRoute = route.split("?")[0] ?? route;
  const segments = cleanRoute
    .split("/")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const parts: string[] = [method.toLowerCase()];
  for (const seg of segments) {
    if (seg.startsWith("{") && seg.endsWith("}")) {
      parts.push("by", seg.slice(1, -1));
    } else if (seg.startsWith("[") && seg.endsWith("]")) {
      const inner = seg.replace(/^\[\.\.\./, "").replace(/^\[|\]$/g, "");
      parts.push("by", inner);
    } else if (seg.startsWith(":")) {
      parts.push("by", seg.slice(1));
    } else if (seg.startsWith("<") && seg.endsWith(">")) {
      const inner = seg.slice(1, -1).split(":").pop() ?? "param";
      parts.push("by", inner);
    } else {
      parts.push(seg.replaceAll(".", "_"));
    }
  }
  return toCamelIdentifier(parts.join("_"), "Endpoint");
}

export function emptyAuditIR(): AuditIR {
  return {
    models: [],
    rlsHints: [],
    endpoints: [],
    warnings: [],
  };
}

export function normalizeTableKey(name: string): string {
  return splitWords(name)
    .map((w, idx, arr) =>
      idx === arr.length - 1 ? singularizeWord(w).toLowerCase() : w.toLowerCase(),
    )
    .join("");
}

function mergeField(existing: ImportedField, incoming: ImportedField): ImportedField {
  const taintSet = new Set<ImportedTaint>([...existing.taints, ...incoming.taints]);
  const merged: ImportedField = {
    ...existing,
    taints: [...taintSet],
  };
  if (existing.type === "String" && incoming.type !== "String") {
    merged.type = incoming.type;
  }
  if (incoming.type === "State" && incoming.stateVariants && incoming.stateVariants.length >= 2) {
    merged.type = "State";
    merged.stateVariants = [...incoming.stateVariants];
  }
  if (merged.refModel === undefined && incoming.refModel !== undefined) {
    merged.refModel = incoming.refModel;
  }
  if (merged.invariant === undefined && incoming.invariant !== undefined) {
    merged.invariant = incoming.invariant;
  }
  if (incoming.unique === true) merged.unique = true;
  if (incoming.indexed === true) merged.indexed = true;
  if (incoming.nullable === true) merged.nullable = true;
  return merged;
}

function cloneExternHint(ext: ImportedExternHint): ImportedExternHint {
  return {
    ...ext,
    params: ext.params.map((p) => ({ ...p })),
  };
}

export function mergeAuditIRs(irs: AuditIR[]): AuditIR {
  const modelMap = new Map<string, ImportedModel>();
  const rlsSeen = new Set<string>();
  const rlsHints: ImportedRlsHint[] = [];
  const allPendingRefs: PendingTableRef[] = [];
  const endpointByRouteKey = new Map<string, ImportedEndpoint>();
  const endpoints: ImportedEndpoint[] = [];
  const usedEndpointNames = new Set<string>();
  const warnings: string[] = [];
  const warningSeen = new Set<string>();
  const sqlFunctions: ImportedSqlFunction[] = [];
  const sqlPrivilegeOps: ImportedSqlPrivilegeOp[] = [];
  let nextGlobalSeq = 0;

  for (const ir of irs) {
    if (ir.droppedRlsPolicies !== undefined && ir.droppedRlsPolicies.length > 0) {
      for (const dropped of ir.droppedRlsPolicies) {
        const dropTableKey = normalizeTableKey(dropped.tableName);
        const dropPolicyLower = dropped.policyName.trim().toLowerCase();
        const dropHasFormat = dropped.tableName.includes("%");
        for (let i = rlsHints.length - 1; i >= 0; i -= 1) {
          const hint = rlsHints[i]!;
          const tableMatches =
            hint.tableName.toLowerCase() === dropped.tableName.toLowerCase() ||
            (!dropHasFormat &&
              !hint.tableName.includes("%") &&
              normalizeTableKey(hint.tableName) === dropTableKey);
          if (tableMatches && hint.policyName.trim().toLowerCase() === dropPolicyLower) {
            const key = `${hint.tableName.toLowerCase()}|${hint.action}|${hint.policyName}|${(hint.roles ?? []).join(",")}|${hint.rawExpr}`;
            rlsSeen.delete(key);
            rlsHints.splice(i, 1);
          }
        }
      }
    }

    if (ir.pendingRefs !== undefined && ir.pendingRefs.length > 0) {
      allPendingRefs.push(...ir.pendingRefs);
    }

    for (const model of ir.models) {
      const existing = modelMap.get(model.name);
      if (existing === undefined) {
        modelMap.set(model.name, {
          ...model,
          fields: model.fields.map((f) => ({
            ...f,
            taints: [...f.taints],
            ...(f.stateVariants !== undefined
              ? { stateVariants: [...f.stateVariants] }
              : {}),
          })),
        });
      } else {
        const fieldMap = new Map(existing.fields.map((f) => [f.name, f]));
        for (const incomingField of model.fields) {
          const prev = fieldMap.get(incomingField.name);
          if (prev === undefined) {
            fieldMap.set(incomingField.name, {
              ...incomingField,
              taints: [...incomingField.taints],
              ...(incomingField.stateVariants !== undefined
                ? { stateVariants: [...incomingField.stateVariants] }
                : {}),
            });
          } else {
            fieldMap.set(incomingField.name, mergeField(prev, incomingField));
          }
        }
        existing.fields = [...fieldMap.values()];
      }
    }

    for (const hint of ir.rlsHints) {
      const key = `${hint.tableName.toLowerCase()}|${hint.action}|${hint.policyName}|${(hint.roles ?? []).join(",")}|${hint.rawExpr}`;
      if (!rlsSeen.has(key)) {
        rlsSeen.add(key);
        rlsHints.push({
          ...hint,
          ...(hint.roles !== undefined ? { roles: [...hint.roles] } : {}),
        });
      }
    }

    for (const ep of ir.endpoints) {
      const routeKey = `${ep.method}|${ep.route}|${ep.sourceFile ?? ""}`;
      const existingEp = endpointByRouteKey.get(routeKey);
      if (existingEp !== undefined) {
        if (ep.inferredTables !== undefined && ep.inferredTables.length > 0) {
          existingEp.inferredTables = [
            ...new Set<string>([...(existingEp.inferredTables ?? []), ...ep.inferredTables]),
          ];
        }
        if (ep.inferredEffects !== undefined && ep.inferredEffects.length > 0) {
          existingEp.inferredEffects = [
            ...new Set<string>([...(existingEp.inferredEffects ?? []), ...ep.inferredEffects]),
          ];
        }
        if (ep.inferredExterns !== undefined && ep.inferredExterns.length > 0) {
          const mergedExterns = new Map<string, ImportedExternHint>();
          for (const ext of existingEp.inferredExterns ?? []) {
            if (!mergedExterns.has(ext.name)) {
              mergedExterns.set(ext.name, cloneExternHint(ext));
            }
          }
          for (const ext of ep.inferredExterns) {
            if (!mergedExterns.has(ext.name)) {
              mergedExterns.set(ext.name, cloneExternHint(ext));
            }
          }
          existingEp.inferredExterns = [...mergedExterns.values()];
        }
        if (ep.inferredActions !== undefined && ep.inferredActions.length > 0) {
          existingEp.inferredActions = [
            ...new Set<string>([...(existingEp.inferredActions ?? []), ...ep.inferredActions]),
          ];
        }
        if (ep.methodAgnostic === true) {
          existingEp.methodAgnostic = true;
        }
        continue;
      }

      let uniqueName = ep.name;
      let counter = 2;
      while (usedEndpointNames.has(uniqueName)) {
        uniqueName = `${ep.name}${counter}`;
        counter += 1;
      }
      usedEndpointNames.add(uniqueName);

      const cloned: ImportedEndpoint = {
        ...ep,
        name: uniqueName,
        ...(ep.params !== undefined ? { params: [...ep.params] } : {}),
        ...(ep.inferredEffects !== undefined ? { inferredEffects: [...ep.inferredEffects] } : {}),
        ...(ep.inferredTables !== undefined ? { inferredTables: [...ep.inferredTables] } : {}),
        ...(ep.inferredExterns !== undefined
          ? { inferredExterns: ep.inferredExterns.map(cloneExternHint) }
          : {}),
        ...(ep.inferredActions !== undefined ? { inferredActions: [...ep.inferredActions] } : {}),
        ...(ep.methodAgnostic === true ? { methodAgnostic: true } : {}),
      };
      endpointByRouteKey.set(routeKey, cloned);
      endpoints.push(cloned);
    }

    for (const w of ir.warnings) {
      if (!warningSeen.has(w)) {
        warningSeen.add(w);
        warnings.push(w);
      }
    }

    const irFns = ir.sqlFunctions ?? [];
    const irOps = ir.sqlPrivilegeOps ?? [];
    if (irFns.length > 0 || irOps.length > 0) {
      const baseSeq = nextGlobalSeq;
      let maxOffset = -1;
      let fallbackIdx = 0;
      for (const fn of irFns) {
        const localSeq = fn.seq ?? fallbackIdx++;
        if (localSeq > maxOffset) maxOffset = localSeq;
        sqlFunctions.push({ ...fn, seq: baseSeq + localSeq });
      }
      for (const op of irOps) {
        const localSeq = op.seq ?? fallbackIdx++;
        if (localSeq > maxOffset) maxOffset = localSeq;
        sqlPrivilegeOps.push({
          ...op,
          privileges: [...op.privileges],
          roles: [...op.roles],
          ...(op.columns !== undefined ? { columns: [...op.columns] } : {}),
          seq: baseSeq + localSeq,
        });
      }
      nextGlobalSeq = baseSeq + maxOffset + 1;
    }
  }

  if (allPendingRefs.length > 0) {
    const tableNameToModelName = new Map<string, string>();
    for (const model of modelMap.values()) {
      tableNameToModelName.set(model.tableName.toLowerCase(), model.name);
      tableNameToModelName.set(normalizeTableKey(model.tableName), model.name);
    }
    for (const ref of allPendingRefs) {
      const resolvedName =
        tableNameToModelName.get(ref.targetTable.toLowerCase()) ??
        tableNameToModelName.get(normalizeTableKey(ref.targetTable));
      if (resolvedName === undefined) {
        continue;
      }
      const model = modelMap.get(ref.modelName);
      const field = model?.fields.find((f) => f.name === ref.fieldName);
      if (field !== undefined && field.refModel === undefined) {
        field.refModel = resolvedName;
      }
    }
  }

  return {
    models: [...modelMap.values()],
    rlsHints,
    endpoints,
    warnings,
    ...(sqlFunctions.length > 0 ? { sqlFunctions } : {}),
    ...(sqlPrivilegeOps.length > 0 ? { sqlPrivilegeOps } : {}),
  };
}
