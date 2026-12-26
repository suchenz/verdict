import {
  normalizeTableKey,
  toPascalIdentifier,
  VERDICT_BUILTINS,
  VERDICT_KEYWORDS,
  type AuditIR,
  type ImportedExternHint,
  type ImportedField,
  type ImportedModel,
  type ImportedRlsHint,
} from "./ir.js";

export interface EmitOptions {
  policiesFileName?: string;
  modelsFileName?: string;
}

export interface EmittedVerdictFiles {
  modelsVrd: string;
  policiesVrd: string;
  appVrd: string;
  warnings: string[];
}

function sanitizeCommentLine(raw: string): string {
  return raw
    .replace(/[\r\n\u2028\u2029]+/g, " ")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .trim();
}

const NON_LIFECYCLE_ENUM_FIELD_RE =
  /^(?:role|type|kind|plan|tier|channel|provider|currency|locale|lang|language|country|region|category|gender|method|platform|source|format|unit|priority|severity|level|mode|scope|frequency|placement|timeframe|sentiment|slug|bucket|snapshot|direction|action|result|cancelledBy|canceledBy)$|(?:Role|Type|Kind|Plan|Tier|Channel|Provider|Currency|Locale|Lang|Language|Country|Region|Category|Gender|Method|Platform|Source|Format|Unit|Priority|Severity|Level|Mode|Scope|Frequency|Placement|Timeframe|Sentiment|Slug|Bucket|Snapshot|Direction|Action|Result|CancelledBy|CanceledBy)$/;

const ADMIN_ONLY_MODEL_RE =
  /(?:^|(?:Org|Tenant|Client|User|Mcp|Stripe|Oauth|Access|Security|System|App|Billing|Payment|Webhook))(?:ApiKey|Integration|Subscription|BillingAccount|PaymentConfig|AuditLog|SecurityLog|WebhookSecret|WebhookLog|TenantDomain|AccessToken|RefreshToken|OauthCode|ShareToken)$/;

const FAILURE_STATE_VARIANT_RE =
  /^(?:Error|Failed|Failure|Cancelled|Canceled|Rejected|Expired|Revoked|Aborted|Timeout|TimedOut|NoShow|Banned|Blocked)$/i;

const MEMBERSHIP_MODEL_RE = /(?:^|Org|Tenant|Team)Member(?:ship)?$/;

function isLifecycleStateField(field: ImportedField): boolean {
  return (
    field.type === "State" &&
    field.stateVariants !== undefined &&
    field.stateVariants.length >= 2 &&
    !NON_LIFECYCLE_ENUM_FIELD_RE.test(field.name)
  );
}

function formatFieldLine(
  field: ImportedField,
  knownModels: Set<string>,
  warnings: string[],
): string {
  const annotations: string[] = [];
  if (field.taints.includes("secret")) annotations.push("@secret");
  if (field.taints.includes("pii")) annotations.push("@pii");
  if (field.taints.includes("untrusted")) annotations.push("@untrusted");
  if (field.unique === true && field.name !== "id") annotations.push("@unique");
  if (field.indexed === true && field.unique !== true) annotations.push("@index");
  if (field.refModel !== undefined && knownModels.has(field.refModel)) {
    annotations.push(`@ref(${field.refModel})`);
  } else if (field.refModel !== undefined) {
    warnings.push(
      `Skipped @ref(${field.refModel}) on field '${field.name}' because target model '${field.refModel}' was not found.`,
    );
  }

  const typeExpr = isLifecycleStateField(field)
    ? `State<${field.stateVariants!.join(" | ")}>`
    : field.type === "State"
      ? "String"
      : field.type;

  const prefix = annotations.length > 0 ? `${annotations.join(" ")} ` : "";
  const inv =
    field.type === "Int" && field.invariant !== undefined
      ? ` invariant { ${field.invariant} }`
      : "";

  return `  ${prefix}${field.name}: ${typeExpr}${inv}`;
}

function findMembershipModel(models: ImportedModel[]): ImportedModel | undefined {
  return models.find((m) => {
    const names = new Set(m.fields.map((f) => f.name));
    return (
      (m.name === "Membership" || m.name === "OrgMember" || m.name === "Member") &&
      names.has("userId") &&
      names.has("orgId")
    );
  });
}

function findHintsForModel(
  model: ImportedModel,
  hints: ImportedRlsHint[],
): ImportedRlsHint[] {
  const modelKey = normalizeTableKey(model.tableName);
  return hints.filter(
    (h) =>
      h.tableName.toLowerCase() === model.tableName.toLowerCase() ||
      normalizeTableKey(h.tableName) === modelKey,
  );
}

function isRestrictedRlsAction(
  hints: ImportedRlsHint[],
  action: "read" | "create" | "write" | "delete",
): boolean {
  if (hints.length === 0) return false;
  const actionHints = hints.filter((h) => h.action === action);
  if (actionHints.length === 0) {
    // Table has explicit RLS policies, but none allow this mutation: Postgres default-denies it.
    return action !== "read";
  }
  return actionHints.every((h) => {
    const isServiceRole =
      h.roles !== undefined &&
      h.roles.length > 0 &&
      h.roles.every((r) => r.toLowerCase() === "service_role");
    if (isServiceRole) return true;
    const isAdminExpr =
      /\b(?:service_role|is_admin|has_role\s*\([^;]*?['"]admin['"]|role\s*=\s*['"]admin['"]|jwt\s*\(\s*\)\s*->>\s*['"]role['"]\s*=\s*['"]admin['"])/i.test(
        h.rawExpr,
      );
    const hasOwnerExpr =
      /\bauth\.uid\s*\(\s*\)\s*=\s*(?:user_id|owner_id)\b/i.test(h.rawExpr);
    return isAdminExpr && !hasOwnerExpr;
  });
}

function buildPolicyBlock(
  model: ImportedModel,
  membershipModel: ImportedModel | undefined,
  hints: ImportedRlsHint[],
): string {
  const fieldNames = new Set(model.fields.map((f) => f.name));
  const lines: string[] = [];

  if (hints.length > 0) {
    const warnedPolicies = new Set<string>();
    for (const h of hints) {
      const roleText =
        h.roles !== undefined && h.roles.length > 0
          ? h.roles.map(sanitizeCommentLine).join(", ")
          : "PUBLIC";
      const safePolicy = sanitizeCommentLine(h.policyName);
      lines.push(
        `// RLS hint (${sanitizeCommentLine(h.action)}, "${safePolicy}") [TO ${roleText}]: ${sanitizeCommentLine(h.rawExpr)}`,
      );
      const isServiceRoleOnly =
        h.roles !== undefined &&
        h.roles.length > 0 &&
        h.roles.every((r) => r.toLowerCase() === "service_role");
      if (
        /\bUSING\s*\(\s*true\s*\)/i.test(h.rawExpr) &&
        !isServiceRoleOnly &&
        !warnedPolicies.has(safePolicy.toLowerCase())
      ) {
        warnedPolicies.add(safePolicy.toLowerCase());
        lines.push(
          `// WARNING(verdict-audit): RLS policy "${safePolicy}" uses USING (true) without TO service_role; review access scope.`,
        );
      }
    }
  }

  let policyParams = "(actor, row)";
  let policyBody = 'actor.isActive && actor.role == "admin"';
  let reviewNote: string | undefined;

  if (ADMIN_ONLY_MODEL_RE.test(model.name)) {
    reviewNote = `// TODO(verdict-audit): Sensitive model ${model.name} defaults fail-closed to admin only; review role requirements before locking.`;
  } else if (fieldNames.has("tenantId")) {
    policyBody = 'actor.isActive && (actor.role == "admin" || row.tenantId == actor.tenantId)';
  } else if (
    fieldNames.has("orgId") &&
    membershipModel !== undefined &&
    model.name !== membershipModel.name
  ) {
    policyParams = `(actor, row, membership: ${membershipModel.name})`;
    policyBody = 'actor.isActive && (actor.role == "admin" || isOrgMember(actor, membership, row.orgId))';
  } else if (fieldNames.has("ownerId")) {
    policyBody = 'actor.isActive && (actor.role == "admin" || row.ownerId == actor.id)';
  } else if (fieldNames.has("userId")) {
    policyBody = 'actor.isActive && (actor.role == "admin" || row.userId == actor.id)';
  } else {
    reviewNote = `// TODO(verdict-audit): No tenant/org/owner column inferred on ${model.name}; defaulting fail-closed to admin only.`;
  }

  if (reviewNote !== undefined) {
    lines.push(reviewNote);
  }

  const isMembershipModel =
    MEMBERSHIP_MODEL_RE.test(model.name) && fieldNames.has("role");

  for (const action of ["read", "create", "write", "delete"] as const) {
    const isRelational = action === "read" || action === "write" || action === "delete";
    const isRlsRestrictedMutation =
      action !== "read" && isRestrictedRlsAction(hints, action);
    const isAdminOnlyMutation =
      (isMembershipModel && action !== "read") || isRlsRestrictedMutation;
    const params =
      isAdminOnlyMutation || (policyParams.includes("membership") && !isRelational)
        ? "(actor, row)"
        : policyParams;
    const body =
      isAdminOnlyMutation || (policyParams.includes("membership") && !isRelational)
        ? 'actor.isActive && actor.role == "admin"'
        : policyBody;
    if (isRlsRestrictedMutation) {
      lines.push(
        `// TODO(verdict-audit): RLS restricts ${model.name}.${action} to service_role/admin; kept fail-closed.`,
      );
    }
    lines.push(`policy ${model.name}.${action}${params} {`);
    lines.push(`  ${body}`);
    lines.push("}");
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}

export function emitVerdictSpec(
  ir: AuditIR,
  options?: EmitOptions,
): EmittedVerdictFiles {
  const modelsFile = options?.modelsFileName ?? "./models.vrd";
  const policiesFile = options?.policiesFileName ?? "./policies.vrd";
  const warnings = [...ir.warnings];
  const knownModels = new Set<string>(ir.models.map((m) => m.name));

  const modelsSections: string[] = [
    "// Generated by @verdict-lang/audit from existing application schema.",
    "// Review @pii, @secret, @ref, State<...>, and invariant rules before locking.",
    "",
  ];
  const stateSections: string[] = [];

  for (const model of ir.models) {
    const hasId = model.fields.some((f) => f.name === "id");
    const fields: ImportedField[] = hasId
      ? model.fields
      : [
          {
            name: "id",
            originalName: "id",
            type: "Id",
            taints: [],
            unique: true,
          },
          ...model.fields,
        ];
    if (!hasId) {
      warnings.push(
        `Model '${model.name}' had no 'id' column; added synthetic 'id: Id' for Verdict compatibility.`,
      );
    }

    modelsSections.push(`model ${model.name} {`);
    for (const field of fields) {
      modelsSections.push(formatFieldLine(field, knownModels, warnings));
      if (isLifecycleStateField(field)) {
        const sanitized = field.stateVariants!.map((v) =>
          toPascalIdentifier(v, { suffix: "State" }),
        );
        stateSections.push(
          "// TODO(verdict-audit): Review and refine allowed state transitions before locking.",
        );
        stateSections.push(`state ${model.name}.${field.name} {`);
        const normalStates = sanitized.filter((v) => !FAILURE_STATE_VARIANT_RE.test(v));
        const failureStates = sanitized.filter((v) => FAILURE_STATE_VARIANT_RE.test(v));
        if (normalStates.length >= 2 && failureStates.length >= 1) {
          for (let i = 0; i < normalStates.length - 1; i += 1) {
            stateSections.push(
              `  ${normalStates[i]!} -> ${[normalStates[i + 1]!, ...failureStates].join(" | ")}`,
            );
          }
        } else if (normalStates.length === 1 && failureStates.length >= 1) {
          stateSections.push(`  ${normalStates[0]!} -> ${failureStates.join(" | ")}`);
        } else {
          for (let i = 0; i < sanitized.length - 1; i += 1) {
            stateSections.push(`  ${sanitized[i]!} -> ${sanitized[i + 1]!}`);
          }
        }
        stateSections.push("}");
        stateSections.push("");
      }
    }
    modelsSections.push("}");
    modelsSections.push("");
  }

  if (ir.models.length === 0) {
    modelsSections.push("// No schema models detected. Add your models here.");
    modelsSections.push("");
  }

  const modelsVrd = [...modelsSections, ...stateSections].join("\n").trimEnd() + "\n";

  const membershipModel = findMembershipModel(ir.models);
  const policySections: string[] = [
    `import ${JSON.stringify(modelsFile)}`,
    "",
    "// Fail-closed access policies generated by @verdict-lang/audit.",
    "// Lock this file with: verdict lock .verdict/policies.vrd",
    "",
  ];

  if (membershipModel !== undefined) {
    const hasActive = membershipModel.fields.some((f) => f.name === "active" && f.type === "Bool");
    const activeClause = hasActive ? " && membership.active" : "";
    policySections.push("pred isOrgMember(actor, membership, orgId) {");
    policySections.push(`  membership.userId == actor.id && membership.orgId == orgId${activeClause}`);
    policySections.push("}");
    policySections.push("");
  }

  for (const model of ir.models) {
    const hints = findHintsForModel(model, ir.rlsHints);
    policySections.push(buildPolicyBlock(model, membershipModel, hints));
    policySections.push("");
  }

  const policiesVrd = policySections.join("\n").trimEnd() + "\n";

  const appSections: string[] = [
    `import ${JSON.stringify(modelsFile)}`,
    `import ${JSON.stringify(policiesFile)}`,
    "",
    "// Shadow specification for existing application endpoints.",
    "// Translate each real route handler's exact logic into an endpoint block below,",
    "// run 'verdict audit check', then 'verdict audit sync --mark-verified'.",
    "",
  ];

  const SAFE_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
  const PROTO_KEYS = new Set<string>(["__proto__", "constructor", "prototype"]);
  const endpointNames = new Set<string>(ir.endpoints.map((ep) => ep.name));
  const externMap = new Map<string, ImportedExternHint>();
  const skippedExternNames = new Set<string>();
  const skipExtern = (name: string, reason: string): void => {
    skippedExternNames.add(name);
    const msg = `Skipped inferred extern '${sanitizeCommentLine(name)}' because ${reason}.`;
    warnings.push(msg);
    appSections.push(`// WARNING(verdict-audit): ${msg}`);
  };
  for (const ep of ir.endpoints) {
    if (ep.inferredExterns === undefined) continue;
    for (const ext of ep.inferredExterns) {
      if (externMap.has(ext.name) || skippedExternNames.has(ext.name)) continue;
      if (!SAFE_IDENT_RE.test(ext.name)) {
        skipExtern(ext.name, "its name is not a valid Verdict identifier");
        continue;
      }
      if (PROTO_KEYS.has(ext.name)) {
        skipExtern(ext.name, "its name is a reserved prototype key");
        continue;
      }
      if (VERDICT_KEYWORDS.has(ext.name)) {
        skipExtern(ext.name, "its name collides with a Verdict keyword");
        continue;
      }
      if (VERDICT_BUILTINS.has(ext.name)) {
        skipExtern(ext.name, "its name collides with a Verdict builtin");
        continue;
      }
      if (knownModels.has(ext.name)) {
        skipExtern(ext.name, `it collides with declared model '${sanitizeCommentLine(ext.name)}'`);
        continue;
      }
      if (endpointNames.has(ext.name)) {
        skipExtern(ext.name, `it collides with endpoint '${sanitizeCommentLine(ext.name)}'`);
        continue;
      }
      const seenParams = new Set<string>();
      let paramError: string | undefined;
      for (const p of ext.params) {
        if (!SAFE_IDENT_RE.test(p.name)) {
          paramError = `parameter '${sanitizeCommentLine(p.name)}' is not a valid Verdict identifier`;
          break;
        }
        if (PROTO_KEYS.has(p.name)) {
          paramError = `parameter '${sanitizeCommentLine(p.name)}' is a reserved prototype key`;
          break;
        }
        if (VERDICT_KEYWORDS.has(p.name)) {
          paramError = `parameter '${sanitizeCommentLine(p.name)}' collides with a Verdict keyword`;
          break;
        }
        if (seenParams.has(p.name)) {
          paramError = `parameter '${sanitizeCommentLine(p.name)}' is duplicated`;
          break;
        }
        seenParams.add(p.name);
      }
      if (paramError !== undefined) {
        skipExtern(ext.name, paramError);
        continue;
      }
      if (ext.piiSink === true && !ext.params.some((p) => p.allowPii === true)) {
        skipExtern(ext.name, "it is marked @pii_sink without any @allow_pii parameter");
        continue;
      }
      externMap.set(ext.name, ext);
    }
  }
  const uniqueExterns = [...externMap.values()].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  if (uniqueExterns.length > 0) {
    appSections.push(
      "// Heuristic external SDK call suggestions (commented out by default; review, remove any non-SDK matches, and uncomment alongside endpoints):",
    );
    for (const ext of uniqueExterns) {
      if (ext.readonly === true) appSections.push("// @readonly");
      if (ext.piiSink === true) appSections.push("// @pii_sink");
      const paramsSig = ext.params
        .map((p) => {
          const anns: string[] = [];
          if (p.allowPii === true) anns.push("@allow_pii");
          if (p.allowUntrusted === true) anns.push("@allow_untrusted");
          const prefix = anns.length > 0 ? `${anns.join(" ")} ` : "";
          return `${prefix}${sanitizeCommentLine(p.name)}: ${sanitizeCommentLine(p.type)}`;
        })
        .join(", ");
      const retSuffix =
        ext.returnType !== undefined ? ` -> ${sanitizeCommentLine(ext.returnType)}` : "";
      appSections.push(
        `// extern fn ${sanitizeCommentLine(ext.name)}(${paramsSig})${retSuffix}`,
      );
      if (ext.requires !== undefined) {
        appSections.push(`//   requires { ${sanitizeCommentLine(ext.requires)} }`);
      }
    }
    appSections.push("");
  }

  if (ir.endpoints.length > 0) {
    appSections.push("// Discovered endpoints (translate real handler logic and uncomment):");
    for (const ep of ir.endpoints) {
      const loc =
        ep.sourceFile !== undefined
          ? `${ep.sourceFile}${ep.sourceLine !== undefined ? `:${ep.sourceLine}` : ""}`
          : "unmapped";
      const extraParams = (ep.params ?? [])
        .map((p) => `${p.name}: ${p.type}`)
        .join(", ");
      const paramSig = extraParams.length > 0 ? `actor: AuthUser, ${extraParams}` : "actor: AuthUser";
      appSections.push(
        `// [${sanitizeCommentLine(ep.method)} ${sanitizeCommentLine(ep.route)}] (${sanitizeCommentLine(loc)})`,
      );
      if (ep.inferredTables !== undefined && ep.inferredTables.length > 0) {
        appSections.push(
          `// Tables referenced: ${ep.inferredTables.map(sanitizeCommentLine).join(", ")}`,
        );
      }
      if (ep.inferredActions !== undefined && ep.inferredActions.length > 0) {
        appSections.push(
          `// Multiplexed actions detected: ${ep.inferredActions.map(sanitizeCommentLine).join(", ")} (verify auth and rate limits per action)`,
        );
      }
      const filteredEffects = (ep.inferredEffects ?? []).filter((eff) => {
        if (!eff.startsWith("extern.")) return true;
        const extName = eff.slice("extern.".length);
        return !skippedExternNames.has(extName) && externMap.has(extName);
      });
      const effectsBody =
        filteredEffects.length > 0
          ? ` ${filteredEffects.map(sanitizeCommentLine).join(", ")} `
          : " ";
      appSections.push("// @rate_limit(max: 60, per: \"1m\")");
      appSections.push(
        `// endpoint ${sanitizeCommentLine(ep.method)} ${sanitizeCommentLine(ep.name)}(${sanitizeCommentLine(paramSig)}) -> { ok: Bool }`,
      );
      appSections.push(`//   effects {${effectsBody}}`);
      appSections.push("//   requires { actor.isActive }");
      appSections.push("// {");
      appSections.push("//   return { ok: true }");
      appSections.push("// }");
      appSections.push("");
    }
  } else {
    appSections.push("// No endpoints discovered yet. Add endpoint blocks matching your routes.");
  }

  const appVrd = appSections.join("\n").trimEnd() + "\n";

  return {
    modelsVrd,
    policiesVrd,
    appVrd,
    warnings,
  };
}
