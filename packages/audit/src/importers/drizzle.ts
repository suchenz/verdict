import {
  classifyFieldTaints,
  emptyAuditIR,
  toCamelIdentifier,
  toPascalIdentifier,
  type AuditIR,
  type ImportedField,
  type ImportedFieldType,
  type ImportedModel,
  type PendingTableRef,
} from "../ir.js";

function findMatchingBrace(input: string, openIndex: number): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  for (let i = openIndex; i < input.length; i += 1) {
    const ch = input[i]!;
    if (inSingle) {
      if (ch === "\\" && i + 1 < input.length) {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < input.length) {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\" && i + 1 < input.length) {
        i += 1;
        continue;
      }
      if (ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    else if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevelFields(body: string): string[] {
  const parts: string[] = [];
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;

  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]!;
    if (inSingle) {
      if (ch === "\\" && i + 1 < body.length) {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < body.length) {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "(") parenDepth += 1;
    else if (ch === ")") parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === "[") bracketDepth += 1;
    else if (ch === "]") bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === "," && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      const slice = body.slice(start, i).trim();
      if (slice.length > 0) parts.push(slice);
      start = i + 1;
    }
  }
  const tail = body.slice(start).trim();
  if (tail.length > 0) parts.push(tail);
  return parts;
}

function mapDrizzleType(expr: string, isPrimaryKey: boolean): ImportedFieldType {
  if (/\buuid\s*\(/.test(expr) || isPrimaryKey) return "Id";
  if (
    /\b(?:integer|int|bigint|smallint|serial|bigserial|numeric|decimal|real|doublePrecision)\s*\(/.test(
      expr,
    )
  ) {
    return "Int";
  }
  if (/\bboolean\s*\(/.test(expr)) return "Bool";
  return "String";
}

export function importDrizzleSchema(source: string, sourcePath?: string): AuditIR {
  const ir = emptyAuditIR();
  const varToTable = new Map<string, string>();
  const pendingRefs: Array<{ modelName: string; fieldName: string; refVar: string }> = [];

  const tableRe =
    /(?:export\s+)?const\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:pgTable|sqliteTable|mysqlTable)\s*\(\s*["'`]([a-zA-Z_][a-zA-Z0-9_]*)["'`]\s*,\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = tableRe.exec(source)) !== null) {
    const varName = match[1]!;
    const tableName = match[2]!;
    const openBrace = match.index + match[0].length - 1;
    const closeBrace = findMatchingBrace(source, openBrace);
    if (closeBrace === -1) {
      ir.warnings.push(`Unclosed Drizzle table definition for '${tableName}'.`);
      continue;
    }
    tableRe.lastIndex = closeBrace + 1;

    const modelName = toPascalIdentifier(tableName, { singularize: true });
    varToTable.set(varName, tableName);

    const body = source.slice(openBrace + 1, closeBrace);
    const fields: ImportedField[] = [];
    for (const rawEntry of splitTopLevelFields(body)) {
      const cleaned = rawEntry.replace(/^\s*\/\/[^\n]*\n/gm, "").trim();
      const colonIdx = cleaned.indexOf(":");
      if (colonIdx <= 0) continue;
      const key = cleaned.slice(0, colonIdx).trim().replace(/^["'`]|["'`]$/g, "");
      if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(key)) continue;
      const expr = cleaned.slice(colonIdx + 1).trim();

      const colNameMatch = /\(\s*["'`]([a-zA-Z_][a-zA-Z0-9_]*)["'`]/.exec(expr);
      const originalName = colNameMatch?.[1] ?? key;
      const fieldName = toCamelIdentifier(key);
      const isPrimaryKey = /\.primaryKey\s*\(/.test(expr);
      const isUnique = isPrimaryKey || /\.unique\s*\(/.test(expr);
      const isNotNull = isPrimaryKey || /\.notNull\s*\(/.test(expr);
      const refMatch = /\.references\s*\(\s*\(\s*\)\s*=>\s*([a-zA-Z_][a-zA-Z0-9_]*)\./.exec(expr);

      const field: ImportedField = {
        name: fieldName,
        originalName,
        type: refMatch !== null ? "Id" : mapDrizzleType(expr, isPrimaryKey),
        taints: classifyFieldTaints(originalName),
        ...(isUnique ? { unique: true } : {}),
        ...(!isNotNull ? { nullable: true } : {}),
      };
      if (refMatch !== null) {
        pendingRefs.push({ modelName, fieldName, refVar: refMatch[1]! });
      }
      fields.push(field);
    }

    const model: ImportedModel = {
      name: modelName,
      tableName,
      fields,
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
    };
    ir.models.push(model);
  }

  if (pendingRefs.length > 0) {
    const modelByName = new Map(ir.models.map((m) => [m.name, m]));
    const unresolved: PendingTableRef[] = [];
    for (const ref of pendingRefs) {
      const targetTable = varToTable.get(ref.refVar);
      if (targetTable !== undefined) {
        const targetModelName = toPascalIdentifier(targetTable, { singularize: true });
        const field = modelByName.get(ref.modelName)?.fields.find((f) => f.name === ref.fieldName);
        if (field !== undefined) {
          field.refModel = targetModelName;
        }
      } else {
        unresolved.push({
          modelName: ref.modelName,
          fieldName: ref.fieldName,
          targetTable: ref.refVar,
        });
      }
    }
    if (unresolved.length > 0) {
      ir.pendingRefs = unresolved;
    }
  }

  return ir;
}
