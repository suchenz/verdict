import {
  classifyFieldTaints,
  emptyAuditIR,
  isExternalStringIdColumn,
  normalizeTableKey,
  toCamelIdentifier,
  toPascalIdentifier,
  type AuditIR,
  type ImportedField,
  type ImportedFieldType,
  type ImportedModel,
  type PendingTableRef,
} from "../ir.js";

function stripTsComments(source: string): string {
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;

  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (inSingle) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (inTemplate) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "`") inTemplate = false;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < source.length && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    out += ch;
    i += 1;
  }

  return out;
}

function findMatchingDelim(
  input: string,
  openIndex: number,
  openChar: string,
  closeChar: string,
): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;

  for (let i = openIndex; i < input.length; i += 1) {
    const ch = input[i]!;
    const next = input[i + 1];

    if (inSingle) {
      if (ch === "\\" && next !== undefined) {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && next !== undefined) {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\" && next !== undefined) {
        i += 1;
        continue;
      }
      if (ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      continue;
    }
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findTopLevelPropertyBlock(
  body: string,
  propName: string,
  openChar: "{" | "[",
): string | undefined {
  const closeChar = openChar === "{" ? "}" : "]";
  const propRe = new RegExp(`(?:["']?${propName}["']?)\\s*:\\s*\\${openChar}`, "y");
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let i = 0;

  while (i < body.length) {
    const ch = body[i]!;
    const next = body[i + 1];

    if (inSingle) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === "`") inTemplate = false;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      i += 1;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      i += 1;
      continue;
    }

    if (depth === 0) {
      propRe.lastIndex = i;
      const m = propRe.exec(body);
      if (m !== null) {
        const prev = i > 0 ? body[i - 1]! : "\n";
        if (/[\s{;,\[)]/.test(prev)) {
          const openIdx = i + m[0].length - 1;
          const closeIdx = findMatchingDelim(body, openIdx, openChar, closeChar);
          if (closeIdx !== -1) {
            return body.slice(openIdx + 1, closeIdx);
          }
          return undefined;
        }
      }
    }

    if (ch === "{" || ch === "[" || ch === "(") depth += 1;
    else if (ch === "}" || ch === "]" || ch === ")") depth = Math.max(0, depth - 1);
    i += 1;
  }

  return undefined;
}

function iterateTopLevelBlocks(
  body: string,
): Array<{ name: string; content: string }> {
  const entries: Array<{ name: string; content: string }> = [];
  let i = 0;
  const len = body.length;

  while (i < len) {
    while (i < len && /[\s;,]/.test(body[i]!)) i += 1;
    if (i >= len) break;

    let name = "";
    const ch = body[i]!;
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      const start = i;
      while (i < len && body[i] !== quote) i += 1;
      name = body.slice(start, i);
      i += 1;
    } else if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(body[i]!)) i += 1;
      name = body.slice(start, i);
    } else if (ch === "[") {
      // Index signature like `[_ in never]: never`
      const endBracket = findMatchingDelim(body, i, "[", "]");
      if (endBracket === -1) break;
      i = endBracket + 1;
      while (i < len && body[i] !== "\n" && body[i] !== ";") i += 1;
      continue;
    } else {
      i += 1;
      continue;
    }

    while (i < len && /\s/.test(body[i]!)) i += 1;
    if (body[i] === "?") i += 1;
    while (i < len && /\s/.test(body[i]!)) i += 1;
    if (body[i] !== ":") {
      while (i < len && body[i] !== "\n" && body[i] !== ";") i += 1;
      continue;
    }
    i += 1;
    while (i < len && /\s/.test(body[i]!)) i += 1;

    if (body[i] === "{") {
      const closeIdx = findMatchingDelim(body, i, "{", "}");
      if (closeIdx === -1) break;
      entries.push({ name, content: body.slice(i + 1, closeIdx) });
      i = closeIdx + 1;
    } else {
      const start = i;
      let depth = 0;
      let inSingle = false;
      let inDouble = false;
      while (i < len) {
        const c = body[i]!;
        if (inSingle) {
          if (c === "\\") {
            i += 2;
            continue;
          }
          if (c === "'") inSingle = false;
          i += 1;
          continue;
        }
        if (inDouble) {
          if (c === "\\") {
            i += 2;
            continue;
          }
          if (c === '"') inDouble = false;
          i += 1;
          continue;
        }
        if (c === "'") inSingle = true;
        else if (c === '"') inDouble = true;
        else if (c === "{" || c === "[" || c === "(") depth += 1;
        else if (c === "}" || c === "]" || c === ")") depth = Math.max(0, depth - 1);
        else if (depth === 0 && (c === ";" || c === ",")) break;
        else if (depth === 0 && c === "\n") {
          let look = i + 1;
          while (look < len && (body[look] === " " || body[look] === "\t" || body[look] === "\r")) {
            look += 1;
          }
          if (body[look] !== "|" && body[look] !== "&") {
            const rest = body.slice(start, i).trim();
            if (rest.length > 0 && !rest.endsWith("|") && !rest.endsWith("&")) {
              break;
            }
          }
        }
        i += 1;
      }
      entries.push({ name, content: body.slice(start, i).trim() });
      i += 1;
    }
  }

  return entries;
}

function parseStringLiteralUnion(typeExpr: string): string[] | undefined {
  const parts = typeExpr
    .split("|")
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && p !== "null" && p !== "undefined");
  if (parts.length < 2) return undefined;
  const variants: string[] = [];
  const seen = new Set<string>();
  for (const part of parts) {
    const m = /^["']([^"']+)["']$/.exec(part);
    if (m === null) return undefined;
    const ident = toPascalIdentifier(m[1]!, { suffix: "State" });
    if (!seen.has(ident)) {
      seen.add(ident);
      variants.push(ident);
    }
  }
  return variants.length >= 2 ? variants : undefined;
}

function parseSupabaseEnums(enumsBlock: string | undefined): Map<string, string[]> {
  const map = new Map<string, string[]>();
  if (enumsBlock === undefined) return map;
  for (const entry of iterateTopLevelBlocks(enumsBlock)) {
    const variants = parseStringLiteralUnion(entry.content);
    if (variants !== undefined) {
      map.set(entry.name.toLowerCase(), variants);
    }
  }
  return map;
}

function mapSupabaseFieldType(
  rawType: string,
  colName: string,
  enums: Map<string, string[]>,
): { type: ImportedFieldType; nullable: boolean; stateVariants?: string[] } {
  const nullable = /\bnull\b/.test(rawType);
  const nonNullParts = rawType
    .split("|")
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && p !== "null" && p !== "undefined");
  const core = nonNullParts.join(" | ").trim();

  const enumRefMatch =
    /Database\s*\[\s*["'][^"']+["']\s*\]\s*\[\s*["']Enums["']\s*\]\s*\[\s*["']([^"']+)["']\s*\]/.exec(
      core,
    );
  if (enumRefMatch !== null) {
    const variants = enums.get(enumRefMatch[1]!.toLowerCase());
    if (variants !== undefined && variants.length >= 2) {
      return { type: "State", nullable, stateVariants: [...variants] };
    }
    return { type: "String", nullable };
  }

  const inlineVariants = parseStringLiteralUnion(core);
  if (inlineVariants !== undefined) {
    return { type: "State", nullable, stateVariants: inlineVariants };
  }

  if (core === "boolean") return { type: "Bool", nullable };
  if (core === "number") return { type: "Int", nullable };
  if (core === "string") {
    const lowerCol = colName.toLowerCase();
    if (lowerCol === "id" || (lowerCol.endsWith("_id") && !isExternalStringIdColumn(colName))) {
      return { type: "Id", nullable };
    }
    return { type: "String", nullable };
  }

  return { type: "String", nullable };
}

function parseRelationships(
  relBlock: string | undefined,
  modelName: string,
  colToField: Map<string, string>,
  fieldByName: Map<string, ImportedField>,
  pendingRefs: PendingTableRef[],
): void {
  if (relBlock === undefined) return;
  let i = 0;
  while (i < relBlock.length) {
    const open = relBlock.indexOf("{", i);
    if (open === -1) break;
    const close = findMatchingDelim(relBlock, open, "{", "}");
    if (close === -1) break;
    const obj = relBlock.slice(open + 1, close);
    i = close + 1;

    const colsMatch = /\bcolumns\s*:\s*\[\s*["']([^"']+)["']\s*\]/.exec(obj);
    const refMatch = /\breferencedRelation\s*:\s*["']([^"']+)["']/.exec(obj);
    if (colsMatch === null || refMatch === null) continue;

    const colName = colsMatch[1]!;
    const targetTable = refMatch[1]!;
    const fieldName = colToField.get(colName.toLowerCase());
    const field = fieldName !== undefined ? fieldByName.get(fieldName) : undefined;
    if (field !== undefined) {
      field.type = "Id";
      pendingRefs.push({ modelName, fieldName: field.name, targetTable });
    }
  }
}

export function importSupabaseTypes(source: string, sourceName?: string): AuditIR {
  const ir = emptyAuditIR();
  const clean = stripTsComments(source);

  const dbMatch = /\bexport\s+(?:type|interface)\s+Database\s*(?:=\s*)?\{/.exec(clean);
  if (dbMatch === null) return ir;
  const openIdx = dbMatch.index + dbMatch[0].length - 1;
  const closeIdx = findMatchingDelim(clean, openIdx, "{", "}");
  if (closeIdx === -1) return ir;
  const dbBody = clean.slice(openIdx + 1, closeIdx);

  const schemaBlocks: Array<{ name: string; content: string }> = [];
  const publicBlock = findTopLevelPropertyBlock(dbBody, "public", "{");
  if (publicBlock !== undefined) {
    schemaBlocks.push({ name: "public", content: publicBlock });
  } else {
    for (const entry of iterateTopLevelBlocks(dbBody)) {
      if (entry.name.startsWith("__")) continue;
      schemaBlocks.push(entry);
    }
  }

  const pendingRefs: PendingTableRef[] = [];
  const tableNameToModelName = new Map<string, string>();
  const modelByName = new Map<string, ImportedModel>();

  for (const schema of schemaBlocks) {
    const enums = parseSupabaseEnums(findTopLevelPropertyBlock(schema.content, "Enums", "{"));
    const tablesBlock = findTopLevelPropertyBlock(schema.content, "Tables", "{");
    if (tablesBlock === undefined) continue;

    for (const tableEntry of iterateTopLevelBlocks(tablesBlock)) {
      const rawTable = tableEntry.name;
      const modelName = toPascalIdentifier(rawTable, { singularize: true });
      const rowBlock = findTopLevelPropertyBlock(tableEntry.content, "Row", "{");
      if (rowBlock === undefined) continue;

      const fields: ImportedField[] = [];
      const colToField = new Map<string, string>();
      const fieldByName = new Map<string, ImportedField>();

      for (const colEntry of iterateTopLevelBlocks(rowBlock)) {
        const rawCol = colEntry.name;
        const fieldName = toCamelIdentifier(rawCol);
        const mapped = mapSupabaseFieldType(colEntry.content, rawCol, enums);
        const field: ImportedField = {
          name: fieldName,
          originalName: rawCol,
          type: mapped.type,
          taints: classifyFieldTaints(rawCol),
          ...(mapped.stateVariants !== undefined
            ? { stateVariants: mapped.stateVariants }
            : {}),
          ...(rawCol.toLowerCase() === "id" ? { unique: true } : {}),
          ...(mapped.nullable ? { nullable: true } : {}),
        };
        fields.push(field);
        colToField.set(rawCol.toLowerCase(), fieldName);
        fieldByName.set(fieldName, field);
      }

      const relBlock = findTopLevelPropertyBlock(tableEntry.content, "Relationships", "[");
      parseRelationships(relBlock, modelName, colToField, fieldByName, pendingRefs);

      const model: ImportedModel = {
        name: modelName,
        tableName: rawTable,
        fields,
        ...(sourceName !== undefined ? { source: sourceName } : {}),
      };
      ir.models.push(model);
      modelByName.set(modelName, model);
      tableNameToModelName.set(rawTable.toLowerCase(), modelName);
      tableNameToModelName.set(normalizeTableKey(rawTable), modelName);
    }
  }

  const unresolvedRefs: PendingTableRef[] = [];
  for (const ref of pendingRefs) {
    const resolved =
      tableNameToModelName.get(ref.targetTable.toLowerCase()) ??
      tableNameToModelName.get(normalizeTableKey(ref.targetTable));
    if (resolved !== undefined) {
      const model = modelByName.get(ref.modelName);
      const field = model?.fields.find((f) => f.name === ref.fieldName);
      if (field !== undefined && field.refModel === undefined) {
        field.refModel = resolved;
      }
    } else {
      unresolvedRefs.push(ref);
    }
  }
  if (unresolvedRefs.length > 0) {
    ir.pendingRefs = unresolvedRefs;
  }

  return ir;
}
