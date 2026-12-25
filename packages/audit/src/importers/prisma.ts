import {
  classifyFieldTaints,
  emptyAuditIR,
  toCamelIdentifier,
  toPascalIdentifier,
  type AuditIR,
  type ImportedField,
  type ImportedFieldType,
  type ImportedModel,
} from "../ir.js";

function stripPrismaComments(schema: string): string {
  return schema
    .split(/\r?\n/)
    .map((line) => {
      let inString = false;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line[i]!;
        if (inString) {
          if (ch === "\\" && i + 1 < line.length) {
            i += 1;
            continue;
          }
          if (ch === '"') inString = false;
          continue;
        }
        if (ch === '"') {
          inString = true;
        } else if (ch === "/" && line[i + 1] === "/") {
          return line.slice(0, i);
        }
      }
      return line;
    })
    .join("\n");
}

const PRISMA_SCALARS = new Set<string>([
  "String",
  "Int",
  "BigInt",
  "Float",
  "Decimal",
  "Boolean",
  "DateTime",
  "Json",
  "Bytes",
]);

export function importPrismaSchema(schema: string, sourcePath?: string): AuditIR {
  const ir = emptyAuditIR();
  const clean = stripPrismaComments(schema);
  const enums = new Map<string, string[]>();

  const enumRe = /\benum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}/g;
  let enumMatch: RegExpExecArray | null;
  while ((enumMatch = enumRe.exec(clean)) !== null) {
    const enumName = enumMatch[1]!;
    const rawValues = enumMatch[2]!
      .split(/\r?\n/)
      .map((l) => l.trim().split(/\s+/)[0] ?? "")
      .filter((v) => v.length > 0 && !v.startsWith("@"));
    const variants: string[] = [];
    const seen = new Set<string>();
    for (const val of rawValues) {
      const ident = toPascalIdentifier(val, { suffix: "State" });
      if (!seen.has(ident)) {
        seen.add(ident);
        variants.push(ident);
      }
    }
    if (variants.length >= 2) {
      enums.set(enumName, variants);
    }
  }

  const modelBlocks: Array<{ name: string; body: string }> = [];
  const modelRe = /\bmodel\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}/g;
  let modelMatch: RegExpExecArray | null;
  while ((modelMatch = modelRe.exec(clean)) !== null) {
    modelBlocks.push({ name: modelMatch[1]!, body: modelMatch[2]! });
  }

  const knownModelNames = new Set<string>(modelBlocks.map((b) => b.name));

  for (const block of modelBlocks) {
    const modelName = toPascalIdentifier(block.name);
    const fields: ImportedField[] = [];
    const fkRefs = new Map<string, string>();
    const indexedCols = new Set<string>();
    const uniqueCols = new Set<string>();
    const lines = block.body
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    for (const line of lines) {
      if (line.startsWith("@@")) {
        const idxMatch = /@@index\s*\(\s*\[([^\]]+)\]\s*\)/.exec(line);
        if (idxMatch !== null) {
          const cols = idxMatch[1]!.split(",").map((c) => c.trim());
          if (cols.length === 1) indexedCols.add(cols[0]!);
        }
        const uniqMatch = /@@unique\s*\(\s*\[([^\]]+)\]\s*\)/.exec(line);
        if (uniqMatch !== null) {
          const cols = uniqMatch[1]!.split(",").map((c) => c.trim());
          if (cols.length === 1) uniqueCols.add(cols[0]!);
        }
        continue;
      }

      const fieldMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)(\[\]|\?)?(.*)$/.exec(
        line,
      );
      if (fieldMatch === null) continue;

      const rawName = fieldMatch[1]!;
      const rawType = fieldMatch[2]!;
      const modifier = fieldMatch[3] ?? "";
      const attrs = fieldMatch[4] ?? "";

      if (knownModelNames.has(rawType)) {
        const relStart = /@relation\s*\(/.exec(attrs);
        if (relStart !== null) {
          const openIdx = relStart.index + relStart[0].length - 1;
          const closeIdx = attrs.indexOf(")", openIdx + 1);
          if (closeIdx !== -1) {
            const relBody = attrs.slice(openIdx + 1, closeIdx);
            const relMatch = /\bfields\s*:\s*\[([^\]]+)\]/.exec(relBody);
            if (relMatch !== null) {
              const relFields = relMatch[1]!.split(",").map((f) => f.trim());
              if (relFields.length === 1) {
                fkRefs.set(relFields[0]!, toPascalIdentifier(rawType));
              }
            }
          }
        }
        continue;
      }

      const enumVariants = enums.get(rawType);
      if (!PRISMA_SCALARS.has(rawType) && enumVariants === undefined) {
        ir.warnings.push(
          `Prisma field '${block.name}.${rawName}' has unrecognized type '${rawType}', mapped to String.`,
        );
      }

      const isId = /@id\b/.test(attrs);
      const isUnique = /@unique\b/.test(attrs) || isId;
      const isNullable = modifier === "?";

      let type: ImportedFieldType = "String";
      let stateVariants: string[] | undefined;

      if (enumVariants !== undefined) {
        type = "State";
        stateVariants = [...enumVariants];
      } else if (isId) {
        type = "Id";
      } else if (rawType === "Int" || rawType === "BigInt" || rawType === "Decimal" || rawType === "Float") {
        type = "Int";
      } else if (rawType === "Boolean") {
        type = "Bool";
      } else if (rawType === "String" && (rawName === "id" || rawName.endsWith("Id") || rawName.endsWith("_id"))) {
        type = "Id";
      }

      fields.push({
        name: toCamelIdentifier(rawName),
        originalName: rawName,
        type,
        taints: classifyFieldTaints(rawName),
        ...(stateVariants !== undefined ? { stateVariants } : {}),
        ...(isUnique ? { unique: true } : {}),
        ...(isNullable ? { nullable: true } : {}),
      });
    }

    for (const field of fields) {
      const refTarget = fkRefs.get(field.originalName);
      if (refTarget !== undefined) {
        field.refModel = refTarget;
        field.type = "Id";
      }
      if (uniqueCols.has(field.originalName)) field.unique = true;
      if (indexedCols.has(field.originalName)) field.indexed = true;
    }

    const model: ImportedModel = {
      name: modelName,
      tableName: block.name,
      fields,
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
    };
    ir.models.push(model);
  }

  return ir;
}
