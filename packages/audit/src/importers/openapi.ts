import {
  classifyFieldTaints,
  emptyAuditIR,
  normalizeEndpointName,
  toCamelIdentifier,
  toPascalIdentifier,
  type AuditIR,
  type ImportedField,
  type ImportedFieldType,
  type ImportedHttpMethod,
  type ImportedParam,
} from "../ir.js";

const HTTP_METHODS: ImportedHttpMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

type YamlValue = string | number | boolean | null | YamlValue[] | { [key: string]: YamlValue };

interface YamlLine {
  indent: number;
  content: string;
}

function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === " " || line[i - 1] === "\t") {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseYamlScalar(raw: string): YamlValue {
  const s = raw.trim();
  if (s === "" || s === "null" || s === "~") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const inner = s.slice(1, -1);
    return s.startsWith('"')
      ? inner.replace(/\\"/g, '"').replace(/\\\\/g, "\\")
      : inner.replace(/''/g, "'");
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) {
    return Number(s);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (inner.length === 0) return [];
    return inner.split(",").map((item) => parseYamlScalar(item));
  }
  return s;
}

function findMappingColon(content: string): number {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i]!;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && content[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === ":" && !inSingle && !inDouble) {
      const next = content[i + 1];
      if (next === undefined || next === " " || next === "\t") {
        return i;
      }
    }
  }
  return -1;
}

const MAX_YAML_DEPTH = 64;

const UNSAFE_YAML_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function safeYamlObject(): { [key: string]: YamlValue } {
  return Object.create(null) as { [key: string]: YamlValue };
}

function setYamlProp(target: { [key: string]: YamlValue }, key: string, value: YamlValue): void {
  if (UNSAFE_YAML_KEYS.has(key)) return;
  target[key] = value;
}

function parseYamlBlock(
  lines: YamlLine[],
  startIdx: number,
  minIndent: number,
  depth = 0,
): { value: YamlValue; nextIdx: number } {
  if (depth > MAX_YAML_DEPTH) {
    return { value: null, nextIdx: startIdx + 1 };
  }
  const first = lines[startIdx];
  if (first === undefined) {
    return { value: null, nextIdx: startIdx };
  }

  if (first.content.startsWith("- ") || first.content === "-") {
    const arr: YamlValue[] = [];
    let i = startIdx;
    while (i < lines.length) {
      const line = lines[i]!;
      if (line.indent < minIndent) break;
      if (line.indent !== minIndent || !(line.content.startsWith("- ") || line.content === "-")) break;

      const rest = line.content.slice(1).trim();
      i += 1;
      if (rest.length === 0) {
        const nextLine = lines[i];
        if (nextLine !== undefined && nextLine.indent > minIndent) {
          const parsed = parseYamlBlock(lines, i, nextLine.indent, depth + 1);
          arr.push(parsed.value);
          i = parsed.nextIdx;
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findMappingColon(rest);
      if (colonIdx !== -1) {
        const obj = safeYamlObject();
        const key = String(parseYamlScalar(rest.slice(0, colonIdx)));
        const valRaw = rest.slice(colonIdx + 1).trim();
        const itemIndent = minIndent + 2;
        if (valRaw.length > 0) {
          setYamlProp(obj, key, parseYamlScalar(valRaw));
        } else {
          const nextLine = lines[i];
          if (nextLine !== undefined && nextLine.indent >= itemIndent) {
            const parsed = parseYamlBlock(lines, i, nextLine.indent, depth + 1);
            setYamlProp(obj, key, parsed.value);
            i = parsed.nextIdx;
          } else {
            setYamlProp(obj, key, null);
          }
        }
        while (i < lines.length) {
          const nextLine = lines[i]!;
          if (nextLine.indent < itemIndent) break;
          const kColon = findMappingColon(nextLine.content);
          if (kColon === -1) break;
          const k = String(parseYamlScalar(nextLine.content.slice(0, kColon)));
          const vRaw = nextLine.content.slice(kColon + 1).trim();
          i += 1;
          if (vRaw.length > 0) {
            setYamlProp(obj, k, parseYamlScalar(vRaw));
          } else {
            const sub = lines[i];
            if (sub !== undefined && sub.indent > nextLine.indent) {
              const parsed = parseYamlBlock(lines, i, sub.indent, depth + 1);
              setYamlProp(obj, k, parsed.value);
              i = parsed.nextIdx;
            } else {
              setYamlProp(obj, k, null);
            }
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(rest));
      }
    }
    return { value: arr, nextIdx: i };
  }

  const obj = safeYamlObject();
  let i = startIdx;
  while (i < lines.length) {
    const line = lines[i]!;
    if (line.indent < minIndent) break;
    if (line.indent > minIndent) {
      i += 1;
      continue;
    }
    const colonIdx = findMappingColon(line.content);
    if (colonIdx === -1) {
      i += 1;
      continue;
    }
    const key = String(parseYamlScalar(line.content.slice(0, colonIdx)));
    const valRaw = line.content.slice(colonIdx + 1).trim();
    i += 1;
    if (valRaw.length > 0) {
      setYamlProp(obj, key, parseYamlScalar(valRaw));
    } else {
      const nextLine = lines[i];
      if (nextLine !== undefined && nextLine.indent > minIndent) {
        const parsed = parseYamlBlock(lines, i, nextLine.indent, depth + 1);
        setYamlProp(obj, key, parsed.value);
        i = parsed.nextIdx;
      } else {
        setYamlProp(obj, key, safeYamlObject());
      }
    }
  }
  return { value: obj, nextIdx: i };
}

function parseMinimalYaml(content: string, warnings: string[]): unknown {
  const lines: YamlLine[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const stripped = stripYamlComment(rawLine);
    const trimmed = stripped.trim();
    if (trimmed.length === 0 || trimmed === "---" || trimmed === "...") continue;
    if (/^[&*!]/.test(trimmed)) {
      warnings.push(`Unsupported YAML directive/anchor skipped: ${trimmed}`);
      continue;
    }
    const indent = stripped.length - stripped.trimStart().length;
    lines.push({ indent, content: trimmed });
  }
  if (lines.length === 0) return {};
  return parseYamlBlock(lines, 0, lines[0]!.indent).value;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function mapSchemaType(
  propName: string,
  schema: Record<string, unknown>,
): { type: ImportedFieldType; stateVariants?: string[]; invariant?: string } {
  if (Array.isArray(schema["enum"]) && schema["enum"].length >= 2) {
    const variants: string[] = [];
    const seen = new Set<string>();
    for (const raw of schema["enum"]) {
      const ident = toPascalIdentifier(String(raw), { suffix: "State" });
      if (!seen.has(ident)) {
        seen.add(ident);
        variants.push(ident);
      }
    }
    if (variants.length >= 2) {
      return { type: "State", stateVariants: variants };
    }
  }

  const t = typeof schema["type"] === "string" ? schema["type"].toLowerCase() : "";
  const format = typeof schema["format"] === "string" ? schema["format"].toLowerCase() : "";

  if (format === "uuid" || propName === "id" || propName.endsWith("Id") || propName.endsWith("_id")) {
    return { type: "Id" };
  }
  if (t === "integer" || t === "number") {
    const min = typeof schema["minimum"] === "number" ? schema["minimum"] : undefined;
    const fieldName = toCamelIdentifier(propName);
    return {
      type: "Int",
      ...(min !== undefined && Number.isInteger(min) ? { invariant: `${fieldName} >= ${min}` } : {}),
    };
  }
  if (t === "boolean") {
    return { type: "Bool" };
  }
  return { type: "String" };
}

function mapParamType(schema: Record<string, unknown> | undefined, paramName: string): ImportedParam["type"] {
  if (paramName === "id" || paramName.endsWith("Id") || paramName.endsWith("_id")) {
    return "Id";
  }
  const t = typeof schema?.["type"] === "string" ? schema["type"].toLowerCase() : "";
  const format = typeof schema?.["format"] === "string" ? schema["format"].toLowerCase() : "";
  if (format === "uuid") return "Id";
  if (t === "integer" || t === "number") return "Int";
  if (t === "boolean") return "Bool";
  return "String";
}

export function importOpenApiSpec(content: string, sourcePath?: string): AuditIR {
  const ir = emptyAuditIR();
  const trimmed = content.trim();
  if (trimmed.length === 0) {
    ir.warnings.push("OpenAPI input is empty.");
    return ir;
  }

  let doc: unknown;
  if (trimmed.startsWith("{")) {
    try {
      doc = JSON.parse(trimmed);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      ir.warnings.push(`Failed to parse OpenAPI JSON: ${msg}`);
      return ir;
    }
  } else {
    doc = parseMinimalYaml(trimmed, ir.warnings);
  }

  const root = asRecord(doc);
  if (root === undefined) {
    ir.warnings.push("OpenAPI document root must be an object.");
    return ir;
  }

  const components = asRecord(root["components"]);
  const schemas = asRecord(components?.["schemas"]) ?? asRecord(root["definitions"]);
  if (schemas !== undefined) {
    for (const [schemaName, rawSchema] of Object.entries(schemas)) {
      const schemaObj = asRecord(rawSchema);
      const props = asRecord(schemaObj?.["properties"]);
      if (props === undefined) continue;

      const requiredSet = new Set<string>(
        Array.isArray(schemaObj?.["required"])
          ? schemaObj["required"].map((r) => String(r))
          : [],
      );
      const fields: ImportedField[] = [];
      for (const [propName, rawProp] of Object.entries(props)) {
        const propObj = asRecord(rawProp) ?? {};
        const mapped = mapSchemaType(propName, propObj);
        const field: ImportedField = {
          name: toCamelIdentifier(propName),
          originalName: propName,
          type: mapped.type,
          taints: classifyFieldTaints(propName),
          ...(mapped.stateVariants !== undefined
            ? { stateVariants: mapped.stateVariants }
            : {}),
          ...(mapped.invariant !== undefined ? { invariant: mapped.invariant } : {}),
          ...(!requiredSet.has(propName) && propName !== "id" ? { nullable: true } : {}),
        };
        fields.push(field);
      }

      ir.models.push({
        name: toPascalIdentifier(schemaName),
        tableName: schemaName,
        fields,
        ...(sourcePath !== undefined ? { source: sourcePath } : {}),
      });
    }
  }

  const paths = asRecord(root["paths"]);
  if (paths !== undefined) {
    for (const [routePath, rawPathItem] of Object.entries(paths)) {
      const pathItem = asRecord(rawPathItem);
      if (pathItem === undefined) continue;

      const pathParams = Array.isArray(pathItem["parameters"]) ? pathItem["parameters"] : [];

      for (const method of HTTP_METHODS) {
        const op = asRecord(pathItem[method.toLowerCase()]);
        if (op === undefined) continue;

        const opId = typeof op["operationId"] === "string" ? op["operationId"] : undefined;
        const summary = typeof op["summary"] === "string" ? op["summary"] : undefined;
        const opParams = Array.isArray(op["parameters"]) ? op["parameters"] : [];
        const params: ImportedParam[] = [];
        const seenParams = new Set<string>();

        for (const rawParam of [...pathParams, ...opParams]) {
          const p = asRecord(rawParam);
          if (p === undefined) continue;
          const loc = typeof p["in"] === "string" ? p["in"] : "";
          if (loc !== "path" && loc !== "query") continue;
          const rawName = typeof p["name"] === "string" ? p["name"] : "";
          if (rawName.length === 0) continue;
          const name = toCamelIdentifier(rawName, "Param");
          if (seenParams.has(name)) continue;
          seenParams.add(name);
          const pSchema = asRecord(p["schema"]) ?? p;
          params.push({ name, type: mapParamType(pSchema, rawName) });
        }

        ir.endpoints.push({
          name: normalizeEndpointName(method, routePath, opId),
          method,
          route: routePath,
          ...(sourcePath !== undefined ? { sourceFile: sourcePath } : {}),
          ...(params.length > 0 ? { params } : {}),
          ...(summary !== undefined ? { summary } : {}),
        });
      }
    }
  }

  return ir;
}
