import {
  classifyFieldTaints,
  emptyAuditIR,
  isExternalStringIdColumn,
  normalizeTableKey,
  toCamelIdentifier,
  toPascalIdentifier,
  type AuditIR,
  type DroppedRlsPolicy,
  type ImportedField,
  type ImportedFieldType,
  type ImportedModel,
  type ImportedRlsHint,
  type ImportedSqlFunction,
  type ImportedSqlPrivilegeOp,
  type PendingTableRef,
} from "../ir.js";

function lineNumberAt(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function matchDollarQuoteTag(input: string, index: number): string | undefined {
  if (input[index] !== "$") return undefined;
  let j = index + 1;
  if (input[j] === "$") {
    return "$$";
  }
  const first = input[j];
  if (first === undefined || !/[A-Za-z_]/.test(first)) return undefined;
  j += 1;
  while (j < input.length && /[A-Za-z0-9_]/.test(input[j]!)) {
    j += 1;
  }
  if (input[j] === "$") {
    return input.slice(index, j + 1);
  }
  return undefined;
}

function blankDollarQuotedBlocks(input: string): string {
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;

  while (i < input.length) {
    const ch = input[i]!;
    const next = input[i + 1];

    if (inSingle) {
      out += ch;
      if (ch === "'" && next === "'") {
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
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }

    const tag = matchDollarQuoteTag(input, i);
    if (tag !== undefined) {
      const closeIdx = input.indexOf(tag, i + tag.length);
      const endIdx = closeIdx === -1 ? input.length : closeIdx + tag.length;
      for (let k = i; k < endIdx; k += 1) {
        out += input[k] === "\n" ? "\n" : " ";
      }
      i = endIdx;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function blankSingleQuotedLiterals(input: string): string {
  let out = "";
  let i = 0;
  let inDouble = false;
  while (i < input.length) {
    const ch = input[i]!;
    if (inDouble) {
      out += ch;
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "'") {
      out += " ";
      i += 1;
      while (i < input.length) {
        const c = input[i]!;
        if (c === "'" && input[i + 1] === "'") {
          out += "  ";
          i += 2;
          continue;
        }
        out += c === "\n" ? "\n" : " ";
        i += 1;
        if (c === "'") break;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function splitTopLevelSqlStatements(blanked: string): Array<{ start: number; end: number; text: string }> {
  const stmts: Array<{ start: number; end: number; text: string }> = [];
  let inSingle = false;
  let inDouble = false;
  let segStart = 0;

  const pushSegment = (endIdx: number): void => {
    let s = segStart;
    while (s < endIdx && /\s/.test(blanked[s]!)) s += 1;
    let e = endIdx;
    while (e > s && /\s/.test(blanked[e - 1]!)) e -= 1;
    if (e > s) {
      stmts.push({ start: s, end: endIdx, text: blanked.slice(s, e) });
    }
  };

  for (let i = 0; i < blanked.length; i += 1) {
    const ch = blanked[i]!;
    const next = blanked[i + 1];
    if (inSingle) {
      if (ch === "'" && next === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === ";") {
      pushSegment(i);
      segStart = i + 1;
    }
  }
  pushSegment(blanked.length);
  return stmts;
}

function splitSchemaAndName(raw: string): { schema: string; name: string } {
  const parts = raw
    .trim()
    .split(".")
    .map((p) => p.trim().replace(/^["`\[]+|["`\]]+$/g, "").trim())
    .filter((p) => p.length > 0);
  if (parts.length >= 2) {
    return {
      schema: parts[parts.length - 2]!.toLowerCase(),
      name: parts[parts.length - 1]!,
    };
  }
  return {
    schema: "public",
    name: parts[0] ?? raw.trim(),
  };
}

function isMultiWordSqlTypeStart(firstLower: string, secondLower: string | undefined): boolean {
  if (secondLower === undefined) return false;
  if (secondLower === "array") return true;
  switch (firstLower) {
    case "double":
      return secondLower === "precision";
    case "character":
    case "bit":
      return secondLower === "varying";
    case "timestamp":
    case "time":
      return secondLower === "with" || secondLower === "without";
    case "national":
      return secondLower === "character" || secondLower === "char";
    case "setof":
    case "unsigned":
    case "signed":
    case "long":
    case "varying":
      return true;
    default:
      return false;
  }
}

function normalizeSqlTypeToken(rawType: string): string {
  let t = rawType
    .trim()
    .replace(/["`]/g, "")
    .replace(/\s+/g, " ")
    .toLowerCase();
  t = t.replace(/^[a-z_][a-z0-9_]*\./, "");
  t = t.replace(/\s*\([^)]*\)/g, "").trim();
  let arraySuffix = "";
  if (t.endsWith("[]")) {
    arraySuffix = "[]";
    t = t.slice(0, -2).trim();
  } else if (/\s+array$/.test(t)) {
    arraySuffix = "[]";
    t = t.replace(/\s+array$/, "").trim();
  }
  switch (t) {
    case "int4":
    case "integer":
    case "int":
      t = "int";
      break;
    case "int8":
    case "bigint":
      t = "bigint";
      break;
    case "int2":
    case "smallint":
      t = "smallint";
      break;
    case "varchar":
    case "character varying":
      t = "text";
      break;
    case "bool":
    case "boolean":
      t = "boolean";
      break;
    case "timestamptz":
    case "timestamp with time zone":
      t = "timestamptz";
      break;
    case "timestamp":
    case "timestamp without time zone":
      t = "timestamp";
      break;
    case "timetz":
    case "time with time zone":
      t = "timetz";
      break;
    case "time":
    case "time without time zone":
      t = "time";
      break;
    case "float8":
    case "double precision":
      t = "double precision";
      break;
    case "float4":
    case "real":
      t = "real";
      break;
    case "decimal":
    case "numeric":
      t = "numeric";
      break;
    case "char":
    case "character":
    case "bpchar":
      t = "character";
      break;
    case "varbit":
    case "bit varying":
      t = "bit varying";
      break;
    default:
      break;
  }
  return `${t}${arraySuffix}`;
}

function normalizeFunctionArgSignature(rawArgs: string): string {
  const trimmed = rawArgs.trim();
  if (trimmed.length === 0) return "";
  const params = splitTopLevelCommas(trimmed);
  const types: string[] = [];
  for (const param of params) {
    let p = param.trim();
    if (p.length === 0) continue;
    p = p.replace(/\s+(?:DEFAULT|=)\s+[\s\S]*$/i, "").trim();
    let isOutOnly = false;
    const modeMatch = /^(INOUT|VARIADIC|IN|OUT)\s+/i.exec(p);
    if (modeMatch !== null) {
      if (modeMatch[1]!.toUpperCase() === "OUT") {
        isOutOnly = true;
      }
      p = p.slice(modeMatch[0].length).trim();
    }
    if (isOutOnly) continue;
    const tokens = p.split(/\s+/);
    let typeRaw = p;
    if (tokens.length >= 2) {
      const firstLower = tokens[0]!.replace(/["`]/g, "").toLowerCase();
      const secondLower = tokens[1]!.replace(/["`]/g, "").replace(/\([^)]*\)/g, "").toLowerCase();
      if (!isMultiWordSqlTypeStart(firstLower, secondLower)) {
        typeRaw = tokens.slice(1).join(" ");
      }
    }
    const norm = normalizeSqlTypeToken(typeRaw);
    if (norm.length > 0) {
      types.push(norm);
    }
  }
  return types.join(",");
}

function extractParenArgSignature(text: string, openIdx: number): string | undefined {
  if (openIdx < 0 || text[openIdx] !== "(") return undefined;
  const closeIdx = findMatchingParen(text, openIdx);
  if (closeIdx === -1) return undefined;
  return normalizeFunctionArgSignature(text.slice(openIdx + 1, closeIdx));
}

const STATIC_DO_ALLOWED_STMT_RE = /^(?:REVOKE|GRANT|ALTER\s+FUNCTION|DROP\s+FUNCTION)\b/i;

function extractDollarQuotedBody(rawStmt: string): string | undefined {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawStmt.length; i += 1) {
    const ch = rawStmt[i]!;
    if (inSingle) {
      if (ch === "'" && rawStmt[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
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
    const tag = matchDollarQuoteTag(rawStmt, i);
    if (tag !== undefined) {
      const closeIdx = rawStmt.indexOf(tag, i + tag.length);
      if (closeIdx === -1) return undefined;
      return rawStmt.slice(i + tag.length, closeIdx);
    }
  }
  return undefined;
}

function parseSqlStringLiteralArray(raw: string): string[] | undefined {
  const items = splitTopLevelCommas(raw.trim());
  if (items.length === 0) return [];
  const out: string[] = [];
  for (const item of items) {
    const t = item.trim();
    const m = /^'((?:''|[^'])*)'$/.exec(t);
    if (m === null) return undefined;
    out.push(m[1]!.replaceAll("''", "'"));
  }
  return out;
}

function extractInlineArrayLiteral(text: string, startIdx: number): { values: string[]; endIdx: number } | undefined {
  const arrMatch = /^\s*ARRAY\s*\[/i.exec(text.slice(startIdx));
  if (arrMatch === null) return undefined;
  let i = startIdx + arrMatch[0].length;
  let inSingle = false;
  while (i < text.length) {
    const ch = text[i]!;
    if (inSingle) {
      if (ch === "'" && text[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === "]") {
      const inner = text.slice(startIdx + arrMatch[0].length, i);
      const values = parseSqlStringLiteralArray(inner);
      if (values === undefined) return undefined;
      return { values, endIdx: i + 1 };
    }
    i += 1;
  }
  return undefined;
}

type StaticFormatArg =
  | { kind: "lit"; value: string }
  | { kind: "ident"; name: string }
  | { kind: "dynamic" };

function parseSqlFormatCall(
  text: string,
  openParenIdx: number,
): { template: string; args: StaticFormatArg[]; closeParenIdx: number } | undefined {
  const closeIdx = findMatchingParen(text, openParenIdx);
  if (closeIdx === -1) return undefined;
  const parts = splitTopLevelCommas(text.slice(openParenIdx + 1, closeIdx));
  if (parts.length === 0) return undefined;
  const tplMatch = /^'((?:''|[^'])*)'$/.exec(parts[0]!.trim());
  if (tplMatch === null) return undefined;
  const template = tplMatch[1]!.replaceAll("''", "'");
  const args: StaticFormatArg[] = [];
  for (let i = 1; i < parts.length; i += 1) {
    const arg = parts[i]!.trim();
    const litMatch = /^'((?:''|[^'])*)'$/.exec(arg);
    if (litMatch !== null) {
      args.push({ kind: "lit", value: litMatch[1]!.replaceAll("''", "'") });
    } else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(arg)) {
      args.push({ kind: "ident", name: arg });
    } else {
      args.push({ kind: "dynamic" });
    }
  }
  return { template, args, closeParenIdx: closeIdx };
}

function applyStaticSqlFormat(template: string, resolvedArgs: string[]): string | undefined {
  let out = "";
  let nextArgIdx = 0;
  let i = 0;
  while (i < template.length) {
    const ch = template[i]!;
    if (ch !== "%") {
      out += ch;
      i += 1;
      continue;
    }
    if (template[i + 1] === "%") {
      out += "%";
      i += 2;
      continue;
    }
    const specMatch = /^%(?:(\d+)\$)?([sIL])/.exec(template.slice(i));
    if (specMatch === null) {
      return undefined;
    }
    const pos = specMatch[1] !== undefined ? Number.parseInt(specMatch[1], 10) - 1 : nextArgIdx;
    if (specMatch[1] === undefined) {
      nextArgIdx += 1;
    }
    const val = resolvedArgs[pos];
    if (val === undefined) {
      return undefined;
    }
    if (specMatch[2] === "L") {
      out += `'${val.replaceAll("'", "''")}'`;
    } else {
      out += val;
    }
    i += specMatch[0].length;
  }
  return out.trim().replace(/;\s*$/, "");
}

function expandStaticDoBlockStatements(doBody: string): string[] {
  const results: string[] = [];
  const arrayVars = new Map<string, string[]>();

  // 1. Parse literal string array declarations (e.g. fn_list text[] := ARRAY['a(uuid)', 'b()'];)
  const declRe =
    /\b([a-zA-Z_][a-zA-Z0-9_]*)\s+(?:[a-zA-Z_][a-zA-Z0-9_]*(?:\s*\[\s*\])?\s*)?(?::=|=)\s*(?=ARRAY\s*\[)/gi;
  let declMatch: RegExpExecArray | null;
  while ((declMatch = declRe.exec(doBody)) !== null) {
    const varName = declMatch[1]!.toLowerCase();
    const arrStart = declMatch.index + declMatch[0].length;
    const parsedArr = extractInlineArrayLiteral(doBody, arrStart);
    if (parsedArr !== undefined) {
      arrayVars.set(varName, parsedArr.values);
    }
  }

  // 2. Expand static FOREACH <var> IN ARRAY <ARRAY[...]|var> LOOP <body> END LOOP blocks
  const consumedRanges: Array<[number, number]> = [];
  const foreachRe =
    /\bFOREACH\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+IN\s+ARRAY\s+/gi;
  let foreachMatch: RegExpExecArray | null;
  while ((foreachMatch = foreachRe.exec(doBody)) !== null) {
    const loopVar = foreachMatch[1]!.toLowerCase();
    const srcStart = foreachMatch.index + foreachMatch[0].length;
    let elements: string[] | undefined;
    let afterSrc = srcStart;

    const inlineArr = extractInlineArrayLiteral(doBody, srcStart);
    if (inlineArr !== undefined) {
      elements = inlineArr.values;
      afterSrc = inlineArr.endIdx;
    } else {
      const varRefMatch = /^([a-zA-Z_][a-zA-Z0-9_]*)/.exec(doBody.slice(srcStart));
      if (varRefMatch !== null) {
        elements = arrayVars.get(varRefMatch[1]!.toLowerCase());
        afterSrc = srcStart + varRefMatch[0].length;
      }
    }

    const afterCast = doBody.slice(afterSrc).replace(/^\s*::\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\[\s*\]/i, "");
    const castLen = doBody.length - afterSrc - afterCast.length;
    const loopKwMatch = /^\s*LOOP\b/i.exec(afterCast);
    if (loopKwMatch === null) continue;
    const bodyStart = afterSrc + castLen + loopKwMatch[0].length;
    const noStringsTail = blankSingleQuotedLiterals(doBody.slice(bodyStart));
    const endLoopMatch = /\bEND\s+LOOP\b/i.exec(noStringsTail);
    if (endLoopMatch === null) continue;
    const bodyEnd = bodyStart + endLoopMatch.index;
    const fullEnd = bodyEnd + endLoopMatch[0].length;
    consumedRanges.push([foreachMatch.index, fullEnd]);
    foreachRe.lastIndex = fullEnd;

    if (elements === undefined || elements.length === 0) continue;
    const loopBody = doBody.slice(bodyStart, bodyEnd);
    const execFmtRe = /\bEXECUTE\s+format\s*\(/gi;
    let fmtMatch: RegExpExecArray | null;
    while ((fmtMatch = execFmtRe.exec(loopBody)) !== null) {
      const openIdx = fmtMatch.index + fmtMatch[0].length - 1;
      const parsedFmt = parseSqlFormatCall(loopBody, openIdx);
      if (parsedFmt === undefined) continue;
      execFmtRe.lastIndex = parsedFmt.closeParenIdx + 1;
      if (!STATIC_DO_ALLOWED_STMT_RE.test(parsedFmt.template.trim())) continue;
      const canResolve = parsedFmt.args.every(
        (a) => a.kind === "lit" || (a.kind === "ident" && a.name.toLowerCase() === loopVar),
      );
      if (!canResolve) continue;
      for (const el of elements) {
        const resolved = parsedFmt.args.map((a) => (a.kind === "lit" ? a.value : el));
        const expanded = applyStaticSqlFormat(parsedFmt.template, resolved);
        if (expanded !== undefined && STATIC_DO_ALLOWED_STMT_RE.test(expanded)) {
          results.push(expanded);
        }
      }
    }
  }

  const isConsumed = (idx: number): boolean =>
    consumedRanges.some(([start, end]) => idx >= start && idx < end);

  // 3. Outside FOREACH loops, expand static EXECUTE format('...', 'lit', ...) and EXECUTE '...'
  const execFmtOuterRe = /\bEXECUTE\s+format\s*\(/gi;
  let fmtOuterMatch: RegExpExecArray | null;
  while ((fmtOuterMatch = execFmtOuterRe.exec(doBody)) !== null) {
    if (isConsumed(fmtOuterMatch.index)) continue;
    const openIdx = fmtOuterMatch.index + fmtOuterMatch[0].length - 1;
    const parsedFmt = parseSqlFormatCall(doBody, openIdx);
    if (parsedFmt === undefined) continue;
    execFmtOuterRe.lastIndex = parsedFmt.closeParenIdx + 1;
    if (!STATIC_DO_ALLOWED_STMT_RE.test(parsedFmt.template.trim())) continue;
    if (!parsedFmt.args.every((a) => a.kind === "lit")) continue;
    const resolved = parsedFmt.args.map((a) => (a as { kind: "lit"; value: string }).value);
    const expanded = applyStaticSqlFormat(parsedFmt.template, resolved);
    if (expanded !== undefined && STATIC_DO_ALLOWED_STMT_RE.test(expanded)) {
      results.push(expanded);
    }
  }

  const execLitRe = /\bEXECUTE\s+'((?:''|[^'])*)'/gi;
  let execLitMatch: RegExpExecArray | null;
  while ((execLitMatch = execLitRe.exec(doBody)) !== null) {
    if (isConsumed(execLitMatch.index)) continue;
    const inner = execLitMatch[1]!.replaceAll("''", "'").trim().replace(/;\s*$/, "");
    if (STATIC_DO_ALLOWED_STMT_RE.test(inner)) {
      results.push(inner);
    }
  }

  // 4. Direct static REVOKE/GRANT/ALTER FUNCTION/DROP FUNCTION statements inside DO body
  const noStringsBody = blankSingleQuotedLiterals(doBody);
  const directStmts = splitTopLevelSqlStatements(noStringsBody);
  for (const seg of directStmts) {
    if (isConsumed(seg.start)) continue;
    let raw = doBody.slice(seg.start, seg.start + seg.text.length).trim();
    raw = raw.replace(/^(?:BEGIN\s+)+/i, "").trim();
    if (/^EXECUTE\b/i.test(raw)) continue;
    if (STATIC_DO_ALLOWED_STMT_RE.test(raw)) {
      results.push(raw);
    }
  }

  return results;
}

const STATIC_DO_POLICY_STMT_RE = /^(?:CREATE|DROP)\s+POLICY\b/i;

function expandStaticDoPolicyStatements(doBody: string): {
  created: string[];
  dropped: string[];
  consumedRanges: Array<[number, number]>;
} {
  const created: string[] = [];
  const dropped: string[] = [];
  const consumedRanges: Array<[number, number]> = [];
  const arrayVars = new Map<string, string[]>();

  const declRe =
    /\b([a-zA-Z_][a-zA-Z0-9_]*)\s+(?:[a-zA-Z_][a-zA-Z0-9_]*(?:\s*\[\s*\]\s*)?\s*)?(?::=|=)\s*(?=ARRAY\s*\[)/gi;
  let declMatch: RegExpExecArray | null;
  while ((declMatch = declRe.exec(doBody)) !== null) {
    const varName = declMatch[1]!.toLowerCase();
    const arrStart = declMatch.index + declMatch[0].length;
    const parsedArr = extractInlineArrayLiteral(doBody, arrStart);
    if (parsedArr !== undefined) {
      arrayVars.set(varName, parsedArr.values);
    }
  }

  const foreachRe = /\bFOREACH\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+IN\s+ARRAY\s+/gi;
  let foreachMatch: RegExpExecArray | null;
  while ((foreachMatch = foreachRe.exec(doBody)) !== null) {
    const loopVar = foreachMatch[1]!.toLowerCase();
    const srcStart = foreachMatch.index + foreachMatch[0].length;
    let elements: string[] | undefined;
    let afterSrc = srcStart;

    const inlineArr = extractInlineArrayLiteral(doBody, srcStart);
    if (inlineArr !== undefined) {
      elements = inlineArr.values;
      afterSrc = inlineArr.endIdx;
    } else {
      const varRefMatch = /^([a-zA-Z_][a-zA-Z0-9_]*)/.exec(doBody.slice(srcStart));
      if (varRefMatch !== null) {
        elements = arrayVars.get(varRefMatch[1]!.toLowerCase());
        afterSrc = srcStart + varRefMatch[0].length;
      }
    }

    const afterCast = doBody.slice(afterSrc).replace(/^\s*::\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\[\s*\]/i, "");
    const castLen = doBody.length - afterSrc - afterCast.length;
    const loopKwMatch = /^\s*LOOP\b/i.exec(afterCast);
    if (loopKwMatch === null) continue;
    const bodyStart = afterSrc + castLen + loopKwMatch[0].length;
    const noStringsTail = blankSingleQuotedLiterals(doBody.slice(bodyStart));
    const endLoopMatch = /\bEND\s+LOOP\b/i.exec(noStringsTail);
    if (endLoopMatch === null) continue;
    const bodyEnd = bodyStart + endLoopMatch.index;
    const fullEnd = bodyEnd + endLoopMatch[0].length;
    foreachRe.lastIndex = fullEnd;

    if (elements === undefined || elements.length === 0) continue;
    const loopBody = doBody.slice(bodyStart, bodyEnd);
    const execFmtRe = /\bEXECUTE\s+format\s*\(/gi;
    let fmtMatch: RegExpExecArray | null;
    let resolvedAnyInLoop = false;
    while ((fmtMatch = execFmtRe.exec(loopBody)) !== null) {
      const openIdx = fmtMatch.index + fmtMatch[0].length - 1;
      const parsedFmt = parseSqlFormatCall(loopBody, openIdx);
      if (parsedFmt === undefined) continue;
      execFmtRe.lastIndex = parsedFmt.closeParenIdx + 1;
      if (!STATIC_DO_POLICY_STMT_RE.test(parsedFmt.template.trim())) continue;
      const canResolve = parsedFmt.args.every(
        (a) => a.kind === "lit" || (a.kind === "ident" && a.name.toLowerCase() === loopVar),
      );
      if (!canResolve) continue;
      resolvedAnyInLoop = true;
      for (const el of elements) {
        const resolved = parsedFmt.args.map((a) => (a.kind === "lit" ? a.value : el));
        const expanded = applyStaticSqlFormat(parsedFmt.template, resolved);
        if (expanded === undefined) continue;
        if (/^CREATE\s+POLICY\b/i.test(expanded)) {
          created.push(`${expanded};`);
        } else if (/^DROP\s+POLICY\b/i.test(expanded)) {
          dropped.push(`${expanded};`);
        }
      }
    }
    if (resolvedAnyInLoop) {
      consumedRanges.push([foreachMatch.index, fullEnd]);
    }
  }

  return { created, dropped, consumedRanges };
}

function parseCreatePolicyStmtText(
  stmt: string,
  policyLine: number,
  sourcePath: string | undefined,
  rlsHints: ImportedRlsHint[],
): void {
  const parsedPol = parsePolicyNameAndTable(stmt);
  if (parsedPol === undefined) return;
  const { policyName, tableName: rawTable } = parsedPol;
  let cursor = parsedPol.endCursor;

  const asMatch = /^\s*AS\s+(?:PERMISSIVE|RESTRICTIVE)\b/i.exec(stmt.slice(cursor));
  if (asMatch !== null) cursor += asMatch[0].length;

  const forMatch = /^\s*FOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b/i.exec(stmt.slice(cursor));
  const forClause = forMatch !== null ? forMatch[1] : undefined;
  if (forMatch !== null) cursor += forMatch[0].length;

  const toMatch = /^\s*TO\s+((?:["`]?[a-zA-Z_][a-zA-Z0-9_]*["`]?)(?:\s*,\s*(?:["`]?[a-zA-Z_][a-zA-Z0-9_]*["`]?))*)\b/i.exec(
    stmt.slice(cursor),
  );
  let roles: string[] | undefined;
  if (toMatch !== null) {
    roles = toMatch[1]!
      .split(",")
      .map((r) => r.trim().replace(/^["`]+|["`]+$/g, ""))
      .filter((r) => r.length > 0);
    cursor += toMatch[0].length;
  }

  const exprSlice = stmt.slice(cursor);
  const firstExprMatch = /\b(USING|WITH\s+CHECK)\s*\(/i.exec(exprSlice);
  if (firstExprMatch === null) return;

  const exprParts: string[] = [];
  const firstOpen = cursor + firstExprMatch.index + firstExprMatch[0].length - 1;
  const firstClose = findMatchingParen(stmt, firstOpen);
  if (firstClose === -1) return;
  const firstKeyword = firstExprMatch[1]!.replace(/\s+/g, " ").toUpperCase();
  exprParts.push(`${firstKeyword} (${stmt.slice(firstOpen + 1, firstClose)})`);

  const tail = stmt.slice(firstClose + 1);
  const secondExprMatch = /^\s*(WITH\s+CHECK)\s*\(/i.exec(tail);
  if (secondExprMatch !== null) {
    const secondOpen = firstClose + 1 + secondExprMatch[0].length - 1;
    const secondClose = findMatchingParen(stmt, secondOpen);
    if (secondClose !== -1) {
      exprParts.push(`WITH CHECK (${stmt.slice(secondOpen + 1, secondClose)})`);
    }
  }

  const actions = mapRlsAction(forClause);
  const rawExpr = exprParts.join(" ").replace(/\s+/g, " ").trim();
  for (const action of actions) {
    rlsHints.push({
      tableName: rawTable,
      policyName,
      action,
      rawExpr,
      ...(roles !== undefined && roles.length > 0 ? { roles } : {}),
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
      line: policyLine,
    });
  }
}

const FN_HEAD_RE =
  /^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s*\(/i;
const ALTER_FN_HEAD_RE =
  /^ALTER\s+FUNCTION\s+((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)(\s*\(|\s)/i;
const DROP_FN_HEAD_RE =
  /^DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)(\s*\(|\s|$)/i;
const GRANT_STMT_RE = /^GRANT\s+(.+?)\s+ON\s+(?:(TABLE|FUNCTION)\s+)?(.+?)\s+TO\s+(.+)$/is;
const REVOKE_STMT_RE =
  /^REVOKE\s+(?:GRANT\s+OPTION\s+FOR\s+)?(.+?)\s+ON\s+(?:(TABLE|FUNCTION)\s+)?(.+?)\s+FROM\s+(.+)$/is;

function parseSingleFunctionOrPrivilegeStmt(
  stmtText: string,
  line: number,
  seq: number,
  sourcePath: string | undefined,
  sqlFunctions: ImportedSqlFunction[],
  sqlPrivilegeOps: ImportedSqlPrivilegeOp[],
): void {
  const m = FN_HEAD_RE.exec(stmtText);
  if (m !== null) {
    const { schema, name } = splitSchemaAndName(m[1]!);
    if (name.length === 0) return;
    const openIdx = m.index + m[0].length - 1;
    const argSignature = extractParenArgSignature(stmtText, openIdx);
    const noStrings = blankSingleQuotedLiterals(stmtText);
    const securityDefiner = /\bSECURITY\s+DEFINER\b/i.test(noStrings);
    const hasSearchPath = /\bSET\s+search_path\b/i.test(noStrings);
    const returnsTrigger = /\bRETURNS\s+TRIGGER\b/i.test(noStrings);
    sqlFunctions.push({
      name,
      schema,
      ...(argSignature !== undefined ? { argSignature } : {}),
      securityDefiner,
      hasSearchPath,
      ...(returnsTrigger ? { returnsTrigger: true } : {}),
      action: "create",
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
      line,
      seq,
    });
    return;
  }

  const am = ALTER_FN_HEAD_RE.exec(stmtText);
  if (am !== null) {
    const { schema, name } = splitSchemaAndName(am[1]!);
    if (name.length === 0) return;
    const afterIdent = am[2]!;
    const openIdx = afterIdent.endsWith("(") ? am.index + am[0].length - 1 : -1;
    const argSignature = openIdx !== -1 ? extractParenArgSignature(stmtText, openIdx) : undefined;
    const noStrings = blankSingleQuotedLiterals(stmtText);
    const securityDefiner = /\bSECURITY\s+DEFINER\b/i.test(noStrings);
    const securityInvoker = /\bSECURITY\s+INVOKER\b/i.test(noStrings);
    const hasSearchPath = /\bSET\s+search_path\b/i.test(noStrings);
    const resetSearchPath = /\bRESET\s+(?:search_path|ALL)\b/i.test(noStrings);
    if (!securityDefiner && !securityInvoker && !hasSearchPath && !resetSearchPath) return;
    sqlFunctions.push({
      name,
      schema,
      ...(argSignature !== undefined ? { argSignature } : {}),
      securityDefiner,
      hasSearchPath,
      ...(resetSearchPath ? { resetSearchPath: true } : {}),
      ...(securityInvoker ? { securityInvoker: true } : {}),
      action: "alter",
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
      line,
      seq,
    });
    return;
  }

  const dm = DROP_FN_HEAD_RE.exec(stmtText);
  if (dm !== null) {
    const { schema, name } = splitSchemaAndName(dm[1]!);
    if (name.length === 0) return;
    const afterIdent = dm[2]!;
    const openIdx = afterIdent.endsWith("(") ? dm.index + dm[0].length - 1 : -1;
    const argSignature = openIdx !== -1 ? extractParenArgSignature(stmtText, openIdx) : undefined;
    sqlFunctions.push({
      name,
      schema,
      ...(argSignature !== undefined ? { argSignature } : {}),
      securityDefiner: false,
      hasSearchPath: false,
      action: "drop",
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
      line,
      seq,
    });
    return;
  }

  const gm = GRANT_STMT_RE.exec(stmtText);
  const rm = gm === null ? REVOKE_STMT_RE.exec(stmtText) : null;
  const pm = gm ?? rm;
  if (pm === null) return;

  const kind: "grant" | "revoke" = gm !== null ? "grant" : "revoke";
  const privsRaw = pm[1]!;
  const explicitTargetKind = pm[2]?.toUpperCase();
  const targetRaw = pm[3]!.trim();
  const rolesRaw = pm[4]!;

  if (explicitTargetKind === undefined && NON_TABLE_TARGET_RE.test(targetRaw)) {
    return;
  }

  const targetKind: "table" | "function" =
    explicitTargetKind === "FUNCTION" ? "function" : "table";

  let targetName = "";
  let targetSchema: string | undefined;
  let targetArgSignature: string | undefined;
  if (targetKind === "function") {
    const parenIdx = targetRaw.indexOf("(");
    const fnIdentRaw = (parenIdx === -1 ? targetRaw : targetRaw.slice(0, parenIdx)).trim();
    const parsed = splitSchemaAndName(fnIdentRaw);
    targetName = parsed.name;
    targetSchema = parsed.schema;
    if (parenIdx !== -1) {
      targetArgSignature = extractParenArgSignature(targetRaw, parenIdx);
    }
  } else {
    const singleTarget = targetRaw.replace(/\s+$/, "");
    if (!/^(?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?$/.test(singleTarget)) {
      return;
    }
    targetName = unquoteIdent(singleTarget);
  }
  if (targetName.length === 0) return;

  const privEntries = parsePrivilegeList(privsRaw);
  const roles = parseRoleList(rolesRaw);
  if (privEntries.length === 0 || roles.length === 0) return;

  const tableWidePrivs: string[] = [];
  for (const entry of privEntries) {
    if (entry.columns !== undefined && entry.columns.length > 0) {
      sqlPrivilegeOps.push({
        kind,
        targetKind,
        targetName,
        ...(targetSchema !== undefined ? { targetSchema } : {}),
        ...(targetArgSignature !== undefined ? { targetArgSignature } : {}),
        privileges: [entry.privilege],
        columns: entry.columns,
        roles,
        ...(sourcePath !== undefined ? { source: sourcePath } : {}),
        line,
        seq,
      });
    } else {
      tableWidePrivs.push(entry.privilege);
    }
  }
  if (tableWidePrivs.length > 0) {
    sqlPrivilegeOps.push({
      kind,
      targetKind,
      targetName,
      ...(targetSchema !== undefined ? { targetSchema } : {}),
      ...(targetArgSignature !== undefined ? { targetArgSignature } : {}),
      privileges: tableWidePrivs,
      roles,
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
      line,
      seq,
    });
  }
}

function parseSqlFunctionsAndPrivilegeOps(
  blanked: string,
  clean: string,
  sourcePath?: string,
): { sqlFunctions: ImportedSqlFunction[]; sqlPrivilegeOps: ImportedSqlPrivilegeOp[] } {
  const sqlFunctions: ImportedSqlFunction[] = [];
  const sqlPrivilegeOps: ImportedSqlPrivilegeOp[] = [];
  let nextSeq = 0;

  const stmts = splitTopLevelSqlStatements(blanked);
  for (const stmt of stmts) {
    const line = lineNumberAt(clean, stmt.start);
    if (/^DO\b/i.test(stmt.text)) {
      const rawStmt = clean.slice(stmt.start, stmt.end);
      const doBody = extractDollarQuotedBody(rawStmt);
      if (doBody !== undefined) {
        const expanded = expandStaticDoBlockStatements(doBody);
        for (const innerStmt of expanded) {
          parseSingleFunctionOrPrivilegeStmt(
            innerStmt,
            line,
            nextSeq,
            sourcePath,
            sqlFunctions,
            sqlPrivilegeOps,
          );
          nextSeq += 1;
        }
      }
      continue;
    }

    parseSingleFunctionOrPrivilegeStmt(
      stmt.text,
      line,
      nextSeq,
      sourcePath,
      sqlFunctions,
      sqlPrivilegeOps,
    );
    nextSeq += 1;
  }
  return { sqlFunctions, sqlPrivilegeOps };
}

const NON_TABLE_TARGET_RE =
  /^(?:SCHEMA|SEQUENCE|TYPE|DOMAIN|LANGUAGE|TABLESPACE|DATABASE|FOREIGN|LARGE|ALL\s+(?:TABLES|SEQUENCES|FUNCTIONS|PROCEDURES|ROUTINES))\b/i;

function parsePrivilegeList(raw: string): Array<{ privilege: string; columns?: string[] }> {
  const items = splitTopLevelCommas(raw);
  const parsed: Array<{ privilege: string; columns?: string[] }> = [];
  for (const item of items) {
    const m = /^([A-Za-z][A-Za-z\s]*?)(?:\s*\(([^)]+)\))?$/.exec(item.trim());
    if (m === null) continue;
    const rawPriv = m[1]!.trim().replace(/\s+/g, " ").toUpperCase();
    if (rawPriv.length === 0) continue;
    const privilege = rawPriv === "ALL PRIVILEGES" ? "ALL" : rawPriv;
    if (m[2] !== undefined) {
      const columns = m[2]
        .split(",")
        .map((c) => unquoteIdent(c).toLowerCase())
        .filter((c) => c.length > 0);
      parsed.push(columns.length > 0 ? { privilege, columns } : { privilege });
    } else {
      parsed.push({ privilege });
    }
  }
  return parsed;
}

function parseRoleList(raw: string): string[] {
  const cleaned = raw
    .replace(/\s+WITH\s+GRANT\s+OPTION\s*$/i, "")
    .replace(/\s+GRANTED\s+BY\s+\S+\s*$/i, "")
    .replace(/\s+(?:CASCADE|RESTRICT)\s*$/i, "")
    .trim();
  const roles: string[] = [];
  for (const part of splitTopLevelCommas(cleaned)) {
    const token = part.trim().replace(/\s+(?:CASCADE|RESTRICT)\s*$/i, "").trim();
    if (token.length === 0) continue;
    const role = unquoteIdent(token).toLowerCase();
    if (role.length > 0 && role !== "group") {
      roles.push(role);
    } else if (role === "group") {
      const afterGroup = token.replace(/^GROUP\s+/i, "");
      const gRole = unquoteIdent(afterGroup).toLowerCase();
      if (gRole.length > 0) roles.push(gRole);
    }
  }
  return roles;
}

const POLICY_TARGET_IDENT_RE =
  /^\s*ON\s+((?:(?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?|%(?:\d+\$)?[IsL])\.)?(?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?|%(?:\d+\$)?[IsL]))/i;

function parsePolicyNameAndTable(stmt: string): { policyName: string; tableName: string; endCursor: number } | undefined {
  let cursor = 0;
  while (cursor < stmt.length && /\s/.test(stmt[cursor]!)) cursor += 1;

  let rawPolicyName = "";
  const firstCh = stmt[cursor];
  if (firstCh === '"' || firstCh === "'") {
    const quote = firstCh;
    cursor += 1;
    const nameStart = cursor;
    while (cursor < stmt.length && stmt[cursor] !== quote) cursor += 1;
    if (cursor >= stmt.length) return undefined;
    rawPolicyName = stmt.slice(nameStart, cursor);
    cursor += 1;
  } else {
    const nameStart = cursor;
    while (cursor < stmt.length && !/\s/.test(stmt[cursor]!) && stmt[cursor] !== '"' && stmt[cursor] !== "'") {
      cursor += 1;
    }
    rawPolicyName = stmt.slice(nameStart, cursor);
  }
  const policyName = rawPolicyName.replace(/[\r\n\u2028\u2029]+/g, " ").trim();
  if (policyName.length === 0) return undefined;

  const onMatch = POLICY_TARGET_IDENT_RE.exec(stmt.slice(cursor));
  if (onMatch === null) return undefined;
  const matchedTarget = onMatch[1]!.trim();
  const tableName = matchedTarget.includes("%")
    ? matchedTarget.replace(/["`\[]|["`\]]/g, "")
    : unquoteIdent(matchedTarget);
  return { policyName, tableName, endCursor: cursor + onMatch[0].length };
}

function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;

  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (inSingle) {
      out += ch;
      if (ch === "'" && next === "'") {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") {
        inSingle = false;
      }
      i += 1;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === '"') {
        inDouble = false;
      }
      i += 1;
      continue;
    }

    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") {
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
        if (sql[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function unquoteIdent(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^["`\[]+|["`\]]+$/g, "")
    .trim();
  const parts = cleaned.split(".");
  const last = parts[parts.length - 1] ?? cleaned;
  return last.replace(/^["`\[]+|["`\]]+$/g, "").trim();
}

function splitTopLevelCommas(body: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;

  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]!;
    const next = body[i + 1];

    if (inSingle) {
      if (ch === "'" && next === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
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
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth = Math.max(0, depth - 1);
    } else if (ch === "," && depth === 0) {
      const slice = body.slice(start, i).trim();
      if (slice.length > 0) parts.push(slice);
      start = i + 1;
    }
  }

  const tail = body.slice(start).trim();
  if (tail.length > 0) parts.push(tail);
  return parts;
}

function findMatchingParen(input: string, openIndex: number): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;

  for (let i = openIndex; i < input.length; i += 1) {
    const ch = input[i]!;
    const next = input[i + 1];

    if (inSingle) {
      if (ch === "'" && next === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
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
    if (ch === "(") depth += 1;
    if (ch === ")") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }

  return -1;
}

function parseSqlEnumVariants(valuesRaw: string): string[] {
  const variants: string[] = [];
  const seen = new Set<string>();
  const litRe = /'((?:''|[^'])*)'/g;
  let match: RegExpExecArray | null;
  while ((match = litRe.exec(valuesRaw)) !== null) {
    const rawVal = (match[1] ?? "").replaceAll("''", "'");
    const ident = toPascalIdentifier(rawVal, { suffix: "State" });
    if (!seen.has(ident)) {
      seen.add(ident);
      variants.push(ident);
    }
  }
  return variants;
}

function mapSqlType(
  rawType: string,
  colName: string,
  isPrimaryKey: boolean,
  enums: Map<string, string[]>,
): { type: ImportedFieldType; stateVariants?: string[] } {
  const cleanedType = rawType.trim().replace(/\s*\([^)]*\)/g, "").toLowerCase();
  const enumKey = unquoteIdent(rawType).toLowerCase();
  const enumVariants = enums.get(enumKey);
  if (enumVariants !== undefined && enumVariants.length >= 2) {
    return { type: "State", stateVariants: [...enumVariants] };
  }

  const lowerCol = colName.toLowerCase();
  if (
    cleanedType.includes("uuid") ||
    (isPrimaryKey && (lowerCol === "id" || lowerCol.endsWith("_id")))
  ) {
    return { type: "Id" };
  }
  if (
    /(?:^|\b)(?:int|integer|int2|int4|int8|bigint|smallint|tinyint|mediumint|serial|bigserial|smallserial|numeric|decimal|money)\b/.test(
      cleanedType,
    )
  ) {
    return { type: "Int" };
  }
  if (/(?:^|\b)(?:bool|boolean)\b/.test(cleanedType)) {
    return { type: "Bool" };
  }
  if (lowerCol === "id" || lowerCol.endsWith("_id") || lowerCol.endsWith("id")) {
    if (lowerCol === "id" || (lowerCol.endsWith("_id") && !isExternalStringIdColumn(colName))) {
      return { type: "Id" };
    }
  }
  return { type: "String" };
}

function extractSimpleCheckInvariant(
  expr: string,
  colToField: Map<string, string>,
): { fieldName: string; invariant: string } | undefined {
  const trimmed = expr.trim().replace(/^\((.*)\)$/, "$1").trim();
  const match = /^["`\[]?([a-zA-Z_][a-zA-Z0-9_]*)["`\]]?\s*(>=|<=|>|<|==|=|!=)\s*(-?\d+)$/.exec(
    trimmed,
  );
  if (match === null) {
    return undefined;
  }
  const rawCol = match[1]!;
  const rawOp = match[2]!;
  const num = match[3]!;
  const fieldName = colToField.get(rawCol.toLowerCase()) ?? toCamelIdentifier(rawCol);
  const op = rawOp === "=" ? "==" : rawOp;
  return { fieldName, invariant: `${fieldName} ${op} ${num}` };
}

function extractInCheckVariants(
  expr: string,
): { colName: string; variants: string[] } | undefined {
  const trimmed = expr.trim().replace(/^\((.*)\)$/, "$1").trim();
  const match = /^["`\[]?([a-zA-Z_][a-zA-Z0-9_]*)["`\]]?\s+(?:NOT\s+)?IN\s*\(([^)]+)\)$/i.exec(
    trimmed,
  );
  if (match === null || /\bNOT\s+IN\b/i.test(trimmed)) {
    return undefined;
  }
  const colName = match[1]!;
  const variants = parseSqlEnumVariants(match[2]!);
  if (variants.length < 2) {
    return undefined;
  }
  return { colName, variants };
}

function mapRlsAction(rawFor: string | undefined): ImportedRlsHint["action"][] {
  const normalized = (rawFor ?? "ALL").trim().toUpperCase();
  switch (normalized) {
    case "SELECT":
      return ["read"];
    case "INSERT":
      return ["create"];
    case "UPDATE":
      return ["write"];
    case "DELETE":
      return ["delete"];
    default:
      return ["read", "create", "write", "delete"];
  }
}

function findStatementSemicolon(input: string, startIdx: number): number {
  let inSingle = false;
  let inDouble = false;
  for (let i = startIdx; i < input.length; i += 1) {
    const ch = input[i]!;
    const next = input[i + 1];
    if (inSingle) {
      if (ch === "'" && next === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "$") {
      const tag = matchDollarQuoteTag(input, i);
      if (tag !== undefined) {
        const closeIdx = input.indexOf(tag, i + tag.length);
        if (closeIdx === -1) return -1;
        i = closeIdx + tag.length - 1;
      }
    } else if (ch === ";") {
      return i;
    }
  }
  return -1;
}

function parseSqlColumnItem(
  item: string,
  rawTable: string,
  modelName: string,
  enums: Map<string, string[]>,
  warnings: string[],
): { field: ImportedField; rawCol: string; targetTable?: string } | undefined {
  const colMatch =
    /^(["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s+([a-zA-Z_][a-zA-Z0-9_."`\s]*(?:\([^)]*\))?)(.*)$/s.exec(
      item.trim(),
    );
  if (colMatch === null) {
    return undefined;
  }

  const rawCol = unquoteIdent(colMatch[1]!);
  const rawTypeAndRest = `${colMatch[2]!} ${colMatch[3]!}`.trim();

  const stopKwMatch =
    /\b(NOT\s+NULL|NULL|DEFAULT|PRIMARY\s+KEY|UNIQUE|CHECK|REFERENCES|GENERATED|CONSTRAINT|COLLATE|AUTO_INCREMENT|AUTOINCREMENT)\b/i.exec(
      rawTypeAndRest,
    );
  const rawType =
    stopKwMatch !== null
      ? rawTypeAndRest.slice(0, stopKwMatch.index).trim()
      : rawTypeAndRest;
  const constraints =
    stopKwMatch !== null ? rawTypeAndRest.slice(stopKwMatch.index) : "";

  const isPrimaryKey = /\bPRIMARY\s+KEY\b/i.test(constraints);
  const isUnique = /\bUNIQUE\b/i.test(constraints) || isPrimaryKey;
  const isNotNull = /\bNOT\s+NULL\b/i.test(constraints) || isPrimaryKey;
  const fieldName = toCamelIdentifier(rawCol);
  const mapped = mapSqlType(rawType, rawCol, isPrimaryKey, enums);

  if (/\b(?:numeric|decimal|money)\b/i.test(rawType)) {
    warnings.push(
      `Mapped SQL '${rawType}' on '${rawTable}.${rawCol}' to Verdict 'Int'; consider integer minor units (e.g. cents).`,
    );
  }

  const field: ImportedField = {
    name: fieldName,
    originalName: rawCol,
    type: mapped.type,
    taints: classifyFieldTaints(rawCol),
    ...(mapped.stateVariants !== undefined
      ? { stateVariants: mapped.stateVariants }
      : {}),
    ...(isUnique ? { unique: true } : {}),
    ...(!isNotNull ? { nullable: true } : {}),
  };

  let targetTable: string | undefined;
  const inlineRefMatch =
    /\bREFERENCES\s+((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)/i.exec(
      constraints,
    );
  if (inlineRefMatch !== null) {
    field.type = "Id";
    targetTable = unquoteIdent(inlineRefMatch[1]!);
  }

  const inlineCheckMatch = /\bCHECK\s*\(/i.exec(constraints);
  if (inlineCheckMatch !== null) {
    const cOpen = inlineCheckMatch.index + inlineCheckMatch[0].length - 1;
    const cClose = findMatchingParen(constraints, cOpen);
    if (cClose !== -1) {
      const checkExpr = constraints.slice(cOpen + 1, cClose);
      const inState = extractInCheckVariants(checkExpr);
      if (inState !== undefined) {
        field.type = "State";
        field.stateVariants = inState.variants;
      } else {
        const inv = extractSimpleCheckInvariant(
          checkExpr,
          new Map([[rawCol.toLowerCase(), fieldName]]),
        );
        if (inv !== undefined) {
          field.invariant = inv.invariant;
        } else {
          warnings.push(
            `Skipped unsupported CHECK constraint on '${rawTable}.${rawCol}' (${modelName}): ${checkExpr.trim()}`,
          );
        }
      }
    }
  }

  return targetTable !== undefined
    ? { field, rawCol, targetTable }
    : { field, rawCol };
}

function applyTableConstraint(
  tc: string,
  rawTable: string,
  model: ImportedModel,
  colToField: Map<string, string>,
  fieldByName: Map<string, ImportedField>,
  pendingRefs: PendingTableRef[],
  warnings: string[],
): void {
  const fkMatch =
    /\bFOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)/i.exec(
      tc,
    );
  if (fkMatch !== null) {
    const fkCols = fkMatch[1]!.split(",").map((c) => unquoteIdent(c));
    const targetTable = unquoteIdent(fkMatch[2]!);
    if (fkCols.length === 1) {
      const fieldName = colToField.get(fkCols[0]!.toLowerCase());
      const field = fieldName !== undefined ? fieldByName.get(fieldName) : undefined;
      if (field !== undefined) {
        field.type = "Id";
        pendingRefs.push({ modelName: model.name, fieldName: field.name, targetTable });
      }
    }
  }

  const uniqueMatch = /\bUNIQUE\s*\(([^)]+)\)/i.exec(tc);
  if (uniqueMatch !== null) {
    const cols = uniqueMatch[1]!.split(",").map((c) => unquoteIdent(c));
    if (cols.length === 1) {
      const fieldName = colToField.get(cols[0]!.toLowerCase());
      const field = fieldName !== undefined ? fieldByName.get(fieldName) : undefined;
      if (field !== undefined) field.unique = true;
    }
  }

  const pkMatch = /\bPRIMARY\s+KEY\s*\(([^)]+)\)/i.exec(tc);
  if (pkMatch !== null) {
    const cols = pkMatch[1]!.split(",").map((c) => unquoteIdent(c));
    if (cols.length === 1) {
      const fieldName = colToField.get(cols[0]!.toLowerCase());
      const field = fieldName !== undefined ? fieldByName.get(fieldName) : undefined;
      if (field !== undefined) {
        field.type = "Id";
        field.unique = true;
        delete field.nullable;
      }
    }
  }

  const checkIdxMatch = /\bCHECK\s*\(/i.exec(tc);
  if (checkIdxMatch !== null) {
    const cOpen = checkIdxMatch.index + checkIdxMatch[0].length - 1;
    const cClose = findMatchingParen(tc, cOpen);
    if (cClose !== -1) {
      const checkExpr = tc.slice(cOpen + 1, cClose);
      const inState = extractInCheckVariants(checkExpr);
      if (inState !== undefined) {
        const fieldName = colToField.get(inState.colName.toLowerCase());
        const field = fieldName !== undefined ? fieldByName.get(fieldName) : undefined;
        if (field !== undefined) {
          field.type = "State";
          field.stateVariants = inState.variants;
        }
      } else {
        const inv = extractSimpleCheckInvariant(checkExpr, colToField);
        if (inv !== undefined) {
          const field = fieldByName.get(inv.fieldName);
          if (field !== undefined && field.invariant === undefined) {
            field.invariant = inv.invariant;
          }
        } else {
          warnings.push(
            `Skipped unsupported table CHECK constraint on '${rawTable}': ${checkExpr.trim()}`,
          );
        }
      }
    }
  }
}

export function importSqlDdl(sql: string, sourcePath?: string): AuditIR {
  const ir = emptyAuditIR();
  const clean = stripSqlComments(sql);
  const enums = new Map<string, string[]>();
  const droppedRlsPolicies: DroppedRlsPolicy[] = [];

  const enumRe =
    /CREATE\s+TYPE\s+((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s+AS\s+ENUM\s*\(([^)]+)\)/gi;
  let enumMatch: RegExpExecArray | null;
  while ((enumMatch = enumRe.exec(clean)) !== null) {
    const enumName = unquoteIdent(enumMatch[1]!);
    const variants = parseSqlEnumVariants(enumMatch[2]!);
    if (variants.length >= 2) {
      enums.set(enumName.toLowerCase(), variants);
    }
  }

  const tableNameToModelName = new Map<string, string>();
  const pendingRefs: PendingTableRef[] = [];

  const createTableRe =
    /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s*\(/gi;
  let tableMatch: RegExpExecArray | null;
  while ((tableMatch = createTableRe.exec(clean)) !== null) {
    const rawTable = unquoteIdent(tableMatch[1]!);
    const openIdx = tableMatch.index + tableMatch[0].length - 1;
    const closeIdx = findMatchingParen(clean, openIdx);
    if (closeIdx === -1) {
      ir.warnings.push(`Unclosed CREATE TABLE definition for '${rawTable}'.`);
      continue;
    }

    const modelName = toPascalIdentifier(rawTable, { singularize: true });
    tableNameToModelName.set(rawTable.toLowerCase(), modelName);
    tableNameToModelName.set(normalizeTableKey(rawTable), modelName);

    const body = clean.slice(openIdx + 1, closeIdx);
    const items = splitTopLevelCommas(body);
    const fields: ImportedField[] = [];
    const colToField = new Map<string, string>();
    const fieldByName = new Map<string, ImportedField>();
    const tableConstraints: string[] = [];

    for (const item of items) {
      const upper = item.trim().toUpperCase();
      if (
        upper.startsWith("PRIMARY KEY") ||
        upper.startsWith("FOREIGN KEY") ||
        upper.startsWith("UNIQUE") ||
        upper.startsWith("CHECK") ||
        upper.startsWith("CONSTRAINT") ||
        upper.startsWith("EXCLUDE")
      ) {
        tableConstraints.push(item.trim());
        continue;
      }

      const parsed = parseSqlColumnItem(item, rawTable, modelName, enums, ir.warnings);
      if (parsed === undefined) continue;

      if (parsed.targetTable !== undefined) {
        pendingRefs.push({
          modelName,
          fieldName: parsed.field.name,
          targetTable: parsed.targetTable,
        });
      }

      fields.push(parsed.field);
      colToField.set(parsed.rawCol.toLowerCase(), parsed.field.name);
      fieldByName.set(parsed.field.name, parsed.field);
    }

    const model: ImportedModel = {
      name: modelName,
      tableName: rawTable,
      fields,
      ...(sourcePath !== undefined ? { source: sourcePath } : {}),
    };

    for (const tc of tableConstraints) {
      applyTableConstraint(tc, rawTable, model, colToField, fieldByName, pendingRefs, ir.warnings);
    }

    ir.models.push(model);
  }

  const modelByName = new Map(ir.models.map((m) => [m.name, m]));

  const alterTableRe =
    /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s+/gi;
  let alterMatch: RegExpExecArray | null;
  while ((alterMatch = alterTableRe.exec(clean)) !== null) {
    const rawTable = unquoteIdent(alterMatch[1]!);
    const stmtStart = alterMatch.index + alterMatch[0].length;
    const semiIdx = findStatementSemicolon(clean, stmtStart);
    if (semiIdx === -1) continue;
    alterTableRe.lastIndex = semiIdx + 1;

    const actions = splitTopLevelCommas(clean.slice(stmtStart, semiIdx));
    const modelName =
      tableNameToModelName.get(rawTable.toLowerCase()) ??
      tableNameToModelName.get(normalizeTableKey(rawTable)) ??
      toPascalIdentifier(rawTable, { singularize: true });

    let model = modelByName.get(modelName);
    let colToField: Map<string, string>;
    let fieldByName: Map<string, ImportedField>;
    let mutated = false;

    const ensureModel = (): ImportedModel => {
      if (model === undefined) {
        model = {
          name: modelName,
          tableName: rawTable,
          fields: [],
          ...(sourcePath !== undefined ? { source: sourcePath } : {}),
        };
        ir.models.push(model);
        modelByName.set(modelName, model);
        tableNameToModelName.set(rawTable.toLowerCase(), modelName);
        tableNameToModelName.set(normalizeTableKey(rawTable), modelName);
      }
      return model;
    };

    colToField = new Map(
      (model?.fields ?? []).map((f) => [f.originalName.toLowerCase(), f.name]),
    );
    fieldByName = new Map((model?.fields ?? []).map((f) => [f.name, f]));

    for (const action of actions) {
      const trimmed = action.trim();
      const addConstraintMatch =
        /^ADD\s+(?:CONSTRAINT\s+(?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s+)?((?:FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|CHECK)\b.*)$/is.exec(
          trimmed,
        );
      if (addConstraintMatch !== null) {
        const targetModel = ensureModel();
        applyTableConstraint(
          addConstraintMatch[1]!,
          rawTable,
          targetModel,
          colToField,
          fieldByName,
          pendingRefs,
          ir.warnings,
        );
        mutated = true;
        continue;
      }

      const addColMatch =
        /^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.+)$/is.exec(trimmed);
      if (addColMatch === null) continue;

      const parsed = parseSqlColumnItem(
        addColMatch[1]!,
        rawTable,
        modelName,
        enums,
        ir.warnings,
      );
      if (parsed === undefined) continue;

      const targetModel = ensureModel();
      if (!fieldByName.has(parsed.field.name)) {
        targetModel.fields.push(parsed.field);
        colToField.set(parsed.rawCol.toLowerCase(), parsed.field.name);
        fieldByName.set(parsed.field.name, parsed.field);
      }
      if (parsed.targetTable !== undefined) {
        pendingRefs.push({
          modelName: targetModel.name,
          fieldName: parsed.field.name,
          targetTable: parsed.targetTable,
        });
      }
      mutated = true;
    }

    if (mutated && model !== undefined) {
      modelByName.set(model.name, model);
    }
  }

  const unresolvedRefs: PendingTableRef[] = [];
  for (const ref of pendingRefs) {
    const resolvedName =
      tableNameToModelName.get(ref.targetTable.toLowerCase()) ??
      tableNameToModelName.get(normalizeTableKey(ref.targetTable));
    if (resolvedName === undefined) {
      unresolvedRefs.push(ref);
      continue;
    }
    const model = modelByName.get(ref.modelName);
    const field = model?.fields.find((f) => f.name === ref.fieldName);
    if (field !== undefined) {
      field.refModel = resolvedName;
    }
  }
  if (unresolvedRefs.length > 0) {
    ir.pendingRefs = unresolvedRefs;
  }

  const indexRe =
    /CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?\S+\s+ON\s+((?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?)\s*(?:USING\s+\w+\s*)?\(([^)]+)\)/gi;
  let idxMatch: RegExpExecArray | null;
  while ((idxMatch = indexRe.exec(clean)) !== null) {
    const isUnique = idxMatch[1] !== undefined;
    const rawTable = unquoteIdent(idxMatch[2]!);
    const modelName =
      tableNameToModelName.get(rawTable.toLowerCase()) ??
      tableNameToModelName.get(normalizeTableKey(rawTable));
    const model = modelName !== undefined ? modelByName.get(modelName) : undefined;
    if (model === undefined) continue;
    const cols = idxMatch[3]!.split(",").map((c) => unquoteIdent(c.trim().split(/\s+/)[0] ?? ""));
    if (cols.length === 1) {
      const targetField = model.fields.find(
        (f) => f.originalName.toLowerCase() === cols[0]!.toLowerCase(),
      );
      if (targetField !== undefined) {
        if (isUnique) targetField.unique = true;
        else targetField.indexed = true;
      }
    }
  }

  const blanked = blankDollarQuotedBlocks(clean);
  const topStmtsForPolicy = splitTopLevelSqlStatements(blanked);
  let cleanForPolicies = clean;
  const expandedCreatedPolicies: Array<{ text: string; line: number }> = [];
  const expandedDroppedPolicies: Array<{ text: string }> = [];
  const maskChars = clean.split("");
  let maskedAny = false;

  for (const stmt of topStmtsForPolicy) {
    if (!/^DO\b/i.test(stmt.text)) continue;
    const rawStmt = clean.slice(stmt.start, stmt.end);
    const tagIdx = rawStmt.indexOf("$");
    if (tagIdx === -1) continue;
    const doBody = extractDollarQuotedBody(rawStmt);
    if (doBody === undefined) continue;
    const bodyOffsetInClean = (() => {
      const tag = matchDollarQuoteTag(clean, stmt.start + tagIdx);
      return tag !== undefined ? stmt.start + tagIdx + tag.length : -1;
    })();
    if (bodyOffsetInClean === -1) continue;

    const expanded = expandStaticDoPolicyStatements(doBody);
    if (expanded.consumedRanges.length === 0) continue;
    const doLine = lineNumberAt(clean, stmt.start);
    for (const c of expanded.created) {
      expandedCreatedPolicies.push({ text: c, line: doLine });
    }
    for (const d of expanded.dropped) {
      expandedDroppedPolicies.push({ text: d });
    }
    for (const [rStart, rEnd] of expanded.consumedRanges) {
      for (let k = bodyOffsetInClean + rStart; k < bodyOffsetInClean + rEnd && k < maskChars.length; k += 1) {
        if (maskChars[k] !== "\n") {
          maskChars[k] = " ";
        }
      }
      maskedAny = true;
    }
  }
  if (maskedAny) {
    cleanForPolicies = maskChars.join("");
  }

  for (const d of expandedDroppedPolicies) {
    const dropHead = /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?/i.exec(d.text);
    if (dropHead === null) continue;
    const parsed = parsePolicyNameAndTable(d.text.slice(dropHead[0].length).replace(/;\s*$/, ""));
    if (parsed === undefined) continue;
    droppedRlsPolicies.push({ tableName: parsed.tableName, policyName: parsed.policyName });
  }

  const noStringsForDrop = blankSingleQuotedLiterals(cleanForPolicies);
  const dropPolRe = /\bDROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?/gi;
  let dropMatch: RegExpExecArray | null;
  while ((dropMatch = dropPolRe.exec(noStringsForDrop)) !== null) {
    const stmtStart = dropMatch.index + dropMatch[0].length;
    const semiIdx = findStatementSemicolon(noStringsForDrop, stmtStart);
    if (semiIdx === -1) continue;
    dropPolRe.lastIndex = semiIdx + 1;

    const stmt = cleanForPolicies.slice(stmtStart, semiIdx);
    const parsed = parsePolicyNameAndTable(stmt);
    if (parsed === undefined) continue;
    droppedRlsPolicies.push({ tableName: parsed.tableName, policyName: parsed.policyName });
  }
  const dynDropPolRe = /\bEXECUTE\s+format\s*\(\s*'(DROP\s+POLICY\b(?:''|[^'])*)'/gi;
  let dynDropMatch: RegExpExecArray | null;
  while ((dynDropMatch = dynDropPolRe.exec(cleanForPolicies)) !== null) {
    const innerSql = dynDropMatch[1]!.replaceAll("''", "'");
    const dropHead = /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?/i.exec(innerSql);
    if (dropHead === null) continue;
    const parsed = parsePolicyNameAndTable(innerSql.slice(dropHead[0].length));
    if (parsed === undefined) continue;
    droppedRlsPolicies.push({ tableName: parsed.tableName, policyName: parsed.policyName });
  }
  if (droppedRlsPolicies.length > 0) {
    ir.droppedRlsPolicies = droppedRlsPolicies;
  }

  for (const c of expandedCreatedPolicies) {
    const createHead = /^CREATE\s+POLICY\b/i.exec(c.text);
    if (createHead === null) continue;
    parseCreatePolicyStmtText(
      c.text.slice(createHead[0].length).replace(/;\s*$/, ""),
      c.line,
      sourcePath,
      ir.rlsHints,
    );
  }

  const polStartRe = /\bCREATE\s+POLICY\b/gi;
  let polMatch: RegExpExecArray | null;
  while ((polMatch = polStartRe.exec(cleanForPolicies)) !== null) {
    const stmtStart = polMatch.index + polMatch[0].length;
    let semiIdx = -1;
    let inSingle = false;
    let inDouble = false;
    for (let i = stmtStart; i < cleanForPolicies.length; i += 1) {
      const ch = cleanForPolicies[i]!;
      const next = cleanForPolicies[i + 1];
      if (inSingle) {
        if (ch === "'" && next === "'") {
          i += 1;
          continue;
        }
        if (ch === "'") inSingle = false;
        continue;
      }
      if (inDouble) {
        if (ch === '"') inDouble = false;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
      } else if (ch === '"') {
        inDouble = true;
      } else if (ch === ";") {
        semiIdx = i;
        break;
      }
    }
    if (semiIdx === -1) {
      continue;
    }
    polStartRe.lastIndex = semiIdx + 1;

    const stmt = cleanForPolicies.slice(stmtStart, semiIdx);
    parseCreatePolicyStmtText(stmt, lineNumberAt(cleanForPolicies, polMatch.index), sourcePath, ir.rlsHints);
  }

  const { sqlFunctions, sqlPrivilegeOps } = parseSqlFunctionsAndPrivilegeOps(
    blanked,
    clean,
    sourcePath,
  );
  if (sqlFunctions.length > 0) {
    ir.sqlFunctions = sqlFunctions;
  }
  if (sqlPrivilegeOps.length > 0) {
    ir.sqlPrivilegeOps = sqlPrivilegeOps;
  }

  return ir;
}

const EMBEDDED_CREATE_TABLE_RE =
  /\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\.)?["`\[]?[a-zA-Z_][a-zA-Z0-9_]*["`\]]?\s*\(/i;
const EMBEDDED_EXTRA_DDL_RE =
  /\b(?:ALTER\s+TABLE\s+\S+\s+ADD\s+(?:COLUMN\s+)?|CREATE\s+(?:UNIQUE\s+)?INDEX\s+)/i;

function neutralizeTemplateInterpolations(raw: string): string {
  let out = "";
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === "$" && raw[i + 1] === "{") {
      let depth = 1;
      i += 2;
      while (i < raw.length && depth > 0) {
        if (raw[i] === "{") depth += 1;
        else if (raw[i] === "}") depth -= 1;
        i += 1;
      }
      out += "placeholder_ident";
      continue;
    }
    out += raw[i]!;
    i += 1;
  }
  return out;
}

export function extractEmbeddedSqlDdl(
  source: string,
  options?: { allowHashComments?: boolean },
): string {
  const allowHashComments = options?.allowHashComments ?? false;
  const literals: Array<{ text: string; isCreateTable: boolean; isExtraDdl: boolean }> = [];
  let hasCreateTable = false;
  let i = 0;
  const len = source.length;

  while (i < len) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < len && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < len && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    if (allowHashComments && ch === "#") {
      i += 1;
      while (i < len && source[i] !== "\n") i += 1;
      continue;
    }

    const isTripleDouble = ch === '"' && next === '"' && source[i + 2] === '"';
    const isTripleSingle = ch === "'" && next === "'" && source[i + 2] === "'";
    if (isTripleDouble || isTripleSingle) {
      const delim = isTripleDouble ? '"""' : "'''";
      i += 3;
      const start = i;
      while (i < len && !source.startsWith(delim, i)) {
        if (source[i] === "\\" && i + 1 < len) {
          i += 2;
          continue;
        }
        i += 1;
      }
      const body = source.slice(start, i);
      i += 3;
      const isCreateTable = EMBEDDED_CREATE_TABLE_RE.test(body);
      const isExtraDdl = !isCreateTable && EMBEDDED_EXTRA_DDL_RE.test(body);
      if (isCreateTable) hasCreateTable = true;
      if (isCreateTable || isExtraDdl) {
        literals.push({ text: body, isCreateTable, isExtraDdl });
      }
      continue;
    }

    if (ch === "`") {
      i += 1;
      const start = i;
      while (i < len && source[i] !== "`") {
        if (source[i] === "\\" && i + 1 < len) {
          i += 2;
          continue;
        }
        i += 1;
      }
      const body = neutralizeTemplateInterpolations(source.slice(start, i));
      i += 1;
      const isCreateTable = EMBEDDED_CREATE_TABLE_RE.test(body);
      const isExtraDdl = !isCreateTable && EMBEDDED_EXTRA_DDL_RE.test(body);
      if (isCreateTable) hasCreateTable = true;
      if (isCreateTable || isExtraDdl) {
        literals.push({ text: body, isCreateTable, isExtraDdl });
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      const start = i;
      while (i < len && source[i] !== quote && source[i] !== "\n") {
        if (source[i] === "\\" && i + 1 < len) {
          i += 2;
          continue;
        }
        i += 1;
      }
      const body = source.slice(start, i);
      if (source[i] === quote) i += 1;
      const isCreateTable = EMBEDDED_CREATE_TABLE_RE.test(body);
      const isExtraDdl = !isCreateTable && EMBEDDED_EXTRA_DDL_RE.test(body);
      if (isCreateTable) hasCreateTable = true;
      if (isCreateTable || isExtraDdl) {
        literals.push({ text: body, isCreateTable, isExtraDdl });
      }
      continue;
    }

    i += 1;
  }

  if (!hasCreateTable) {
    return "";
  }
  return literals
    .map((l) => l.text.trim())
    .filter((t) => t.length > 0)
    .join(";\n");
}

export function importEmbeddedSqlDdl(source: string, sourcePath?: string): AuditIR {
  const allowHashComments = sourcePath !== undefined && sourcePath.toLowerCase().endsWith(".py");
  const extracted = extractEmbeddedSqlDdl(source, { allowHashComments });
  if (extracted.length === 0) {
    return emptyAuditIR();
  }
  return importSqlDdl(extracted, sourcePath);
}
