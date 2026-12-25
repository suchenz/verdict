import type { Expr } from "./ast.js";
import type { SqlDialect } from "./codegen.js";
import { parse } from "./parser.js";
import {
  sha256Hex,
  type CanonicalField,
  type CanonicalModel,
  type CanonicalSpec,
  type SpecLockFile,
} from "./spec-lock.js";

export type MigrationOperationKind =
  | "create_table"
  | "drop_table"
  | "add_column"
  | "drop_column"
  | "alter_column"
  | "add_unique"
  | "drop_unique"
  | "add_index"
  | "drop_index"
  | "alter_invariant";

export interface MigrationOperation {
  kind: MigrationOperationKind;
  model: string;
  target: string;
  destructive: boolean;
  summary: string;
  sql: string | null;
  reason?: string;
}

export interface MigrateOptions {
  dialect?: SqlDialect;
  allowDestructive?: boolean;
}

export interface MigrationPlan {
  ok: boolean;
  dialect: SqlDialect;
  hasChanges: boolean;
  allowDestructive: boolean;
  operations: MigrationOperation[];
  destructiveOperations: MigrationOperation[];
  blockedReasons: string[];
  upSql: string;
  warnings: string[];
}

interface MappedColumnType {
  baseType: string;
  notNull: boolean;
  typeCheck?: string;
  safeDefault?: string;
}

interface FieldAnnotations {
  isUnique: boolean;
  isIndexed: boolean;
  refModel?: string;
}

interface ModelAnnotations {
  uniqueConstraints: string[][];
  indexes: string[][];
}

interface TranslatedInvariant {
  sql: string;
  onlySelf: boolean;
}

function cmpStr(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function quoteSqlIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function quoteSqlString(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function sanitizeSqlCommentLine(raw: string): string {
  return raw.replace(/[\r\n\u2028\u2029]+/g, " ").replaceAll("\0", "");
}

function verifyLockIntegrity(input: CanonicalSpec | SpecLockFile): string | null {
  if ("spec" in input) {
    if (sha256Hex(JSON.stringify(input.spec)) !== input.hash) {
      return "Spec lock hash mismatch: lock file integrity check failed.";
    }
  }
  return null;
}

function unwrapSpec(input: CanonicalSpec | SpecLockFile): CanonicalSpec {
  return "spec" in input ? input.spec : input;
}

function mapCanonicalType(
  typeStr: string,
  col: string,
  dialect: SqlDialect,
): MappedColumnType {
  if (typeStr === "Int") {
    return { baseType: "INTEGER", notNull: true, safeDefault: "0" };
  }
  if (typeStr === "Bool") {
    if (dialect === "postgres") {
      return { baseType: "BOOLEAN", notNull: true, safeDefault: "FALSE" };
    }
    return {
      baseType: "INTEGER",
      notNull: true,
      typeCheck: `CHECK (${col} IN (0, 1))`,
      safeDefault: "0",
    };
  }
  if (typeStr === "Id" || typeStr === "String") {
    return { baseType: "TEXT", notNull: true, safeDefault: "''" };
  }

  const stateMatch = /^State<(.+)>$/.exec(typeStr);
  if (stateMatch?.[1] !== undefined) {
    const variants = stateMatch[1]
      .split("|")
      .map((v) => v.trim())
      .filter((v) => v.length > 0);
    const result: MappedColumnType = {
      baseType: "TEXT",
      notNull: true,
      safeDefault: variants[0] !== undefined ? quoteSqlString(variants[0]) : "''",
    };
    if (variants.length > 0) {
      const allowed = variants.map(quoteSqlString).join(", ");
      result.typeCheck = `CHECK (${col} IN (${allowed}))`;
    }
    return result;
  }

  if (/^Option<(.+)>$/.test(typeStr)) {
    return { baseType: "TEXT", notNull: false };
  }

  return { baseType: "TEXT", notNull: true, safeDefault: "''" };
}

function parseFieldAnnotations(annotations: string[]): FieldAnnotations {
  let isUnique = false;
  let isIndexed = false;
  let refModel: string | undefined;

  for (const ann of annotations) {
    if (ann === "@unique") {
      isUnique = true;
      continue;
    }
    if (ann === "@index") {
      isIndexed = true;
      continue;
    }
    const refMatch = /^@ref\(([A-Za-z_][A-Za-z0-9_]*)\)$/.exec(ann);
    if (refMatch?.[1] !== undefined) {
      refModel = refMatch[1];
    }
  }

  return refModel !== undefined
    ? { isUnique, isIndexed, refModel }
    : { isUnique, isIndexed };
}

function parseColumnArrayArg(rawJson: string): string[] | undefined {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (
      Array.isArray(parsed) &&
      parsed.every((item): item is string => typeof item === "string")
    ) {
      return parsed;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function parseModelAnnotations(annotations: string[]): ModelAnnotations {
  const uniqueConstraints: string[][] = [];
  const indexes: string[][] = [];

  for (const ann of annotations) {
    const uniqueMatch = /^@unique\((\[.*\])\)$/.exec(ann);
    if (uniqueMatch?.[1] !== undefined) {
      const cols = parseColumnArrayArg(uniqueMatch[1]);
      if (cols !== undefined && cols.length > 0) {
        uniqueConstraints.push(cols);
      }
      continue;
    }
    const indexMatch = /^@index\((\[.*\])\)$/.exec(ann);
    if (indexMatch?.[1] !== undefined) {
      const cols = parseColumnArrayArg(indexMatch[1]);
      if (cols !== undefined && cols.length > 0) {
        indexes.push(cols);
      }
    }
  }

  return { uniqueConstraints, indexes };
}

function collectExprIdents(expr: Expr, out = new Set<string>()): Set<string> {
  switch (expr.kind) {
    case "IdentExpr":
      out.add(expr.name);
      return out;
    case "UnaryExpr":
      return collectExprIdents(expr.operand, out);
    case "BinaryExpr":
      collectExprIdents(expr.left, out);
      collectExprIdents(expr.right, out);
      return out;
    case "MemberExpr":
      return collectExprIdents(expr.object, out);
    case "IndexExpr":
      collectExprIdents(expr.object, out);
      collectExprIdents(expr.index, out);
      return out;
    case "CallExpr":
      collectExprIdents(expr.callee, out);
      for (const arg of expr.args) {
        collectExprIdents(arg, out);
      }
      return out;
    case "ListExpr":
      for (const elem of expr.elements) {
        collectExprIdents(elem, out);
      }
      return out;
    case "ObjectExpr":
      for (const prop of expr.properties) {
        collectExprIdents(prop.value, out);
      }
      return out;
    case "IntLit":
    case "StringLit":
    case "BoolLit":
    case "NullLit":
      return out;
  }
}

function emitSqlInvariant(
  expr: Expr,
  modelFieldNames: Set<string>,
  dialect: SqlDialect,
): string | undefined {
  switch (expr.kind) {
    case "IntLit":
      return String(expr.value);
    case "BoolLit":
      if (dialect === "postgres") {
        return expr.value ? "TRUE" : "FALSE";
      }
      return expr.value ? "1" : "0";
    case "StringLit":
      return quoteSqlString(expr.value);
    case "IdentExpr":
      if (!modelFieldNames.has(expr.name)) {
        return undefined;
      }
      return quoteSqlIdent(expr.name);
    case "UnaryExpr": {
      const inner = emitSqlInvariant(expr.operand, modelFieldNames, dialect);
      if (inner === undefined) {
        return undefined;
      }
      if (expr.op === "!") {
        return `(NOT (${inner}))`;
      }
      return `(-(${inner}))`;
    }
    case "BinaryExpr": {
      const left = emitSqlInvariant(expr.left, modelFieldNames, dialect);
      const right = emitSqlInvariant(expr.right, modelFieldNames, dialect);
      if (left === undefined || right === undefined) {
        return undefined;
      }
      let sqlOp: string;
      switch (expr.op) {
        case "&&":
          sqlOp = "AND";
          break;
        case "||":
          sqlOp = "OR";
          break;
        case "==":
          sqlOp = "=";
          break;
        case "!=":
          sqlOp = "<>";
          break;
        case "<":
        case "<=":
        case ">":
        case ">=":
        case "+":
        case "-":
        case "*":
        case "/":
          sqlOp = expr.op;
          break;
      }
      return `(${left} ${sqlOp} ${right})`;
    }
    case "NullLit":
    case "MemberExpr":
    case "CallExpr":
    case "IndexExpr":
    case "ListExpr":
    case "ObjectExpr":
      return undefined;
  }
}

function translateInvariant(
  invariant: string | null,
  fieldName: string,
  modelFieldNames: Set<string>,
  dialect: SqlDialect,
): TranslatedInvariant | undefined {
  if (invariant === null) {
    return undefined;
  }
  const wrapped = `policy _M.read(a, r) { ${invariant} }`;
  const parsed = parse(wrapped, "migrate.vrd");
  if (parsed.diagnostics.some((d) => d.severity === "error")) {
    return undefined;
  }
  const decl = parsed.program.declarations[0];
  if (decl === undefined || decl.kind !== "PolicyDecl") {
    return undefined;
  }
  const sqlCheck = emitSqlInvariant(decl.body, modelFieldNames, dialect);
  if (sqlCheck === undefined) {
    return undefined;
  }
  const checkExpr =
    sqlCheck.startsWith("(") && sqlCheck.endsWith(")")
      ? sqlCheck
      : `(${sqlCheck})`;
  const refs = collectExprIdents(decl.body);
  const onlySelf = refs.size === 0 || (refs.size === 1 && refs.has(fieldName));
  return { sql: `CHECK ${checkExpr}`, onlySelf };
}

function indexName(modelName: string, cols: string[]): string {
  return `idx_${modelName}_${cols.join("_")}`;
}

function uniqueIndexName(modelName: string, cols: string[]): string {
  return `uniq_${modelName}_${cols.join("_")}`;
}

function dedupColLists(lists: string[][]): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const cols of lists) {
    const key = cols.join("\0");
    if (!map.has(key)) {
      map.set(key, cols);
    }
  }
  return map;
}

function sortedFields(model: CanonicalModel): CanonicalField[] {
  return [...model.fields].sort((a, b) => cmpStr(a.name, b.name));
}

function emitCreateTableOps(
  model: CanonicalModel,
  dialect: SqlDialect,
): MigrationOperation[] {
  const ops: MigrationOperation[] = [];
  const fields = sortedFields(model);
  const modelFieldNames = new Set(fields.map((f) => f.name));
  const modelAnn = parseModelAnnotations(model.annotations);
  const clauses: string[] = [];
  const tableConstraints: string[] = [];
  const indexCols: string[][] = [];

  for (const field of fields) {
    const col = quoteSqlIdent(field.name);
    const ann = parseFieldAnnotations(field.annotations);
    const parts: string[] = [col];

    if (field.name === "id") {
      if (field.type === "Int") {
        parts.push("INTEGER PRIMARY KEY");
      } else {
        parts.push("TEXT PRIMARY KEY");
      }
    } else {
      const mapped = mapCanonicalType(field.type, col, dialect);
      parts.push(
        mapped.notNull ? `${mapped.baseType} NOT NULL` : mapped.baseType,
      );
      if (ann.isUnique) {
        parts.push("UNIQUE");
      }
      if (mapped.typeCheck !== undefined) {
        parts.push(mapped.typeCheck);
      }
    }

    const inv = translateInvariant(
      field.invariant,
      field.name,
      modelFieldNames,
      dialect,
    );
    if (inv !== undefined) {
      if (inv.onlySelf) {
        parts.push(inv.sql);
      } else {
        tableConstraints.push(inv.sql);
      }
    }

    clauses.push(parts.join(" "));

    if (ann.refModel !== undefined) {
      tableConstraints.push(
        `FOREIGN KEY (${col}) REFERENCES ${quoteSqlIdent(ann.refModel)}("id")`,
      );
    }

    if (ann.isIndexed) {
      indexCols.push([field.name]);
    }
  }

  const uniqueMap = dedupColLists(modelAnn.uniqueConstraints);
  for (const cols of uniqueMap.values()) {
    tableConstraints.push(`UNIQUE (${cols.map(quoteSqlIdent).join(", ")})`);
  }

  const allClauses = [...clauses, ...tableConstraints];
  const body = allClauses.map((c) => `  ${c}`).join(",\n");
  ops.push({
    kind: "create_table",
    model: model.name,
    target: model.name,
    destructive: false,
    summary: `Create table '${model.name}'`,
    sql: `CREATE TABLE IF NOT EXISTS ${quoteSqlIdent(model.name)} (\n${body}\n);`,
  });

  const indexMap = dedupColLists([...indexCols, ...modelAnn.indexes]);
  for (const cols of indexMap.values()) {
    const idx = indexName(model.name, cols);
    const colList = cols.map(quoteSqlIdent).join(", ");
    ops.push({
      kind: "add_index",
      model: model.name,
      target: idx,
      destructive: false,
      summary: `Create index '${idx}' on '${model.name}' (${cols.join(", ")})`,
      sql: `CREATE INDEX IF NOT EXISTS ${quoteSqlIdent(idx)} ON ${quoteSqlIdent(model.name)} (${colList});`,
    });
  }

  return ops;
}

function diffExistingModel(
  fromModel: CanonicalModel,
  toModel: CanonicalModel,
  dialect: SqlDialect,
  operations: MigrationOperation[],
  warnings: string[],
): void {
  const table = quoteSqlIdent(toModel.name);
  const fromFields = new Map(fromModel.fields.map((f) => [f.name, f]));
  const toFields = new Map(toModel.fields.map((f) => [f.name, f]));
  const toFieldNames = new Set(toFields.keys());
  const allFieldNames = [
    ...new Set([...fromFields.keys(), ...toFields.keys()]),
  ].sort(cmpStr);

  const emittedUniqueKeys = new Set<string>();
  const emittedIndexKeys = new Set<string>();

  for (const fieldName of allFieldNames) {
    const fromField = fromFields.get(fieldName);
    const toField = toFields.get(fieldName);
    const col = quoteSqlIdent(fieldName);

    if (fromField === undefined && toField !== undefined) {
      const mapped = mapCanonicalType(toField.type, col, dialect);
      const ann = parseFieldAnnotations(toField.annotations);
      const inv = translateInvariant(
        toField.invariant,
        fieldName,
        toFieldNames,
        dialect,
      );

      const parts = [col, mapped.baseType];
      if (mapped.notNull) {
        const defaultVal = mapped.safeDefault ?? "''";
        parts.push("NOT NULL", "DEFAULT", defaultVal);
        warnings.push(
          `Added NOT NULL column '${toModel.name}.${fieldName}' with default ${defaultVal}; backfill existing rows if needed.`,
        );
      }
      if (mapped.typeCheck !== undefined) {
        parts.push(mapped.typeCheck);
      }
      if (inv !== undefined) {
        if (inv.onlySelf) {
          parts.push(inv.sql);
        } else {
          warnings.push(
            `Skipped multi-column invariant '${toField.invariant}' on added column '${toModel.name}.${fieldName}'; enforce via manual migration.`,
          );
        }
      }

      operations.push({
        kind: "add_column",
        model: toModel.name,
        target: fieldName,
        destructive: false,
        summary: `Add column '${toModel.name}.${fieldName}' (${toField.type})`,
        sql: `ALTER TABLE ${table} ADD COLUMN ${parts.join(" ")};`,
      });

      if (ann.isUnique) {
        const uniq = uniqueIndexName(toModel.name, [fieldName]);
        emittedUniqueKeys.add(fieldName);
        if (mapped.notNull) {
          const defaultVal = mapped.safeDefault ?? "''";
          warnings.push(
            `Added @unique on NOT NULL column '${toModel.name}.${fieldName}'; existing rows sharing default ${defaultVal} may fail index creation.`,
          );
        }
        operations.push({
          kind: "add_unique",
          model: toModel.name,
          target: uniq,
          destructive: false,
          summary: `Add unique index '${uniq}' on '${toModel.name}.${fieldName}'`,
          sql: `CREATE UNIQUE INDEX IF NOT EXISTS ${quoteSqlIdent(uniq)} ON ${table} (${col});`,
        });
      }

      if (ann.isIndexed) {
        const idx = indexName(toModel.name, [fieldName]);
        emittedIndexKeys.add(fieldName);
        operations.push({
          kind: "add_index",
          model: toModel.name,
          target: idx,
          destructive: false,
          summary: `Create index '${idx}' on '${toModel.name}.${fieldName}'`,
          sql: `CREATE INDEX IF NOT EXISTS ${quoteSqlIdent(idx)} ON ${table} (${col});`,
        });
      }
      continue;
    }

    if (fromField !== undefined && toField === undefined) {
      operations.push({
        kind: "drop_column",
        model: toModel.name,
        target: fieldName,
        destructive: true,
        summary: `Drop column '${toModel.name}.${fieldName}'`,
        sql: `ALTER TABLE ${table} DROP COLUMN ${col};`,
        reason: `Dropping column '${toModel.name}.${fieldName}' permanently deletes column data.`,
      });
      continue;
    }

    if (fromField !== undefined && toField !== undefined) {
      if (fromField.type !== toField.type) {
        operations.push({
          kind: "alter_column",
          model: toModel.name,
          target: fieldName,
          destructive: true,
          summary: `Alter column '${toModel.name}.${fieldName}' type from '${fromField.type}' to '${toField.type}'`,
          sql: null,
          reason: `Column '${toModel.name}.${fieldName}' type changed from '${fromField.type}' to '${toField.type}'; requires manual migration and data verification.`,
        });
      }

      const fromInv = fromField.invariant ?? null;
      const toInv = toField.invariant ?? null;
      if (fromInv !== toInv) {
        operations.push({
          kind: "alter_invariant",
          model: toModel.name,
          target: fieldName,
          destructive: true,
          summary: `Alter invariant on '${toModel.name}.${fieldName}' from '${fromInv ?? "none"}' to '${toInv ?? "none"}'`,
          sql: null,
          reason: `Invariant on '${toModel.name}.${fieldName}' changed from '${fromInv ?? "none"}' to '${toInv ?? "none"}'; requires manual CHECK constraint update.`,
        });
      }

      const fromAnn = parseFieldAnnotations(fromField.annotations);
      const toAnn = parseFieldAnnotations(toField.annotations);

      if (fromAnn.refModel !== toAnn.refModel) {
        operations.push({
          kind: "alter_column",
          model: toModel.name,
          target: fieldName,
          destructive: true,
          summary: `Alter foreign key reference on '${toModel.name}.${fieldName}' from '${fromAnn.refModel ?? "none"}' to '${toAnn.refModel ?? "none"}'`,
          sql: null,
          reason: `Foreign key @ref on '${toModel.name}.${fieldName}' changed from '${fromAnn.refModel ?? "none"}' to '${toAnn.refModel ?? "none"}'; requires manual migration and referential integrity check.`,
        });
      }

      if (!fromAnn.isUnique && toAnn.isUnique) {
        const uniq = uniqueIndexName(toModel.name, [fieldName]);
        emittedUniqueKeys.add(fieldName);
        operations.push({
          kind: "add_unique",
          model: toModel.name,
          target: uniq,
          destructive: false,
          summary: `Add unique index '${uniq}' on '${toModel.name}.${fieldName}'`,
          sql: `CREATE UNIQUE INDEX IF NOT EXISTS ${quoteSqlIdent(uniq)} ON ${table} (${col});`,
        });
      } else if (fromAnn.isUnique && !toAnn.isUnique) {
        const uniq = uniqueIndexName(toModel.name, [fieldName]);
        emittedUniqueKeys.add(fieldName);
        operations.push({
          kind: "drop_unique",
          model: toModel.name,
          target: uniq,
          destructive: true,
          summary: `Drop unique index '${uniq}' on '${toModel.name}.${fieldName}'`,
          sql: `DROP INDEX IF EXISTS ${quoteSqlIdent(uniq)};`,
          reason: `Removing @unique on '${toModel.name}.${fieldName}' weakens uniqueness enforcement.`,
        });
      }

      if (!fromAnn.isIndexed && toAnn.isIndexed) {
        const idx = indexName(toModel.name, [fieldName]);
        emittedIndexKeys.add(fieldName);
        operations.push({
          kind: "add_index",
          model: toModel.name,
          target: idx,
          destructive: false,
          summary: `Create index '${idx}' on '${toModel.name}.${fieldName}'`,
          sql: `CREATE INDEX IF NOT EXISTS ${quoteSqlIdent(idx)} ON ${table} (${col});`,
        });
      } else if (fromAnn.isIndexed && !toAnn.isIndexed) {
        const idx = indexName(toModel.name, [fieldName]);
        emittedIndexKeys.add(fieldName);
        operations.push({
          kind: "drop_index",
          model: toModel.name,
          target: idx,
          destructive: true,
          summary: `Drop index '${idx}' on '${toModel.name}.${fieldName}'`,
          sql: `DROP INDEX IF EXISTS ${quoteSqlIdent(idx)};`,
          reason: `Removing @index on '${toModel.name}.${fieldName}' drops database index.`,
        });
      }
    }
  }

  const fromModelAnn = parseModelAnnotations(fromModel.annotations);
  const toModelAnn = parseModelAnnotations(toModel.annotations);

  const fromUniques = dedupColLists(fromModelAnn.uniqueConstraints);
  const toUniques = dedupColLists(toModelAnn.uniqueConstraints);
  const allUniqueKeys = [
    ...new Set([...fromUniques.keys(), ...toUniques.keys()]),
  ].sort(cmpStr);

  for (const key of allUniqueKeys) {
    if (emittedUniqueKeys.has(key)) {
      continue;
    }
    const fromCols = fromUniques.get(key);
    const toCols = toUniques.get(key);
    if (fromCols === undefined && toCols !== undefined) {
      const uniq = uniqueIndexName(toModel.name, toCols);
      const colList = toCols.map(quoteSqlIdent).join(", ");
      operations.push({
        kind: "add_unique",
        model: toModel.name,
        target: uniq,
        destructive: false,
        summary: `Add unique index '${uniq}' on '${toModel.name}' (${toCols.join(", ")})`,
        sql: `CREATE UNIQUE INDEX IF NOT EXISTS ${quoteSqlIdent(uniq)} ON ${table} (${colList});`,
      });
    } else if (fromCols !== undefined && toCols === undefined) {
      const uniq = uniqueIndexName(toModel.name, fromCols);
      operations.push({
        kind: "drop_unique",
        model: toModel.name,
        target: uniq,
        destructive: true,
        summary: `Drop unique index '${uniq}' on '${toModel.name}' (${fromCols.join(", ")})`,
        sql: `DROP INDEX IF EXISTS ${quoteSqlIdent(uniq)};`,
        reason: `Removing @unique([${fromCols.map((c) => `"${c}"`).join(", ")}]) on '${toModel.name}' weakens uniqueness enforcement.`,
      });
    }
  }

  const fromIndexes = dedupColLists(fromModelAnn.indexes);
  const toIndexes = dedupColLists(toModelAnn.indexes);
  const allIndexKeys = [
    ...new Set([...fromIndexes.keys(), ...toIndexes.keys()]),
  ].sort(cmpStr);

  for (const key of allIndexKeys) {
    if (emittedIndexKeys.has(key)) {
      continue;
    }
    const fromCols = fromIndexes.get(key);
    const toCols = toIndexes.get(key);
    if (fromCols === undefined && toCols !== undefined) {
      const idx = indexName(toModel.name, toCols);
      const colList = toCols.map(quoteSqlIdent).join(", ");
      operations.push({
        kind: "add_index",
        model: toModel.name,
        target: idx,
        destructive: false,
        summary: `Create index '${idx}' on '${toModel.name}' (${toCols.join(", ")})`,
        sql: `CREATE INDEX IF NOT EXISTS ${quoteSqlIdent(idx)} ON ${table} (${colList});`,
      });
    } else if (fromCols !== undefined && toCols === undefined) {
      const idx = indexName(toModel.name, fromCols);
      operations.push({
        kind: "drop_index",
        model: toModel.name,
        target: idx,
        destructive: true,
        summary: `Drop index '${idx}' on '${toModel.name}' (${fromCols.join(", ")})`,
        sql: `DROP INDEX IF EXISTS ${quoteSqlIdent(idx)};`,
        reason: `Removing @index([${fromCols.map((c) => `"${c}"`).join(", ")}]) on '${toModel.name}' drops database index.`,
      });
    }
  }
}

export function diffSpecMigrations(
  fromSpec: CanonicalSpec | SpecLockFile | null,
  toSpec: CanonicalSpec | SpecLockFile,
  options?: MigrateOptions,
): MigrationPlan {
  const dialect: SqlDialect = options?.dialect ?? "sqlite";
  const allowDestructive = options?.allowDestructive ?? false;

  const integrityError =
    (fromSpec !== null ? verifyLockIntegrity(fromSpec) : null) ??
    verifyLockIntegrity(toSpec);
  if (integrityError !== null) {
    return {
      ok: false,
      dialect,
      hasChanges: false,
      allowDestructive,
      operations: [],
      destructiveOperations: [],
      blockedReasons: [integrityError],
      upSql: "",
      warnings: [],
    };
  }

  const dupErrors: string[] = [];
  const checkDuplicateNames = (
    spec: CanonicalSpec,
    label: string,
  ): void => {
    const seenModels = new Set<string>();
    for (const model of spec.models) {
      if (seenModels.has(model.name)) {
        dupErrors.push(`Duplicate model '${model.name}' in ${label} spec.`);
      }
      seenModels.add(model.name);
      const seenFields = new Set<string>();
      for (const field of model.fields) {
        if (seenFields.has(field.name)) {
          dupErrors.push(
            `Duplicate field '${model.name}.${field.name}' in ${label} spec.`,
          );
        }
        seenFields.add(field.name);
      }
    }
  };
  if (fromSpec !== null) {
    checkDuplicateNames(unwrapSpec(fromSpec), "from");
  }
  checkDuplicateNames(unwrapSpec(toSpec), "to");
  if (dupErrors.length > 0) {
    return {
      ok: false,
      dialect,
      hasChanges: false,
      allowDestructive,
      operations: [],
      destructiveOperations: [],
      blockedReasons: dupErrors,
      upSql: "",
      warnings: [],
    };
  }

  const fromModels = new Map(
    fromSpec !== null ? unwrapSpec(fromSpec).models.map((m) => [m.name, m]) : [],
  );
  const toModels = new Map(unwrapSpec(toSpec).models.map((m) => [m.name, m]));
  const allModelNames = [
    ...new Set([...fromModels.keys(), ...toModels.keys()]),
  ].sort(cmpStr);

  const operations: MigrationOperation[] = [];
  const warnings: string[] = [];

  for (const modelName of allModelNames) {
    const fromModel = fromModels.get(modelName);
    const toModel = toModels.get(modelName);

    if (fromModel === undefined && toModel !== undefined) {
      operations.push(...emitCreateTableOps(toModel, dialect));
      continue;
    }

    if (fromModel !== undefined && toModel === undefined) {
      operations.push({
        kind: "drop_table",
        model: modelName,
        target: modelName,
        destructive: true,
        summary: `Drop table '${modelName}'`,
        sql: `DROP TABLE IF EXISTS ${quoteSqlIdent(modelName)};`,
        reason: `Dropping table '${modelName}' permanently deletes all rows.`,
      });
      continue;
    }

    if (fromModel !== undefined && toModel !== undefined) {
      diffExistingModel(fromModel, toModel, dialect, operations, warnings);
    }
  }

  const destructiveOperations = operations.filter((op) => op.destructive);
  const blockedReasons = allowDestructive
    ? []
    : destructiveOperations.map((op) => op.reason ?? op.summary);
  const ok = blockedReasons.length === 0;
  const hasChanges = operations.length > 0;

  let upSql = "";
  if (ok && hasChanges) {
    const lines = ["BEGIN;"];
    for (const op of operations) {
      if (op.sql !== null) {
        lines.push(op.sql);
      } else {
        lines.push(`-- MANUAL MIGRATION REQUIRED: ${sanitizeSqlCommentLine(op.summary)}`);
      }
    }
    lines.push("COMMIT;");
    upSql = `${lines.join("\n")}\n`;
  }

  return {
    ok,
    dialect,
    hasChanges,
    allowDestructive,
    operations,
    destructiveOperations,
    blockedReasons,
    upSql,
    warnings,
  };
}
