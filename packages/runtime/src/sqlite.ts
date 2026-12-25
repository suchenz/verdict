import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import {
  VerdictHttpError,
  matchesWriteConditions,
  validateIncrementDeltas,
  validateListOptions,
  type AgentBudgetStore,
  type ApprovalStore,
  type ColumnCondition,
  type CreateRecordInput,
  type IdempotencyEntry,
  type IdempotencyStore,
  type ListOptions,
  type RateLimiter,
  type VerdictDbAdapter,
  type VerdictDbTable,
  type WriteConditionOptions,
} from "./index.js";

export interface SqliteDbOptions {
  schemaSql?: string;
  tables: Record<string, readonly string[]>;
  booleanColumns?: Record<string, readonly string[]>;
  foreignKeys?: boolean;
}

export interface SqliteVerdictDb extends VerdictDbAdapter {
  readonly db: DatabaseSync;
  transaction<R>(fn: (txDb: VerdictDbAdapter) => Promise<R> | R): Promise<R>;
  close(): void;
}

const VALID_STORE_TABLE_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function validateStoreTableName(name: string): string {
  if (!VALID_STORE_TABLE_RE.test(name)) {
    throw new VerdictHttpError(400, `Invalid store table name: ${name}`);
  }
  return name;
}

function resolveSqliteHandle(dbOrFilename: DatabaseSync | string): {
  db: DatabaseSync;
  owned: boolean;
} {
  if (typeof dbOrFilename === "string") {
    return { db: new DatabaseSync(dbOrFilename), owned: true };
  }
  return { db: dbOrFilename, owned: false };
}

let spCounter = 0;

function runSqliteAtomic<R>(db: DatabaseSync, fn: () => R): R {
  if (!db.isTransaction) {
    db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      db.exec("COMMIT;");
      return result;
    } catch (err) {
      if (db.isTransaction) {
        try {
          db.exec("ROLLBACK;");
        } catch {
          // Preserve original error
        }
      }
      throw err;
    }
  }
  const spName = quoteIdent(`__verdict_store_sp_${++spCounter}`);
  db.exec(`SAVEPOINT ${spName};`);
  try {
    const result = fn();
    db.exec(`RELEASE SAVEPOINT ${spName};`);
    return result;
  } catch (err) {
    if (db.isTransaction) {
      try {
        db.exec(`ROLLBACK TO SAVEPOINT ${spName};`);
        db.exec(`RELEASE SAVEPOINT ${spName};`);
      } catch {
        // Preserve original error
      }
    }
    throw err;
  }
}

function quoteIdent(ident: string): string {
  return `"${ident.replaceAll('"', '""')}"`;
}

function toSqlValue(value: unknown): SQLInputValue {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value === "boolean") {
    return value ? 1 : 0;
  }
  if (
    typeof value === "number" ||
    typeof value === "bigint" ||
    typeof value === "string"
  ) {
    return value;
  }
  if (value instanceof Uint8Array || value instanceof DataView) {
    return value;
  }
  return JSON.stringify(value);
}

function decodeRow<T>(
  raw: Record<string, unknown>,
  boolCols: ReadonlySet<string> | undefined,
): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (boolCols !== undefined && boolCols.has(k) && v !== null) {
      out[k] = v === 1 || v === true;
    } else {
      out[k] = v;
    }
  }
  return out as T;
}

export function createSqliteDb(
  filename: string,
  options: SqliteDbOptions,
): SqliteVerdictDb {
  const db = new DatabaseSync(filename);

  if (options.foreignKeys !== false) {
    db.exec("PRAGMA foreign_keys = ON;");
  }
  if (options.schemaSql !== undefined && options.schemaSql.trim().length > 0) {
    db.exec(options.schemaSql);
  }

  const tableColumns = new Map<string, ReadonlySet<string>>();
  for (const [tableName, cols] of Object.entries(options.tables)) {
    tableColumns.set(tableName, new Set(cols));
  }

  const tableBoolCols = new Map<string, ReadonlySet<string>>();
  if (options.booleanColumns !== undefined) {
    for (const [tableName, cols] of Object.entries(options.booleanColumns)) {
      tableBoolCols.set(tableName, new Set(cols));
    }
  }

  function assertValidTable(name: string): ReadonlySet<string> {
    const cols = tableColumns.get(name);
    if (cols === undefined) {
      throw new VerdictHttpError(400, `Unknown table: ${name}`);
    }
    return cols;
  }

  function assertValidColumn(
    tableName: string,
    cols: ReadonlySet<string>,
    col: string,
  ): void {
    if (!cols.has(col)) {
      throw new VerdictHttpError(
        400,
        `Unknown column '${col}' on table '${tableName}'`,
      );
    }
  }

  function readRowById<T>(
    tableName: string,
    quotedTable: string,
    boolCols: ReadonlySet<string> | undefined,
    id: string,
  ): T | null {
    const stmt = db.prepare(`SELECT * FROM ${quotedTable} WHERE "id" = ?`);
    const raw = stmt.get(id);
    if (raw === undefined) {
      return null;
    }
    return decodeRow<T>(raw as Record<string, unknown>, boolCols);
  }

  function buildWhereConditions(
    tableName: string,
    cols: ReadonlySet<string>,
    where: Record<string, ColumnCondition> | undefined,
  ): { clauses: string[]; params: SQLInputValue[]; alwaysFalse: boolean } {
    const clauses: string[] = [];
    const params: SQLInputValue[] = [];
    if (where === undefined) {
      return { clauses, params, alwaysFalse: false };
    }
    for (const [key, cond] of Object.entries(where)) {
      assertValidColumn(tableName, cols, key);
      if (typeof cond !== "object" || cond === null || Array.isArray(cond)) {
        throw new VerdictHttpError(400, "Invalid write condition");
      }
      const hasEq = Object.hasOwn(cond, "eq");
      const hasIn = Object.hasOwn(cond, "in");
      if (hasEq === hasIn) {
        throw new VerdictHttpError(400, "Invalid write condition");
      }
      if (hasEq) {
        const eqVal = (cond as { eq: unknown }).eq;
        if (eqVal === null) {
          clauses.push(`${quoteIdent(key)} IS NULL`);
        } else {
          clauses.push(`${quoteIdent(key)} = ?`);
          params.push(toSqlValue(eqVal));
        }
      } else {
        const inVals = (cond as { in: unknown }).in;
        if (!Array.isArray(inVals)) {
          throw new VerdictHttpError(400, "Invalid write condition");
        }
        if (inVals.length === 0) {
          return { clauses: [], params: [], alwaysFalse: true };
        }
        const placeholders = inVals.map(() => "?").join(", ");
        clauses.push(`${quoteIdent(key)} IN (${placeholders})`);
        for (const val of inVals) {
          params.push(toSqlValue(val));
        }
      }
    }
    return { clauses, params, alwaysFalse: false };
  }

  let txTail: Promise<void> = Promise.resolve();
  let txDepth = 0;

  function createTxAdapter(): VerdictDbAdapter {
    return {
      table: adapter.table,
      async transaction<R>(
        fn: (txDb: VerdictDbAdapter) => Promise<R> | R,
      ): Promise<R> {
        if (txDepth > 0) {
          const spName = quoteIdent(`__verdict_tx_sp_${++spCounter}`);
          db.exec(`SAVEPOINT ${spName};`);
          txDepth += 1;
          try {
            const result = await fn(createTxAdapter());
            db.exec(`RELEASE SAVEPOINT ${spName};`);
            return result;
          } catch (err) {
            if (db.isTransaction) {
              try {
                db.exec(`ROLLBACK TO SAVEPOINT ${spName};`);
                db.exec(`RELEASE SAVEPOINT ${spName};`);
              } catch {
                // Preserve original error
              }
            }
            throw err;
          } finally {
            txDepth -= 1;
          }
        }
        return adapter.transaction(fn);
      },
    };
  }

  const adapter: SqliteVerdictDb = {
    db,
    table<T extends object = Record<string, unknown>>(
      name: string,
    ): VerdictDbTable<T> {
      const cols = assertValidTable(name);
      const boolCols = tableBoolCols.get(name);
      const quotedTable = quoteIdent(name);

      return {
        async get(id: string): Promise<T> {
          assertValidColumn(name, cols, "id");
          const row = readRowById<T>(name, quotedTable, boolCols, id);
          if (row === null) {
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          return row;
        },
        async find(id: string): Promise<T | null> {
          assertValidColumn(name, cols, "id");
          return readRowById<T>(name, quotedTable, boolCols, id);
        },
        async findFirst(filter?: Record<string, unknown>): Promise<T | null> {
          const clauses: string[] = [];
          const params: SQLInputValue[] = [];
          if (filter !== undefined) {
            for (const [key, value] of Object.entries(filter)) {
              assertValidColumn(name, cols, key);
              if (value === null) {
                clauses.push(`${quoteIdent(key)} IS NULL`);
              } else {
                clauses.push(`${quoteIdent(key)} = ?`);
                params.push(toSqlValue(value));
              }
            }
          }
          const whereSql =
            clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
          const stmt = db.prepare(
            `SELECT * FROM ${quotedTable}${whereSql} LIMIT 1`,
          );
          const raw = stmt.get(...params);
          if (raw === undefined) {
            return null;
          }
          return decodeRow<T>(raw as Record<string, unknown>, boolCols);
        },
        async list(
          filter?: Record<string, unknown>,
          options?: ListOptions,
        ): Promise<T[]> {
          const { limit, offset, orderBy } = validateListOptions(options);
          const clauses: string[] = [];
          const params: SQLInputValue[] = [];
          if (filter !== undefined) {
            for (const [key, value] of Object.entries(filter)) {
              assertValidColumn(name, cols, key);
              if (value === null) {
                clauses.push(`${quoteIdent(key)} IS NULL`);
              } else {
                clauses.push(`${quoteIdent(key)} = ?`);
                params.push(toSqlValue(value));
              }
            }
          }
          const whereSql =
            clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
          const orderClauses: string[] = [];
          for (const [col, dir] of orderBy) {
            assertValidColumn(name, cols, col);
            orderClauses.push(
              `${quoteIdent(col)} ${dir === "desc" ? "DESC" : "ASC"} NULLS LAST`,
            );
          }
          const orderSql =
            orderClauses.length > 0 ? ` ORDER BY ${orderClauses.join(", ")}` : "";
          let pageSql = "";
          if (limit !== undefined) {
            pageSql += " LIMIT ?";
            params.push(limit);
          } else if (offset !== undefined) {
            pageSql += " LIMIT -1";
          }
          if (offset !== undefined) {
            pageSql += " OFFSET ?";
            params.push(offset);
          }
          const stmt = db.prepare(
            `SELECT * FROM ${quotedTable}${whereSql}${orderSql}${pageSql}`,
          );
          const rows = stmt.all(...params);
          return rows.map((row) =>
            decodeRow<T>(row as Record<string, unknown>, boolCols),
          );
        },
        async create(data: CreateRecordInput<T>): Promise<T> {
          const inputRecord = data as Record<string, unknown>;
          const keys = Object.keys(inputRecord);
          for (const key of keys) {
            assertValidColumn(name, cols, key);
          }

          const record: Record<string, unknown> = { ...inputRecord };
          if (cols.has("id")) {
            const rawId = record["id"];
            if (typeof rawId !== "string" || rawId.length === 0) {
              record["id"] = globalThis.crypto.randomUUID();
            }
          }

          const insertKeys = Object.keys(record);
          const colSql = insertKeys.map(quoteIdent).join(", ");
          const placeholders = insertKeys.map(() => "?").join(", ");
          const values = insertKeys.map((key) => toSqlValue(record[key]));
          const stmt = db.prepare(
            `INSERT INTO ${quotedTable} (${colSql}) VALUES (${placeholders})`,
          );
          stmt.run(...values);

          const insertedId = record["id"];
          if (cols.has("id") && typeof insertedId === "string") {
            const fetched = readRowById<T>(
              name,
              quotedTable,
              boolCols,
              insertedId,
            );
            if (fetched !== null) {
              return fetched;
            }
          }
          return decodeRow<T>(record, boolCols);
        },
        async update(
          id: string,
          patch: Partial<T>,
          options?: WriteConditionOptions,
        ): Promise<T> {
          assertValidColumn(name, cols, "id");
          const patchKeys = Object.keys(patch);
          for (const key of patchKeys) {
            assertValidColumn(name, cols, key);
          }

          const cond = buildWhereConditions(name, cols, options?.where);
          if (cond.alwaysFalse) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing === null) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }

          const updateKeys = patchKeys.filter((key) => key !== "id");
          if (updateKeys.length === 0) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing === null) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            if (!matchesWriteConditions(existing as Record<string, unknown>, options?.where)) {
              throw new VerdictHttpError(
                409,
                `Concurrent state conflict in ${name}: ${id}`,
              );
            }
            return existing;
          }

          const setSql = updateKeys
            .map((key) => `${quoteIdent(key)} = ?`)
            .join(", ");
          const values: SQLInputValue[] = updateKeys.map((key) =>
            toSqlValue((patch as Record<string, unknown>)[key]),
          );
          values.push(id, ...cond.params);
          const extraWhereSql =
            cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
          const stmt = db.prepare(
            `UPDATE ${quotedTable} SET ${setSql} WHERE "id" = ?${extraWhereSql}`,
          );
          const result = stmt.run(...values);
          if (Number(result.changes) === 0) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing === null) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }

          const updated = readRowById<T>(name, quotedTable, boolCols, id);
          if (updated === null) {
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          return updated;
        },
        async increment(
          id: string,
          deltas: Record<string, number>,
          options?: WriteConditionOptions,
        ): Promise<{ updated: boolean }> {
          assertValidColumn(name, cols, "id");
          const entries = validateIncrementDeltas(deltas);
          for (const [key] of entries) {
            assertValidColumn(name, cols, key);
          }

          const cond = buildWhereConditions(name, cols, options?.where);
          if (cond.alwaysFalse) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing === null) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }

          const setSql = entries
            .map(([key]) => `${quoteIdent(key)} = ${quoteIdent(key)} + ?`)
            .join(", ");
          const values: SQLInputValue[] = entries.map(([, delta]) => delta);
          values.push(id, ...cond.params);
          const extraWhereSql =
            cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
          const stmt = db.prepare(
            `UPDATE ${quotedTable} SET ${setSql} WHERE "id" = ?${extraWhereSql}`,
          );
          const result = stmt.run(...values);
          if (Number(result.changes) === 0) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing === null) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }
          return { updated: true };
        },
        async delete(
          id: string,
          options?: WriteConditionOptions,
        ): Promise<{ deleted: boolean }> {
          assertValidColumn(name, cols, "id");
          const cond = buildWhereConditions(name, cols, options?.where);
          if (cond.alwaysFalse) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing !== null) {
              throw new VerdictHttpError(
                409,
                `Concurrent state conflict in ${name}: ${id}`,
              );
            }
            return { deleted: false };
          }

          const extraWhereSql =
            cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
          const stmt = db.prepare(
            `DELETE FROM ${quotedTable} WHERE "id" = ?${extraWhereSql}`,
          );
          const result = stmt.run(id, ...cond.params);
          if (Number(result.changes) > 0) {
            return { deleted: true };
          }
          if (options?.where !== undefined) {
            const existing = readRowById<T>(name, quotedTable, boolCols, id);
            if (existing !== null) {
              throw new VerdictHttpError(
                409,
                `Concurrent state conflict in ${name}: ${id}`,
              );
            }
          }
          return { deleted: false };
        },
      };
    },
    async transaction<R>(
      fn: (txDb: VerdictDbAdapter) => Promise<R> | R,
    ): Promise<R> {
      let release!: () => void;
      const prev = txTail;
      txTail = new Promise<void>((resolve) => {
        release = resolve;
      });
      await prev;
      db.exec("BEGIN IMMEDIATE;");
      txDepth += 1;
      try {
        const result = await fn(createTxAdapter());
        db.exec("COMMIT;");
        return result;
      } catch (err) {
        if (db.isTransaction) {
          try {
            db.exec("ROLLBACK;");
          } catch {
            // Preserve original error
          }
        }
        throw err;
      } finally {
        txDepth -= 1;
        release();
      }
    },
    close(): void {
      if (db.isOpen) {
        db.close();
      }
    },
  };
  return adapter;
}

export interface SqliteRateLimiterOptions {
  endpoint?: string;
  max: number;
  windowMs: number;
  now?: () => number;
  tableName?: string;
}

export interface SqliteRateLimiter extends RateLimiter {
  close(): void;
}

export function createSqliteRateLimiter(
  dbOrFilename: DatabaseSync | string,
  options: SqliteRateLimiterOptions,
): SqliteRateLimiter {
  const tableName = validateStoreTableName(
    options.tableName ?? "_verdict_rate_limits",
  );
  const endpoint = options.endpoint ?? "default";
  const max = options.max;
  const windowMs = options.windowMs;
  const now = options.now ?? Date.now;
  const { db, owned } = resolveSqliteHandle(dbOrFilename);
  const quotedTable = quoteIdent(tableName);
  const indexName = quoteIdent(`idx_${tableName}_lookup`);

  db.exec(
    `CREATE TABLE IF NOT EXISTS ${quotedTable} ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "endpoint" TEXT NOT NULL, "key" TEXT NOT NULL, "ts" INTEGER NOT NULL);`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS ${indexName} ON ${quotedTable} ("endpoint", "key", "ts");`,
  );

  const deleteStmt = db.prepare(
    `DELETE FROM ${quotedTable} WHERE "endpoint" = ? AND "key" = ? AND "ts" <= ?`,
  );
  const countStmt = db.prepare(
    `SELECT COUNT(*) AS cnt FROM ${quotedTable} WHERE "endpoint" = ? AND "key" = ? AND "ts" > ?`,
  );
  const insertStmt = db.prepare(
    `INSERT INTO ${quotedTable} ("endpoint", "key", "ts") VALUES (?, ?, ?)`,
  );

  return {
    check(key: string): boolean {
      if (
        !Number.isFinite(max) ||
        max <= 0 ||
        !Number.isFinite(windowMs) ||
        windowMs <= 0
      ) {
        return false;
      }
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      return runSqliteAtomic(db, () => {
        deleteStmt.run(endpoint, key, cutoff);
        const row = countStmt.get(endpoint, key, cutoff) as
          | Record<string, unknown>
          | undefined;
        if (Number(row?.["cnt"] ?? 0) >= max) {
          return false;
        }
        insertStmt.run(endpoint, key, current);
        return true;
      });
    },
    close(): void {
      if (owned && db.isOpen) {
        db.close();
      }
    },
  };
}

export interface SqliteIdempotencyStoreOptions {
  endpoint?: string;
  tableName?: string;
  now?: () => number;
}

export interface SqliteIdempotencyStore extends IdempotencyStore {
  close(): void;
}

export function createSqliteIdempotencyStore(
  dbOrFilename: DatabaseSync | string,
  options?: SqliteIdempotencyStoreOptions,
): SqliteIdempotencyStore {
  const tableName = validateStoreTableName(
    options?.tableName ?? "_verdict_idempotency",
  );
  const endpoint = options?.endpoint ?? "default";
  const now = options?.now ?? Date.now;
  const { db, owned } = resolveSqliteHandle(dbOrFilename);
  const quotedTable = quoteIdent(tableName);

  db.exec(
    `CREATE TABLE IF NOT EXISTS ${quotedTable} ("endpoint" TEXT NOT NULL, "key" TEXT NOT NULL, "status" INTEGER NOT NULL, "bodyJson" TEXT NOT NULL, "fingerprint" TEXT, "createdAt" INTEGER NOT NULL, PRIMARY KEY ("endpoint", "key"));`,
  );

  const getStmt = db.prepare(
    `SELECT "status", "bodyJson", "fingerprint" FROM ${quotedTable} WHERE "endpoint" = ? AND "key" = ? LIMIT 1`,
  );
  const setStmt = db.prepare(
    `INSERT OR IGNORE INTO ${quotedTable} ("endpoint", "key", "status", "bodyJson", "fingerprint", "createdAt") VALUES (?, ?, ?, ?, ?, ?)`,
  );

  return {
    get(key: string): IdempotencyEntry | undefined {
      const row = getStmt.get(endpoint, key) as
        | Record<string, unknown>
        | undefined;
      if (row === undefined) {
        return undefined;
      }
      const entry: IdempotencyEntry = {
        status: Number(row["status"]),
        body: JSON.parse(String(row["bodyJson"])),
      };
      if (row["fingerprint"] !== null && row["fingerprint"] !== undefined) {
        entry.fingerprint = String(row["fingerprint"]);
      }
      return entry;
    },
    set(key: string, entry: IdempotencyEntry): void {
      setStmt.run(
        endpoint,
        key,
        entry.status,
        JSON.stringify(entry.body),
        entry.fingerprint ?? null,
        now(),
      );
    },
    close(): void {
      if (owned && db.isOpen) {
        db.close();
      }
    },
  };
}

export interface SqliteAgentBudgetStoreOptions {
  endpoint?: string;
  maxTotal: number;
  windowMs: number;
  now?: () => number;
  tableName?: string;
}

export interface SqliteAgentBudgetStore extends AgentBudgetStore {
  close(): void;
}

export function createSqliteAgentBudgetStore(
  dbOrFilename: DatabaseSync | string,
  options: SqliteAgentBudgetStoreOptions,
): SqliteAgentBudgetStore {
  const tableName = validateStoreTableName(
    options.tableName ?? "_verdict_agent_budgets",
  );
  const endpoint = options.endpoint ?? "default";
  const maxTotal = options.maxTotal;
  const windowMs = options.windowMs;
  const now = options.now ?? Date.now;
  const { db, owned } = resolveSqliteHandle(dbOrFilename);
  const quotedTable = quoteIdent(tableName);
  const indexName = quoteIdent(`idx_${tableName}_lookup`);

  db.exec(
    `CREATE TABLE IF NOT EXISTS ${quotedTable} ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "endpoint" TEXT NOT NULL, "key" TEXT NOT NULL, "amount" INTEGER NOT NULL, "ts" INTEGER NOT NULL);`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS ${indexName} ON ${quotedTable} ("endpoint", "key", "ts");`,
  );

  const deleteStmt = db.prepare(
    `DELETE FROM ${quotedTable} WHERE "endpoint" = ? AND "key" = ? AND "ts" <= ?`,
  );
  const sumStmt = db.prepare(
    `SELECT COALESCE(SUM("amount"), 0) AS total FROM ${quotedTable} WHERE "endpoint" = ? AND "key" = ? AND "ts" > ?`,
  );
  const insertStmt = db.prepare(
    `INSERT INTO ${quotedTable} ("endpoint", "key", "amount", "ts") VALUES (?, ?, ?, ?)`,
  );
  const selectActiveDescStmt = db.prepare(
    `SELECT "id", "amount" FROM ${quotedTable} WHERE "endpoint" = ? AND "key" = ? AND "ts" > ? ORDER BY "ts" DESC, "id" DESC`,
  );
  const deleteByIdStmt = db.prepare(
    `DELETE FROM ${quotedTable} WHERE "id" = ?`,
  );
  const updateAmountByIdStmt = db.prepare(
    `UPDATE ${quotedTable} SET "amount" = ? WHERE "id" = ?`,
  );

  return {
    consume(key: string, amount: number): boolean {
      if (
        !Number.isFinite(maxTotal) ||
        maxTotal <= 0 ||
        !Number.isFinite(windowMs) ||
        windowMs <= 0 ||
        typeof amount !== "number" ||
        !Number.isSafeInteger(amount) ||
        amount < 0
      ) {
        return false;
      }
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      return runSqliteAtomic(db, () => {
        deleteStmt.run(endpoint, key, cutoff);
        const row = sumStmt.get(endpoint, key, cutoff) as
          | Record<string, unknown>
          | undefined;
        if (Number(row?.["total"] ?? 0) + amount > maxTotal) {
          return false;
        }
        if (amount > 0) {
          insertStmt.run(endpoint, key, amount, current);
        }
        return true;
      });
    },
    refund(key: string, amount: number): boolean {
      if (
        typeof amount !== "number" ||
        !Number.isSafeInteger(amount) ||
        amount < 0
      ) {
        return false;
      }
      if (amount === 0) {
        return true;
      }
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      return runSqliteAtomic(db, () => {
        deleteStmt.run(endpoint, key, cutoff);
        const rows = selectActiveDescStmt.all(endpoint, key, cutoff) as Array<
          Record<string, unknown>
        >;
        let remaining = amount;
        for (const row of rows) {
          if (remaining <= 0) {
            break;
          }
          const rowId = row["id"] as SQLInputValue;
          const rowAmount = Number(row["amount"] ?? 0);
          if (rowAmount <= remaining) {
            remaining -= rowAmount;
            deleteByIdStmt.run(rowId);
          } else {
            updateAmountByIdStmt.run(rowAmount - remaining, rowId);
            remaining = 0;
          }
        }
        return true;
      });
    },
    close(): void {
      if (owned && db.isOpen) {
        db.close();
      }
    },
  };
}

export interface SqliteApprovalStoreOptions {
  tableName?: string;
  now?: () => number;
}

export interface SqliteApprovalStore extends ApprovalStore {
  close(): void;
}

const MAX_APPROVAL_JTI_LENGTH = 256;

/**
 * Creates a SQLite-backed single-use approval replay store.
 *
 * WARNING: Pass a dedicated SQLite connection handle (or filename) separate from
 * your business database transaction handle so that rolling back a business
 * transaction cannot un-burn a consumed approval `jti`. Consider configuring
 * `PRAGMA busy_timeout` on the connection when multiple writers share a file.
 */
export function createSqliteApprovalStore(
  dbOrFilename: DatabaseSync | string,
  options?: SqliteApprovalStoreOptions,
): SqliteApprovalStore {
  const tableName = validateStoreTableName(
    options?.tableName ?? "verdict_approval_tokens",
  );
  const now = options?.now ?? Date.now;
  const { db, owned } = resolveSqliteHandle(dbOrFilename);
  const quotedTable = quoteIdent(tableName);
  const expiresIndexSql = quoteIdent(`${tableName}_expires_at_idx`);

  db.exec(
    `CREATE TABLE IF NOT EXISTS ${quotedTable} ("jti" TEXT PRIMARY KEY, "expires_at" INTEGER NOT NULL);`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS ${expiresIndexSql} ON ${quotedTable} ("expires_at");`,
  );

  const deleteExpiredStmt = db.prepare(
    `DELETE FROM ${quotedTable} WHERE "expires_at" <= ?`,
  );
  const insertStmt = db.prepare(
    `INSERT OR IGNORE INTO ${quotedTable} ("jti", "expires_at") VALUES (?, ?)`,
  );

  return {
    consume(jti: string, expiresAtMs: number): boolean {
      if (db.isTransaction) {
        throw new VerdictHttpError(
          500,
          "Approval store must not share an active SQLite transaction handle",
        );
      }
      if (
        typeof jti !== "string" ||
        jti.length === 0 ||
        jti.length > MAX_APPROVAL_JTI_LENGTH ||
        typeof expiresAtMs !== "number" ||
        !Number.isSafeInteger(expiresAtMs)
      ) {
        return false;
      }
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      if (expiresAtMs <= current) {
        return false;
      }
      return runSqliteAtomic(db, () => {
        deleteExpiredStmt.run(current);
        const result = insertStmt.run(jti, expiresAtMs);
        return Number(result.changes) === 1;
      });
    },
    close(): void {
      if (owned && db.isOpen) {
        db.close();
      }
    },
  };
}
