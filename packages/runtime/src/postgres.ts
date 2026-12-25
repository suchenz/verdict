import {
  VerdictHttpError,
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

export interface PgQueryResult<
  R extends Record<string, unknown> = Record<string, unknown>,
> {
  rows: R[];
}

export interface PgPoolClient extends PgQueryable {
  release(): void | Promise<void>;
}

export interface PgQueryable {
  query<R extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<R>>;
  connect?(): Promise<PgPoolClient>;
}

export interface PostgresDbOptions {
  tables: Record<string, readonly string[]>;
  schema?: string;
}

export interface PostgresVerdictDb extends VerdictDbAdapter {
  transaction<R>(fn: (txDb: VerdictDbAdapter) => Promise<R>): Promise<R>;
}

const VALID_SCHEMA_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function quoteIdent(ident: string): string {
  return `"${ident.replaceAll('"', '""')}"`;
}

function toPgParam(value: unknown): unknown {
  return value === undefined ? null : value;
}

function formatQualifiedTable(
  tableName: string,
  schema: string | undefined,
): string {
  if (!VALID_SCHEMA_RE.test(tableName)) {
    throw new VerdictHttpError(400, `Invalid table name: ${tableName}`);
  }
  const quotedTable = quoteIdent(tableName);
  if (schema !== undefined) {
    if (!VALID_SCHEMA_RE.test(schema)) {
      throw new VerdictHttpError(400, `Invalid schema name: ${schema}`);
    }
    return `${quoteIdent(schema)}.${quotedTable}`;
  }
  return quotedTable;
}

let pgSpCounter = 0;

async function runPgSerializedTx<R>(
  client: PgQueryable,
  lockKey: string,
  fn: (tx: PgQueryable) => Promise<R>,
): Promise<R> {
  if (client.connect !== undefined) {
    const txClient = await client.connect();
    try {
      await txClient.query("BEGIN");
      try {
        await txClient.query(
          "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
          [lockKey],
        );
        const result = await fn(txClient);
        await txClient.query("COMMIT");
        return result;
      } catch (err) {
        await txClient.query("ROLLBACK").catch(() => undefined);
        throw err;
      }
    } finally {
      await txClient.release();
    }
  }

  await client.query("BEGIN");
  try {
    await client.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
      [lockKey],
    );
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  }
}

export function createPostgresDb(
  client: PgQueryable,
  options: PostgresDbOptions,
): PostgresVerdictDb {
  let schemaPrefix: string | undefined;
  if (options.schema !== undefined) {
    if (!VALID_SCHEMA_RE.test(options.schema)) {
      throw new VerdictHttpError(400, `Invalid schema name: ${options.schema}`);
    }
    schemaPrefix = quoteIdent(options.schema);
  }

  const tableColumns = new Map<string, Set<string>>();
  for (const [tableName, cols] of Object.entries(options.tables)) {
    tableColumns.set(tableName, new Set(cols));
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

  function formatTableSql(name: string): string {
    const quoted = quoteIdent(name);
    return schemaPrefix !== undefined ? `${schemaPrefix}.${quoted}` : quoted;
  }

  function appendPgWhereConditions(
    tableName: string,
    cols: ReadonlySet<string>,
    where: Record<string, ColumnCondition> | undefined,
    params: unknown[],
  ): { clauses: string[]; alwaysFalse: boolean } {
    const clauses: string[] = [];
    if (where === undefined) {
      return { clauses, alwaysFalse: false };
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
          params.push(toPgParam(eqVal));
          clauses.push(`${quoteIdent(key)} = $${params.length}`);
        }
      } else {
        const inVals = (cond as { in: unknown }).in;
        if (!Array.isArray(inVals)) {
          throw new VerdictHttpError(400, "Invalid write condition");
        }
        if (inVals.length === 0) {
          return { clauses: [], alwaysFalse: true };
        }
        const placeholders: string[] = [];
        for (const val of inVals) {
          params.push(toPgParam(val));
          placeholders.push(`$${params.length}`);
        }
        clauses.push(`${quoteIdent(key)} IN (${placeholders.join(", ")})`);
      }
    }
    return { clauses, alwaysFalse: false };
  }

  function createTableFor(queryClient: PgQueryable) {
    return function table<T extends object = Record<string, unknown>>(
      name: string,
    ): VerdictDbTable<T> {
      const cols = assertValidTable(name);
      const tableSql = formatTableSql(name);

      return {
        async get(id: string): Promise<T> {
          assertValidColumn(name, cols, "id");
          const result = await queryClient.query<Record<string, unknown>>(
            `SELECT * FROM ${tableSql} WHERE "id" = $1`,
            [id],
          );
          const row = result.rows[0];
          if (row === undefined) {
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          return row as T;
        },

        async find(id: string): Promise<T | null> {
          assertValidColumn(name, cols, "id");
          const result = await queryClient.query<Record<string, unknown>>(
            `SELECT * FROM ${tableSql} WHERE "id" = $1`,
            [id],
          );
          return (result.rows[0] as T | undefined) ?? null;
        },

        async findFirst(filter?: Record<string, unknown>): Promise<T | null> {
          const clauses: string[] = [];
          const params: unknown[] = [];
          if (filter !== undefined) {
            for (const [key, value] of Object.entries(filter)) {
              assertValidColumn(name, cols, key);
              if (value === null) {
                clauses.push(`${quoteIdent(key)} IS NULL`);
              } else {
                params.push(toPgParam(value));
                clauses.push(`${quoteIdent(key)} = $${params.length}`);
              }
            }
          }
          const whereSql =
            clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
          const result = await queryClient.query<Record<string, unknown>>(
            `SELECT * FROM ${tableSql}${whereSql} LIMIT 1`,
            params,
          );
          return (result.rows[0] as T | undefined) ?? null;
        },

        async list(
          filter?: Record<string, unknown>,
          options?: ListOptions,
        ): Promise<T[]> {
          const { limit, offset, orderBy } = validateListOptions(options);
          const clauses: string[] = [];
          const params: unknown[] = [];
          if (filter !== undefined) {
            for (const [key, value] of Object.entries(filter)) {
              assertValidColumn(name, cols, key);
              if (value === null) {
                clauses.push(`${quoteIdent(key)} IS NULL`);
              } else {
                params.push(toPgParam(value));
                clauses.push(`${quoteIdent(key)} = $${params.length}`);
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
            params.push(limit);
            pageSql += ` LIMIT $${params.length}`;
          }
          if (offset !== undefined) {
            params.push(offset);
            pageSql += ` OFFSET $${params.length}`;
          }
          const result = await queryClient.query<Record<string, unknown>>(
            `SELECT * FROM ${tableSql}${whereSql}${orderSql}${pageSql}`,
            params,
          );
          return result.rows as T[];
        },

        async create(data: CreateRecordInput<T>): Promise<T> {
          const inputRecord = data as Record<string, unknown>;
          for (const key of Object.keys(inputRecord)) {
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
          let result: PgQueryResult<Record<string, unknown>>;
          if (insertKeys.length === 0) {
            result = await queryClient.query<Record<string, unknown>>(
              `INSERT INTO ${tableSql} DEFAULT VALUES RETURNING *`,
              [],
            );
          } else {
            const colSql = insertKeys.map(quoteIdent).join(", ");
            const placeholders = insertKeys
              .map((_, idx) => `$${idx + 1}`)
              .join(", ");
            const params = insertKeys.map((key) => toPgParam(record[key]));
            result = await queryClient.query<Record<string, unknown>>(
              `INSERT INTO ${tableSql} (${colSql}) VALUES (${placeholders}) RETURNING *`,
              params,
            );
          }

          const created = result.rows[0];
          if (created === undefined) {
            throw new VerdictHttpError(500, `Insert into ${name} returned no row`);
          }
          return created as T;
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

          const updateKeys = patchKeys.filter((key) => key !== "id");
          if (updateKeys.length === 0) {
            const params: unknown[] = [id];
            const cond = appendPgWhereConditions(name, cols, options?.where, params);
            if (cond.alwaysFalse) {
              const check = await queryClient.query<Record<string, unknown>>(
                `SELECT "id" FROM ${tableSql} WHERE "id" = $1 FOR UPDATE`,
                [id],
              );
              if (check.rows.length === 0) {
                throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
              }
              throw new VerdictHttpError(
                409,
                `Concurrent state conflict in ${name}: ${id}`,
              );
            }
            const extraWhereSql =
              cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
            const existing = await queryClient.query<Record<string, unknown>>(
              `SELECT * FROM ${tableSql} WHERE "id" = $1${extraWhereSql} FOR UPDATE`,
              params,
            );
            const row = existing.rows[0];
            if (row === undefined) {
              if (options?.where !== undefined) {
                const check = await queryClient.query<Record<string, unknown>>(
                  `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
                  [id],
                );
                if (check.rows.length > 0) {
                  throw new VerdictHttpError(
                    409,
                    `Concurrent state conflict in ${name}: ${id}`,
                  );
                }
              }
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            return row as T;
          }

          const setClauses = updateKeys.map(
            (key, idx) => `${quoteIdent(key)} = $${idx + 1}`,
          );
          const params: unknown[] = updateKeys.map((key) =>
            toPgParam((patch as Record<string, unknown>)[key]),
          );
          params.push(id);
          const idPlaceholder = `$${params.length}`;
          const cond = appendPgWhereConditions(name, cols, options?.where, params);
          if (cond.alwaysFalse) {
            const check = await queryClient.query<Record<string, unknown>>(
              `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
              [id],
            );
            if (check.rows.length === 0) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }

          const extraWhereSql =
            cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
          const result = await queryClient.query<Record<string, unknown>>(
            `UPDATE ${tableSql} SET ${setClauses.join(", ")} WHERE "id" = ${idPlaceholder}${extraWhereSql} RETURNING *`,
            params,
          );
          const updated = result.rows[0];
          if (updated === undefined) {
            if (options?.where !== undefined) {
              const check = await queryClient.query<Record<string, unknown>>(
                `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
                [id],
              );
              if (check.rows.length > 0) {
                throw new VerdictHttpError(
                  409,
                  `Concurrent state conflict in ${name}: ${id}`,
                );
              }
            }
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          return updated as T;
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

          const setClauses = entries.map(
            ([key], idx) => `${quoteIdent(key)} = ${quoteIdent(key)} + $${idx + 1}`,
          );
          const params: unknown[] = entries.map(([, delta]) => delta);
          params.push(id);
          const idPlaceholder = `$${params.length}`;
          const cond = appendPgWhereConditions(name, cols, options?.where, params);
          if (cond.alwaysFalse) {
            const check = await queryClient.query<Record<string, unknown>>(
              `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
              [id],
            );
            if (check.rows.length === 0) {
              throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
            }
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }

          const extraWhereSql =
            cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
          const result = await queryClient.query<Record<string, unknown>>(
            `UPDATE ${tableSql} SET ${setClauses.join(", ")} WHERE "id" = ${idPlaceholder}${extraWhereSql} RETURNING "id"`,
            params,
          );
          if (result.rows.length === 0) {
            if (options?.where !== undefined) {
              const check = await queryClient.query<Record<string, unknown>>(
                `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
                [id],
              );
              if (check.rows.length > 0) {
                throw new VerdictHttpError(
                  409,
                  `Concurrent state conflict in ${name}: ${id}`,
                );
              }
            }
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          return { updated: true };
        },

        async delete(
          id: string,
          options?: WriteConditionOptions,
        ): Promise<{ deleted: boolean }> {
          assertValidColumn(name, cols, "id");
          const params: unknown[] = [id];
          const cond = appendPgWhereConditions(name, cols, options?.where, params);
          if (cond.alwaysFalse) {
            const check = await queryClient.query<Record<string, unknown>>(
              `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
              [id],
            );
            if (check.rows.length > 0) {
              throw new VerdictHttpError(
                409,
                `Concurrent state conflict in ${name}: ${id}`,
              );
            }
            return { deleted: false };
          }

          const extraWhereSql =
            cond.clauses.length > 0 ? ` AND ${cond.clauses.join(" AND ")}` : "";
          const result = await queryClient.query<Record<string, unknown>>(
            `DELETE FROM ${tableSql} WHERE "id" = $1${extraWhereSql} RETURNING *`,
            params,
          );
          if (result.rows.length > 0) {
            return { deleted: true };
          }
          if (options?.where !== undefined) {
            const check = await queryClient.query<Record<string, unknown>>(
              `SELECT "id" FROM ${tableSql} WHERE "id" = $1`,
              [id],
            );
            if (check.rows.length > 0) {
              throw new VerdictHttpError(
                409,
                `Concurrent state conflict in ${name}: ${id}`,
              );
            }
          }
          return { deleted: false };
        },
      };
    };
  }

  const table = createTableFor(client);

  function createTxAdapter(txClient: PgQueryable): VerdictDbAdapter {
    const txTable = createTableFor(txClient);
    return {
      table: txTable,
      async transaction<R>(fn: (nestedDb: VerdictDbAdapter) => Promise<R>): Promise<R> {
        const spName = quoteIdent(`__verdict_pg_sp_${++pgSpCounter}`);
        await txClient.query(`SAVEPOINT ${spName}`);
        try {
          const result = await fn(createTxAdapter(txClient));
          await txClient.query(`RELEASE SAVEPOINT ${spName}`);
          return result;
        } catch (err) {
          await txClient.query(`ROLLBACK TO SAVEPOINT ${spName}`).catch(() => undefined);
          await txClient.query(`RELEASE SAVEPOINT ${spName}`).catch(() => undefined);
          throw err;
        }
      },
    };
  }

  return {
    table,
    async transaction<R>(fn: (txDb: VerdictDbAdapter) => Promise<R>): Promise<R> {
      if (client.connect !== undefined) {
        const txClient = await client.connect();
        try {
          await txClient.query("BEGIN");
          try {
            const result = await fn(createTxAdapter(txClient));
            await txClient.query("COMMIT");
            return result;
          } catch (err) {
            await txClient.query("ROLLBACK").catch(() => undefined);
            throw err;
          }
        } finally {
          await txClient.release();
        }
      }

      await client.query("BEGIN");
      try {
        const result = await fn(createTxAdapter(client));
        await client.query("COMMIT");
        return result;
      } catch (err) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw err;
      }
    },
  };
}

export interface PostgresRateLimiterOptions {
  endpoint?: string;
  max: number;
  windowMs: number;
  now?: () => number;
  schema?: string;
  tableName?: string;
  autoCreateTable?: boolean;
}

export function createPostgresRateLimiter(
  client: PgQueryable,
  options: PostgresRateLimiterOptions,
): RateLimiter {
  const tableName = options.tableName ?? "_verdict_rate_limits";
  const tableSql = formatQualifiedTable(tableName, options.schema);
  const indexSql = quoteIdent(`idx_${tableName}_lookup`);
  const endpoint = options.endpoint ?? "default";
  const max = options.max;
  const windowMs = options.windowMs;
  const now = options.now ?? Date.now;
  const autoCreateTable = options.autoCreateTable ?? true;

  let readyPromise: Promise<void> | undefined;
  function ensureReady(): Promise<void> {
    if (!autoCreateTable) {
      return Promise.resolve();
    }
    if (readyPromise === undefined) {
      readyPromise = (async () => {
        await client.query(
          `CREATE TABLE IF NOT EXISTS ${tableSql} ("id" BIGSERIAL PRIMARY KEY, "endpoint" TEXT NOT NULL, "key" TEXT NOT NULL, "ts" BIGINT NOT NULL)`,
        );
        await client.query(
          `CREATE INDEX IF NOT EXISTS ${indexSql} ON ${tableSql} ("endpoint", "key", "ts")`,
        );
      })().catch((err) => {
        readyPromise = undefined;
        throw err;
      });
    }
    return readyPromise;
  }

  return {
    async check(key: string): Promise<boolean> {
      if (
        !Number.isFinite(max) ||
        max <= 0 ||
        !Number.isFinite(windowMs) ||
        windowMs <= 0
      ) {
        return false;
      }
      await ensureReady();
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      return runPgSerializedTx(
        client,
        `${options.schema ?? "public"}:${tableName}:${endpoint}:${key}`,
        async (tx) => {
          await tx.query(
            `DELETE FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 AND "ts" <= $3`,
            [endpoint, key, cutoff],
          );
          const countRes = await tx.query<Record<string, unknown>>(
            `SELECT COUNT(*) AS cnt FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 AND "ts" > $3`,
            [endpoint, key, cutoff],
          );
          if (Number(countRes.rows[0]?.["cnt"] ?? 0) >= max) {
            return false;
          }
          await tx.query(
            `INSERT INTO ${tableSql} ("endpoint", "key", "ts") VALUES ($1, $2, $3)`,
            [endpoint, key, current],
          );
          return true;
        },
      );
    },
  };
}

export interface PostgresIdempotencyStoreOptions {
  endpoint?: string;
  schema?: string;
  tableName?: string;
  now?: () => number;
  autoCreateTable?: boolean;
}

export function createPostgresIdempotencyStore(
  client: PgQueryable,
  options?: PostgresIdempotencyStoreOptions,
): IdempotencyStore {
  const tableName = options?.tableName ?? "_verdict_idempotency";
  const tableSql = formatQualifiedTable(tableName, options?.schema);
  const endpoint = options?.endpoint ?? "default";
  const now = options?.now ?? Date.now;
  const autoCreateTable = options?.autoCreateTable ?? true;

  let readyPromise: Promise<void> | undefined;
  function ensureReady(): Promise<void> {
    if (!autoCreateTable) {
      return Promise.resolve();
    }
    if (readyPromise === undefined) {
      readyPromise = (async () => {
        await client.query(
          `CREATE TABLE IF NOT EXISTS ${tableSql} ("endpoint" TEXT NOT NULL, "key" TEXT NOT NULL, "status" INTEGER NOT NULL, "bodyJson" TEXT NOT NULL, "fingerprint" TEXT, "createdAt" BIGINT NOT NULL, PRIMARY KEY ("endpoint", "key"))`,
        );
      })().catch((err) => {
        readyPromise = undefined;
        throw err;
      });
    }
    return readyPromise;
  }

  return {
    async get(key: string): Promise<IdempotencyEntry | undefined> {
      await ensureReady();
      const res = await client.query<Record<string, unknown>>(
        `SELECT "status", "bodyJson", "fingerprint" FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 LIMIT 1`,
        [endpoint, key],
      );
      const row = res.rows[0];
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
    async set(key: string, entry: IdempotencyEntry): Promise<void> {
      await ensureReady();
      await client.query(
        `INSERT INTO ${tableSql} ("endpoint", "key", "status", "bodyJson", "fingerprint", "createdAt") VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT ("endpoint", "key") DO NOTHING`,
        [
          endpoint,
          key,
          entry.status,
          JSON.stringify(entry.body),
          entry.fingerprint ?? null,
          now(),
        ],
      );
    },
  };
}

export interface PostgresAgentBudgetStoreOptions {
  endpoint?: string;
  maxTotal: number;
  windowMs: number;
  now?: () => number;
  schema?: string;
  tableName?: string;
  autoCreateTable?: boolean;
}

export function createPostgresAgentBudgetStore(
  client: PgQueryable,
  options: PostgresAgentBudgetStoreOptions,
): AgentBudgetStore {
  const tableName = options.tableName ?? "_verdict_agent_budgets";
  const tableSql = formatQualifiedTable(tableName, options.schema);
  const indexSql = quoteIdent(`idx_${tableName}_lookup`);
  const endpoint = options.endpoint ?? "default";
  const maxTotal = options.maxTotal;
  const windowMs = options.windowMs;
  const now = options.now ?? Date.now;
  const autoCreateTable = options.autoCreateTable ?? true;

  let readyPromise: Promise<void> | undefined;
  function ensureReady(): Promise<void> {
    if (!autoCreateTable) {
      return Promise.resolve();
    }
    if (readyPromise === undefined) {
      readyPromise = (async () => {
        await client.query(
          `CREATE TABLE IF NOT EXISTS ${tableSql} ("id" BIGSERIAL PRIMARY KEY, "endpoint" TEXT NOT NULL, "key" TEXT NOT NULL, "amount" BIGINT NOT NULL, "ts" BIGINT NOT NULL)`,
        );
        await client.query(
          `CREATE INDEX IF NOT EXISTS ${indexSql} ON ${tableSql} ("endpoint", "key", "ts")`,
        );
      })().catch((err) => {
        readyPromise = undefined;
        throw err;
      });
    }
    return readyPromise;
  }

  return {
    async consume(key: string, amount: number): Promise<boolean> {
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
      await ensureReady();
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      return runPgSerializedTx(
        client,
        `${options.schema ?? "public"}:${tableName}:${endpoint}:${key}`,
        async (tx) => {
          await tx.query(
            `DELETE FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 AND "ts" <= $3`,
            [endpoint, key, cutoff],
          );
          const sumRes = await tx.query<Record<string, unknown>>(
            `SELECT COALESCE(SUM("amount"), 0) AS total FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 AND "ts" > $3`,
            [endpoint, key, cutoff],
          );
          if (Number(sumRes.rows[0]?.["total"] ?? 0) + amount > maxTotal) {
            return false;
          }
          if (amount > 0) {
            await tx.query(
              `INSERT INTO ${tableSql} ("endpoint", "key", "amount", "ts") VALUES ($1, $2, $3, $4)`,
              [endpoint, key, amount, current],
            );
          }
          return true;
        },
      );
    },
    async refund(key: string, amount: number): Promise<boolean> {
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
      await ensureReady();
      const current = now();
      if (typeof current !== "number" || !Number.isSafeInteger(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      return runPgSerializedTx(
        client,
        `${options.schema ?? "public"}:${tableName}:${endpoint}:${key}`,
        async (tx) => {
          await tx.query(
            `DELETE FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 AND "ts" <= $3`,
            [endpoint, key, cutoff],
          );
          const rowsRes = await tx.query<Record<string, unknown>>(
            `SELECT "id", "amount" FROM ${tableSql} WHERE "endpoint" = $1 AND "key" = $2 AND "ts" > $3 ORDER BY "ts" DESC, "id" DESC`,
            [endpoint, key, cutoff],
          );
          let remaining = amount;
          for (const row of rowsRes.rows) {
            if (remaining <= 0) {
              break;
            }
            const rowId = row["id"];
            const rowAmount = Number(row["amount"] ?? 0);
            if (rowAmount <= remaining) {
              remaining -= rowAmount;
              await tx.query(`DELETE FROM ${tableSql} WHERE "id" = $1`, [rowId]);
            } else {
              await tx.query(
                `UPDATE ${tableSql} SET "amount" = $1 WHERE "id" = $2`,
                [rowAmount - remaining, rowId],
              );
              remaining = 0;
            }
          }
          return true;
        },
      );
    },
  };
}

export interface PostgresApprovalStoreOptions {
  tableName?: string;
  schema?: string;
  now?: () => number;
  autoCreateTable?: boolean;
}

const MAX_APPROVAL_JTI_LENGTH = 256;
const APPROVAL_CLEANUP_INTERVAL_MS = 60_000;

export function createPostgresApprovalStore(
  client: PgQueryable,
  options?: PostgresApprovalStoreOptions,
): ApprovalStore {
  const tableName = options?.tableName ?? "verdict_approval_tokens";
  const tableSql = formatQualifiedTable(tableName, options?.schema);
  const expiresIndexSql = quoteIdent(`${tableName}_expires_at_idx`);
  const now = options?.now ?? Date.now;
  const autoCreateTable = options?.autoCreateTable ?? true;

  let lastCleanupMs = Number.NEGATIVE_INFINITY;
  let readyPromise: Promise<void> | undefined;
  function ensureReady(): Promise<void> {
    if (!autoCreateTable) {
      return Promise.resolve();
    }
    if (readyPromise === undefined) {
      readyPromise = (async () => {
        await client.query(
          `CREATE TABLE IF NOT EXISTS ${tableSql} ("jti" TEXT PRIMARY KEY, "expires_at" BIGINT NOT NULL)`,
        );
        await client.query(
          `CREATE INDEX IF NOT EXISTS ${expiresIndexSql} ON ${tableSql} ("expires_at")`,
        );
      })().catch((err) => {
        readyPromise = undefined;
        throw err;
      });
    }
    return readyPromise;
  }

  return {
    async consume(jti: string, expiresAtMs: number): Promise<boolean> {
      if (
        typeof jti !== "string" ||
        jti.length === 0 ||
        jti.length > MAX_APPROVAL_JTI_LENGTH ||
        typeof expiresAtMs !== "number" ||
        !Number.isSafeInteger(expiresAtMs)
      ) {
        return false;
      }
      const preCheck = now();
      if (
        typeof preCheck !== "number" ||
        !Number.isSafeInteger(preCheck) ||
        expiresAtMs <= preCheck
      ) {
        return false;
      }
      await ensureReady();
      return runPgSerializedTx(
        client,
        `${options?.schema ?? "public"}:${tableName}:verdict_approval:${jti}`,
        async (tx) => {
          const current = now();
          if (
            typeof current !== "number" ||
            !Number.isSafeInteger(current) ||
            expiresAtMs <= current
          ) {
            return false;
          }
          if (current - lastCleanupMs >= APPROVAL_CLEANUP_INTERVAL_MS) {
            await tx.query(
              `DELETE FROM ${tableSql} WHERE "expires_at" <= $1`,
              [current],
            );
            lastCleanupMs = current;
          }
          const res = await tx.query<Record<string, unknown>>(
            `INSERT INTO ${tableSql} ("jti", "expires_at") VALUES ($1, $2) ON CONFLICT ("jti") DO UPDATE SET "expires_at" = EXCLUDED."expires_at" WHERE ${tableSql}."expires_at" <= $3 RETURNING "jti"`,
            [jti, expiresAtMs, current],
          );
          return res.rows.length === 1;
        },
      );
    },
  };
}
