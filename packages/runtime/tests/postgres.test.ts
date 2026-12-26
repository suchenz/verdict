import { describe, expect, it } from "vitest";
import { VerdictHttpError } from "../src/index.js";
import {
  createPostgresAgentBudgetStore,
  createPostgresDb,
  createPostgresIdempotencyStore,
  createPostgresRateLimiter,
  type PgPoolClient,
  type PgQueryable,
  type PgQueryResult,
} from "../src/postgres.js";

interface RecordedQuery {
  sql: string;
  params: readonly unknown[];
}

type Row = Record<string, unknown>;

function unquoteIdent(ident: string): string {
  const trimmed = ident.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replaceAll('""', '"');
  }
  return trimmed;
}

function splitTopLevel(input: string): string[] {
  return input.split(",").map((part) => part.trim());
}

function compareMockOrder(a: unknown, b: unknown, desc: boolean): number {
  if (Object.is(a, b)) {
    return 0;
  }
  const aNull = a === null || a === undefined;
  const bNull = b === null || b === undefined;
  if (aNull && bNull) {
    return 0;
  }
  if (aNull) {
    return 1;
  }
  if (bNull) {
    return -1;
  }
  let cmp: number;
  if (typeof a === "number" && typeof b === "number") {
    cmp = a - b;
  } else if (typeof a === "boolean" && typeof b === "boolean") {
    cmp = Number(a) - Number(b);
  } else {
    const aStr = String(a);
    const bStr = String(b);
    cmp = aStr < bStr ? -1 : aStr > bStr ? 1 : 0;
  }
  return desc ? -cmp : cmp;
}

function createMockPgClient(): {
  client: PgQueryable;
  queries: RecordedQuery[];
  tables: Map<string, Map<string, Row>>;
} {
  const queries: RecordedQuery[] = [];
  const tables = new Map<string, Map<string, Row>>();
  let snapshot: Map<string, Map<string, Row>> | undefined;
  const savepoints = new Map<string, Map<string, Map<string, Row>>>();
  let nextRowId = 1;

  function cloneStore(
    src: Map<string, Map<string, Row>>,
  ): Map<string, Map<string, Row>> {
    const out = new Map<string, Map<string, Row>>();
    for (const [tableKey, rows] of src.entries()) {
      const copy = new Map<string, Row>();
      for (const [id, row] of rows.entries()) {
        copy.set(id, structuredClone(row));
      }
      out.set(tableKey, copy);
    }
    return out;
  }

  function getTable(tableKey: string): Map<string, Row> {
    let map = tables.get(tableKey);
    if (map === undefined) {
      map = new Map<string, Row>();
      tables.set(tableKey, map);
    }
    return map;
  }

  function parseTableKey(raw: string): string {
    return raw.trim();
  }

  function matchesWhere(
    row: Row,
    whereClause: string | undefined,
    params: readonly unknown[],
  ): boolean {
    if (whereClause === undefined || whereClause.trim().length === 0) {
      return true;
    }
    const parts = whereClause.split(/\s+AND\s+/);
    return parts.every((part) => {
      const isNullMatch = /^("(?:[^"]|"")+")\s+IS\s+NULL$/.exec(part.trim());
      if (isNullMatch !== null) {
        const col = unquoteIdent(isNullMatch[1] ?? "");
        return row[col] === null;
      }
      const eqMatch = /^("(?:[^"]|"")+")\s*=\s*\$(\d+)$/.exec(part.trim());
      if (eqMatch !== null) {
        const col = unquoteIdent(eqMatch[1] ?? "");
        const idx = Number(eqMatch[2]) - 1;
        return Object.is(row[col], params[idx]);
      }
      const lteMatch = /^("(?:[^"]|"")+")\s*<=\s*\$(\d+)$/.exec(part.trim());
      if (lteMatch !== null) {
        const col = unquoteIdent(lteMatch[1] ?? "");
        const idx = Number(lteMatch[2]) - 1;
        return Number(row[col]) <= Number(params[idx]);
      }
      const gtMatch = /^("(?:[^"]|"")+")\s*>\s*\$(\d+)$/.exec(part.trim());
      if (gtMatch !== null) {
        const col = unquoteIdent(gtMatch[1] ?? "");
        const idx = Number(gtMatch[2]) - 1;
        return Number(row[col]) > Number(params[idx]);
      }
      const inMatch = /^("(?:[^"]|"")+")\s+IN\s*\((.+)\)$/.exec(part.trim());
      if (inMatch !== null) {
        const col = unquoteIdent(inMatch[1] ?? "");
        const placeholders = (inMatch[2] ?? "").split(",").map((s) => s.trim());
        const vals = placeholders.map((ph) => {
          const m = /^\$(\d+)$/.exec(ph);
          if (m === null) {
            throw new Error(`Unsupported IN placeholder in mock: ${ph}`);
          }
          return params[Number(m[1]) - 1];
        });
        return vals.some((v) => Object.is(row[col], v));
      }
      throw new Error(`Unsupported WHERE clause in mock: ${part}`);
    });
  }

  const client: PgQueryable = {
    async query<R extends Row = Row>(
      sql: string,
      params: readonly unknown[] = [],
    ): Promise<PgQueryResult<R>> {
      queries.push({ sql, params: [...params] });

      if (sql === "BEGIN") {
        snapshot = cloneStore(tables);
        return { rows: [] };
      }
      if (sql === "COMMIT") {
        snapshot = undefined;
        return { rows: [] };
      }
      if (sql === "ROLLBACK") {
        if (snapshot !== undefined) {
          tables.clear();
          for (const [k, v] of snapshot.entries()) {
            tables.set(k, v);
          }
          snapshot = undefined;
        }
        savepoints.clear();
        return { rows: [] };
      }

      const spCreateMatch = /^SAVEPOINT\s+("[^"]+")$/.exec(sql);
      if (spCreateMatch !== null) {
        savepoints.set(spCreateMatch[1]!, cloneStore(tables));
        return { rows: [] };
      }
      const spReleaseMatch = /^RELEASE SAVEPOINT\s+("[^"]+")$/.exec(sql);
      if (spReleaseMatch !== null) {
        savepoints.delete(spReleaseMatch[1]!);
        return { rows: [] };
      }
      const spRollbackMatch = /^ROLLBACK TO SAVEPOINT\s+("[^"]+")$/.exec(sql);
      if (spRollbackMatch !== null) {
        const spSnap = savepoints.get(spRollbackMatch[1]!);
        if (spSnap !== undefined) {
          tables.clear();
          for (const [k, v] of cloneStore(spSnap).entries()) {
            tables.set(k, v);
          }
        }
        return { rows: [] };
      }

      if (
        sql.startsWith("CREATE TABLE IF NOT EXISTS ") ||
        sql.startsWith("CREATE INDEX IF NOT EXISTS ") ||
        sql === "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))"
      ) {
        return { rows: [] };
      }

      const countMatch =
        /^SELECT COUNT\(\*\) AS cnt FROM (.+?)\s+WHERE\s+(.+?)$/.exec(sql);
      if (countMatch !== null) {
        const tableKey = parseTableKey(countMatch[1] ?? "");
        const whereClause = countMatch[2];
        const store = getTable(tableKey);
        let cnt = 0;
        for (const row of store.values()) {
          if (matchesWhere(row, whereClause, params)) {
            cnt += 1;
          }
        }
        return { rows: [{ cnt } as R] };
      }

      const sumMatch =
        /^SELECT COALESCE\(SUM\("amount"\), 0\) AS total FROM (.+?)\s+WHERE\s+(.+?)$/.exec(
          sql,
        );
      if (sumMatch !== null) {
        const tableKey = parseTableKey(sumMatch[1] ?? "");
        const whereClause = sumMatch[2];
        const store = getTable(tableKey);
        let total = 0;
        for (const row of store.values()) {
          if (matchesWhere(row, whereClause, params)) {
            total += Number(row["amount"] ?? 0);
          }
        }
        return { rows: [{ total } as R] };
      }

      const selectBudgetMatch =
        /^SELECT "id", "amount" FROM (.+?)\s+WHERE\s+(.+?)\s+ORDER BY "ts" DESC, "id" DESC$/.exec(
          sql,
        );
      if (selectBudgetMatch !== null) {
        const tableKey = parseTableKey(selectBudgetMatch[1] ?? "");
        const whereClause = selectBudgetMatch[2];
        const store = getTable(tableKey);
        const rows: Row[] = [];
        for (const row of store.values()) {
          if (matchesWhere(row, whereClause, params)) {
            rows.push(structuredClone(row));
          }
        }
        rows.sort((a, b) => {
          const tsDiff = Number(b["ts"] ?? 0) - Number(a["ts"] ?? 0);
          return tsDiff !== 0 ? tsDiff : Number(b["id"] ?? 0) - Number(a["id"] ?? 0);
        });
        return { rows: rows.map((r) => ({ id: r["id"], amount: r["amount"] } as R)) };
      }

      const selectColsMatch =
        /^SELECT ("[^"]+"(?:\s*,\s*"[^"]+")*) FROM (.+?)\s+WHERE\s+(.+?)(?:\s+LIMIT\s+(\d+))?$/.exec(
          sql,
        );
      if (selectColsMatch !== null) {
        const cols = splitTopLevel(selectColsMatch[1] ?? "").map(unquoteIdent);
        const tableKey = parseTableKey(selectColsMatch[2] ?? "");
        const whereClause = selectColsMatch[3];
        const limitNum =
          selectColsMatch[4] !== undefined
            ? Number(selectColsMatch[4])
            : undefined;
        const store = getTable(tableKey);
        const rows: R[] = [];
        for (const row of store.values()) {
          if (matchesWhere(row, whereClause, params)) {
            const projected: Row = {};
            for (const col of cols) {
              projected[col] = row[col];
            }
            rows.push(projected as R);
          }
        }
        return {
          rows: limitNum !== undefined ? rows.slice(0, limitNum) : rows,
        };
      }

      const selectIdMatch =
        /^SELECT "id" FROM (.+?)\s+WHERE\s+(.+?)(?:\s+FOR UPDATE)?$/.exec(sql);
      if (selectIdMatch !== null) {
        const tableKey = parseTableKey(selectIdMatch[1] ?? "");
        const whereClause = selectIdMatch[2];
        const store = getTable(tableKey);
        const rows: R[] = [];
        for (const row of store.values()) {
          if (matchesWhere(row, whereClause, params)) {
            rows.push({ id: row["id"] } as R);
          }
        }
        return { rows };
      }

      const selectMatch =
        /^SELECT \* FROM (.+?)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER BY\s+(.+?))?(?:\s+LIMIT\s+(\$\d+|\d+))?(?:\s+OFFSET\s+\$(\d+))?(?:\s+FOR UPDATE)?$/.exec(
          sql,
        );
      if (selectMatch !== null) {
        const tableKey = parseTableKey(selectMatch[1] ?? "");
        const whereClause = selectMatch[2];
        const orderClause = selectMatch[3];
        const limitToken = selectMatch[4];
        const offsetIdx = selectMatch[5];
        const store = getTable(tableKey);
        const rows: R[] = [];
        for (const row of store.values()) {
          if (matchesWhere(row, whereClause, params)) {
            rows.push(structuredClone(row) as R);
          }
        }
        if (orderClause !== undefined && orderClause.trim().length > 0) {
          const specs = splitTopLevel(orderClause).map((item) => {
            const m = /^("(?:[^"]|"")+")\s+(ASC|DESC)(?:\s+NULLS LAST)?$/.exec(
              item,
            );
            if (m === null) {
              throw new Error(`Unsupported ORDER BY clause in mock: ${item}`);
            }
            return {
              col: unquoteIdent(m[1] ?? ""),
              desc: m[2] === "DESC",
            };
          });
          rows.sort((a, b) => {
            for (const spec of specs) {
              const cmp = compareMockOrder(a[spec.col], b[spec.col], spec.desc);
              if (cmp !== 0) {
                return cmp;
              }
            }
            return 0;
          });
        }
        const offset = offsetIdx !== undefined ? Number(params[Number(offsetIdx) - 1]) : 0;
        if (limitToken !== undefined) {
          const limit = limitToken.startsWith("$")
            ? Number(params[Number(limitToken.slice(1)) - 1])
            : Number(limitToken);
          return { rows: rows.slice(offset, offset + limit) };
        }
        return { rows: offset > 0 ? rows.slice(offset) : rows };
      }

      const updateNoReturningMatch =
        /^UPDATE (.+?) SET (.+?) WHERE (.+?)$/.exec(sql);
      if (
        updateNoReturningMatch !== null &&
        !sql.includes(" RETURNING ")
      ) {
        const tableKey = parseTableKey(updateNoReturningMatch[1] ?? "");
        const setParts = splitTopLevel(updateNoReturningMatch[2] ?? "");
        const whereClause = updateNoReturningMatch[3] ?? "";
        const store = getTable(tableKey);
        for (const [id, row] of store.entries()) {
          if (matchesWhere(row, whereClause, params)) {
            const next: Row = structuredClone(row);
            for (const part of setParts) {
              const assignMatch = /^("(?:[^"]|"")+")\s*=\s*\$(\d+)$/.exec(part);
              if (assignMatch === null) {
                throw new Error(`Unsupported SET clause in mock: ${part}`);
              }
              next[unquoteIdent(assignMatch[1] ?? "")] = params[Number(assignMatch[2]) - 1];
            }
            store.set(id, next);
          }
        }
        return { rows: [] };
      }

      const insertMatch =
        /^INSERT INTO (.+?) \(([^)]+)\) VALUES \(([^)]+)\)(?: ON CONFLICT \("endpoint", "key"\) DO NOTHING)?( RETURNING \*)?$/.exec(
          sql,
        );
      if (insertMatch !== null) {
        const tableKey = parseTableKey(insertMatch[1] ?? "");
        const cols = splitTopLevel(insertMatch[2] ?? "").map(unquoteIdent);
        const placeholders = splitTopLevel(insertMatch[3] ?? "");
        const onConflictDoNothing = sql.includes(
          'ON CONFLICT ("endpoint", "key") DO NOTHING',
        );
        const hasReturning = insertMatch[4] !== undefined;
        const row: Row = {};
        cols.forEach((col, i) => {
          const ph = placeholders[i] ?? "";
          const paramIdx = Number(ph.slice(1)) - 1;
          row[col] = params[paramIdx];
        });
        const store = getTable(tableKey);
        if (onConflictDoNothing) {
          const compositeKey = `${String(row["endpoint"] ?? "")}\0${String(row["key"] ?? "")}`;
          if (!store.has(compositeKey)) {
            store.set(compositeKey, structuredClone(row));
          }
          return { rows: hasReturning ? [structuredClone(row) as R] : [] };
        }
        const id =
          row["id"] !== undefined ? String(row["id"]) : String(nextRowId++);
        const storedRow = row["id"] !== undefined ? structuredClone(row) : { ...structuredClone(row), id };
        store.set(id, storedRow);
        return { rows: hasReturning ? [structuredClone(storedRow) as R] : [] };
      }

      const updateMatch =
        /^UPDATE (.+?) SET (.+?) WHERE (.+?) RETURNING (?:\*|"id")$/.exec(sql);
      if (updateMatch !== null) {
        const tableKey = parseTableKey(updateMatch[1] ?? "");
        const setParts = splitTopLevel(updateMatch[2] ?? "");
        const whereClause = updateMatch[3] ?? "";
        const returnsIdOnly = sql.endsWith('RETURNING "id"');
        const store = getTable(tableKey);
        const updatedRows: R[] = [];
        for (const [id, row] of store.entries()) {
          if (matchesWhere(row, whereClause, params)) {
            const next: Row = structuredClone(row);
            for (const part of setParts) {
              const incMatch =
                /^("(?:[^"]|"")+")\s*=\s*("(?:[^"]|"")+")\s*\+\s*\$(\d+)$/.exec(
                  part,
                );
              if (incMatch !== null) {
                const col = unquoteIdent(incMatch[1] ?? "");
                const idx = Number(incMatch[3]) - 1;
                next[col] = Number(next[col]) + Number(params[idx]);
                continue;
              }
              const assignMatch = /^("(?:[^"]|"")+")\s*=\s*\$(\d+)$/.exec(part);
              if (assignMatch === null) {
                throw new Error(`Unsupported SET clause in mock: ${part}`);
              }
              const col = unquoteIdent(assignMatch[1] ?? "");
              const idx = Number(assignMatch[2]) - 1;
              next[col] = params[idx];
            }
            store.set(id, next);
            updatedRows.push(
              (returnsIdOnly ? { id: next["id"] } : structuredClone(next)) as R,
            );
          }
        }
        return { rows: updatedRows };
      }

      const deleteMatch = /^DELETE FROM (.+?) WHERE (.+?)( RETURNING \*)?$/.exec(
        sql,
      );
      if (deleteMatch !== null) {
        const tableKey = parseTableKey(deleteMatch[1] ?? "");
        const whereClause = deleteMatch[2] ?? "";
        const hasReturning = deleteMatch[3] !== undefined;
        const store = getTable(tableKey);
        const deletedRows: R[] = [];
        for (const [id, row] of store.entries()) {
          if (matchesWhere(row, whereClause, params)) {
            if (hasReturning) {
              deletedRows.push(structuredClone(row) as R);
            }
            store.delete(id);
          }
        }
        return { rows: deletedRows };
      }

      throw new Error(`Unsupported SQL in mock: ${sql}`);
    },
  };

  return { client, queries, tables };
}

interface InvoiceRow extends Row {
  id: string;
  ownerId: string;
  amount: number;
  active: boolean;
  note: string | null;
}

describe("@verdict-lang/runtime/postgres", () => {
  it("supports create, get, find, list with numbered $N placeholders", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Invoice: ["id", "ownerId", "amount", "active", "note"],
      },
    });

    const invoices = db.table<InvoiceRow>("Invoice");

    const created = await invoices.create({
      id: "inv-1",
      ownerId: "u1",
      amount: 100,
      active: true,
      note: null,
    });
    expect(created).toEqual({
      id: "inv-1",
      ownerId: "u1",
      amount: 100,
      active: true,
      note: null,
    });
    expect(mock.queries[0]).toEqual({
      sql: 'INSERT INTO "Invoice" ("id", "ownerId", "amount", "active", "note") VALUES ($1, $2, $3, $4, $5) RETURNING *',
      params: ["inv-1", "u1", 100, true, null],
    });

    await invoices.create({
      id: "inv-2",
      ownerId: "u2",
      amount: 250,
      active: false,
      note: "archived",
    });

    const found = await invoices.get("inv-1");
    expect(found.amount).toBe(100);
    await expect(invoices.get("missing")).rejects.toMatchObject({
      status: 404,
    });

    expect(await invoices.find("inv-2")).toMatchObject({ ownerId: "u2" });
    expect(await invoices.find("missing")).toBeNull();

    const all = await invoices.list();
    expect(all).toHaveLength(2);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice"',
      params: [],
    });

    const filtered = await invoices.list({ ownerId: "u1", active: true });
    expect(filtered).toEqual([created]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "ownerId" = $1 AND "active" = $2',
      params: ["u1", true],
    });

    const nullFiltered = await invoices.list({ note: null });
    expect(nullFiltered).toEqual([created]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "note" IS NULL',
      params: [],
    });
  });

  it("supports update (found, empty patch, 404) and delete", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Invoice: ["id", "ownerId", "amount", "active"],
      },
    });
    const invoices = db.table<{
      id: string;
      ownerId: string;
      amount: number;
      active: boolean;
    }>("Invoice");

    await invoices.create({
      id: "inv-1",
      ownerId: "u1",
      amount: 50,
      active: true,
    });

    const updated = await invoices.update("inv-1", { amount: 75, active: false });
    expect(updated).toEqual({
      id: "inv-1",
      ownerId: "u1",
      amount: 75,
      active: false,
    });
    expect(mock.queries.at(-1)).toEqual({
      sql: 'UPDATE "Invoice" SET "amount" = $1, "active" = $2 WHERE "id" = $3 RETURNING *',
      params: [75, false, "inv-1"],
    });

    const untouched = await invoices.update("inv-1", {});
    expect(untouched).toEqual(updated);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "id" = $1 FOR UPDATE',
      params: ["inv-1"],
    });

    await expect(invoices.update("missing", { amount: 1 })).rejects.toMatchObject({
      status: 404,
    });
    await expect(invoices.update("missing", {})).rejects.toMatchObject({
      status: 404,
    });

    expect(await invoices.delete("inv-1")).toEqual({ deleted: true });
    expect(mock.queries.at(-1)).toEqual({
      sql: 'DELETE FROM "Invoice" WHERE "id" = $1 RETURNING *',
      params: ["inv-1"],
    });
    expect(await invoices.delete("inv-1")).toEqual({ deleted: false });
  });

  it("prefixes table names when schema option is set", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      schema: "app",
      tables: {
        Invoice: ["id", "ownerId", "amount"],
      },
    });
    const invoices = db.table<{ id: string; ownerId: string; amount: number }>(
      "Invoice",
    );

    await invoices.create({ id: "inv-1", ownerId: "u1", amount: 42 });
    expect(mock.queries[0]?.sql).toBe(
      'INSERT INTO "app"."Invoice" ("id", "ownerId", "amount") VALUES ($1, $2, $3) RETURNING *',
    );
    expect(await invoices.get("inv-1")).toEqual({
      id: "inv-1",
      ownerId: "u1",
      amount: 42,
    });
    expect(mock.queries[1]?.sql).toBe(
      'SELECT * FROM "app"."Invoice" WHERE "id" = $1',
    );
  });

  it("rejects unknown tables, invalid schemas, and injected column keys with 400", async () => {
    const mock = createMockPgClient();

    expect(() =>
      createPostgresDb(mock.client, {
        schema: 'app"; DROP TABLE "Invoice"; --',
        tables: { Invoice: ["id", "ownerId"] },
      }),
    ).toThrow(VerdictHttpError);

    try {
      createPostgresDb(mock.client, {
        schema: "1bad",
        tables: { Invoice: ["id"] },
      });
      expect.unreachable("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(VerdictHttpError);
      expect((err as VerdictHttpError).status).toBe(400);
    }

    const db = createPostgresDb(mock.client, {
      tables: {
        Invoice: ["id", "ownerId"],
      },
    });

    expect(() => db.table('Invoice"; DROP TABLE "Invoice"; --')).toThrow(
      VerdictHttpError,
    );

    const invoices = db.table<Row>("Invoice");
    await expect(
      invoices.list({ 'ownerId" = $1 OR 1=1 --': "u1" }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      invoices.create({ id: "x", "evil); DROP TABLE Invoice; --": "1" }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      invoices.update("x", { "amount = 999 --": 1 }),
    ).rejects.toMatchObject({ status: 400 });
    expect(mock.queries).toHaveLength(0);
  });

  it("wraps transaction callbacks in BEGIN/COMMIT and BEGIN/ROLLBACK on error", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Invoice: ["id", "ownerId", "amount"],
      },
    });

    const committed = await db.transaction(async (txDb) => {
      return txDb
        .table<{ id: string; ownerId: string; amount: number }>("Invoice")
        .create({ id: "inv-ok", ownerId: "u1", amount: 10 });
    });
    expect(committed.id).toBe("inv-ok");
    expect(mock.queries.map((q) => q.sql)).toEqual([
      "BEGIN",
      'INSERT INTO "Invoice" ("id", "ownerId", "amount") VALUES ($1, $2, $3) RETURNING *',
      "COMMIT",
    ]);

    mock.queries.length = 0;
    const boom = new Error("tx failed");
    await expect(
      db.transaction(async (txDb) => {
        await txDb
          .table<{ id: string; ownerId: string; amount: number }>("Invoice")
          .create({ id: "inv-rb", ownerId: "u1", amount: 99 });
        throw boom;
      }),
    ).rejects.toBe(boom);

    expect(mock.queries.map((q) => q.sql)).toEqual([
      "BEGIN",
      'INSERT INTO "Invoice" ("id", "ownerId", "amount") VALUES ($1, $2, $3) RETURNING *',
      "ROLLBACK",
    ]);
    expect(await db.table("Invoice").find("inv-rb")).toBeNull();
    expect(await db.table("Invoice").find("inv-ok")).not.toBeNull();
  });

  it("supports LIMIT and OFFSET pagination with numbered $k/$m parameters and rejects invalid bounds", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Invoice: ["id", "ownerId", "amount"],
      },
    });
    const invoices = db.table<{ id: string; ownerId: string; amount: number }>(
      "Invoice",
    );

    await invoices.create({ id: "i1", ownerId: "u1", amount: 10 });
    await invoices.create({ id: "i2", ownerId: "u1", amount: 20 });
    await invoices.create({ id: "i3", ownerId: "u1", amount: 30 });
    await invoices.create({ id: "i4", ownerId: "u2", amount: 40 });

    const page = await invoices.list({ ownerId: "u1" }, { limit: 2, offset: 1 });
    expect(page.map((r) => r.id)).toEqual(["i2", "i3"]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "ownerId" = $1 LIMIT $2 OFFSET $3',
      params: ["u1", 2, 1],
    });

    const limitOnly = await invoices.list({}, { limit: 2 });
    expect(limitOnly.map((r) => r.id)).toEqual(["i1", "i2"]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" LIMIT $1',
      params: [2],
    });

    const offsetOnly = await invoices.list(undefined, { offset: 2 });
    expect(offsetOnly.map((r) => r.id)).toEqual(["i3", "i4"]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" OFFSET $1',
      params: [2],
    });

    const qCountBefore = mock.queries.length;
    await expect(invoices.list({}, { limit: -1 })).rejects.toMatchObject({
      status: 400,
    });
    await expect(invoices.list({}, { limit: 1.5 })).rejects.toMatchObject({
      status: 400,
    });
    await expect(invoices.list({}, { offset: -5 })).rejects.toMatchObject({
      status: 400,
    });
    await expect(invoices.list({}, { offset: 0.25 })).rejects.toMatchObject({
      status: 400,
    });
    expect(mock.queries).toHaveLength(qCountBefore);
  });

  it("enforces conditional where clauses on update and delete with 409 conflicts", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Ticket: ["id", "status", "title"],
      },
    });
    const tickets = db.table<{ id: string; status: string; title: string }>(
      "Ticket",
    );

    await tickets.create({ id: "t1", status: "Open", title: "Initial" });

    await expect(
      tickets.update(
        "t1",
        { status: "Resolved" },
        { where: { status: { in: ["Triaged"] } } },
      ),
    ).rejects.toMatchObject({ status: 409 });

    await expect(
      tickets.update(
        "missing",
        { status: "Resolved" },
        { where: { status: { in: ["Open"] } } },
      ),
    ).rejects.toMatchObject({ status: 404 });

    await expect(
      tickets.update(
        "t1",
        { status: "Resolved" },
        { where: { status: { in: [] } } },
      ),
    ).rejects.toMatchObject({ status: 409 });

    const updated = await tickets.update(
      "t1",
      { status: "Triaged" },
      { where: { status: { in: ["Open", "Pending"] } } },
    );
    expect(updated.status).toBe("Triaged");

    await expect(
      tickets.delete("t1", { where: { status: { eq: "Open" } } }),
    ).rejects.toMatchObject({ status: 409 });

    await expect(
      tickets.delete("t1", { where: { status: { in: [] } } }),
    ).rejects.toMatchObject({ status: 409 });

    expect(
      await tickets.delete("missing", { where: { status: { eq: "Open" } } }),
    ).toEqual({ deleted: false });

    expect(
      await tickets.delete("t1", { where: { status: { eq: "Triaged" } } }),
    ).toEqual({ deleted: true });
  });

  it("checks out a dedicated PoolClient for transactions and always releases it", async () => {
    const poolQueries: string[] = [];
    const clientQueries: string[] = [];
    let releasedCount = 0;

    const rows = new Map<string, Row>([
      ["a1", { id: "a1", balance: 100 }],
    ]);

    const poolClient: PgPoolClient = {
      async query<R extends Row = Row>(
        sql: string,
        params: readonly unknown[] = [],
      ): Promise<PgQueryResult<R>> {
        clientQueries.push(sql);
        if (sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK") {
          return { rows: [] };
        }
        if (sql.startsWith('SELECT * FROM "Account"')) {
          const row = rows.get(String(params[0]));
          return { rows: row ? [structuredClone(row) as R] : [] };
        }
        if (sql.startsWith('UPDATE "Account"')) {
          const row = rows.get(String(params[1]));
          if (!row) return { rows: [] };
          row["balance"] = params[0];
          return { rows: [structuredClone(row) as R] };
        }
        return { rows: [] };
      },
      release(): void {
        releasedCount += 1;
      },
    };

    const pool: PgQueryable = {
      async query<R extends Row = Row>(
        sql: string,
      ): Promise<PgQueryResult<R>> {
        poolQueries.push(sql);
        return { rows: [] };
      },
      async connect(): Promise<PgPoolClient> {
        return poolClient;
      },
    };

    const db = createPostgresDb(pool, {
      tables: { Account: ["id", "balance"] },
    });

    const ok = await db.transaction(async (txDb) => {
      const acc = await txDb
        .table<{ id: string; balance: number }>("Account")
        .get("a1");
      return txDb
        .table<{ id: string; balance: number }>("Account")
        .update("a1", { balance: acc.balance - 20 });
    });
    expect(ok.balance).toBe(80);
    expect(poolQueries).toHaveLength(0);
    expect(clientQueries[0]).toBe("BEGIN");
    expect(clientQueries.at(-1)).toBe("COMMIT");
    expect(releasedCount).toBe(1);

    clientQueries.length = 0;
    await expect(
      db.transaction(async (txDb) => {
        await txDb.table("Account").get("a1");
        throw new VerdictHttpError(409, "abort");
      }),
    ).rejects.toMatchObject({ status: 409 });
    expect(poolQueries).toHaveLength(0);
    expect(clientQueries[0]).toBe("BEGIN");
    expect(clientQueries.at(-1)).toBe("ROLLBACK");
    expect(releasedCount).toBe(2);
  });

  it("supports atomic increment with validation and conditional where clauses", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Org: ["id", "scanCredits", "status"],
      },
    });
    const orgs = db.table<{ id: string; scanCredits: number; status: string }>(
      "Org",
    );
    await orgs.create({ id: "o1", scanCredits: 500, status: "Active" });

    expect(await orgs.increment("o1", { scanCredits: 100 })).toEqual({
      updated: true,
    });
    expect(mock.queries.at(-1)).toEqual({
      sql: 'UPDATE "Org" SET "scanCredits" = "scanCredits" + $1 WHERE "id" = $2 RETURNING "id"',
      params: [100, "o1"],
    });
    expect((await orgs.get("o1")).scanCredits).toBe(600);

    await orgs.increment("o1", { scanCredits: -50 });
    expect((await orgs.get("o1")).scanCredits).toBe(550);

    await expect(orgs.increment("missing", { scanCredits: 10 })).rejects.toMatchObject({
      status: 404,
    });
    await expect(
      orgs.increment(
        "o1",
        { scanCredits: 10 },
        { where: { status: { eq: "Paused" } } },
      ),
    ).rejects.toMatchObject({ status: 409 });

    await expect(orgs.increment("o1", {})).rejects.toMatchObject({ status: 400 });
    await expect(orgs.increment("o1", { id: 1 })).rejects.toMatchObject({
      status: 400,
    });
    await expect(orgs.increment("o1", { scanCredits: 1.5 })).rejects.toMatchObject({
      status: 400,
    });
    await expect(orgs.increment("o1", { scanCredits: Number.NaN })).rejects.toMatchObject({
      status: 400,
    });
    await expect(orgs.increment("o1", { ghost: 1 })).rejects.toMatchObject({
      status: 400,
    });
  });

  it("supports findFirst with single, multi-field, null filters, misses, and unknown column 400", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Invoice: ["id", "ownerId", "amount", "active", "note"],
      },
    });
    const invoices = db.table<InvoiceRow>("Invoice");

    await invoices.create({
      id: "inv-1",
      ownerId: "u1",
      amount: 100,
      active: true,
      note: null,
    });
    await invoices.create({
      id: "inv-2",
      ownerId: "u1",
      amount: 200,
      active: false,
      note: "paid",
    });

    const single = await invoices.findFirst({ ownerId: "u1" });
    expect(single?.id).toBe("inv-1");
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "ownerId" = $1 LIMIT 1',
      params: ["u1"],
    });

    const multi = await invoices.findFirst({ ownerId: "u1", active: false });
    expect(multi?.id).toBe("inv-2");
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "ownerId" = $1 AND "active" = $2 LIMIT 1',
      params: ["u1", false],
    });

    const nullMatch = await invoices.findFirst({ note: null });
    expect(nullMatch?.id).toBe("inv-1");
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Invoice" WHERE "note" IS NULL LIMIT 1',
      params: [],
    });

    const miss = await invoices.findFirst({ ownerId: "missing" });
    expect(miss).toBeNull();

    const qCount = mock.queries.length;
    await expect(
      invoices.findFirst({ unknownCol: "x" }),
    ).rejects.toMatchObject({ status: 400 });
    expect(mock.queries).toHaveLength(qCount);
  });

  it("supports orderBy sorting, NULLS LAST, multi-column tie-breaking, pagination, and input validation", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: {
        Task: ["id", "orgId", "priority", "title"],
      },
    });
    const tasks = db.table<{
      id: string;
      orgId: string;
      priority: number | null;
      title: string;
    }>("Task");

    await tasks.create({ id: "t1", orgId: "o1", priority: 1, title: "charlie" });
    await tasks.create({ id: "t2", orgId: "o1", priority: 3, title: "alpha" });
    await tasks.create({ id: "t3", orgId: "o1", priority: null, title: "delta" });
    await tasks.create({ id: "t4", orgId: "o1", priority: 3, title: "bravo" });
    await tasks.create({ id: "t5", orgId: "o2", priority: 9, title: "other" });

    const byPriorityAsc = await tasks.list(
      { orgId: "o1" },
      { orderBy: { priority: "asc" } },
    );
    expect(byPriorityAsc.map((r) => r.id)).toEqual(["t1", "t2", "t4", "t3"]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Task" WHERE "orgId" = $1 ORDER BY "priority" ASC NULLS LAST',
      params: ["o1"],
    });

    const byPriorityDesc = await tasks.list(
      { orgId: "o1" },
      { orderBy: { priority: "desc", id: "asc" } },
    );
    expect(byPriorityDesc.map((r) => r.id)).toEqual(["t2", "t4", "t1", "t3"]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Task" WHERE "orgId" = $1 ORDER BY "priority" DESC NULLS LAST, "id" ASC NULLS LAST',
      params: ["o1"],
    });

    const byTitleAsc = await tasks.list(
      { orgId: "o1" },
      { orderBy: { title: "asc" } },
    );
    expect(byTitleAsc.map((r) => r.title)).toEqual([
      "alpha",
      "bravo",
      "charlie",
      "delta",
    ]);

    const paged = await tasks.list(
      { orgId: "o1" },
      { limit: 2, offset: 1, orderBy: { priority: "desc", id: "asc" } },
    );
    expect(paged.map((r) => r.id)).toEqual(["t4", "t1"]);
    expect(mock.queries.at(-1)).toEqual({
      sql: 'SELECT * FROM "Task" WHERE "orgId" = $1 ORDER BY "priority" DESC NULLS LAST, "id" ASC NULLS LAST LIMIT $2 OFFSET $3',
      params: ["o1", 2, 1],
    });

    const qCount = mock.queries.length;
    await expect(
      tasks.list({ orgId: "o1" }, { orderBy: { ['id" OR 1=1;--']: "asc" } }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      tasks.list(
        { orgId: "o1" },
        { orderBy: { priority: "DESC; DROP TABLE Task" as "desc" } },
      ),
    ).rejects.toMatchObject({ status: 400 });
    expect(mock.queries).toHaveLength(qCount);
  });

  it("supports durable Postgres rate limiter, idempotency, and agent budget stores on direct client", async () => {
    const mock = createMockPgClient();
    let now = 1_000;

    const rl = createPostgresRateLimiter(mock.client, {
      endpoint: "transfer",
      schema: "app",
      max: 2,
      windowMs: 500,
      now: () => now,
    });
    expect(await rl.check("u1")).toBe(true);
    expect(await rl.check("u1")).toBe(true);
    expect(await rl.check("u1")).toBe(false);
    expect(
      mock.queries.some((q) =>
        q.sql.includes("pg_advisory_xact_lock(hashtextextended($1, 0))"),
      ),
    ).toBe(true);
    expect(
      mock.queries.some((q) =>
        q.sql.includes("pg_advisory_xact_lock(hashtextextended($1, 0))") &&
        String(q.params[0]).startsWith("app:_verdict_rate_limits:"),
      ),
    ).toBe(true);
    expect(
      mock.queries.some((q) => q.sql.includes('"app"."_verdict_rate_limits"')),
    ).toBe(true);
    now = 1_500;
    expect(await rl.check("u1")).toBe(true);

    const idem = createPostgresIdempotencyStore(mock.client, {
      endpoint: "transfer",
      schema: "app",
      now: () => now,
    });
    expect(await idem.get("k1")).toBeUndefined();
    await idem.set("k1", { status: 200, body: { ok: true }, fingerprint: "fp1" });
    await idem.set("k1", { status: 500, body: { ok: false }, fingerprint: "fp2" });
    expect(await idem.get("k1")).toEqual({
      status: 200,
      body: { ok: true },
      fingerprint: "fp1",
    });

    const budget = createPostgresAgentBudgetStore(mock.client, {
      endpoint: "transfer",
      schema: "app",
      maxTotal: 1000,
      windowMs: 10_000,
      now: () => now,
    });
    expect(await budget.consume("agent1", 400)).toBe(true);
    expect(await budget.consume("agent1", 400)).toBe(true);
    expect(await budget.consume("agent1", 300)).toBe(false);
    expect(await budget.consume("agent1", 200)).toBe(true);
    expect(await budget.consume("agent1", 1)).toBe(false);
    expect(await budget.consume("agent1", -5)).toBe(false);

    now = 11_500;
    expect(await budget.consume("agent1", 400)).toBe(true);
  });

  it("checks out and releases PoolClient for durable Postgres stores and rejects invalid table/schema names", async () => {
    const mock = createMockPgClient();
    let released = 0;
    const poolClient: PgPoolClient = {
      query: mock.client.query,
      release(): void {
        released += 1;
      },
    };
    const pool: PgQueryable = {
      query: mock.client.query,
      async connect(): Promise<PgPoolClient> {
        return poolClient;
      },
    };

    const rl = createPostgresRateLimiter(pool, {
      endpoint: "ep",
      max: 1,
      windowMs: 1000,
      now: () => 1000,
    });
    expect(await rl.check("u1")).toBe(true);
    expect(await rl.check("u1")).toBe(false);
    expect(released).toBe(2);

    const budget = createPostgresAgentBudgetStore(pool, {
      endpoint: "ep",
      maxTotal: 500,
      windowMs: 1000,
      now: () => 1000,
    });
    expect(await budget.consume("a1", 300)).toBe(true);
    expect(await budget.consume("a1", 300)).toBe(false);
    expect(released).toBe(4);

    const badMock = createMockPgClient();
    expect(() =>
      createPostgresRateLimiter(badMock.client, {
        max: 1,
        windowMs: 1000,
        tableName: 'bad"; DROP TABLE x;--',
      }),
    ).toThrowError(expect.objectContaining({ status: 400 }));
    expect(() =>
      createPostgresIdempotencyStore(badMock.client, {
        schema: "1bad-schema",
      }),
    ).toThrowError(expect.objectContaining({ status: 400 }));
    expect(() =>
      createPostgresAgentBudgetStore(badMock.client, {
        maxTotal: 100,
        windowMs: 1000,
        schema: 'public";--',
      }),
    ).toThrowError(expect.objectContaining({ status: 400 }));
    expect(badMock.queries).toHaveLength(0);
  });

  it("uses FOR UPDATE on empty-patch update, SAVEPOINT on nested txDb.transaction, refunds budgets, and rejects unknown where ops", async () => {
    const mock = createMockPgClient();
    const db = createPostgresDb(mock.client, {
      tables: { Ticket: ["id", "status"] },
    });
    const tickets = db.table<{ id: string; status: string }>("Ticket");
    await tickets.create({ id: "t1", status: "Open" });

    await expect(
      tickets.update("t1", {}, { where: { status: { eq: "Closed" } } }),
    ).rejects.toMatchObject({ status: 409 });
    expect(
      mock.queries.some((q) =>
        q.sql === 'SELECT * FROM "Ticket" WHERE "id" = $1 AND "status" = $2 FOR UPDATE',
      ),
    ).toBe(true);

    await expect(
      tickets.update("t1", {}, { where: { status: { ne: "Closed" } as unknown as { eq: string } } }),
    ).rejects.toMatchObject({ status: 400 });

    await db.transaction(async (txDb) => {
      await txDb.table<{ id: string; status: string }>("Ticket").create({ id: "t-outer", status: "Open" });
      await expect(
        txDb.transaction(async (nestedDb) => {
          await nestedDb.table<{ id: string; status: string }>("Ticket").create({ id: "t-inner", status: "Open" });
          throw new Error("inner rollback");
        }),
      ).rejects.toThrow("inner rollback");
    });
    expect(await tickets.find("t-outer")).not.toBeNull();
    expect(await tickets.find("t-inner")).toBeNull();
    expect(mock.queries.some((q) => q.sql.startsWith("SAVEPOINT "))).toBe(true);
    expect(mock.queries.some((q) => q.sql.startsWith("ROLLBACK TO SAVEPOINT "))).toBe(true);

    const budget = createPostgresAgentBudgetStore(mock.client, {
      endpoint: "spend",
      schema: "app",
      maxTotal: 1000,
      windowMs: 60_000,
      now: () => 1_000,
    });
    expect(await budget.consume("a1", 400)).toBe(true);
    expect(await budget.consume("a1", 500)).toBe(true);
    expect(await budget.consume("a1", 200)).toBe(false);
    expect(await budget.refund!("a1", 600)).toBe(true);
    expect(await budget.consume("a1", 700)).toBe(true);
    expect(await budget.consume("a1", 1)).toBe(false);
  });
});
