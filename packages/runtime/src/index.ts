export interface AuthUser {
  id: string;
  role: string;
  isActive: boolean;
  kind: "human" | "agent";
  tenantId?: string;
  scopes?: string[];
}

export class VerdictHttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "VerdictHttpError";
    this.status = status;
  }
}

export function deny(status: number, message?: string): never {
  throw new VerdictHttpError(status, message ?? "Denied");
}

export type SortDirection = "asc" | "desc";
export type OrderBySpec = Record<string, SortDirection>;

export interface ListOptions {
  limit?: number;
  offset?: number;
  orderBy?: OrderBySpec;
}

export function validateListOptions(options: ListOptions | undefined): {
  limit: number | undefined;
  offset: number | undefined;
  orderBy: Array<[string, SortDirection]>;
} {
  if (options === undefined) {
    return { limit: undefined, offset: undefined, orderBy: [] };
  }
  const { limit, offset } = options;
  if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 0)) {
    throw new VerdictHttpError(
      400,
      "Invalid list option 'limit': must be a non-negative integer",
    );
  }
  if (offset !== undefined && (!Number.isSafeInteger(offset) || offset < 0)) {
    throw new VerdictHttpError(
      400,
      "Invalid list option 'offset': must be a non-negative integer",
    );
  }
  const orderBy: Array<[string, SortDirection]> = [];
  if (options.orderBy !== undefined) {
    if (
      typeof options.orderBy !== "object" ||
      options.orderBy === null ||
      Array.isArray(options.orderBy)
    ) {
      throw new VerdictHttpError(
        400,
        "Invalid list option 'orderBy': must be an object mapping column names to 'asc' or 'desc'",
      );
    }
    for (const [col, dir] of Object.entries(options.orderBy)) {
      if (dir !== "asc" && dir !== "desc") {
        throw new VerdictHttpError(
          400,
          `Invalid sort direction for '${col}': must be 'asc' or 'desc'`,
        );
      }
      orderBy.push([col, dir]);
    }
  }
  return { limit, offset, orderBy };
}

function compareOrderValues(a: unknown, b: unknown, dir: SortDirection): number {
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
  return dir === "desc" ? -cmp : cmp;
}

export type CreateRecordInput<T extends object> = "id" extends keyof T
  ? Omit<T, "id"> & { id?: T["id"] }
  : T;

export type ColumnCondition =
  | { eq: unknown }
  | { in: readonly unknown[] };

export interface WriteConditionOptions {
  where?: Record<string, ColumnCondition>;
}

export function assertStateTransition(
  current: unknown,
  allowedFrom: readonly string[],
  toState: string,
  label: string,
): void {
  if (typeof current !== "string" || !allowedFrom.includes(current)) {
    deny(
      409,
      `Invalid state transition on ${label}: cannot transition from '${String(current)}' to '${toState}'`,
    );
  }
}

export function matchesWriteConditions(
  row: Record<string, unknown>,
  where: Record<string, ColumnCondition> | undefined,
): boolean {
  if (where === undefined) {
    return true;
  }
  for (const [col, cond] of Object.entries(where)) {
    if (typeof cond !== "object" || cond === null || Array.isArray(cond)) {
      throw new VerdictHttpError(400, "Invalid write condition");
    }
    const hasEq = Object.hasOwn(cond, "eq");
    const hasIn = Object.hasOwn(cond, "in");
    if (hasEq === hasIn) {
      throw new VerdictHttpError(400, "Invalid write condition");
    }
    const rowValue = Object.hasOwn(row, col) ? row[col] : undefined;
    if (hasEq) {
      if (!Object.is(rowValue, (cond as { eq: unknown }).eq)) {
        return false;
      }
    } else {
      const values = (cond as { in: unknown }).in;
      if (!Array.isArray(values)) {
        throw new VerdictHttpError(400, "Invalid write condition");
      }
      if (values.length === 0) {
        return false;
      }
      if (!values.some((v) => Object.is(rowValue, v))) {
        return false;
      }
    }
  }
  return true;
}

export function validateIncrementDeltas(
  deltas: Record<string, number>,
): Array<[string, number]> {
  const entries = Object.entries(deltas);
  if (entries.length === 0) {
    throw new VerdictHttpError(400, "Increment deltas must be non-empty");
  }
  for (const [key, value] of entries) {
    if (key === "id") {
      throw new VerdictHttpError(400, "Cannot increment primary key 'id'");
    }
    if (typeof value !== "number" || !Number.isSafeInteger(value)) {
      throw new VerdictHttpError(
        400,
        `Invalid increment delta for '${key}': must be a safe integer`,
      );
    }
  }
  return entries;
}

export interface VerdictDbTable<
  T extends object = Record<string, unknown>,
> {
  get(id: string): Promise<T>;
  find(id: string): Promise<T | null>;
  findFirst(filter?: Record<string, unknown>): Promise<T | null>;
  list(filter?: Record<string, unknown>, options?: ListOptions): Promise<T[]>;
  create(data: CreateRecordInput<T>): Promise<T>;
  update(id: string, patch: Partial<T>, options?: WriteConditionOptions): Promise<T>;
  increment(
    id: string,
    deltas: Record<string, number>,
    options?: WriteConditionOptions,
  ): Promise<{ updated: boolean }>;
  delete(id: string, options?: WriteConditionOptions): Promise<{ deleted: boolean }>;
}

export function project<
  T extends object,
  K extends keyof T,
>(rows: readonly T[], keys: readonly K[]): Pick<T, K>[] {
  return rows.map((row) => {
    const out = {} as Pick<T, K>;
    for (const key of keys) {
      out[key] = row[key];
    }
    return out;
  });
}

export interface VerdictDbAdapter {
  table<T extends object = Record<string, unknown>>(
    name: string,
  ): VerdictDbTable<T>;
  transaction?<R>(fn: (txDb: VerdictDbAdapter) => Promise<R>): Promise<R>;
}

export async function runInTransaction<R>(
  db: VerdictDbAdapter,
  fn: (txDb: VerdictDbAdapter) => Promise<R>,
): Promise<R> {
  if (db.transaction === undefined) {
    throw new VerdictHttpError(500, "Database adapter does not support transactions");
  }
  return db.transaction(fn);
}

function cloneValue<T>(value: T): T {
  return structuredClone(value);
}

function generateRecordId(): string {
  return globalThis.crypto.randomUUID();
}

export function createMemoryDb(
  seed?: Record<string, Record<string, Record<string, unknown>>>,
): VerdictDbAdapter {
  const store = new Map<string, Map<string, Record<string, unknown>>>();

  if (seed !== undefined) {
    for (const [tableName, rows] of Object.entries(seed)) {
      const tableMap = new Map<string, Record<string, unknown>>();
      for (const [rowId, row] of Object.entries(rows)) {
        tableMap.set(rowId, cloneValue(row));
      }
      store.set(tableName, tableMap);
    }
  }

  function getTableMap(name: string): Map<string, Record<string, unknown>> {
    let tableMap = store.get(name);
    if (tableMap === undefined) {
      tableMap = new Map<string, Record<string, unknown>>();
      store.set(name, tableMap);
    }
    return tableMap;
  }

  function snapshotStore(): Map<string, Map<string, Record<string, unknown>>> {
    const snapshot = new Map<string, Map<string, Record<string, unknown>>>();
    for (const [tableName, tableMap] of store) {
      const copy = new Map<string, Record<string, unknown>>();
      for (const [rowId, row] of tableMap) {
        copy.set(rowId, cloneValue(row));
      }
      snapshot.set(tableName, copy);
    }
    return snapshot;
  }

  function restoreStore(
    snapshot: Map<string, Map<string, Record<string, unknown>>>,
  ): void {
    for (const [tableName, currentMap] of store) {
      const savedMap = snapshot.get(tableName);
      if (savedMap === undefined) {
        currentMap.clear();
        store.delete(tableName);
      } else {
        currentMap.clear();
        for (const [rowId, row] of savedMap) {
          currentMap.set(rowId, row);
        }
      }
    }
    for (const [tableName, savedMap] of snapshot) {
      if (!store.has(tableName)) {
        store.set(tableName, savedMap);
      }
    }
  }

  let txTail: Promise<void> = Promise.resolve();

  function createTxAdapter(depth: number): VerdictDbAdapter {
    return {
      table: adapter.table,
      async transaction<R>(
        fn: (txDb: VerdictDbAdapter) => Promise<R>,
      ): Promise<R> {
        if (depth > 0) {
          const snapshot = snapshotStore();
          try {
            return await fn(createTxAdapter(depth + 1));
          } catch (err) {
            restoreStore(snapshot);
            throw err;
          }
        }
        let release!: () => void;
        const prev = txTail;
        txTail = new Promise<void>((resolve) => {
          release = resolve;
        });
        await prev;
        const snapshot = snapshotStore();
        try {
          return await fn(createTxAdapter(1));
        } catch (err) {
          restoreStore(snapshot);
          throw err;
        } finally {
          release();
        }
      },
    };
  }

  const adapter: VerdictDbAdapter = {
    table<T extends object = Record<string, unknown>>(
      name: string,
    ): VerdictDbTable<T> {
      const tableMap = getTableMap(name);
      return {
        async get(id: string): Promise<T> {
          const row = tableMap.get(id);
          if (row === undefined) {
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          return cloneValue(row) as T;
        },
        async find(id: string): Promise<T | null> {
          const row = tableMap.get(id);
          if (row === undefined) {
            return null;
          }
          return cloneValue(row) as T;
        },
        async findFirst(filter?: Record<string, unknown>): Promise<T | null> {
          const entries = filter !== undefined ? Object.entries(filter) : [];
          for (const row of tableMap.values()) {
            if (entries.every(([k, v]) => Object.is(row[k], v))) {
              return cloneValue(row) as T;
            }
          }
          return null;
        },
        async list(
          filter?: Record<string, unknown>,
          options?: ListOptions,
        ): Promise<T[]> {
          const { limit, offset, orderBy } = validateListOptions(options);
          const entries = filter !== undefined ? Object.entries(filter) : [];
          const results: T[] = [];
          for (const row of tableMap.values()) {
            if (entries.every(([k, v]) => Object.is(row[k], v))) {
              results.push(cloneValue(row) as T);
            }
          }
          if (orderBy.length > 0) {
            results.sort((a, b) => {
              const aRow = a as Record<string, unknown>;
              const bRow = b as Record<string, unknown>;
              for (const [col, dir] of orderBy) {
                const cmp = compareOrderValues(aRow[col], bRow[col], dir);
                if (cmp !== 0) {
                  return cmp;
                }
              }
              return 0;
            });
          }
          const start = offset ?? 0;
          if (limit !== undefined) {
            return results.slice(start, start + limit);
          }
          return start > 0 ? results.slice(start) : results;
        },
        async create(data: CreateRecordInput<T>): Promise<T> {
          const inputRecord = data as Record<string, unknown>;
          const rawId = inputRecord["id"];
          const id =
            typeof rawId === "string" && rawId.length > 0
              ? rawId
              : generateRecordId();
          if (tableMap.has(id)) {
            throw new VerdictHttpError(409, `Record already exists in ${name}: ${id}`);
          }
          const record: Record<string, unknown> = {
            ...cloneValue(inputRecord),
            id,
          };
          tableMap.set(id, record);
          return cloneValue(record) as T;
        },
        async update(
          id: string,
          patch: Partial<T>,
          options?: WriteConditionOptions,
        ): Promise<T> {
          const existing = tableMap.get(id);
          if (existing === undefined) {
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          if (!matchesWriteConditions(existing, options?.where)) {
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }
          const updated: Record<string, unknown> = {
            ...cloneValue(existing),
            ...cloneValue(patch),
            id,
          };
          tableMap.set(id, updated);
          return cloneValue(updated) as T;
        },
        async increment(
          id: string,
          deltas: Record<string, number>,
          options?: WriteConditionOptions,
        ): Promise<{ updated: boolean }> {
          const entries = validateIncrementDeltas(deltas);
          const existing = tableMap.get(id);
          if (existing === undefined) {
            throw new VerdictHttpError(404, `Record not found in ${name}: ${id}`);
          }
          if (!matchesWriteConditions(existing, options?.where)) {
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }
          const next: Record<string, unknown> = cloneValue(existing);
          for (const [key, delta] of entries) {
            const current = next[key];
            if (typeof current !== "number") {
              throw new VerdictHttpError(
                400,
                `Cannot increment non-numeric field '${key}' on table '${name}'`,
              );
            }
            const sum = current + delta;
            if (!Number.isSafeInteger(sum)) {
              throw new VerdictHttpError(
                400,
                `Increment overflow for field '${key}' on table '${name}'`,
              );
            }
            next[key] = sum;
          }
          tableMap.set(id, next);
          return { updated: true };
        },
        async delete(
          id: string,
          options?: WriteConditionOptions,
        ): Promise<{ deleted: boolean }> {
          const existing = tableMap.get(id);
          if (existing === undefined) {
            return { deleted: false };
          }
          if (!matchesWriteConditions(existing, options?.where)) {
            throw new VerdictHttpError(
              409,
              `Concurrent state conflict in ${name}: ${id}`,
            );
          }
          return { deleted: tableMap.delete(id) };
        },
      };
    },
    async transaction<R>(
      fn: (txDb: VerdictDbAdapter) => Promise<R>,
    ): Promise<R> {
      let release!: () => void;
      const prev = txTail;
      txTail = new Promise<void>((resolve) => {
        release = resolve;
      });
      await prev;
      const snapshot = snapshotStore();
      try {
        return await fn(createTxAdapter(1));
      } catch (err) {
        restoreStore(snapshot);
        throw err;
      } finally {
        release();
      }
    },
  };
  return adapter;
}

const DURATION_MULTIPLIERS: Record<string, number> = {
  ms: 1,
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

export function parseDurationMs(per: string): number {
  const match = /^(\d+)(ms|s|m|h|d)$/.exec(per.trim());
  if (match === null) {
    throw new Error(`Invalid duration: '${per}'`);
  }
  const amount = Number(match[1]);
  const unit = match[2];
  const multiplier = unit !== undefined ? DURATION_MULTIPLIERS[unit] : undefined;
  if (!Number.isFinite(amount) || amount <= 0 || multiplier === undefined) {
    throw new Error(`Invalid duration: '${per}'`);
  }
  const result = amount * multiplier;
  if (!Number.isFinite(result)) {
    throw new Error(`Invalid duration: '${per}'`);
  }
  return result;
}

export interface RateLimiter {
  check(key: string): boolean | Promise<boolean>;
}

export interface RateLimiterFactoryContext {
  endpoint: string;
  max: number;
  windowMs: number;
  per: string;
  now?: () => number;
}

export function createRateLimiter(
  max: number,
  windowMs: number,
  now: () => number = Date.now,
  maxKeys = 10_000,
): RateLimiter {
  if (
    !Number.isFinite(max) ||
    max <= 0 ||
    !Number.isFinite(windowMs) ||
    windowMs <= 0 ||
    !Number.isInteger(maxKeys) ||
    maxKeys < 1
  ) {
    return {
      check(): boolean {
        return false;
      },
    };
  }

  const hits = new Map<string, number[]>();
  let nextSweepAt = Number.POSITIVE_INFINITY;

  return {
    check(key: string): boolean {
      const current = now();
      if (typeof current !== "number" || !Number.isFinite(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      if (hits.size >= maxKeys || current >= nextSweepAt) {
        let earliestExpiry = Number.POSITIVE_INFINITY;
        for (const [k, timestamps] of hits) {
          const kept = timestamps.filter((ts) => ts > cutoff);
          if (kept.length === 0) {
            hits.delete(k);
          } else {
            hits.set(k, kept);
            let minTs = kept[0]!;
            for (let i = 1; i < kept.length; i += 1) {
              const ts = kept[i]!;
              if (ts < minTs) {
                minTs = ts;
              }
            }
            const exp = minTs + windowMs;
            if (exp < earliestExpiry) {
              earliestExpiry = exp;
            }
          }
        }
        nextSweepAt = earliestExpiry;
      }
      const existing = hits.get(key);
      const active =
        existing !== undefined ? existing.filter((ts) => ts > cutoff) : [];
      if (active.length >= max) {
        if (active.length === 0) {
          hits.delete(key);
        } else {
          hits.set(key, active);
        }
        return false;
      }
      if ((existing === undefined || active.length === 0) && hits.size >= maxKeys) {
        return false;
      }
      active.push(current);
      hits.set(key, active);
      nextSweepAt = Math.min(nextSweepAt, current + windowMs);
      return true;
    },
  };
}

export interface IdempotencyEntry {
  status: number;
  body: unknown;
  fingerprint?: string;
}

export interface IdempotencyStore {
  get(
    key: string,
  ): IdempotencyEntry | undefined | Promise<IdempotencyEntry | undefined>;
  set(key: string, entry: IdempotencyEntry): void | Promise<void>;
}

export interface IdempotencyStoreFactoryContext {
  endpoint: string;
}

export interface AgentBudgetStore {
  consume(key: string, amount: number): boolean | Promise<boolean>;
  refund?(key: string, amount: number): boolean | void | Promise<boolean | void>;
}

export interface AgentBudgetStoreFactoryContext {
  endpoint: string;
  maxTotal: number;
  windowMs: number;
  per: string;
  now?: () => number;
}

export interface ApprovalStore {
  /** Atomically records `jti` as consumed until `expiresAtMs`. Returns `true` if first use, `false` if already consumed (replay). */
  consume(jti: string, expiresAtMs: number): boolean | Promise<boolean>;
}

export interface ApprovalVerificationRequest {
  endpoint: string;
  actor: AuthUser;
  token: string | undefined;
  args: Record<string, unknown>;
}

export type ApprovalVerifier = (
  req: ApprovalVerificationRequest,
) => boolean | Promise<boolean>;

const MAX_APPROVAL_JTI_LENGTH = 256;

export function createApprovalStore(
  now: () => number = Date.now,
  maxEntries = 10_000,
): ApprovalStore {
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new VerdictHttpError(400, "Invalid maxEntries");
  }
  const consumed = new Map<string, number>();
  let nextExpiryMs = Number.POSITIVE_INFINITY;

  return {
    consume(jti: string, expiresAtMs: number): boolean {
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
      if (typeof current !== "number" || !Number.isFinite(current)) {
        return false;
      }
      if (expiresAtMs <= current) {
        return false;
      }
      if (current >= nextExpiryMs || consumed.size >= maxEntries) {
        let minExp = Number.POSITIVE_INFINITY;
        for (const [key, exp] of consumed) {
          if (exp <= current) {
            consumed.delete(key);
          } else if (exp < minExp) {
            minExp = exp;
          }
        }
        nextExpiryMs = minExp;
      }
      const existingExp = consumed.get(jti);
      if (existingExp !== undefined && existingExp > current) {
        return false;
      }
      if (consumed.size >= maxEntries) {
        throw new VerdictHttpError(503, "Approval replay store capacity exceeded");
      }
      consumed.set(jti, expiresAtMs);
      if (expiresAtMs < nextExpiryMs) {
        nextExpiryMs = expiresAtMs;
      }
      return true;
    },
  };
}

export function createAgentBudgetStore(
  maxTotal: number,
  windowMs: number,
  now: () => number = Date.now,
  maxKeys = 10_000,
): AgentBudgetStore {
  if (
    !Number.isFinite(maxTotal) ||
    maxTotal <= 0 ||
    !Number.isFinite(windowMs) ||
    windowMs <= 0 ||
    !Number.isInteger(maxKeys) ||
    maxKeys < 1
  ) {
    return {
      consume(): boolean {
        return false;
      },
    };
  }

  const entries = new Map<string, Array<{ ts: number; amount: number }>>();
  let nextSweepAt = Number.POSITIVE_INFINITY;

  return {
    consume(key: string, amount: number): boolean {
      if (
        typeof amount !== "number" ||
        !Number.isSafeInteger(amount) ||
        amount < 0
      ) {
        return false;
      }
      const current = now();
      if (typeof current !== "number" || !Number.isFinite(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      if (entries.size >= maxKeys || current >= nextSweepAt) {
        let earliestExpiry = Number.POSITIVE_INFINITY;
        for (const [k, list] of entries) {
          const kept = list.filter((e) => e.ts > cutoff);
          if (kept.length === 0) {
            entries.delete(k);
          } else {
            entries.set(k, kept);
            let minTs = kept[0]!.ts;
            for (let i = 1; i < kept.length; i += 1) {
              const ts = kept[i]!.ts;
              if (ts < minTs) {
                minTs = ts;
              }
            }
            const exp = minTs + windowMs;
            if (exp < earliestExpiry) {
              earliestExpiry = exp;
            }
          }
        }
        nextSweepAt = earliestExpiry;
      }
      const existing = entries.get(key);
      const active =
        existing !== undefined ? existing.filter((e) => e.ts > cutoff) : [];
      const spent = active.reduce((sum, e) => sum + e.amount, 0);
      if (spent + amount > maxTotal) {
        if (active.length === 0) {
          entries.delete(key);
        } else {
          entries.set(key, active);
        }
        return false;
      }
      if (amount > 0 && !entries.has(key) && entries.size >= maxKeys) {
        return false;
      }
      if (amount > 0) {
        active.push({ ts: current, amount });
        nextSweepAt = Math.min(nextSweepAt, current + windowMs);
      }
      if (active.length === 0) {
        entries.delete(key);
      } else {
        entries.set(key, active);
      }
      return true;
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
      if (typeof current !== "number" || !Number.isFinite(current)) {
        return false;
      }
      const cutoff = current - windowMs;
      const existing = entries.get(key);
      if (existing === undefined) {
        return true;
      }
      const active = existing.filter((e) => e.ts > cutoff);
      let remaining = amount;
      while (remaining > 0 && active.length > 0) {
        const last = active[active.length - 1]!;
        if (last.amount <= remaining) {
          remaining -= last.amount;
          active.pop();
        } else {
          last.amount -= remaining;
          remaining = 0;
        }
      }
      if (active.length === 0) {
        entries.delete(key);
      } else {
        entries.set(key, active);
      }
      return true;
    },
  };
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function normalizeForCanonicalJson(
  value: unknown,
  seen: WeakSet<object>,
): unknown {
  if (typeof value === "bigint") {
    return { $bigint: value.toString() };
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => normalizeForCanonicalJson(item, seen));
    }
    if (isPlainObject(value)) {
      const sorted = Object.create(null) as Record<string, unknown>;
      const keys = Object.keys(value).sort();
      for (const key of keys) {
        const prop = value[key];
        if (prop !== undefined) {
          sorted[key] = normalizeForCanonicalJson(prop, seen);
        }
      }
      return sorted;
    }
    return value;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value: unknown): string {
  try {
    const normalized = normalizeForCanonicalJson(value, new WeakSet<object>());
    return JSON.stringify(normalized) ?? "undefined";
  } catch {
    return JSON.stringify(String(value));
  }
}

export interface IdempotencyStoreOptions {
  ttlMs?: number;
  maxEntries?: number;
  now?: () => number;
}

const DEFAULT_IDEMPOTENCY_TTL_MS = 86_400_000;
const DEFAULT_IDEMPOTENCY_MAX_ENTRIES = 10_000;

export function createIdempotencyStore(
  options?: IdempotencyStoreOptions,
): IdempotencyStore {
  const ttlMs = options?.ttlMs ?? DEFAULT_IDEMPOTENCY_TTL_MS;
  const maxEntries = options?.maxEntries ?? DEFAULT_IDEMPOTENCY_MAX_ENTRIES;
  const now = options?.now ?? Date.now;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new VerdictHttpError(400, "Invalid idempotency store ttlMs");
  }
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new VerdictHttpError(400, "Invalid idempotency store maxEntries");
  }

  const entries = new Map<string, { entry: IdempotencyEntry; expiresAt: number }>();
  let nextExpiryMs = Number.POSITIVE_INFINITY;

  return {
    get(key: string): IdempotencyEntry | undefined {
      const current = now();
      if (typeof current !== "number" || !Number.isFinite(current)) {
        return undefined;
      }
      const record = entries.get(key);
      if (record === undefined) {
        return undefined;
      }
      if (record.expiresAt <= current) {
        entries.delete(key);
        return undefined;
      }
      const copy: IdempotencyEntry = {
        status: record.entry.status,
        body: cloneValue(record.entry.body),
      };
      if (record.entry.fingerprint !== undefined) {
        copy.fingerprint = record.entry.fingerprint;
      }
      return copy;
    },
    set(key: string, entry: IdempotencyEntry): void {
      const current = now();
      if (typeof current !== "number" || !Number.isFinite(current)) {
        return;
      }
      const existing = entries.get(key);
      if (existing !== undefined) {
        if (existing.expiresAt > current) {
          return;
        }
        entries.delete(key);
      }
      if (entries.size >= maxEntries || current >= nextExpiryMs) {
        let minExp = Number.POSITIVE_INFINITY;
        for (const [k, rec] of entries) {
          if (rec.expiresAt <= current) {
            entries.delete(k);
          } else if (rec.expiresAt < minExp) {
            minExp = rec.expiresAt;
          }
        }
        nextExpiryMs = minExp;
      }
      if (entries.size >= maxEntries) {
        const oldest = entries.keys().next().value;
        if (oldest !== undefined) {
          entries.delete(oldest);
        }
      }
      const stored: IdempotencyEntry = {
        status: entry.status,
        body: cloneValue(entry.body),
      };
      if (entry.fingerprint !== undefined) {
        stored.fingerprint = entry.fingerprint;
      }
      const expiresAt = current + ttlMs;
      entries.set(key, { entry: stored, expiresAt });
      nextExpiryMs = Math.min(nextExpiryMs, expiresAt);
    },
  };
}

export function redact(value: string): string {
  const atIdx = value.indexOf("@");
  if (atIdx > 0 && atIdx < value.length - 1) {
    const local = value.slice(0, atIdx);
    const domain = value.slice(atIdx + 1);
    if (domain.includes(".") && !domain.includes(" ")) {
      return `${local.slice(0, 1)}***@${domain}`;
    }
  }
  if (value.length <= 4) {
    return "[REDACTED]";
  }
  return `${value.slice(0, 1)}***${value.slice(-1)}`;
}

export function anonymize(_value: string): string {
  return "[ANONYMIZED]";
}

const CONTROL_CHARS_RE =
  /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const SPECIAL_DELIMITERS_RE =
  /<\|[^|]*\|>|\[\/?SYSTEM\]|\[\/?INST\]|<<\/?SYS>>/gi;
const IGNORE_INSTRUCTIONS_RE =
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/gi;

export function sanitize(value: unknown): string {
  let raw: string;
  if (typeof value === "string") {
    raw = value;
  } else if (value === null || value === undefined) {
    raw = "";
  } else if (
    typeof value === "number" ||
    typeof value === "boolean" ||
    typeof value === "bigint"
  ) {
    raw = String(value);
  } else {
    try {
      raw = JSON.stringify(value) ?? "";
    } catch {
      raw = String(value);
    }
  }
  let result = raw.replace(CONTROL_CHARS_RE, "");
  for (let i = 0; i < 8; i += 1) {
    const next = result
      .replace(SPECIAL_DELIMITERS_RE, "")
      .replace(IGNORE_INSTRUCTIONS_RE, "");
    if (next === result) {
      break;
    }
    result = next;
  }
  return result.trim();
}

function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n > 255) {
      return null;
    }
    octets.push(n);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isIpv4NumericLike(host: string): boolean {
  const parts = host.split(".");
  if (parts.length === 0 || parts.length > 4) {
    return false;
  }
  return parts.every((part) => /^(?:0x[0-9a-f]*|\d+)$/i.test(part));
}

function isBlockedIpv4Octets(a: number, b: number, c: number): boolean {
  if (a === 0 || a === 10 || a === 127 || a >= 224) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return true;
  }
  if (a === 192 && b === 0 && (c === 0 || c === 2)) {
    return true;
  }
  if (a === 198 && b === 51 && c === 100) {
    return true;
  }
  if (a === 203 && b === 0 && c === 113) {
    return true;
  }
  if (a === 192 && b === 88 && c === 99) {
    return true;
  }
  return false;
}

function parseIpv6Hextets(inner: string): number[] | null {
  let working = inner;
  let embedded: [number, number] | null = null;
  const lastColon = working.lastIndexOf(":");
  if (lastColon >= 0) {
    const tail = working.slice(lastColon + 1);
    if (tail.includes(".")) {
      const octets = parseIpv4Octets(tail);
      if (octets === null) {
        return null;
      }
      embedded = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
      working = working.slice(0, lastColon + 1);
      if (working.endsWith(":") && !working.endsWith("::")) {
        working = working.slice(0, -1);
      }
    }
  }

  const dblParts = working.split("::");
  if (dblParts.length > 2) {
    return null;
  }
  const parseGroupList = (segment: string): number[] | null => {
    if (segment === "") {
      return [];
    }
    const items = segment.split(":");
    const out: number[] = [];
    for (const item of items) {
      if (!/^[0-9a-f]{1,4}$/i.test(item)) {
        return null;
      }
      out.push(Number.parseInt(item, 16));
    }
    return out;
  };

  const left = parseGroupList(dblParts[0] ?? "");
  if (left === null) {
    return null;
  }
  const tailLen = embedded !== null ? 2 : 0;

  if (dblParts.length === 2) {
    const right = parseGroupList(dblParts[1] ?? "");
    if (right === null) {
      return null;
    }
    const missing = 8 - (left.length + right.length + tailLen);
    if (missing < 0) {
      return null;
    }
    return [...left, ...new Array<number>(missing).fill(0), ...right, ...(embedded ?? [])];
  }

  if (left.length + tailLen !== 8) {
    return null;
  }
  return [...left, ...(embedded ?? [])];
}

function isBlockedIpv6Hextets(h: readonly number[]): boolean {
  const h0 = h[0]!;
  const h1 = h[1]!;
  const h2 = h[2]!;
  const h3 = h[3]!;
  const h4 = h[4]!;
  const h5 = h[5]!;

  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
    return true;
  }
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
    return true;
  }
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) {
    return true;
  }
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
    return true;
  }
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) {
    return true;
  }
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) {
    return true;
  }
  if (h0 === 0x2001 && h1 === 0) {
    return true;
  }
  if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0) {
    return true;
  }
  if (h0 === 0x2001 && (h1 & 0xfff0) === 0x0020) {
    return true;
  }
  if (h0 === 0x2001 && h1 === 0x0db8) {
    return true;
  }
  if (h0 === 0x2002) {
    return true;
  }
  if ((h0 & 0xfe00) === 0xfc00) {
    return true;
  }
  if ((h0 & 0xffc0) === 0xfe80) {
    return true;
  }
  if ((h0 & 0xff00) === 0xff00) {
    return true;
  }
  return false;
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (
    host === "" ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "metadata.google" ||
    host.endsWith(".metadata.google.internal")
  ) {
    return true;
  }

  const isBracketed = host.startsWith("[") && host.endsWith("]");
  if (isBracketed || host.includes(":")) {
    let inner = isBracketed ? host.slice(1, -1) : host;
    const zoneIdx = inner.indexOf("%");
    if (zoneIdx >= 0) {
      inner = inner.slice(0, zoneIdx);
    }
    const hextets = parseIpv6Hextets(inner);
    if (hextets === null) {
      return true;
    }
    return isBlockedIpv6Hextets(hextets);
  }

  if (isIpv4NumericLike(host)) {
    const octets = parseIpv4Octets(host);
    if (octets === null) {
      return true;
    }
    return isBlockedIpv4Octets(octets[0], octets[1], octets[2]);
  }

  return false;
}

export interface SafeHttpClientOptions {
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export interface SafeHttpClient {
  post(url: string, body: unknown): Promise<{ status: number; body: unknown }>;
  get(url: string): Promise<{ status: number; body: unknown }>;
}

const DEFAULT_HTTP_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const safeHttpTextEncoder = new TextEncoder();
const safeHttpTextDecoder = new TextDecoder("utf-8");

export function createSafeHttpClient(
  allowedOrigins: readonly string[],
  fetchImpl: typeof fetch = globalThis.fetch,
  options?: SafeHttpClientOptions,
): SafeHttpClient {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const maxResponseBytes = options?.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new VerdictHttpError(400, "Invalid SafeHttpClient timeoutMs");
  }
  if (!Number.isFinite(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new VerdictHttpError(400, "Invalid SafeHttpClient maxResponseBytes");
  }

  const allowlist = new Set<string>();
  for (const origin of allowedOrigins) {
    try {
      const parsed = new URL(origin);
      if (
        parsed.protocol === "https:" &&
        parsed.username === "" &&
        parsed.password === "" &&
        !isBlockedHostname(parsed.hostname)
      ) {
        allowlist.add(parsed.origin);
      }
    } catch {
      continue;
    }
  }

  function validateUrl(rawUrl: string): string {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new VerdictHttpError(403, "Egress origin denied");
    }
    if (parsed.protocol !== "https:") {
      throw new VerdictHttpError(403, "Egress origin denied");
    }
    if (parsed.username !== "" || parsed.password !== "") {
      throw new VerdictHttpError(403, "Egress origin denied");
    }
    if (isBlockedHostname(parsed.hostname)) {
      throw new VerdictHttpError(403, "Egress origin denied");
    }
    if (!allowlist.has(parsed.origin)) {
      throw new VerdictHttpError(403, "Egress origin denied");
    }
    return parsed.toString();
  }

  async function readBodyText(res: Response): Promise<string> {
    const contentLengthHeader = res.headers?.get?.("content-length");
    if (contentLengthHeader !== null && contentLengthHeader !== undefined) {
      const trimmed = contentLengthHeader.trim();
      if (/^\d+$/.test(trimmed) && Number.parseInt(trimmed, 10) > maxResponseBytes) {
        await res.body?.cancel().catch(() => undefined);
        throw new VerdictHttpError(502, "Egress response exceeds size limit");
      }
    }

    if (res.body !== null && res.body !== undefined && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value !== undefined) {
          total += value.byteLength;
          if (total > maxResponseBytes) {
            await reader.cancel().catch(() => undefined);
            throw new VerdictHttpError(502, "Egress response exceeds size limit");
          }
          chunks.push(value);
        }
      }
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return safeHttpTextDecoder.decode(combined);
    }

    const text = await res.text();
    if (safeHttpTextEncoder.encode(text).byteLength > maxResponseBytes) {
      throw new VerdictHttpError(502, "Egress response exceeds size limit");
    }
    return text;
  }

  async function readBody(res: Response): Promise<unknown> {
    const text = await readBodyText(res);
    const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
    if (contentType.includes("application/json")) {
      return JSON.parse(text);
    }
    return text;
  }

  return {
    async post(
      url: string,
      body: unknown,
    ): Promise<{ status: number; body: unknown }> {
      const safeUrl = validateUrl(url);
      const res = await fetchImpl(safeUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { status: res.status, body: await readBody(res) };
    },
    async get(url: string): Promise<{ status: number; body: unknown }> {
      const safeUrl = validateUrl(url);
      const res = await fetchImpl(safeUrl, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { status: res.status, body: await readBody(res) };
    },
  };
}

export interface VerdictLogger {
  info(message: string, ...args: unknown[]): void;
  warn(message: string, ...args: unknown[]): void;
  error(message: string, ...args: unknown[]): void;
}

export const noopLogger: VerdictLogger = {
  info(): void {},
  warn(): void {},
  error(): void {},
};

export interface ExternParseSuccess<T> {
  success: true;
  data: T;
}

export interface ExternParseFailure {
  success: false;
}

export type ExternParseResult<T> = ExternParseSuccess<T> | ExternParseFailure;

export interface ExternCallerConfig<TArgs, TResult> {
  name: string;
  fn: (args: TArgs) => TResult | Promise<TResult>;
  parseArgs: (raw: unknown) => ExternParseResult<TArgs>;
  parseReturn: (raw: unknown) => ExternParseResult<TResult>;
  checkRequires?: (args: TArgs) => boolean;
  cloneArgs?: boolean;
  logger: VerdictLogger;
  timeoutMs?: number;
}

const DEFAULT_EXTERN_TIMEOUT_MS = 30_000;

export function createExternCaller<TArgs, TResult>(
  config: ExternCallerConfig<TArgs, TResult>,
): (rawArgs: unknown) => Promise<TResult> {
  const {
    name,
    fn,
    parseArgs,
    parseReturn,
    checkRequires,
    cloneArgs,
    logger,
    timeoutMs = DEFAULT_EXTERN_TIMEOUT_MS,
  } = config;

  return async (rawArgs: unknown): Promise<TResult> => {
    const parsedArgs = parseArgs(rawArgs);
    if (!parsedArgs.success) {
      throw new VerdictHttpError(
        500,
        `Invalid arguments for extern function '${name}'`,
      );
    }

    const callArgs =
      cloneArgs === true && parsedArgs.data !== undefined
        ? structuredClone(parsedArgs.data)
        : parsedArgs.data;

    if (checkRequires !== undefined && !checkRequires(callArgs)) {
      throw new VerdictHttpError(
        500,
        `Precondition failed for extern function '${name}'`,
      );
    }

    const timeoutSentinel = Symbol("extern_timeout");
    let timer: ReturnType<typeof setTimeout> | undefined;
    let rawReturn: unknown;

    try {
      const callPromise = Promise.resolve().then(() => fn(callArgs));
      callPromise.catch(() => undefined);

      const timeoutPromise = new Promise<typeof timeoutSentinel>((resolve) => {
        timer = setTimeout(() => resolve(timeoutSentinel), timeoutMs);
      });

      const outcome = await Promise.race([callPromise, timeoutPromise]);
      if (outcome === timeoutSentinel) {
        throw new VerdictHttpError(502, "External service call timed out");
      }
      rawReturn = outcome;
    } catch (err) {
      if (
        err instanceof VerdictHttpError &&
        err.status >= 400 &&
        err.status <= 599
      ) {
        throw err;
      }
      logger.error("Extern call failed", {
        extern: name,
        errorType: err instanceof Error ? err.name : typeof err,
      });
      throw new VerdictHttpError(502, "External service call failed");
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }

    const parsedReturn = parseReturn(rawReturn);
    if (!parsedReturn.success) {
      throw new VerdictHttpError(
        502,
        `Invalid return value from extern function '${name}'`,
      );
    }

    return parsedReturn.data;
  };
}
