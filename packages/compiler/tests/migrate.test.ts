import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  compileAndCheck,
  diffSpecMigrations,
  extractSpecLock,
  generateArtifacts,
  parse,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, "../../cli/dist/cli.js");

const tmpDirs: string[] = [];

function makeTmpDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "verdict-migrate-test-"));
  tmpDirs.push(dir);
  return dir;
}

function lockFromSource(source: string, file = "app.vrd") {
  const parsed = parse(source, file);
  const errors = parsed.diagnostics.filter((d) => d.severity === "error");
  expect(errors).toEqual([]);
  return extractSpecLock(parsed.program);
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("diffSpecMigrations", () => {
  it("generates initial migration for sqlite and postgres dialects", () => {
    const specSource = `
model Org {
  id: Id
  @unique slug: String
  active: Bool
}

@unique(["orgId", "name"])
@index(["orgId", "status"])
model Project {
  id: Id
  @ref(Org) @index orgId: Id
  name: String
  budget: Int invariant { budget >= 0 }
  status: State<Draft | Active | Archived>
  notes: Option<String>
}
`;
    const lock = lockFromSource(specSource);

    const sqlitePlan = diffSpecMigrations(null, lock, { dialect: "sqlite" });
    expect(sqlitePlan.ok).toBe(true);
    expect(sqlitePlan.hasChanges).toBe(true);
    expect(sqlitePlan.dialect).toBe("sqlite");
    expect(sqlitePlan.destructiveOperations).toEqual([]);
    expect(sqlitePlan.upSql).toContain("BEGIN;");
    expect(sqlitePlan.upSql).toContain("COMMIT;");
    expect(sqlitePlan.upSql).toContain('CREATE TABLE IF NOT EXISTS "Org"');
    expect(sqlitePlan.upSql).toContain('"active" INTEGER NOT NULL CHECK ("active" IN (0, 1))');
    expect(sqlitePlan.upSql).toContain('"slug" TEXT NOT NULL UNIQUE');
    expect(sqlitePlan.upSql).toContain('CREATE TABLE IF NOT EXISTS "Project"');
    expect(sqlitePlan.upSql).toContain('"budget" INTEGER NOT NULL CHECK ("budget" >= 0)');
    expect(sqlitePlan.upSql).toContain('CHECK ("status" IN (\'Draft\', \'Active\', \'Archived\'))');
    expect(sqlitePlan.upSql).toContain('FOREIGN KEY ("orgId") REFERENCES "Org"("id")');
    expect(sqlitePlan.upSql).toContain('UNIQUE ("orgId", "name")');
    expect(sqlitePlan.upSql).toContain('CREATE INDEX IF NOT EXISTS "idx_Project_orgId" ON "Project" ("orgId");');
    expect(sqlitePlan.upSql).toContain('CREATE INDEX IF NOT EXISTS "idx_Project_orgId_status" ON "Project" ("orgId", "status");');

    const pgPlan = diffSpecMigrations(null, lock, { dialect: "postgres" });
    expect(pgPlan.ok).toBe(true);
    expect(pgPlan.dialect).toBe("postgres");
    expect(pgPlan.upSql).toContain('"active" BOOLEAN NOT NULL');
    expect(pgPlan.upSql).not.toContain('CHECK ("active" IN (0, 1))');
    expect(pgPlan.upSql).toContain('CREATE INDEX IF NOT EXISTS "idx_Project_orgId" ON "Project" ("orgId");');
  });

  it("returns no-op plan when specs are identical", () => {
    const src = `
model User {
  id: Id
  email: String
}
`;
    const lock = lockFromSource(src);
    const plan = diffSpecMigrations(lock, lock.spec);
    expect(plan.ok).toBe(true);
    expect(plan.hasChanges).toBe(false);
    expect(plan.operations).toEqual([]);
    expect(plan.upSql).toBe("");
  });

  it("applies additive migration cleanly to a live populated SQLite database", async () => {
    const v1Source = `
model User {
  id: Id
  orgId: Id
  email: String
}

model Ticket {
  id: Id
  orgId: Id
  slug: String
  title: String
}
`;
    const v2Source = `
model User {
  id: Id
  orgId: Id
  email: String
}

@index(["orgId", "priority"])
@unique(["orgId", "slug"])
model Ticket {
  id: Id
  orgId: Id
  slug: String
  title: String
  notes: Option<String>
  priority: Int invariant { priority >= 0 }
  @unique code: Option<String>
}

model AuditLog {
  id: Id
  @index entityId: Id
  action: String
}
`;
    const v1Compiled = await compileAndCheck(v1Source, "v1.vrd", {
      solver: "builtin",
    });
    expect(v1Compiled.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    const v1Artifacts = generateArtifacts(
      v1Compiled.program,
      v1Compiled.checked,
      {
        diagnostics: v1Compiled.diagnostics,
        provedClaims: v1Compiled.provedClaims,
      },
      { sqlDialect: "sqlite" },
    );

    const db = new DatabaseSync(":memory:");
    try {
      db.exec(v1Artifacts.schemaSql);
      db.prepare('INSERT INTO "User" ("id", "orgId", "email") VALUES (?, ?, ?)').run(
        "u1",
        "org1",
        "a@example.com",
      );
      db.prepare('INSERT INTO "Ticket" ("id", "orgId", "slug", "title") VALUES (?, ?, ?, ?)').run(
        "t1",
        "org1",
        "login-bug",
        "Login bug",
      );
      db.prepare('INSERT INTO "Ticket" ("id", "orgId", "slug", "title") VALUES (?, ?, ?, ?)').run(
        "t2",
        "org1",
        "signup-bug",
        "Signup bug",
      );

      const v1Lock = extractSpecLock(v1Compiled.program);
      const v2Lock = lockFromSource(v2Source, "v2.vrd");
      const plan = diffSpecMigrations(v1Lock, v2Lock, { dialect: "sqlite" });

      expect(plan.ok).toBe(true);
      expect(plan.hasChanges).toBe(true);
      expect(plan.destructiveOperations).toEqual([]);
      expect(plan.warnings.some((w) => w.includes("Ticket.priority"))).toBe(true);

      db.exec(plan.upSql);

      const rows = db
        .prepare('SELECT "id", "orgId", "slug", "notes", "priority", "code" FROM "Ticket" ORDER BY "id"')
        .all() as Array<{
        id: string;
        orgId: string;
        slug: string;
        notes: string | null;
        priority: number;
        code: string | null;
      }>;
      expect(rows).toEqual([
        { id: "t1", orgId: "org1", slug: "login-bug", notes: null, priority: 0, code: null },
        { id: "t2", orgId: "org1", slug: "signup-bug", notes: null, priority: 0, code: null },
      ]);

      db.prepare('INSERT INTO "AuditLog" ("id", "entityId", "action") VALUES (?, ?, ?)').run(
        "a1",
        "t1",
        "created",
      );
      const auditCount = db
        .prepare('SELECT COUNT(*) as cnt FROM "AuditLog"')
        .get() as { cnt: number };
      expect(auditCount.cnt).toBe(1);

      const indexNames = (
        db
          .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'")
          .all() as Array<{ name: string }>
      ).map((r) => r.name);
      expect(indexNames).toContain("idx_AuditLog_entityId");
      expect(indexNames).toContain("idx_Ticket_orgId_priority");
      expect(indexNames).toContain("uniq_Ticket_orgId_slug");
      expect(indexNames).toContain("uniq_Ticket_code");

      expect(() =>
        db
          .prepare('INSERT INTO "Ticket" ("id", "orgId", "slug", "title", "priority") VALUES (?, ?, ?, ?, ?)')
          .run("t3", "org1", "login-bug", "Dup", 1),
      ).toThrow(/UNIQUE/i);

      expect(() =>
        db
          .prepare('INSERT INTO "Ticket" ("id", "orgId", "slug", "title", "priority") VALUES (?, ?, ?, ?, ?)')
          .run("t4", "org1", "neg-prio", "Neg", -1),
      ).toThrow(/CHECK/i);
    } finally {
      db.close();
    }
  });

  it("emits postgres ALTER TABLE and index DDL for additive diffs including NOT NULL @unique warning", () => {
    const v1 = lockFromSource(`
model Account {
  id: Id
  name: String
}
`);
    const v2 = lockFromSource(`
model Account {
  id: Id
  name: String
  active: Bool
  @unique code: String
  @index region: String
}
`);
    const plan = diffSpecMigrations(v1, v2, { dialect: "postgres" });
    expect(plan.ok).toBe(true);
    expect(plan.dialect).toBe("postgres");
    expect(plan.upSql).toContain(
      'ALTER TABLE "Account" ADD COLUMN "active" BOOLEAN NOT NULL DEFAULT FALSE;',
    );
    expect(plan.upSql).toContain(
      'CREATE UNIQUE INDEX IF NOT EXISTS "uniq_Account_code" ON "Account" ("code");',
    );
    expect(plan.upSql).toContain(
      'CREATE INDEX IF NOT EXISTS "idx_Account_region" ON "Account" ("region");',
    );
    expect(plan.warnings.some((w) => w.includes("@unique on NOT NULL column 'Account.code'"))).toBe(true);
  });

  it("blocks destructive operations by default and allows them with allowDestructive", () => {
    const v1 = lockFromSource(`
@unique(["orgId", "slug"])
@index(["orgId", "title"])
model Item {
  id: Id
  orgId: Id
  slug: String
  @index title: String
  @unique code: String
  price: Int invariant { price >= 0 }
  legacy: String
}

model Obsolete {
  id: Id
}
`);
    const v2 = lockFromSource(`
model Item {
  id: Id
  orgId: Id
  slug: String
  title: String
  code: String
  price: String invariant { price != "" }
}
`);

    const blocked = diffSpecMigrations(v1, v2);
    expect(blocked.ok).toBe(false);
    expect(blocked.hasChanges).toBe(true);
    expect(blocked.upSql).toBe("");
    const kinds = new Set(blocked.destructiveOperations.map((op) => op.kind));
    expect(kinds).toEqual(
      new Set([
        "drop_table",
        "drop_column",
        "alter_column",
        "alter_invariant",
        "drop_unique",
        "drop_index",
      ]),
    );
    expect(blocked.blockedReasons.length).toBe(blocked.destructiveOperations.length);

    const allowed = diffSpecMigrations(v1, v2, { allowDestructive: true });
    expect(allowed.ok).toBe(true);
    expect(allowed.blockedReasons).toEqual([]);
    expect(allowed.upSql).toContain('DROP TABLE IF EXISTS "Obsolete";');
    expect(allowed.upSql).toContain('ALTER TABLE "Item" DROP COLUMN "legacy";');
    expect(allowed.upSql).toContain('DROP INDEX IF EXISTS "uniq_Item_code";');
    expect(allowed.upSql).toContain('DROP INDEX IF EXISTS "idx_Item_title";');
    expect(allowed.upSql).toContain('DROP INDEX IF EXISTS "uniq_Item_orgId_slug";');
    expect(allowed.upSql).toContain('DROP INDEX IF EXISTS "idx_Item_orgId_title";');
    expect(allowed.upSql).toContain(
      "-- MANUAL MIGRATION REQUIRED: Alter column 'Item.price' type from 'Int' to 'String'",
    );
    expect(allowed.upSql).toContain(
      "-- MANUAL MIGRATION REQUIRED: Alter invariant on 'Item.price'",
    );
  });

  it("supports CLI verdict migrate with --from, sequential --out, --format json, and blocked destructive exit 1", () => {
    const dir = makeTmpDir();
    const outDir = path.join(dir, "migrations");
    const v1Path = path.join(dir, "v1.vrd");
    const v2Path = path.join(dir, "v2.vrd");
    const v3Path = path.join(dir, "v3.vrd");
    const v1LockPath = path.join(dir, "v1.vrd.lock.json");

    writeFileSync(
      v1Path,
      `model Note {
  id: Id
  title: String
}
`,
      "utf8",
    );
    writeFileSync(
      v2Path,
      `model Note {
  id: Id
  title: String
  notes: Option<String>
}
`,
      "utf8",
    );
    writeFileSync(
      v3Path,
      `model Note {
  id: Id
}
`,
      "utf8",
    );

    const lockRes = spawnSync(process.execPath, [CLI_PATH, "lock", v1Path], {
      encoding: "utf8",
    });
    expect(lockRes.status).toBe(0);
    expect(existsSync(v1LockPath)).toBe(true);

    const initRes = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "migrate",
        v1Path,
        "--from",
        path.join(dir, "missing.lock.json"),
      ],
      { encoding: "utf8" },
    );
    expect(initRes.status).toBe(1);

    const tmpEmpty = makeTmpDir();
    const v1Copy = path.join(tmpEmpty, "app.vrd");
    writeFileSync(v1Copy, readFileSync(v1Path, "utf8"), "utf8");
    const firstMig = spawnSync(
      process.execPath,
      [CLI_PATH, "migrate", v1Copy, "--out", outDir, "--name", "Init", "--format", "json"],
      { encoding: "utf8" },
    );
    expect(firstMig.status).toBe(0);
    const firstJson = JSON.parse(firstMig.stdout) as {
      ok: boolean;
      hasChanges: boolean;
      file: string;
      upSql: string;
    };
    expect(firstJson.ok).toBe(true);
    expect(firstJson.hasChanges).toBe(true);
    expect(path.basename(firstJson.file)).toBe("0001_init.sql");

    const secondMig = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "migrate",
        v2Path,
        "--from",
        v1LockPath,
        "--out",
        outDir,
        "--name",
        "Add Notes",
        "--format",
        "json",
      ],
      { encoding: "utf8" },
    );
    expect(secondMig.status).toBe(0);
    const secondJson = JSON.parse(secondMig.stdout) as {
      ok: boolean;
      hasChanges: boolean;
      file: string;
      upSql: string;
    };
    expect(secondJson.ok).toBe(true);
    expect(secondJson.hasChanges).toBe(true);
    expect(path.basename(secondJson.file)).toBe("0002_add_notes.sql");
    expect(secondJson.upSql).toContain('ALTER TABLE "Note" ADD COLUMN "notes" TEXT;');

    const blockedOut = path.join(dir, "blocked-out");
    const blockedRes = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "migrate",
        v3Path,
        "--from",
        v1LockPath,
        "--out",
        blockedOut,
        "--format",
        "json",
      ],
      { encoding: "utf8" },
    );
    expect(blockedRes.status).toBe(1);
    const blockedJson = JSON.parse(blockedRes.stdout) as {
      ok: boolean;
      blockedReasons: string[];
      upSql: string;
    };
    expect(blockedJson.ok).toBe(false);
    expect(blockedJson.blockedReasons.length).toBeGreaterThan(0);
    expect(blockedJson.upSql).toBe("");
    expect(existsSync(blockedOut)).toBe(false);
    expect(readdirSync(outDir).sort()).toEqual(["0001_init.sql", "0002_add_notes.sql"]);
  }, 30_000);

  it("fails closed when SpecLockFile hash is tampered even with allowDestructive", () => {
    const v1 = lockFromSource(`
model Account {
  id: Id
  name: String
}
`);
    const v2 = lockFromSource(`
model Account {
  id: Id
  name: String
  email: Option<String>
}
`);
    const tampered = { ...v1, hash: "0".repeat(64) };
    const res = diffSpecMigrations(tampered, v2, { allowDestructive: true });
    expect(res.ok).toBe(false);
    expect(res.upSql).toBe("");
    expect(res.blockedReasons[0]).toMatch(/hash mismatch/i);
  });

  it("strips newlines from manual migration SQL comments", () => {
    const v1 = lockFromSource(`
model Item {
  id: Id
  price: Int
}
`);
    const v2 = {
      models: [
        {
          name: "Item",
          annotations: [],
          fields: [
            { name: "id", type: "Id", annotations: [], invariant: null },
            { name: "price", type: "String\nDROP TABLE Item;--", annotations: [], invariant: null },
          ],
        },
      ],
      states: [],
      policies: [],
      endpoints: [],
    };
    const res = diffSpecMigrations(v1.spec, v2, { allowDestructive: true });
    expect(res.ok).toBe(true);
    expect(res.upSql).toContain("-- MANUAL MIGRATION REQUIRED:");
    expect(res.upSql).not.toContain("\nDROP TABLE Item;--");
  });
});
