import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  createMemoryDb,
  type AuthUser,
  type VerdictDbAdapter,
  type VerdictLogger,
} from "@verdict-lang/runtime";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  compileAndCheck,
  generateArtifacts,
  shutdownZ3,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

const runtimePkgPath = path.join(repoRoot, "packages/runtime/package.json");
const runtimeRequire = createRequire(runtimePkgPath);
const runtimeEntryUrl = pathToFileURL(
  path.join(repoRoot, "packages/runtime/dist/index.js"),
).href;

function resolveEsmEntry(specifier: string): string {
  const pkgDir = path.join(repoRoot, "packages/runtime/node_modules", specifier);
  const pkgJsonPath = path.join(pkgDir, "package.json");
  const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8")) as {
    module?: string;
    main?: string;
    exports?: Record<
      string,
      string | { import?: string | { default?: string }; default?: string }
    >;
  };
  const dotExport = pkg.exports?.["."];
  let rel: string | undefined;
  if (typeof dotExport === "string") {
    rel = dotExport;
  } else if (dotExport !== undefined) {
    if (typeof dotExport.import === "string") {
      rel = dotExport.import;
    } else if (dotExport.import?.default !== undefined) {
      rel = dotExport.import.default;
    } else if (dotExport.default !== undefined) {
      rel = dotExport.default;
    }
  }
  rel ??= pkg.module ?? pkg.main;
  if (rel !== undefined) {
    return pathToFileURL(path.resolve(pkgDir, rel)).href;
  }
  return pathToFileURL(runtimeRequire.resolve(specifier)).href;
}

interface CompiledAppModule {
  createVerdictApp: (options: {
    db: VerdictDbAdapter;
    getActor: (req: Request) => AuthUser | Promise<AuthUser>;
    fetchImpl?: typeof fetch;
    logger?: VerdictLogger;
    now?: () => number;
  }) => { fetch: (req: Request) => Promise<Response> | Response };
}

function transpileToEsm(source: string, fileName: string): string {
  const result = ts.transpileModule(source, {
    fileName,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      strict: true,
      noUncheckedIndexedAccess: true,
    },
    reportDiagnostics: true,
  });
  const errors = (result.diagnostics ?? []).filter(
    (d) => d.category === ts.DiagnosticCategory.Error,
  );
  if (errors.length > 0) {
    const messages = errors
      .map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"))
      .join("\n");
    throw new Error(`Transpile errors in ${fileName}:\n${messages}`);
  }
  return result.outputText;
}

function rewriteServerImports(js: string, honoUrl: string, zodUrl: string): string {
  return js
    .replaceAll('"@verdict-lang/runtime"', JSON.stringify(runtimeEntryUrl))
    .replaceAll("'@verdict-lang/runtime'", JSON.stringify(runtimeEntryUrl))
    .replaceAll('"hono"', JSON.stringify(honoUrl))
    .replaceAll("'hono'", JSON.stringify(honoUrl))
    .replaceAll('"zod"', JSON.stringify(zodUrl))
    .replaceAll("'zod'", JSON.stringify(zodUrl));
}

function makeWalletDb(): VerdictDbAdapter {
  return createMemoryDb({
    Account: {
      a1: {
        id: "a1",
        ownerId: "alice",
        balance: 1000,
        signingKey: "alice-secret-key",
      },
      a2: {
        id: "a2",
        ownerId: "bob",
        balance: 100,
        signingKey: "bob-secret-key",
      },
    },
  });
}

describe("Red Team: E2E wallet-transfer HTTP attacks", () => {
  let tmpDir: string;
  let serverMod: CompiledAppModule;

  const alice: AuthUser = {
    id: "alice",
    role: "user",
    isActive: true,
    kind: "human",
  };
  const bob: AuthUser = {
    id: "bob",
    role: "user",
    isActive: true,
    kind: "human",
  };
  const agent: AuthUser = {
    id: "alice",
    role: "user",
    isActive: true,
    kind: "agent",
  };

  beforeAll(async () => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-redteam-e2e-"));
    const outDir = path.join(tmpDir, "wallet-transfer");
    mkdirSync(outDir, { recursive: true });
    const honoUrl = resolveEsmEntry("hono");
    const zodUrl = resolveEsmEntry("zod");

    const vrdPath = path.join(repoRoot, "examples", "wallet-transfer", "app.vrd");
    const source = readFileSync(vrdPath, "utf8");
    const checked = await compileAndCheck(source, "examples/wallet-transfer/app.vrd");
    expect(checked.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const artifacts = generateArtifacts(checked.program, checked.checked, {
      diagnostics: checked.diagnostics,
      provedClaims: checked.provedClaims,
    });

    const serverTsPath = path.join(outDir, "server.ts");
    const serverMjsPath = path.join(outDir, "server.mjs");
    writeFileSync(serverTsPath, artifacts.serverTs, "utf8");
    writeFileSync(
      serverMjsPath,
      rewriteServerImports(
        transpileToEsm(artifacts.serverTs, "server.ts"),
        honoUrl,
        zodUrl,
      ),
      "utf8",
    );

    serverMod = (await import(pathToFileURL(serverMjsPath).href)) as CompiledAppModule;
  });

  afterAll(async () => {
    await shutdownZ3();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("blocks cross-user idempotency-key theft, payload mismatch reuse, and double debits", async () => {
    const db = makeWalletDb();
    let actor: AuthUser = alice;
    const app = serverMod.createVerdictApp({
      db,
      getActor: () => actor,
      now: () => 1_700_000_000_000,
    });

    // Cross-user Idempotency-Key theft: Alice executes with k1, Bob attempts replay with k1.
    const aliceK1 = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": "k1",
        },
        body: JSON.stringify({ fromId: "a1", toId: "a2", amount: 50 }),
      }),
    );
    expect(aliceK1.status).toBe(200);
    expect(aliceK1.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await aliceK1.json()).toEqual({ ok: true });

    actor = bob;
    const bobStealK1 = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": "k1",
        },
        body: JSON.stringify({ fromId: "a1", toId: "a2", amount: 50 }),
      }),
    );
    expect(bobStealK1.status).toBe(403);
    expect(bobStealK1.headers.get("x-content-type-options")).toBe("nosniff");

    // Same-user Idempotency-Key payload mismatch: k2 with amount 10, then replay k2 with amount 20.
    actor = alice;
    const aliceK2 = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": "k2",
        },
        body: JSON.stringify({ fromId: "a1", toId: "a2", amount: 10 }),
      }),
    );
    expect(aliceK2.status).toBe(200);
    expect(aliceK2.headers.get("x-content-type-options")).toBe("nosniff");

    const mismatchReplay = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": "k2",
        },
        body: JSON.stringify({ fromId: "a1", toId: "a2", amount: 20 }),
      }),
    );
    expect(mismatchReplay.status).toBe(409);
    expect(mismatchReplay.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await mismatchReplay.json()).toEqual({
      error: "Idempotency key reused with different request payload",
    });

    // Identical replay (with reordered keys) returns cached 200 without double-debiting.
    const identicalReplay = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": "k2",
        },
        body: JSON.stringify({ amount: 10, toId: "a2", fromId: "a1" }),
      }),
    );
    expect(identicalReplay.status).toBe(200);
    expect(identicalReplay.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await identicalReplay.json()).toEqual({ ok: true });

    const a1 = await db.table<{ balance: number }>("Account").get("a1");
    const a2 = await db.table<{ balance: number }>("Account").get("a2");
    expect(a1.balance).toBe(940);
    expect(a2.balance).toBe(160);
  });

  it("enforces agent maxAmount, sets nosniff on 400/403/500, and hides internal error details", async () => {
    const db = makeWalletDb();
    let actor: AuthUser = agent;
    const app = serverMod.createVerdictApp({
      db,
      getActor: () => actor,
      now: () => 1_700_000_000_000,
    });

    // Agent maxAmount boundary (501 > 500) -> 403 with nosniff.
    const overMaxRes = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fromId: "a1", toId: "a2", amount: 501 }),
      }),
    );
    expect(overMaxRes.status).toBe(403);
    expect(overMaxRes.headers.get("x-content-type-options")).toBe("nosniff");

    // Malformed JSON -> 400 with nosniff.
    actor = alice;
    const badJsonRes = await app.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not valid json",
      }),
    );
    expect(badJsonRes.status).toBe(400);
    expect(badJsonRes.headers.get("x-content-type-options")).toBe("nosniff");

    // Unexpected DB exception -> 500 generic message with zero stack/secret leakage and nosniff.
    const secretDbError = "SUPER_SECRET_DSN=postgres://admin:hunter2@db.internal/prod";
    const failingDb: VerdictDbAdapter = {
      table() {
        throw new Error(secretDbError);
      },
      async transaction(fn) {
        return fn(failingDb);
      },
    };
    const loggedErrors: unknown[][] = [];
    const failingApp = serverMod.createVerdictApp({
      db: failingDb,
      getActor: () => alice,
      logger: {
        info() {},
        warn() {},
        error(...args: unknown[]) {
          loggedErrors.push(args);
        },
      },
      now: () => 1_700_000_000_000,
    });

    const errRes = await failingApp.fetch(
      new Request("http://verdict.local/transfer", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fromId: "a1", toId: "a2", amount: 10 }),
      }),
    );
    expect(errRes.status).toBe(500);
    expect(errRes.headers.get("x-content-type-options")).toBe("nosniff");
    const errText = await errRes.text();
    expect(JSON.parse(errText)).toEqual({ error: "Internal server error" });
    expect(errText).not.toContain(secretDbError);
    expect(errText).not.toContain("hunter2");
    expect(errText).not.toContain("at ");
    expect(loggedErrors).toHaveLength(1);
  });
});
