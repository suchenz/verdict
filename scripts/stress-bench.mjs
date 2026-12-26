import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import {
  checkProgram,
  compileAndCheck,
  compileProgram,
  createVerificationCache,
  extractSpecLock,
  generateArtifacts,
  loadProgram,
  parse,
  solveLight,
  verifyProgram,
} from "../packages/compiler/dist/index.js";
import {
  createMemoryDb,
  createRateLimiter,
} from "../packages/runtime/dist/index.js";
import { createSqliteDb } from "../packages/runtime/dist/sqlite.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const runtimePkgPath = path.join(repoRoot, "packages/runtime/package.json");
const runtimeRequire = createRequire(runtimePkgPath);
const runtimeEntryUrl = pathToFileURL(
  path.join(repoRoot, "packages/runtime/dist/index.js"),
).href;

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Stress benchmark assertion failed: ${message}`);
  }
}

function resolveEsmEntry(specifier) {
  const pkgDir = path.join(repoRoot, "packages/runtime/node_modules", specifier);
  const pkgJsonPath = path.join(pkgDir, "package.json");
  const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
  const dotExport = pkg.exports?.["."];
  let rel;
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

function transpileToEsm(source, fileName) {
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

function rewriteServerImports(js, honoUrl, zodUrl) {
  return js
    .replaceAll('"@verdict-lang/runtime"', JSON.stringify(runtimeEntryUrl))
    .replaceAll("'@verdict-lang/runtime'", JSON.stringify(runtimeEntryUrl))
    .replaceAll('"hono"', JSON.stringify(honoUrl))
    .replaceAll("'hono'", JSON.stringify(honoUrl))
    .replaceAll('"zod"', JSON.stringify(zodUrl))
    .replaceAll("'zod'", JSON.stringify(zodUrl));
}

function computeStats(samplesMs, totalMs) {
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const pct = (p) => {
    if (sorted.length === 0) return 0;
    const idx = Math.min(
      sorted.length - 1,
      Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
    );
    return sorted[idx];
  };
  return {
    count: sorted.length,
    totalMs,
    opsPerSec: totalMs > 0 ? (sorted.length / totalMs) * 1000 : 0,
    p50: pct(50),
    p95: pct(95),
    p99: pct(99),
  };
}

function fmt(n, digits = 2, width = 0) {
  const s = n.toFixed(digits);
  return width > 0 ? s.padStart(width, " ") : s;
}

function buildModelsSource() {
  return `model Org {
  id: Id
  name: String
}

model Membership {
  id: Id
  userId: Id
  @ref(Org) orgId: Id
  active: Bool
}

model Project {
  id: Id
  @ref(Org) orgId: Id
  name: String
  budget: Int invariant { budget >= 0 }
  status: State<Active | Archived>
}

state Project.status {
  Active -> Archived
}
`;
}

function buildPredsSource() {
  return `pred isOrgMember(actor, membership, orgId) {
  actor.isActive && membership.userId == actor.id && membership.orgId == orgId && membership.active
}
`;
}

function buildPoliciesSource() {
  return `policy Project.read(actor, row, membership) {
  isOrgMember(actor, membership, row.orgId) || actor.role == "admin"
}

policy Project.update(actor, row, membership) {
  isOrgMember(actor, membership, row.orgId) || actor.role == "admin"
}
`;
}

function buildEndpointSource(i, limitMax0 = 100) {
  if (i % 2 === 0) {
    const maxLimit = i === 0 ? limitMax0 : 100;
    return `@rate_limit(max: 60, per: "1m")
endpoint GET listProjects${i}(actor: AuthUser, membershipId: Id, limit: Int, offset: Int) -> List<Project>
  effects { db.read(Membership), db.read(Project) }
  requires { actor.isActive }
{
  let membership = db.Membership.get(membershipId)
  guard isOrgMember(actor, membership, membership.orgId) else deny(403)
  guard limit >= 1 && limit <= ${maxLimit} else deny(400)
  guard offset >= 0 else deny(400)
  return db.Project.list({ orgId: membership.orgId }, { limit: limit, offset: offset })
}`;
  }
  return `@rate_limit(max: 30, per: "1m")
endpoint POST spendProject${i}(actor: AuthUser, projectId: Id, membershipId: Id, spend: Int) -> { id: Id, budget: Int }
  effects { db.read(Membership), db.read(Project), db.write(Project) }
  requires { actor.isActive && spend > 0 }
{
  transaction {
    let project = db.Project.get(projectId)
    let membership = db.Membership.get(membershipId)
    guard isOrgMember(actor, membership, project.orgId) || actor.role == "admin" else deny(403)
    guard project.budget >= spend else deny(409)
    let nextBudget = project.budget - spend
    db.Project.update(projectId, { budget: nextBudget })
    transition project.status -> Archived
    return { id: project.id, budget: nextBudget }
  }
}`;
}

function buildSpec(count, limitMax0 = 100) {
  const header = `${buildModelsSource()}\n${buildPredsSource()}\n${buildPoliciesSource()}\n`;
  const endpoints = [];
  for (let i = 0; i < count; i += 1) {
    endpoints.push(buildEndpointSource(i, limitMax0));
  }
  return `${header}\n${endpoints.join("\n\n")}\n`;
}

function memoryResolver(files) {
  return {
    resolve(fromFile, specifier) {
      return path.posix.normalize(
        path.posix.join(path.posix.dirname(fromFile), specifier),
      );
    },
    read(resolvedFile) {
      const content = files[resolvedFile];
      if (content === undefined) {
        throw new Error(`Virtual file not found: ${resolvedFile}`);
      }
      return content;
    },
  };
}

async function benchCompilerScaling() {
  console.log("## 1. Large-Scale Compiler & Incremental Cache Scaling\n");
  const sizes = [10, 50, 100, 250, 500];
  const rows = [];

  for (const n of sizes) {
    const coldSource = buildSpec(n, 100);
    const warmSource = buildSpec(n, 50);
    const cache = createVerificationCache();

    const tParse0 = performance.now();
    const coldParsed = parse(coldSource, "stress.vrd");
    const parseMs = performance.now() - tParse0;
    assert(
      coldParsed.diagnostics.length === 0,
      `N=${n} parse diagnostics: ${JSON.stringify(coldParsed.diagnostics)}`,
    );

    const tCheck0 = performance.now();
    const coldCheck = checkProgram(coldParsed.program);
    const checkMs = performance.now() - tCheck0;
    assert(
      coldCheck.diagnostics.length === 0,
      `N=${n} check diagnostics: ${JSON.stringify(coldCheck.diagnostics)}`,
    );

    const tCold0 = performance.now();
    const coldVerify = await verifyProgram(
      coldParsed.program,
      coldCheck.checked,
      { solver: "builtin", cache },
    );
    const verifyColdMs = performance.now() - tCold0;
    assert(
      coldVerify.diagnostics.length === 0,
      `N=${n} cold verify diagnostics: ${JSON.stringify(coldVerify.diagnostics)}`,
    );
    assert(
      coldVerify.cacheStats !== undefined &&
        coldVerify.cacheStats.hits === 0 &&
        coldVerify.cacheStats.misses === n,
      `N=${n} cold cache stats mismatch: ${JSON.stringify(coldVerify.cacheStats)}`,
    );

    const warmParsed = parse(warmSource, "stress.vrd");
    assert(
      warmParsed.diagnostics.length === 0,
      `N=${n} warm parse diagnostics: ${JSON.stringify(warmParsed.diagnostics)}`,
    );
    const warmCheck = checkProgram(warmParsed.program);
    assert(
      warmCheck.diagnostics.length === 0,
      `N=${n} warm check diagnostics: ${JSON.stringify(warmCheck.diagnostics)}`,
    );

    const tWarm0 = performance.now();
    const warmVerify = await verifyProgram(
      warmParsed.program,
      warmCheck.checked,
      { solver: "builtin", cache },
    );
    const verifyWarmMs = performance.now() - tWarm0;
    assert(
      warmVerify.diagnostics.length === 0,
      `N=${n} warm verify diagnostics: ${JSON.stringify(warmVerify.diagnostics)}`,
    );
    assert(
      warmVerify.cacheStats !== undefined &&
        warmVerify.cacheStats.hits === n - 1 &&
        warmVerify.cacheStats.misses === 1,
      `N=${n} warm cache stats mismatch: ${JSON.stringify(warmVerify.cacheStats)}`,
    );

    const tLock0 = performance.now();
    const lock = extractSpecLock(warmParsed.program);
    const specLockMs = performance.now() - tLock0;
    assert(
      typeof lock.hash === "string" && lock.hash.length > 0,
      `N=${n} empty spec-lock hash`,
    );

    const tCodegen0 = performance.now();
    const artifacts = generateArtifacts(warmParsed.program, warmCheck.checked, {
      diagnostics: warmVerify.diagnostics,
      provedClaims: warmVerify.provedClaims,
    });
    const codegenMs = performance.now() - tCodegen0;
    assert(artifacts.serverTs.length > 0, `N=${n} empty serverTs`);
    assert(artifacts.clientTs.length > 0, `N=${n} empty clientTs`);
    assert(artifacts.schemaSql.length > 0, `N=${n} empty schemaSql`);

    const heapUsedMb = process.memoryUsage().heapUsed / (1024 * 1024);

    rows.push({
      n,
      parseMs,
      checkMs,
      verifyColdMs,
      verifyWarmMs,
      hits: warmVerify.cacheStats.hits,
      speedup: verifyWarmMs > 0 ? verifyColdMs / verifyWarmMs : 0,
      specLockMs,
      codegenMs,
      heapUsedMb,
    });
  }

  console.log(
    "|   N | parse ms | check ms | verify cold ms | verify warm ms | cache hit | speedup | spec-lock ms | codegen ms | heapUsed MB |",
  );
  console.log(
    "|----:|---------:|---------:|---------------:|---------------:|----------:|--------:|-------------:|-----------:|------------:|",
  );
  for (const r of rows) {
    console.log(
      `| ${String(r.n).padStart(3, " ")} | ${fmt(r.parseMs, 1, 8)} | ${fmt(r.checkMs, 1, 8)} | ${fmt(r.verifyColdMs, 1, 14)} | ${fmt(r.verifyWarmMs, 1, 14)} | ${`${r.hits}/${r.n}`.padStart(9, " ")} | ${`${r.speedup.toFixed(2)}x`.padStart(7, " ")} | ${fmt(r.specLockMs, 1, 12)} | ${fmt(r.codegenMs, 1, 10)} | ${fmt(r.heapUsedMb, 1, 11)} |`,
    );
  }
  console.log("");
}

async function benchDiamondDag() {
  console.log("## 2. Multi-File Diamond DAG Module Graph Stress (50 Virtual Files)\n");

  const vfs = {
    "models.vrd": buildModelsSource(),
    "preds.vrd": `import "./models.vrd"\n\n${buildPredsSource()}`,
    "policies.vrd": `import "./models.vrd"\nimport "./preds.vrd"\n\n${buildPoliciesSource()}`,
  };

  const epImports = [];
  for (let i = 0; i < 46; i += 1) {
    const fileName = `ep${i}.vrd`;
    vfs[fileName] = `import "./models.vrd"\nimport "./preds.vrd"\nimport "./policies.vrd"\n\n${buildEndpointSource(i, 100)}\n`;
    epImports.push(`import "./${fileName}"`);
  }
  vfs["app.vrd"] = `${epImports.join("\n")}\n`;

  const totalFiles = Object.keys(vfs).length;
  assert(totalFiles === 50, `Expected 50 virtual files, got ${totalFiles}`);

  const resolver = memoryResolver(vfs);

  const tLoad0 = performance.now();
  const loaded = loadProgram("app.vrd", resolver);
  const loadMs = performance.now() - tLoad0;

  assert(
    loaded.diagnostics.length === 0,
    `Diamond DAG loadProgram diagnostics: ${JSON.stringify(loaded.diagnostics)}`,
  );
  assert(
    loaded.files.length === 50,
    `Expected 50 loaded files, got ${loaded.files.length}`,
  );

  const counts = {
    ModelDecl: 0,
    StateDecl: 0,
    PredDecl: 0,
    PolicyDecl: 0,
    EndpointDecl: 0,
  };
  for (const decl of loaded.program.declarations) {
    if (decl.kind in counts) {
      counts[decl.kind] += 1;
    }
  }
  assert(counts.ModelDecl === 3, `Expected 3 models, got ${counts.ModelDecl}`);
  assert(counts.StateDecl === 1, `Expected 1 state, got ${counts.StateDecl}`);
  assert(counts.PredDecl === 1, `Expected 1 pred, got ${counts.PredDecl}`);
  assert(counts.PolicyDecl === 2, `Expected 2 policies, got ${counts.PolicyDecl}`);
  assert(
    counts.EndpointDecl === 46,
    `Expected 46 endpoints, got ${counts.EndpointDecl}`,
  );

  const tCompile0 = performance.now();
  const compiled = await compileProgram(loaded.program, { solver: "builtin" });
  const compileMs = performance.now() - tCompile0;

  assert(
    compiled.diagnostics.length === 0,
    `Diamond DAG compileProgram diagnostics: ${JSON.stringify(compiled.diagnostics)}`,
  );

  console.log(
    "| files | models | states | preds | policies | endpoints | loadProgram ms | compileProgram ms | diagnostics |",
  );
  console.log(
    "|------:|-------:|-------:|------:|---------:|----------:|---------------:|------------------:|------------:|",
  );
  console.log(
    `| ${String(loaded.files.length).padStart(5, " ")} | ${String(counts.ModelDecl).padStart(6, " ")} | ${String(counts.StateDecl).padStart(6, " ")} | ${String(counts.PredDecl).padStart(5, " ")} | ${String(counts.PolicyDecl).padStart(8, " ")} | ${String(counts.EndpointDecl).padStart(9, " ")} | ${fmt(loadMs, 2, 14)} | ${fmt(compileMs, 2, 17)} | ${String(compiled.diagnostics.length).padStart(11, " ")} |`,
  );
  console.log("");
}

async function benchSolverAndPathGuard() {
  console.log("## 3. Path-Explosion Guardrail & Direct `solveLight` Throughput\n");

  const satVars = [
    { name: "x", sort: "int" },
    { name: "y", sort: "int" },
    { name: "z", sort: "int" },
  ];
  const unsatVars = [
    { name: "x", sort: "int" },
    { name: "y", sort: "int" },
  ];

  let satCount = 0;
  let unsatCount = 0;

  const tSolve0 = performance.now();
  for (let i = 0; i < 500; i += 1) {
    const a = (i % 37) + 1;
    const b = (i % 29) + 2;
    const c1 = (i % 5) + 1;
    const c2 = (i % 4) + 2;
    const slack = (i % 13) + 1;
    const upper = c1 * a + c2 * b + slack;

    const satRes = solveLight(satVars, [
      { kind: "gte", left: { kind: "var", name: "x", sort: "int" }, right: { kind: "intLit", value: a } },
      { kind: "gte", left: { kind: "var", name: "y", sort: "int" }, right: { kind: "intLit", value: b } },
      {
        kind: "lte",
        left: {
          kind: "add",
          left: { kind: "mul", left: { kind: "intLit", value: c1 }, right: { kind: "var", name: "x", sort: "int" } },
          right: { kind: "mul", left: { kind: "intLit", value: c2 }, right: { kind: "var", name: "y", sort: "int" } },
        },
        right: { kind: "intLit", value: upper },
      },
      {
        kind: "eq",
        left: { kind: "var", name: "z", sort: "int" },
        right: {
          kind: "add",
          left: { kind: "var", name: "x", sort: "int" },
          right: { kind: "var", name: "y", sort: "int" },
        },
      },
    ]);
    assert(satRes.status === "sat", `solveLight SAT #${i} returned ${satRes.status}`);
    satCount += 1;

    const gap = (i % 11) + 1;
    const impossibleUpper = c1 * a + c2 * b - gap;
    const unsatRes = solveLight(unsatVars, [
      { kind: "gte", left: { kind: "var", name: "x", sort: "int" }, right: { kind: "intLit", value: a } },
      { kind: "gte", left: { kind: "var", name: "y", sort: "int" }, right: { kind: "intLit", value: b } },
      {
        kind: "lte",
        left: {
          kind: "add",
          left: { kind: "mul", left: { kind: "intLit", value: c1 }, right: { kind: "var", name: "x", sort: "int" } },
          right: { kind: "mul", left: { kind: "intLit", value: c2 }, right: { kind: "var", name: "y", sort: "int" } },
        },
        right: { kind: "intLit", value: impossibleUpper },
      },
    ]);
    assert(
      unsatRes.status === "unsat",
      `solveLight UNSAT #${i} returned ${unsatRes.status}`,
    );
    unsatCount += 1;
  }
  const solveTotalMs = performance.now() - tSolve0;
  const totalChecks = satCount + unsatCount;
  const checksPerSec = solveTotalMs > 0 ? (totalChecks / solveTotalMs) * 1000 : 0;

  const src32 = `
    endpoint GET branch32(actor: AuthUser, b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool) -> { ok: Bool }
    {
      if b1 { let x1 = 1 }
      if b2 { let x2 = 2 }
      if b3 { let x3 = 3 }
      if b4 { let x4 = 4 }
      if b5 { let x5 = 5 }
      return { ok: true }
    }
  `;
  const t32 = performance.now();
  const res32 = await compileAndCheck(src32, "branch32.vrd", {
    solver: "builtin",
  });
  const ms32 = performance.now() - t32;
  assert(
    res32.diagnostics.length === 0,
    `32-path endpoint emitted diagnostics: ${JSON.stringify(res32.diagnostics)}`,
  );

  const src64 = `
    endpoint GET branch64(actor: AuthUser, b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool) -> { ok: Bool }
    {
      if b1 { let x1 = 1 }
      if b2 { let x2 = 2 }
      if b3 { let x3 = 3 }
      if b4 { let x4 = 4 }
      if b5 { let x5 = 5 }
      if b6 { let x6 = 6 }
      return { ok: true }
    }
  `;
  const t64 = performance.now();
  const res64 = await compileAndCheck(src64, "branch64.vrd", {
    solver: "builtin",
  });
  const ms64 = performance.now() - t64;
  const e403s = res64.diagnostics.filter((d) => d.code === "VRD-E403");
  assert(
    e403s.length === 1,
    `64-path endpoint expected 1 VRD-E403, got: ${JSON.stringify(res64.diagnostics)}`,
  );
  assert(
    ms64 < 5000,
    `64-path guardrail took too long: ${ms64.toFixed(1)}ms >= 5000ms`,
  );

  console.log("| check | count | result | total ms | checks/sec |");
  console.log("|:------|------:|:-------|---------:|-----------:|");
  console.log(
    `| Direct \`solveLight\` QF_LIA | ${totalChecks} | ${satCount} sat / ${unsatCount} unsat | ${fmt(solveTotalMs, 2, 8)} | ${fmt(checksPerSec, 0, 10)} |`,
  );
  console.log(
    `| 32-path branching (\`2^5 = 32\`) | 1 | 0 diagnostics (pass) | ${fmt(ms32, 2, 8)} | - |`,
  );
  console.log(
    `| 64-path branching (\`2^6 = 64\`) | 1 | 1 VRD-E403 (fail-closed) | ${fmt(ms64, 2, 8)} | - |`,
  );
  console.log("");
}

async function loadCompiledExample(tmpDir, slug, honoUrl, zodUrl) {
  const vrdPath = path.join(repoRoot, "examples", slug, "app.vrd");
  const source = readFileSync(vrdPath, "utf8");
  const compiled = await compileAndCheck(source, `examples/${slug}/app.vrd`, {
    solver: "builtin",
  });
  assert(
    compiled.diagnostics.length === 0,
    `Expected ${slug} to verify cleanly, got: ${JSON.stringify(compiled.diagnostics)}`,
  );
  const artifacts = generateArtifacts(compiled.program, compiled.checked, {
    diagnostics: compiled.diagnostics,
    provedClaims: compiled.provedClaims,
  });

  const outDir = path.join(tmpDir, slug);
  mkdirSync(outDir, { recursive: true });
  const serverMjsPath = path.join(outDir, "server.mjs");
  const serverJs = rewriteServerImports(
    transpileToEsm(artifacts.serverTs, `${slug}/server.ts`),
    honoUrl,
    zodUrl,
  );
  writeFileSync(serverMjsPath, serverJs, "utf8");

  const mod = await import(pathToFileURL(serverMjsPath).href);
  assert(
    typeof mod.createVerdictApp === "function",
    `${slug} module missing createVerdictApp`,
  );
  return { createVerdictApp: mod.createVerdictApp, artifacts };
}

async function benchLiveRuntime() {
  console.log(
    "## 4. Live Compiled Server HTTP Throughput & Latency\n",
  );

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-stress-"));
  const rows = [];

  try {
    const honoUrl = resolveEsmEntry("hono");
    const zodUrl = resolveEsmEntry("zod");

    const invoices = await loadCompiledExample(
      tmpDir,
      "saas-invoices",
      honoUrl,
      zodUrl,
    );
    const wallet = await loadCompiledExample(
      tmpDir,
      "wallet-transfer",
      honoUrl,
      zodUrl,
    );

    // 4a. 1,000 authenticated GET /getInvoice against Memory DB
    {
      const memDb = createMemoryDb({
        Invoice: {
          inv1: {
            id: "inv1",
            ownerId: "u1",
            amount: 1200,
            taxId: "123-45-6789",
            status: "Draft",
          },
        },
      });
      let clock = 1_700_000_000_000;
      const app = invoices.createVerdictApp({
        db: memDb,
        getActor: () => ({
          id: "u1",
          role: "user",
          isActive: true,
          kind: "human",
        }),
        now: () => clock,
      });

      const samples = [];
      const tStart = performance.now();
      for (let i = 0; i < 1000; i += 1) {
        if (i > 0 && i % 50 === 0) {
          clock += 61_000;
        }
        const t0 = performance.now();
        const res = await app.fetch(
          new Request("http://verdict.local/getInvoice?id=inv1"),
        );
        const dt = performance.now() - t0;
        assert(res.status === 200, `GET /getInvoice #${i} status=${res.status}`);
        assert(
          res.headers.get("x-content-type-options") === "nosniff",
          `GET /getInvoice #${i} missing nosniff header`,
        );
        samples.push(dt);
      }
      const totalMs = performance.now() - tStart;
      rows.push({
        label: "GET /getInvoice (Memory DB, auth + nosniff)",
        unit: "req/s",
        ...computeStats(samples, totalMs),
      });
    }

    // 4b. 1,000 @idempotent replay hits on POST /transfer
    {
      const memDb = createMemoryDb({
        Account: {
          a1: {
            id: "a1",
            ownerId: "u1",
            balance: 100_000,
            signingKey: "sk-1",
          },
          a2: {
            id: "a2",
            ownerId: "u2",
            balance: 10_000,
            signingKey: "sk-2",
          },
        },
      });
      let clock = 1_700_000_000_000;
      const app = wallet.createVerdictApp({
        db: memDb,
        getActor: () => ({
          id: "u1",
          role: "user",
          isActive: true,
          kind: "human",
        }),
        now: () => clock,
      });

      const payload = JSON.stringify({
        fromId: "a1",
        toId: "a2",
        amount: 250,
      });
      const initRes = await app.fetch(
        new Request("http://verdict.local/transfer", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "Idempotency-Key": "replay-key-1",
          },
          body: payload,
        }),
      );
      assert(initRes.status === 200, `Initial POST /transfer status=${initRes.status}`);

      const samples = [];
      const tStart = performance.now();
      for (let i = 0; i < 1000; i += 1) {
        if (i > 0 && i % 15 === 0) {
          clock += 61_000;
        }
        const t0 = performance.now();
        const res = await app.fetch(
          new Request("http://verdict.local/transfer", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "Idempotency-Key": "replay-key-1",
            },
            body: payload,
          }),
        );
        const dt = performance.now() - t0;
        assert(
          res.status === 200,
          `Replay POST /transfer #${i} status=${res.status}`,
        );
        assert(
          res.headers.get("x-content-type-options") === "nosniff",
          `Replay POST /transfer #${i} missing nosniff header`,
        );
        samples.push(dt);
      }
      const totalMs = performance.now() - tStart;

      const a1 = await memDb.table("Account").get("a1");
      const a2 = await memDb.table("Account").get("a2");
      assert(
        a1.balance === 99_750 && a2.balance === 10_250,
        `Idempotency violation: a1=${a1.balance}, a2=${a2.balance}`,
      );

      rows.push({
        label: "POST /transfer (@idempotent replay hits)",
        unit: "req/s",
        ...computeStats(samples, totalMs),
      });
    }

    // 4c. 500 distinct-key POST /transfer mutations against Memory DB
    {
      const initialA1 = 500_000;
      const initialA2 = 100_000;
      const totalInitial = initialA1 + initialA2;
      const memDb = createMemoryDb({
        Account: {
          a1: {
            id: "a1",
            ownerId: "u1",
            balance: initialA1,
            signingKey: "sk-1",
          },
          a2: {
            id: "a2",
            ownerId: "u2",
            balance: initialA2,
            signingKey: "sk-2",
          },
        },
      });
      let clock = 1_700_000_000_000;
      const app = wallet.createVerdictApp({
        db: memDb,
        getActor: () => ({
          id: "u1",
          role: "user",
          isActive: true,
          kind: "human",
        }),
        now: () => clock,
      });

      const payload = JSON.stringify({
        fromId: "a1",
        toId: "a2",
        amount: 100,
      });

      const samples = [];
      const tStart = performance.now();
      for (let i = 0; i < 500; i += 1) {
        if (i > 0 && i % 15 === 0) {
          clock += 61_000;
        }
        const t0 = performance.now();
        const res = await app.fetch(
          new Request("http://verdict.local/transfer", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "Idempotency-Key": `distinct-tx-${i}`,
            },
            body: payload,
          }),
        );
        const dt = performance.now() - t0;
        assert(
          res.status === 200,
          `Distinct POST /transfer #${i} status=${res.status}`,
        );
        samples.push(dt);
      }
      const totalMs = performance.now() - tStart;

      const a1 = await memDb.table("Account").get("a1");
      const a2 = await memDb.table("Account").get("a2");
      assert(
        a1.balance === initialA1 - 500 * 100,
        `Unexpected a1 balance: ${a1.balance}`,
      );
      assert(
        a2.balance === initialA2 + 500 * 100,
        `Unexpected a2 balance: ${a2.balance}`,
      );
      assert(
        a1.balance + a2.balance === totalInitial,
        `Conservation violated: ${a1.balance} + ${a2.balance} != ${totalInitial}`,
      );

      rows.push({
        label: "POST /transfer (distinct-key tx, Memory DB)",
        unit: "req/s",
        ...computeStats(samples, totalMs),
      });
    }

    // 4d. SQLite with 1,000 seeded rows
    {
      const sqliteDb = createSqliteDb(":memory:", {
        schemaSql: invoices.artifacts.schemaSql,
        tables: {
          Invoice: ["id", "ownerId", "amount", "taxId", "status"],
        },
      });
      try {
        await sqliteDb.transaction(async (tx) => {
          const table = tx.table("Invoice");
          for (let i = 0; i < 1000; i += 1) {
            await table.create({
              id: `inv-${i}`,
              ownerId: `u-${i % 10}`,
              amount: 1000 + i,
              taxId: `tax-${i}`,
              status: "Draft",
            });
          }
        });

        // 200 transactional updates
        const txSamples = [];
        const tTxStart = performance.now();
        for (let i = 0; i < 200; i += 1) {
          const id = `inv-${i}`;
          const expected = 1000 + i + 50;
          const t0 = performance.now();
          await sqliteDb.transaction(async (tx) => {
            const table = tx.table("Invoice");
            const current = await table.get(id);
            const updated = await table.update(id, {
              amount: current.amount + 50,
            });
            assert(
              updated.amount === expected,
              `SQLite tx update mismatch for ${id}: ${updated.amount} != ${expected}`,
            );
          });
          txSamples.push(performance.now() - t0);
        }
        const txTotalMs = performance.now() - tTxStart;

        for (let i = 0; i < 200; i += 1) {
          const row = await sqliteDb.table("Invoice").get(`inv-${i}`);
          assert(
            row.amount === 1000 + i + 50,
            `SQLite final balance mismatch for inv-${i}: ${row.amount}`,
          );
        }

        rows.push({
          label: "SQLite transactional updates (1,000 rows)",
          unit: "ops/s",
          ...computeStats(txSamples, txTotalMs),
        });

        // 500 paginated list queries
        const listSamples = [];
        const invoiceTable = sqliteDb.table("Invoice");
        const tListStart = performance.now();
        for (let i = 0; i < 500; i += 1) {
          const ownerId = `u-${i % 10}`;
          const offset = (i % 5) * 20;
          const t0 = performance.now();
          const page = await invoiceTable.list(
            { ownerId },
            { limit: 20, offset },
          );
          const dt = performance.now() - t0;
          assert(
            page.length <= 20 && page.length > 0,
            `SQLite paginated list #${i} unexpected length=${page.length}`,
          );
          listSamples.push(dt);
        }
        const listTotalMs = performance.now() - tListStart;

        rows.push({
          label: "SQLite paginated list (limit 20, 1,000 rows)",
          unit: "ops/s",
          ...computeStats(listSamples, listTotalMs),
        });
      } finally {
        sqliteDb.close();
      }
    }

    // 4e. createRateLimiter: 10,000 checks across 100 actors
    {
      const fixedNow = 1_700_000_000_000;
      const limiter = createRateLimiter(50, 60_000, () => fixedNow);
      let allowed = 0;
      let blocked = 0;
      const samples = [];
      const tStart = performance.now();
      for (let i = 0; i < 10_000; i += 1) {
        const key = `actor-${i % 100}`;
        const t0 = performance.now();
        const ok = limiter.check(key);
        samples.push(performance.now() - t0);
        if (ok) {
          allowed += 1;
        } else {
          blocked += 1;
        }
      }
      const totalMs = performance.now() - tStart;
      assert(
        allowed === 5000 && blocked === 5000,
        `RateLimiter counts mismatch: allowed=${allowed}, blocked=${blocked}`,
      );

      rows.push({
        label: "createRateLimiter (100 actors, 50/min cap)",
        unit: "ops/s",
        ...computeStats(samples, totalMs),
      });
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(
    "| Benchmark | count | total ms | throughput | p50 ms | p95 ms | p99 ms |",
  );
  console.log(
    "|:----------|------:|---------:|-----------:|-------:|-------:|-------:|",
  );
  for (const r of rows) {
    const tput = `${Math.round(r.opsPerSec).toLocaleString("en-US")} ${r.unit}`;
    console.log(
      `| ${r.label} | ${String(r.count).padStart(5, " ")} | ${fmt(r.totalMs, 1, 8)} | ${tput.padStart(10, " ")} | ${fmt(r.p50, 3, 6)} | ${fmt(r.p95, 3, 6)} | ${fmt(r.p99, 3, 6)} |`,
    );
  }
  console.log("");
}

await benchCompilerScaling();
await benchDiamondDag();
await benchSolverAndPathGuard();
await benchLiveRuntime();
console.log("All stress benchmarks and correctness assertions passed.");
