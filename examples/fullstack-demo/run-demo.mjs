import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createSqliteDb } from "../../packages/runtime/dist/sqlite.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");
const specFile = path.join(here, "app.vrd");
const genDir = path.join(here, "generated");
const cliPath = path.join(repoRoot, "packages/cli/dist/cli.js");
const runtimeUrl = pathToFileURL(
  path.join(repoRoot, "packages/runtime/dist/index.js"),
).href;

const req = createRequire(path.join(repoRoot, "package.json"));
const ts = req("typescript");

function resolveBareUrl(specifier, fromDir) {
  if (specifier === "@verdict-lang/runtime") return runtimeUrl;
  const subReq = createRequire(path.join(fromDir, "package.json"));
  return pathToFileURL(subReq.resolve(specifier)).href;
}

const honoUrl = resolveBareUrl("hono", path.join(repoRoot, "packages/runtime"));
const zodUrl = resolveBareUrl("zod", path.join(repoRoot, "packages/runtime"));

rmSync(genDir, { recursive: true, force: true });
mkdirSync(genDir, { recursive: true });

execFileSync(process.execPath, [cliPath, "build", specFile, "--out", genDir], {
  stdio: "inherit",
});

for (const name of ["server", "client"]) {
  const src = readFileSync(path.join(genDir, `${name}.ts`), "utf8");
  const out = ts.transpileModule(src, {
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
    },
  });
  const rewritten = out.outputText
    .replaceAll('"@verdict-lang/runtime"', JSON.stringify(runtimeUrl))
    .replaceAll('"@verdict-lang/runtime";', `${JSON.stringify(runtimeUrl)};`)
    .replaceAll('"hono"', JSON.stringify(honoUrl))
    .replaceAll('"zod"', JSON.stringify(zodUrl));
  writeFileSync(path.join(genDir, `${name}.mjs`), rewritten, "utf8");
}

const schemaSql = readFileSync(path.join(genDir, "schema.sql"), "utf8");
const db = createSqliteDb(":memory:", {
  schemaSql,
  tables: {
    Task: ["id", "ownerId", "title", "status"],
  },
  foreignKeys: true,
});

await db.table("Task").create({
  id: "t1",
  ownerId: "alice",
  title: "Review access policy",
  status: "Todo",
});
await db.table("Task").create({
  id: "t2",
  ownerId: "bob",
  title: "Rotate staging token",
  status: "Done",
});

const { createVerdictApp } = await import(
  pathToFileURL(path.join(genDir, "server.mjs")).href
);
const { createVerdictClient, VerdictClientError } = await import(
  pathToFileURL(path.join(genDir, "client.mjs")).href
);

const app = createVerdictApp({
  db,
  // DEMO ONLY — never trust raw headers in production
  getActor(request) {
    const id = request.headers.get("x-user-id") ?? "anonymous";
    const role = request.headers.get("x-user-role") ?? "user";
    return { id, role, isActive: id !== "anonymous", kind: "human" };
  },
});

const server = http.createServer(async (nodeReq, nodeRes) => {
  try {
    const addr = server.address();
    const port = typeof addr === "object" && addr !== null ? addr.port : 0;
    const url = new URL(nodeReq.url ?? "/", `http://127.0.0.1:${port}`);
    const headers = new Headers();
    for (const [key, val] of Object.entries(nodeReq.headers)) {
      if (typeof val === "string") headers.set(key, val);
    }
    const response = await app.fetch(new Request(url, { method: nodeReq.method, headers }));
    nodeRes.statusCode = response.status;
    response.headers.forEach((v, k) => nodeRes.setHeader(k, v));
    nodeRes.end(Buffer.from(await response.arrayBuffer()));
  } catch (err) {
    nodeRes.statusCode = 500;
    nodeRes.end(String(err));
  }
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const addr = server.address();
const baseUrl = `http://127.0.0.1:${addr.port}`;

const asUser = (id, role = "user") =>
  createVerdictClient({
    baseUrl,
    getHeaders: () => ({ "x-user-id": id, "x-user-role": role }),
  });

try {
  const alice = asUser("alice");
  const bob = asUser("bob");

  const ownTask = await alice.getTask({ id: "t1" });
  if (ownTask.id !== "t1") throw new Error("Expected Alice to read t1");
  console.log("PASS alice.getTask(t1) -> 200", ownTask.title);

  let idorBlocked = false;
  try {
    await bob.getTask({ id: "t1" });
  } catch (err) {
    if (err instanceof VerdictClientError && err.status === 403) {
      idorBlocked = true;
    } else {
      throw err;
    }
  }
  if (!idorBlocked) throw new Error("Expected Bob IDOR attempt to return 403");
  console.log("PASS bob.getTask(t1) -> 403 (IDOR blocked)");

  const aliceList = await alice.listTasks({});
  if (aliceList.length !== 1 || aliceList[0]?.id !== "t1") {
    throw new Error(`Unexpected alice list: ${JSON.stringify(aliceList)}`);
  }
  console.log("PASS alice.listTasks() -> 200 (1 scoped row: t1)");

  let missingBlocked = false;
  try {
    await alice.getTask({ id: "nonexistent" });
  } catch (err) {
    if (err instanceof VerdictClientError && err.status === 404) {
      missingBlocked = true;
    } else {
      throw err;
    }
  }
  if (!missingBlocked) throw new Error("Expected missing task to return 404");
  console.log("PASS alice.getTask(nonexistent) -> 404");
} finally {
  await new Promise((resolve) => server.close(resolve));
  db.close();
}
