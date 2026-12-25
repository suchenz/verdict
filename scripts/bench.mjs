import { performance } from "node:perf_hooks";
import {
  compileAndCheck,
  createVerificationCache,
  generateArtifacts,
} from "../packages/compiler/dist/index.js";

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Benchmark assertion failed: ${message}`);
  }
}

function buildSpec(count, limitMax0 = 100) {
  const header = `model Org {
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

pred isOrgMember(actor, membership, orgId) {
  actor.isActive && membership.userId == actor.id && membership.orgId == orgId && membership.active
}

policy Project.read(actor, row, membership) {
  isOrgMember(actor, membership, row.orgId) || actor.role == "admin"
}

policy Project.update(actor, row, membership) {
  isOrgMember(actor, membership, row.orgId) || actor.role == "admin"
}
`;

  const endpoints = [];
  for (let i = 0; i < count; i += 1) {
    if (i % 2 === 0) {
      const maxLimit = i === 0 ? limitMax0 : 100;
      endpoints.push(`@rate_limit(max: 60, per: "1m")
endpoint GET listProjects${i}(actor: AuthUser, membershipId: Id, limit: Int, offset: Int) -> List<Project>
  effects { db.read(Membership), db.read(Project) }
  requires { actor.isActive }
{
  let membership = db.Membership.get(membershipId)
  guard isOrgMember(actor, membership, membership.orgId) else deny(403)
  guard limit >= 1 && limit <= ${maxLimit} else deny(400)
  guard offset >= 0 else deny(400)
  return db.Project.list({ orgId: membership.orgId }, { limit: limit, offset: offset })
}`);
    } else {
      endpoints.push(`@rate_limit(max: 30, per: "1m")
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
}`);
    }
  }

  return `${header}\n${endpoints.join("\n\n")}\n`;
}

function formatMs(ms) {
  return ms.toFixed(1).padStart(7, " ");
}

const sizes = [10, 50, 100];
const rows = [];

for (const n of sizes) {
  const coldSource = buildSpec(n, 100);
  const warmSource = buildSpec(n, 50);
  const cache = createVerificationCache();

  const coldStart = performance.now();
  const cold = await compileAndCheck(coldSource, "bench.vrd", {
    solver: "builtin",
    cache,
  });
  const coldMs = performance.now() - coldStart;

  assert(
    cold.diagnostics.length === 0,
    `N=${n} cold run emitted diagnostics: ${JSON.stringify(cold.diagnostics)}`,
  );
  assert(
    cold.cacheStats !== undefined &&
      cold.cacheStats.hits === 0 &&
      cold.cacheStats.misses === n,
    `N=${n} cold cache stats mismatch: ${JSON.stringify(cold.cacheStats)}`,
  );

  const warmStart = performance.now();
  const warm = await compileAndCheck(warmSource, "bench.vrd", {
    solver: "builtin",
    cache,
  });
  const warmMs = performance.now() - warmStart;

  assert(
    warm.diagnostics.length === 0,
    `N=${n} warm run emitted diagnostics: ${JSON.stringify(warm.diagnostics)}`,
  );
  assert(
    warm.cacheStats !== undefined &&
      warm.cacheStats.hits === n - 1 &&
      warm.cacheStats.misses === 1,
    `N=${n} warm cache stats mismatch: ${JSON.stringify(warm.cacheStats)}`,
  );

  const codegenStart = performance.now();
  generateArtifacts(warm.program, warm.checked, {
    diagnostics: warm.diagnostics,
    provedClaims: warm.provedClaims,
  });
  const codegenMs = performance.now() - codegenStart;

  rows.push({
    n,
    coldMs,
    warmMs,
    hits: warm.cacheStats.hits,
    speedup: warmMs > 0 ? coldMs / warmMs : 0,
    codegenMs,
  });
}

console.log(
  "|   N | cold ms | warm ms | cache hit | speedup | codegen ms |",
);
console.log(
  "|----:|--------:|--------:|----------:|--------:|-----------:|",
);
for (const row of rows) {
  const hitLabel = `${row.hits}/${row.n}`.padStart(9, " ");
  const speedupLabel = `${row.speedup.toFixed(2)}x`.padStart(7, " ");
  const codegenLabel = row.codegenMs.toFixed(1).padStart(10, " ");
  console.log(
    `| ${String(row.n).padStart(3, " ")} | ${formatMs(row.coldMs)} | ${formatMs(row.warmMs)} | ${hitLabel} | ${speedupLabel} | ${codegenLabel} |`,
  );
}
