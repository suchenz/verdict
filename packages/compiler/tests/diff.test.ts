import { afterAll, describe, expect, it } from "vitest";
import {
  diffSpecs,
  extractSpecLock,
  formatSpecDiffHuman,
  formatSpecDiffJson,
  formatSpecDiffMarkdown,
  parse,
  shutdownZ3,
  type Program,
  type SpecLockFile,
} from "../src/index.js";

function mustParse(source: string, file = "spec.vrd"): Program {
  const res = parse(source, file);
  const errors = res.diagnostics.filter((d) => d.severity === "error");
  expect(errors, `Parse errors in ${file}: ${JSON.stringify(errors)}`).toEqual([]);
  return res.program;
}

afterAll(async () => {
  await shutdownZ3();
});

describe("semantic policy & invariant diff", () => {
  it("classifies refactored logically identical pred as equivalent", async () => {
    const oldProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

pred isAdmin(u) {
  u.role == "admin"
}

pred canAccess(u, p) {
  u.id == p.ownerId || isAdmin(u)
}

policy Project.read(actor, row) {
  canAccess(actor, row) && actor.isActive
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(true);
    expect(result.hasWidening).toBe(false);
    expect(result.hasUnknown).toBe(false);
    const pol = result.items.find((i) => i.kind === "policy" && i.target === "Project.read");
    expect(pol?.classification).toBe("equivalent");
  });

  it("classifies positional parameter rename (row -> doc) as equivalent", async () => {
    const oldProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, doc) {
  actor.id == doc.ownerId || actor.role == "admin"
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(true);
    const pol = result.items.find((i) => i.kind === "policy" && i.target === "Project.read");
    expect(pol?.classification).toBe("equivalent");
  });

  it("classifies tightened policy (added actor.isActive) as narrowing with counterexample", async () => {
    const oldProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(true);
    expect(result.hasWidening).toBe(false);
    const pol = result.items.find((i) => i.kind === "policy" && i.target === "Project.read");
    expect(pol?.classification).toBe("narrowing");
    expect(pol?.narrowingCounterexample).toBeDefined();
    expect(pol?.narrowingCounterexample?.["actor.isActive"]).toBe(false);
  });

  it("classifies widened policy (added contractor role) as widening with decoded counterexample", async () => {
    const oldProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin" || actor.role == "contractor"
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(false);
    expect(result.hasWidening).toBe(true);
    const pol = result.items.find((i) => i.kind === "policy" && i.target === "Project.read");
    expect(pol?.classification).toBe("widening");
    expect(pol?.wideningCounterexample).toBeDefined();
    expect(pol?.wideningCounterexample?.["actor.role"]).toBe("contractor");
  });

  it("classifies incomparable policy change with both counterexamples", async () => {
    const oldProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "contractor")
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(false);
    expect(result.hasWidening).toBe(true);
    const pol = result.items.find((i) => i.kind === "policy" && i.target === "Project.read");
    expect(pol?.classification).toBe("incomparable");
    expect(pol?.wideningCounterexample).toBeDefined();
    expect(pol?.wideningCounterexample?.["actor.role"]).toBe("contractor");
    expect(pol?.narrowingCounterexample).toBeDefined();
  });

  it("detects relaxed, tightened, removed, and added field invariants", async () => {
    const base = mustParse(
      `
model Account {
  id: Id
  balance: Int invariant { balance >= 0 }
  limit: Int invariant { limit >= 0 }
  fee: Int invariant { fee >= 0 }
  bonus: Int
}
`,
      "old.vrd",
    );
    const relaxed = mustParse(
      `
model Account {
  id: Id
  balance: Int invariant { balance >= -100 }
  limit: Int invariant { limit >= 10 }
  fee: Int
  bonus: Int invariant { bonus >= 0 }
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(base, relaxed);
    expect(result.ok).toBe(false);
    expect(result.hasWidening).toBe(true);

    const balance = result.items.find((i) => i.kind === "invariant" && i.target === "Account.balance");
    expect(balance?.classification).toBe("widening");
    expect(typeof balance?.wideningCounterexample?.["balance"]).toBe("number");
    expect(Number(balance?.wideningCounterexample?.["balance"])).toBeLessThan(0);

    const limit = result.items.find((i) => i.kind === "invariant" && i.target === "Account.limit");
    expect(limit?.classification).toBe("narrowing");
    expect(Number(limit?.narrowingCounterexample?.["limit"])).toBeGreaterThanOrEqual(0);
    expect(Number(limit?.narrowingCounterexample?.["limit"])).toBeLessThan(10);

    const fee = result.items.find((i) => i.kind === "invariant" && i.target === "Account.fee");
    expect(fee?.classification).toBe("widening");

    const bonus = result.items.find((i) => i.kind === "invariant" && i.target === "Account.bonus");
    expect(bonus?.classification).toBe("narrowing");
  });

  it("detects removed and added policies", async () => {
    const oldProg = mustParse(
      `
model Doc { id: Id ownerId: Id }
policy Doc.read(actor, row) { actor.id == row.ownerId }
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Doc { id: Id ownerId: Id }
policy Doc.delete(actor, row) { actor.role == "admin" }
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(false);
    expect(result.hasWidening).toBe(true);
    expect(result.items.find((i) => i.target === "Doc.read")?.classification).toBe("removed");
    expect(result.items.find((i) => i.target === "Doc.delete")?.classification).toBe("added");
  });

  it("detects state machine edges added (widening) and removed (narrowing)", async () => {
    const oldProg = mustParse(
      `
model Ticket {
  id: Id
  status: State<Open | Triaged | Closed>
}
state Ticket.status {
  Open -> Triaged | Closed
  Triaged -> Closed
}
`,
      "old.vrd",
    );
    const widened = mustParse(
      `
model Ticket {
  id: Id
  status: State<Open | Triaged | Closed>
}
state Ticket.status {
  Open -> Triaged | Closed
  Triaged -> Closed
  Closed -> Open
}
`,
      "new.vrd",
    );
    const narrowed = mustParse(
      `
model Ticket {
  id: Id
  status: State<Open | Triaged | Closed>
}
state Ticket.status {
  Open -> Triaged
  Triaged -> Closed
}
`,
      "narrow.vrd",
    );

    const wRes = await diffSpecs(oldProg, widened);
    expect(wRes.ok).toBe(false);
    expect(wRes.items.find((i) => i.kind === "state" && i.target === "Ticket.status")?.classification).toBe("widening");

    const nRes = await diffSpecs(oldProg, narrowed);
    expect(nRes.ok).toBe(true);
    expect(nRes.items.find((i) => i.kind === "state" && i.target === "Ticket.status")?.classification).toBe("narrowing");
  });

  it("detects removed and added taint annotations (@pii, @secret, @untrusted)", async () => {
    const oldProg = mustParse(
      `
model Ticket {
  id: Id
  @pii
  customerEmail: String
  @secret
  webhookKey: String
  body: String
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Ticket {
  id: Id
  customerEmail: String
  @secret
  webhookKey: String
  @untrusted
  body: String
}
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(false);
    expect(result.hasWidening).toBe(true);
    expect(result.items.find((i) => i.kind === "taint" && i.target === "Ticket.customerEmail")?.classification).toBe("widening");
    expect(result.items.find((i) => i.kind === "taint" && i.target === "Ticket.webhookKey")?.classification).toBe("unchanged");
    expect(result.items.find((i) => i.kind === "taint" && i.target === "Ticket.body")?.classification).toBe("narrowing");
  });

  it("detects widened endpoint guardrails", async () => {
    const oldProg = mustParse(
      `
@human_only
@rate_limit(max: 10, per: "1m")
endpoint DELETE purgeUser(actor: AuthUser) { return }

@require_approval
@agent_allowed(maxAmount: 100, maxTotal: 500, per: "1h", scopes: ["refund"])
@egress_allow(["https://api.stripe.com"])
endpoint POST refund(actor: AuthUser) { return }
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
@rate_limit(max: 60, per: "1m")
endpoint DELETE purgeUser(actor: AuthUser) { return }

@agent_allowed(maxAmount: 500, maxTotal: 500, per: "1h", scopes: ["refund"])
@egress_allow(["https://api.stripe.com", "https://evil.example.com"])
endpoint POST refund(actor: AuthUser) { return }
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);
    expect(result.ok).toBe(false);
    expect(result.hasWidening).toBe(true);
    const purge = result.items.find((i) => i.kind === "guardrail" && i.target === "purgeUser");
    expect(purge?.classification).toBe("widening");
    expect(purge?.summary).toContain("@human_only");
    expect(purge?.summary).toContain("@rate_limit");

    const refund = result.items.find((i) => i.kind === "guardrail" && i.target === "refund");
    expect(refund?.classification).toBe("widening");
    expect(refund?.summary).toContain("@require_approval");
    expect(refund?.summary).toContain("maxAmount");
    expect(refund?.summary).toContain("https://evil.example.com");
  });

  it("compares SpecLockFile against Program and rejects tampered lockfile hash fail-closed", async () => {
    const oldProg = mustParse(
      `
model Account {
  id: Id
  balance: Int invariant { balance >= 0 }
}
`,
      "baseline.vrd",
    );
    const newProg = mustParse(
      `
model Account {
  id: Id
  balance: Int invariant { balance >= 0 }
}
`,
      "target.vrd",
    );
    const lock = extractSpecLock(oldProg);

    const okRes = await diffSpecs(lock, newProg);
    expect(okRes.ok).toBe(true);
    expect(okRes.oldFile).toBe("baseline.vrd");
    expect(okRes.newFile).toBe("target.vrd");

    const tampered: SpecLockFile = {
      ...lock,
      spec: {
        ...lock.spec,
        models: [
          {
            name: "Account",
            annotations: [],
            fields: [
              { name: "balance", type: "Int", annotations: [], invariant: null },
              { name: "id", type: "Id", annotations: [], invariant: null },
            ],
          },
        ],
      },
    };
    await expect(diffSpecs(tampered, newProg)).rejects.toThrow(/hash mismatch/i);
  });

  it("matches between builtin and z3 solvers", async () => {
    const oldProg = mustParse(
      `
model Account {
  id: Id
  ownerId: Id
  balance: Int invariant { balance >= 0 }
}
policy Account.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Account {
  id: Id
  ownerId: Id
  balance: Int invariant { balance >= -50 }
}
policy Account.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin" || actor.role == "auditor")
}
`,
      "new.vrd",
    );

    const builtinRes = await diffSpecs(oldProg, newProg, { solver: "builtin" });
    const z3Res = await diffSpecs(oldProg, newProg, { solver: "z3" });

    expect(builtinRes.ok).toBe(z3Res.ok);
    expect(builtinRes.hasWidening).toBe(z3Res.hasWidening);
    expect(builtinRes.counts).toEqual(z3Res.counts);
    expect(builtinRes.items.map((i) => i.classification)).toEqual(
      z3Res.items.map((i) => i.classification),
    );
  }, 30_000);

  it("formats human, json, and markdown outputs cleanly", async () => {
    const oldProg = mustParse(
      `
model Project { id: Id ownerId: Id }
policy Project.read(actor, row) { actor.id == row.ownerId }
`,
      "old.vrd",
    );
    const newProg = mustParse(
      `
model Project { id: Id ownerId: Id }
policy Project.read(actor, row) { actor.id == row.ownerId || actor.role == "contractor" }
`,
      "new.vrd",
    );

    const result = await diffSpecs(oldProg, newProg);

    const human = formatSpecDiffHuman(result);
    expect(human).toContain("WIDENING");
    expect(human).toContain("Project.read");
    expect(human).toContain('"contractor"');

    const jsonText = formatSpecDiffJson(result);
    const parsed = JSON.parse(jsonText) as typeof result;
    expect(parsed.hasWidening).toBe(true);
    expect(parsed.items[0]?.classification).toBe("widening");

    const md = formatSpecDiffMarkdown(result);
    expect(md).toContain("## Verdict Semantic Diff:");
    expect(md).toContain("| `widening` | policy | `Project.read` |");
    expect(md).toContain("contractor");
  });

  it("handles null comparison soundness on Option<String> and non-optional String", async () => {
    const oldOpt = mustParse(
      `
model Doc {
  id: Id
  tag: Option<String>
}
policy Doc.read(actor, row) {
  row.tag != null && row.tag == "admin"
}
`,
      "old-opt.vrd",
    );
    const newOpt = mustParse(
      `
model Doc {
  id: Id
  tag: Option<String>
}
policy Doc.read(actor, row) {
  row.tag == "admin"
}
`,
      "new-opt.vrd",
    );
    const optRes = await diffSpecs(oldOpt, newOpt);
    expect(optRes.ok).toBe(true);
    expect(optRes.items.find((i) => i.target === "Doc.read")?.classification).toBe("equivalent");

    const oldReq = mustParse(
      `
model Doc {
  id: Id
  tag: String
}
policy Doc.read(actor, row) {
  row.tag != null && row.tag == "admin"
}
`,
      "old-req.vrd",
    );
    const newReq = mustParse(
      `
model Doc {
  id: Id
  tag: String
}
policy Doc.read(actor, row) {
  row.tag == "admin"
}
`,
      "new-req.vrd",
    );
    const reqRes = await diffSpecs(oldReq, newReq);
    expect(reqRes.ok).toBe(true);
    expect(reqRes.items.find((i) => i.target === "Doc.read")?.classification).toBe("equivalent");
  });

  it("enforces finite State<...> domain constraints under both builtin and z3", async () => {
    const oldProg = mustParse(
      `
model Ticket {
  id: Id
  status: State<Open | Closed>
}
policy Ticket.read(actor, row) {
  row.status == "Open"
}
`,
      "old-state.vrd",
    );
    const newProg = mustParse(
      `
model Ticket {
  id: Id
  status: State<Open | Closed>
}
policy Ticket.read(actor, row) {
  row.status != "Closed"
}
`,
      "new-state.vrd",
    );

    const builtinRes = await diffSpecs(oldProg, newProg, { solver: "builtin" });
    const z3Res = await diffSpecs(oldProg, newProg, { solver: "z3" });

    expect(builtinRes.ok).toBe(true);
    expect(z3Res.ok).toBe(true);
    expect(builtinRes.items.find((i) => i.target === "Ticket.read")?.classification).toBe("equivalent");
    expect(z3Res.items.find((i) => i.target === "Ticket.read")?.classification).toBe("equivalent");

    // Adding a variant makes row.status != "Closed" widen to include Archived
    const widenedModel = mustParse(
      `
model Ticket {
  id: Id
  status: State<Open | Closed | Archived>
}
policy Ticket.read(actor, row) {
  row.status != "Closed"
}
`,
      "widened-state.vrd",
    );
    const widenedRes = await diffSpecs(oldProg, widenedModel, { solver: "builtin" });
    expect(widenedRes.ok).toBe(false);
    const pol = widenedRes.items.find((i) => i.target === "Ticket.read");
    expect(pol?.classification).toBe("widening");
    expect(pol?.wideningCounterexample?.["row.status"]).toBe("Archived");
  }, 30_000);

  it("detects widening for positional @rate_limit and named @egress_allow(origins: [...])", async () => {
    const oldProg = mustParse(
      `
@rate_limit(60, "1m")
@egress_allow(origins: ["https://a.example"])
endpoint POST callApi(actor: AuthUser) { return }
`,
      "old-guard.vrd",
    );
    const newProg = mustParse(
      `
@rate_limit(120, "1m")
@egress_allow(origins: ["https://a.example", "https://b.example"])
endpoint POST callApi(actor: AuthUser) { return }
`,
      "new-guard.vrd",
    );

    const res = await diffSpecs(oldProg, newProg);
    expect(res.ok).toBe(false);
    expect(res.hasWidening).toBe(true);
    const g = res.items.find((i) => i.kind === "guardrail" && i.target === "callApi");
    expect(g?.classification).toBe("widening");
    expect(g?.summary).toContain("raised @rate_limit (60/1m -> 120/1m)");
    expect(g?.summary).toContain("https://b.example");
  });

  it("detects null == null cross-tenant policy widening under both builtin and z3", async () => {
    const oldProg = mustParse(
      `
model Doc {
  id: Id
  orgId: Option<Id>
}
policy Doc.read(actor, row) {
  row.orgId != null && row.orgId == actor.tenantId
}
`,
      "old-null-tenant.vrd",
    );
    const newProg = mustParse(
      `
model Doc {
  id: Id
  orgId: Option<Id>
}
policy Doc.read(actor, row) {
  row.orgId == actor.tenantId
}
`,
      "new-null-tenant.vrd",
    );

    for (const solver of ["builtin", "z3"] as const) {
      const res = await diffSpecs(oldProg, newProg, { solver });
      expect(res.ok, `solver=${solver}`).toBe(false);
      expect(res.hasWidening, `solver=${solver}`).toBe(true);
      const pol = res.items.find((i) => i.kind === "policy" && i.target === "Doc.read");
      expect(pol?.classification, `solver=${solver}`).toBe("widening");
      expect(pol?.wideningCounterexample?.["row.orgId"], `solver=${solver}`).toBe("null");
      expect(pol?.wideningCounterexample?.["actor.tenantId"], `solver=${solver}`).toBe("null");
    }
  }, 30_000);

  it("detects schema nullability widening (Id -> Option<Id>) even when policy syntax is unchanged", async () => {
    const oldProg = mustParse(
      `
model Doc {
  id: Id
  orgId: Id
}
policy Doc.read(actor, row) {
  row.orgId == actor.tenantId
}
`,
      "old-nonnull-org.vrd",
    );
    const newProg = mustParse(
      `
model Doc {
  id: Id
  orgId: Option<Id>
}
policy Doc.read(actor, row) {
  row.orgId == actor.tenantId
}
`,
      "new-opt-org.vrd",
    );

    for (const solver of ["builtin", "z3"] as const) {
      const res = await diffSpecs(oldProg, newProg, { solver });
      expect(res.ok, `solver=${solver}`).toBe(false);
      expect(res.hasWidening, `solver=${solver}`).toBe(true);
      const pol = res.items.find((i) => i.kind === "policy" && i.target === "Doc.read");
      expect(pol?.classification, `solver=${solver}`).toBe("widening");
      expect(pol?.wideningCounterexample?.["row.orgId"], `solver=${solver}`).toBe("null");
      expect(pol?.wideningCounterexample?.["actor.tenantId"], `solver=${solver}`).toBe("null");
    }
  }, 30_000);

  it("classifies incompatible field type drift (String -> Int) on referenced policy path as unknown fail-closed", async () => {
    const oldProg = mustParse(
      `
model Doc {
  id: Id
  tag: String
}
policy Doc.read(actor, row) {
  row.tag != null
}
`,
      "old-tag-str.vrd",
    );
    const newProg = mustParse(
      `
model Doc {
  id: Id
  tag: Int
}
policy Doc.read(actor, row) {
  row.tag != null
}
`,
      "new-tag-int.vrd",
    );

    const res = await diffSpecs(oldProg, newProg);
    expect(res.ok).toBe(false);
    expect(res.hasUnknown).toBe(true);
    const pol = res.items.find((i) => i.kind === "policy" && i.target === "Doc.read");
    expect(pol?.classification).toBe("unknown");
  });

  it("fails closed on removed tainted/invariant fields, removed endpoints, weakened requires/ensures, added effects, burst widening, overflow durations, duplicates, and policy param type changes", async () => {
    const base = mustParse(
      `
model SecretDoc {
  id: Id
  @pii
  email: String
  score: Int invariant { score >= 0 }
}

policy SecretDoc.read(actor: AuthUser, row: SecretDoc) {
  actor.id == row.id
}

@rate_limit(max: 1, per: "1s")
endpoint POST transfer(actor: AuthUser, amount: Int) -> SecretDoc
  effects { db.read(SecretDoc) }
  requires { amount > 0 }
  ensures { result.score >= 0 }
{
  return db.SecretDoc.get(actor.id)
}

@human_only
endpoint DELETE removeAll(actor: AuthUser) { return }
`,
      "old-r3.vrd",
    );

    const target = mustParse(
      `
model SecretDoc {
  id: Id
}

policy SecretDoc.read(actor: AuthUser, row: OtherDoc) {
  actor.id == row.id
}

@rate_limit(max: 86400, per: "1d")
endpoint POST transfer(actor: AuthUser, amount: Int) -> SecretDoc
  effects { db.read(SecretDoc), db.write(SecretDoc) }
  requires { amount >= 0 }
  ensures { result.score >= -1 }
{
  return db.SecretDoc.get(actor.id)
}
`,
      "new-r3.vrd",
    );

    const res = await diffSpecs(base, target, { solver: "builtin" });
    expect(res.ok).toBe(false);
    expect(res.hasWidening).toBe(true);
    expect(res.hasUnknown).toBe(true);
    expect(res.items.find((i) => i.kind === "taint" && i.target === "SecretDoc.email")?.classification).toBe("removed");
    expect(res.items.find((i) => i.kind === "invariant" && i.target === "SecretDoc.score")?.classification).toBe("removed");
    expect(res.items.find((i) => i.kind === "guardrail" && i.target === "removeAll")?.classification).toBe("removed");
    expect(res.items.find((i) => i.kind === "policy" && i.target === "SecretDoc.read")?.classification).toBe("unknown");
    const transferG = res.items.find((i) => i.kind === "guardrail" && i.target === "transfer");
    expect(transferG?.classification).toBe("widening");
    expect(transferG?.summary).toContain("burst cap");
    expect(transferG?.summary).toContain("added effect(s): db.write(SecretDoc)");
    expect(res.items.find((i) => i.target === "transfer.requires")?.classification).toBe("widening");
    expect(res.items.find((i) => i.target === "transfer.ensures")?.classification).toBe("widening");

    // Duplicate @rate_limit & huge overflow duration fail closed as unknown
    const dupGuardOld = mustParse(
      `
@rate_limit(max: 10, per: "1m")
endpoint POST hit(actor: AuthUser) { return }
`,
      "old-dup-g.vrd",
    );
    const dupGuardNew = mustParse(
      `
@rate_limit(max: 1000, per: "1s")
@rate_limit(max: 10, per: "1m")
endpoint POST hit(actor: AuthUser) { return }
`,
      "new-dup-g.vrd",
    );
    const dupGuardRes = await diffSpecs(dupGuardOld, dupGuardNew);
    expect(dupGuardRes.hasUnknown).toBe(true);
    expect(dupGuardRes.items.find((i) => i.target === "hit")?.classification).toBe("unknown");

    const overflowNew = mustParse(
      `
@rate_limit(max: 10, per: "99999999999999999999999999999d")
endpoint POST hit(actor: AuthUser) { return }
`,
      "overflow.vrd",
    );
    const overflowRes = await diffSpecs(dupGuardOld, overflowNew);
    expect(overflowRes.hasUnknown).toBe(true);
    expect(overflowRes.items.find((i) => i.target === "hit")?.classification).toBe("unknown");

    // Duplicate policy declaration fails closed as unknown
    const dupPolOld = mustParse(
      `
model Item { id: Id ownerId: Id }
policy Item.read(actor, row) { actor.id == row.ownerId }
policy Item.read(actor, row) { true }
`,
      "dup-pol-old.vrd",
    );
    const dupPolNew = mustParse(
      `
model Item { id: Id ownerId: Id }
policy Item.read(actor, row) { actor.id == row.ownerId }
`,
      "dup-pol-new.vrd",
    );
    const dupPolRes = await diffSpecs(dupPolOld, dupPolNew);
    expect(dupPolRes.hasUnknown).toBe(true);
    expect(dupPolRes.items.find((i) => i.kind === "policy" && i.target === "Item.read")?.classification).toBe("unknown");

    // Markdown formatting escapes backticks and newlines safely
    const md = formatSpecDiffMarkdown({
      ...res,
      oldFile: "a`b\nc.vrd",
      newFile: "d``e.vrd",
    });
    expect(md).not.toContain("a`b\nc.vrd");
    expect(md).toContain("``a`b c.vrd``");
  });
});
