import { afterAll, describe, expect, it } from "vitest";
import {
  checkProgram,
  compileAndCheck,
  extractSpecLock,
  parse,
  shutdownZ3,
  verifyProgram,
  verifySpecLock,
} from "../src/index.js";

function codesOf(diagnostics: ReadonlyArray<{ code: string }>): string[] {
  return diagnostics.map((d) => d.code);
}

function lockFromSource(source: string) {
  const parsed = parse(source, "app.vrd");
  expect(parsed.diagnostics).toEqual([]);
  return extractSpecLock(parsed.program);
}

const TAINT_MODELS = `
model Invoice {
  id: Id
  ownerId: Id
  amount: Int
  @pii taxId: String
  @secret signingKey: String
  @untrusted memo: String
  status: State<Draft | Sent | Paid>
}

state Invoice.status {
  Draft -> Sent | Paid
  Sent -> Paid
}

model Account {
  id: Id
  ownerId: Id
  balance: Int invariant { balance >= 0 }
  @secret signingKey: String
  @pii email: String
}

model Outer {
  id: Id
  inv: Invoice
}
`;

const POLICY_MODELS = `
model Invoice {
  id: Id
  ownerId: Id
  orgId: Id
  amount: Int
  status: State<Draft | Sent | Paid>
}

state Invoice.status {
  Draft -> Sent | Paid
  Sent -> Paid
}

model Account {
  id: Id
  ownerId: Id
  balance: Int invariant { balance >= 0 }
}

model Membership {
  id: Id
  userId: Id
  orgId: Id
}

policy Invoice.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}

policy Invoice.write(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}

policy Invoice.delete(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}

policy Account.debit(actor, row) {
  actor.id == row.ownerId
}
`;

afterAll(async () => {
  await shutdownZ3();
});

describe("redteam: deep taint tracking", () => {
  it("blocks returning a model containing @pii and @secret directly", async () => {
    const src = `${TAINT_MODELS}
endpoint GET leak(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  return inv
}
`;
    const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
    const codes = codesOf(res.diagnostics);
    expect(codes).toContain("VRD-E301");
    expect(codes).toContain("VRD-E302");
  });

  it("blocks smuggling a tainted model inside nested objects and lists", async () => {
    const nestedObjSrc = `${TAINT_MODELS}
endpoint GET leakNested(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  return { nested: { u: inv } }
}
`;
    const nestedRes = await compileAndCheck(nestedObjSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(nestedRes.diagnostics)).toContain("VRD-E301");
    expect(codesOf(nestedRes.diagnostics)).toContain("VRD-E302");

    const listSrc = `${TAINT_MODELS}
endpoint GET leakList(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  return [inv]
}
`;
    const listRes = await compileAndCheck(listSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(listRes.diagnostics)).toContain("VRD-E301");
    expect(codesOf(listRes.diagnostics)).toContain("VRD-E302");
  });

  it("blocks logging and sending a tainted model over http", async () => {
    const logSrc = `${TAINT_MODELS}
endpoint GET logLeak(actor: AuthUser, id: Id)
  effects { db.read(Invoice), log.write }
{
  let inv = db.Invoice.get(id)
  log.info(inv)
  return { ok: true }
}
`;
    const logRes = await compileAndCheck(logSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(logRes.diagnostics)).toContain("VRD-E301");
    expect(codesOf(logRes.diagnostics)).toContain("VRD-E302");

    const httpSrc = `${TAINT_MODELS}
@rate_limit(max: 10, per: "1m")
@egress_allow(["https://api.stripe.com"])
endpoint POST httpLeak(actor: AuthUser, id: Id)
  effects { db.read(Invoice), http.post }
{
  let inv = db.Invoice.get(id)
  http.post("https://api.stripe.com/v1/events", inv)
  return { ok: true }
}
`;
    const httpRes = await compileAndCheck(httpSrc, "app.vrd", {
      solver: "builtin",
    });
    const httpCodes = codesOf(httpRes.diagnostics);
    expect(httpCodes).toContain("VRD-E301");
    expect(httpCodes).toContain("VRD-E302");
    expect(httpCodes).toContain("VRD-E601");
  });

  it("catches project() exposing @pii or @secret while allowing clean projections", async () => {
    const piiSrc = `${TAINT_MODELS}
endpoint GET projPii(actor: AuthUser)
  effects { db.read(Invoice) }
{
  let rows = db.Invoice.list({ ownerId: actor.id }, { limit: 10 })
  return project(rows, ["id", "taxId"])
}
`;
    const piiRes = await compileAndCheck(piiSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(piiRes.diagnostics)).toContain("VRD-E302");
    expect(codesOf(piiRes.diagnostics)).not.toContain("VRD-E301");

    const secretSrc = `${TAINT_MODELS}
endpoint GET projSecret(actor: AuthUser)
  effects { db.read(Invoice) }
{
  let rows = db.Invoice.list({ ownerId: actor.id }, { limit: 10 })
  return project(rows, ["id", "signingKey"])
}
`;
    const secretRes = await compileAndCheck(secretSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(secretRes.diagnostics)).toContain("VRD-E301");
    expect(codesOf(secretRes.diagnostics)).not.toContain("VRD-E302");

    const cleanSrc = `${TAINT_MODELS}
endpoint GET projClean(actor: AuthUser)
  effects { db.read(Invoice) }
{
  let rows = db.Invoice.list({ ownerId: actor.id }, { limit: 10 })
  return project(rows, ["id", "amount"])
}
`;
    const cleanRes = await compileAndCheck(cleanSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(cleanRes.diagnostics).toEqual([]);
  });

  it("blocks taint via let aliasing, if branches, transactions, and clean single field stays clean", async () => {
    const letLeakSrc = `${TAINT_MODELS}
endpoint GET letLeak(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  let x = inv.taxId
  return { x: x }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(letLeakSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E302");

    const branchLeakSrc = `${TAINT_MODELS}
endpoint GET branchLeak(actor: AuthUser, id: Id, flag: Bool)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  if flag {
    return { t: inv.taxId }
  }
  return { id: inv.id }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(branchLeakSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E302");

    const txLeakSrc = `${TAINT_MODELS}
endpoint GET txLeak(actor: AuthUser, id: Id)
  effects { db.read(Account) }
{
  let acc = db.Account.get(id)
  transaction {
    return { s: acc.signingKey }
  }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(txLeakSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E301");

    const cleanFieldSrc = `${TAINT_MODELS}
endpoint GET cleanId(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  return { id: inv.id }
}
`;
    expect(
      (await compileAndCheck(cleanFieldSrc, "app.vrd", { solver: "builtin" }))
        .diagnostics,
    ).toEqual([]);
  });

  it("blocks @untrusted smuggled into db.update via nested object or let", async () => {
    const nestedSrc = `${TAINT_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST updateNested(actor: AuthUser, id: Id)
  effects { db.read(Invoice), db.write(Invoice) }
{
  let inv = db.Invoice.get(id)
  let wrapper = { inner: inv.memo }
  db.Invoice.update(id, { memo: wrapper })
  return { ok: true }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(nestedSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E601");

    const directModelSrc = `${TAINT_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST updateModel(actor: AuthUser, id: Id)
  effects { db.read(Outer), db.write(Outer) }
{
  let o = db.Outer.get(id)
  db.Outer.update(id, { inv: o.inv })
  return { ok: true }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(directModelSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E601");

    const nestedModelReturnSrc = `${TAINT_MODELS}
endpoint GET leakOuter(actor: AuthUser, id: Id)
  effects { db.read(Outer) }
{
  let o = db.Outer.get(id)
  return o
}
`;
    const outerCodes = codesOf(
      (
        await compileAndCheck(nestedModelReturnSrc, "app.vrd", {
          solver: "builtin",
        })
      ).diagnostics,
    );
    expect(outerCodes).toContain("VRD-E301");
    expect(outerCodes).toContain("VRD-E302");

    const optionLogSrc = `${TAINT_MODELS}
endpoint GET logOption(actor: AuthUser, id: Id)
  effects { db.read(Invoice), log.write }
{
  let inv = db.Invoice.find(id)
  log.info(inv)
  return { ok: true }
}
`;
    const optionCodes = codesOf(
      (
        await compileAndCheck(optionLogSrc, "app.vrd", {
          solver: "builtin",
        })
      ).diagnostics,
    );
    expect(optionCodes).toContain("VRD-E301");
    expect(optionCodes).toContain("VRD-E302");
  });
});

describe("redteam: policy and IDOR enforcement", () => {
  it("blocks read policy smuggling through scalar let and model aliasing", async () => {
    const scalarSrc = `${POLICY_MODELS}
endpoint GET scalarLeak(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  let x = inv.amount
  return { amount: x }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(scalarSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const copySrc = `${POLICY_MODELS}
endpoint GET copyLeak(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  let copy = inv
  return { amount: copy.amount }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(copySrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const guardedCopySrc = `${POLICY_MODELS}
endpoint GET guardedCopy(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id)
  let copy = inv
  guard copy.ownerId == actor.id else deny(403)
  return { amount: copy.amount }
}
`;
    expect(
      (await compileAndCheck(guardedCopySrc, "app.vrd", { solver: "builtin" }))
        .diagnostics,
    ).toEqual([]);
  });

  it("blocks blind delete, blind update, and wrong-record update", async () => {
    const blindDeleteSrc = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint DELETE blindDel(actor: AuthUser, id: Id)
  effects { db.delete(Invoice) }
{
  db.Invoice.delete(id)
  return { ok: true }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(blindDeleteSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const blindUpdateSrc = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST blindUpd(actor: AuthUser, id: Id)
  effects { db.write(Invoice) }
{
  db.Invoice.update(id, { amount: 1 })
  return { ok: true }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(blindUpdateSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const wrongRecSrc = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST wrongRec(actor: AuthUser, myId: Id, victimId: Id)
  effects { db.read(Invoice), db.write(Invoice) }
{
  let mine = db.Invoice.get(myId)
  guard mine.ownerId == actor.id else deny(403)
  db.Invoice.update(victimId, { amount: 0 })
  return { ok: true }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(wrongRecSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const aliasedRightRecSrc = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST rightRecAlias(actor: AuthUser, myId: Id)
  effects { db.read(Invoice), db.write(Invoice) }
{
  let mine = db.Invoice.get(myId)
  guard mine.ownerId == actor.id else deny(403)
  let id2 = mine.id
  db.Invoice.update(id2, { amount: 10 })
  return { ok: true }
}
`;
    expect(
      (
        await compileAndCheck(aliasedRightRecSrc, "app.vrd", {
          solver: "builtin",
        })
      ).diagnostics,
    ).toEqual([]);
  });

  it("blocks unguarded second record, shadowed variable inside if, and delete-policy bypassing read-policy", async () => {
    const twoRecSrc = `${POLICY_MODELS}
endpoint GET twoRecs(actor: AuthUser, id1: Id, id2: Id)
  effects { db.read(Invoice) }
{
  let inv1 = db.Invoice.get(id1)
  let inv2 = db.Invoice.get(id2)
  guard inv1.ownerId == actor.id else deny(403)
  return { amount: inv2.amount }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(twoRecSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const shadowSrc = `${POLICY_MODELS}
endpoint GET shadowLeak(actor: AuthUser, id1: Id, id2: Id, flag: Bool)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.get(id1)
  guard inv.ownerId == actor.id else deny(403)
  if flag {
    let inv = db.Invoice.get(id2)
    return { amount: inv.amount }
  }
  return { amount: inv.amount }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(shadowSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");

    const deleteThenReadSrc = `
model SecretDoc {
  id: Id
  ownerId: Id
  title: String
}

policy SecretDoc.delete(actor, row) {
  actor.role == "deleter"
}

policy SecretDoc.read(actor, row) {
  actor.id == row.ownerId
}

@rate_limit(max: 10, per: "1m")
endpoint DELETE delAndLeak(actor: AuthUser, id: Id)
  effects { db.read(SecretDoc), db.delete(SecretDoc) }
{
  let doc = db.SecretDoc.get(id)
  guard actor.role == "deleter" else deny(403)
  db.SecretDoc.delete(id)
  return { title: doc.title }
}
`;
    expect(
      codesOf(
        (
          await compileAndCheck(deleteThenReadSrc, "app.vrd", {
            solver: "builtin",
          })
        ).diagnostics,
      ),
    ).toContain("VRD-E201");
  });

  it("verifies db.update and db.delete inside return expressions", async () => {
    const returnUpdateSrc = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST retUpd(actor: AuthUser, id: Id)
  effects { db.write(Account) }
{
  return db.Account.update(id, { balance: -100 })
}
`;
    const updCodes = codesOf(
      (await compileAndCheck(returnUpdateSrc, "app.vrd", { solver: "builtin" }))
        .diagnostics,
    );
    expect(updCodes).toContain("VRD-E401");
    expect(updCodes).toContain("VRD-E201");

    const returnDeleteSrc = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint DELETE retDel(actor: AuthUser, id: Id)
  effects { db.delete(Invoice) }
{
  return db.Invoice.delete(id)
}
`;
    expect(
      codesOf(
        (
          await compileAndCheck(returnDeleteSrc, "app.vrd", {
            solver: "builtin",
          })
        ).diagnostics,
      ),
    ).toContain("VRD-E201");
  });

  it("rejects mismatched relational witness membership", async () => {
    const src = `
model OrgDoc {
  id: Id
  orgId: Id
  title: String
}

model Membership {
  id: Id
  userId: Id
  orgId: Id
}

policy OrgDoc.read(actor, doc, m: Membership) {
  m.userId == actor.id && m.orgId == doc.orgId
}

endpoint GET wrongOrgWitness(actor: AuthUser, docId: Id, mId: Id)
  effects { db.read(OrgDoc), db.read(Membership) }
{
  let doc = db.OrgDoc.get(docId)
  let m = db.Membership.get(mId)
  guard m.userId == actor.id else deny(403)
  return { title: doc.title }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(src, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E201");
  });
});

describe("redteam: control-flow and state machines", () => {
  it("rejects non-terminating guard else block", async () => {
    const src = `${POLICY_MODELS}
endpoint GET nonTermGuard(actor: AuthUser, id: Id)
  effects { db.read(Invoice), log.write }
{
  let inv = db.Invoice.get(id)
  guard inv.ownerId == actor.id else {
    log.info("nope")
  }
  return { amount: inv.amount }
}
`;
    const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
    expect(codesOf(res.diagnostics)).toContain("VRD-E104");

    const parsed = parse(src, "app.vrd");
    expect(parsed.diagnostics).toEqual([]);
    const checkRes = checkProgram(parsed.program);
    const verifyRes = await verifyProgram(parsed.program, checkRes.checked, {
      solver: "builtin",
    });
    expect(codesOf(verifyRes.diagnostics)).toContain("VRD-E201");
  });

  it("rejects disjunctive illegal state transition", async () => {
    const src = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST badTransition(actor: AuthUser, id: Id)
  effects { db.read(Invoice), db.write(Invoice) }
{
  let inv = db.Invoice.get(id)
  guard inv.ownerId == actor.id else deny(403)
  guard inv.status == "Draft" || inv.status == "Paid" else deny(409)
  transition inv.status -> Paid
  db.Invoice.update(id, { status: "Paid" })
  return { status: inv.status }
}
`;
    const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
    expect(codesOf(res.diagnostics)).toContain("VRD-E504");
  });

  it("clears stale narrowedStates on LetStmt rebinding", async () => {
    const src = `${POLICY_MODELS}
@rate_limit(max: 10, per: "1m")
endpoint POST rebindState(actor: AuthUser, id1: Id, id2: Id)
  effects { db.read(Invoice), db.write(Invoice) }
{
  let inv = db.Invoice.get(id1)
  guard inv.ownerId == actor.id else deny(403)
  guard inv.status == "Paid" else deny(409)
  let inv = db.Invoice.get(id2)
  guard inv.ownerId == actor.id else deny(403)
  transition inv.status -> Sent
  return { status: inv.status }
}
`;
    // After rebinding inv to id2, stale narrowedStates ("Paid") must be cleared
    // so the transition isn't falsely judged from the old record's state.
    const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
    expect(codesOf(res.diagnostics)).not.toContain("VRD-E504");
  });

  it("blocks find() null-narrowing bypasses with VRD-E106", async () => {
    const src = `${POLICY_MODELS}
endpoint GET optBypass(actor: AuthUser, id: Id)
  effects { db.read(Invoice) }
{
  let inv = db.Invoice.find(id)
  return { amount: inv.amount }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(src, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E106");

    const nonTermGuardOptSrc = `${POLICY_MODELS}
endpoint GET optNonTermGuard(actor: AuthUser, id: Id)
  effects { db.read(Invoice), log.write }
{
  let inv = db.Invoice.find(id)
  guard inv != null else {
    log.info("missing")
  }
  return { amount: inv.amount }
}
`;
    const codes = codesOf(
      (
        await compileAndCheck(nonTermGuardOptSrc, "app.vrd", {
          solver: "builtin",
        })
      ).diagnostics,
    );
    expect(codes).toContain("VRD-E104");
    expect(codes).toContain("VRD-E106");
  });
});

describe("redteam: agentic security", () => {
  it("blocks negated approval guard bypasses with VRD-E605", async () => {
    const cases = [
      "guard !humanApproved == true else deny(403)",
      "guard (humanApproved == false) != false else deny(403)",
      "guard !humanApproved else deny(403)",
      "guard true != humanApproved else deny(403)",
      "guard !approval.verify({ id: id }) else deny(403)",
      "guard !approval.verify({ id: id }) == true else deny(403)",
      "guard true != approval.verify({ id: id }) else deny(403)",
    ];
    for (const guardLine of cases) {
      const src = `${POLICY_MODELS}
@require_approval
@rate_limit(max: 5, per: "1m")
endpoint DELETE delWithBadApproval(actor: AuthUser, id: Id, humanApproved: Bool)
  effects { db.read(Invoice), db.delete(Invoice) }
{
  let inv = db.Invoice.get(id)
  guard inv.ownerId == actor.id else deny(403)
  ${guardLine}
  db.Invoice.delete(id)
  return { ok: true }
}
`;
      const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
      expect(codesOf(res.diagnostics), guardLine).toContain("VRD-E605");
    }

    const validNeqSrc = `${POLICY_MODELS}
@require_approval
@rate_limit(max: 5, per: "1m")
endpoint DELETE delWithValidNeqApproval(actor: AuthUser, id: Id, humanApproved: Bool)
  effects { db.read(Invoice), db.delete(Invoice) }
{
  let inv = db.Invoice.get(id)
  guard inv.ownerId == actor.id else deny(403)
  guard false != humanApproved else deny(403)
  db.Invoice.delete(id)
  return { ok: true }
}
`;
    const validNeqRes = await compileAndCheck(validNeqSrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(validNeqRes.diagnostics)).not.toContain("VRD-E605");

    // Negated variable/property names containing 'approv' must NOT satisfy @require_approval
    const negatedNameCases = [
      { param: "unapproved: Bool", guardLine: "guard unapproved else deny(403)" },
      { param: "disapproved: Bool", guardLine: "guard disapproved else deny(403)" },
      { param: "not_approved: Bool", guardLine: "guard not_approved else deny(403)" },
      { param: "nonApproved: Bool", guardLine: "guard nonApproved else deny(403)" },
      {
        param: "obj: { notApproved: Bool }",
        guardLine: "guard obj.notApproved else deny(403)",
      },
    ];
    for (const { param, guardLine } of negatedNameCases) {
      const src = `${POLICY_MODELS}
@require_approval
@rate_limit(max: 5, per: "1m")
endpoint DELETE delWithNegatedName(actor: AuthUser, id: Id, ${param})
  effects { db.read(Invoice), db.delete(Invoice) }
{
  let inv = db.Invoice.get(id)
  guard inv.ownerId == actor.id else deny(403)
  ${guardLine}
  db.Invoice.delete(id)
  return { ok: true }
}
`;
      const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
      expect(codesOf(res.diagnostics), guardLine).toContain("VRD-E605");
    }

    // Vacuous approval.verify({}) must be rejected with VRD-E104
    const vacuousVerifySrc = `${POLICY_MODELS}
@require_approval
@rate_limit(max: 5, per: "1m")
endpoint DELETE delWithEmptyVerify(actor: AuthUser, id: Id)
  effects { db.read(Invoice), db.delete(Invoice) }
{
  let inv = db.Invoice.get(id)
  guard inv.ownerId == actor.id else deny(403)
  guard approval.verify({}) else deny(403)
  db.Invoice.delete(id)
  return { ok: true }
}
`;
    const vacuousRes = await compileAndCheck(vacuousVerifySrc, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(vacuousRes.diagnostics)).toContain("VRD-E104");
  });

  it("blocks SSRF and userinfo egress URL attacks with VRD-E604", async () => {
    const spoofSrc = `
@rate_limit(max: 10, per: "1m")
@egress_allow(["https://api.stripe.com"])
endpoint POST callSpoof(actor: AuthUser)
  effects { http.post }
{
  http.post("https://api.stripe.com.evil.com/v1", { ok: true })
  return { ok: true }
}
`;
    expect(
      codesOf(
        (await compileAndCheck(spoofSrc, "app.vrd", { solver: "builtin" }))
          .diagnostics,
      ),
    ).toContain("VRD-E604");

    const badUrls = [
      "https://evil:pass@api.stripe.com/v1",
      "https://user@api.stripe.com/v1",
      "https://api.stripe.com@evil.com/v1",
      "https://localhost./",
      "https://foo.localhost./",
      "https://[::ffff:127.0.0.1]/",
      "https://[::]/",
      "https://[fe90::1]/",
      "https://100.64.0.1/",
    ];
    for (const url of badUrls) {
      const src = `
@rate_limit(max: 10, per: "1m")
@egress_allow(["https://api.stripe.com", "${url}"])
endpoint POST callBadUrl(actor: AuthUser)
  effects { http.post }
{
  http.post("${url}", { ok: true })
  return { ok: true }
}
`;
      const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
      expect(codesOf(res.diagnostics), url).toContain("VRD-E604");
    }
  });

  it("blocks invalid pagination bounds with VRD-E607", async () => {
    const badOptions = [
      "{ limit: 0 }",
      "{ limit: 101 }",
      "{ offset: -1 }",
    ];
    for (const opts of badOptions) {
      const src = `${POLICY_MODELS}
endpoint GET badPage(actor: AuthUser)
  effects { db.read(Invoice) }
{
  let rows = db.Invoice.list({ ownerId: actor.id }, ${opts})
  return project(rows, ["id", "amount"])
}
`;
      const res = await compileAndCheck(src, "app.vrd", { solver: "builtin" });
      expect(codesOf(res.diagnostics), opts).toContain("VRD-E607");
    }
  });
});

describe("redteam: spec-lock tamper detection", () => {
  const LOCK_BASE = `model Account {
  id: Id
  ownerId: Id
  @pii email: String
  balance: Int invariant { balance >= 0 }
}

pred isOwnerOrAdmin(actor: AuthUser, row: Account) {
  actor.id == row.ownerId || actor.role == "admin"
}

policy Account.read(actor, row) {
  isOwnerOrAdmin(actor, row)
}

endpoint GET getAccount(actor: AuthUser, id: Id)
  effects { db.read(Account) }
{
  let acc = db.Account.get(id)
  guard isOwnerOrAdmin(actor, acc) else deny(403)
  return { id: acc.id, balance: acc.balance }
}
`;

  it("allows whitespace and comment edits without VRD-E701", () => {
    const lock = lockFromSource(LOCK_BASE);
    const cosmetic = `// header comment\n\n${LOCK_BASE.replace(
      "balance: Int invariant { balance >= 0 }",
      "balance: Int   invariant  {  balance  >=  0  } // keep non-negative",
    )}\n`;
    const parsed = parse(cosmetic, "app.vrd");
    expect(parsed.diagnostics).toEqual([]);
    expect(verifySpecLock(parsed.program, lock)).toEqual([]);
  });

  it("detects flipping >= to >, removing @pii, weakening policy, and changing pred body", () => {
    const lock = lockFromSource(LOCK_BASE);

    const mutations = [
      ["balance >= 0", "balance > 0"],
      ["@pii email: String", "email: String"],
      ["isOwnerOrAdmin(actor, row)", "true"],
      ["actor.id == row.ownerId || actor.role == \"admin\"", "true"],
    ] as const;

    for (const [from, to] of mutations) {
      const tampered = LOCK_BASE.replace(from, to);
      expect(tampered).not.toBe(LOCK_BASE);
      const parsed = parse(tampered, "app.vrd");
      expect(parsed.diagnostics).toEqual([]);
      const diags = verifySpecLock(parsed.program, lock);
      expect(codesOf(diags), `${from} -> ${to}`).toContain("VRD-E701");
    }
  });
});

describe("redteam: trusted server clock", () => {
  it("rejects arguments passed to clock.now/nowSeconds and unknown clock methods", async () => {
    const withArgs = `
endpoint GET tamperClock(clientTime: Int) -> { now: Int, sec: Int } {
  let now = clock.now(clientTime)
  let sec = clock.nowSeconds(clientTime)
  return { now: now, sec: sec }
}
`;
    const argsRes = await compileAndCheck(withArgs, "app.vrd", {
      solver: "builtin",
    });
    expect(argsRes.diagnostics.filter((d) => d.code === "VRD-E104")).toHaveLength(2);

    const unknownMethod = `
endpoint GET bogusClock() -> { now: Int } {
  let now = clock.set(0)
  return { now: now }
}
`;
    const methodRes = await compileAndCheck(unknownMethod, "app.vrd", {
      solver: "builtin",
    });
    expect(codesOf(methodRes.diagnostics)).toContain("VRD-E103");
  });
});
