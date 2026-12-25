import { describe, expect, it } from "vitest";
import {
  checkProgram,
  compileAndCheck,
  diffSpecMigrations,
  diffSpecs,
  extractSpecLock,
  generateArtifacts,
  loadProgram,
  parse,
  verifySpecLock,
} from "../src/index.js";

function codesOf(diags: readonly { code: string }[]): string[] {
  return diags.map((d) => d.code);
}

describe("compiler security & soundness regression fixes", () => {
  it("C-01: rejects duplicate object literal keys with VRD-E101", async () => {
    const src = `
      model Item { id: Id  count: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint POST mk(actor: AuthUser) -> Item
        effects { db.write(Item) }
        requires { actor.isActive }
      {
        return db.Item.create({ id: "i1", count: 1, count: -5 })
      }
    `;
    const res = await compileAndCheck(src, "dup-key.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E101");
  });

  it("H-01: rejects non-granting approval property names and @pii in approval.verify", async () => {
    const negSrc = `
      model SecretDoc { id: Id }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST badApprove(actor: AuthUser, id: Id, req: { denied: Bool, approver_id: String, self_approved: Bool }) -> { ok: Bool }
        effects { db.read(SecretDoc), db.delete(SecretDoc) }
        requires { actor.isActive }
      {
        let doc = db.SecretDoc.get(id)
        guard req.denied else deny(403)
        guard req.approver_id == actor.id else deny(403)
        guard req.self_approved else deny(403)
        db.SecretDoc.delete(doc.id)
        return { ok: true }
      }
    `;
    const negRes = await compileAndCheck(negSrc, "neg-approval.vrd");
    expect(codesOf(negRes.diagnostics)).toContain("VRD-E605");

    const piiSrc = `
      model SecretDoc {
        id: Id
        @pii email: String
      }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST piiApprove(actor: AuthUser, id: Id) -> { ok: Bool }
        effects { db.read(SecretDoc), db.delete(SecretDoc) }
        requires { actor.isActive }
      {
        let doc = db.SecretDoc.get(id)
        guard approval.verify({ email: doc.email }) else deny(403)
        db.SecretDoc.delete(id)
        return { ok: true }
      }
    `;
    const piiRes = await compileAndCheck(piiSrc, "pii-approval.vrd");
    expect(codesOf(piiRes.diagnostics)).toContain("VRD-E302");
  });

  it("H-02: validates deny() arguments with VRD-E104", async () => {
    const src = `
      @rate_limit(max: 10, per: "1m")
      endpoint POST badDeny(actor: AuthUser, flag: Bool) -> { ok: Bool }
        requires { actor.isActive }
      {
        guard flag else deny("403", 123)
        return { ok: true }
      }
    `;
    const res = await compileAndCheck(src, "bad-deny.vrd");
    expect(codesOf(res.diagnostics).filter((c) => c === "VRD-E104").length).toBeGreaterThanOrEqual(2);
  });

  it("H-03: checks ensures on fallthrough endpoint paths without explicit return", async () => {
    const src = `
      @rate_limit(max: 10, per: "1m")
      endpoint POST fallthrough(actor: AuthUser, x: Int)
        requires { actor.isActive }
        ensures { x > 0 }
      {
        let y = x + 1
      }
    `;
    const res = await compileAndCheck(src, "fallthrough.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E402");
  });

  it("H-04: enforces Model.write on update even when Model.debit is declared", async () => {
    const src = `
      model Account {
        id: Id
        ownerId: Id
        balance: Int invariant { balance >= 0 }
      }
      policy Account.write(actor, row) {
        actor.isActive && actor.role == "admin"
      }
      policy Account.debit(actor, row) {
        actor.isActive && actor.id == row.ownerId
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST topUp(actor: AuthUser, id: Id, amount: Int) -> { ok: Bool }
        effects { db.read(Account), db.write(Account) }
        requires { actor.isActive && amount > 0 }
      {
        let acc = db.Account.get(id)
        guard actor.id == acc.ownerId else deny(403)
        db.Account.update(id, { balance: acc.balance + amount })
        return { ok: true }
      }
    `;
    const res = await compileAndCheck(src, "update-write.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E201");
  });

  it("H-05: fails closed with VRD-E403 on untranslatable obligation expressions", async () => {
    const src = `
      @rate_limit(max: 10, per: "1m")
      endpoint POST unk(actor: AuthUser, a: List<Int>, b: List<Int>) -> { ok: Bool }
        requires { actor.isActive }
        ensures { a == b }
      {
        return { ok: true }
      }
    `;
    const res = await compileAndCheck(src, "e403.vrd", { solver: "builtin" });
    expect(codesOf(res.diagnostics)).toContain("VRD-E403");
  });

  it("H-06: rejects non-object-literal patch in db.Model.update with VRD-E104", async () => {
    const src = `
      model Note { id: Id  body: String }
      @rate_limit(max: 10, per: "1m")
      endpoint POST upd(actor: AuthUser, id: Id, patch: { body: String }) -> Note
        effects { db.write(Note) }
        requires { actor.isActive }
      {
        return db.Note.update(id, patch)
      }
    `;
    const res = await compileAndCheck(src, "non-lit-patch.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E104");
  });

  it("H-07 & H-10: emits VRD-E605 for @require_approval endpoint with only db.write and no guard", async () => {
    const src = `
      model Ledger { id: Id  amount: Int }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST mutate(actor: AuthUser, id: Id, amount: Int) -> Ledger
        effects { db.write(Ledger) }
        requires { actor.isActive }
      {
        return db.Ledger.update(id, { amount: amount })
      }
    `;
    const res = await compileAndCheck(src, "req-approval-write.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E605");
  });

  it("H-08: sanitize() preserves deep @pii taint", async () => {
    const src = `
      model Customer {
        id: Id
        @pii email: String
        @untrusted bio: String
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST leak(actor: AuthUser, id: Id) -> { clean: String }
        effects { db.read(Customer) }
        requires { actor.isActive }
      {
        let c = db.Customer.get(id)
        let s = sanitize(c.email)
        return { clean: s }
      }
    `;
    const res = await compileAndCheck(src, "sanitize-pii.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E302");
  });

  it("H-09: diffSpecs flags shadowing policy over stricter write policy as widening", async () => {
    const oldSrc = `
      model Account { id: Id  ownerId: Id  balance: Int invariant { balance >= 0 } }
      policy Account.write(actor, row) { actor.isActive && actor.id == row.ownerId }
    `;
    const newSrc = `
      model Account { id: Id  ownerId: Id  balance: Int invariant { balance >= 0 } }
      policy Account.write(actor, row) { actor.isActive && actor.id == row.ownerId }
      policy Account.debit(actor, row) { true }
    `;
    const oldProg = parse(oldSrc, "old.vrd").program;
    const newProg = parse(newSrc, "new.vrd").program;
    const diff = await diffSpecs(oldProg, newProg, { solver: "builtin" });
    expect(diff.ok).toBe(false);
    expect(diff.hasWidening).toBe(true);
    expect(diff.items.some((i) => i.target === "Account.effective.increment_debit" && i.classification === "widening")).toBe(true);

    const delSrc = `
      model Doc { id: Id  ownerId: Id }
      policy Doc.write(actor, row) { actor.isActive && actor.id == row.ownerId }
      policy Doc.delete(actor, row) { true }
    `;
    const docOld = parse(`model Doc { id: Id  ownerId: Id }\npolicy Doc.write(actor, row) { actor.isActive && actor.id == row.ownerId }`, "old.vrd").program;
    const docNew = parse(delSrc, "new.vrd").program;
    const delDiff = await diffSpecs(docOld, docNew, { solver: "builtin" });
    expect(delDiff.ok).toBe(false);
    expect(delDiff.hasWidening).toBe(true);
    expect(delDiff.items.some((i) => i.target === "Doc.effective.delete" && i.classification === "widening")).toBe(true);
  });

  it("H-11: validates @rate_limit duration on GET and @agent_allowed maxAmount requirements", async () => {
    const src = `
      @rate_limit(max: 10, per: "1min")
      endpoint GET ping(actor: AuthUser) -> { ok: Bool }
        requires { actor.isActive }
      {
        return { ok: true }
      }
      @agent_allowed(maxAmount: 100)
      @rate_limit(max: 10, per: "1m")
      endpoint POST noAmount(actor: AuthUser) -> { ok: Bool }
        requires { actor.isActive }
      {
        return { ok: true }
      }
    `;
    const res = await compileAndCheck(src, "guardrails.vrd");
    expect(codesOf(res.diagnostics)).toContain("VRD-E104");
    expect(codesOf(res.diagnostics)).toContain("VRD-E606");
  });

  it("H-12 & codegen mediums: merges branch pendingTransitions, guards increment, hardens idempotency & verdict.json", async () => {
    const src = `
      model Ticket {
        id: Id
        ownerId: Id
        count: Int invariant { count >= 0 }
        status: State<Open | Pending | Closed>
      }
      state Ticket.status {
        Open -> Pending | Closed
        Pending -> Closed
      }
      @idempotent
      @agent_allowed(maxAmount: 50, maxTotal: 100, per: "1h")
      @rate_limit(max: 10, per: "1m")
      endpoint POST bump(actor: AuthUser, id: Id, amount: Int, flag: Bool) -> { ok: Bool }
        effects { db.read(Ticket), db.write(Ticket) }
        requires { actor.isActive && amount > 0 }
      {
        let t = db.Ticket.get(id)
        if flag {
          transition t.status -> Closed
        }
        db.Ticket.increment(id, { count: amount })
        return { ok: true }
      }
    `;
    const res = await compileAndCheck(src, "codegen-hardening.vrd");
    const artifacts = generateArtifacts(res.program, res.checked, res);
    expect(artifacts.serverTs).toContain("JSON.stringify([actor.id, __rawIdempotencyKey])");
    expect(artifacts.serverTs).toContain("cached.fingerprint === undefined");
    expect(artifacts.serverTs).toContain("!Number.isSafeInteger(amount) || amount < 0 || amount > 50");
    expect(artifacts.serverTs).toContain(".refund?.(actor.id, amount)");
    expect(artifacts.serverTs).toContain("where: { status: { in: [");
    expect(artifacts.mcpToolsTs).toContain("egressAllow");
    expect(artifacts.mcpToolsTs).toContain("validateToolArgs");
    const cert = JSON.parse(artifacts.verdictJson) as { status: string };
    expect(cert.status).toBe("verified");
  });

  it("mediums: parser safe-int, loader missing export, checker reserved/dup/__proto__/pred types", () => {
    const parsedInt = parse(`model M { id: Id } endpoint POST f() { let x = 9007199254740993 }`, "int.vrd");
    expect(codesOf(parsedInt.diagnostics)).toContain("VRD-E002");

    const loaded = loadProgram("entry.vrd", {
      resolve: (_from, spec) => spec,
      read: (file) =>
        file === "entry.vrd"
          ? `import { Missing } from "./dep.vrd"`
          : `model Real { id: Id }`,
    });
    expect(codesOf(loaded.diagnostics)).toContain("VRD-E021");

    const checkerSrc = `
      model Bad {
        id: Id
        __proto__: String
      }
      pred needsInt(x: Int) { x > 0 }
      endpoint GET health(actor: AuthUser) -> { ok: Bool } { return { ok: true } }
      endpoint POST dup(actor: AuthUser, actor: AuthUser, __proto__: String, s: String) -> { ok: Bool } {
        guard needsInt(s) else deny(400)
        return { ok: true }
      }
    `;
    const checked = checkProgram(parse(checkerSrc, "chk.vrd").program);
    expect(codesOf(checked.diagnostics)).toContain("VRD-E101");
    expect(codesOf(checked.diagnostics)).toContain("VRD-E104");
  });

  it("mediums: spec-lock rejects duplicates and migrate flags @ref changes as destructive", () => {
    const prog1 = parse(`model A { id: Id } model B { id: Id } model C { id: Id  @ref(A) refId: Id }`, "a.vrd").program;
    const prog2 = parse(`model A { id: Id } model B { id: Id } model C { id: Id  @ref(B) refId: Id }`, "b.vrd").program;
    const lock1 = extractSpecLock(prog1);
    const lock2 = extractSpecLock(prog2);
    const plan = diffSpecMigrations(lock1, lock2);
    expect(plan.ok).toBe(false);
    expect(plan.destructiveOperations.some((op) => op.sql === null && op.target === "refId")).toBe(true);

    const dupProg = parse(`model Dup { id: Id } model Dup { id: Id }`, "dup.vrd").program;
    const dupLock = extractSpecLock(parse(`model Dup { id: Id }`, "dup.vrd").program);
    expect(codesOf(verifySpecLock(dupProg, dupLock))).toContain("VRD-E701");
    const dupPlan = diffSpecMigrations(null, extractSpecLock(dupProg));
    expect(dupPlan.ok).toBe(false);
  });
});
