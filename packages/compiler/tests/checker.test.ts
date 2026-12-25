import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { checkProgram, parse, type Diagnostic } from "../src/index.js";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);

function checkSource(source: string, file = "test.vrd"): Diagnostic[] {
  const parsed = parse(source, file);
  expect(parsed.diagnostics).toEqual([]);
  return checkProgram(parsed.program).diagnostics;
}

function codesOf(diagnostics: Diagnostic[]): string[] {
  return diagnostics.map((d) => d.code);
}

function readExample(name: string): { file: string; source: string } {
  const file = path.join(REPO_ROOT, "examples", name, "app.vrd");
  return { file, source: readFileSync(file, "utf8") };
}

describe("checker examples", () => {
  it("checks examples/saas-invoices/app.vrd with zero diagnostics", () => {
    const { file, source } = readExample("saas-invoices");
    expect(checkSource(source, file)).toEqual([]);
  });

  it("checks examples/wallet-transfer/app.vrd with zero diagnostics", () => {
    const { file, source } = readExample("wallet-transfer");
    expect(checkSource(source, file)).toEqual([]);
  });

  it("checks examples/ai-support-agent/app.vrd with zero diagnostics", () => {
    const { file, source } = readExample("ai-support-agent");
    expect(checkSource(source, file)).toEqual([]);
  });
});

describe("checker diagnostics", () => {
  it("emits VRD-E101 for duplicate declarations and fields", () => {
    const diags = checkSource(`
      model User {
        id: Id
        id: String
      }
      model User {
        name: String
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E101");
    expect(diags.filter((d) => d.code === "VRD-E101").length).toBeGreaterThanOrEqual(2);
  });

  it("emits VRD-E104 for type mismatches and unknown db model", () => {
    const diags = checkSource(`
      model Item {
        id: Id
        name: String
      }
      endpoint GET bad(actor: AuthUser, id: Id)
        effects { db.read(Item) }
        requires { actor.role }
      {
        let x = db.Ghost.get(id)
        let n = actor.role + 1
        return { x: x, n: n }
      }
    `);
    const codes = codesOf(diags);
    expect(codes.filter((c) => c === "VRD-E104").length).toBeGreaterThanOrEqual(3);
  });

  it("emits VRD-E301 when @secret flows into return, log, or http", () => {
    const diags = checkSource(`
      model Account {
        id: Id
        @secret apiKey: String
      }
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST leak(id: Id) -> { key: String }
        effects { db.read(Account), log.write, http.post }
      {
        let acc = db.Account.get(id)
        log.info(acc.apiKey)
        http.post("https://api.example.com/hook", { k: acc.apiKey })
        return { key: acc.apiKey }
      }
    `);
    expect(diags.filter((d) => d.code === "VRD-E301")).toHaveLength(3);
  });

  it("emits VRD-E302 when unredacted @pii flows into return, log, or http", () => {
    const diags = checkSource(`
      model Customer {
        id: Id
        @pii email: String
      }
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST leakPii(id: Id) -> { email: String }
        effects { db.read(Customer), log.write, http.post }
      {
        let c = db.Customer.get(id)
        log.info(c.email)
        http.post("https://api.example.com/hook", { email: c.email })
        return { email: c.email }
      }
    `);
    expect(diags.filter((d) => d.code === "VRD-E302")).toHaveLength(3);
  });

  it("emits VRD-E502 when transitioning a non-state field", () => {
    const diags = checkSource(`
      model Order {
        id: Id
        label: String
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST badTransition(id: Id)
        effects { db.read(Order), db.write(Order) }
      {
        let o = db.Order.get(id)
        transition o.label -> Done
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E502");
  });

  it("emits VRD-E504 for illegal state transitions from narrowed state", () => {
    const diags = checkSource(`
      model Invoice {
        id: Id
        status: State<Draft | Issued | Paid | Cancelled>
      }
      state Invoice.status {
        Draft -> Issued | Cancelled
        Issued -> Paid | Cancelled
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST skipIssued(id: Id)
        effects { db.read(Invoice), db.write(Invoice) }
      {
        let inv = db.Invoice.get(id)
        guard inv.status == "Draft" else deny(409)
        transition inv.status -> Paid
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E504");
  });

  it("emits VRD-E510 for undeclared effects", () => {
    const diags = checkSource(`
      model Note {
        id: Id
        text: String
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST missingEffects(id: Id)
        effects { db.read(Note) }
      {
        let n = db.Note.get(id)
        log.info("hi")
        db.Note.update(id, { text: n.text })
      }
    `);
    expect(diags.filter((d) => d.code === "VRD-E510")).toHaveLength(2);
  });

  it("emits VRD-E601 when @untrusted flows into db mutation, http, or approval guard", () => {
    const diags = checkSource(`
      model Ticket {
        id: Id
        @untrusted body: String
        @untrusted approved: Bool
      }
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST promptInject(id: Id)
        effects { db.read(Ticket), db.write(Ticket), http.post }
      {
        let t = db.Ticket.get(id)
        guard t.approved == true else deny(403)
        db.Ticket.update(id, { note: t.body })
        http.post("https://api.example.com/run", { prompt: t.body })
      }
    `);
    expect(diags.filter((d) => d.code === "VRD-E601")).toHaveLength(3);
  });

  it("emits VRD-E602 when @rate_limit is missing or invalid", () => {
    const missing = checkSource(`
      model Item {
        id: Id
      }
      endpoint POST mutate(id: Id)
        effects { db.delete(Item) }
      {
        db.Item.delete(id)
      }
    `);
    expect(codesOf(missing)).toContain("VRD-E602");

    const invalid = checkSource(`
      @agent_allowed(scopes: ["read"])
      @rate_limit(max: 0, per: "")
      endpoint GET readItem() -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(invalid)).toContain("VRD-E602");
  });

  it("emits VRD-E603 when @human_only and @agent_allowed are both set", () => {
    const diags = checkSource(`
      @human_only
      @agent_allowed(scopes: ["x"])
      @rate_limit(max: 5, per: "1m")
      endpoint GET conflict() -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E603");
  });

  it("emits VRD-E604 for metadata SSRF and dynamic outbound URL", () => {
    const ssrf = checkSource(`
      @egress_allow(["https://169.254.169.254"])
      @rate_limit(max: 5, per: "1m")
      endpoint GET meta()
        effects { http.get }
      {
        http.get("https://169.254.169.254/latest/meta-data/")
      }
    `);
    expect(codesOf(ssrf)).toContain("VRD-E604");

    const dynamicUrl = checkSource(`
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 5, per: "1m")
      endpoint GET dyn(url: String)
        effects { http.get }
      {
        http.get(url)
      }
    `);
    expect(codesOf(dynamicUrl)).toContain("VRD-E604");
  });

  it("emits VRD-E605 when @require_approval endpoint calls http or delete without approval guard", () => {
    const diags = checkSource(`
      model Item {
        id: Id
      }
      @require_approval
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 5, per: "1m")
      endpoint DELETE unguarded(id: Id)
        effects { db.delete(Item), http.post }
      {
        db.Item.delete(id)
        http.post("https://api.example.com/notify", { id: id })
      }
    `);
    expect(diags.filter((d) => d.code === "VRD-E605")).toHaveLength(2);
  });

  it("emits VRD-E606 for unconstrained @agent_allowed on mutating endpoint", () => {
    const diags = checkSource(`
      model Item {
        id: Id
      }
      @agent_allowed
      @rate_limit(max: 5, per: "1m")
      endpoint DELETE risky(id: Id)
        effects { db.delete(Item) }
      {
        db.Item.delete(id)
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E606");
  });
});

describe("checker null-safe find (VRD-E106) and create validation", () => {
  const invoiceModel = `
    model Invoice {
      id: Id
      ownerId: Id
      amount: Int invariant { amount >= 0 }
      status: State<Draft | Paid>
    }
    state Invoice.status {
      Draft -> Paid
    }
  `;

  it("emits VRD-E106 when accessing a property on unnarrowed db.Invoice.find(id)", () => {
    const diags = checkSource(`
      ${invoiceModel}
      endpoint GET getMaybe(actor: AuthUser, id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        return { amount: maybe.amount }
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E106");
    const optErr = diags.find((d) => d.code === "VRD-E106");
    expect(optErr?.category).toBe("type");
    expect(optErr?.fixHint).toContain("guard maybe != null else deny(404)");
  });

  it("emits VRD-E106 when transitioning or returning an unnarrowed Option<Invoice>", () => {
    const transitionDiags = checkSource(`
      ${invoiceModel}
      @rate_limit(max: 10, per: "1m")
      endpoint POST payMaybe(id: Id)
        effects { db.read(Invoice), db.write(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        transition maybe.status -> Paid
      }
    `);
    expect(codesOf(transitionDiags)).toContain("VRD-E106");

    const returnDiags = checkSource(`
      ${invoiceModel}
      endpoint GET returnMaybe(id: Id) -> Invoice
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        return maybe
      }
    `);
    expect(codesOf(returnDiags)).toContain("VRD-E106");
  });

  it("passes when find result is narrowed with guard != null", () => {
    const diags = checkSource(`
      ${invoiceModel}
      endpoint GET getMaybe(actor: AuthUser, id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        guard maybe != null else deny(404)
        guard actor.id == maybe.ownerId || actor.role == "admin" else deny(403)
        return { amount: maybe.amount }
      }
    `);
    expect(diags).toEqual([]);
  });

  it("passes with compound guard maybe != null && actor.id == maybe.ownerId", () => {
    const diags = checkSource(`
      ${invoiceModel}
      endpoint GET getMaybe(actor: AuthUser, id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        guard maybe != null && actor.id == maybe.ownerId else deny(403)
        return { amount: maybe.amount }
      }
    `);
    expect(diags).toEqual([]);
  });

  it("passes with early-exit if maybe == null { deny(404) }", () => {
    const diags = checkSource(`
      ${invoiceModel}
      endpoint GET getMaybe(actor: AuthUser, id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        if maybe == null {
          deny(404)
        }
        return { amount: maybe.amount }
      }
    `);
    expect(diags).toEqual([]);
  });

  it("validates db.Model.create unknown fields (VRD-E103) and type mismatches (VRD-E104)", () => {
    const diags = checkSource(`
      ${invoiceModel}
      @rate_limit(max: 10, per: "1m")
      endpoint POST createBad(id: Id, ownerId: Id)
        effects { db.write(Invoice) }
      {
        db.Invoice.create({ id: id, ownerId: ownerId, amount: "oops", ghost: 1 })
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E103");
    expect(codesOf(diags)).toContain("VRD-E104");
  });

  it("hints that ensures has no implicit 'result' variable (VRD-E103)", () => {
    const diags = checkSource(`
      ${invoiceModel}
      @rate_limit(max: 10, per: "1m")
      endpoint GET getInv(id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
        ensures { result.amount >= 0 }
      {
        let inv = db.Invoice.get(id)
        return { amount: inv.amount }
      }
    `);
    const undef = diags.find((d) => d.code === "VRD-E103" && d.message.includes("'result'"));
    expect(undef).toBeDefined();
    expect(undef?.fixHint).toContain("no implicit 'result' variable");
  });
});

describe("reusable predicates (pred) and bounded pagination", () => {
  it("allows pred declarations with inferred actor/model params in policies and guards", () => {
    const diags = checkSource(`
      model Membership {
        id: Id
        userId: Id
        orgId: Id
      }
      model Project {
        id: Id
        orgId: Id
      }
      pred isOrgMember(actor, membership, orgId) {
        actor.isActive && membership.userId == actor.id && membership.orgId == orgId
      }
      pred canReadProject(actor, project, membership) {
        isOrgMember(actor, membership, project.orgId) || actor.role == "admin"
      }
      policy Project.read(actor, row, membership) {
        canReadProject(actor, row, membership)
      }
      endpoint GET getProject(actor: AuthUser, projectId: Id, membershipId: Id) -> Project
        effects { db.read(Project), db.read(Membership) }
      {
        let membership = db.Membership.get(membershipId)
        let project = db.Project.get(projectId)
        guard canReadProject(actor, project, membership) else deny(403)
        return project
      }
    `);
    expect(diags).toEqual([]);
  });

  it("rejects duplicate pred (VRD-E101), non-Bool body (VRD-E104), and arity mismatch (VRD-E104)", () => {
    const diags = checkSource(`
      pred isAdmin(actor) { actor.role == "admin" }
      pred isAdmin(actor) { actor.isActive }
      pred badBody(x: Int) { x + 1 }
      endpoint GET check(actor: AuthUser) -> { ok: Bool }
      {
        guard isAdmin(actor, actor) else deny(403)
        return { ok: true }
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E101");
    expect(codesOf(diags)).toContain("VRD-E104");
    expect(diags.filter((d) => d.code === "VRD-E104").length).toBe(2);
  });

  it("detects direct and indirect recursive pred cycles (VRD-E107)", () => {
    const direct = checkSource(`
      pred selfLoop(x: Bool) { selfLoop(x) }
    `);
    expect(codesOf(direct)).toContain("VRD-E107");

    const indirect = checkSource(`
      pred pA(x: Bool) { pB(x) }
      pred pB(x: Bool) { pC(x) }
      pred pC(x: Bool) { pA(x) }
    `);
    expect(codesOf(indirect)).toContain("VRD-E107");
  });

  it("validates list pagination options (unknown key VRD-E103, non-Int VRD-E104, empty filter allowed)", () => {
    const ok = checkSource(`
      model Item {
        id: Id
      }
      endpoint GET listItems(actor: AuthUser, limit: Int, offset: Int) -> List<Item>
        effects { db.read(Item) }
      {
        return db.Item.list({}, { limit: limit, offset: offset })
      }
    `);
    expect(ok).toEqual([]);

    const bad = checkSource(`
      model Item {
        id: Id
      }
      endpoint GET listItems(actor: AuthUser, badLimit: String) -> List<Item>
        effects { db.read(Item) }
      {
        return db.Item.list({}, { limit: badLimit, sort: 1 })
      }
    `);
    expect(codesOf(bad)).toContain("VRD-E103");
    expect(codesOf(bad)).toContain("VRD-E104");
  });

  it("validates unknown fields and type mismatches in db.<Model>.update", () => {
    const diags = checkSource(`
      model Ticket {
        id: Id
        title: String
        cost: Int
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST updateTicket(actor: AuthUser, id: Id)
        effects { db.write(Ticket) }
      {
        db.Ticket.update(id, { nonexistent: "x", cost: "not-an-int" })
      }
    `);
    expect(codesOf(diags)).toContain("VRD-E103");
    expect(codesOf(diags)).toContain("VRD-E104");
  });

  it("isolates transaction block scope (VRD-E103) and warns on pre-tx read-then-write (VRD-W401)", () => {
    const leaked = checkSource(`
      model Account {
        id: Id
        balance: Int
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST scopeLeak(actor: AuthUser, id: Id) -> { val: Int }
        effects { db.read(Account) }
      {
        transaction {
          let innerVal = 42
        }
        return { val: innerVal }
      }
    `);
    expect(codesOf(leaked)).toContain("VRD-E103");

    const toctou = checkSource(`
      model Account {
        id: Id
        balance: Int
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST toctou(actor: AuthUser, id: Id)
        effects { db.read(Account), db.write(Account) }
      {
        let acc = db.Account.get(id)
        transaction {
          db.Account.update(id, { balance: acc.balance + 1 })
        }
      }
    `);
    const warning = toctou.find((d) => d.code === "VRD-W401");
    expect(warning).toBeDefined();
    expect(warning?.severity).toBe("warning");
    expect(toctou.filter((d) => d.severity === "error")).toEqual([]);

    const atomic = checkSource(`
      model Account {
        id: Id
        balance: Int
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST atomic(actor: AuthUser, id: Id)
        effects { db.read(Account), db.write(Account) }
      {
        transaction {
          let acc = db.Account.get(id)
          db.Account.update(id, { balance: acc.balance + 1 })
        }
      }
    `);
    expect(atomic).toEqual([]);
  });

  it("typechecks db.<Model>.increment effects, fields, deltas, taint, and return shape", () => {
    const ok = checkSource(`
      model Org {
        id: Id
        scanCredits: Int invariant { scanCredits >= 0 }
        name: String
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST credit(actor: AuthUser, orgId: Id, amount: Int) -> { updated: Bool }
        effects { db.write(Org) }
        requires { actor.isActive && amount > 0 }
      {
        return db.Org.increment(orgId, { scanCredits: amount })
      }
    `);
    expect(ok).toEqual([]);

    const missingEffect = checkSource(`
      model Org { id: Id scanCredits: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint POST credit(actor: AuthUser, orgId: Id, amount: Int)
        effects { db.read(Org) }
      {
        db.Org.increment(orgId, { scanCredits: amount })
      }
    `);
    expect(codesOf(missingEffect)).toContain("VRD-E510");

    const badFieldsAndDeltas = checkSource(`
      model Org {
        id: Id
        scanCredits: Int
        name: String
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST bad(actor: AuthUser, orgId: Id, badAmt: String)
        effects { db.write(Org) }
      {
        db.Org.increment(orgId, {})
        db.Org.increment(orgId, { ghost: 1, name: 1, scanCredits: badAmt })
      }
    `);
    expect(codesOf(badFieldsAndDeltas)).toContain("VRD-E103");
    expect(codesOf(badFieldsAndDeltas)).toContain("VRD-E104");

    const untrusted = checkSource(`
      model Org { id: Id scanCredits: Int }
      model Payload { id: Id @untrusted delta: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint POST tainted(actor: AuthUser, orgId: Id, pId: Id)
        effects { db.read(Payload), db.write(Org) }
      {
        let p = db.Payload.get(pId)
        db.Org.increment(orgId, { scanCredits: p.delta })
      }
    `);
    expect(codesOf(untrusted)).toContain("VRD-E601");

    const leakAttempt = checkSource(`
      model Org { id: Id scanCredits: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint POST tryRead(actor: AuthUser, orgId: Id, amount: Int) -> { bal: Int }
        effects { db.write(Org) }
      {
        let res = db.Org.increment(orgId, { scanCredits: amount })
        return { bal: res.scanCredits }
      }
    `);
    expect(codesOf(leakAttempt)).toContain("VRD-E103");
  });

  it("marks http responses @untrusted and clears taint with sanitize", () => {
    const directCreate = checkSource(`
      model Item { id: Id data: String }
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST sync(actor: AuthUser)
        effects { http.get, db.write(Item) }
      {
        let res = http.get("https://api.example.com/data")
        db.Item.create({ data: res })
      }
    `);
    expect(codesOf(directCreate)).toContain("VRD-E601");

    const bodyUpdate = checkSource(`
      model Item { id: Id data: String }
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST sync(actor: AuthUser, itemId: Id)
        effects { http.get, db.write(Item) }
      {
        let res = http.get("https://api.example.com/data")
        db.Item.update(itemId, { data: res.body })
      }
    `);
    expect(codesOf(bodyUpdate)).toContain("VRD-E601");

    const wrappedPost = checkSource(`
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST relay(actor: AuthUser)
        effects { http.get, http.post }
      {
        let res = http.get("https://api.example.com/data")
        http.post("https://api.example.com/sink", { data: res.body })
      }
    `);
    expect(codesOf(wrappedPost)).toContain("VRD-E601");

    const sanitized = checkSource(`
      model Item { id: Id data: String }
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST syncClean(actor: AuthUser)
        effects { http.get, db.write(Item) }
      {
        let res = http.get("https://api.example.com/data")
        let clean = sanitize(res.body)
        db.Item.create({ data: clean })
        http.post("https://api.example.com/sink", { data: clean })
      }
    `);
    expect(codesOf(sanitized).filter((c) => c === "VRD-E601")).toEqual([]);
  });

  it("typechecks and checks effects/narrowing/TOCTOU for db.<Model>.findFirst", () => {
    const missingRead = checkSource(`
      model Doc { id: Id slug: String }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bySlug(actor: AuthUser, slug: String)
        effects { db.write(Doc) }
      {
        let doc = db.Doc.findFirst({ slug: slug })
        guard doc != null else deny(404)
      }
    `);
    expect(codesOf(missingRead)).toContain("VRD-E510");

    const badArity = checkSource(`
      model Doc { id: Id slug: String }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bySlug(actor: AuthUser)
        effects { db.read(Doc) }
      {
        let doc = db.Doc.findFirst()
        guard doc != null else deny(404)
      }
    `);
    expect(codesOf(badArity)).toContain("VRD-E104");

    const nonObject = checkSource(`
      model Doc { id: Id slug: String }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bySlug(actor: AuthUser, slug: String)
        effects { db.read(Doc) }
      {
        let doc = db.Doc.findFirst(slug)
        guard doc != null else deny(404)
      }
    `);
    expect(codesOf(nonObject)).toContain("VRD-E104");

    const unknownField = checkSource(`
      model Doc { id: Id slug: String }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bySlug(actor: AuthUser, slug: String)
        effects { db.read(Doc) }
      {
        let doc = db.Doc.findFirst({ nope: slug })
        guard doc != null else deny(404)
      }
    `);
    expect(codesOf(unknownField)).toContain("VRD-E103");

    const typeMismatch = checkSource(`
      model Doc { id: Id count: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint GET byCount(actor: AuthUser, bad: String)
        effects { db.read(Doc) }
      {
        let doc = db.Doc.findFirst({ count: bad })
        guard doc != null else deny(404)
      }
    `);
    expect(codesOf(typeMismatch)).toContain("VRD-E104");

    const unnarrowed = checkSource(`
      model Doc { id: Id slug: String }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bySlug(actor: AuthUser, slug: String) -> String
        effects { db.read(Doc) }
      {
        let doc = db.Doc.findFirst({ slug: slug })
        return doc.slug
      }
    `);
    expect(codesOf(unnarrowed)).toContain("VRD-E106");

    const toctou = checkSource(`
      model Doc { id: Id slug: String title: String }
      @rate_limit(max: 10, per: "1m")
      endpoint POST rename(actor: AuthUser, slug: String, title: String)
        effects { db.read(Doc), db.write(Doc) }
      {
        let doc = db.Doc.findFirst({ slug: slug })
        guard doc != null else deny(404)
        transaction {
          db.Doc.update(doc.id, { title: title })
        }
      }
    `);
    expect(codesOf(toctou)).toContain("VRD-W401");
  });

  it("validates list orderBy option", () => {
    const valid = checkSource(`
      model Ticket { id: Id orgId: Id priority: Int createdAt: String }
      @rate_limit(max: 10, per: "1m")
      endpoint GET listTickets(actor: AuthUser, orgId: Id, limit: Int, offset: Int)
        effects { db.read(Ticket) }
      {
        guard limit >= 1 && limit <= 100 && offset >= 0 else deny(400)
        return db.Ticket.list({ orgId: orgId }, { limit: limit, offset: offset, orderBy: { priority: "desc", id: "asc" } })
      }
    `);
    expect(valid).toEqual([]);

    const nonObject = checkSource(`
      model Ticket { id: Id priority: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bad(actor: AuthUser)
        effects { db.read(Ticket) }
      {
        return db.Ticket.list({}, { limit: 10, offset: 0, orderBy: "priority" })
      }
    `);
    expect(codesOf(nonObject)).toContain("VRD-E104");

    const emptyOrderBy = checkSource(`
      model Ticket { id: Id priority: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bad(actor: AuthUser)
        effects { db.read(Ticket) }
      {
        return db.Ticket.list({}, { limit: 10, offset: 0, orderBy: {} })
      }
    `);
    expect(codesOf(emptyOrderBy)).toContain("VRD-E104");

    const unknownField = checkSource(`
      model Ticket { id: Id priority: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bad(actor: AuthUser)
        effects { db.read(Ticket) }
      {
        return db.Ticket.list({}, { limit: 10, offset: 0, orderBy: { ghost: "asc" } })
      }
    `);
    expect(codesOf(unknownField)).toContain("VRD-E103");

    const invalidDir = checkSource(`
      model Ticket { id: Id priority: Int }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bad(actor: AuthUser, dir: String)
        effects { db.read(Ticket) }
      {
        return db.Ticket.list({}, { limit: 10, offset: 0, orderBy: { priority: "up", id: dir } })
      }
    `);
    expect(invalidDir.filter((d) => d.code === "VRD-E104")).toHaveLength(2);
  });

  it("validates @unique and @index annotations on fields and models", () => {
    const valid = checkSource(`
      @unique(["orgId", "slug"])
      @index(["orgId", "status"])
      model Ticket {
        id: Id
        @unique externalId: String
        @index orgId: Id
        slug: String
        status: State<Open | Closed>
      }
    `);
    expect(valid).toEqual([]);

    const fieldWithArgs = checkSource(`
      model Ticket {
        id: Id
        @unique("externalId") externalId: String
        @index(["orgId"]) orgId: Id
      }
    `);
    expect(fieldWithArgs.filter((d) => d.code === "VRD-E105")).toHaveLength(2);

    const badModelArgs = checkSource(`
      @unique([])
      @index("orgId")
      @unique([123])
      model Ticket {
        id: Id
        orgId: Id
      }
    `);
    expect(badModelArgs.filter((d) => d.code === "VRD-E105")).toHaveLength(3);

    const unknownField = checkSource(`
      @unique(["orgId", "missing"])
      @index(["nope"])
      model Ticket {
        id: Id
        orgId: Id
      }
    `);
    expect(unknownField.filter((d) => d.code === "VRD-E103")).toHaveLength(2);

    const duplicateField = checkSource(`
      @unique(["orgId", "orgId"])
      @index(["slug", "slug"])
      model Ticket {
        id: Id
        orgId: Id
        slug: String
      }
    `);
    expect(duplicateField.filter((d) => d.code === "VRD-E105")).toHaveLength(2);
  });

  it("validates @agent_allowed rolling budget arguments (VRD-E606)", () => {
    const valid = checkSource(`
      model Wallet { id: Id balance: Int }
      @agent_allowed(maxAmount: 500, maxTotal: 2000, per: "24h")
      @rate_limit(max: 20, per: "1m")
      endpoint POST spend(actor: AuthUser, walletId: Id, amount: Int) -> { ok: Bool }
        effects { db.write(Wallet) }
        requires { actor.isActive && amount > 0 }
      {
        return { ok: true }
      }
    `);
    expect(valid).toEqual([]);

    const missingPer = checkSource(`
      @agent_allowed(maxTotal: 2000)
      @rate_limit(max: 10, per: "1m")
      endpoint POST spend(actor: AuthUser, amount: Int) -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(missingPer)).toContain("VRD-E606");

    const zeroMaxTotal = checkSource(`
      @agent_allowed(maxTotal: 0, per: "1h")
      @rate_limit(max: 10, per: "1m")
      endpoint POST spend(actor: AuthUser, amount: Int) -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(zeroMaxTotal)).toContain("VRD-E606");

    const invalidPer = checkSource(`
      @agent_allowed(maxTotal: 1000, per: "forever")
      @rate_limit(max: 10, per: "1m")
      endpoint POST spend(actor: AuthUser, amount: Int) -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(invalidPer)).toContain("VRD-E606");

    const missingAmount = checkSource(`
      @agent_allowed(maxTotal: 1000, per: "1h")
      @rate_limit(max: 10, per: "1m")
      endpoint POST spend(actor: AuthUser, value: Int) -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(missingAmount)).toContain("VRD-E606");

    const maxAmountExceedsTotal = checkSource(`
      @agent_allowed(maxAmount: 1500, maxTotal: 1000, per: "1h")
      @rate_limit(max: 10, per: "1m")
      endpoint POST spend(actor: AuthUser, amount: Int) -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(maxAmountExceedsTotal)).toContain("VRD-E606");

    const unknownArg = checkSource(`
      @agent_allowed(maxAmount: 500, bogus: 123)
      @rate_limit(max: 10, per: "1m")
      endpoint POST spend(actor: AuthUser, amount: Int) -> { ok: Bool } {
        return { ok: true }
      }
    `);
    expect(codesOf(unknownArg)).toContain("VRD-E606");
  });

  it("suggests string literal syntax in VRD-E103 when a State variant is used unquoted", () => {
    const diags = checkSource(`
      model Booking {
        id: Id
        status: State<Pending | Confirmed>
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST check(actor: AuthUser, id: Id) -> { ok: Bool }
        effects { db.read(Booking) }
      {
        let b = db.Booking.get(id)
        guard b.status == Pending else deny(409)
        return { ok: true }
      }
    `);
    const err = diags.find((d) => d.code === "VRD-E103");
    expect(err).toBeDefined();
    expect(err?.fixHint).toContain('"Pending"');
    expect(err?.fixHint).toContain("Booking.status");
  });

  it("hints in VRD-E103 when an ensures clause references a return object field directly", () => {
    const diags = checkSource(`
      @rate_limit(max: 10, per: "1m")
      endpoint POST ping(actor: AuthUser) -> { ok: Bool }
        ensures { ok == true }
      {
        return { ok: true }
      }
    `);
    const err = diags.find((d) => d.code === "VRD-E103");
    expect(err).toBeDefined();
    expect(err?.fixHint).toContain("return field 'ok' is not in scope");
  });

  it("checks trusted server clock.now() and clock.nowSeconds() as untainted Int with no effects", () => {
    const ok = checkSource(`
      @egress_allow(["https://api.example.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint GET getTime(actor: AuthUser) -> { ms: Int, sec: Int, diff: Int }
        effects { log.write, http.post }
      {
        let ms = clock.now()
        let sec = clock.nowSeconds()
        log.info("ts", ms, sec)
        http.post("https://api.example.com/ts", { ms: ms, sec: sec })
        return { ms: ms, sec: sec, diff: ms - sec }
      }
    `);
    expect(ok).toEqual([]);

    const noEffects = checkSource(`
      endpoint GET publicTime() -> { ms: Int, sec: Int } {
        return { ms: clock.now(), sec: clock.nowSeconds() }
      }
    `);
    expect(noEffects).toEqual([]);

    const badArgs = checkSource(`
      endpoint GET badClockArgs() -> { ms: Int, sec: Int } {
        return { ms: clock.now(1), sec: clock.nowSeconds("x") }
      }
    `);
    const argErrs = badArgs.filter((d) => d.code === "VRD-E104");
    expect(argErrs).toHaveLength(2);
    expect(argErrs[0]?.message).toContain("clock.now() expects 0 arguments");
    expect(argErrs[1]?.message).toContain("clock.nowSeconds() expects 0 arguments");

    const unknownMethod = checkSource(`
      endpoint GET badClockMethod() -> { t: Int } {
        let t = clock.millis()
        return { t: t }
      }
    `);
    const methodErr = unknownMethod.find((d) => d.code === "VRD-E103");
    expect(methodErr).toBeDefined();
    expect(methodErr?.message).toContain("Unknown clock method 'millis'");

    const shadowed = checkSource(`
      endpoint GET shadowClock(clock: { now: Int }) -> { n: Int } {
        return { n: clock.now }
      }
    `);
    expect(shadowed).toEqual([]);

    const shadowedCall = checkSource(`
      endpoint GET shadowClockCall(clock: { now: Int }) -> { n: Int } {
        return { n: clock.now(1, 2) }
      }
    `);
    expect(shadowedCall).toEqual([]);
  });

  it("checks approval.verify() arity, argument shape, method names, taints, and VRD-W605", () => {
    const valid = checkSource(`
      model Ticket {
        id: Id
        refundCents: Int
      }
      @require_approval
      @egress_allow(["https://api.stripe.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST refund(actor: AuthUser, id: Id) -> { ok: Bool }
        effects { db.read(Ticket), http.post }
      {
        let t = db.Ticket.get(id)
        guard approval.verify({ ticketId: t.id, amount: t.refundCents }) else deny(403)
        http.post("https://api.stripe.com/v1/refunds", { ticketId: t.id, amount: t.refundCents })
        return { ok: true }
      }
    `);
    expect(valid).toEqual([]);

    const badArg = checkSource(`
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST bad1(id: Id)
      {
        guard approval.verify(id) else deny(403)
      }
    `);
    expect(codesOf(badArg)).toContain("VRD-E104");

    const badArity = checkSource(`
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST bad2(id: Id)
      {
        guard approval.verify({ id: id }, { extra: 1 }) else deny(403)
      }
    `);
    expect(codesOf(badArity)).toContain("VRD-E104");

    const badMethod = checkSource(`
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST bad3(id: Id)
      {
        guard approval.check({ id: id }) else deny(403)
      }
    `);
    expect(codesOf(badMethod)).toContain("VRD-E103");

    const tainted = checkSource(`
      model Ticket {
        id: Id
        @untrusted body: String
        @secret apiKey: String
      }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST tainted(id: Id)
        effects { db.read(Ticket) }
      {
        let t = db.Ticket.get(id)
        guard approval.verify({ body: t.body, key: t.apiKey }) else deny(403)
      }
    `);
    expect(codesOf(tainted)).toContain("VRD-E601");
    expect(codesOf(tainted)).toContain("VRD-E301");

    const unsignedWarn = checkSource(`
      model Item { id: Id }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint DELETE legacy(id: Id, humanApproved: Bool)
        effects { db.delete(Item) }
      {
        guard humanApproved == true else deny(403)
        db.Item.delete(id)
      }
    `);
    expect(unsignedWarn.filter((d) => d.severity === "error")).toEqual([]);
    expect(unsignedWarn.some((d) => d.code === "VRD-W605" && d.severity === "warning")).toBe(true);
  });

  it("rejects clock.now() and approval.verify() outside endpoint bodies with VRD-E104", () => {
    const inPred = checkSource(`
      pred fresh(ts: Int) {
        clock.now() > ts
      }
      pred approved(id: Id) {
        approval.verify({ id: id })
      }
    `);
    expect(inPred.filter((d) => d.code === "VRD-E104" && d.message.includes("clock.now()"))).toHaveLength(1);
    expect(inPred.filter((d) => d.code === "VRD-E104" && d.message.includes("approval.verify()"))).toHaveLength(1);

    const inPolicy = checkSource(`
      model Item {
        id: Id
        expiresAt: Int
      }
      policy Item.read(actor, row) {
        clock.nowSeconds() < row.expiresAt && approval.verify({ id: row.id })
      }
    `);
    expect(inPolicy.filter((d) => d.code === "VRD-E104" && d.message.includes("clock.nowSeconds()"))).toHaveLength(1);
    expect(inPolicy.filter((d) => d.code === "VRD-E104" && d.message.includes("approval.verify()"))).toHaveLength(1);

    const inInvariant = checkSource(`
      model Item {
        id: Id
        expiresAt: Int invariant { expiresAt > clock.now() && approval.verify({ id: id }) }
      }
    `);
    expect(inInvariant.filter((d) => d.code === "VRD-E104" && d.message.includes("clock.now()"))).toHaveLength(1);
    expect(inInvariant.filter((d) => d.code === "VRD-E104" && d.message.includes("approval.verify()"))).toHaveLength(1);

    const inReqEnsSource = `
      model Item {
        id: Id
      }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint GET badClauses(actor: AuthUser, id: Id) -> { id: Id }
        effects { db.read(Item) }
        requires { clock.now() > 0 && approval.verify({ id: id }) }
        ensures { true && clock.nowSeconds() > 0 && approval.verify({ id: id }) }
      {
        let item = db.Item.get(id)
        return { id: item.id }
      }
    `;
    const parsed = parse(inReqEnsSource, "req_ens.vrd");
    expect(parsed.diagnostics).toEqual([]);
    const res = checkProgram(parsed.program);
    const e104 = res.diagnostics.filter((d) => d.code === "VRD-E104");
    expect(e104.filter((d) => d.message.includes("clock.now()"))).toHaveLength(1);
    expect(e104.filter((d) => d.message.includes("clock.nowSeconds()"))).toHaveLength(1);
    expect(e104.filter((d) => d.message.includes("approval.verify()"))).toHaveLength(2);
    expect(res.checked.endpoints.get("badClauses")?.usesCryptoApproval).toBe(false);
  });

  it("supports let-bound approval.verify(), if/else approval witnessing, and rejects vacuous approval.verify({})", () => {
    const letBound = checkSource(`
      model Item { id: Id }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint DELETE delLet(id: Id) -> { ok: Bool }
        effects { db.delete(Item) }
      {
        let ok = approval.verify({ id: id })
        guard ok else deny(403)
        db.Item.delete(id)
        return { ok: true }
      }
    `);
    expect(letBound).toEqual([]);

    const ifPositive = checkSource(`
      @require_approval
      @egress_allow(["https://api.stripe.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST ifApproval(id: Id) -> { ok: Bool }
        effects { http.post }
      {
        if approval.verify({ id: id }) {
          http.post("https://api.stripe.com/v1/refunds", { id: id })
        }
        return { ok: true }
      }
    `);
    expect(ifPositive).toEqual([]);

    const ifNegEarlyDeny = checkSource(`
      @require_approval
      @egress_allow(["https://api.stripe.com"])
      @rate_limit(max: 10, per: "1m")
      endpoint POST ifNegApproval(id: Id) -> { ok: Bool }
        effects { http.post }
      {
        if !approval.verify({ id: id }) {
          deny(403)
        }
        http.post("https://api.stripe.com/v1/refunds", { id: id })
        return { ok: true }
      }
    `);
    expect(ifNegEarlyDeny).toEqual([]);

    const emptyLiteralSrc = `
      model Item { id: Id }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint DELETE emptyVerify(id: Id)
        effects { db.delete(Item) }
      {
        guard approval.verify({}) else deny(403)
        db.Item.delete(id)
      }
    `;
    const parsedEmpty = parse(emptyLiteralSrc, "empty.vrd");
    expect(parsedEmpty.diagnostics).toEqual([]);
    const emptyRes = checkProgram(parsedEmpty.program);
    expect(codesOf(emptyRes.diagnostics)).toContain("VRD-E104");
    expect(emptyRes.checked.endpoints.get("emptyVerify")?.usesCryptoApproval).toBe(false);

    const emptyVarDiags = checkSource(`
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint POST emptyVarVerify(id: Id)
      {
        let payload = {}
        guard approval.verify(payload) else deny(403)
      }
    `);
    expect(codesOf(emptyVarDiags)).toContain("VRD-E104");
  });

  it("rejects negated/non-granting approval identifier names (e.g. approvalDenied) with VRD-E605 instead of VRD-W605", () => {
    const diags = checkSource(`
      model Item { id: Id }
      @require_approval
      @rate_limit(max: 10, per: "1m")
      endpoint DELETE deleteItem(id: Id, approvalDenied: Bool)
        effects { db.delete(Item) }
      {
        guard approvalDenied else deny(403)
        db.Item.delete(id)
      }
    `);
    const codes = codesOf(diags);
    expect(codes).toContain("VRD-E605");
    expect(codes).not.toContain("VRD-W605");
  });
});
