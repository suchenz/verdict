import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import {
  checkProgram,
  compileAndCheck,
  parse,
  shutdownZ3,
  verifyProgram,
} from "../src/index.js";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);

function readExample(name: string): { file: string; source: string } {
  const file = path.join(REPO_ROOT, "examples", name, "app.vrd");
  return { file, source: readFileSync(file, "utf8") };
}

afterAll(async () => {
  await shutdownZ3();
});

describe("Z3 verifier examples", () => {
  it("verifies examples/saas-invoices/app.vrd with zero diagnostics and proved access_control claims", async () => {
    const { file, source } = readExample("saas-invoices");
    const result = await compileAndCheck(source, file);
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) => c.kind === "access_control" && c.endpoint === "getInvoice",
      ),
    ).toBe(true);
    expect(
      result.provedClaims.some(
        (c) => c.kind === "access_control" && c.endpoint === "deleteInvoice",
      ),
    ).toBe(true);
  });

  it("verifies examples/wallet-transfer/app.vrd with zero diagnostics and proved invariant + ensures claims", async () => {
    const { file, source } = readExample("wallet-transfer");
    const result = await compileAndCheck(source, file);
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "invariant" &&
          c.endpoint === "transfer" &&
          c.description.includes("Account.balance"),
      ),
    ).toBe(true);
    expect(
      result.provedClaims.some(
        (c) => c.kind === "ensures" && c.endpoint === "transfer",
      ),
    ).toBe(true);
  });

  it("verifies examples/ai-support-agent/app.vrd with zero diagnostics and proved Ticket.reply claim", async () => {
    const { file, source } = readExample("ai-support-agent");
    const result = await compileAndCheck(source, file);
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "access_control" &&
          c.endpoint === "handleTicket" &&
          c.description.includes("Ticket.reply"),
      ),
    ).toBe(true);
  });
});

describe("Z3 verifier counterexamples", () => {
  it("emits VRD-E201 with counterexample when ownership guard is removed from getInvoice", async () => {
    const { file, source } = readExample("saas-invoices");
    const mutated = source.replace(
      '  guard actor.id == inv.ownerId || actor.role == "admin" else deny(403)\n',
      "",
    );
    expect(mutated).not.toBe(source);

    const parsed = parse(mutated, file);
    expect(parsed.diagnostics).toEqual([]);
    const checked = checkProgram(parsed.program);
    expect(checked.diagnostics).toEqual([]);

    const verified = await verifyProgram(parsed.program, checked.checked);
    const idor = verified.diagnostics.find((d) => d.code === "VRD-E201");
    expect(idor).toBeDefined();
    expect(idor?.category).toBe("access_control");
    expect(idor?.counterexample).toBeDefined();

    const ce = idor?.counterexample ?? {};
    expect(Object.keys(ce).length).toBeGreaterThan(0);
    expect(ce["actor.id"]).not.toBe(ce["inv.ownerId"]);
    expect(ce["actor.role"]).not.toBe("admin");
  });

  it("emits VRD-E401 and VRD-E402 with counterexample when balance guard is removed from transfer", async () => {
    const { file, source } = readExample("wallet-transfer");
    const mutated = source.replace(
      "  guard from.balance >= amount else deny(409)\n",
      "",
    );
    expect(mutated).not.toBe(source);

    const result = await compileAndCheck(mutated, file);
    const invDiag = result.diagnostics.find((d) => d.code === "VRD-E401");
    const ensuresDiag = result.diagnostics.find((d) => d.code === "VRD-E402");

    expect(invDiag).toBeDefined();
    expect(invDiag?.category).toBe("invariant");
    expect(invDiag?.counterexample).toBeDefined();
    expect(typeof invDiag?.counterexample?.["fromAfter"]).toBe("number");
    expect((invDiag?.counterexample?.["fromAfter"] as number) < 0).toBe(true);

    expect(ensuresDiag).toBeDefined();
    expect(ensuresDiag?.category).toBe("invariant");
    expect(ensuresDiag?.counterexample).toBeDefined();
    expect(typeof ensuresDiag?.counterexample?.["fromAfter"]).toBe("number");
    expect((ensuresDiag?.counterexample?.["fromAfter"] as number) < 0).toBe(
      true,
    );
  });

  it("emits VRD-E402 with counterexample when transfer violates conservation", async () => {
    const { file, source } = readExample("wallet-transfer");
    const mutated = source.replace(
      "let toAfter = toBefore + amount",
      "let toAfter = toBefore + amount + 1",
    );
    expect(mutated).not.toBe(source);

    const result = await compileAndCheck(mutated, file);
    const invDiag = result.diagnostics.find((d) => d.code === "VRD-E401");
    const ensuresDiag = result.diagnostics.find((d) => d.code === "VRD-E402");

    expect(invDiag).toBeUndefined();
    expect(ensuresDiag).toBeDefined();
    expect(ensuresDiag?.category).toBe("invariant");
    expect(ensuresDiag?.counterexample).toBeDefined();

    const ce = ensuresDiag?.counterexample ?? {};
    expect(typeof ce["fromBefore"]).toBe("number");
    expect(typeof ce["toBefore"]).toBe("number");
    expect(typeof ce["fromAfter"]).toBe("number");
    expect(typeof ce["toAfter"]).toBe("number");
    expect(
      (ce["fromAfter"] as number) + (ce["toAfter"] as number),
    ).not.toBe((ce["fromBefore"] as number) + (ce["toBefore"] as number));
  });

  it("short-circuits compileAndCheck before Z3 when syntax or type errors exist", async () => {
    const bad = `
      model Item {
        id: Id
      }
      endpoint GET broken(actor: AuthUser)
        effects { db.read(Item) }
      {
        let n = 1 + "nope"
        return { n: n }
      }
    `;
    const result = await compileAndCheck(bad, "broken.vrd");
    expect(result.diagnostics.length).toBeGreaterThan(0);
    expect(result.diagnostics.some((d) => d.code === "VRD-E104")).toBe(true);
    expect(result.provedClaims).toEqual([]);
  });
});

describe("Z3 list query verification (VRD-E202)", () => {
  const baseModel = `
    model Invoice {
      id: Id
      ownerId: Id
      amount: Int invariant { amount >= 0 }
      @pii taxId: String
      status: State<Draft | Paid>
    }

    policy Invoice.read(actor, row) {
      actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
    }
  `;

  it("emits VRD-E202 with actor and row counterexample for unfiltered db.Invoice.list()", async () => {
    const src = `${baseModel}
      endpoint GET listInvoices(actor: AuthUser) -> List<{ id: Id, amount: Int }>
        effects { db.read(Invoice) }
        requires { actor.isActive }
      {
        let rows = db.Invoice.list()
        return project(rows, ["id", "amount"])
      }
    `;
    const result = await compileAndCheck(src, "list-unscoped.vrd");
    const err = result.diagnostics.find((d) => d.code === "VRD-E202");
    expect(err).toBeDefined();
    expect(err?.category).toBe("access_control");
    expect(err?.counterexample).toBeDefined();
    const ce = err?.counterexample ?? {};
    expect(ce["actor.id"]).toBeDefined();
    expect(ce["row.ownerId"]).toBeDefined();
    expect(ce["actor.id"]).not.toBe(ce["row.ownerId"]);
    expect(ce["actor.role"]).not.toBe("admin");
  });

  it("verifies scoped db.Invoice.list({ ownerId: actor.id }) with project stripping @pii", async () => {
    const src = `${baseModel}
      endpoint GET listInvoices(actor: AuthUser) -> List<{ id: Id, amount: Int }>
        effects { db.read(Invoice) }
        requires { actor.isActive }
      {
        let rows = db.Invoice.list({ ownerId: actor.id })
        return project(rows, ["id", "amount"])
      }
    `;
    const result = await compileAndCheck(src, "list-scoped.vrd");
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "access_control" &&
          c.endpoint === "listInvoices" &&
          c.description.includes("Invoice.read"),
      ),
    ).toBe(true);
  });

  it("verifies admin-guarded unfiltered db.Invoice.list()", async () => {
    const src = `${baseModel}
      endpoint GET listAllInvoices(actor: AuthUser) -> List<{ id: Id, amount: Int }>
        effects { db.read(Invoice) }
        requires { actor.isActive }
      {
        guard actor.role == "admin" else deny(403)
        let rows = db.Invoice.list()
        return project(rows, ["id", "amount"])
      }
    `;
    const result = await compileAndCheck(src, "list-admin.vrd");
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) => c.kind === "access_control" && c.endpoint === "listAllInvoices",
      ),
    ).toBe(true);
  });

  it("emits VRD-E302 when returning raw db.Invoice.list() containing @pii taxId", async () => {
    const src = `${baseModel}
      endpoint GET listRaw(actor: AuthUser) -> List<Invoice>
        effects { db.read(Invoice) }
        requires { actor.isActive }
      {
        return db.Invoice.list({ ownerId: actor.id })
      }
    `;
    const result = await compileAndCheck(src, "list-raw-pii.vrd");
    expect(result.diagnostics.some((d) => d.code === "VRD-E302")).toBe(true);
  });

  it("rejects unknown @ref target model with VRD-E105", () => {
    const src = `
      model Invoice {
        id: Id
        @ref(MissingUser) ownerId: Id
      }
    `;
    const parsed = parse(src, "bad-ref.vrd");
    expect(parsed.diagnostics).toEqual([]);
    const checked = checkProgram(parsed.program);
    expect(checked.diagnostics.some((d) => d.code === "VRD-E105")).toBe(true);
  });
});

describe("Z3 multi-model relational policies (examples/org-projects/app.vrd)", () => {
  it("verifies examples/org-projects/app.vrd with zero diagnostics and proves getProject and listOrgProjects", async () => {
    const { file, source } = readExample("org-projects");
    const result = await compileAndCheck(source, file);
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "access_control" &&
          c.endpoint === "getProject" &&
          c.description.includes("Project.read") &&
          c.description.includes("project"),
      ),
    ).toBe(true);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "access_control" &&
          c.endpoint === "listOrgProjects" &&
          c.description.includes("Project.read") &&
          c.description.includes("list query"),
      ),
    ).toBe(true);
  });

  it("emits VRD-E201 with cross-org counterexample when membership.orgId == project.orgId is removed from getProject", async () => {
    const { file, source } = readExample("org-projects");
    const mutated = source.replace(
      "membership.userId == actor.id && membership.orgId == project.orgId && membership.active",
      "membership.userId == actor.id && membership.active",
    );
    expect(mutated).not.toBe(source);

    const result = await compileAndCheck(mutated, file);
    const err = result.diagnostics.find((d) => d.code === "VRD-E201");
    expect(err).toBeDefined();
    expect(err?.category).toBe("access_control");
    expect(err?.counterexample).toBeDefined();

    const ce = err?.counterexample ?? {};
    expect(ce["membership.orgId"]).toBeDefined();
    expect(ce["project.orgId"]).toBeDefined();
    expect(ce["membership.orgId"]).not.toBe(ce["project.orgId"]);
    expect(ce["actor.role"]).not.toBe("admin");
  });

  it("emits VRD-E201 mentioning missing witness when membership lookup and guard are removed from getProject", async () => {
    const { file, source } = readExample("org-projects");
    const mutated = source
      .replace("  let membership = db.Membership.get(membershipId)\n", "")
      .replace(
        '  guard actor.role == "admin" || (membership.userId == actor.id && membership.orgId == project.orgId && membership.active) else deny(403)\n',
        "",
      );
    expect(mutated).not.toBe(source);

    const result = await compileAndCheck(mutated, file);
    const err = result.diagnostics.find((d) => d.code === "VRD-E201");
    expect(err).toBeDefined();
    expect(err?.category).toBe("access_control");
    expect(err?.fixHint).toContain("membership");
    expect(err?.fixHint).toContain("db.Membership.get");
    expect(err?.counterexample).toBeDefined();
    expect(err?.counterexample?.["actor.role"]).not.toBe("admin");
  });

  it("emits VRD-E202 with cross-org counterexample when listOrgProjects uses unfiltered db.Project.list()", async () => {
    const { file, source } = readExample("org-projects");
    const mutated = source.replace(
      "db.Project.list({ orgId: membership.orgId })",
      "db.Project.list()",
    );
    expect(mutated).not.toBe(source);

    const result = await compileAndCheck(mutated, file);
    const err = result.diagnostics.find((d) => d.code === "VRD-E202");
    expect(err).toBeDefined();
    expect(err?.category).toBe("access_control");
    expect(err?.counterexample).toBeDefined();

    const ce = err?.counterexample ?? {};
    expect(ce["membership.orgId"]).toBeDefined();
    expect(ce["row.orgId"]).toBeDefined();
    expect(ce["membership.orgId"]).not.toBe(ce["row.orgId"]);
    expect(ce["actor.role"]).not.toBe("admin");
  });
});

describe("builtin verifier: null-safe find and policy create", () => {
  const invoiceSpec = `
    model Invoice {
      id: Id
      ownerId: Id
      amount: Int invariant { amount >= 0 }
      @pii taxId: String
      status: State<Draft | Paid>
    }

    policy Invoice.read(actor, row) {
      actor.id == row.ownerId || actor.role == "admin"
    }

    policy Invoice.create(actor, row) {
      actor.id == row.ownerId || actor.role == "admin"
    }
  `;

  it("proves Invoice.read for narrowed db.Invoice.find(id) with ownership guard", async () => {
    const src = `${invoiceSpec}
      endpoint GET getMaybe(actor: AuthUser, id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        guard maybe != null else deny(404)
        guard actor.id == maybe.ownerId || actor.role == "admin" else deny(403)
        return { amount: maybe.amount }
      }
    `;
    const result = await compileAndCheck(src, "find-ok.vrd", {
      solver: "builtin",
    });
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "access_control" &&
          c.endpoint === "getMaybe" &&
          c.description.includes("Invoice.read"),
      ),
    ).toBe(true);
  });

  it("emits VRD-E201 for narrowed db.Invoice.find(id) missing ownership guard", async () => {
    const src = `${invoiceSpec}
      endpoint GET getMaybeBad(actor: AuthUser, id: Id) -> { amount: Int }
        effects { db.read(Invoice) }
      {
        let maybe = db.Invoice.find(id)
        guard maybe != null else deny(404)
        return { amount: maybe.amount }
      }
    `;
    const result = await compileAndCheck(src, "find-idor.vrd", {
      solver: "builtin",
    });
    const err = result.diagnostics.find((d) => d.code === "VRD-E201");
    expect(err).toBeDefined();
    expect(err?.category).toBe("access_control");
    expect(err?.counterexample).toBeDefined();
    expect(err?.counterexample?.["actor.id"]).not.toBe(
      err?.counterexample?.["maybe.ownerId"],
    );
    expect(err?.counterexample?.["actor.role"]).not.toBe("admin");
  });

  it("emits VRD-E201 with counterexample when db.Invoice.create omits policy guard", async () => {
    const src = `${invoiceSpec}
      @rate_limit(max: 10, per: "1m")
      endpoint POST createBad(actor: AuthUser, id: Id, targetOwner: Id, amount: Int, taxId: String)
        effects { db.write(Invoice) }
      {
        guard amount >= 0 else deny(400)
        db.Invoice.create({ id: id, ownerId: targetOwner, amount: amount, taxId: taxId, status: "Draft" })
      }
    `;
    const result = await compileAndCheck(src, "create-no-policy.vrd", {
      solver: "builtin",
    });
    const err = result.diagnostics.find((d) => d.code === "VRD-E201");
    expect(err).toBeDefined();
    expect(err?.category).toBe("access_control");
    expect(err?.counterexample).toBeDefined();
    expect(err?.counterexample?.["actor.id"]).not.toBe(
      err?.counterexample?.["row.ownerId"],
    );
    expect(err?.counterexample?.["actor.role"]).not.toBe("admin");
  });

  it("emits VRD-E401 with counterexample when db.Invoice.create omits amount invariant guard", async () => {
    const src = `${invoiceSpec}
      @rate_limit(max: 10, per: "1m")
      endpoint POST createNegAmount(actor: AuthUser, id: Id, targetOwner: Id, amount: Int, taxId: String)
        effects { db.write(Invoice) }
      {
        guard actor.id == targetOwner || actor.role == "admin" else deny(403)
        db.Invoice.create({ id: id, ownerId: targetOwner, amount: amount, taxId: taxId, status: "Draft" })
      }
    `;
    const result = await compileAndCheck(src, "create-neg-amount.vrd", {
      solver: "builtin",
    });
    const err = result.diagnostics.find((d) => d.code === "VRD-E401");
    expect(err).toBeDefined();
    expect(err?.category).toBe("invariant");
    expect(err?.counterexample).toBeDefined();
    expect(typeof err?.counterexample?.["amount"]).toBe("number");
    expect((err?.counterexample?.["amount"] as number) < 0).toBe(true);
  });

  it("proves Invoice.create and Invoice.amount invariant when guarded", async () => {
    const src = `${invoiceSpec}
      @rate_limit(max: 10, per: "1m")
      endpoint POST createOk(actor: AuthUser, id: Id, targetOwner: Id, amount: Int, taxId: String)
        effects { db.write(Invoice) }
      {
        guard amount >= 0 else deny(400)
        guard actor.id == targetOwner || actor.role == "admin" else deny(403)
        db.Invoice.create({ id: id, ownerId: targetOwner, amount: amount, taxId: taxId, status: "Draft" })
      }
    `;
    const result = await compileAndCheck(src, "create-ok.vrd", {
      solver: "builtin",
    });
    expect(result.diagnostics).toEqual([]);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "access_control" &&
          c.endpoint === "createOk" &&
          c.description.includes("Invoice.create"),
      ),
    ).toBe(true);
    expect(
      result.provedClaims.some(
        (c) =>
          c.kind === "invariant" &&
          c.endpoint === "createOk" &&
          c.description.includes("Invoice.amount"),
      ),
    ).toBe(true);
  });
});

describe("fail-closed soundness (VRD-E403)", () => {
  it("emits VRD-E403 and omits from provedClaims when builtin returns unknown on non-linear ensures", async () => {
    const src = `
      model Account {
        id: Id
        balance: Int
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST squareCheck(actor: AuthUser, amount: Int) -> { ok: Bool }
        ensures { amount * amount >= 0 }
      {
        return { ok: true }
      }
    `;
    const result = await compileAndCheck(src, "nonlinear-ensures.vrd", {
      solver: "builtin",
    });
    const err = result.diagnostics.find((d) => d.code === "VRD-E403");
    expect(err).toBeDefined();
    expect(err?.category).toBe("invariant");
    expect(err?.message).toContain("builtin");
    expect(
      result.provedClaims.some(
        (c) => c.kind === "ensures" && c.endpoint === "squareCheck",
      ),
    ).toBe(false);
  });

  it("emits VRD-E403 when an endpoint exceeds the 32-path verification limit", async () => {
    const src = `
      endpoint GET branchy(actor: AuthUser, b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool) -> { ok: Bool }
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
    const result = await compileAndCheck(src, "branchy.vrd", {
      solver: "builtin",
    });
    const errs = result.diagnostics.filter((d) => d.code === "VRD-E403");
    expect(errs).toHaveLength(1);
    expect(errs[0]?.category).toBe("invariant");
    expect(errs[0]?.message).toContain("branchy");
    expect(errs[0]?.message).toContain("32");
  });

  it("verifies examples/wallet-transfer/app.vrd with transaction block under builtin", async () => {
    const { file, source } = readExample("wallet-transfer");
    expect(source).toContain("transaction {");
    const result = await compileAndCheck(source, file, { solver: "builtin" });
    expect(result.diagnostics).toEqual([]);
  });
});

describe("reusable predicates (pred) and bounded pagination (VRD-E607)", () => {
  const orgPredSpec = `
    model Membership {
      id: Id
      userId: Id
      orgId: Id
    }

    model Project {
      id: Id
      orgId: Id
      name: String
    }

    pred isOrgMember(actor, membership, orgId) {
      actor.isActive && membership.userId == actor.id && membership.orgId == orgId
    }

    policy Project.read(actor, row, membership) {
      isOrgMember(actor, membership, row.orgId) || actor.role == "admin"
    }
  `;

  it("verifies pred used in both policy and guard under builtin and z3", async () => {
    const src = `${orgPredSpec}
      endpoint GET getProject(actor: AuthUser, projectId: Id, membershipId: Id) -> Project
        effects { db.read(Project), db.read(Membership) }
      {
        let membership = db.Membership.get(membershipId)
        let project = db.Project.get(projectId)
        guard isOrgMember(actor, membership, project.orgId) || actor.role == "admin" else deny(403)
        return project
      }
    `;
    for (const solver of ["builtin", "z3"] as const) {
      const res = await compileAndCheck(src, "pred-ok.vrd", { solver });
      expect(res.diagnostics, `solver=${solver}`).toEqual([]);
      expect(
        res.provedClaims.some(
          (c) => c.kind === "access_control" && c.endpoint === "getProject",
        ),
      ).toBe(true);
    }
  });

  it("emits VRD-E201 with counterexample fields referenced inside a pred", async () => {
    const src = `${orgPredSpec}
      endpoint GET leakProject(actor: AuthUser, projectId: Id, membershipId: Id) -> Project
        effects { db.read(Project), db.read(Membership) }
      {
        let membership = db.Membership.get(membershipId)
        let project = db.Project.get(projectId)
        return project
      }
    `;
    const res = await compileAndCheck(src, "pred-fail.vrd", {
      solver: "builtin",
    });
    const err = res.diagnostics.find((d) => d.code === "VRD-E201");
    expect(err).toBeDefined();
    expect(err?.counterexample).toBeDefined();
    expect(Object.keys(err?.counterexample ?? {})).toEqual(
      expect.arrayContaining(["membership.userId", "membership.orgId", "project.orgId"]),
    );
  });

  it("emits VRD-E607 for unguarded limit and negative offset", async () => {
    const unguardedLimit = `
      model Item { id: Id }
      endpoint GET listItems(actor: AuthUser, limit: Int) -> List<Item>
        effects { db.read(Item) }
      {
        return db.Item.list({}, { limit: limit })
      }
    `;
    const limitRes = await compileAndCheck(unguardedLimit, "limit-fail.vrd", {
      solver: "builtin",
    });
    const limitErr = limitRes.diagnostics.find((d) => d.code === "VRD-E607");
    expect(limitErr).toBeDefined();
    expect(limitErr?.category).toBe("agentic_security");
    const limitVal = limitErr?.counterexample?.["limit"];
    expect(typeof limitVal).toBe("number");
    expect((limitVal as number) < 1 || (limitVal as number) > 100).toBe(true);

    const unguardedOffset = `
      model Item { id: Id }
      endpoint GET listItems(actor: AuthUser, limit: Int, offset: Int) -> List<Item>
        effects { db.read(Item) }
      {
        guard limit >= 1 && limit <= 100 else deny(400)
        return db.Item.list({}, { limit: limit, offset: offset })
      }
    `;
    const offsetRes = await compileAndCheck(unguardedOffset, "offset-fail.vrd", {
      solver: "builtin",
    });
    const offsetErr = offsetRes.diagnostics.find((d) => d.code === "VRD-E607");
    expect(offsetErr).toBeDefined();
    expect(offsetErr?.category).toBe("agentic_security");
    const offsetVal = offsetErr?.counterexample?.["offset"];
    expect(typeof offsetVal).toBe("number");
    expect((offsetVal as number) < 0).toBe(true);
  });

  it("proves bounded limit and offset under both builtin and z3", async () => {
    const guarded = `
      model Item { id: Id }
      endpoint GET listItems(actor: AuthUser, limit: Int, offset: Int) -> List<Item>
        effects { db.read(Item) }
      {
        guard limit >= 1 && limit <= 100 else deny(400)
        guard offset >= 0 else deny(400)
        return db.Item.list({}, { limit: limit, offset: offset })
      }
    `;
    for (const solver of ["builtin", "z3"] as const) {
      const res = await compileAndCheck(guarded, "page-ok.vrd", { solver });
      expect(res.diagnostics, `solver=${solver}`).toEqual([]);
      expect(
        res.provedClaims.some((c) =>
          c.description.includes("Pagination limit bounded"),
        ),
      ).toBe(true);
      expect(
        res.provedClaims.some((c) =>
          c.description.includes("Pagination offset bounded"),
        ),
      ).toBe(true);
    }
  });

  it("verifies blind cross-tenant increment with policy Model.credit and fails closed otherwise", async () => {
    const blindTransferWithCreditPolicy = `
      model Org {
        id: Id
        name: String
        scanCredits: Int invariant { scanCredits >= 0 }
      }
      model Membership {
        id: Id
        userId: Id
        @ref(Org) orgId: Id
        active: Bool
      }
      pred isOrgMember(actor, membership, orgId) {
        membership.userId == actor.id && membership.orgId == orgId && membership.active
      }
      policy Org.read(actor, row, membership) {
        actor.isActive && (actor.role == "admin" || isOrgMember(actor, membership, row.id))
      }
      policy Org.debit(actor, row, membership) {
        actor.isActive && (actor.role == "admin" || isOrgMember(actor, membership, row.id))
      }
      policy Org.credit(actor, row) {
        actor.isActive
      }
      @rate_limit(max: 20, per: "1m")
      endpoint POST transferCredits(actor: AuthUser, fromOrgId: Id, toOrgId: Id, membershipId: Id, amount: Int) -> { ok: Bool, fromCredits: Int }
        effects { db.read(Org), db.read(Membership), db.write(Org) }
        requires { actor.isActive && amount > 0 && fromOrgId != toOrgId }
      {
        transaction {
          let fromOrg = db.Org.get(fromOrgId)
          let membership = db.Membership.get(membershipId)
          guard actor.role == "admin" || isOrgMember(actor, membership, fromOrg.id) else deny(403)
          guard fromOrg.scanCredits >= amount else deny(409)
          let nextFrom = fromOrg.scanCredits - amount
          db.Org.update(fromOrgId, { scanCredits: nextFrom })
          db.Org.increment(toOrgId, { scanCredits: amount })
          return { ok: true, fromCredits: nextFrom }
        }
      }
    `;
    for (const solver of ["builtin", "z3"] as const) {
      const res = await compileAndCheck(
        blindTransferWithCreditPolicy,
        "blind-credit.vrd",
        { solver },
      );
      expect(res.diagnostics, `solver=${solver}`).toEqual([]);
      expect(
        res.provedClaims.some((c) => c.description.includes("Org.credit")),
      ).toBe(true);
    }

    const withoutCreditPolicy = blindTransferWithCreditPolicy.replace(
      `policy Org.credit(actor, row) {
        actor.isActive
      }`,
      "",
    );
    const blocked = await compileAndCheck(withoutCreditPolicy, "no-credit.vrd", {
      solver: "builtin",
    });
    expect(blocked.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);

    const negativeDelta = blindTransferWithCreditPolicy.replace(
      "requires { actor.isActive && amount > 0 && fromOrgId != toOrgId }",
      "requires { actor.isActive && fromOrgId != toOrgId }",
    );
    const negRes = await compileAndCheck(negativeDelta, "neg-inc.vrd", {
      solver: "builtin",
    });
    expect(negRes.diagnostics.some((d) => d.code === "VRD-E401")).toBe(true);
    expect(negRes.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);
  });

  it("verifies read policies for db.<Model>.findFirst (narrowed, witness, unnarrowed, inline)", async () => {
    const ownerScoped = `
      model Doc {
        id: Id
        ownerId: Id
        slug: String
      }
      policy Doc.read(actor, doc) {
        actor.isActive && (doc.ownerId == actor.id || actor.role == "admin")
      }
      @rate_limit(max: 10, per: "1m")
      endpoint GET myDoc(actor: AuthUser) -> Doc
        effects { db.read(Doc) }
        requires { actor.isActive }
      {
        let doc = db.Doc.findFirst({ ownerId: actor.id })
        guard doc != null else deny(404)
        return doc
      }
    `;
    for (const solver of ["builtin", "z3"] as const) {
      const res = await compileAndCheck(ownerScoped, "ff-owner.vrd", { solver });
      expect(res.diagnostics, `solver=${solver}`).toEqual([]);
    }

    const slugUnchecked = ownerScoped
      .replace(
        "endpoint GET myDoc(actor: AuthUser) -> Doc",
        "endpoint GET myDoc(actor: AuthUser, slug: String) -> Doc",
      )
      .replace("{ ownerId: actor.id }", "{ slug: slug }");
    for (const solver of ["builtin", "z3"] as const) {
      const res = await compileAndCheck(slugUnchecked, "ff-slug.vrd", { solver });
      const e201 = res.diagnostics.find((d) => d.code === "VRD-E201");
      expect(e201, `solver=${solver}`).toBeDefined();
      expect(e201?.counterexample?.["doc.ownerId"]).not.toBe(
        e201?.counterexample?.["actor.id"],
      );
    }

    const witnessSpec = `
      model Doc {
        id: Id
        orgId: Id
        slug: String
      }
      model Membership {
        id: Id
        userId: Id
        @ref(Org) orgId: Id
      }
      model Org {
        id: Id
      }
      policy Doc.read(actor, doc, m: Membership) {
        actor.isActive && m.userId == actor.id && m.orgId == doc.orgId
      }
      @rate_limit(max: 10, per: "1m")
      endpoint GET orgDoc(actor: AuthUser, docId: Id) -> Doc
        effects { db.read(Doc), db.read(Membership) }
        requires { actor.isActive }
      {
        let doc = db.Doc.get(docId)
        let m = db.Membership.findFirst({ userId: actor.id, orgId: doc.orgId })
        guard m != null else deny(403)
        return doc
      }
    `;
    for (const solver of ["builtin", "z3"] as const) {
      const res = await compileAndCheck(witnessSpec, "ff-witness.vrd", { solver });
      expect(res.diagnostics, `solver=${solver}`).toEqual([]);
    }

    const unnarrowedSlug = `
      model Doc {
        id: Id
        ownerId: Id
        slug: String
      }
      policy Doc.read(actor, doc) {
        actor.isActive && doc.ownerId == actor.id
      }
      @rate_limit(max: 10, per: "1m")
      endpoint GET getSlug(actor: AuthUser, slug: String)
        effects { db.read(Doc) }
        requires { actor.isActive }
      {
        let doc = db.Doc.findFirst({ slug: slug })
        return doc
      }
    `;
    const unnarrowedBad = await compileAndCheck(unnarrowedSlug, "ff-ret-bad.vrd", {
      solver: "builtin",
    });
    expect(unnarrowedBad.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);

    const unnarrowedOwner = unnarrowedSlug
      .replace("endpoint GET getSlug(actor: AuthUser, slug: String)", "endpoint GET getOwner(actor: AuthUser)")
      .replace("{ slug: slug }", "{ ownerId: actor.id }");
    const unnarrowedOk = await compileAndCheck(unnarrowedOwner, "ff-ret-ok.vrd", {
      solver: "builtin",
    });
    expect(unnarrowedOk.diagnostics).toEqual([]);

    const inlineBad = `
      model Doc {
        id: Id
        ownerId: Id
        slug: String
      }
      policy Doc.read(actor, doc) {
        actor.isActive && doc.ownerId == actor.id
      }
      @rate_limit(max: 10, per: "1m")
      endpoint GET inlineSlug(actor: AuthUser, slug: String)
        effects { db.read(Doc) }
        requires { actor.isActive }
      {
        return db.Doc.findFirst({ slug: slug })
      }
    `;
    const inlineBadRes = await compileAndCheck(inlineBad, "ff-inline-bad.vrd", {
      solver: "builtin",
    });
    expect(inlineBadRes.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);

    const inlineOk = inlineBad
      .replace("endpoint GET inlineSlug(actor: AuthUser, slug: String)", "endpoint GET inlineOwner(actor: AuthUser)")
      .replace("{ slug: slug }", "{ ownerId: actor.id }");
    const inlineOkRes = await compileAndCheck(inlineOk, "ff-inline-ok.vrd", {
      solver: "builtin",
    });
    expect(inlineOkRes.diagnostics).toEqual([]);
  });

  it("enforces Model.read when a fetched record is only checked in a guard (VRD-E201)", async () => {
    const missingGuard = `
      model Booking {
        id: Id
        tenantId: Id
        status: State<Pending | Confirmed>
      }
      policy Booking.read(actor, row) {
        actor.isActive && (actor.role == "admin" || row.tenantId == actor.tenantId)
      }
      @rate_limit(max: 20, per: "1m")
      endpoint POST checkPending(actor: AuthUser, id: Id) -> { ok: Bool }
        effects { db.read(Booking) }
        requires { actor.isActive }
      {
        let booking = db.Booking.get(id)
        guard booking.status == "Pending" else deny(409)
        return { ok: true }
      }
    `;
    const badRes = await compileAndCheck(missingGuard, "guard-only-read-bad.vrd", {
      solver: "builtin",
    });
    expect(badRes.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);

    const fixed = missingGuard.replace(
      'guard booking.status == "Pending" else deny(409)',
      'guard actor.role == "admin" || booking.tenantId == actor.tenantId else deny(403)\n        guard booking.status == "Pending" else deny(409)',
    );
    const okRes = await compileAndCheck(fixed, "guard-only-read-ok.vrd", {
      solver: "builtin",
    });
    expect(okRes.diagnostics).toEqual([]);
  });

  it("reports VRD-E302 PII leaks alongside VRD-E201 IDOR and VRD-E607 pagination in one pass", async () => {
    const multiBug = `
      model Customer {
        id: Id
        tenantId: Id
        @pii email: String
      }
      policy Customer.read(actor, row) {
        actor.isActive && row.tenantId == actor.tenantId
      }
      @rate_limit(max: 20, per: "1m")
      endpoint GET leakyCustomer(actor: AuthUser, id: Id, limit: Int) -> { email: String }
        effects { db.read(Customer) }
        requires { actor.isActive }
      {
        let c = db.Customer.get(id)
        let _rows = db.Customer.list({}, { limit: limit })
        return { email: c.email }
      }
    `;
    const res = await compileAndCheck(multiBug, "multi-diag.vrd", { solver: "builtin" });
    const codes = new Set(res.diagnostics.map((d) => d.code));
    expect(codes.has("VRD-E302")).toBe(true);
    expect(codes.has("VRD-E201")).toBe(true);
    expect(codes.has("VRD-E607")).toBe(true);
  });

  it("proves clock.now() and clock.nowSeconds() non-negativity and monotonicity", async () => {
    const okSpec = `
      model Session {
        id: Id
        ownerId: Id
        expiresAtEpoch: Int invariant { expiresAtEpoch > 0 }
      }
      policy Session.read(actor, row) {
        actor.isActive && actor.id == row.ownerId
      }
      @rate_limit(max: 20, per: "1m")
      endpoint GET checkClock(actor: AuthUser, id: Id) -> { ok: Bool, elapsed: Int }
        effects { db.read(Session) }
        requires { actor.isActive }
        ensures { t1 >= 0 && t2 >= t1 && s1 >= 0 && s2 >= s1 && nowSec < sess.expiresAtEpoch }
      {
        let sess = db.Session.get(id)
        guard actor.id == sess.ownerId else deny(403)
        let t1 = clock.now()
        let t2 = clock.now()
        let s1 = clock.nowSeconds()
        let s2 = clock.nowSeconds()
        let nowSec = s2
        guard nowSec < sess.expiresAtEpoch else deny(410)
        return { ok: true, elapsed: t2 - t1 }
      }
    `;
    const okRes = await compileAndCheck(okSpec, "clock-ok.vrd", { solver: "builtin" });
    expect(okRes.diagnostics).toEqual([]);

    const badOrder = `
      endpoint GET badMonotonic() -> { ok: Bool }
        ensures { t1 > t2 }
      {
        let t1 = clock.now()
        let t2 = clock.now()
        return { ok: true }
      }
    `;
    const badRes = await compileAndCheck(badOrder, "clock-bad.vrd", { solver: "builtin" });
    expect(badRes.diagnostics.some((d) => d.code === "VRD-E402")).toBe(true);

    const badExpiry = `
      model Token {
        id: Id
        ownerId: Id
        expiresAtEpoch: Int invariant { expiresAtEpoch > 0 }
      }
      policy Token.read(actor, row) {
        actor.isActive && actor.id == row.ownerId
      }
      endpoint GET missingExpiryGuard(actor: AuthUser, id: Id) -> { ok: Bool }
        effects { db.read(Token) }
        requires { actor.isActive }
        ensures { nowSec < tok.expiresAtEpoch }
      {
        let tok = db.Token.get(id)
        guard actor.id == tok.ownerId else deny(403)
        let nowSec = clock.nowSeconds()
        return { ok: true }
      }
    `;
    const badExpRes = await compileAndCheck(badExpiry, "clock-exp-bad.vrd", {
      solver: "builtin",
    });
    expect(badExpRes.diagnostics.some((d) => d.code === "VRD-E402")).toBe(true);
  });

  it("verifies db.* calls embedded inside guard and if conditions (VRD-E607 / VRD-E202)", async () => {
    const inGuardCond = `
      model Item {
        id: Id
        ownerId: Id
      }
      policy Item.read(actor, row) {
        actor.id == row.ownerId
      }
      endpoint GET leakViaGuardCond(actor: AuthUser) -> { ok: Bool }
        effects { db.read(Item) }
      {
        guard db.Item.list({}, { limit: 500, offset: 0 }) != [] else deny(404)
        return { ok: true }
      }
    `;
    const guardRes = await compileAndCheck(inGuardCond, "guard-cond-list.vrd", {
      solver: "builtin",
    });
    const guardCodes = guardRes.diagnostics.map((d) => d.code);
    expect(guardCodes).toContain("VRD-E607");
    expect(guardCodes).toContain("VRD-E202");

    const inIfCond = `
      model Item {
        id: Id
        ownerId: Id
      }
      policy Item.read(actor, row) {
        actor.id == row.ownerId
      }
      endpoint GET leakViaIfCond(actor: AuthUser) -> { ok: Bool }
        effects { db.read(Item) }
      {
        if db.Item.list({}, { limit: 500, offset: 0 }) != [] {
          return { ok: true }
        }
        return { ok: false }
      }
    `;
    const ifRes = await compileAndCheck(inIfCond, "if-cond-list.vrd", {
      solver: "builtin",
    });
    const ifCodes = ifRes.diagnostics.map((d) => d.code);
    expect(ifCodes).toContain("VRD-E607");
    expect(ifCodes).toContain("VRD-E202");
  });
});
