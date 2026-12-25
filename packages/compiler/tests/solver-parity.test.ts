import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import {
  compileAndCheck,
  evalSmtExpr,
  shutdownZ3,
  solveLight,
  type SmtExpr,
  type SmtVar,
} from "../src/index.js";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);

function readExample(name: string): { file: string; source: string } {
  const file = path.join(REPO_ROOT, "examples", name, "app.vrd");
  return { file, source: readFileSync(file, "utf8") };
}

function summarizeClaims(
  claims: ReadonlyArray<{ kind: string; endpoint: string; description: string }>,
): string[] {
  return claims
    .map((c) => `${c.kind}:${c.endpoint}:${c.description}`)
    .sort();
}

afterAll(async () => {
  await shutdownZ3();
});

describe("light-solver unit tests", () => {
  it("proves linear integer contradictions unsat", () => {
    const vars: SmtVar[] = [
      { name: "x", sort: "int" },
      { name: "y", sort: "int" },
    ];
    const assertions: SmtExpr[] = [
      {
        kind: "gte",
        left: { kind: "var", name: "x", sort: "int" },
        right: { kind: "var", name: "y", sort: "int" },
      },
      {
        kind: "eq",
        left: { kind: "var", name: "z", sort: "int" },
        right: {
          kind: "sub",
          left: { kind: "var", name: "x", sort: "int" },
          right: { kind: "var", name: "y", sort: "int" },
        },
      },
      {
        kind: "lt",
        left: { kind: "var", name: "z", sort: "int" },
        right: { kind: "intLit", value: 0 },
      },
    ];
    const res = solveLight([...vars, { name: "z", sort: "int" }], assertions);
    expect(res).toEqual({ status: "unsat" });
  });

  it("finds a verified integer model on sat queries", () => {
    const vars: SmtVar[] = [
      { name: "balance", sort: "int" },
      { name: "amount", sort: "int" },
      { name: "after", sort: "int" },
    ];
    const assertions: SmtExpr[] = [
      {
        kind: "gte",
        left: { kind: "var", name: "balance", sort: "int" },
        right: { kind: "intLit", value: 0 },
      },
      {
        kind: "gt",
        left: { kind: "var", name: "amount", sort: "int" },
        right: { kind: "intLit", value: 0 },
      },
      {
        kind: "eq",
        left: { kind: "var", name: "after", sort: "int" },
        right: {
          kind: "sub",
          left: { kind: "var", name: "balance", sort: "int" },
          right: { kind: "var", name: "amount", sort: "int" },
        },
      },
      {
        kind: "lt",
        left: { kind: "var", name: "after", sort: "int" },
        right: { kind: "intLit", value: 0 },
      },
    ];
    const res = solveLight(vars, assertions);
    expect(res.status).toBe("sat");
    if (res.status === "sat") {
      for (const a of assertions) {
        expect(evalSmtExpr(a, res.model)).toBe(true);
      }
      expect(typeof res.model["after"]).toBe("number");
      expect((res.model["after"] as number) < 0).toBe(true);
    }
  });

  it("enforces implicit >= 0 on string sort variables", () => {
    const vars: SmtVar[] = [{ name: "role", sort: "string" }];
    const assertions: SmtExpr[] = [
      {
        kind: "lt",
        left: { kind: "var", name: "role", sort: "string" },
        right: { kind: "intLit", value: 0 },
      },
    ];
    expect(solveLight(vars, assertions)).toEqual({ status: "unsat" });

    const satAssertions: SmtExpr[] = [
      {
        kind: "neq",
        left: { kind: "var", name: "role", sort: "string" },
        right: { kind: "intLit", value: 1 },
      },
    ];
    const sat = solveLight(vars, satAssertions);
    expect(sat.status).toBe("sat");
    if (sat.status === "sat") {
      expect((sat.model["role"] as number) >= 0).toBe(true);
      expect(sat.model["role"]).not.toBe(1);
    }
  });

  it("handles boolean branching and eq/neq", () => {
    const vars: SmtVar[] = [
      { name: "a", sort: "bool" },
      { name: "b", sort: "bool" },
    ];
    const unsatAssertions: SmtExpr[] = [
      {
        kind: "eq",
        left: { kind: "var", name: "a", sort: "bool" },
        right: { kind: "var", name: "b", sort: "bool" },
      },
      {
        kind: "neq",
        left: { kind: "var", name: "a", sort: "bool" },
        right: { kind: "var", name: "b", sort: "bool" },
      },
    ];
    expect(solveLight(vars, unsatAssertions)).toEqual({ status: "unsat" });

    const satAssertions: SmtExpr[] = [
      {
        kind: "or",
        operands: [
          {
            kind: "and",
            operands: [
              { kind: "var", name: "a", sort: "bool" },
              { kind: "not", operand: { kind: "var", name: "b", sort: "bool" } },
            ],
          },
          {
            kind: "and",
            operands: [
              { kind: "not", operand: { kind: "var", name: "a", sort: "bool" } },
              { kind: "var", name: "b", sort: "bool" },
            ],
          },
        ],
      },
    ];
    const sat = solveLight(vars, satAssertions);
    expect(sat.status).toBe("sat");
    if (sat.status === "sat") {
      expect(sat.model["a"]).not.toBe(sat.model["b"]);
      for (const a of satAssertions) {
        expect(evalSmtExpr(a, sat.model)).toBe(true);
      }
    }
  });

  it("returns unknown on non-linear multiplication with two variables", () => {
    const vars: SmtVar[] = [
      { name: "x", sort: "int" },
      { name: "y", sort: "int" },
    ];
    const assertions: SmtExpr[] = [
      {
        kind: "eq",
        left: {
          kind: "mul",
          left: { kind: "var", name: "x", sort: "int" },
          right: { kind: "var", name: "y", sort: "int" },
        },
        right: { kind: "intLit", value: 6 },
      },
    ];
    expect(solveLight(vars, assertions)).toEqual({ status: "unknown" });
  });

  it("returns unknown on division and handles missing vars safely in evalSmtExpr", () => {
    const vars: SmtVar[] = [{ name: "x", sort: "int" }];
    const assertions: SmtExpr[] = [
      {
        kind: "eq",
        left: {
          kind: "div",
          left: { kind: "var", name: "x", sort: "int" },
          right: { kind: "intLit", value: 2 },
        },
        right: { kind: "intLit", value: 3 },
      },
    ];
    expect(solveLight(vars, assertions)).toEqual({ status: "unknown" });
    expect(
      evalSmtExpr(
        {
          kind: "div",
          left: { kind: "intLit", value: 6 },
          right: { kind: "intLit", value: 0 },
        },
        {},
      ),
    ).toBeNull();
    expect(
      evalSmtExpr({ kind: "var", name: "missing", sort: "int" }, {}),
    ).toBeNull();
  });

  it("returns unknown instead of false unsat when FM has only fractional real solutions", () => {
    const vars: SmtVar[] = [{ name: "x", sort: "int" }];
    const assertions: SmtExpr[] = [
      {
        kind: "eq",
        left: {
          kind: "mul",
          left: { kind: "intLit", value: 2 },
          right: { kind: "var", name: "x", sort: "int" },
        },
        right: { kind: "intLit", value: 1 },
      },
    ];
    const res = solveLight(vars, assertions);
    expect(res.status === "unsat" || res.status === "unknown").toBe(true);
    expect(res.status).not.toBe("sat");
  });

  it("rounds floorDivBigInt toward -inf and ceilDivBigInt toward +inf", () => {
    const xVar: SmtExpr = { kind: "var", name: "x", sort: "int" };
    const yVar: SmtExpr = { kind: "var", name: "y", sort: "int" };
    const twoX: SmtExpr = {
      kind: "mul",
      left: { kind: "intLit", value: 2 },
      right: xVar,
    };
    const twoXMinusY: SmtExpr = { kind: "sub", left: twoX, right: yVar };

    // 2 * x <= -1 requires floor(-1/2) = -1 (not trunc toward 0)
    const negUpper = solveLight(
      [{ name: "x", sort: "int" }],
      [{ kind: "lte", left: twoX, right: { kind: "intLit", value: -1 } }],
    );
    expect(negUpper.status).toBe("sat");
    if (negUpper.status === "sat") {
      expect((negUpper.model["x"] as number) <= -1).toBe(true);
    }

    // 2 * x >= -1 && 2 * x <= -1 has no integer solution
    expect(
      solveLight(
        [{ name: "x", sort: "int" }],
        [
          { kind: "gte", left: twoX, right: { kind: "intLit", value: -1 } },
          { kind: "lte", left: twoX, right: { kind: "intLit", value: -1 } },
        ],
      ),
    ).toEqual({ status: "unsat" });

    // 2*x - y >= 1 && 2*x - y <= 2 && y >= 0 eliminates x before y and uses ceil(1/2) = 1
    const posLower = solveLight(
      [
        { name: "x", sort: "int" },
        { name: "y", sort: "int" },
      ],
      [
        { kind: "gte", left: twoXMinusY, right: { kind: "intLit", value: 1 } },
        { kind: "lte", left: twoXMinusY, right: { kind: "intLit", value: 2 } },
        { kind: "gte", left: yVar, right: { kind: "intLit", value: 0 } },
      ],
    );
    expect(posLower.status).toBe("sat");
    if (posLower.status === "sat") {
      const x = posLower.model["x"] as number;
      const y = posLower.model["y"] as number;
      expect(2 * x - y).toBeGreaterThanOrEqual(1);
      expect(2 * x - y).toBeLessThanOrEqual(2);
    }

    expect(
      evalSmtExpr(
        {
          kind: "div",
          left: { kind: "intLit", value: -1 },
          right: { kind: "intLit", value: 2 },
        },
        {},
      ),
    ).toBe(-1);
    expect(
      evalSmtExpr(
        {
          kind: "div",
          left: { kind: "intLit", value: -1 },
          right: { kind: "intLit", value: -2 },
        },
        {},
      ),
    ).toBe(1);
  });

  it("returns unknown (never false unsat) on FM fractional back-substitution gap", () => {
    const xVar: SmtExpr = { kind: "var", name: "x", sort: "int" };
    const yVar: SmtExpr = { kind: "var", name: "y", sort: "int" };
    const twoXMinusY: SmtExpr = {
      kind: "sub",
      left: { kind: "mul", left: { kind: "intLit", value: 2 }, right: xVar },
      right: yVar,
    };
    const res = solveLight(
      [
        { name: "x", sort: "int" },
        { name: "y", sort: "int" },
      ],
      [
        { kind: "gte", left: twoXMinusY, right: { kind: "intLit", value: 1 } },
        { kind: "lte", left: twoXMinusY, right: { kind: "intLit", value: 1 } },
        { kind: "gte", left: yVar, right: { kind: "intLit", value: 0 } },
      ],
    );
    expect(res).toEqual({ status: "unknown" });
  });

  it("evaluates strict '<' and '>' accurately on boundary equality", () => {
    const xVar: SmtExpr = { kind: "var", name: "x", sort: "int" };
    const ltFive: SmtExpr = { kind: "lt", left: xVar, right: { kind: "intLit", value: 5 } };
    const gtFive: SmtExpr = { kind: "gt", left: xVar, right: { kind: "intLit", value: 5 } };

    expect(evalSmtExpr(ltFive, { x: 5 })).toBe(false);
    expect(evalSmtExpr(ltFive, { x: 4 })).toBe(true);
    expect(evalSmtExpr(gtFive, { x: 5 })).toBe(false);
    expect(evalSmtExpr(gtFive, { x: 6 })).toBe(true);
  });
});

describe("builtin vs z3 parity", () => {
  const examples = [
    "saas-invoices",
    "wallet-transfer",
    "ai-support-agent",
    "org-projects",
    "auth-token-flow",
  ];

  for (const name of examples) {
    it(`proves identical claims for examples/${name}/app.vrd with builtin and z3`, async () => {
      const { file, source } = readExample(name);
      const builtin = await compileAndCheck(source, file, { solver: "builtin" });
      const z3 = await compileAndCheck(source, file, { solver: "z3" });

      expect(builtin.diagnostics).toEqual([]);
      expect(z3.diagnostics).toEqual([]);
      expect(builtin.solverUsed).toBe("builtin");
      expect(z3.solverUsed).toBe("z3");
      expect(summarizeClaims(builtin.provedClaims)).toEqual(
        summarizeClaims(z3.provedClaims),
      );
      expect(builtin.provedClaims.length).toBeGreaterThan(0);
    });
  }

  it("reports solverUsed: builtin in auto mode for org-projects", async () => {
    const { file, source } = readExample("org-projects");
    const autoRes = await compileAndCheck(source, file, { solver: "auto" });
    expect(autoRes.diagnostics).toEqual([]);
    expect(autoRes.solverUsed).toBe("builtin");
    expect(autoRes.provedClaims.every((c) => c.solver === "builtin")).toBe(true);
  });

  it("matches on vulnerable getInvoice IDOR (VRD-E201)", async () => {
    const { file, source } = readExample("saas-invoices");
    const mutated = source.replace(
      '  guard actor.id == inv.ownerId || actor.role == "admin" else deny(403)\n',
      "",
    );
    const builtin = await compileAndCheck(mutated, file, { solver: "builtin" });
    const z3 = await compileAndCheck(mutated, file, { solver: "z3" });

    for (const res of [builtin, z3]) {
      const idor = res.diagnostics.find((d) => d.code === "VRD-E201");
      expect(idor).toBeDefined();
      const ce = idor?.counterexample ?? {};
      expect(ce["actor.id"]).not.toBe(ce["inv.ownerId"]);
      expect(ce["actor.role"]).not.toBe("admin");
    }
  });

  it("matches on vulnerable list query IDOR (VRD-E202)", async () => {
    const src = `
      model Invoice {
        id: Id
        ownerId: Id
        amount: Int invariant { amount >= 0 }
      }
      policy Invoice.read(actor, row) {
        actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
      }
      endpoint GET listInvoices(actor: AuthUser) -> List<{ id: Id, amount: Int }>
        effects { db.read(Invoice) }
        requires { actor.isActive }
      {
        let rows = db.Invoice.list()
        return project(rows, ["id", "amount"])
      }
    `;
    const builtin = await compileAndCheck(src, "list-vuln.vrd", {
      solver: "builtin",
    });
    const z3 = await compileAndCheck(src, "list-vuln.vrd", { solver: "z3" });

    for (const res of [builtin, z3]) {
      const err = res.diagnostics.find((d) => d.code === "VRD-E202");
      expect(err).toBeDefined();
      const ce = err?.counterexample ?? {};
      expect(ce["actor.id"]).not.toBe(ce["row.ownerId"]);
      expect(ce["actor.role"]).not.toBe("admin");
    }
  });

  it("matches on wallet balance guard removal (VRD-E401 + VRD-E402)", async () => {
    const { file, source } = readExample("wallet-transfer");
    const mutated = source.replace(
      "  guard from.balance >= amount else deny(409)\n",
      "",
    );
    const builtin = await compileAndCheck(mutated, file, { solver: "builtin" });
    const z3 = await compileAndCheck(mutated, file, { solver: "z3" });

    for (const res of [builtin, z3]) {
      const inv = res.diagnostics.find((d) => d.code === "VRD-E401");
      const ens = res.diagnostics.find((d) => d.code === "VRD-E402");
      expect(inv).toBeDefined();
      expect(ens).toBeDefined();
      expect((inv?.counterexample?.["fromAfter"] as number) < 0).toBe(true);
      expect((ens?.counterexample?.["fromAfter"] as number) < 0).toBe(true);
    }
  });

  it("matches on broken wallet conservation (VRD-E402 only)", async () => {
    const { file, source } = readExample("wallet-transfer");
    const mutated = source.replace(
      "let toAfter = toBefore + amount",
      "let toAfter = toBefore + amount + 1",
    );
    const builtin = await compileAndCheck(mutated, file, { solver: "builtin" });
    const z3 = await compileAndCheck(mutated, file, { solver: "z3" });

    for (const res of [builtin, z3]) {
      expect(res.diagnostics.find((d) => d.code === "VRD-E401")).toBeUndefined();
      const ens = res.diagnostics.find((d) => d.code === "VRD-E402");
      expect(ens).toBeDefined();
      const ce = ens?.counterexample ?? {};
      expect(
        (ce["fromAfter"] as number) + (ce["toAfter"] as number),
      ).not.toBe((ce["fromBefore"] as number) + (ce["toBefore"] as number));
    }
  });

  it("matches on vulnerable relational org-projects (VRD-E201 + VRD-E202)", async () => {
    const { file, source } = readExample("org-projects");
    const mutated = source
      .replace(
        "membership.userId == actor.id && membership.orgId == project.orgId && membership.active",
        "membership.userId == actor.id && membership.active",
      )
      .replace(
        "db.Project.list({ orgId: membership.orgId })",
        "db.Project.list()",
      );
    const builtin = await compileAndCheck(mutated, file, { solver: "builtin" });
    const z3 = await compileAndCheck(mutated, file, { solver: "z3" });

    for (const res of [builtin, z3]) {
      const e201 = res.diagnostics.find((d) => d.code === "VRD-E201");
      const e202 = res.diagnostics.find((d) => d.code === "VRD-E202");
      expect(e201).toBeDefined();
      expect(e202).toBeDefined();
      expect(e201?.counterexample?.["membership.orgId"]).not.toBe(
        e201?.counterexample?.["project.orgId"],
      );
      expect(e201?.counterexample?.["actor.role"]).not.toBe("admin");
      expect(e202?.counterexample?.["membership.orgId"]).not.toBe(
        e202?.counterexample?.["row.orgId"],
      );
      expect(e202?.counterexample?.["actor.role"]).not.toBe("admin");
    }
  });

  it("matches on blind cross-tenant increment invariant & credit/debit policies", async () => {
    const src = `
      model Org {
        id: Id
        scanCredits: Int invariant { scanCredits >= 0 }
      }
      policy Org.debit(actor, row) {
        actor.isActive && actor.tenantId == row.id
      }
      policy Org.credit(actor, row) {
        actor.isActive
      }
      @rate_limit(max: 20, per: "1m")
      endpoint POST blindBad(actor: AuthUser, toOrgId: Id, delta: Int) -> { updated: Bool }
        effects { db.write(Org) }
        requires { actor.isActive }
      {
        return db.Org.increment(toOrgId, { scanCredits: delta })
      }
    `;
    const builtin = await compileAndCheck(src, "inc-parity.vrd", {
      solver: "builtin",
    });
    const z3 = await compileAndCheck(src, "inc-parity.vrd", { solver: "z3" });
    for (const res of [builtin, z3]) {
      expect(res.diagnostics.some((d) => d.code === "VRD-E401")).toBe(true);
      expect(res.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);
    }
  });

  it("matches on db.<Model>.findFirst read policy pass and fail", async () => {
    const passSpec = `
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
    const passBuiltin = await compileAndCheck(passSpec, "ff-pass.vrd", {
      solver: "builtin",
    });
    const passZ3 = await compileAndCheck(passSpec, "ff-pass.vrd", {
      solver: "z3",
    });
    expect(passBuiltin.diagnostics.map((d) => d.code)).toEqual(
      passZ3.diagnostics.map((d) => d.code),
    );
    expect(passBuiltin.diagnostics).toEqual([]);

    const failSpec = `
      model Doc {
        id: Id
        ownerId: Id
        slug: String
      }
      policy Doc.read(actor, doc) {
        actor.isActive && (doc.ownerId == actor.id || actor.role == "admin")
      }
      @rate_limit(max: 10, per: "1m")
      endpoint GET bySlug(actor: AuthUser, slug: String) -> Doc
        effects { db.read(Doc) }
        requires { actor.isActive }
      {
        let doc = db.Doc.findFirst({ slug: slug })
        guard doc != null else deny(404)
        return doc
      }
    `;
    const failBuiltin = await compileAndCheck(failSpec, "ff-fail.vrd", {
      solver: "builtin",
    });
    const failZ3 = await compileAndCheck(failSpec, "ff-fail.vrd", {
      solver: "z3",
    });
    expect(failBuiltin.diagnostics.map((d) => d.code)).toEqual(
      failZ3.diagnostics.map((d) => d.code),
    );
    expect(failBuiltin.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);
  });

  it("proves and rejects obligations on 40-column wide models with builtin and z3 parity", async () => {
    const strFields = Array.from({ length: 30 }, (_, i) => `  s${i}: String`).join("\n");
    const intFields = Array.from(
      { length: 10 },
      (_, i) => `  n${i}: Int invariant { n${i} >= 0 }`,
    ).join("\n");
    const wideOk = `
      model Organisation {
        id: Id
        tenantId: Id
${strFields}
${intFields}
      }
      policy Organisation.read(actor, row) {
        actor.isActive && (actor.role == "admin" || row.tenantId == actor.tenantId)
      }
      @rate_limit(max: 20, per: "1m")
      endpoint GET getOrg(actor: AuthUser, id: Id) -> { id: Id, n0: Int }
        effects { db.read(Organisation) }
        requires { actor.isActive }
      {
        let org = db.Organisation.get(id)
        guard actor.role == "admin" || org.tenantId == actor.tenantId else deny(403)
        return { id: org.id, n0: org.n0 }
      }
    `;
    const okBuiltin = await compileAndCheck(wideOk, "wide-ok.vrd", { solver: "builtin" });
    const okZ3 = await compileAndCheck(wideOk, "wide-ok.vrd", { solver: "z3" });
    expect(okBuiltin.diagnostics).toEqual([]);
    expect(okZ3.diagnostics).toEqual([]);
    expect(okBuiltin.solverUsed).toBe("builtin");
    expect(okZ3.solverUsed).toBe("z3");
    expect(summarizeClaims(okBuiltin.provedClaims)).toEqual(
      summarizeClaims(okZ3.provedClaims),
    );

    const wideBad = wideOk.replace(
      'guard actor.role == "admin" || org.tenantId == actor.tenantId else deny(403)',
      "",
    );
    const badBuiltin = await compileAndCheck(wideBad, "wide-bad.vrd", { solver: "builtin" });
    const badZ3 = await compileAndCheck(wideBad, "wide-bad.vrd", { solver: "z3" });
    expect(badBuiltin.diagnostics.map((d) => d.code)).toEqual(
      badZ3.diagnostics.map((d) => d.code),
    );
    expect(badBuiltin.diagnostics.some((d) => d.code === "VRD-E201")).toBe(true);
  });
});
