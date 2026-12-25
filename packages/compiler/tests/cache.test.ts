import { afterAll, describe, expect, it } from "vitest";
import {
  compileAndCheck,
  createVerificationCache,
  shutdownZ3,
} from "../src/index.js";

function makeSpec(opts?: {
  guardLimitA?: number;
  policyAdminRole?: string;
  predActiveCheck?: boolean;
}): string {
  const guardLimitA = opts?.guardLimitA ?? 100;
  const policyAdminRole = opts?.policyAdminRole ?? "admin";
  const predActiveCheck = opts?.predActiveCheck ?? true;

  const predBody = predActiveCheck
    ? "actor.isActive && membership.userId == actor.id && membership.orgId == orgId"
    : "membership.userId == actor.id && membership.orgId == orgId";

  return `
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
      ${predBody}
    }

    policy Project.read(actor, row, membership) {
      isOrgMember(actor, membership, row.orgId) || actor.role == "${policyAdminRole}"
    }

    endpoint GET listA(actor: AuthUser, membershipId: Id, limit: Int, offset: Int) -> List<Project>
      effects { db.read(Membership), db.read(Project) }
      requires { actor.isActive }
    {
      let membership = db.Membership.get(membershipId)
      guard isOrgMember(actor, membership, membership.orgId) else deny(403)
      guard limit >= 1 && limit <= ${guardLimitA} else deny(400)
      guard offset >= 0 else deny(400)
      return db.Project.list({ orgId: membership.orgId }, { limit: limit, offset: offset })
    }

    endpoint GET getB(actor: AuthUser, projectId: Id, membershipId: Id) -> { id: Id, name: String }
      effects { db.read(Membership), db.read(Project) }
      requires { actor.isActive }
    {
      let project = db.Project.get(projectId)
      let membership = db.Membership.get(membershipId)
      guard isOrgMember(actor, membership, project.orgId) || actor.role == "${policyAdminRole}" else deny(403)
      return { id: project.id, name: project.name }
    }
  `;
}

afterAll(async () => {
  await shutdownZ3();
});

describe("verification cache", () => {
  it("hits 100% of endpoints on unchanged rerun and returns identical results", async () => {
    const cache = createVerificationCache();
    const source = makeSpec();

    const first = await compileAndCheck(source, "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(first.diagnostics).toEqual([]);
    expect(first.cacheStats).toEqual({ hits: 0, misses: 2 });

    const second = await compileAndCheck(source, "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(second.cacheStats).toEqual({ hits: 2, misses: 0 });
    expect(second.diagnostics).toEqual(first.diagnostics);
    expect(second.provedClaims).toEqual(first.provedClaims);
    expect(cache.stats()).toEqual({ hits: 2, misses: 2, entries: 2 });
  });

  it("only invalidates the edited endpoint when another endpoint is unchanged", async () => {
    const cache = createVerificationCache();

    const first = await compileAndCheck(makeSpec({ guardLimitA: 100 }), "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(first.diagnostics).toEqual([]);
    expect(first.cacheStats).toEqual({ hits: 0, misses: 2 });

    const second = await compileAndCheck(makeSpec({ guardLimitA: 50 }), "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(second.diagnostics).toEqual([]);
    expect(second.cacheStats).toEqual({ hits: 1, misses: 1 });
  });

  it("invalidates all endpoints when a shared policy changes", async () => {
    const cache = createVerificationCache();

    const first = await compileAndCheck(
      makeSpec({ policyAdminRole: "admin" }),
      "cache.vrd",
      { solver: "builtin", cache },
    );
    expect(first.diagnostics).toEqual([]);
    expect(first.cacheStats).toEqual({ hits: 0, misses: 2 });

    const second = await compileAndCheck(
      makeSpec({ policyAdminRole: "superadmin" }),
      "cache.vrd",
      { solver: "builtin", cache },
    );
    expect(second.diagnostics).toEqual([]);
    expect(second.cacheStats).toEqual({ hits: 0, misses: 2 });
  });

  it("invalidates all endpoints when a shared pred changes", async () => {
    const cache = createVerificationCache();

    const first = await compileAndCheck(
      makeSpec({ predActiveCheck: true }),
      "cache.vrd",
      { solver: "builtin", cache },
    );
    expect(first.diagnostics).toEqual([]);
    expect(first.cacheStats).toEqual({ hits: 0, misses: 2 });

    const second = await compileAndCheck(
      makeSpec({ predActiveCheck: false }),
      "cache.vrd",
      { solver: "builtin", cache },
    );
    expect(second.diagnostics).toEqual([]);
    expect(second.cacheStats).toEqual({ hits: 0, misses: 2 });
  });

  it("includes solver mode in the cache key", async () => {
    const cache = createVerificationCache();
    const source = makeSpec();

    const builtinRun = await compileAndCheck(source, "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(builtinRun.diagnostics).toEqual([]);
    expect(builtinRun.cacheStats).toEqual({ hits: 0, misses: 2 });

    const z3Run = await compileAndCheck(source, "cache.vrd", {
      solver: "z3",
      cache,
    });
    expect(z3Run.diagnostics).toEqual([]);
    expect(z3Run.cacheStats).toEqual({ hits: 0, misses: 2 });
    expect(z3Run.solverUsed).toBe("z3");
  });

  it("hits cache and rebases provedClaims spans when lines shift above a passing endpoint", async () => {
    const cache = createVerificationCache();
    const base = makeSpec();
    const shifted = `\n\n\n\n${base}`;

    const first = await compileAndCheck(base, "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(first.diagnostics).toEqual([]);
    expect(first.provedClaims.length).toBeGreaterThan(0);

    const second = await compileAndCheck(shifted, "cache.vrd", {
      solver: "builtin",
      cache,
    });
    expect(second.diagnostics).toEqual([]);
    expect(second.cacheStats).toEqual({ hits: 2, misses: 0 });
    expect(second.provedClaims).toHaveLength(first.provedClaims.length);
    for (let i = 0; i < first.provedClaims.length; i += 1) {
      expect(second.provedClaims[i]?.span.startLine).toBe(
        first.provedClaims[i]!.span.startLine + 4,
      );
      expect(second.provedClaims[i]?.span.endLine).toBe(
        first.provedClaims[i]!.span.endLine + 4,
      );
    }
  });

  it("re-verifies failing endpoints on span shift to report exact line numbers", async () => {
    const cache = createVerificationCache();
    const base = `model Ticket {
  id: Id
  ownerId: Id
  title: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint GET getTicket(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  return { id: ticket.id, title: ticket.title }
}
`;
    const shifted = `\n\n\n${base}`;

    const first = await compileAndCheck(base, "fail.vrd", {
      solver: "builtin",
      cache,
    });
    const firstDiag = first.diagnostics.find((d) => d.code === "VRD-E201");
    expect(firstDiag).toBeDefined();
    expect(first.cacheStats).toEqual({ hits: 0, misses: 1 });

    const second = await compileAndCheck(shifted, "fail.vrd", {
      solver: "builtin",
      cache,
    });
    const secondDiag = second.diagnostics.find((d) => d.code === "VRD-E201");
    expect(secondDiag).toBeDefined();
    expect(second.cacheStats).toEqual({ hits: 0, misses: 1 });
    expect(secondDiag?.span.startLine).toBe(firstDiag!.span.startLine + 3);
    expect(secondDiag?.span.endLine).toBe(firstDiag!.span.endLine + 3);

    const third = await compileAndCheck(shifted, "fail.vrd", {
      solver: "builtin",
      cache,
    });
    const thirdDiag = third.diagnostics.find((d) => d.code === "VRD-E201");
    expect(third.cacheStats).toEqual({ hits: 1, misses: 0 });
    expect(thirdDiag?.span.startLine).toBe(secondDiag!.span.startLine);
    expect(thirdDiag?.span.endLine).toBe(secondDiag!.span.endLine);
  });
});
