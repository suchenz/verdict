import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Arith, Bool, Context } from "z3-solver";
import {
  compileAndCheck,
  evalSmtExpr,
  shutdownZ3,
  solveLight,
  type SmtExpr,
  type SmtSort,
  type SmtVar,
} from "../src/index.js";
import { getZ3 } from "../src/z3.js";

type FuzzCtx = Context<"verdict-fuzz">;
type Z3Val =
  | { kind: "int"; expr: Arith<"verdict-fuzz"> }
  | { kind: "bool"; expr: Bool<"verdict-fuzz"> };

interface FuzzCase {
  family: string;
  index: number;
  vars: SmtVar[];
  assertions: SmtExpr[];
}

interface FamilyStats {
  total: number;
  lightSat: number;
  lightUnsat: number;
  lightUnknown: number;
  z3Sat: number;
  z3Unsat: number;
  z3Unknown: number;
  exactMatches: number;
  lightUnknownResolvedByZ3: number;
}

const Z3_TIMEOUT_MS = 5000;
const SEED = 0x5eed_f00d;

// Deterministic Mulberry32 PRNG
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  const item = items[randInt(rng, 0, items.length - 1)];
  if (item === undefined) {
    throw new Error("Cannot pick from empty array");
  }
  return item;
}

function chance(rng: () => number, probability: number): boolean {
  return rng() < probability;
}

// AST builder helpers
const intLit = (value: number): SmtExpr => ({ kind: "intLit", value });
const boolLit = (value: boolean): SmtExpr => ({ kind: "boolLit", value });
const vExpr = (v: SmtVar): SmtExpr => ({ kind: "var", name: v.name, sort: v.sort });
const not = (operand: SmtExpr): SmtExpr => ({ kind: "not", operand });
const and = (operands: SmtExpr[]): SmtExpr => ({ kind: "and", operands });
const or = (operands: SmtExpr[]): SmtExpr => ({ kind: "or", operands });
const eq = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "eq", left, right });
const neq = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "neq", left, right });
const lt = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "lt", left, right });
const lte = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "lte", left, right });
const gt = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "gt", left, right });
const gte = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "gte", left, right });
const add = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "add", left, right });
const sub = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "sub", left, right });
const mul = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "mul", left, right });
const div = (left: SmtExpr, right: SmtExpr): SmtExpr => ({ kind: "div", left, right });
const neg = (expr: SmtExpr): SmtExpr => sub(intLit(0), expr);

type NumRelOp = "eq" | "neq" | "lt" | "lte" | "gt" | "gte";
const NUM_REL_OPS: readonly NumRelOp[] = ["eq", "neq", "lt", "lte", "gt", "gte"];

function numRel(op: NumRelOp, left: SmtExpr, right: SmtExpr): SmtExpr {
  switch (op) {
    case "eq":
      return eq(left, right);
    case "neq":
      return neq(left, right);
    case "lt":
      return lt(left, right);
    case "lte":
      return lte(left, right);
    case "gt":
      return gt(left, right);
    case "gte":
      return gte(left, right);
  }
}

function makeVars(prefix: string, count: number, sort: SmtSort): SmtVar[] {
  const out: SmtVar[] = [];
  for (let i = 0; i < count; i += 1) {
    out.push({ name: `${prefix}${i}`, sort });
  }
  return out;
}

function buildLinearExpr(
  rng: () => number,
  numVars: readonly SmtVar[],
  coeffMin = -5,
  coeffMax = 5,
  constMin = -10,
  constMax = 10,
): SmtExpr {
  const termCount = randInt(rng, 1, Math.min(4, numVars.length));
  let expr: SmtExpr | undefined;

  for (let t = 0; t < termCount; t += 1) {
    const variable = pick(rng, numVars);
    const coeff = randInt(rng, coeffMin, coeffMax);
    let term: SmtExpr;
    if (coeff === 1) {
      term = vExpr(variable);
    } else if (coeff === -1) {
      term = chance(rng, 0.5)
        ? neg(vExpr(variable))
        : mul(intLit(-1), vExpr(variable));
    } else {
      term = chance(rng, 0.5)
        ? mul(intLit(coeff), vExpr(variable))
        : mul(vExpr(variable), intLit(coeff));
    }
    if (expr === undefined) {
      expr = term;
    } else {
      expr = chance(rng, 0.5) ? add(expr, term) : sub(expr, term);
    }
  }

  const c = randInt(rng, constMin, constMax);
  const base = expr ?? intLit(0);
  if (c === 0) {
    return chance(rng, 0.2) ? add(base, intLit(0)) : base;
  }
  return chance(rng, 0.5) ? add(base, intLit(c)) : sub(base, intLit(-c));
}

function buildLinearRel(
  rng: () => number,
  numVars: readonly SmtVar[],
  coeffMin = -5,
  coeffMax = 5,
  constMin = -10,
  constMax = 10,
): SmtExpr {
  const op = pick(rng, NUM_REL_OPS);
  const left = buildLinearExpr(rng, numVars, coeffMin, coeffMax, constMin, constMax);
  const right = chance(rng, 0.4)
    ? intLit(randInt(rng, constMin, constMax))
    : buildLinearExpr(rng, numVars, coeffMin, coeffMax, constMin, constMax);
  return numRel(op, left, right);
}

// Family 1: Pure QF_LIA (100 formulas)
function generatePureLia(rng: () => number, count: number): FuzzCase[] {
  const cases: FuzzCase[] = [];
  for (let i = 0; i < count; i += 1) {
    const varCount = randInt(rng, 2, 6);
    const vars = makeVars("x", varCount, "int");
    const assertionCount = randInt(rng, 1, 6);
    const assertions: SmtExpr[] = [];
    for (let a = 0; a < assertionCount; a += 1) {
      let rel = buildLinearRel(rng, vars, -6, 6, -12, 12);
      if (chance(rng, 0.15)) {
        rel = not(rel);
      }
      assertions.push(rel);
    }
    cases.push({ family: "pure-qf-lia", index: i, vars, assertions });
  }
  return cases;
}

// Family 2: Mixed QF_LIA + bool (80 formulas)
function buildMixedBoolExpr(
  rng: () => number,
  numVars: readonly SmtVar[],
  boolVars: readonly SmtVar[],
  depth: number,
): SmtExpr {
  if (depth <= 0) {
    if (boolVars.length > 0 && chance(rng, 0.5)) {
      const b1 = vExpr(pick(rng, boolVars));
      if (chance(rng, 0.35)) {
        const b2 = chance(rng, 0.2) ? boolLit(chance(rng, 0.5)) : vExpr(pick(rng, boolVars));
        return chance(rng, 0.5) ? eq(b1, b2) : neq(b1, b2);
      }
      return chance(rng, 0.5) ? b1 : not(b1);
    }
    return buildLinearRel(rng, numVars, -4, 4, -8, 8);
  }

  const choice = randInt(rng, 0, 5);
  switch (choice) {
    case 0:
      return not(buildMixedBoolExpr(rng, numVars, boolVars, depth - 1));
    case 1: {
      const n = randInt(rng, 2, 3);
      const ops: SmtExpr[] = [];
      for (let i = 0; i < n; i += 1) {
        ops.push(buildMixedBoolExpr(rng, numVars, boolVars, depth - 1));
      }
      return and(ops);
    }
    case 2: {
      const n = randInt(rng, 2, 3);
      const ops: SmtExpr[] = [];
      for (let i = 0; i < n; i += 1) {
        ops.push(buildMixedBoolExpr(rng, numVars, boolVars, depth - 1));
      }
      return or(ops);
    }
    case 3:
      return eq(
        buildMixedBoolExpr(rng, numVars, boolVars, depth - 1),
        buildMixedBoolExpr(rng, numVars, boolVars, depth - 1),
      );
    case 4:
      return neq(
        buildMixedBoolExpr(rng, numVars, boolVars, depth - 1),
        buildMixedBoolExpr(rng, numVars, boolVars, depth - 1),
      );
    default:
      return buildLinearRel(rng, numVars, -4, 4, -8, 8);
  }
}

function generateMixedBoolLia(rng: () => number, count: number): FuzzCase[] {
  const cases: FuzzCase[] = [];
  for (let i = 0; i < count; i += 1) {
    const intVars = makeVars("i", randInt(rng, 1, 4), "int");
    const boolVars = makeVars("b", randInt(rng, 1, 3), "bool");
    const vars = [...intVars, ...boolVars];
    const assertionCount = randInt(rng, 1, 4);
    const assertions: SmtExpr[] = [];
    for (let a = 0; a < assertionCount; a += 1) {
      assertions.push(buildMixedBoolExpr(rng, intVars, boolVars, randInt(rng, 1, 2)));
    }
    cases.push({ family: "mixed-lia-bool", index: i, vars, assertions });
  }
  return cases;
}

// Family 3: Mixed string (>= 0) + int + bool mimicking Verdict policies/guards/state machines (60 formulas)
function generateVerdictPolicies(rng: () => number, count: number): FuzzCase[] {
  const cases: FuzzCase[] = [];
  for (let i = 0; i < count; i += 1) {
    const actorId: SmtVar = { name: "actor.id", sort: "int" };
    const ownerId: SmtVar = { name: "row.ownerId", sort: "int" };
    const actorRole: SmtVar = { name: "actor.role", sort: "string" };
    const rowState: SmtVar = { name: "row.state", sort: "string" };
    const nextState: SmtVar = { name: "next.state", sort: "string" };
    const orgId: SmtVar = { name: "org.id", sort: "string" };
    const balance: SmtVar = { name: "balance", sort: "int" };
    const amount: SmtVar = { name: "amount", sort: "int" };
    const after: SmtVar = { name: "after", sort: "int" };
    const isActive: SmtVar = { name: "actor.isActive", sort: "bool" };
    const isDeleted: SmtVar = { name: "row.isDeleted", sort: "bool" };

    const vars: SmtVar[] = [
      actorId,
      ownerId,
      actorRole,
      rowState,
      nextState,
      orgId,
      balance,
      amount,
      after,
      isActive,
      isDeleted,
    ];
    const numVars = [actorId, ownerId, actorRole, rowState, nextState, orgId, balance, amount, after];
    const boolVars = [isActive, isDeleted];
    const assertions: SmtExpr[] = [];

    const archetype = i % 3;
    if (archetype === 0) {
      // Policy / RBAC guard negation check
      const adminRole = randInt(rng, 1, 3);
      const policy = and([
        vExpr(isActive),
        or([
          eq(vExpr(actorId), vExpr(ownerId)),
          eq(vExpr(actorRole), intLit(adminRole)),
        ]),
      ]);
      assertions.push(chance(rng, 0.5) ? policy : not(policy));
      assertions.push(
        chance(rng, 0.5)
          ? gte(vExpr(actorRole), intLit(randInt(rng, -2, 3)))
          : lt(vExpr(actorRole), intLit(randInt(rng, -1, 4))),
      );
      if (chance(rng, 0.6)) {
        assertions.push(
          chance(rng, 0.5)
            ? eq(vExpr(orgId), intLit(randInt(rng, -1, 5)))
            : neq(vExpr(orgId), intLit(randInt(rng, 0, 5))),
        );
      }
    } else if (archetype === 1) {
      // Wallet / balance invariant check
      assertions.push(gte(vExpr(balance), intLit(randInt(rng, -5, 10))));
      assertions.push(
        chance(rng, 0.5)
          ? gt(vExpr(amount), intLit(0))
          : gte(vExpr(amount), intLit(randInt(rng, -2, 5))),
      );
      assertions.push(eq(vExpr(after), sub(vExpr(balance), vExpr(amount))));
      if (chance(rng, 0.5)) {
        assertions.push(gte(vExpr(balance), vExpr(amount)));
      }
      assertions.push(
        chance(rng, 0.6)
          ? lt(vExpr(after), intLit(randInt(rng, -3, 3)))
          : gte(vExpr(after), intLit(0)),
      );
    } else {
      // State machine transition guard
      const s0 = randInt(rng, 0, 2);
      const s1 = s0 + 1;
      const s2 = s1 + 1;
      assertions.push(
        or([
          eq(vExpr(rowState), intLit(s0)),
          eq(vExpr(rowState), intLit(s1)),
          eq(vExpr(rowState), intLit(s2)),
        ]),
      );
      assertions.push(
        chance(rng, 0.5)
          ? and([eq(vExpr(rowState), intLit(s0)), eq(vExpr(nextState), intLit(s1))])
          : and([eq(vExpr(rowState), intLit(s2)), eq(vExpr(nextState), intLit(s0))]),
      );
      assertions.push(chance(rng, 0.5) ? not(vExpr(isDeleted)) : eq(vExpr(isActive), not(vExpr(isDeleted))));
    }

    // Add 0-2 extra random policy constraints
    const extras = randInt(rng, 0, 2);
    for (let e = 0; e < extras; e += 1) {
      assertions.push(buildMixedBoolExpr(rng, numVars, boolVars, 1));
    }

    cases.push({ family: "verdict-policies", index: i, vars, assertions });
  }
  return cases;
}

// Family 4: Edge-case arithmetic (40 formulas)
function generateEdgeCases(rng: () => number, count: number): FuzzCase[] {
  const cases: FuzzCase[] = [];
  const x: SmtVar = { name: "x", sort: "int" };
  const y: SmtVar = { name: "y", sort: "int" };
  const z: SmtVar = { name: "z", sort: "int" };
  const s: SmtVar = { name: "s", sort: "string" };
  const unusedInt: SmtVar = { name: "unused_i", sort: "int" };
  const unusedStr: SmtVar = { name: "unused_s", sort: "string" };
  const unusedBool: SmtVar = { name: "unused_b", sort: "bool" };
  const b: SmtVar = { name: "b", sort: "bool" };

  const fixed: Array<{ vars: SmtVar[]; assertions: SmtExpr[] }> = [
    // Tight integer gaps
    { vars: [x], assertions: [eq(mul(intLit(2), vExpr(x)), intLit(1))] },
    { vars: [x], assertions: [gte(mul(intLit(3), vExpr(x)), intLit(1)), lte(mul(intLit(3), vExpr(x)), intLit(2))] },
    { vars: [x, y], assertions: [eq(add(mul(intLit(4), vExpr(x)), mul(intLit(2), vExpr(y))), intLit(1))] },
    { vars: [x, y], assertions: [eq(sub(mul(intLit(6), vExpr(x)), mul(intLit(9), vExpr(y))), intLit(4))] },
    { vars: [x], assertions: [gt(mul(intLit(5), vExpr(x)), intLit(1)), lt(mul(intLit(5), vExpr(x)), intLit(4))] },
    // Tautologies
    { vars: [x, b], assertions: [eq(vExpr(x), vExpr(x)), or([vExpr(b), not(vExpr(b))])] },
    { vars: [x], assertions: [gte(vExpr(x), vExpr(x)), boolLit(true)] },
    { vars: [x], assertions: [and([]), not(or([]))] },
    // Contradictions
    { vars: [x], assertions: [neq(vExpr(x), vExpr(x))] },
    { vars: [b], assertions: [and([vExpr(b), not(vExpr(b))])] },
    { vars: [x], assertions: [gt(intLit(0), intLit(0))] },
    { vars: [s], assertions: [lt(vExpr(s), intLit(0))] },
    // Shadowed / unmentioned declared vars
    { vars: [x, unusedInt, unusedStr, unusedBool], assertions: [eq(vExpr(x), intLit(7))] },
    { vars: [unusedInt, unusedStr, unusedBool], assertions: [] },
    { vars: [unusedInt, unusedStr, unusedBool], assertions: [boolLit(true)] },
    { vars: [unusedInt, unusedStr, unusedBool], assertions: [boolLit(false)] },
    // Unary negation chains
    { vars: [x, y], assertions: [eq(neg(neg(vExpr(x))), vExpr(y)), lt(neg(vExpr(x)), intLit(-5)), gt(vExpr(y), intLit(3))] },
    { vars: [x, y], assertions: [eq(neg(sub(vExpr(x), vExpr(y))), intLit(3)), eq(vExpr(x), intLit(10))] },
    // Large coefficients
    { vars: [x], assertions: [eq(mul(intLit(1_000_000_007), vExpr(x)), intLit(2_000_000_014))] },
    { vars: [x, y], assertions: [gte(mul(intLit(1_000_000), vExpr(x)), intLit(1)), lte(mul(intLit(1_000_000), vExpr(x)), intLit(999_999))] },
    { vars: [x, y], assertions: [eq(add(mul(intLit(100_000), vExpr(x)), mul(intLit(200_000), vExpr(y))), intLit(150_000))] },
    { vars: [x], assertions: [gte(vExpr(x), intLit(1_000_000_000)), lte(vExpr(x), intLit(1_000_000_002)), neq(vExpr(x), intLit(1_000_000_001))] },
    { vars: [x], assertions: [eq(mul(intLit(-1_000_000), vExpr(x)), intLit(3_000_000))] },
    { vars: [x, y], assertions: [gt(mul(intLit(2), vExpr(x)), mul(intLit(3), vExpr(y))), lt(mul(intLit(2), vExpr(x)), add(mul(intLit(3), vExpr(y)), intLit(1)))] },
  ];

  for (let i = 0; i < fixed.length && i < count; i += 1) {
    const f = fixed[i];
    if (f !== undefined) {
      cases.push({ family: "edge-cases", index: i, vars: f.vars, assertions: f.assertions });
    }
  }

  // Fill remaining edge cases with randomized large-coeff / tight-gap / negation formulas
  const pool = [x, y, z, s, unusedInt, unusedStr];
  for (let i = cases.length; i < count; i += 1) {
    const kind = i % 3;
    if (kind === 0) {
      // Large coefficients
      const a = randInt(rng, 100_000, 1_000_000) * (chance(rng, 0.5) ? 1 : -1);
      const c = randInt(rng, 100_000, 1_000_000) * (chance(rng, 0.5) ? 1 : -1);
      const r = randInt(rng, -5_000_000, 5_000_000);
      const assertions: SmtExpr[] = [
        numRel(pick(rng, NUM_REL_OPS), add(mul(intLit(a), vExpr(x)), mul(intLit(c), vExpr(y))), intLit(r)),
      ];
      if (chance(rng, 0.7)) {
        assertions.push(gte(vExpr(x), intLit(-100)), lte(vExpr(x), intLit(100)));
      }
      cases.push({ family: "edge-cases", index: i, vars: [x, y, unusedStr], assertions });
    } else if (kind === 1) {
      // Tight integer gap with random prime/composite multipliers
      const k = pick(rng, [2, 3, 4, 5, 6, 7, 11]);
      const lo = randInt(rng, -5, 5) * k + 1;
      const hi = lo + randInt(rng, 0, Math.max(0, k - 2));
      const assertions: SmtExpr[] = [
        gte(mul(intLit(k), vExpr(x)), intLit(lo)),
        lte(mul(intLit(k), vExpr(x)), intLit(hi)),
      ];
      if (chance(rng, 0.5)) {
        assertions.push(eq(vExpr(y), neg(vExpr(x))));
      }
      cases.push({ family: "edge-cases", index: i, vars: [x, y, unusedBool], assertions });
    } else {
      // Unary negation & unmentioned string/int vars
      const rel1 = buildLinearRel(rng, [x, y, z], -3, 3, -5, 5);
      const assertions: SmtExpr[] = [
        eq(neg(vExpr(x)), add(neg(vExpr(y)), intLit(randInt(rng, -4, 4)))),
        rel1,
      ];
      if (chance(rng, 0.5)) {
        assertions.push(gte(vExpr(s), neg(intLit(randInt(rng, 0, 5)))));
      }
      cases.push({ family: "edge-cases", index: i, vars: pool, assertions });
    }
  }

  return cases;
}

// Family 5: Non-linear & high-branching OR (20 formulas)
function generateNonlinearAndBranchy(rng: () => number, count: number): FuzzCase[] {
  const cases: FuzzCase[] = [];
  const x: SmtVar = { name: "x", sort: "int" };
  const y: SmtVar = { name: "y", sort: "int" };
  const z: SmtVar = { name: "z", sort: "int" };

  const fixed: Array<{ vars: SmtVar[]; assertions: SmtExpr[] }> = [
    // Mul of two vars
    { vars: [x, y], assertions: [eq(mul(vExpr(x), vExpr(y)), intLit(6))] },
    { vars: [x], assertions: [lt(mul(vExpr(x), vExpr(x)), intLit(0))] },
    { vars: [x], assertions: [gte(mul(vExpr(x), vExpr(x)), intLit(0))] },
    { vars: [x, y], assertions: [gt(mul(vExpr(x), vExpr(y)), intLit(10)), lt(vExpr(x), intLit(0)), gt(vExpr(y), intLit(0))] },
    // Div by constant
    { vars: [x], assertions: [eq(div(vExpr(x), intLit(2)), intLit(3))] },
    { vars: [x], assertions: [eq(div(vExpr(x), intLit(-3)), intLit(2))] },
    // Div by var
    { vars: [x, y], assertions: [gt(vExpr(y), intLit(0)), eq(div(vExpr(x), vExpr(y)), intLit(2))] },
    { vars: [x, y], assertions: [neq(vExpr(y), intLit(0)), lt(div(vExpr(x), vExpr(y)), intLit(5))] },
    // Div-by-zero edge
    { vars: [x], assertions: [eq(div(vExpr(x), intLit(0)), intLit(1))] },
    { vars: [x, y], assertions: [eq(vExpr(y), intLit(0)), eq(div(vExpr(x), vExpr(y)), intLit(42))] },
    // Mixed linear + non-linear OR (one branch linear sat, one non-linear)
    { vars: [x, y], assertions: [or([eq(vExpr(x), intLit(5)), eq(mul(vExpr(x), vExpr(y)), intLit(12))])] },
    // Mixed non-linear with linear contradiction in another conjunct
    { vars: [x, y], assertions: [eq(mul(vExpr(x), vExpr(y)), intLit(6)), gt(vExpr(x), intLit(10)), lt(vExpr(x), intLit(5))] },
  ];

  for (let i = 0; i < fixed.length && i < count; i += 1) {
    const f = fixed[i];
    if (f !== undefined) {
      cases.push({ family: "nonlinear-branchy", index: i, vars: f.vars, assertions: f.assertions });
    }
  }

  // High-branching OR formulas (> MAX_BRANCHES = 64)
  for (let i = cases.length; i < count; i += 1) {
    const bools = makeVars("p", 8, "bool");
    const assertions: SmtExpr[] = [];
    if (i % 2 === 0) {
      // 2^7 = 128 branches: conjunction of 7 ORs with last conjunct contradictory on ints
      for (let k = 0; k < 7; k += 1) {
        const bk = bools[k];
        const bkNext = bools[k + 1];
        if (bk !== undefined && bkNext !== undefined) {
          assertions.push(or([vExpr(bk), not(vExpr(bkNext))]));
        }
      }
      assertions.push(gt(vExpr(x), intLit(10)), lt(vExpr(x), intLit(5)));
      cases.push({ family: "nonlinear-branchy", index: i, vars: [x, ...bools], assertions });
    } else {
      // 2^8 = 256 branches with random linear leaves
      for (let k = 0; k < 8; k += 1) {
        assertions.push(
          or([
            buildLinearRel(rng, [x, y, z], -2, 2, -3, 3),
            buildLinearRel(rng, [x, y, z], -2, 2, -3, 3),
          ]),
        );
      }
      cases.push({ family: "nonlinear-branchy", index: i, vars: [x, y, z], assertions });
    }
  }

  return cases;
}

function toZ3Expr(
  ctx: FuzzCtx,
  expr: SmtExpr,
  z3Vars: ReadonlyMap<string, Z3Val>,
): Z3Val | undefined {
  switch (expr.kind) {
    case "intLit":
      return { kind: "int", expr: ctx.Int.val(BigInt(expr.value)) };
    case "boolLit":
      return { kind: "bool", expr: ctx.Bool.val(expr.value) };
    case "var":
      return z3Vars.get(expr.name);
    case "not": {
      const inner = toZ3Expr(ctx, expr.operand, z3Vars);
      if (inner === undefined || inner.kind !== "bool") {
        return undefined;
      }
      return { kind: "bool", expr: ctx.Not(inner.expr) };
    }
    case "and": {
      if (expr.operands.length === 0) {
        return { kind: "bool", expr: ctx.Bool.val(true) };
      }
      const ops: Bool<"verdict-fuzz">[] = [];
      for (const op of expr.operands) {
        const val = toZ3Expr(ctx, op, z3Vars);
        if (val === undefined || val.kind !== "bool") {
          return undefined;
        }
        ops.push(val.expr);
      }
      return { kind: "bool", expr: ctx.And(...ops) };
    }
    case "or": {
      if (expr.operands.length === 0) {
        return { kind: "bool", expr: ctx.Bool.val(false) };
      }
      const ops: Bool<"verdict-fuzz">[] = [];
      for (const op of expr.operands) {
        const val = toZ3Expr(ctx, op, z3Vars);
        if (val === undefined || val.kind !== "bool") {
          return undefined;
        }
        ops.push(val.expr);
      }
      return { kind: "bool", expr: ctx.Or(...ops) };
    }
    case "eq":
    case "neq": {
      const l = toZ3Expr(ctx, expr.left, z3Vars);
      const r = toZ3Expr(ctx, expr.right, z3Vars);
      if (l === undefined || r === undefined || l.kind !== r.kind) {
        return undefined;
      }
      if (l.kind === "bool" && r.kind === "bool") {
        return { kind: "bool", expr: expr.kind === "eq" ? l.expr.eq(r.expr) : l.expr.neq(r.expr) };
      }
      if (l.kind === "int" && r.kind === "int") {
        return { kind: "bool", expr: expr.kind === "eq" ? l.expr.eq(r.expr) : l.expr.neq(r.expr) };
      }
      return undefined;
    }
    case "lt":
    case "lte":
    case "gt":
    case "gte": {
      const l = toZ3Expr(ctx, expr.left, z3Vars);
      const r = toZ3Expr(ctx, expr.right, z3Vars);
      if (l === undefined || r === undefined || l.kind !== "int" || r.kind !== "int") {
        return undefined;
      }
      switch (expr.kind) {
        case "lt":
          return { kind: "bool", expr: l.expr.lt(r.expr) };
        case "lte":
          return { kind: "bool", expr: l.expr.le(r.expr) };
        case "gt":
          return { kind: "bool", expr: l.expr.gt(r.expr) };
        case "gte":
          return { kind: "bool", expr: l.expr.ge(r.expr) };
      }
    }
    case "add":
    case "sub":
    case "mul":
    case "div": {
      const l = toZ3Expr(ctx, expr.left, z3Vars);
      const r = toZ3Expr(ctx, expr.right, z3Vars);
      if (l === undefined || r === undefined || l.kind !== "int" || r.kind !== "int") {
        return undefined;
      }
      switch (expr.kind) {
        case "add":
          return { kind: "int", expr: l.expr.add(r.expr) };
        case "sub":
          return { kind: "int", expr: l.expr.sub(r.expr) };
        case "mul":
          return { kind: "int", expr: l.expr.mul(r.expr) };
        case "div":
          return { kind: "int", expr: l.expr.div(r.expr) };
      }
    }
  }
}

async function checkWithZ3(
  ctx: FuzzCtx,
  vars: readonly SmtVar[],
  assertions: readonly SmtExpr[],
): Promise<"sat" | "unsat" | "unknown"> {
  const solver = new ctx.Solver();
  solver.set("timeout", Z3_TIMEOUT_MS);
  const z3Vars = new Map<string, Z3Val>();

  for (const v of vars) {
    if (v.sort === "bool") {
      z3Vars.set(v.name, { kind: "bool", expr: ctx.Bool.const(v.name) });
    } else {
      const expr = ctx.Int.const(v.name);
      z3Vars.set(v.name, { kind: "int", expr });
      if (v.sort === "string") {
        solver.add(expr.ge(0));
      }
    }
  }

  for (const a of assertions) {
    const z3Expr = toZ3Expr(ctx, a, z3Vars);
    if (z3Expr === undefined || z3Expr.kind !== "bool") {
      throw new Error(`Failed to translate assertion to Z3: ${JSON.stringify(a)}`);
    }
    solver.add(z3Expr.expr);
  }

  return solver.check();
}

function createStats(): FamilyStats {
  return {
    total: 0,
    lightSat: 0,
    lightUnsat: 0,
    lightUnknown: 0,
    z3Sat: 0,
    z3Unsat: 0,
    z3Unknown: 0,
    exactMatches: 0,
    lightUnknownResolvedByZ3: 0,
  };
}

function formatStats(name: string, s: FamilyStats): string {
  return (
    `${name} (n=${s.total}): ` +
    `light[sat=${s.lightSat}, unsat=${s.lightUnsat}, unknown=${s.lightUnknown}] ` +
    `z3[sat=${s.z3Sat}, unsat=${s.z3Unsat}, unknown=${s.z3Unknown}] ` +
    `exact=${s.exactMatches} lightUnknownResolvedByZ3=${s.lightUnknownResolvedByZ3}`
  );
}

describe("redteam property-based fuzz: solveLight vs Z3", () => {
  let ctx: FuzzCtx;
  const statsByFamily = new Map<string, FamilyStats>();
  const totalStats = createStats();

  const rng = createRng(SEED);
  const families: Array<{ name: string; cases: FuzzCase[] }> = [
    { name: "pure-qf-lia", cases: generatePureLia(rng, 100) },
    { name: "mixed-lia-bool", cases: generateMixedBoolLia(rng, 80) },
    { name: "verdict-policies", cases: generateVerdictPolicies(rng, 60) },
    { name: "edge-cases", cases: generateEdgeCases(rng, 40) },
    { name: "nonlinear-branchy", cases: generateNonlinearAndBranchy(rng, 20) },
  ];

  beforeAll(async () => {
    const api = await getZ3();
    ctx = new api.Context("verdict-fuzz");
  }, 30_000);

  afterAll(async () => {
    console.log("\n=== redteam-fuzz summary (seed=0x" + SEED.toString(16) + ") ===");
    for (const [name, s] of statsByFamily) {
      console.log(formatStats(name, s));
    }
    console.log(formatStats("TOTAL", totalStats));
    await shutdownZ3();
  });

  for (const fam of families) {
    it(
      `satisfies soundness invariants across ${fam.cases.length} ${fam.name} formulas`,
      async () => {
        const stats = createStats();
        statsByFamily.set(fam.name, stats);

        for (const fc of fcList(fam.cases)) {
          const light = solveLight(fc.vars, fc.assertions);
          const z3 = await checkWithZ3(ctx, fc.vars, fc.assertions);

          stats.total += 1;
          totalStats.total += 1;

          if (light.status === "sat") {
            stats.lightSat += 1;
            totalStats.lightSat += 1;
          } else if (light.status === "unsat") {
            stats.lightUnsat += 1;
            totalStats.lightUnsat += 1;
          } else {
            stats.lightUnknown += 1;
            totalStats.lightUnknown += 1;
          }

          if (z3 === "sat") {
            stats.z3Sat += 1;
            totalStats.z3Sat += 1;
          } else if (z3 === "unsat") {
            stats.z3Unsat += 1;
            totalStats.z3Unsat += 1;
          } else {
            stats.z3Unknown += 1;
            totalStats.z3Unknown += 1;
          }

          if (light.status === z3) {
            stats.exactMatches += 1;
            totalStats.exactMatches += 1;
          }
          if (light.status === "unknown" && (z3 === "sat" || z3 === "unsat")) {
            stats.lightUnknownResolvedByZ3 += 1;
            totalStats.lightUnknownResolvedByZ3 += 1;
          }

          const label = `${fc.family}#${fc.index} vars=${JSON.stringify(fc.vars)} assertions=${JSON.stringify(fc.assertions)} light=${JSON.stringify(light)} z3=${z3}`;

          // Soundness invariant 1: zero false unsat
          if (light.status === "unsat") {
            expect(z3, `FALSE UNSAT on ${label}`).not.toBe("sat");
          }

          // Soundness invariant 2: zero false sat + model validity + string >= 0
          if (light.status === "sat") {
            expect(z3, `FALSE SAT on ${label}`).not.toBe("unsat");
            for (const a of fc.assertions) {
              expect(
                evalSmtExpr(a, light.model),
                `INVALID MODEL on ${label} for assertion=${JSON.stringify(a)}`,
              ).toBe(true);
            }
            for (const v of fc.vars) {
              if (v.sort === "string") {
                const val = light.model[v.name];
                expect(
                  typeof val === "number" && val >= 0,
                  `NEGATIVE STRING VAR '${v.name}'=${String(val)} on ${label}`,
                ).toBe(true);
              }
            }
          }
        }

        expect(stats.total).toBe(fam.cases.length);
      },
      120_000,
    );
  }

  it("fails closed with VRD-E403 on builtin for non-linear arithmetic and resolves via Z3 in auto mode", async () => {
    const src = `
      model Order {
        id: Id
        price: Int
      }
      @rate_limit(max: 10, per: "1m")
      endpoint POST squareOrder(actor: AuthUser, price: Int) -> { ok: Bool }
        ensures { price * price >= 0 }
      {
        return { ok: true }
      }
    `;

    const builtinRes = await compileAndCheck(src, "redteam-nonlinear.vrd", {
      solver: "builtin",
    });
    const e403 = builtinRes.diagnostics.find((d) => d.code === "VRD-E403");
    expect(e403).toBeDefined();
    expect(e403?.message).toContain("builtin");
    expect(
      builtinRes.provedClaims.some(
        (c) => c.kind === "ensures" && c.endpoint === "squareOrder",
      ),
    ).toBe(false);

    const autoRes = await compileAndCheck(src, "redteam-nonlinear.vrd", {
      solver: "auto",
    });
    expect(autoRes.diagnostics).toEqual([]);
    expect(autoRes.solverUsed).toBe("z3");
    expect(
      autoRes.provedClaims.some(
        (c) => c.kind === "ensures" && c.endpoint === "squareOrder" && c.solver === "z3",
      ),
    ).toBe(true);
  }, 60_000);
});

function fcList(cases: FuzzCase[]): readonly FuzzCase[] {
  return cases;
}
