export type SmtSort = "int" | "bool" | "string";

export interface SmtVar {
  name: string;
  sort: SmtSort;
}

export type SmtExpr =
  | { kind: "intLit"; value: number }
  | { kind: "boolLit"; value: boolean }
  | { kind: "var"; name: string; sort: SmtSort }
  | { kind: "not"; operand: SmtExpr }
  | { kind: "and"; operands: SmtExpr[] }
  | { kind: "or"; operands: SmtExpr[] }
  | { kind: "eq"; left: SmtExpr; right: SmtExpr }
  | { kind: "neq"; left: SmtExpr; right: SmtExpr }
  | { kind: "lt"; left: SmtExpr; right: SmtExpr }
  | { kind: "lte"; left: SmtExpr; right: SmtExpr }
  | { kind: "gt"; left: SmtExpr; right: SmtExpr }
  | { kind: "gte"; left: SmtExpr; right: SmtExpr }
  | { kind: "add"; left: SmtExpr; right: SmtExpr }
  | { kind: "sub"; left: SmtExpr; right: SmtExpr }
  | { kind: "mul"; left: SmtExpr; right: SmtExpr }
  | { kind: "div"; left: SmtExpr; right: SmtExpr };

export type SmtCheckOutcome =
  | { status: "unsat" }
  | { status: "sat"; model: Record<string, number | boolean> }
  | { status: "unknown" };

interface Rat {
  readonly num: bigint;
  readonly den: bigint;
}

interface LinearExpr {
  readonly coeffs: Map<string, bigint>;
  readonly constant: bigint;
}

interface LinearIneq {
  readonly coeffs: Map<string, bigint>;
  readonly rhs: bigint;
}

type TraceStep =
  | {
      kind: "eq";
      varName: string;
      coeff: 1n | -1n;
      coeffs: Map<string, bigint>;
      rhs: bigint;
    }
  | {
      kind: "fm";
      varName: string;
      lowers: LinearIneq[];
      uppers: LinearIneq[];
    };

type Atom =
  | { kind: "boolVar"; name: string; value: boolean }
  | { kind: "numRel"; op: "eq" | "lt" | "lte" | "gt" | "gte"; left: SmtExpr; right: SmtExpr }
  | { kind: "incomplete" };

type BranchState = {
  bools: Map<string, boolean>;
  ineqs: LinearIneq[];
  eqs: LinearIneq[];
  incomplete: boolean;
  unsat: boolean;
};

type NormNode =
  | { kind: "boolLit"; value: boolean }
  | { kind: "atom"; atom: Atom }
  | { kind: "and"; items: NormNode[] }
  | { kind: "or"; items: NormNode[] };

const MAX_BRANCHES = 64;
const MAX_NUMERIC_VARS = 32;
const MAX_INEQUALITIES = 256;

function absBigInt(n: bigint): bigint {
  return n < 0n ? -n : n;
}

function gcd(a: bigint, b: bigint): bigint {
  let x = absBigInt(a);
  let y = absBigInt(b);
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

function makeRat(num: bigint, den = 1n): Rat {
  if (den === 0n) {
    throw new Error("Division by zero in rational arithmetic");
  }
  if (num === 0n) {
    return { num: 0n, den: 1n };
  }
  let n = num;
  let d = den;
  if (d < 0n) {
    n = -n;
    d = -d;
  }
  const g = gcd(n, d);
  return { num: n / g, den: d / g };
}

function ratCmp(a: Rat, b: Rat): number {
  const lhs = a.num * b.den;
  const rhs = b.num * a.den;
  if (lhs < rhs) return -1;
  if (lhs > rhs) return 1;
  return 0;
}

function floorDivBigInt(num: bigint, den: bigint): bigint {
  if (den < 0n) {
    return floorDivBigInt(-num, -den);
  }
  if (num >= 0n) {
    return num / den;
  }
  const abs = -num;
  const q = abs / den;
  const r = abs % den;
  return r === 0n ? -q : -(q + 1n);
}

function ceilDivBigInt(num: bigint, den: bigint): bigint {
  if (den < 0n) {
    return ceilDivBigInt(-num, -den);
  }
  if (num >= 0n) {
    const q = num / den;
    const r = num % den;
    return r === 0n ? q : q + 1n;
  }
  return -((-num) / den);
}

function ratFloor(r: Rat): bigint {
  return floorDivBigInt(r.num, r.den);
}

function ratCeil(r: Rat): bigint {
  return ceilDivBigInt(r.num, r.den);
}

function euclidDiv(a: bigint, b: bigint): bigint | null {
  if (b === 0n) {
    return null;
  }
  if (b > 0n) {
    return floorDivBigInt(a, b);
  }
  return ceilDivBigInt(a, b);
}

type EvalVal =
  | { kind: "int"; value: bigint }
  | { kind: "bool"; value: boolean };

function evalInternal(
  expr: SmtExpr,
  model: Record<string, number | boolean>,
): EvalVal | null {
  switch (expr.kind) {
    case "intLit":
      if (!Number.isInteger(expr.value) || !Number.isSafeInteger(expr.value)) {
        return null;
      }
      return { kind: "int", value: BigInt(expr.value) };
    case "boolLit":
      return { kind: "bool", value: expr.value };
    case "var": {
      if (!Object.prototype.hasOwnProperty.call(model, expr.name)) {
        return null;
      }
      const raw = model[expr.name];
      if (expr.sort === "bool") {
        if (typeof raw !== "boolean") {
          return null;
        }
        return { kind: "bool", value: raw };
      }
      if (
        typeof raw !== "number" ||
        !Number.isInteger(raw) ||
        !Number.isSafeInteger(raw)
      ) {
        return null;
      }
      return { kind: "int", value: BigInt(raw) };
    }
    case "not": {
      const inner = evalInternal(expr.operand, model);
      if (inner === null || inner.kind !== "bool") {
        return null;
      }
      return { kind: "bool", value: !inner.value };
    }
    case "and": {
      let acc = true;
      for (const op of expr.operands) {
        const val = evalInternal(op, model);
        if (val === null || val.kind !== "bool") {
          return null;
        }
        acc = acc && val.value;
      }
      return { kind: "bool", value: acc };
    }
    case "or": {
      let acc = false;
      for (const op of expr.operands) {
        const val = evalInternal(op, model);
        if (val === null || val.kind !== "bool") {
          return null;
        }
        acc = acc || val.value;
      }
      return { kind: "bool", value: acc };
    }
    case "eq":
    case "neq": {
      const left = evalInternal(expr.left, model);
      const right = evalInternal(expr.right, model);
      if (left === null || right === null || left.kind !== right.kind) {
        return null;
      }
      const eq = left.value === right.value;
      return { kind: "bool", value: expr.kind === "eq" ? eq : !eq };
    }
    case "lt":
    case "lte":
    case "gt":
    case "gte": {
      const left = evalInternal(expr.left, model);
      const right = evalInternal(expr.right, model);
      if (left === null || right === null || left.kind !== "int" || right.kind !== "int") {
        return null;
      }
      switch (expr.kind) {
        case "lt":
          return { kind: "bool", value: left.value < right.value };
        case "lte":
          return { kind: "bool", value: left.value <= right.value };
        case "gt":
          return { kind: "bool", value: left.value > right.value };
        case "gte":
          return { kind: "bool", value: left.value >= right.value };
      }
    }
    case "add":
    case "sub":
    case "mul":
    case "div": {
      const left = evalInternal(expr.left, model);
      const right = evalInternal(expr.right, model);
      if (left === null || right === null || left.kind !== "int" || right.kind !== "int") {
        return null;
      }
      switch (expr.kind) {
        case "add":
          return { kind: "int", value: left.value + right.value };
        case "sub":
          return { kind: "int", value: left.value - right.value };
        case "mul":
          return { kind: "int", value: left.value * right.value };
        case "div": {
          const q = euclidDiv(left.value, right.value);
          if (q === null) {
            return null;
          }
          return { kind: "int", value: q };
        }
      }
    }
  }
}

export function evalSmtExpr(
  expr: SmtExpr,
  model: Record<string, number | boolean>,
): number | boolean | null {
  const val = evalInternal(expr, model);
  if (val === null) {
    return null;
  }
  if (val.kind === "bool") {
    return val.value;
  }
  const num = Number(val.value);
  if (!Number.isSafeInteger(num)) {
    return null;
  }
  return num;
}

function exprSort(
  expr: SmtExpr,
  sortMap: ReadonlyMap<string, SmtSort>,
): SmtSort | undefined {
  switch (expr.kind) {
    case "intLit":
      return "int";
    case "boolLit":
    case "not":
    case "and":
    case "or":
    case "eq":
    case "neq":
    case "lt":
    case "lte":
    case "gt":
    case "gte":
      return "bool";
    case "add":
    case "sub":
    case "mul":
    case "div":
      return "int";
    case "var":
      return sortMap.get(expr.name) ?? expr.sort;
  }
}

function collectExprVars(
  expr: SmtExpr,
  sortMap: Map<string, SmtSort>,
  mentioned: Set<string>,
): boolean {
  switch (expr.kind) {
    case "intLit":
    case "boolLit":
      return true;
    case "var": {
      const existing = sortMap.get(expr.name);
      if (existing !== undefined && existing !== expr.sort) {
        return false;
      }
      sortMap.set(expr.name, expr.sort);
      mentioned.add(expr.name);
      return true;
    }
    case "not":
      return collectExprVars(expr.operand, sortMap, mentioned);
    case "and":
    case "or":
      for (const op of expr.operands) {
        if (!collectExprVars(op, sortMap, mentioned)) {
          return false;
        }
      }
      return true;
    case "eq":
    case "neq":
    case "lt":
    case "lte":
    case "gt":
    case "gte":
    case "add":
    case "sub":
    case "mul":
    case "div":
      return (
        collectExprVars(expr.left, sortMap, mentioned) &&
        collectExprVars(expr.right, sortMap, mentioned)
      );
  }
}

function makeAnd(items: NormNode[]): NormNode {
  const flat: NormNode[] = [];
  for (const item of items) {
    if (item.kind === "boolLit") {
      if (!item.value) {
        return { kind: "boolLit", value: false };
      }
      continue;
    }
    if (item.kind === "and") {
      flat.push(...item.items);
    } else {
      flat.push(item);
    }
  }
  if (flat.length === 0) {
    return { kind: "boolLit", value: true };
  }
  if (flat.length === 1 && flat[0] !== undefined) {
    return flat[0];
  }
  return { kind: "and", items: flat };
}

function makeOr(items: NormNode[]): NormNode {
  const flat: NormNode[] = [];
  for (const item of items) {
    if (item.kind === "boolLit") {
      if (item.value) {
        return { kind: "boolLit", value: true };
      }
      continue;
    }
    if (item.kind === "or") {
      flat.push(...item.items);
    } else {
      flat.push(item);
    }
  }
  if (flat.length === 0) {
    return { kind: "boolLit", value: false };
  }
  if (flat.length === 1 && flat[0] !== undefined) {
    return flat[0];
  }
  return { kind: "or", items: flat };
}

function normalizeExpr(
  expr: SmtExpr,
  negated: boolean,
  sortMap: ReadonlyMap<string, SmtSort>,
): NormNode {
  switch (expr.kind) {
    case "boolLit":
      return { kind: "boolLit", value: negated ? !expr.value : expr.value };
    case "var": {
      if (exprSort(expr, sortMap) !== "bool") {
        return { kind: "atom", atom: { kind: "incomplete" } };
      }
      return {
        kind: "atom",
        atom: { kind: "boolVar", name: expr.name, value: !negated },
      };
    }
    case "not":
      return normalizeExpr(expr.operand, !negated, sortMap);
    case "and": {
      const children = expr.operands.map((op) =>
        normalizeExpr(op, negated, sortMap),
      );
      return negated ? makeOr(children) : makeAnd(children);
    }
    case "or": {
      const children = expr.operands.map((op) =>
        normalizeExpr(op, negated, sortMap),
      );
      return negated ? makeAnd(children) : makeOr(children);
    }
    case "eq":
    case "neq": {
      const isNeq = negated ? expr.kind === "eq" : expr.kind === "neq";
      const leftSort = exprSort(expr.left, sortMap);
      const rightSort = exprSort(expr.right, sortMap);
      if (leftSort === undefined || rightSort === undefined) {
        return { kind: "atom", atom: { kind: "incomplete" } };
      }
      if (leftSort === "bool" && rightSort === "bool") {
        const aTrue = normalizeExpr(expr.left, false, sortMap);
        const aFalse = normalizeExpr(expr.left, true, sortMap);
        const bTrue = normalizeExpr(expr.right, false, sortMap);
        const bFalse = normalizeExpr(expr.right, true, sortMap);
        if (isNeq) {
          return makeOr([makeAnd([aTrue, bFalse]), makeAnd([aFalse, bTrue])]);
        }
        return makeOr([makeAnd([aTrue, bTrue]), makeAnd([aFalse, bFalse])]);
      }
      if (leftSort !== "bool" && rightSort !== "bool") {
        if (isNeq) {
          return makeOr([
            {
              kind: "atom",
              atom: { kind: "numRel", op: "lt", left: expr.left, right: expr.right },
            },
            {
              kind: "atom",
              atom: { kind: "numRel", op: "gt", left: expr.left, right: expr.right },
            },
          ]);
        }
        return {
          kind: "atom",
          atom: { kind: "numRel", op: "eq", left: expr.left, right: expr.right },
        };
      }
      return { kind: "atom", atom: { kind: "incomplete" } };
    }
    case "lt":
    case "lte":
    case "gt":
    case "gte": {
      const leftSort = exprSort(expr.left, sortMap);
      const rightSort = exprSort(expr.right, sortMap);
      if (
        leftSort === undefined ||
        rightSort === undefined ||
        leftSort === "bool" ||
        rightSort === "bool"
      ) {
        return { kind: "atom", atom: { kind: "incomplete" } };
      }
      let op: "lt" | "lte" | "gt" | "gte" = expr.kind;
      if (negated) {
        switch (expr.kind) {
          case "lt":
            op = "gte";
            break;
          case "lte":
            op = "gt";
            break;
          case "gt":
            op = "lte";
            break;
          case "gte":
            op = "lt";
            break;
        }
      }
      return {
        kind: "atom",
        atom: { kind: "numRel", op, left: expr.left, right: expr.right },
      };
    }
    case "intLit":
    case "add":
    case "sub":
    case "mul":
    case "div":
      return { kind: "atom", atom: { kind: "incomplete" } };
  }
}

function toLinear(
  expr: SmtExpr,
  sortMap: ReadonlyMap<string, SmtSort>,
): LinearExpr | null {
  switch (expr.kind) {
    case "intLit":
      if (!Number.isInteger(expr.value) || !Number.isSafeInteger(expr.value)) {
        return null;
      }
      return { coeffs: new Map(), constant: BigInt(expr.value) };
    case "var": {
      const sort = exprSort(expr, sortMap);
      if (sort === "bool" || sort === undefined) {
        return null;
      }
      const coeffs = new Map<string, bigint>();
      coeffs.set(expr.name, 1n);
      return { coeffs, constant: 0n };
    }
    case "add": {
      const l = toLinear(expr.left, sortMap);
      const r = toLinear(expr.right, sortMap);
      if (l === null || r === null) {
        return null;
      }
      return addLinear(l, r, 1n);
    }
    case "sub": {
      const l = toLinear(expr.left, sortMap);
      const r = toLinear(expr.right, sortMap);
      if (l === null || r === null) {
        return null;
      }
      return addLinear(l, r, -1n);
    }
    case "mul": {
      const l = toLinear(expr.left, sortMap);
      const r = toLinear(expr.right, sortMap);
      if (l === null || r === null) {
        return null;
      }
      if (l.coeffs.size === 0) {
        return scaleLinear(r, l.constant);
      }
      if (r.coeffs.size === 0) {
        return scaleLinear(l, r.constant);
      }
      return null;
    }
    case "div":
    case "boolLit":
    case "not":
    case "and":
    case "or":
    case "eq":
    case "neq":
    case "lt":
    case "lte":
    case "gt":
    case "gte":
      return null;
  }
}

function addLinear(a: LinearExpr, b: LinearExpr, bSign: 1n | -1n): LinearExpr {
  const coeffs = new Map(a.coeffs);
  for (const [k, v] of b.coeffs) {
    const next = (coeffs.get(k) ?? 0n) + v * bSign;
    if (next === 0n) {
      coeffs.delete(k);
    } else {
      coeffs.set(k, next);
    }
  }
  return { coeffs, constant: a.constant + b.constant * bSign };
}

function scaleLinear(a: LinearExpr, factor: bigint): LinearExpr {
  if (factor === 0n) {
    return { coeffs: new Map(), constant: 0n };
  }
  const coeffs = new Map<string, bigint>();
  for (const [k, v] of a.coeffs) {
    coeffs.set(k, v * factor);
  }
  return { coeffs, constant: a.constant * factor };
}

function coeffsGcd(coeffs: ReadonlyMap<string, bigint>): bigint {
  let g = 0n;
  for (const v of coeffs.values()) {
    g = gcd(g, v);
    if (g === 1n) {
      return 1n;
    }
  }
  return g;
}

function reduceIneq(ineq: LinearIneq): LinearIneq {
  if (ineq.coeffs.size === 0) {
    return ineq;
  }
  const g = coeffsGcd(ineq.coeffs);
  if (g <= 1n) {
    return ineq;
  }
  const coeffs = new Map<string, bigint>();
  for (const [k, v] of ineq.coeffs) {
    coeffs.set(k, v / g);
  }
  return { coeffs, rhs: floorDivBigInt(ineq.rhs, g) };
}

function ineqKey(ineq: LinearIneq): string {
  const entries = [...ineq.coeffs.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
  );
  let key = "";
  for (const [k, v] of entries) {
    key += `${k}:${v.toString()};`;
  }
  return `${key}<=${ineq.rhs.toString()}`;
}

function substituteVarInIneq(
  ineq: LinearIneq,
  varName: string,
  eqCoeff: 1n | -1n,
  eqCoeffs: ReadonlyMap<string, bigint>,
  eqRhs: bigint,
): LinearIneq {
  const a = ineq.coeffs.get(varName);
  if (a === undefined || a === 0n) {
    return ineq;
  }
  const nextCoeffs = new Map(ineq.coeffs);
  nextCoeffs.delete(varName);
  const scale = a * eqCoeff;
  for (const [k, v] of eqCoeffs) {
    if (k === varName) {
      continue;
    }
    const updated = (nextCoeffs.get(k) ?? 0n) - scale * v;
    if (updated === 0n) {
      nextCoeffs.delete(k);
    } else {
      nextCoeffs.set(k, updated);
    }
  }
  return reduceIneq({ coeffs: nextCoeffs, rhs: ineq.rhs - scale * eqRhs });
}

function dedupIneqs(ineqs: readonly LinearIneq[]): LinearIneq[] | "unsat" {
  const bestByShape = new Map<string, { ineq: LinearIneq; rhs: bigint }>();
  const singleUpper = new Map<string, bigint>();
  const singleLower = new Map<string, bigint>();

  for (const raw of ineqs) {
    const ineq = reduceIneq(raw);
    if (ineq.coeffs.size === 0) {
      if (ineq.rhs < 0n) {
        return "unsat";
      }
      continue;
    }
    if (ineq.coeffs.size === 1) {
      const first = ineq.coeffs.entries().next().value;
      if (first !== undefined) {
        const [v, c] = first;
        if (c === 1n) {
          const prev = singleUpper.get(v);
          if (prev === undefined || ineq.rhs < prev) {
            singleUpper.set(v, ineq.rhs);
          }
          const lo = singleLower.get(v);
          if (lo !== undefined && lo > ineq.rhs) {
            return "unsat";
          }
          continue;
        }
        if (c === -1n) {
          const lb = -ineq.rhs;
          const prev = singleLower.get(v);
          if (prev === undefined || lb > prev) {
            singleLower.set(v, lb);
          }
          const hi = singleUpper.get(v);
          if (hi !== undefined && lb > hi) {
            return "unsat";
          }
          continue;
        }
      }
    }
    const entries = [...ineq.coeffs.entries()].sort((a, b) =>
      a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
    );
    let shape = "";
    for (const [k, v] of entries) {
      shape += `${k}:${v.toString()};`;
    }
    const existing = bestByShape.get(shape);
    if (existing === undefined || ineq.rhs < existing.rhs) {
      bestByShape.set(shape, { ineq, rhs: ineq.rhs });
    }
  }

  const out: LinearIneq[] = [];
  for (const [v, ub] of singleUpper) {
    const coeffs = new Map<string, bigint>();
    coeffs.set(v, 1n);
    out.push({ coeffs, rhs: ub });
  }
  for (const [v, lb] of singleLower) {
    const coeffs = new Map<string, bigint>();
    coeffs.set(v, -1n);
    out.push({ coeffs, rhs: -lb });
  }
  for (const entry of bestByShape.values()) {
    out.push(entry.ineq);
  }
  return out;
}

function solveLinearSystem(
  eqsInput: readonly LinearIneq[],
  ineqsInput: readonly LinearIneq[],
): { status: "unsat" } | { status: "unknown" } | { status: "sat"; assignment: Map<string, bigint> } {
  const eqs: LinearIneq[] = eqsInput.map((e) => ({
    coeffs: new Map(e.coeffs),
    rhs: e.rhs,
  }));
  let ineqs: LinearIneq[] = ineqsInput.map((i) => ({
    coeffs: new Map(i.coeffs),
    rhs: i.rhs,
  }));
  const trace: TraceStep[] = [];

  while (eqs.length > 0) {
    let unitIdx = -1;
    let unitVar = "";
    let unitCoeff: 1n | -1n = 1n;

    for (let i = 0; i < eqs.length; i += 1) {
      const eq = eqs[i];
      if (eq === undefined) {
        continue;
      }
      if (eq.coeffs.size === 0) {
        if (eq.rhs !== 0n) {
          return { status: "unsat" };
        }
        eqs.splice(i, 1);
        unitIdx = -2;
        break;
      }
      const g = coeffsGcd(eq.coeffs);
      if (g > 1n) {
        if (eq.rhs % g !== 0n) {
          return { status: "unsat" };
        }
        const scaled = new Map<string, bigint>();
        for (const [k, v] of eq.coeffs) {
          scaled.set(k, v / g);
        }
        eqs[i] = { coeffs: scaled, rhs: eq.rhs / g };
      }
      const cur = eqs[i];
      if (cur === undefined) {
        continue;
      }
      for (const [k, v] of cur.coeffs) {
        if (v === 1n || v === -1n) {
          unitIdx = i;
          unitVar = k;
          unitCoeff = v;
          break;
        }
      }
      if (unitIdx >= 0) {
        break;
      }
    }

    if (unitIdx === -2) {
      continue;
    }

    if (unitIdx < 0) {
      for (const eq of eqs) {
        ineqs.push({ coeffs: new Map(eq.coeffs), rhs: eq.rhs });
        const negCoeffs = new Map<string, bigint>();
        for (const [k, v] of eq.coeffs) {
          negCoeffs.set(k, -v);
        }
        ineqs.push({ coeffs: negCoeffs, rhs: -eq.rhs });
      }
      eqs.length = 0;
      break;
    }

    const chosen = eqs[unitIdx];
    if (chosen === undefined) {
      break;
    }
    eqs.splice(unitIdx, 1);

    trace.push({
      kind: "eq",
      varName: unitVar,
      coeff: unitCoeff,
      coeffs: new Map(chosen.coeffs),
      rhs: chosen.rhs,
    });

    for (let i = 0; i < eqs.length; i += 1) {
      const other = eqs[i];
      if (other !== undefined && other.coeffs.has(unitVar)) {
        const a = other.coeffs.get(unitVar) ?? 0n;
        const nextCoeffs = new Map(other.coeffs);
        nextCoeffs.delete(unitVar);
        const scale = a * unitCoeff;
        for (const [k, v] of chosen.coeffs) {
          if (k === unitVar) {
            continue;
          }
          const updated = (nextCoeffs.get(k) ?? 0n) - scale * v;
          if (updated === 0n) {
            nextCoeffs.delete(k);
          } else {
            nextCoeffs.set(k, updated);
          }
        }
        eqs[i] = { coeffs: nextCoeffs, rhs: other.rhs - scale * chosen.rhs };
      }
    }

    const nextIneqs: LinearIneq[] = [];
    for (const ineq of ineqs) {
      const updated = substituteVarInIneq(
        ineq,
        unitVar,
        unitCoeff,
        chosen.coeffs,
        chosen.rhs,
      );
      if (updated.coeffs.size === 0) {
        if (updated.rhs < 0n) {
          return { status: "unsat" };
        }
        continue;
      }
      nextIneqs.push(updated);
    }
    ineqs = nextIneqs;
  }

  const initialDedup = dedupIneqs(ineqs);
  if (initialDedup === "unsat") {
    return { status: "unsat" };
  }
  ineqs = initialDedup;
  if (ineqs.length > MAX_INEQUALITIES) {
    return { status: "unknown" };
  }

  while (ineqs.length > 0) {
    const varStats = new Map<string, { pos: number; neg: number }>();
    for (const ineq of ineqs) {
      for (const [v, c] of ineq.coeffs) {
        let s = varStats.get(v);
        if (s === undefined) {
          s = { pos: 0, neg: 0 };
          varStats.set(v, s);
        }
        if (c > 0n) {
          s.pos += 1;
        } else if (c < 0n) {
          s.neg += 1;
        }
      }
    }

    let chosenVar: string | undefined;
    let bestScore = Number.POSITIVE_INFINITY;
    for (const [v, s] of varStats) {
      const score = s.pos * s.neg;
      if (score < bestScore) {
        bestScore = score;
        chosenVar = v;
      }
    }

    if (chosenVar === undefined) {
      break;
    }

    const pos: LinearIneq[] = [];
    const neg: LinearIneq[] = [];
    const zero: LinearIneq[] = [];
    for (const ineq of ineqs) {
      const c = ineq.coeffs.get(chosenVar);
      if (c === undefined || c === 0n) {
        zero.push(ineq);
      } else if (c > 0n) {
        pos.push(ineq);
      } else {
        neg.push(ineq);
      }
    }

    trace.push({
      kind: "fm",
      varName: chosenVar,
      lowers: neg,
      uppers: pos,
    });

    if (zero.length + pos.length * neg.length > MAX_INEQUALITIES * 4) {
      return { status: "unknown" };
    }

    const combined: LinearIneq[] = [...zero];
    const seen = new Set<string>();
    for (const z of zero) {
      seen.add(ineqKey(z));
    }

    for (const p of pos) {
      const cp = p.coeffs.get(chosenVar);
      if (cp === undefined || cp <= 0n) {
        continue;
      }
      for (const n of neg) {
        const cn = n.coeffs.get(chosenVar);
        if (cn === undefined || cn >= 0n) {
          continue;
        }
        const absCn = -cn;
        const g = gcd(cp, absCn);
        const mp = absCn / g;
        const mn = cp / g;

        const nextCoeffs = new Map<string, bigint>();
        for (const [k, v] of p.coeffs) {
          if (k === chosenVar) {
            continue;
          }
          const val = v * mp;
          if (val !== 0n) {
            nextCoeffs.set(k, val);
          }
        }
        for (const [k, v] of n.coeffs) {
          if (k === chosenVar) {
            continue;
          }
          const val = (nextCoeffs.get(k) ?? 0n) + v * mn;
          if (val === 0n) {
            nextCoeffs.delete(k);
          } else {
            nextCoeffs.set(k, val);
          }
        }
        const nextRhs = p.rhs * mp + n.rhs * mn;
        const reduced = reduceIneq({ coeffs: nextCoeffs, rhs: nextRhs });
        if (reduced.coeffs.size === 0) {
          if (reduced.rhs < 0n) {
            return { status: "unsat" };
          }
          continue;
        }
        const key = ineqKey(reduced);
        if (!seen.has(key)) {
          seen.add(key);
          combined.push(reduced);
        }
      }
    }

    const deduped = dedupIneqs(combined);
    if (deduped === "unsat") {
      return { status: "unsat" };
    }
    if (deduped.length > MAX_INEQUALITIES) {
      return { status: "unknown" };
    }
    ineqs = deduped;
  }

  const assignment = new Map<string, bigint>();
  for (let i = trace.length - 1; i >= 0; i -= 1) {
    const step = trace[i];
    if (step === undefined) {
      continue;
    }
    if (step.kind === "eq") {
      let rest = 0n;
      for (const [k, v] of step.coeffs) {
        if (k === step.varName) {
          continue;
        }
        rest += v * (assignment.get(k) ?? 0n);
      }
      const val = (step.rhs - rest) * step.coeff;
      assignment.set(step.varName, val);
      continue;
    }

    let maxLower: Rat | undefined;
    for (const lower of step.lowers) {
      const c = lower.coeffs.get(step.varName);
      if (c === undefined || c >= 0n) {
        continue;
      }
      let rest = 0n;
      for (const [k, v] of lower.coeffs) {
        if (k === step.varName) {
          continue;
        }
        rest += v * (assignment.get(k) ?? 0n);
      }
      const bound = makeRat(rest - lower.rhs, -c);
      if (maxLower === undefined || ratCmp(bound, maxLower) > 0) {
        maxLower = bound;
      }
    }

    let minUpper: Rat | undefined;
    for (const upper of step.uppers) {
      const c = upper.coeffs.get(step.varName);
      if (c === undefined || c <= 0n) {
        continue;
      }
      let rest = 0n;
      for (const [k, v] of upper.coeffs) {
        if (k === step.varName) {
          continue;
        }
        rest += v * (assignment.get(k) ?? 0n);
      }
      const bound = makeRat(upper.rhs - rest, c);
      if (minUpper === undefined || ratCmp(bound, minUpper) < 0) {
        minUpper = bound;
      }
    }

    const lo = maxLower !== undefined ? ratCeil(maxLower) : undefined;
    const hi = minUpper !== undefined ? ratFloor(minUpper) : undefined;

    if (lo !== undefined && hi !== undefined && lo > hi) {
      return { status: "unknown" };
    }

    let picked = 0n;
    if (lo !== undefined && hi !== undefined) {
      if (0n >= lo && 0n <= hi) {
        picked = 0n;
      } else if (1n >= lo && 1n <= hi) {
        picked = 1n;
      } else {
        picked = lo;
      }
    } else if (lo !== undefined) {
      picked = 0n >= lo ? 0n : lo;
    } else if (hi !== undefined) {
      picked = 0n <= hi ? 0n : hi;
    }
    assignment.set(step.varName, picked);
  }

  return { status: "sat", assignment };
}

function addAtomToBranch(
  branch: BranchState,
  atom: Atom,
  sortMap: ReadonlyMap<string, SmtSort>,
): void {
  if (branch.unsat) {
    return;
  }
  switch (atom.kind) {
    case "incomplete":
      branch.incomplete = true;
      return;
    case "boolVar": {
      const existing = branch.bools.get(atom.name);
      if (existing !== undefined && existing !== atom.value) {
        branch.unsat = true;
        return;
      }
      branch.bools.set(atom.name, atom.value);
      return;
    }
    case "numRel": {
      const left = toLinear(atom.left, sortMap);
      const right = toLinear(atom.right, sortMap);
      if (left === null || right === null) {
        branch.incomplete = true;
        return;
      }
      const diff = addLinear(left, right, -1n);
      const rhs = -diff.constant;
      switch (atom.op) {
        case "eq":
          if (diff.coeffs.size === 0) {
            if (rhs !== 0n) {
              branch.unsat = true;
            }
            return;
          }
          branch.eqs.push({ coeffs: diff.coeffs, rhs });
          return;
        case "lte":
          if (diff.coeffs.size === 0) {
            if (rhs < 0n) {
              branch.unsat = true;
            }
            return;
          }
          branch.ineqs.push({ coeffs: diff.coeffs, rhs });
          return;
        case "lt":
          if (diff.coeffs.size === 0) {
            if (rhs - 1n < 0n) {
              branch.unsat = true;
            }
            return;
          }
          branch.ineqs.push({ coeffs: diff.coeffs, rhs: rhs - 1n });
          return;
        case "gte": {
          const neg = scaleLinear(diff, -1n);
          const negRhs = -neg.constant;
          if (neg.coeffs.size === 0) {
            if (negRhs < 0n) {
              branch.unsat = true;
            }
            return;
          }
          branch.ineqs.push({ coeffs: neg.coeffs, rhs: negRhs });
          return;
        }
        case "gt": {
          const neg = scaleLinear(diff, -1n);
          const negRhs = -neg.constant - 1n;
          if (neg.coeffs.size === 0) {
            if (negRhs < 0n) {
              branch.unsat = true;
            }
            return;
          }
          branch.ineqs.push({ coeffs: neg.coeffs, rhs: negRhs });
          return;
        }
      }
    }
  }
}

function cloneBranch(branch: BranchState): BranchState {
  return {
    bools: new Map(branch.bools),
    ineqs: branch.ineqs.map((i) => ({ coeffs: new Map(i.coeffs), rhs: i.rhs })),
    eqs: branch.eqs.map((e) => ({ coeffs: new Map(e.coeffs), rhs: e.rhs })),
    incomplete: branch.incomplete,
    unsat: branch.unsat,
  };
}

function buildModel(
  sortMap: ReadonlyMap<string, SmtSort>,
  bools: ReadonlyMap<string, boolean>,
  ints: ReadonlyMap<string, bigint>,
): Record<string, number | boolean> | null {
  const model: Record<string, number | boolean> = {};
  for (const [name, sort] of sortMap) {
    if (sort === "bool") {
      model[name] = bools.get(name) ?? false;
    } else {
      const val = ints.get(name) ?? 0n;
      const num = Number(val);
      if (!Number.isSafeInteger(num)) {
        return null;
      }
      if (sort === "string" && num < 0) {
        return null;
      }
      model[name] = num;
    }
  }
  return model;
}

function verifyModel(
  assertions: readonly SmtExpr[],
  model: Record<string, number | boolean>,
): boolean {
  for (const assertion of assertions) {
    if (evalSmtExpr(assertion, model) !== true) {
      return false;
    }
  }
  return true;
}

function solveLightComponent(
  sortMap: ReadonlyMap<string, SmtSort>,
  assertions: readonly SmtExpr[],
  mentioned: ReadonlySet<string>,
): SmtCheckOutcome {
  let numericVarCount = 0;
  const stringNonNegIneqs: LinearIneq[] = [];
  for (const name of mentioned) {
    const sort = sortMap.get(name);
    if (sort === "int" || sort === "string") {
      numericVarCount += 1;
      if (sort === "string") {
        const coeffs = new Map<string, bigint>();
        coeffs.set(name, -1n);
        stringNonNegIneqs.push({ coeffs, rhs: 0n });
      }
    }
  }

  if (numericVarCount > MAX_NUMERIC_VARS) {
    return { status: "unknown" };
  }

  const normalized: NormNode[] = [];
  for (const assertion of assertions) {
    const node = normalizeExpr(assertion, false, sortMap);
    if (node.kind === "boolLit") {
      if (!node.value) {
        return { status: "unsat" };
      }
      continue;
    }
    normalized.push(node);
  }

  const root = makeAnd(normalized);
  if (root.kind === "boolLit") {
    if (!root.value) {
      return { status: "unsat" };
    }
    const model = buildModel(sortMap, new Map(), new Map());
    if (model !== null && verifyModel(assertions, model)) {
      return { status: "sat", model };
    }
    return { status: "unknown" };
  }

  let branchesExplored = 0;
  let hasIncompleteBranch = false;
  let branchCapExceeded = false;

  const explore = (
    queue: NormNode[],
    branch: BranchState,
  ): Record<string, number | boolean> | null => {
    if (branchCapExceeded || branch.unsat) {
      return null;
    }

    let idx = 0;
    while (idx < queue.length) {
      const node = queue[idx];
      idx += 1;
      if (node === undefined) {
        continue;
      }
      if (node.kind === "boolLit") {
        if (!node.value) {
          branch.unsat = true;
          return null;
        }
        continue;
      }
      if (node.kind === "atom") {
        addAtomToBranch(branch, node.atom, sortMap);
        if (branch.unsat) {
          return null;
        }
        continue;
      }
      if (node.kind === "and") {
        for (const item of node.items) {
          if (item.kind === "atom") {
            addAtomToBranch(branch, item.atom, sortMap);
            if (branch.unsat) {
              return null;
            }
          } else {
            queue.push(item);
          }
        }
        continue;
      }

      const rest = queue.slice(idx);
      for (const option of node.items) {
        if (branchesExplored >= MAX_BRANCHES) {
          branchCapExceeded = true;
          return null;
        }
        const subBranch = cloneBranch(branch);
        const found = explore([option, ...rest], subBranch);
        if (found !== null) {
          return found;
        }
        if (branchCapExceeded) {
          return null;
        }
      }
      return null;
    }

    branchesExplored += 1;
    if (branchesExplored > MAX_BRANCHES) {
      branchCapExceeded = true;
      return null;
    }

    if (branch.incomplete) {
      hasIncompleteBranch = true;
      return null;
    }

    const linResult = solveLinearSystem(branch.eqs, branch.ineqs);
    if (linResult.status === "unsat") {
      return null;
    }
    if (linResult.status === "unknown") {
      hasIncompleteBranch = true;
      return null;
    }

    const model = buildModel(sortMap, branch.bools, linResult.assignment);
    if (model !== null && verifyModel(assertions, model)) {
      return model;
    }
    hasIncompleteBranch = true;
    return null;
  };

  const initialBranch: BranchState = {
    bools: new Map(),
    ineqs: stringNonNegIneqs,
    eqs: [],
    incomplete: false,
    unsat: false,
  };

  const satModel = explore([root], initialBranch);
  if (satModel !== null) {
    return { status: "sat", model: satModel };
  }
  if (branchCapExceeded || hasIncompleteBranch) {
    return { status: "unknown" };
  }
  return { status: "unsat" };
}

export function solveLight(
  vars: readonly SmtVar[],
  assertions: readonly SmtExpr[],
): SmtCheckOutcome {
  const sortMap = new Map<string, SmtSort>();
  const mentioned = new Set<string>();

  for (const v of vars) {
    const existing = sortMap.get(v.name);
    if (existing !== undefined && existing !== v.sort) {
      return { status: "unknown" };
    }
    sortMap.set(v.name, v.sort);
  }

  const assertionVars: Set<string>[] = [];
  for (const assertion of assertions) {
    const localVars = new Set<string>();
    if (!collectExprVars(assertion, sortMap, localVars)) {
      return { status: "unknown" };
    }
    assertionVars.push(localVars);
    for (const name of localVars) {
      mentioned.add(name);
    }
  }

  let totalNumericVars = 0;
  for (const name of mentioned) {
    const sort = sortMap.get(name);
    if (sort === "int" || sort === "string") {
      totalNumericVars += 1;
    }
  }

  if (totalNumericVars <= MAX_NUMERIC_VARS) {
    return solveLightComponent(sortMap, assertions, mentioned);
  }

  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let cur = x;
    while (true) {
      const next = parent.get(cur);
      if (next === undefined || next === cur) return cur;
      const grand = parent.get(next);
      if (grand !== undefined) {
        parent.set(cur, grand);
      }
      cur = next;
    }
  };
  const union = (a: string, b: string): void => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };

  for (const name of mentioned) {
    parent.set(name, name);
  }

  const groundAssertions: SmtExpr[] = [];
  for (let i = 0; i < assertions.length; i += 1) {
    const localVars = assertionVars[i]!;
    if (localVars.size === 0) {
      groundAssertions.push(assertions[i]!);
      continue;
    }
    let first: string | undefined;
    for (const name of localVars) {
      if (first === undefined) first = name;
      else union(first, name);
    }
  }

  const compAssertions = new Map<string, SmtExpr[]>();
  const compVars = new Map<string, Set<string>>();
  for (let i = 0; i < assertions.length; i += 1) {
    const localVars = assertionVars[i]!;
    if (localVars.size === 0) continue;
    const first = localVars.values().next().value!;
    const root = find(first);
    let list = compAssertions.get(root);
    if (list === undefined) {
      list = [];
      compAssertions.set(root, list);
    }
    list.push(assertions[i]!);

    let varSet = compVars.get(root);
    if (varSet === undefined) {
      varSet = new Set<string>();
      compVars.set(root, varSet);
    }
    for (const name of localVars) {
      varSet.add(name);
    }
  }

  let hadUnknown = false;
  const merged: Record<string, number | boolean> = {};

  if (groundAssertions.length > 0) {
    const groundOutcome = solveLightComponent(new Map(), groundAssertions, new Set());
    if (groundOutcome.status === "unsat") {
      return { status: "unsat" };
    }
    if (groundOutcome.status === "unknown") {
      hadUnknown = true;
    }
  }

  for (const [root, list] of compAssertions) {
    const localVars = compVars.get(root)!;
    const localSortMap = new Map<string, SmtSort>();
    for (const name of localVars) {
      localSortMap.set(name, sortMap.get(name)!);
    }
    const outcome = solveLightComponent(localSortMap, list, localVars);
    if (outcome.status === "unsat") {
      return { status: "unsat" };
    }
    if (outcome.status === "unknown") {
      hadUnknown = true;
    } else {
      Object.assign(merged, outcome.model);
    }
  }

  if (hadUnknown) {
    return { status: "unknown" };
  }

  for (const [name, sort] of sortMap) {
    if (merged[name] === undefined) {
      merged[name] = sort === "bool" ? false : 0;
    }
  }

  return verifyModel(assertions, merged)
    ? { status: "sat", model: merged }
    : { status: "unknown" };
}
