import type { EndpointDecl, Program } from "./ast.js";
import type { Diagnostic, Span } from "./diagnostics.js";
import {
  extractSpecLock,
  sha256Hex,
  type CanonicalExternFn,
  type CanonicalModel,
  type CanonicalPolicy,
  type CanonicalPred,
  type CanonicalState,
} from "./spec-lock.js";
import type { ProvedClaim, SolverEngine, SolverMode } from "./verifier.js";

export interface CachedEndpointResult {
  diagnostics: Diagnostic[];
  provedClaims: ProvedClaim[];
  solverUsed?: SolverEngine;
  endpointSpan?: Span;
}

export interface VerificationCacheStats {
  hits: number;
  misses: number;
  entries: number;
}

export interface VerificationCache {
  get(key: string): CachedEndpointResult | undefined;
  set(key: string, value: CachedEndpointResult): void;
  clear(): void;
  stats(): VerificationCacheStats;
}

export interface SharedSpecHeader {
  models: CanonicalModel[];
  states: CanonicalState[];
  policies: CanonicalPolicy[];
  preds: CanonicalPred[];
  externFns?: CanonicalExternFn[];
}

function cloneDiagnostic(diag: Diagnostic): Diagnostic {
  const cloned: Diagnostic = {
    code: diag.code,
    severity: diag.severity,
    category: diag.category,
    message: diag.message,
    span: { ...diag.span },
    fixHint: diag.fixHint,
  };
  if (diag.counterexample !== undefined) {
    cloned.counterexample = { ...diag.counterexample };
  }
  if (diag.docRef !== undefined) {
    cloned.docRef = diag.docRef;
  }
  return cloned;
}

function cloneClaim(claim: ProvedClaim): ProvedClaim {
  const cloned: ProvedClaim = {
    kind: claim.kind,
    endpoint: claim.endpoint,
    description: claim.description,
    span: { ...claim.span },
  };
  if (claim.solver !== undefined) {
    cloned.solver = claim.solver;
  }
  return cloned;
}

function cloneCachedResult(value: CachedEndpointResult): CachedEndpointResult {
  const cloned: CachedEndpointResult = {
    diagnostics: value.diagnostics.map(cloneDiagnostic),
    provedClaims: value.provedClaims.map(cloneClaim),
  };
  if (value.solverUsed !== undefined) {
    cloned.solverUsed = value.solverUsed;
  }
  if (value.endpointSpan !== undefined) {
    cloned.endpointSpan = { ...value.endpointSpan };
  }
  return cloned;
}

function stripSpans(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(stripSpans);
  }
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (key === "span") {
        continue;
      }
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        out[key] = stripSpans(entry);
      }
    }
    return out;
  }
  return value;
}

export function extractSharedSpecHeader(program: Program): SharedSpecHeader {
  const lock = extractSpecLock(program);
  const header: SharedSpecHeader = {
    models: lock.spec.models,
    states: lock.spec.states,
    policies: lock.spec.policies,
    preds: lock.spec.preds ?? [],
  };
  if (lock.spec.externFns !== undefined && lock.spec.externFns.length > 0) {
    header.externFns = lock.spec.externFns;
  }
  return header;
}

export const COMPILER_VERSION = "0.8.1";

export function computeEndpointCacheKeyWithShared(
  endpoint: EndpointDecl,
  shared: SharedSpecHeader,
  solver: SolverMode,
): string {
  return sha256Hex(
    JSON.stringify({
      compilerVersion: COMPILER_VERSION,
      solver,
      shared,
      endpoint: stripSpans(endpoint),
    }),
  );
}

export function computeEndpointCacheKey(
  endpoint: EndpointDecl,
  program: Program,
  solver: SolverMode,
): string {
  return computeEndpointCacheKeyWithShared(
    endpoint,
    extractSharedSpecHeader(program),
    solver,
  );
}

export function createVerificationCache(): VerificationCache {
  const store = new Map<string, CachedEndpointResult>();
  let hits = 0;
  let misses = 0;

  return {
    get(key: string): CachedEndpointResult | undefined {
      const existing = store.get(key);
      if (existing === undefined) {
        misses += 1;
        return undefined;
      }
      hits += 1;
      return cloneCachedResult(existing);
    },
    set(key: string, value: CachedEndpointResult): void {
      store.set(key, cloneCachedResult(value));
    },
    clear(): void {
      store.clear();
      hits = 0;
      misses = 0;
    },
    stats(): VerificationCacheStats {
      return {
        hits,
        misses,
        entries: store.size,
      };
    },
  };
}
