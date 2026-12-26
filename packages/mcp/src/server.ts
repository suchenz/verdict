import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  discoverRoutesInSource,
  emitVerdictSpec,
  emptyAuditIR,
  importOpenApiSpec,
  importPrismaSchema,
  importSqlDdl,
  mergeAuditIRs,
  runAuditCheck,
  type AuditIR,
} from "@verdict-lang/audit";
import {
  compileAndCheck,
  compileWithResolver,
  diffSpecMigrations,
  diffSpecs,
  extractSpecLock,
  formatSpecDiffHuman,
  formatSpecDiffMarkdown,
  generateArtifacts,
  loadProgram,
  parse,
  parseSpecLock,
  shutdownZ3,
  type CheckPipelineResult,
  type CompileCheckOptions,
  type Diagnostic,
  type DiagnosticCategory,
  type ModuleResolver,
  type Program,
  type SolverMode,
  type SpecLockFile,
  type SqlDialect,
} from "@verdict-lang/compiler";
import { z } from "zod";

const VERSION = "0.8.1";
const DEFAULT_MAX_FILES = 64;
const DEFAULT_MAX_FILE_BYTES = 1_048_576;

export interface VerdictMcpServerOptions {
  rootDir?: string;
  maxFiles?: number;
  maxFileBytes?: number;
}

interface DiagnosticExplanation {
  category: DiagnosticCategory | "audit_drift" | "auth_flow";
  title: string;
  threat: string;
  fixPattern: string;
}

const DIAGNOSTIC_EXPLANATIONS: Record<string, DiagnosticExplanation> = {
  "VRD-E001": {
    category: "syntax",
    title: "Unterminated string literal",
    threat:
      "Lexical truncation can swallow subsequent guards, policies, or declarations.",
    fixPattern: 'Close every string literal with a matching double quote (").',
  },
  "VRD-E002": {
    category: "syntax",
    title: "Unterminated block comment",
    threat:
      "An unclosed comment can silently disable security declarations below it.",
    fixPattern: "Add the closing '*/' delimiter for every '/*' block comment.",
  },
  "VRD-E003": {
    category: "syntax",
    title: "Unexpected character or escape sequence",
    threat:
      "Unrecognized characters or escapes prevent deterministic parsing and verification.",
    fixPattern:
      "Remove stray characters and use only supported string escape sequences.",
  },
  "VRD-E010": {
    category: "syntax",
    title: "Malformed declaration syntax",
    threat:
      "Syntactic errors stop formal verification from checking the specification.",
    fixPattern:
      "Fix missing delimiters, names, or punctuation in the model, state, policy, annotation, or endpoint declaration.",
  },
  "VRD-E011": {
    category: "syntax",
    title: "Unexpected top-level token",
    threat:
      "Top-level garbage breaks module framing and leaves contracts unchecked.",
    fixPattern:
      "Start top-level declarations with model, state, policy, endpoint, or an @annotation.",
  },
  "VRD-E012": {
    category: "syntax",
    title: "Invalid endpoint clause",
    threat:
      "Malformed effects, requires, or ensures clauses leave endpoint boundaries unverified.",
    fixPattern:
      "Use 'effects { ... }', 'requires { ... }', and 'ensures { ... }' before the endpoint body '{ ... }'.",
  },
  "VRD-E013": {
    category: "syntax",
    title: "Expected expression",
    threat:
      "Incomplete expressions prevent static checking of guards, policies, and invariants.",
    fixPattern:
      "Provide a valid literal, identifier, call, parenthesized expression, list, or object.",
  },
  "VRD-E020": {
    category: "syntax",
    title: "Circular module import",
    threat:
      "Cyclic imports prevent deterministic topological ordering of models, predicates, and policies.",
    fixPattern:
      "Break the circular import by moving shared models or predicates into a common file.",
  },
  "VRD-E021": {
    category: "syntax",
    title: "Missing or unreadable imported module",
    threat:
      "Unresolved module imports leave models, policies, or predicates missing from verification.",
    fixPattern:
      "Verify the relative import path and ensure the target .vrd file exists.",
  },
  "VRD-E101": {
    category: "type",
    title: "Duplicate declaration",
    threat:
      "Shadowed models, fields, state machines, policies, or endpoints create ambiguous security rules.",
    fixPattern:
      "Rename or remove the duplicate declaration so every identifier is unique.",
  },
  "VRD-E102": {
    category: "type",
    title: "Invalid declaration target",
    threat:
      "Policies or state machines attached to missing models or non-State fields silently fail to protect data.",
    fixPattern:
      "Point state and policy declarations at an existing model and a State<...> field.",
  },
  "VRD-E103": {
    category: "type",
    title: "Undefined symbol or field",
    threat:
      "Referencing nonexistent variables, fields, or database operations breaks type soundness.",
    fixPattern:
      "Declare the variable or model field first, or fix the field/operation name.",
  },
  "VRD-E104": {
    category: "type",
    title: "Type mismatch",
    threat:
      "Type confusion in guards, policies, invariants, returns, or filters invalidates downstream proofs.",
    fixPattern:
      "Align expression types with declared Bool, Int, String, Id, model, or object contracts.",
  },
  "VRD-E105": {
    category: "type",
    title: "Unknown type or model reference",
    threat:
      "Unresolved type, @ref, or effect model references prevent relational and effect checking.",
    fixPattern:
      "Declare the referenced model or use a built-in type (Id, Int, String, Bool, AuthUser, List, Option, State).",
  },
  "VRD-E106": {
    category: "type",
    title: "Unnarrowed optional value",
    threat:
      "Accessing fields, transitioning states, or returning the nullable result of 'db.<Model>.find(...)' without checking for null can crash handlers or bypass null-safe access checks.",
    fixPattern:
      "Narrow the optional value first with 'guard <var> != null else deny(404)' or 'if <var> != null { ... }'.",
  },
  "VRD-E107": {
    category: "type",
    title: "Recursive predicate cycle",
    threat:
      "Direct or indirect recursion between 'pred' declarations prevents finite SMT expansion and causes non-termination at runtime.",
    fixPattern:
      "Remove the recursive call cycle between pred declarations.",
  },
  "VRD-E201": {
    category: "access_control",
    title: "Missing object-level access control (IDOR)",
    threat:
      "An authenticated caller can read, update, or delete another tenant's or user's record by guessing its ID.",
    fixPattern:
      "Add a guard enforcing the model's policy predicate before accessing or returning the record, e.g. 'guard actor.id == row.ownerId || actor.role == \"admin\" else deny(403)'.",
  },
  "VRD-E202": {
    category: "access_control",
    title: "Unscoped list query (BOLA)",
    threat:
      "A collection query can return rows belonging to other users or tenants without policy filtering.",
    fixPattern:
      "Filter the 'db.Model.list({ ... })' call with the policy predicate or guard the actor role/scope before querying.",
  },
  "VRD-E301": {
    category: "pii",
    title: "Secret exposure",
    threat:
      "@secret credentials or keys can leak into API responses, logs, or outbound HTTP requests.",
    fixPattern:
      "Remove @secret fields from return values, log calls, and outbound HTTP payloads.",
  },
  "VRD-E302": {
    category: "pii",
    title: "Unredacted PII exposure",
    threat:
      "@pii personal data can leak into API responses, logs, or outbound HTTP calls without masking.",
    fixPattern:
      "Wrap the @pii value in 'redact(...)' or 'anonymize(...)', or exclude the field from the sink.",
  },
  "VRD-E401": {
    category: "invariant",
    title: "Field invariant violation",
    threat:
      "A database create or update can persist an invalid domain value such as a negative balance or amount.",
    fixPattern:
      "Add a guard before 'db.Model.create/update(...)' guaranteeing the field invariant holds on every path.",
  },
  "VRD-E402": {
    category: "invariant",
    title: "Endpoint postcondition violation",
    threat:
      "An execution path can return without satisfying an 'ensures { ... }' contract such as balance conservation.",
    fixPattern:
      "Guard preconditions or adjust state updates so every return path satisfies all 'ensures' clauses.",
  },
  "VRD-E403": {
    category: "invariant",
    title: "Incomplete verification (fail-closed)",
    threat:
      "A solver returned 'unknown' or an endpoint exceeded the 32-path verification limit, leaving one or more security obligations unproved.",
    fixPattern:
      "Re-run with '--solver z3', simplify non-linear expressions, or split high-branching endpoints so every path and obligation is completely verified.",
  },
  "VRD-W401": {
    category: "invariant",
    title: "Pre-transaction read mutated inside transaction (TOCTOU warning)",
    threat:
      "Reading a row before 'transaction { ... }' and overwriting it inside the transaction can race with concurrent writers and overwrite newer state.",
    fixPattern:
      "Move 'db.<Model>.get(...)' or 'find(...)' and its guards inside 'transaction { ... }', or use atomic 'db.<Model>.increment(...)' for numeric deltas.",
  },
  "VRD-E501": {
    category: "state_machine",
    title: "Unknown state in state machine declaration",
    threat:
      "Transitions referencing undeclared state literals leave workflow graphs inconsistent.",
    fixPattern:
      "Use only state names listed in the model field's 'State<A | B | ...>' declaration.",
  },
  "VRD-E502": {
    category: "state_machine",
    title: "Invalid transition target",
    threat:
      "Transitioning a non-State field or field without a declared state machine bypasses lifecycle rules.",
    fixPattern:
      "Declare the field as 'State<...>' and define a matching 'state Model.field { ... }' block.",
  },
  "VRD-E503": {
    category: "state_machine",
    title: "Undeclared target state literal",
    threat:
      "A 'transition' statement can place a record into a state that does not exist in its schema.",
    fixPattern:
      "Transition only to a state literal declared in 'State<...>' for that field.",
  },
  "VRD-E504": {
    category: "state_machine",
    title: "Illegal state transition",
    threat:
      "Workflow skipping or reverting (e.g. Draft -> Paid or Closed -> Open) violates business integrity.",
    fixPattern:
      "Guard the current state before transitioning so only edges declared in 'state Model.field { ... }' are reachable.",
  },
  "VRD-E510": {
    category: "effect",
    title: "Undeclared side effect",
    threat:
      "An endpoint performs hidden database, log, or outbound HTTP actions outside its declared capability contract.",
    fixPattern:
      "Add the required effect (db.read(M), db.write(M), db.delete(M), log.write, or http.<method>) to the endpoint's 'effects { ... }' clause.",
  },
  "VRD-W511": {
    category: "effect",
    title: "Mutating extern function called inside transaction",
    threat:
      "A non-@readonly extern function's side effects run outside the database transaction and will not roll back if the transaction aborts, risking inconsistent external and database state.",
    fixPattern:
      "Move the extern function call outside 'transaction { ... }', or annotate it '@readonly' if it has no side effects.",
  },
  "VRD-E601": {
    category: "agentic_security",
    title: "Unsanitized untrusted input flow",
    threat:
      "Prompt-injection or user-controlled @untrusted data flows into a sensitive guard, DB write, or HTTP sink.",
    fixPattern:
      "Pass @untrusted values through 'sanitize(...)' before using them in guards, database writes, or outbound HTTP calls.",
  },
  "VRD-E602": {
    category: "agentic_security",
    title: "Missing or invalid @rate_limit",
    threat:
      "Unbounded endpoints are vulnerable to brute-force probing, scraping, and runaway AI agent loops.",
    fixPattern:
      "Annotate the endpoint with '@rate_limit(max: N, per: \"1m\")' using a positive integer max and non-empty period.",
  },
  "VRD-E603": {
    category: "agentic_security",
    title: "Conflicting @human_only and @agent_allowed",
    threat:
      "Ambiguous principal annotations can accidentally grant AI agents access to human-only endpoints.",
    fixPattern:
      "Keep only one of '@human_only' or '@agent_allowed(...)' on the endpoint.",
  },
  "VRD-E604": {
    category: "agentic_security",
    title: "SSRF or unauthorized outbound egress",
    threat:
      "Unallowlisted, dynamic, non-HTTPS, or internal-network HTTP calls enable SSRF and data exfiltration.",
    fixPattern:
      "Declare '@egress_allow([\"https://host\"])' on the endpoint and call 'http.<method>' with a static public HTTPS literal matching an allowed origin.",
  },
  "VRD-E605": {
    category: "agentic_security",
    title: "Missing approval gate on privileged call",
    threat:
      "A @require_approval endpoint can execute deletes or outbound HTTP calls without explicit human approval.",
    fixPattern:
      "Dominate every privileged 'db.*.delete' or 'http.*' call with 'guard approval.verify({ ... }) else deny(403)'.",
  },
  "VRD-W605": {
    category: "agentic_security",
    title: "Unsigned boolean approval guard (warning)",
    threat:
      "A @require_approval guard using a plain boolean flag (e.g. humanApproved: Bool) can be forged by the caller or AI agent.",
    fixPattern:
      "Replace the boolean flag with 'guard approval.verify({ ... }) else deny(403)' bound to the sensitive arguments and verify a signed single-use x-verdict-approval token.",
  },
  "VRD-E606": {
    category: "agentic_security",
    title: "Unconstrained @agent_allowed on mutating endpoint",
    threat:
      "Autonomous agents given unrestricted write/delete/egress access can cause unbounded state or financial damage.",
    fixPattern:
      "Restrict '@agent_allowed(...)' with explicit bounds such as 'maxAmount: N' or 'scopes: [...]', or mark the endpoint '@human_only'.",
  },
  "VRD-E607": {
    category: "agentic_security",
    title: "Unbounded or invalid list pagination",
    threat:
      "Unbounded 'limit' or negative 'offset' values in 'db.<Model>.list(...)' enable data dumping, denial of service, and malformed SQL pagination.",
    fixPattern:
      "Guard pagination bounds before querying: 'guard limit >= 1 && limit <= 100 else deny(400)' and 'guard offset >= 0 else deny(400)'.",
  },
  "VRD-E701": {
    category: "spec_tamper",
    title: "Locked specification tampering detected",
    threat:
      "An agent or edit weakened or removed a model, invariant, policy, state rule, or endpoint annotation locked by a human reviewer.",
    fixPattern:
      "Restore the locked specification rule or have a human reviewer re-run 'verdict lock <file>' after approving the change.",
  },
  "VRD-A101": {
    category: "audit_drift",
    title: "Mapped application source file drifted",
    threat:
      "A real route handler was modified after its Verdict shadow specification was last verified, so new authorization or invariant bugs can slip through unchecked.",
    fixPattern:
      "Re-translate the updated handler into app.vrd, run 'verdict audit check', then run 'verdict audit sync --endpoint <name> --mark-verified'.",
  },
  "VRD-A102": {
    category: "audit_drift",
    title: "Tracked database or API schema source drifted",
    threat:
      "An underlying SQL, Prisma, or OpenAPI schema changed without updating models.vrd and policies.vrd, leaving new columns or tables unverified.",
    fixPattern:
      "Update models.vrd and policies.vrd to match the schema changes, verify with 'verdict audit check', then run 'verdict audit sync'.",
  },
  "VRD-A103": {
    category: "audit_drift",
    title: "Endpoint audit mapping is pending, missing, or unverified",
    threat:
      "An endpoint tracked in audit.manifest.json either has no verified Verdict specification yet or points to a missing source file.",
    fixPattern:
      "Translate the route handler into app.vrd and mark it verified with 'verdict audit sync --endpoint <name> --mark-verified', or fix the missing sourceFile path.",
  },
  "VRD-A104": {
    category: "audit_drift",
    title: "Verdict endpoint is not mapped to any source file",
    threat:
      "An endpoint exists in app.vrd without an audit.manifest.json mapping, so future code edits will not trigger drift detection.",
    fixPattern:
      "Add an entry mapping this endpoint to its real source file and SHA-256 hash in audit.manifest.json.",
  },
  "VRD-A105": {
    category: "audit_drift",
    title: "Newly discovered route is missing from audit manifest",
    threat:
      "A new API route was added to the codebase outside Verdict shadow-audit tracking, bypassing policy and invariant review.",
    fixPattern:
      "Run 'verdict audit sync --discover' to register it as pending, then model and verify it in app.vrd.",
  },
  "VRD-A201": {
    category: "auth_flow",
    title: "Weak or fast password hashing",
    threat:
      "Fast general-purpose hashes (MD5, SHA-1, or raw SHA-256/SHA-512) used near password handling are vulnerable to high-speed offline brute-force cracking.",
    fixPattern:
      "Use a memory-hard password KDF such as argon2id, scrypt, or bcrypt with a unique per-user salt.",
  },
  "VRD-A202": {
    category: "auth_flow",
    title: "Insecure authentication or session cookie",
    threat:
      "Session or auth cookies missing HttpOnly, Secure, or SameSite attributes expose tokens to XSS theft, plaintext transport interception, or CSRF.",
    fixPattern:
      "Set httpOnly: true, secure: true, and sameSite: 'lax' or 'strict' on authentication cookies and Set-Cookie headers.",
  },
  "VRD-A203": {
    category: "auth_flow",
    title: "Potential account enumeration",
    threat:
      "Returning distinct error messages for unknown users versus wrong passwords on login or password-reset routes allows attackers to enumerate valid accounts.",
    fixPattern:
      "Return a generic error message (e.g. 'Invalid credentials') for both unknown accounts and wrong passwords, and equalize response timing.",
  },
  "VRD-A204": {
    category: "auth_flow",
    title: "Auth endpoint missing rate-limiting guard",
    threat:
      "Unthrottled login, signup, OTP, MFA, or password-reset endpoints are vulnerable to brute-force and credential-stuffing attacks.",
    fixPattern:
      "Apply rate limiting (per-IP and per-account backoff/lockout or Verdict @rate_limit) to authentication routes.",
  },
  "VRD-A205": {
    category: "auth_flow",
    title: "OAuth/OIDC callback missing state or PKCE verification",
    threat:
      "OAuth/OIDC callbacks that skip CSRF 'state' validation or PKCE (code_verifier/code_challenge) are vulnerable to login CSRF and authorization code interception.",
    fixPattern:
      "Validate a cryptographically random CSRF 'state' parameter and enforce PKCE (code_challenge / code_verifier) on OAuth/OIDC callbacks.",
  },
  "VRD-A206": {
    category: "auth_flow",
    title: "Unauthenticated verify_jwt=false Edge Function or webhook replay bypass",
    threat:
      "An Edge Function with verify_jwt = false and service-role DB access without internal auth exposes privileged data, and unguarded Number(timestamp) replay checks bypass expiration on NaN.",
    fixPattern:
      "Enable verify_jwt = true or enforce caller JWT/role/signature checks before using service-role credentials, and validate Number.isFinite(ts) before webhook replay comparisons.",
  },
  "VRD-A207": {
    category: "auth_flow",
    title: "Unguarded environment secret comparison (Bearer undefined bypass)",
    threat:
      "Comparing an Authorization header or token directly against a template literal or env var without verifying it is non-empty allows requests like 'Bearer undefined' when the secret is unset, and uses non-constant-time comparison.",
    fixPattern:
      "Check that the env var is defined and non-empty (fail closed with 500/401 when missing), then compare secrets using crypto.timingSafeEqual.",
  },
  "VRD-A208": {
    category: "auth_flow",
    title: "Overly permissive RLS policy (USING/WITH CHECK true)",
    threat:
      "An RLS policy granting INSERT, UPDATE, DELETE, ALL, or SELECT on tenant/PII/secret tables with USING (true) or WITH CHECK (true) outside privileged database roles lets unauthorized callers read or mutate rows directly.",
    fixPattern:
      "Restrict broad RLS policies to privileged roles (e.g. service_role, postgres) or enforce explicit user, tenant, or admin predicates.",
  },
  "VRD-A209": {
    category: "auth_flow",
    title: "SQL privilege, SECURITY DEFINER, or token-expiry flaw",
    threat:
      "Privileged SECURITY DEFINER functions missing REVOKE FROM PUBLIC or SET search_path enable privilege escalation; table-level GRANT statements can clobber prior column-level REVOKEs or expose @secret columns; token tables without expiration columns allow permanent credential reuse.",
    fixPattern:
      "Revoke EXECUTE FROM PUBLIC and pin SET search_path on SECURITY DEFINER functions, use column-level GRANTs excluding @secret columns, re-apply column REVOKEs after broad GRANTs, and add a NOT NULL expires_at column to security token tables.",
  },
  "VRD-A210": {
    category: "auth_flow",
    title: "Fail-open security guard",
    threat:
      "Returning plaintext when an encryption key is missing, following redirects or ignoring DNS errors in SSRF guards, or returning HTTP 200 on arbitrary webhook idempotency DB errors silently disables security enforcement.",
    fixPattern:
      "Fail closed: throw/return an error when keys are missing, disable automatic redirects and deny on DNS failure/empty results, and return 200 for webhook idempotency conflicts only on known unique-constraint error codes.",
  },
  "VRD-A211": {
    category: "auth_flow",
    title: "Unverified or offline JWT decoding",
    threat:
      "Decoding JWT payloads without cryptographic signature verification (jwt.decode, decodeJwt, verify_signature=False, manual base64 splitting, or offline getClaims) lets attackers forge arbitrary identity claims.",
    fixPattern:
      "Verify JWT signatures, issuer, audience, and expiry using jwt.verify(), jose jwtVerify(), or server-side .auth.getUser() before trusting claims.",
  },
  "VRD-A212": {
    category: "auth_flow",
    title: "Unsafe query/filter interpolation or authenticated wildcard CORS",
    threat:
      "Interpolating dynamic input directly into raw SQL or query filter strings enables injection; wildcard Access-Control-Allow-Origin: '*' on credentialed or authenticated endpoints weakens origin isolation.",
    fixPattern:
      "Use parameterized queries and strict allowlist/encodeURIComponent escaping for filter expressions, and reflect only explicitly allowlisted origins on credentialed or authenticated CORS responses.",
  },
  "VRD-A213": {
    category: "auth_flow",
    title: "Unsafe payment SDK call",
    threat:
      "Mutating payment SDK calls without idempotency keys risk duplicate charges/refunds on retry, email-based Stripe customer lookups risk cross-tenant billing hijack or phantom downgrades, and unthrottled payment routes risk billing abuse.",
    fixPattern:
      "Pass a deterministic idempotencyKey/idempotency_key on mutating payment calls, look up customers by verified stripe_customer_id via stripe.customers.retrieve(), and enforce per-user/per-IP rate limiting on payment endpoints.",
  },
  "VRD-A214": {
    category: "auth_flow",
    title: "Sensitive data (PII or secret) written to server logs",
    threat:
      "Writing raw emails, phone numbers, tax IDs, passwords, API keys, or tokens into server logs leaks credentials and personal data into log aggregators and retention stores.",
    fixPattern:
      "Remove secrets from logs completely and wrap any logged PII identifiers in redact(), anonymize(), or mask() helpers.",
  },
};

const EXAMPLE_NAMES = [
  "saas-invoices",
  "wallet-transfer",
  "ai-support-agent",
  "org-projects",
  "modular-saas",
  "fullstack-demo",
  "auth-token-flow",
] as const;

type ExampleName = (typeof EXAMPLE_NAMES)[number];

const EXAMPLE_SUMMARIES: Record<ExampleName, string> = {
  "saas-invoices":
    "Multi-tenant SaaS invoices with IDOR protection, @pii taxId boundary, state transitions, and @human_only deletion.",
  "wallet-transfer":
    "Wallet transfers with balance >= 0 invariant, conservation postcondition, @secret key isolation, and bounded @agent_allowed(maxAmount: 500).",
  "ai-support-agent":
    "Flagship agentic AI defense combining @untrusted sanitization, @pii redaction, @require_approval gate, and @egress_allow SSRF prevention.",
  "org-projects":
    "Multi-tenant relational RBAC across Org, Membership, and Project with @ref foreign keys and scoped list queries.",
  "modular-saas":
    "Multi-file diamond-DAG specification importing models.vrd and policies.vrd with reusable predicates and bounded pagination.",
  "fullstack-demo":
    "Self-contained full-stack demo compiling to Hono server, typed client, and SQLite DDL.",
  "auth-token-flow":
    "Single-use password-reset and magic-link token lifecycle with @secret tokenHash isolation, @pii email redaction, @human_only guardrails, and runtime-enforced state transitions.",
};

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const BUNDLED_EXAMPLES_DIR = path.resolve(MODULE_DIR, "../examples");
const MONOREPO_EXAMPLES_DIR = path.resolve(MODULE_DIR, "../../../examples");
const EXAMPLES_DIR = existsSync(BUNDLED_EXAMPLES_DIR)
  ? BUNDLED_EXAMPLES_DIR
  : MONOREPO_EXAMPLES_DIR;

function jsonTextResult(payload: unknown, isError = false) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true as const } : {}),
  };
}

async function runSafeTool(
  fn: () => Promise<ReturnType<typeof jsonTextResult>>,
): Promise<ReturnType<typeof jsonTextResult>> {
  try {
    return await fn();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return jsonTextResult({ ok: false, error: message }, true);
  }
}

function parseOptionalLock(
  lockJson: string | undefined,
  file: string,
  maxFileBytes: number,
): { lock?: SpecLockFile; errorResult?: ReturnType<typeof jsonTextResult> } {
  if (lockJson === undefined) {
    return {};
  }
  if (Buffer.byteLength(lockJson, "utf8") > maxFileBytes) {
    return {
      errorResult: jsonTextResult(
        {
          ok: false,
          error: `Lockfile exceeds maximum allowed size (${maxFileBytes} bytes)`,
        },
        true,
      ),
    };
  }
  try {
    return { lock: parseSpecLock(lockJson) };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const diagnostic: Diagnostic = {
      code: "VRD-E701",
      severity: "error",
      category: "spec_tamper",
      message: `Invalid spec lockfile JSON: ${message}`,
      span: { file, startLine: 1, startCol: 1, endLine: 1, endCol: 1 },
      fixHint:
        "Pass valid JSON produced by verdict_lock or 'verdict lock <file>'.",
    };
    return {
      errorResult: jsonTextResult(
        {
          ok: false,
          errorCount: 1,
          diagnostics: [diagnostic],
        },
        true,
      ),
    };
  }
}

function countDiagnostics(diagnostics: Diagnostic[]): {
  errorCount: number;
  warningCount: number;
} {
  let errorCount = 0;
  let warningCount = 0;
  for (const d of diagnostics) {
    if (d.severity === "error") {
      errorCount += 1;
    } else {
      warningCount += 1;
    }
  }
  return { errorCount, warningCount };
}

interface ResolvedMcpConfig {
  canonicalRoot: string | undefined;
  maxFiles: number;
  maxFileBytes: number;
}

function normPathKey(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === "win32"
    ? resolved.replaceAll("\\", "/").toLowerCase()
    : resolved;
}

function isVrdPath(filePath: string): boolean {
  return filePath.toLowerCase().endsWith(".vrd");
}

function isJsonLockPath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return lower.endsWith(".lock.json") || lower.endsWith(".json");
}

function lookupVirtualFile(
  filePath: string,
  files: Record<string, string> | undefined,
): string | undefined {
  if (files === undefined) {
    return undefined;
  }
  if (Object.prototype.hasOwnProperty.call(files, filePath)) {
    return files[filePath];
  }
  const absTarget = path.resolve(filePath);
  const targetKey = normPathKey(absTarget);
  for (const [k, content] of Object.entries(files)) {
    if (normPathKey(path.resolve(k)) === targetKey) {
      return content;
    }
  }
  return undefined;
}

function assertFileWithinRoot(
  filePath: string,
  canonicalRoot: string,
): string {
  const absTarget = path.resolve(filePath);
  assertWithinRoot(absTarget, canonicalRoot);
  let realTarget: string;
  try {
    realTarget = realpathSync(absTarget);
  } catch {
    throw new Error(`File not found: ${filePath}`);
  }
  assertWithinRoot(realTarget, canonicalRoot);
  return realTarget;
}

function loadMcpDiffSide(
  side: "old" | "new",
  args: {
    file?: string | undefined;
    source?: string | undefined;
    lock?: string | undefined;
    files?: Record<string, string> | undefined;
  },
  config: ResolvedMcpConfig,
):
  | { input: SpecLockFile | Program; errorResult?: undefined }
  | { errorResult: ReturnType<typeof jsonTextResult>; input?: undefined } {
  if (args.lock !== undefined) {
    const parsedLock = parseOptionalLock(
      args.lock,
      args.file ?? `${side}.lock.json`,
      config.maxFileBytes,
    );
    if (parsedLock.errorResult !== undefined) {
      return { errorResult: parsedLock.errorResult };
    }
    if (parsedLock.lock === undefined) {
      return {
        errorResult: jsonTextResult(
          { ok: false, error: `Invalid ${side}Lock payload.` },
          true,
        ),
      };
    }
    return { input: parsedLock.lock };
  }

  if (args.source !== undefined) {
    if (Buffer.byteLength(args.source, "utf8") > config.maxFileBytes) {
      throw new Error(
        `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
      );
    }
    const loaded = loadMcpProgram(
      { source: args.source, file: args.file, files: args.files },
      config,
    );
    if (loaded.errorResult !== undefined) {
      return { errorResult: loaded.errorResult };
    }
    const { errorCount } = countDiagnostics(loaded.diagnostics);
    if (errorCount > 0) {
      return {
        errorResult: jsonTextResult(
          {
            ok: false,
            errorCount,
            diagnostics: loaded.diagnostics,
          },
          true,
        ),
      };
    }
    return { input: loaded.program };
  }

  if (args.file !== undefined) {
    const virtualRaw = lookupVirtualFile(args.file, args.files);

    if (isVrdPath(args.file)) {
      if (virtualRaw === undefined) {
        let realTarget: string;
        if (config.canonicalRoot !== undefined) {
          realTarget = assertFileWithinRoot(args.file, config.canonicalRoot);
        } else {
          try {
            realTarget = realpathSync(path.resolve(args.file));
          } catch {
            throw new Error(`File not found: ${args.file}`);
          }
        }
        if (!isVrdPath(realTarget)) {
          throw new Error(`Expected a '.vrd' file: ${args.file}`);
        }
      }
      const loaded = loadMcpProgram({ file: args.file, files: args.files }, config);
      if (loaded.errorResult !== undefined) {
        return { errorResult: loaded.errorResult };
      }
      const { errorCount } = countDiagnostics(loaded.diagnostics);
      if (errorCount > 0) {
        return {
          errorResult: jsonTextResult(
            {
              ok: false,
              errorCount,
              diagnostics: loaded.diagnostics,
            },
            true,
          ),
        };
      }
      return { input: loaded.program };
    }

    if (isJsonLockPath(args.file)) {
      let raw: string;
      if (virtualRaw !== undefined) {
        if (args.files !== undefined && Object.keys(args.files).length > config.maxFiles) {
          throw new Error(`Module limit exceeded (max ${config.maxFiles} files)`);
        }
        if (Buffer.byteLength(virtualRaw, "utf8") > config.maxFileBytes) {
          throw new Error(
            `Lockfile exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
          );
        }
        raw = virtualRaw;
      } else {
        let realTarget: string;
        if (config.canonicalRoot !== undefined) {
          realTarget = assertFileWithinRoot(args.file, config.canonicalRoot);
        } else {
          try {
            realTarget = realpathSync(path.resolve(args.file));
          } catch {
            throw new Error(`File not found: ${args.file}`);
          }
        }
        if (!isJsonLockPath(realTarget)) {
          throw new Error(`Expected a '.lock.json' or '.json' file: ${args.file}`);
        }
        const stat = statSync(realTarget);
        if (!stat.isFile()) {
          throw new Error(`Expected a regular file: ${args.file}`);
        }
        if (stat.size > config.maxFileBytes) {
          throw new Error(
            `Lockfile exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
          );
        }
        raw = readFileSync(realTarget, "utf8");
      }

      const parsedLock = parseOptionalLock(raw, args.file, config.maxFileBytes);
      if (parsedLock.errorResult !== undefined) {
        return { errorResult: parsedLock.errorResult };
      }
      if (parsedLock.lock === undefined) {
        return {
          errorResult: jsonTextResult(
            { ok: false, error: `Invalid lockfile '${args.file}'.` },
            true,
          ),
        };
      }
      return { input: parsedLock.lock };
    }

    throw new Error(
      `Unsupported ${side}File '${args.file}': expected '.vrd', '.lock.json', or '.json'.`,
    );
  }

  return {
    errorResult: jsonTextResult(
      {
        ok: false,
        error: `Provide at least one of '${side}File', '${side}Source', or '${side}Lock'.`,
      },
      true,
    ),
  };
}

function assertWithinRoot(
  targetPath: string,
  canonicalRoot: string,
): void {
  const rel = path.relative(canonicalRoot, targetPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error("Module path escapes configured root directory");
  }
}

function createSafeMcpModuleResolver(params: {
  entryResolved: string;
  source: string | undefined;
  files: Record<string, string> | undefined;
  allowDiskRead: boolean;
  config: ResolvedMcpConfig;
}): ModuleResolver {
  const { entryResolved, source, files, allowDiskRead, config } = params;
  const entryDir = path.dirname(entryResolved);
  const entryKey = normPathKey(entryResolved);
  const cwdVirtualMap = new Map<string, string>();
  const entryDirVirtualMap = new Map<string, string>();
  if (files !== undefined) {
    const entries = Object.entries(files);
    if (entries.length > config.maxFiles) {
      throw new Error(`Module limit exceeded (max ${config.maxFiles} files)`);
    }
    const maxTotalBytes = config.maxFiles * config.maxFileBytes;
    let totalBytes = 0;
    for (const [key, content] of entries) {
      const byteLen = Buffer.byteLength(content, "utf8");
      if (byteLen > config.maxFileBytes) {
        throw new Error(
          `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
        );
      }
      totalBytes += byteLen;
      if (totalBytes > maxTotalBytes) {
        throw new Error(
          `Total virtual modules size exceeds limit (${maxTotalBytes} bytes)`,
        );
      }
      const cwdResolved = path.resolve(key);
      cwdVirtualMap.set(normPathKey(cwdResolved), content);
      if (!path.isAbsolute(key)) {
        const entryDirResolved = path.resolve(entryDir, key);
        entryDirVirtualMap.set(normPathKey(entryDirResolved), content);
      }
    }
  }
  let readCount = 0;

  return {
    resolve(fromFile: string, specifier: string): string {
      if (!isVrdPath(specifier)) {
        throw new Error("Only '.vrd' module imports are allowed");
      }
      return path.resolve(path.dirname(fromFile), specifier);
    },
    read(resolvedFile: string): string {
      if (readCount >= config.maxFiles) {
        throw new Error(`Module limit exceeded (max ${config.maxFiles} files)`);
      }
      readCount += 1;

      const key = normPathKey(resolvedFile);
      if (source !== undefined && key === entryKey) {
        if (Buffer.byteLength(source, "utf8") > config.maxFileBytes) {
          throw new Error(
            `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
          );
        }
        return source;
      }

      const virtualContent = cwdVirtualMap.get(key) ?? entryDirVirtualMap.get(key);
      if (virtualContent !== undefined) {
        if (Buffer.byteLength(virtualContent, "utf8") > config.maxFileBytes) {
          throw new Error(
            `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
          );
        }
        return virtualContent;
      }

      if (!allowDiskRead) {
        throw new Error(
          `Imported module '${resolvedFile}' not found in virtual files map`,
        );
      }

      if (!isVrdPath(resolvedFile)) {
        throw new Error("Only '.vrd' files can be read from disk");
      }

      const absTarget = path.resolve(resolvedFile);
      if (config.canonicalRoot !== undefined) {
        assertWithinRoot(absTarget, config.canonicalRoot);
      }
      let realTarget: string;
      try {
        realTarget = realpathSync(absTarget);
      } catch {
        throw new Error(`File not found: ${resolvedFile}`);
      }
      if (config.canonicalRoot !== undefined) {
        assertWithinRoot(realTarget, config.canonicalRoot);
      }
      if (!isVrdPath(realTarget)) {
        throw new Error("Only '.vrd' files can be read from disk");
      }

      const stat = statSync(realTarget);
      if (!stat.isFile()) {
        throw new Error(`Expected a regular file: ${resolvedFile}`);
      }
      if (stat.size > config.maxFileBytes) {
        throw new Error(
          `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
        );
      }
      return readFileSync(realTarget, "utf8");
    },
  };
}

const VRD_IMPORT_SPEC_RE = /\bimport\s+["']([^"']+\.vrd)["']/g;

function inferEntryFromVirtualFiles(
  files: Record<string, string>,
): { entry?: string; error?: string } {
  const keys = Object.keys(files);
  if (keys.length === 0) {
    return { error: "Virtual 'files' map is empty." };
  }
  if (keys.length === 1) {
    return { entry: keys[0]! };
  }
  const vrdKeys = keys.filter((k) => isVrdPath(k));
  if (vrdKeys.length === 0) {
    return {
      error: "Virtual 'files' map contains no '.vrd' files. Specify 'file' as the entry point.",
    };
  }
  if (vrdKeys.length === 1) {
    return { entry: vrdKeys[0]! };
  }

  const keyByResolved = new Map<string, string>();
  for (const key of vrdKeys) {
    keyByResolved.set(normPathKey(path.resolve(key)), key);
  }
  const importedKeys = new Set<string>();
  for (const key of vrdKeys) {
    const content = files[key] ?? "";
    const fromDir = path.dirname(path.resolve(key));
    VRD_IMPORT_SPEC_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = VRD_IMPORT_SPEC_RE.exec(content)) !== null) {
      const targetKey = keyByResolved.get(normPathKey(path.resolve(fromDir, m[1]!)));
      if (targetKey !== undefined && targetKey !== key) {
        importedKeys.add(targetKey);
      }
    }
  }

  const rootKeys = vrdKeys.filter((k) => !importedKeys.has(k));
  if (rootKeys.length === 1) {
    return { entry: rootKeys[0]! };
  }

  const appKeys = vrdKeys.filter((k) => path.basename(k).toLowerCase() === "app.vrd");
  if (appKeys.length === 1) {
    return { entry: appKeys[0]! };
  }

  return {
    error: `Ambiguous virtual 'files' map: specify 'file' as the entry point (candidates: ${vrdKeys.join(", ")}).`,
  };
}

async function compileMcpInput(
  args: {
    source?: string | undefined;
    file?: string | undefined;
    files?: Record<string, string> | undefined;
    lock?: SpecLockFile | undefined;
    solver?: SolverMode | undefined;
  },
  config: ResolvedMcpConfig,
): Promise<
  | { result: CheckPipelineResult; targetFile: string; errorResult?: undefined }
  | { errorResult: ReturnType<typeof jsonTextResult>; result?: undefined; targetFile?: undefined }
> {
  let effectiveFile = args.file;
  if (args.source === undefined && effectiveFile === undefined) {
    if (args.files !== undefined) {
      const inferred = inferEntryFromVirtualFiles(args.files);
      if (inferred.error !== undefined || inferred.entry === undefined) {
        return {
          errorResult: jsonTextResult(
            { ok: false, error: inferred.error ?? "Could not infer entry file from 'files'." },
            true,
          ),
        };
      }
      effectiveFile = inferred.entry;
    } else {
      return {
        errorResult: jsonTextResult(
          {
            ok: false,
            error: "Provide at least one of 'source', 'file', or 'files'.",
          },
          true,
        ),
      };
    }
  }
  if (
    args.source !== undefined &&
    Buffer.byteLength(args.source, "utf8") > config.maxFileBytes
  ) {
    throw new Error(
      `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
    );
  }

  const targetFile = effectiveFile ?? "app.vrd";
  const checkOptions: CompileCheckOptions = {};
  if (args.lock !== undefined) {
    checkOptions.lock = args.lock;
  }
  if (args.solver !== undefined) {
    checkOptions.solver = args.solver;
  }

  if (args.source !== undefined && args.files === undefined) {
    const parsed = parse(args.source, targetFile);
    if ((parsed.program.imports?.length ?? 0) === 0) {
      const result = await compileAndCheck(args.source, targetFile, checkOptions);
      return { result, targetFile };
    }
  }

  const entryResolved = path.resolve(targetFile);
  const virtualEntry =
    effectiveFile !== undefined ? lookupVirtualFile(effectiveFile, args.files) : undefined;
  const resolver = createSafeMcpModuleResolver({
    entryResolved,
    source: args.source ?? virtualEntry,
    files: args.files,
    allowDiskRead:
      effectiveFile !== undefined &&
      args.files === undefined &&
      virtualEntry === undefined,
    config,
  });
  const result = await compileWithResolver(entryResolved, resolver, checkOptions);
  return { result, targetFile };
}

function loadMcpProgram(
  args: {
    source?: string | undefined;
    file?: string | undefined;
    files?: Record<string, string> | undefined;
  },
  config: ResolvedMcpConfig,
):
  | { program: Program; diagnostics: Diagnostic[]; targetFile: string; errorResult?: undefined }
  | { errorResult: ReturnType<typeof jsonTextResult>; program?: undefined; diagnostics?: undefined; targetFile?: undefined } {
  let effectiveFile = args.file;
  if (args.source === undefined && effectiveFile === undefined) {
    if (args.files !== undefined) {
      const inferred = inferEntryFromVirtualFiles(args.files);
      if (inferred.error !== undefined || inferred.entry === undefined) {
        return {
          errorResult: jsonTextResult(
            { ok: false, error: inferred.error ?? "Could not infer entry file from 'files'." },
            true,
          ),
        };
      }
      effectiveFile = inferred.entry;
    } else {
      return {
        errorResult: jsonTextResult(
          {
            ok: false,
            error: "Provide at least one of 'source', 'file', or 'files'.",
          },
          true,
        ),
      };
    }
  }
  if (
    args.source !== undefined &&
    Buffer.byteLength(args.source, "utf8") > config.maxFileBytes
  ) {
    throw new Error(
      `Module exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
    );
  }

  const targetFile = effectiveFile ?? "app.vrd";
  if (args.source !== undefined && args.files === undefined) {
    const parsed = parse(args.source, targetFile);
    if ((parsed.program.imports?.length ?? 0) === 0) {
      return {
        program: parsed.program,
        diagnostics: parsed.diagnostics,
        targetFile,
      };
    }
  }

  const entryResolved = path.resolve(targetFile);
  const virtualEntry =
    effectiveFile !== undefined ? lookupVirtualFile(effectiveFile, args.files) : undefined;
  const resolver = createSafeMcpModuleResolver({
    entryResolved,
    source: args.source ?? virtualEntry,
    files: args.files,
    allowDiskRead:
      effectiveFile !== undefined &&
      args.files === undefined &&
      virtualEntry === undefined,
    config,
  });
  const loaded = loadProgram(entryResolved, resolver);
  return {
    program: loaded.program,
    diagnostics: loaded.diagnostics,
    targetFile,
  };
}

export function createVerdictMcpServer(
  options?: VerdictMcpServerOptions,
): McpServer {
  const rawRoot = (
    options?.rootDir ??
    process.env["VERDICT_MCP_ROOT"] ??
    ""
  ).trim();
  let canonicalRoot: string | undefined;
  if (rawRoot.length > 0) {
    let resolvedRoot: string;
    try {
      resolvedRoot = realpathSync(rawRoot);
    } catch {
      throw new Error(`VERDICT_MCP_ROOT directory does not exist: ${rawRoot}`);
    }
    if (!statSync(resolvedRoot).isDirectory()) {
      throw new Error(`VERDICT_MCP_ROOT must be a directory: ${rawRoot}`);
    }
    canonicalRoot = resolvedRoot;
  }
  const config: ResolvedMcpConfig = {
    canonicalRoot,
    maxFiles: options?.maxFiles ?? DEFAULT_MAX_FILES,
    maxFileBytes: options?.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES,
  };

  const server = new McpServer({
    name: "verdict",
    version: VERSION,
  });

  server.registerTool(
    "verdict_check",
    {
      description:
        "Parse, typecheck, taint-check, and formally verify (builtin QF_LIA / Z3 SMT) a Verdict (.vrd) specification. Supports single-file source, disk file with relative imports, or virtual files map. Optionally enforces an immutable spec lockfile.",
      inputSchema: {
        source: z.string().optional().describe("Inline Verdict (.vrd) entry specification source."),
        file: z.string().optional().describe("Entry .vrd file path (optional when 'source' is provided or when 'files' has a single unambiguous root)."),
        files: z.record(z.string(), z.string()).optional().describe("Virtual module map of path -> .vrd content for multi-file specs."),
        lockJson: z.string().optional().describe("Full spec lockfile JSON produced by verdict_lock / 'verdict lock'."),
        solver: z.enum(["auto", "builtin", "z3"]).optional().describe("Verification solver mode."),
      },
    },
    async ({ source, file, files, lockJson, solver }) =>
      runSafeTool(async () => {
        const targetHint = file ?? "app.vrd";
        const parsedLock = parseOptionalLock(lockJson, targetHint, config.maxFileBytes);
        if (parsedLock.errorResult !== undefined) {
          return parsedLock.errorResult;
        }

        const compiled = await compileMcpInput(
          { source, file, files, lock: parsedLock.lock, solver },
          config,
        );
        if (compiled.errorResult !== undefined) {
          return compiled.errorResult;
        }
        const { result, targetFile } = compiled;
        const { errorCount, warningCount } = countDiagnostics(
          result.diagnostics,
        );

        return jsonTextResult({
          ok: errorCount === 0,
          version: VERSION,
          file: targetFile,
          errorCount,
          warningCount,
          ...(result.solverUsed !== undefined
            ? { solverUsed: result.solverUsed }
            : {}),
          diagnostics: result.diagnostics,
          provedClaims: result.provedClaims,
        });
      }),
  );

  server.registerTool(
    "verdict_build",
    {
      description:
        "Verify a Verdict (.vrd) specification and generate server.ts, client.ts, schema.sql, verdict.json, openapi.json, and mcp-tools.ts artifacts. Supports multi-file imports, virtual files map, solver mode, and SQL dialect (sqlite or postgres). Fails closed on any verification error.",
      inputSchema: {
        source: z.string().optional().describe("Inline Verdict (.vrd) entry specification source."),
        file: z.string().optional().describe("Entry .vrd file path (optional when 'source' is provided or when 'files' has a single unambiguous root)."),
        files: z.record(z.string(), z.string()).optional().describe("Virtual module map of path -> .vrd content for multi-file specs."),
        lockJson: z.string().optional().describe("Full spec lockfile JSON produced by verdict_lock / 'verdict lock'."),
        solver: z.enum(["auto", "builtin", "z3"]).optional().describe("Verification solver mode."),
        dialect: z.enum(["sqlite", "postgres"]).optional().describe("Target SQL dialect for generated schema.sql."),
      },
    },
    async ({ source, file, files, lockJson, solver, dialect }) =>
      runSafeTool(async () => {
        const targetHint = file ?? "app.vrd";
        const parsedLock = parseOptionalLock(lockJson, targetHint, config.maxFileBytes);
        if (parsedLock.errorResult !== undefined) {
          return parsedLock.errorResult;
        }

        const compiled = await compileMcpInput(
          { source, file, files, lock: parsedLock.lock, solver },
          config,
        );
        if (compiled.errorResult !== undefined) {
          return compiled.errorResult;
        }
        const { result, targetFile } = compiled;
        const { errorCount } = countDiagnostics(result.diagnostics);

        if (errorCount > 0) {
          return jsonTextResult(
            {
              ok: false,
              errorCount,
              diagnostics: result.diagnostics,
            },
            true,
          );
        }

        const sqlDialect: SqlDialect = dialect ?? "sqlite";
        const artifacts = generateArtifacts(
          result.program,
          result.checked,
          {
            diagnostics: result.diagnostics,
            provedClaims: result.provedClaims,
          },
          { sqlDialect },
        );

        return jsonTextResult({
          ok: true,
          file: targetFile,
          dialect: sqlDialect,
          ...(result.solverUsed !== undefined
            ? { solverUsed: result.solverUsed }
            : {}),
          serverTs: artifacts.serverTs,
          clientTs: artifacts.clientTs,
          schemaSql: artifacts.schemaSql,
          verdictJson: artifacts.verdictJson,
          openapiJson: artifacts.openapiJson,
          mcpToolsTs: artifacts.mcpToolsTs,
          provedClaims: result.provedClaims,
        });
      }),
  );

  server.registerTool(
    "verdict_lock",
    {
      description:
        "Verify a Verdict (.vrd) specification and extract its canonical SHA-256 spec lockfile JSON. Supports multi-file imports, virtual files map, and solver mode. Fails closed on any error.",
      inputSchema: {
        source: z.string().optional().describe("Inline Verdict (.vrd) entry specification source."),
        file: z.string().optional().describe("Entry .vrd file path (optional when 'source' is provided or when 'files' has a single unambiguous root)."),
        files: z.record(z.string(), z.string()).optional().describe("Virtual module map of path -> .vrd content for multi-file specs."),
        solver: z.enum(["auto", "builtin", "z3"]).optional().describe("Verification solver mode."),
      },
    },
    async ({ source, file, files, solver }) =>
      runSafeTool(async () => {
        const compiled = await compileMcpInput(
          { source, file, files, solver },
          config,
        );
        if (compiled.errorResult !== undefined) {
          return compiled.errorResult;
        }
        const { result, targetFile } = compiled;
        const { errorCount } = countDiagnostics(result.diagnostics);

        if (errorCount > 0) {
          return jsonTextResult(
            {
              ok: false,
              errorCount,
              diagnostics: result.diagnostics,
            },
            true,
          );
        }

        const lock = extractSpecLock(result.program);
        return jsonTextResult({
          ok: true,
          file: targetFile,
          hash: lock.hash,
          lockJson: JSON.stringify(lock, null, 2),
        });
      }),
  );

  server.registerTool(
    "verdict_diff",
    {
      description:
        "Semantically diff two Verdict specifications or spec lockfiles (policies, field invariants, state machines, taint annotations, and endpoint guardrails) using SMT equivalence checking. Fails closed on unknown, unparseable, or tampered inputs.",
      inputSchema: {
        oldFile: z.string().optional(),
        oldSource: z.string().optional(),
        oldLock: z.string().optional(),
        newFile: z.string().optional(),
        newSource: z.string().optional(),
        newLock: z.string().optional(),
        files: z.record(z.string(), z.string()).optional(),
        solver: z.enum(["auto", "builtin", "z3"]).optional(),
        format: z.enum(["json", "human", "markdown"]).optional(),
      },
    },
    async ({
      oldFile,
      oldSource,
      oldLock,
      newFile,
      newSource,
      newLock,
      files,
      solver,
      format,
    }) =>
      runSafeTool(async () => {
        const oldSide = loadMcpDiffSide(
          "old",
          { file: oldFile, source: oldSource, lock: oldLock, files },
          config,
        );
        if (oldSide.errorResult !== undefined) {
          return oldSide.errorResult;
        }
        const newSide = loadMcpDiffSide(
          "new",
          { file: newFile, source: newSource, lock: newLock, files },
          config,
        );
        if (newSide.errorResult !== undefined) {
          return newSide.errorResult;
        }

        const result = await diffSpecs(oldSide.input, newSide.input, {
          solver: solver ?? "auto",
        });

        const outputFormat = format ?? "json";
        if (outputFormat === "human") {
          return {
            content: [{ type: "text" as const, text: formatSpecDiffHuman(result) }],
          };
        }
        if (outputFormat === "markdown") {
          return {
            content: [{ type: "text" as const, text: formatSpecDiffMarkdown(result) }],
          };
        }
        return jsonTextResult(result);
      }),
  );

  server.registerTool(
    "verdict_migrate",
    {
      description:
        "Generate SQL schema migration DDL by diffing a baseline spec lockfile against a target Verdict (.vrd) specification. Fails closed on destructive changes unless allowDestructive is true.",
      inputSchema: {
        source: z.string().optional().describe("Inline Verdict (.vrd) entry specification source."),
        file: z.string().optional().describe("Entry .vrd file path (optional when 'source' is provided or when 'files' has a single unambiguous root)."),
        files: z.record(z.string(), z.string()).optional().describe("Virtual module map of path -> .vrd content for multi-file specs."),
        fromLockJson: z.string().optional().describe("Baseline spec lockfile JSON to diff from."),
        dialect: z.enum(["sqlite", "postgres"]).optional().describe("Target SQL dialect for generated migration DDL."),
        allowDestructive: z.boolean().optional().describe("Allow destructive DDL operations such as DROP TABLE/COLUMN."),
      },
    },
    async ({ source, file, files, fromLockJson, dialect, allowDestructive }) =>
      runSafeTool(async () => {
        const targetHint = file ?? "app.vrd";
        const parsedLock = parseOptionalLock(fromLockJson, targetHint, config.maxFileBytes);
        if (parsedLock.errorResult !== undefined) {
          return parsedLock.errorResult;
        }

        const loaded = loadMcpProgram({ source, file, files }, config);
        if (loaded.errorResult !== undefined) {
          return loaded.errorResult;
        }

        const { errorCount } = countDiagnostics(loaded.diagnostics);
        if (errorCount > 0) {
          return jsonTextResult(
            {
              ok: false,
              errorCount,
              diagnostics: loaded.diagnostics,
            },
            true,
          );
        }

        const plan = diffSpecMigrations(
          parsedLock.lock ?? null,
          extractSpecLock(loaded.program),
          {
            dialect: dialect ?? "sqlite",
            allowDestructive: allowDestructive ?? false,
          },
        );

        return jsonTextResult(
          {
            ok: plan.ok,
            version: VERSION,
            dialect: plan.dialect,
            hasChanges: plan.hasChanges,
            operations: plan.operations,
            destructiveOperations: plan.destructiveOperations,
            blockedReasons: plan.blockedReasons,
            warnings: plan.warnings,
            upSql: plan.upSql,
          },
          !plan.ok,
        );
      }),
  );

  server.registerTool(
    "verdict_explain",
    {
      description:
        "Look up a Verdict diagnostic code (e.g. VRD-E201, VRD-E604, VRD-E701) and return its category, threat model, and fix pattern.",
      inputSchema: {
        code: z.string(),
      },
    },
    async ({ code }) => {
      const normalized = code.trim().toUpperCase();
      const entry = DIAGNOSTIC_EXPLANATIONS[normalized];
      if (entry === undefined) {
        return jsonTextResult({
          found: false,
          code: normalized,
          availableCodes: Object.keys(DIAGNOSTIC_EXPLANATIONS),
        });
      }
      return jsonTextResult({
        found: true,
        code: normalized,
        category: entry.category,
        title: entry.title,
        threat: entry.threat,
        fixPattern: entry.fixPattern,
      });
    },
  );

  server.registerTool(
    "verdict_examples",
    {
      description:
        "List canonical Verdict (.vrd) example specs or retrieve the full source code of a named example.",
      inputSchema: {
        name: z.enum(EXAMPLE_NAMES).optional(),
      },
    },
    async ({ name }) => {
      if (name === undefined) {
        return jsonTextResult({
          examples: EXAMPLE_NAMES.map((exampleName) => ({
            name: exampleName,
            summary: EXAMPLE_SUMMARIES[exampleName],
          })),
        });
      }

      const exampleDir = path.join(EXAMPLES_DIR, name);
      const relFile = `examples/${name}/app.vrd`;
      const absFile = path.join(exampleDir, "app.vrd");
      try {
        const source = readFileSync(absFile, "utf8");
        const siblingFiles: Record<string, string> = {};
        for (const entry of readdirSync(exampleDir, { withFileTypes: true })) {
          if (entry.isFile() && isVrdPath(entry.name) && entry.name !== "app.vrd") {
            siblingFiles[`./${entry.name}`] = readFileSync(
              path.join(exampleDir, entry.name),
              "utf8",
            );
          }
        }
        return jsonTextResult({
          name,
          file: relFile,
          source,
          ...(Object.keys(siblingFiles).length > 0
            ? { files: siblingFiles }
            : {}),
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return jsonTextResult(
          {
            found: false,
            name,
            file: relFile,
            error: `Failed to read example '${name}': ${message}`,
          },
          true,
        );
      }
    },
  );

  server.registerTool(
    "verdict_import",
    {
      description:
        "Import SQL DDL (Postgres/Supabase RLS/SQLite/MySQL), Prisma schema, OpenAPI 3.x/Swagger 2.0 (JSON/YAML), or route source code into ready-to-verify models.vrd, policies.vrd, and app.vrd drafts.",
      inputSchema: {
        sql: z.string().optional(),
        prisma: z.string().optional(),
        openapi: z.string().optional(),
        routesSource: z.string().optional(),
        routesPath: z.string().optional(),
      },
    },
    async ({ sql, prisma, openapi, routesSource, routesPath }) =>
      runSafeTool(async () => {
        const inlineInputs: Array<[string, string | undefined]> = [
          ["sql", sql],
          ["prisma", prisma],
          ["openapi", openapi],
          ["routesSource", routesSource],
        ];
        for (const [label, value] of inlineInputs) {
          if (value !== undefined && Buffer.byteLength(value, "utf8") > config.maxFileBytes) {
            throw new Error(
              `Input '${label}' exceeds maximum allowed size (${config.maxFileBytes} bytes)`,
            );
          }
        }
        const irs: AuditIR[] = [];
        if (sql !== undefined) {
          irs.push(importSqlDdl(sql, "schema.sql"));
        }
        if (prisma !== undefined) {
          irs.push(importPrismaSchema(prisma, "schema.prisma"));
        }
        if (openapi !== undefined) {
          irs.push(importOpenApiSpec(openapi, "openapi.yaml"));
        }
        if (routesSource !== undefined) {
          const routeIr = emptyAuditIR();
          routeIr.endpoints.push(
            ...discoverRoutesInSource(routesSource, routesPath ?? "routes.ts"),
          );
          irs.push(routeIr);
        }
        if (irs.length === 0) {
          return jsonTextResult(
            {
              ok: false,
              error: "Provide at least one of 'sql', 'prisma', 'openapi', or 'routesSource'.",
            },
            true,
          );
        }
        const merged = mergeAuditIRs(irs);
        const emitted = emitVerdictSpec(merged);
        return jsonTextResult({
          ok: true,
          modelsVrd: emitted.modelsVrd,
          policiesVrd: emitted.policiesVrd,
          appVrd: emitted.appVrd,
          ir: merged,
          warnings: emitted.warnings,
        });
      }),
  );

  server.registerTool(
    "verdict_audit",
    {
      description:
        "Run Verdict shadow-audit verification and source/schema drift detection on an existing SaaS or web app directory or audit.manifest.json. Confined to VERDICT_MCP_ROOT when configured.",
      inputSchema: {
        path: z.string(),
        lockFile: z.string().optional(),
        solver: z.enum(["auto", "builtin", "z3"]).optional(),
        strict: z.boolean().optional(),
        discover: z.boolean().optional(),
        discoverRpcs: z.boolean().optional().describe("When discovering, also report exposed public non-trigger PostgREST /rpc/<fn> functions."),
        authChecks: z.boolean().optional(),
        hidePending: z.boolean().optional().describe("Omit individual pending VRD-A103 reminders (still counted in coverage) when strict is false."),
      },
    },
    async ({ path: targetPath, lockFile, solver, strict, discover, discoverRpcs, authChecks, hidePending }) =>
      runSafeTool(async () => {
        const absTarget = path.resolve(targetPath);
        if (config.canonicalRoot !== undefined) {
          assertWithinRoot(absTarget, config.canonicalRoot);
        }
        let realTarget: string;
        try {
          realTarget = realpathSync(absTarget);
        } catch {
          throw new Error(`Audit target not found: ${targetPath}`);
        }
        if (config.canonicalRoot !== undefined) {
          assertWithinRoot(realTarget, config.canonicalRoot);
        }

        let realLock: string | undefined;
        if (lockFile !== undefined) {
          const absLock = path.resolve(lockFile);
          if (config.canonicalRoot !== undefined) {
            assertWithinRoot(absLock, config.canonicalRoot);
          }
          try {
            lstatSync(absLock);
          } catch {
            throw new Error(`Lockfile not found: ${lockFile}`);
          }
          try {
            realLock = realpathSync(absLock);
          } catch {
            throw new Error(`Lockfile symlink is dangling or unreadable: ${lockFile}`);
          }
          if (config.canonicalRoot !== undefined) {
            assertWithinRoot(realLock, config.canonicalRoot);
          }
        }

        const report = await runAuditCheck({
          target: realTarget,
          ...(config.canonicalRoot !== undefined ? { confinedRoot: config.canonicalRoot } : {}),
          ...(realLock !== undefined ? { lockFile: realLock } : {}),
          ...(solver !== undefined ? { solver } : {}),
          strict: strict ?? false,
          discover: discover ?? false,
          ...(discoverRpcs !== undefined ? { discoverRpcs } : {}),
          ...(authChecks !== undefined ? { authChecks } : {}),
          ...(hidePending !== undefined ? { hidePending } : {}),
        });

        return jsonTextResult({
          ok: report.ok,
          version: report.version,
          manifest: report.manifest,
          specEntry: report.specEntry,
          errorCount: report.errorCount,
          warningCount: report.warningCount,
          ...(report.solverUsed !== undefined ? { solverUsed: report.solverUsed } : {}),
          coverage: report.coverage,
          staleEndpoints: report.staleEndpoints,
          changedSchemas: report.changedSchemas,
          newRoutes: report.newRoutes,
          verdictDiagnostics: report.verdictDiagnostics,
          auditDiagnostics: report.auditDiagnostics,
          provedClaimCount: report.provedClaimCount,
          ...(report.omittedPendingCount !== undefined
            ? { omittedPendingCount: report.omittedPendingCount }
            : {}),
        });
      }),
  );

  return server;
}

export async function startVerdictMcpServer(): Promise<void> {
  const server = createVerdictMcpServer();
  const transport = new StdioServerTransport();

  let shutdownPromise: Promise<void> | undefined;
  const shutdown = (): Promise<void> => {
    if (shutdownPromise === undefined) {
      shutdownPromise = (async () => {
        try {
          await server.close();
        } finally {
          await shutdownZ3();
        }
      })();
    }
    return shutdownPromise;
  };

  process.once("SIGINT", () => {
    void shutdown();
  });
  process.once("SIGTERM", () => {
    void shutdown();
  });
  process.stdin.once("end", () => {
    void shutdown();
  });

  await server.connect(transport);
}
