import type { Span } from "@verdict-lang/compiler";
import { extractBalancedCallWindow, scanCode } from "./code-scan.js";
import { discoverRoutesInSource } from "./importers/routes.js";
import {
  normalizeTableKey,
  type ImportedModel,
  type ImportedRlsHint,
  type ImportedSqlPrivilegeOp,
} from "./ir.js";
import type { AuditDiagnostic } from "./manifest.js";

const WEAK_HASH_RE =
  /\b(?:createHash\s*\(\s*["'`](md5|sha1|sha-1|sha256|sha-256|sha512|sha-512)["'`]|hashlib\.(md5|sha1|sha256|sha512)\s*\(|(md5|sha1)\.Sum\s*\(|sha256\.Sum256\s*\()/i;
const PASSWORD_CONTEXT_RE =
  /\b(?:password|passwd|pwd|passwordhash|hashedpassword)\b/i;
const NON_PASSWORD_HASH_CONTEXT_RE =
  /\b(?:hmac|createhmac|apikey|api_key|webhook|signature|checksum|etag|argon2|scrypt|bcrypt|pbkdf2)\b/i;

const COOKIE_CALL_RE =
  /\b(?:res\.cookie|setCookie|cookies\.set)\s*\(\s*["'`]([^"'`]+)["'`]/gi;
const SET_COOKIE_HEADER_RE =
  /["'`]set-cookie["'`]\s*[:=,]\s*["'`]([^"'`=]+)=([^"'`]*)/gi;
const AUTH_COOKIE_NAME_RE =
  /(?:session|sess|sid|auth|token|jwt|refresh|access|csrf)/i;

const AUTH_ROUTE_PATH_RE =
  /(?:^|\/|[-_])(?:login|signin|sign-in|register|signup|sign-up|forgot-password|reset-password|verify-otp|verify-mfa|mfa|otp|2fa|magic-link|token|auth-start|auth-callback|oauth-callback)(?:\/|$|\?)/i;
const ENUMERATION_ROUTE_RE =
  /(?:^|\/|[-_])(?:login|signin|sign-in|forgot-password|reset-password|password-reset)(?:\/|$|\?)/i;
const RATE_LIMIT_CODE_RE =
  /(?:@rate_limit|\b(?:check|enforce|apply)_?rate_?limit\w*|\brate_?limiter\b|\brateLimit(?:er)?\b|\blimiter\b|\bthrottle\b|\bslow_?down\b)/i;
const RATE_LIMIT_TABLE_QUERY_RE =
  /\.(?:from|table)\s*\(\s*["'`][^"'`]*rate_?limit[^"'`]*["'`]\s*\)/i;
const RATE_LIMIT_RPC_RE =
  /\.rpc\s*\(\s*["'`][^"'`]*rate_?limit[^"'`]*["'`]/i;
const RATE_LIMIT_ENFORCE_CTX_RE =
  /\b429\b|retry-after|\b(?:limit|count|max|window)\b/i;
const RETRY_AFTER_RE = /retry-after/i;

export interface ProjectHelperIndex {
  rateLimitHelpers: Set<string>;
  postgrestQuoteHelpers: Set<string>;
}

const HELPER_EXPORT_FN_RE =
  /\bexport\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
const HELPER_EXPORT_ARROW_RE =
  /\bexport\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^{=]+)?=>\s*/g;
const TEST_OR_MOCK_PATH_RE =
  /\.(?:test|spec)\.[^.]+$|(?:^|\/)(?:tests?|__tests__|mocks?|fixtures?)\//i;
const HTML_ESCAPE_TARGET_RE = /(?:&lt;|&gt;|&amp;|[<>])/;
const PGRST_REPLACE_DELIM_RE = /\.replace(?:All)?\s*\([^)]*(?:[,()"%*]|\\\\|\\")/;
const NAMED_IMPORT_RE = /\bimport\s+(?:type\s+)?\{([^}]+)\}\s+from\s+["'`][^"'`]+["'`]/g;

function extractExportedFunctionBodies(source: string): Array<{
  name: string;
  bodyCodeOnly: string;
  bodyCodeBlanked: string;
}> {
  const codeOnly = scanCode(source, {
    allowHash: false,
    allowRegex: true,
    blankStrings: false,
  });
  const codeBlanked = scanCode(source, {
    allowHash: false,
    allowRegex: true,
    blankStrings: true,
    preserveQuotedKeys: true,
  });
  const bodies: Array<{ name: string; bodyCodeOnly: string; bodyCodeBlanked: string }> = [];

  const captureFrom = (name: string, bodyStartIdx: number): void => {
    let idx = bodyStartIdx;
    while (idx < codeBlanked.length && /\s/.test(codeBlanked[idx]!)) idx += 1;
    if (idx >= codeBlanked.length) return;
    let endIdx: number;
    if (codeBlanked[idx] === "{") {
      const closeBrace = findBalancedEnd(codeBlanked, idx, "{", "}");
      endIdx = closeBrace === -1 ? Math.min(codeBlanked.length, idx + 4096) : Math.min(closeBrace + 1, idx + 4096);
    } else {
      endIdx = Math.min(findSingleStatementEnd(codeBlanked, idx), idx + 4096);
    }
    bodies.push({
      name,
      bodyCodeOnly: codeOnly.slice(idx, endIdx),
      bodyCodeBlanked: codeBlanked.slice(idx, endIdx),
    });
  };

  let m: RegExpExecArray | null;
  HELPER_EXPORT_FN_RE.lastIndex = 0;
  while ((m = HELPER_EXPORT_FN_RE.exec(codeBlanked)) !== null) {
    const name = m[1]!;
    const parenOpen = m.index + m[0].length - 1;
    const parenClose = findBalancedEnd(codeBlanked, parenOpen, "(", ")");
    if (parenClose === -1) continue;
    const braceOpen = codeBlanked.indexOf("{", parenClose + 1);
    if (braceOpen === -1) continue;
    // Skip type-only declarations with no body on the same header
    const between = codeBlanked.slice(parenClose + 1, braceOpen);
    if (between.includes(";")) continue;
    captureFrom(name, braceOpen);
  }

  HELPER_EXPORT_ARROW_RE.lastIndex = 0;
  while ((m = HELPER_EXPORT_ARROW_RE.exec(codeBlanked)) !== null) {
    const name = m[1]!;
    captureFrom(name, m.index + m[0].length);
  }

  return bodies;
}

function isPostgrestQuoteHelperBody(name: string, bodyCodeOnly: string): boolean {
  if (SAFE_POSTGREST_HELPER_NAME_RE.test(`${name}(`)) {
    return true;
  }
  if (HTML_ESCAPE_TARGET_RE.test(bodyCodeOnly)) {
    return false;
  }
  if (/\bencodeURIComponent\s*\(/.test(bodyCodeOnly)) {
    return true;
  }
  return PGRST_REPLACE_DELIM_RE.test(bodyCodeOnly);
}

export function buildProjectHelperIndex(
  files: ReadonlyArray<{ relativePath: string; source: string }>,
): ProjectHelperIndex {
  const rateLimitHelpers = new Set<string>();
  const postgrestQuoteHelpers = new Set<string>();
  const candidates: Array<{ name: string; bodyCodeOnly: string; bodyCodeBlanked: string }> = [];

  for (const file of files) {
    if (!/\.(?:[cm]?[jt]sx?)$/i.test(file.relativePath)) continue;
    if (TEST_OR_MOCK_PATH_RE.test(file.relativePath.replaceAll("\\", "/"))) continue;
    const bodies = extractExportedFunctionBodies(file.source);
    for (const b of bodies) {
      candidates.push(b);
      if (hasRateLimitGuard(b.bodyCodeOnly, b.bodyCodeBlanked)) {
        rateLimitHelpers.add(b.name);
      }
      if (isPostgrestQuoteHelperBody(b.name, b.bodyCodeOnly)) {
        postgrestQuoteHelpers.add(b.name);
      }
    }
  }

  // Pass 2: propagate helpers that delegate to a previously discovered helper.
  for (const b of candidates) {
    if (!rateLimitHelpers.has(b.name) && rateLimitHelpers.size > 0) {
      if (hasRateLimitGuard(b.bodyCodeOnly, b.bodyCodeBlanked, rateLimitHelpers)) {
        rateLimitHelpers.add(b.name);
      }
    }
    if (!postgrestQuoteHelpers.has(b.name) && postgrestQuoteHelpers.size > 0) {
      for (const h of postgrestQuoteHelpers) {
        if (new RegExp(`(?<![.\\w$])${escapeRegExp(h)}\\s*\\(`).test(b.bodyCodeBlanked)) {
          if (!HTML_ESCAPE_TARGET_RE.test(b.bodyCodeOnly)) {
            postgrestQuoteHelpers.add(b.name);
          }
          break;
        }
      }
    }
  }

  return { rateLimitHelpers, postgrestQuoteHelpers };
}

function collectImportedHelperLocals(
  codeOnly: string,
  helperIndex: ProjectHelperIndex | undefined,
): { rateLimitLocals: Set<string>; postgrestLocals: Set<string> } {
  const rateLimitLocals = new Set<string>();
  const postgrestLocals = new Set<string>();
  if (helperIndex === undefined) {
    return { rateLimitLocals, postgrestLocals };
  }
  let m: RegExpExecArray | null;
  NAMED_IMPORT_RE.lastIndex = 0;
  while ((m = NAMED_IMPORT_RE.exec(codeOnly)) !== null) {
    const specifiers = m[1]!.split(",");
    for (const raw of specifiers) {
      const cleaned = raw.trim().replace(/^type\s+/, "");
      if (cleaned.length === 0) continue;
      const parts = cleaned.split(/\s+as\s+/);
      const imported = parts[0]!.trim();
      const local = (parts[1] ?? imported).trim();
      if (!BARE_IDENT_RE.test(imported) || !BARE_IDENT_RE.test(local)) continue;
      if (helperIndex.rateLimitHelpers.has(imported)) {
        rateLimitLocals.add(local);
      }
      if (helperIndex.postgrestQuoteHelpers.has(imported)) {
        postgrestLocals.add(local);
      }
    }
  }
  return { rateLimitLocals, postgrestLocals };
}

function hasRateLimitGuard(
  codeOnly: string,
  codeBlanked: string,
  importedRateLimitLocals?: ReadonlySet<string>,
): boolean {
  if (RATE_LIMIT_CODE_RE.test(codeBlanked)) return true;
  if (importedRateLimitLocals !== undefined && importedRateLimitLocals.size > 0) {
    for (const local of importedRateLimitLocals) {
      if (new RegExp(`(?<![.\\w$])${escapeRegExp(local)}\\s*\\(`).test(codeBlanked)) {
        return true;
      }
    }
  }
  if (RETRY_AFTER_RE.test(codeOnly)) return true;
  if (!RATE_LIMIT_ENFORCE_CTX_RE.test(codeOnly)) return false;
  if (RATE_LIMIT_RPC_RE.test(codeOnly)) return true;
  if (RATE_LIMIT_TABLE_QUERY_RE.test(codeOnly)) {
    const tableRe = new RegExp(RATE_LIMIT_TABLE_QUERY_RE.source, "gi");
    let m: RegExpExecArray | null;
    while ((m = tableRe.exec(codeOnly)) !== null) {
      const afterQuery = codeOnly.slice(m.index + m[0].length, m.index + m[0].length + 120);
      if (!/^\s*\.delete\s*\(/.test(afterQuery)) {
        return true;
      }
    }
  }
  return false;
}

const USER_NOT_FOUND_RE =
  /\b(?:user not found|no account|email not found|unknown user|account does not exist|email does not exist)\b/i;
const WRONG_PASSWORD_RE =
  /\b(?:wrong password|invalid password|incorrect password|bad password)\b/i;
const RESET_GENERIC_RE = /\bif\s+an?\s+account\s+exists\b/i;
const RESET_SPECIFIC_RE =
  /\b(?:password\s+reset\s+email\s+sent|reset\s+(?:link|email)\s+(?:has\s+been\s+)?sent)\b/i;

const OAUTH_CALLBACK_ROUTE_RE =
  /(?:^|\/)(?:.*(?:oauth|oidc|sso|auth)[-_]callback|(?:oauth|oidc|sso)(?:\/.*)?\/callback)(?:\/|$|\?)/i;
const OAUTH_CONTEXT_RE =
  /\b(?:oauth|oidc|authorization_code|exchangecode|exchangecodefortoken)\b/i;
const OAUTH_PRIMITIVE_RE =
  /(?:oauth2\/v2\/auth|\/oauth\/authorize|facebook\.com\/[^"'\s]*dialog\/oauth|linkedin\.com\/oauth\/v2\/authorization|tiktok\.com\/v2\/auth\/authorize|business-api\.tiktok\.com\/portal\/auth|\/oauth2?\/authorize|github\.com\/login\/oauth\/authorize|\bnew\s+URL\s*\(\s*[A-Za-z0-9_]*(?:OAUTH_)?AUTHORIZE(?:_?URL|_?BASE)?\b|grant_type[^\n;]{0,40}authorization_code|\bexchangeCodeForToken\b)/i;
const OAUTH_FLOW_CONSTRUCTION_RE =
  /(?:searchParams|URLSearchParams|\bclient_id\b|\bapp_id\b|\bredirect_uri\b|\bgrant_type\b|\bresponse_type\b|\bexchangeCodeForToken\b)/i;
const OAUTH_AUTHORIZE_URL_BUILD_RE =
  /(?:response_type|searchParams\.set\s*\(\s*["'`](?:client_id|app_id|redirect_uri|state)["'`]|[?&](?:client_id|app_id|redirect_uri)=)/i;
const BARE_STRING_CONST_LINE_RE =
  /^\s*(?:export\s+)?const\s+[A-Z0-9_]+\s*=\s*["'`][^"'`]+["'`]\s*;?\s*$/;
const OAUTH_REDIRECT_CODE_RE =
  /(?:searchParams\.set\s*\(\s*["'`](?:[a-z0-9]+_)?code["'`]|(?:[?&]|\$\{[^}]+\})(?:[a-z0-9]+_)?code=)/i;
const REFERRER_POLICY_RE =
  /(?:referrer-policy|no-referrer)/i;
const OAUTH_STATE_RE = /\bstate\b/i;
const PKCE_RE =
  /\b(?:code_verifier|codeverifier|pkce|code_challenge|codechallenge|code_challenge_methods_supported)\b/i;

const REPLAY_NAN_RE =
  /Math\.abs\s*\(\s*Date\.now\s*\(\s*\)\s*-\s*Number\s*\([^)]+\)\s*\)\s*>/i;
const FINITE_GUARD_RE = /\b(?:Number\.isFinite|Number\.isNaN|isNaN)\s*\(/;
const WEBHOOK_RECEIVER_RE = /(?:webhook|x-[a-z0-9-]*signature|webhook-signature)/i;
const WEBHOOK_MANUAL_VERIFY_RE = /\b(?:crypto\.subtle\.verify|createHmac|verifyEd25519|verifyRsa)\b/;
const WEBHOOK_SDK_VERIFY_RE = /\bconstructEvent(?:Async)?\s*\(/;
const WEBHOOK_REPLAY_DEFENSE_RE =
  /(?:headers\.get\s*\(\s*["'`][^"'`]*timestamp[^"'`]*["'`]|Math\.abs\s*\([^)]*(?:Date\.now|\bnow\b)|Date\.now\s*\(\s*\)\s*-|\b23505\b|\bwebhook_events\b|\bidempotency_key\b|\bconsume_\w*nonce\b)/i;

const SUPABASE_AUTH_OR_PUBLIC_RE =
  /\b(?:authorization|getUser|authenticateUser|requireUser|authenticateCron|verifyCron|requireCron|cron_secret|x-cron-secret|internal_secret|x-internal-secret|timingSafeEqual|service_role_auth|verifyJwt|verifyHmac|verifyStripe|constructEvent|signature|x-hub-signature|x-api-key|x-webhook|webhook|hmac|verify_signature|state|oauth|well-known|jwks|token)\b/i;
const SUPABASE_WEAK_APIKEY_GUARD_RE =
  /\bif\s*\(\s*(?:!\s*apikey\s*&&\s*!\s*auth(?:Header)?|!\s*auth(?:Header)?\s*&&\s*!\s*apikey)\s*\)/i;
const SUPABASE_STRONG_AUTH_RE =
  /\b(?:getUser|authenticateUser|requireUser|authenticateCron|verifyCron|requireCron|verifyJwt|timingSafeEqual|verifyHmac|verifyStripe|constructEvent|verify_signature)\b/i;
const SUPABASE_CUSTOM_AUTH_CALL_RE =
  /(?<!\bfunction\s+)\bauthenticate[A-Z][A-Za-z0-9_]*\s*\(\s*(?:req|request|headers|ctx|c|event)\b/;
const SUPABASE_PRIVILEGED_DB_RE =
  /\b(?:SUPABASE_SERVICE_ROLE_KEY|createClient)\b/;

function makeSpan(file: string, line: number): Span {
  return {
    file,
    startLine: line,
    startCol: 1,
    endLine: line,
    endCol: 1,
  };
}

function lineNumberAt(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function checkWeakPasswordHashing(
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    const match = WEAK_HASH_RE.exec(line);
    if (match === null) continue;
    if (NON_PASSWORD_HASH_CONTEXT_RE.test(line)) continue;

    const start = Math.max(0, i - 4);
    const end = Math.min(lines.length - 1, i + 4);
    let hasPasswordContext = false;
    for (let j = start; j <= end; j += 1) {
      const ctxLine = lines[j]!;
      if (PASSWORD_CONTEXT_RE.test(ctxLine)) {
        hasPasswordContext = true;
        break;
      }
    }
    if (!hasPasswordContext) continue;

    const algo = (match[1] ?? match[2] ?? match[3] ?? "fast hash").toLowerCase();
    out.push({
      code: "VRD-A201",
      severity: "warning",
      risk: "high",
      subcode: "weak_password_hash",
      category: "auth_flow",
      message: `Fast hash '${algo}' used near password handling; it is vulnerable to offline brute-force attacks.`,
      span: makeSpan(relativePath, i + 1),
      fixHint: "Use a memory-hard password KDF such as argon2id, scrypt, or bcrypt with a unique per-user salt.",
    });
  }
}

function findMissingCookieFlags(windowText: string): string[] {
  const missing: string[] = [];
  const httpOnlyOk = /\bhttpOnly\s*:\s*true\b/i.test(windowText) || /;\s*httponly\b/i.test(windowText);
  const secureOk = /\bsecure\s*:\s*true\b/i.test(windowText) || /;\s*secure\b/i.test(windowText);
  const sameSiteOk = /\bsameSite\s*:/i.test(windowText) || /;\s*samesite\s*=/i.test(windowText);
  if (!httpOnlyOk) missing.push("HttpOnly");
  if (!secureOk) missing.push("Secure");
  if (!sameSiteOk) missing.push("SameSite");
  return missing;
}

function checkInsecureAuthCookies(
  source: string,
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const reportedLines = new Set<number>();

  let m: RegExpExecArray | null;
  COOKIE_CALL_RE.lastIndex = 0;
  while ((m = COOKIE_CALL_RE.exec(source)) !== null) {
    const cookieName = m[1]!;
    if (!AUTH_COOKIE_NAME_RE.test(cookieName)) continue;
    const lineNum = lineNumberAt(source, m.index);
    if (reportedLines.has(lineNum)) continue;
    const windowText = lines.slice(lineNum - 1, Math.min(lines.length, lineNum + 11)).join("\n");
    const missing = findMissingCookieFlags(windowText);
    if (missing.length === 0) continue;
    reportedLines.add(lineNum);
    out.push({
      code: "VRD-A202",
      severity: "warning",
      risk: "medium",
      subcode: "insecure_cookie",
      category: "auth_flow",
      message: `Auth/session cookie '${cookieName}' may be missing attribute(s): ${missing.join(", ")}.`,
      span: makeSpan(relativePath, lineNum),
      fixHint: "Set httpOnly: true, secure: true, and sameSite: 'lax' or 'strict' on authentication cookies.",
    });
  }

  SET_COOKIE_HEADER_RE.lastIndex = 0;
  while ((m = SET_COOKIE_HEADER_RE.exec(source)) !== null) {
    const cookieName = m[1]!.trim();
    if (!AUTH_COOKIE_NAME_RE.test(cookieName)) continue;
    const lineNum = lineNumberAt(source, m.index);
    if (reportedLines.has(lineNum)) continue;
    const headerLine = lines[lineNum - 1] ?? "";
    const missing = findMissingCookieFlags(headerLine);
    if (missing.length === 0) continue;
    reportedLines.add(lineNum);
    out.push({
      code: "VRD-A202",
      severity: "warning",
      risk: "medium",
      subcode: "insecure_cookie",
      category: "auth_flow",
      message: `Set-Cookie header for '${cookieName}' may be missing attribute(s): ${missing.join(", ")}.`,
      span: makeSpan(relativePath, lineNum),
      fixHint: "Append HttpOnly, Secure, and SameSite=Lax (or Strict) to Set-Cookie headers for session/auth cookies.",
    });
  }
}

function checkAccountEnumeration(
  source: string,
  routes: ReturnType<typeof discoverRoutesInSource>,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const hasAuthRoute = routes.some((r) => ENUMERATION_ROUTE_RE.test(r.route));
  if (!hasAuthRoute) return;

  const userNotFoundMatch = USER_NOT_FOUND_RE.exec(source);
  const wrongPasswordMatch = WRONG_PASSWORD_RE.exec(source);
  if (userNotFoundMatch !== null && wrongPasswordMatch !== null) {
    const firstIndex = Math.min(userNotFoundMatch.index, wrongPasswordMatch.index);
    out.push({
      code: "VRD-A203",
      severity: "warning",
      risk: "low",
      subcode: "account_enumeration",
      category: "auth_flow",
      message:
        "Potential account enumeration: distinct error messages found for unknown user vs. wrong password.",
      span: makeSpan(relativePath, lineNumberAt(source, firstIndex)),
      fixHint:
        "Return a generic error message (e.g. 'Invalid credentials') for both unknown accounts and wrong passwords, and equalize response timing.",
    });
    return;
  }

  const lines = source.split(/\r?\n/);
  let genericLine = -1;
  let specificLine = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (genericLine === -1 && RESET_GENERIC_RE.test(line)) {
      genericLine = i + 1;
      continue;
    }
    if (
      specificLine === -1 &&
      RESET_SPECIFIC_RE.test(line) &&
      !RESET_GENERIC_RE.test(line)
    ) {
      specificLine = i + 1;
    }
  }
  if (genericLine !== -1 && specificLine !== -1) {
    const firstLine = Math.min(genericLine, specificLine);
    out.push({
      code: "VRD-A203",
      severity: "warning",
      risk: "low",
      subcode: "account_enumeration",
      category: "auth_flow",
      message:
        "Potential account enumeration: password-reset handler returns a generic non-existence message on one branch and a confirmation message ('email sent') on another.",
      span: makeSpan(relativePath, firstLine),
      fixHint:
        "Return the exact same generic message (e.g. 'If an account exists with this email, a reset link has been sent.') on both existing and non-existing account paths.",
    });
  }
}

function extractLineCommentText(line: string, inBlockComment: boolean): {
  comments: string[];
  inBlockComment: boolean;
} {
  const comments: string[] = [];
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let block = inBlockComment;
  let i = 0;

  if (block) {
    const closeIdx = line.indexOf("*/");
    if (closeIdx === -1) {
      return { comments: [], inBlockComment: true };
    }
    i = closeIdx + 2;
    block = false;
  }

  while (i < line.length) {
    const ch = line[i]!;
    const next = line[i + 1];
    if (inSingle) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === "`") inTemplate = false;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      comments.push(line.slice(i));
      break;
    }
    if (ch === "-" && next === "-") {
      comments.push(line.slice(i));
      break;
    }
    if (ch === "#") {
      if (i === 0 || /\s/.test(line[i - 1]!)) {
        comments.push(line.slice(i));
        break;
      }
    }
    if (ch === "/" && next === "*") {
      const closeIdx = line.indexOf("*/", i + 2);
      if (closeIdx === -1) {
        block = true;
        break;
      }
      i = closeIdx + 2;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    i += 1;
  }
  return { comments, inBlockComment: block };
}

function checkAuthEndpointRateLimit(
  codeOnly: string,
  getCodeBlanked: () => string,
  routes: ReturnType<typeof discoverRoutesInSource>,
  relativePath: string,
  out: AuditDiagnostic[],
  importedRateLimitLocals?: ReadonlySet<string>,
): void {
  const authRoutes = routes.filter((route) => AUTH_ROUTE_PATH_RE.test(route.route));
  if (authRoutes.length === 0) return;
  if (hasRateLimitGuard(codeOnly, getCodeBlanked(), importedRateLimitLocals)) return;
  for (const route of authRoutes) {
    out.push({
      code: "VRD-A204",
      severity: "warning",
      risk: "medium",
      subcode: "missing_auth_rate_limit",
      category: "auth_flow",
      message: `Auth endpoint ${route.method} ${route.route} has no apparent rate-limiting guard in this file.`,
      span: makeSpan(relativePath, route.sourceLine ?? 1),
      fixHint:
        "Apply rate limiting (e.g. per-IP and per-account backoff/lockout or Verdict @rate_limit) to login, signup, OTP, and password-reset endpoints.",
    });
  }
}

function findHandlersMissingPkce(source: string): string[] {
  const handlerRe = /\b(?:async\s+)?function\s+(handle[A-Z]\w*)\s*\(/g;
  const starts: Array<{ name: string; index: number }> = [];
  let match: RegExpExecArray | null;
  while ((match = handlerRe.exec(source)) !== null) {
    starts.push({ name: match[1]!, index: match.index });
  }
  if (starts.length < 2) {
    return [];
  }
  const missing: string[] = [];
  for (let i = 0; i < starts.length; i += 1) {
    const start = starts[i]!;
    const endIdx = i + 1 < starts.length ? starts[i + 1]!.index : source.length;
    const body = source.slice(start.index, endIdx);
    if (/(?:authorization_code|\bexchangeCode)/i.test(body) && !PKCE_RE.test(body)) {
      missing.push(start.name);
    }
  }
  return missing;
}

function checkOAuthCallback(
  source: string,
  codeOnly: string,
  routes: ReturnType<typeof discoverRoutesInSource>,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const callbackRoute = routes.find(
    (r) =>
      OAUTH_CALLBACK_ROUTE_RE.test(r.route) ||
      (/(?:^|\/|[-_])callback(?:\/|$|\?)/i.test(r.route) && OAUTH_CONTEXT_RE.test(codeOnly)),
  );
  if (callbackRoute !== undefined) {
    const handlerGaps = findHandlersMissingPkce(codeOnly);
    const missing: string[] = [];
    if (!OAUTH_STATE_RE.test(codeOnly)) missing.push("state");
    if (!PKCE_RE.test(codeOnly)) missing.push("PKCE (code_verifier/code_challenge)");
    if (missing.length > 0) {
      out.push({
        code: "VRD-A205",
        severity: "warning",
        risk: "medium",
        subcode: "oauth_hardening",
        category: "auth_flow",
        message: `OAuth/OIDC callback ${callbackRoute.method} ${callbackRoute.route} appears to be missing ${missing.join(" and ")} verification.`,
        span: makeSpan(relativePath, callbackRoute.sourceLine ?? 1),
        fixHint:
          "Validate a cryptographically random CSRF 'state' parameter and enforce PKCE (code_challenge / code_verifier) on OAuth/OIDC callbacks. If this provider does not support PKCE, document with '// verdict-ignore VRD-A205: provider does not support PKCE'.",
      });
    }
    if (handlerGaps.length > 0 && PKCE_RE.test(codeOnly)) {
      const shown = handlerGaps.slice(0, 5).join(", ");
      const more = handlerGaps.length > 5 ? ` (+${handlerGaps.length - 5} more)` : "";
      out.push({
        code: "VRD-A205",
        severity: "warning",
        risk: "medium",
        subcode: "oauth_hardening",
        category: "auth_flow",
        message: `OAuth/OIDC callback handlers missing PKCE (code_verifier/code_challenge): ${shown}${more}.`,
        span: makeSpan(relativePath, callbackRoute.sourceLine ?? 1),
        fixHint:
          "Enforce PKCE (code_verifier) in every OAuth authorization_code exchange handler, not only a subset of providers. If a provider does not support PKCE, document with '// verdict-ignore VRD-A205: provider does not support PKCE'.",
      });
    }

    const redirectCodeMatch = OAUTH_REDIRECT_CODE_RE.exec(source);
    if (redirectCodeMatch !== null && !REFERRER_POLICY_RE.test(codeOnly)) {
      out.push({
        code: "VRD-A205",
        severity: "warning",
        risk: "medium",
        subcode: "oauth_hardening",
        category: "auth_flow",
        message: `OAuth/OIDC callback ${callbackRoute.method} ${callbackRoute.route} forwards an authorization code in a query string without Referrer-Policy: no-referrer.`,
        span: makeSpan(relativePath, lineNumberAt(source, redirectCodeMatch.index)),
        fixHint:
          "Exchange the OAuth authorization code server-side instead of redirecting it to the browser, or use a URL fragment and set 'Referrer-Policy: no-referrer'.",
      });
    }
    return;
  }

  const isUiFile = /\.[jt]sx$/i.test(relativePath);
  if (isUiFile && !/\bfetch\s*\(|\bgrant_type\b/i.test(codeOnly)) {
    return;
  }
  if (PKCE_RE.test(codeOnly)) {
    return;
  }
  const hasAuthorizeBuild = OAUTH_AUTHORIZE_URL_BUILD_RE.test(source);
  const primReGlobal = new RegExp(OAUTH_PRIMITIVE_RE.source, "gi");
  let primMatch: RegExpExecArray | null = null;
  let candidate: RegExpExecArray | null;
  const sourceLines = source.split(/\r?\n/);
  while ((candidate = primReGlobal.exec(source)) !== null) {
    const lineNum = lineNumberAt(source, candidate.index);
    const lineText = sourceLines[lineNum - 1] ?? "";
    if (BARE_STRING_CONST_LINE_RE.test(lineText) && !hasAuthorizeBuild) {
      continue;
    }
    primMatch = candidate;
    break;
  }
  if (primMatch === null) {
    return;
  }
  if (!OAUTH_FLOW_CONSTRUCTION_RE.test(source)) {
    return;
  }
  if (/\bclient_secret\b/i.test(source) && !hasAuthorizeBuild) {
    return;
  }
  out.push({
    code: "VRD-A205",
    severity: "warning",
    risk: "medium",
    subcode: "oauth_hardening",
    category: "auth_flow",
    message:
      "OAuth authorization/token exchange flow appears to be missing PKCE (code_verifier/code_challenge).",
    span: makeSpan(relativePath, lineNumberAt(source, primMatch.index)),
    fixHint:
      "Generate a random code_verifier, send its S256 code_challenge on authorization, and include code_verifier during token exchange. If this provider does not support PKCE, document with '// verdict-ignore VRD-A205: provider does not support PKCE'.",
  });
}

function checkWebhookMissingReplayGuard(
  codeOnly: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  if (!WEBHOOK_RECEIVER_RE.test(relativePath) && !/x-[a-z0-9-]*signature|webhook-signature/i.test(codeOnly)) {
    return;
  }
  if (WEBHOOK_SDK_VERIFY_RE.test(codeOnly)) return;
  if (REPLAY_NAN_RE.test(codeOnly)) return;
  const verifyMatch = WEBHOOK_MANUAL_VERIFY_RE.exec(codeOnly);
  if (verifyMatch === null) return;
  if (WEBHOOK_REPLAY_DEFENSE_RE.test(codeOnly)) return;
  out.push({
    code: "VRD-A206",
    severity: "warning",
    risk: "high",
    subcode: "webhook_replay",
    category: "auth_flow",
    message:
      "Webhook verifies a cryptographic signature manually without an apparent timestamp freshness check or replay/idempotency guard.",
    span: makeSpan(relativePath, lineNumberAt(codeOnly, verifyMatch.index)),
    fixHint:
      "Verify a signed timestamp header against a strict tolerance window (rejecting !Number.isFinite(ts)) or persist processed event IDs for replay protection.",
  });
}

function checkWebhookReplayNaN(
  source: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const replayRe = new RegExp(REPLAY_NAN_RE.source, "gi");
  const lines = source.split(/\r?\n/);
  const reportedLines = new Set<number>();
  let match: RegExpExecArray | null;
  while ((match = replayRe.exec(source)) !== null) {
    const lineNum = lineNumberAt(source, match.index);
    if (reportedLines.has(lineNum)) continue;
    const windowLines = lines.slice(Math.max(0, lineNum - 6), lineNum + 2).join("\n");
    if (FINITE_GUARD_RE.test(windowLines)) continue;
    reportedLines.add(lineNum);
    out.push({
      code: "VRD-A206",
      severity: "warning",
      risk: "high",
      subcode: "webhook_replay",
      category: "auth_flow",
      message:
        "Webhook replay check uses Math.abs(Date.now() - Number(timestamp)) > ... without Number.isFinite/isNaN guard; non-numeric timestamps evaluate to NaN and bypass the check.",
      span: makeSpan(relativePath, lineNum),
      fixHint:
        "Parse the timestamp and reject !Number.isFinite(ts) before comparing Math.abs(Date.now() - ts) against the tolerance window.",
    });
  }
}

const SECRET_ENV_VAR_NAME_RE = /(?:SECRET|TOKEN|API_?KEY|PASSWORD|PASS|AUTH_KEY)/i;
const ENV_TEMPLATE_RHS_RE =
  /(?:===?|!==?)\s*`[^`]*\$\{\s*(?:process\.env\.([A-Za-z_][A-Za-z0-9_]*)|Deno\.env\.get\(\s*["']([^"']+)["']\s*\))\s*\}[^`]*`/;
const ENV_TEMPLATE_LHS_RE =
  /`[^`]*\$\{\s*(?:process\.env\.([A-Za-z_][A-Za-z0-9_]*)|Deno\.env\.get\(\s*["']([^"']+)["']\s*\))\s*\}[^`]*`\s*(?:===?|!==?)/;
const DIRECT_SECRET_ENV_RHS_RE =
  /(?:===?|!==?)\s*process\.env\.([A-Z0-9_]*(?:SECRET|TOKEN|API_?KEY|PASSWORD)[A-Z0-9_]*)\b/;
const DIRECT_SECRET_ENV_LHS_RE =
  /\bprocess\.env\.([A-Z0-9_]*(?:SECRET|TOKEN|API_?KEY|PASSWORD)[A-Z0-9_]*)\s*(?:===?|!==?)/;
const NON_SECRET_COMPARE_LIT_RE =
  /^\s*(?:undefined|null|["'](?:true|false|)["'])\s*$/;
const SECRET_ENV_ASSIGN_RE =
  /\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:process\.env\.([A-Za-z_][A-Za-z0-9_]*)|Deno\.env\.get\(\s*["']([^"']+)["']\s*\))/;

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hasEnvPresenceGuard(
  lines: string[],
  lineIndex: number,
  varName: string,
  aliasName?: string,
): boolean {
  const start = Math.max(0, lineIndex - 15);
  const windowText = lines.slice(start, lineIndex + 1).join("\n");
  const escVar = escapeRegExp(varName);
  const envPatterns = [
    new RegExp(`!\\s*process\\.env\\.${escVar}\\b`),
    new RegExp(`process\\.env\\.${escVar}\\s*(?:===?|!==?)\\s*(?:undefined|null|["']["'])`),
    new RegExp(`typeof\\s+process\\.env\\.${escVar}\\b`),
    new RegExp(`Boolean\\s*\\(\\s*process\\.env\\.${escVar}\\s*\\)`),
    new RegExp(`process\\.env\\.${escVar}\\s*&&`),
    new RegExp(`Deno\\.env\\.get\\(\\s*["']${escVar}["']\\s*\\)\\s*(?:===?|!==?)\\s*(?:undefined|null|["']["'])`),
  ];
  if (envPatterns.some((re) => re.test(windowText))) return true;

  if (aliasName !== undefined) {
    const escAlias = escapeRegExp(aliasName);
    const aliasPatterns = [
      new RegExp(`!\\s*${escAlias}\\b`),
      new RegExp(`\\bif\\s*\\(\\s*${escAlias}\\s*(?:&&|\\))`),
      new RegExp(`\\b${escAlias}\\s*(?:===?|!==?)\\s*(?:undefined|null|["']["'])`),
      new RegExp(`\\b${escAlias}\\s*&&`),
    ];
    if (aliasPatterns.some((re) => re.test(windowText))) return true;
  }

  const assignedRe = new RegExp(
    `\\b(?:const|let|var)\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*(?:process\\.env\\.${escVar}\\b|Deno\\.env\\.get\\(\\s*["']${escVar}["']\\s*\\))`,
  );
  const am = assignedRe.exec(windowText);
  if (am !== null) {
    const id = escapeRegExp(am[1]!);
    if (
      new RegExp(`!\\s*${id}\\b`).test(windowText) ||
      new RegExp(`\\b${id}\\s*(?:===?|!==?)\\s*(?:undefined|null|["']["'])`).test(windowText) ||
      new RegExp(`\\b${id}\\s*&&`).test(windowText)
    ) {
      return true;
    }
  }
  return false;
}

function checkUnsafeEnvSecretComparison(
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const reportedLines = new Set<number>();
  const envAliases = new Map<string, { varName: string; defLine: number }>();

  const emitFinding = (lineNum: number, varName: string, isTemplate: boolean): void => {
    if (reportedLines.has(lineNum)) return;
    reportedLines.add(lineNum);
    out.push({
      code: "VRD-A207",
      severity: "warning",
      risk: "critical",
      subcode: "env_secret_bypass",
      category: "auth_flow",
      message: isTemplate
        ? `Auth check compares against template literal containing unguarded env var '${varName}'; when unset this allows a 'Bearer undefined' bypass and uses non-constant-time comparison.`
        : `Auth check compares directly against unguarded env secret '${varName}' without checking it is set or using constant-time comparison.`,
      span: makeSpan(relativePath, lineNum),
      fixHint:
        "Verify the env var is non-empty (fail closed with 500/401 if missing) and compare secrets with crypto.timingSafeEqual.",
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (/^\s*(?:\/\/|\/\*|\*|#)/.test(line)) continue;

    const assignMatch = SECRET_ENV_ASSIGN_RE.exec(line);
    if (assignMatch !== null) {
      const id = assignMatch[1]!;
      const varName = assignMatch[2] ?? assignMatch[3]!;
      if (SECRET_ENV_VAR_NAME_RE.test(varName)) {
        envAliases.set(id, { varName, defLine: i });
      }
    }

    const tplMatch = ENV_TEMPLATE_RHS_RE.exec(line) ?? ENV_TEMPLATE_LHS_RE.exec(line);
    if (tplMatch !== null) {
      const varName = tplMatch[1] ?? tplMatch[2]!;
      if (!hasEnvPresenceGuard(lines, i, varName)) {
        emitFinding(i + 1, varName, true);
      }
      continue;
    }

    for (const [alias, info] of envAliases) {
      if (i - info.defLine > 15) continue;
      const escAlias = escapeRegExp(alias);
      const aliasTplRe = new RegExp(
        `(?:===?|!==?)\\s*\`[^\`]*\\$\\{\\s*${escAlias}\\s*\\}[^\`]*\`|\`[^\`]*\\$\\{\\s*${escAlias}\\s*\\}[^\`]*\`\\s*(?:===?|!==?)`,
      );
      if (aliasTplRe.test(line)) {
        if (!hasEnvPresenceGuard(lines, i, info.varName, alias)) {
          emitFinding(i + 1, info.varName, true);
        }
        break;
      }
    }

    const directRhs = DIRECT_SECRET_ENV_RHS_RE.exec(line);
    if (directRhs !== null) {
      const varName = directRhs[1]!;
      const lhs = line.slice(0, directRhs.index).replace(/^.*\(/, "").trim();
      if (
        !NON_SECRET_COMPARE_LIT_RE.test(lhs) &&
        !hasEnvPresenceGuard(lines, i, varName)
      ) {
        emitFinding(i + 1, varName, false);
      }
      continue;
    }

    const directLhs = DIRECT_SECRET_ENV_LHS_RE.exec(line);
    if (directLhs !== null) {
      const varName = directLhs[1]!;
      const rhs = line
        .slice(directLhs.index + directLhs[0].length)
        .replace(/[);,].*$/, "")
        .trim();
      if (
        !NON_SECRET_COMPARE_LIT_RE.test(rhs) &&
        !hasEnvPresenceGuard(lines, i, varName)
      ) {
        emitFinding(i + 1, varName, false);
      }
    }
  }
}

const IGNORE_DIRECTIVE_RE =
  /(?:\/\/|#|--)\s*verdict-ignore(-file)?\s+(VRD-A2(?:0[1-9]|1[0-4]))\s*:\s*(\S.*)$/i;

export function isAuthFlowDiagnosticSuppressed(
  diag: AuditDiagnostic,
  lineIgnores: Map<number, Set<string>>,
  fileIgnores: Set<string>,
): boolean {
  if (fileIgnores.has(diag.code)) return true;
  const lineSet = lineIgnores.get(diag.span.startLine);
  return lineSet !== undefined && lineSet.has(diag.code);
}

export function parseAuthFlowIgnores(lines: string[]): {
  lineIgnores: Map<number, Set<string>>;
  fileIgnores: Set<string>;
} {
  const lineIgnores = new Map<number, Set<string>>();
  const fileIgnores = new Set<string>();
  const addLine = (lineNum: number, code: string): void => {
    let set = lineIgnores.get(lineNum);
    if (set === undefined) {
      set = new Set<string>();
      lineIgnores.set(lineNum, set);
    }
    set.add(code);
  };
  let inBlockComment = false;
  for (let i = 0; i < lines.length; i += 1) {
    const extracted = extractLineCommentText(lines[i]!, inBlockComment);
    inBlockComment = extracted.inBlockComment;
    for (const commentText of extracted.comments) {
      const m = IGNORE_DIRECTIVE_RE.exec(commentText);
      if (m === null) continue;
      const isFile = m[1] !== undefined;
      const code = m[2]!.toUpperCase();
      if (isFile && i < 3) {
        fileIgnores.add(code);
      } else if (!isFile) {
        addLine(i + 1, code);
        addLine(i + 2, code);
      }
    }
  }
  return { lineIgnores, fileIgnores };
}

const PRIVILEGED_RLS_ROLES = new Set<string>([
  "service_role",
  "postgres",
  "rds_superuser",
  "supabase_admin",
]);

const TENANT_OR_OWNER_COL_RE =
  /^(?:org_id|organization_id|tenant_id|client_id|customer_id|user_id|owner_id|account_id|workspace_id|member_id)$/i;

function isSensitiveOrTenantModel(model: ImportedModel): boolean {
  return model.fields.some(
    (f) =>
      TENANT_OR_OWNER_COL_RE.test(f.originalName) ||
      f.taints.includes("secret") ||
      f.taints.includes("pii"),
  );
}

const RLS_ACTION_TO_SQL_PRIV: Record<ImportedRlsHint["action"], string> = {
  read: "SELECT",
  create: "INSERT",
  write: "UPDATE",
  delete: "DELETE",
};

const ALL_TABLE_PRIVS = ["SELECT", "INSERT", "UPDATE", "DELETE"] as const;

function buildTablePrivilegeStateMap(
  sqlPrivilegeOps: ImportedSqlPrivilegeOp[] | undefined,
): Map<string, "granted" | "revoked"> {
  const state = new Map<string, "granted" | "revoked">();
  if (sqlPrivilegeOps === undefined || sqlPrivilegeOps.length === 0) {
    return state;
  }
  const ordered = sqlPrivilegeOps
    .map((op, index) => ({ op, index }))
    .sort((a, b) => (a.op.seq ?? a.index) - (b.op.seq ?? b.index) || a.index - b.index);
  for (const { op } of ordered) {
    if (op.targetKind !== "table") continue;
    if (op.columns !== undefined && op.columns.length > 0) continue;
    const rawTable = op.targetName.toLowerCase();
    const normTable = normalizeTableKey(op.targetName);
    const expandedPrivs: string[] = [];
    for (const priv of op.privileges) {
      const upper = priv.toUpperCase();
      if (upper === "ALL" || upper === "ALL PRIVILEGES") {
        expandedPrivs.push(...ALL_TABLE_PRIVS);
      } else {
        expandedPrivs.push(upper);
      }
    }
    const nextState: "granted" | "revoked" = op.kind === "revoke" ? "revoked" : "granted";
    for (const role of op.roles) {
      const roleLower = role.toLowerCase();
      for (const priv of expandedPrivs) {
        state.set(`${rawTable}|${roleLower}|${priv}`, nextState);
        if (normTable !== rawTable) {
          state.set(`${normTable}|${roleLower}|${priv}`, nextState);
        }
      }
    }
  }
  return state;
}

function isRlsHintRevokedByTablePrivileges(
  hint: ImportedRlsHint,
  privState: Map<string, "granted" | "revoked">,
): boolean {
  if (privState.size === 0) return false;
  const priv = RLS_ACTION_TO_SQL_PRIV[hint.action];
  const rawTable = hint.tableName.toLowerCase();
  const normTable = normalizeTableKey(hint.tableName);
  const rawRoles = (hint.roles ?? []).map((r) => r.toLowerCase());
  const requiredRoles =
    rawRoles.length === 0 || rawRoles.includes("public")
      ? ["public", "anon", "authenticated"]
      : rawRoles.filter((r) => !PRIVILEGED_RLS_ROLES.has(r));
  if (requiredRoles.length === 0) return true;
  return requiredRoles.every(
    (role) =>
      privState.get(`${rawTable}|${role}|${priv}`) === "revoked" ||
      privState.get(`${normTable}|${role}|${priv}`) === "revoked",
  );
}

export function findOpenRlsPolicyFindings(
  rlsHints: ImportedRlsHint[],
  models?: ImportedModel[],
  sqlPrivilegeOps?: ImportedSqlPrivilegeOp[],
): AuditDiagnostic[] {
  const privState = buildTablePrivilegeStateMap(sqlPrivilegeOps);
  const groups = new Map<string, ImportedRlsHint[]>();
  const groupOrder: string[] = [];

  for (const h of rlsHints) {
    const isPrivilegedRoleOnly =
      h.roles !== undefined &&
      h.roles.length > 0 &&
      h.roles.every((r) => PRIVILEGED_RLS_ROLES.has(r.toLowerCase()));
    if (isPrivilegedRoleOnly) continue;

    const dedupKey = `${h.tableName.toLowerCase()}|${h.policyName.toLowerCase()}`;
    let group = groups.get(dedupKey);
    if (group === undefined) {
      group = [];
      groups.set(dedupKey, group);
      groupOrder.push(dedupKey);
    }
    group.push(h);
  }

  const findings: AuditDiagnostic[] = [];
  for (const dedupKey of groupOrder) {
    const group = groups.get(dedupKey)!;
    const activeMutationHints = group.filter(
      (h) =>
        (h.action === "create" || h.action === "write" || h.action === "delete") &&
        /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(h.rawExpr) &&
        !isRlsHintRevokedByTablePrivileges(h, privState),
    );
    const mutationHint = activeMutationHints[0];
    const readHint = group.find(
      (h) =>
        h.action === "read" &&
        /\bUSING\s*\(\s*true\s*\)/i.test(h.rawExpr) &&
        !isRlsHintRevokedByTablePrivileges(h, privState),
    );
    const hasMutation = mutationHint !== undefined;

    let hasUnrestrictedRead = false;
    if (readHint !== undefined) {
      if (hasMutation) {
        hasUnrestrictedRead = true;
      } else if (models !== undefined) {
        const hTableLower = readHint.tableName.toLowerCase();
        const hTableKey = normalizeTableKey(readHint.tableName);
        const model = models.find(
          (m) =>
            m.tableName.toLowerCase() === hTableLower ||
            normalizeTableKey(m.tableName) === hTableKey,
        );
        if (model !== undefined && isSensitiveOrTenantModel(model)) {
          hasUnrestrictedRead = true;
        }
      }
    }

    if (hasMutation) {
      const h = mutationHint;
      const isInsertOnly =
        !hasUnrestrictedRead && activeMutationHints.every((m) => m.action === "create");
      const roleText =
        h.roles !== undefined && h.roles.length > 0 ? h.roles.join(", ") : "PUBLIC";
      findings.push({
        code: "VRD-A208",
        severity: "warning",
        risk: isInsertOnly ? "low" : "high",
        subcode: isInsertOnly ? "open_rls_insert_only" : "open_rls_read_or_mutate",
        category: "auth_flow",
        message: hasUnrestrictedRead
          ? `RLS policy "${h.policyName}" on '${h.tableName}' grants unrestricted read and mutation access [TO ${roleText}] with ${h.rawExpr}.`
          : `RLS policy "${h.policyName}" on '${h.tableName}' grants mutation access [TO ${roleText}] with ${h.rawExpr}.`,
        span: makeSpan(h.source ?? "schema.sql", h.line ?? 1),
        fixHint:
          "Restrict mutating RLS policies to TO service_role or enforce tenant/owner/admin checks (e.g. auth.uid() = user_id or has_role(auth.uid(), 'admin')).",
      });
      continue;
    }

    if (hasUnrestrictedRead && readHint !== undefined) {
      const h = readHint;
      const roleText =
        h.roles !== undefined && h.roles.length > 0 ? h.roles.join(", ") : "PUBLIC";
      findings.push({
        code: "VRD-A208",
        severity: "warning",
        risk: "high",
        subcode: "open_rls_read_or_mutate",
        category: "auth_flow",
        message: `RLS policy "${h.policyName}" on sensitive/tenant table '${h.tableName}' grants unrestricted SELECT access [TO ${roleText}] with ${h.rawExpr}.`,
        span: makeSpan(h.source ?? "schema.sql", h.line ?? 1),
        fixHint:
          "Restrict SELECT RLS policies on tenant, PII, or secret tables to TO service_role or enforce tenant/owner checks (e.g. auth.uid() = user_id or org membership).",
      });
    }
  }
  return findings;
}

export function scanSupabaseConfigAuthFindings(
  configToml: string,
  readFunctionSource: (fnName: string) => { relPath: string; source: string } | undefined,
): AuditDiagnostic[] {
  const findings: AuditDiagnostic[] = [];
  const sectionRe = /^\s*\[functions\.([^\]]+)\]\s*$/gm;
  const sections: Array<{ name: string; start: number }> = [];
  let match: RegExpExecArray | null;
  while ((match = sectionRe.exec(configToml)) !== null) {
    sections.push({ name: match[1]!.trim(), start: match.index + match[0].length });
  }
  for (let i = 0; i < sections.length; i += 1) {
    const sec = sections[i]!;
    const end = i + 1 < sections.length ? sections[i + 1]!.start : configToml.length;
    const body = configToml.slice(sec.start, end).split(/^\s*\[/m)[0] ?? "";
    if (!/^\s*verify_jwt\s*=\s*false\b/m.test(body)) continue;
    if (!/^[A-Za-z0-9_-]+$/.test(sec.name)) continue;
    const fnInfo = readFunctionSource(sec.name);
    if (fnInfo === undefined) continue;
    const fnCodeOnly = scanCode(fnInfo.source, {
      allowHash: false,
      allowRegex: true,
      blankStrings: false,
    });
    if (!SUPABASE_PRIVILEGED_DB_RE.test(fnCodeOnly)) continue;
    const fnCodeBlanked = scanCode(fnInfo.source, {
      allowHash: false,
      allowRegex: true,
      blankStrings: true,
    });
    const hasCustomAuthCall = SUPABASE_CUSTOM_AUTH_CALL_RE.test(fnCodeBlanked);
    const hasWeakApikeyGuard =
      SUPABASE_WEAK_APIKEY_GUARD_RE.test(fnCodeOnly) &&
      !SUPABASE_STRONG_AUTH_RE.test(fnCodeOnly);
    if (!hasWeakApikeyGuard && (SUPABASE_AUTH_OR_PUBLIC_RE.test(fnCodeOnly) || hasCustomAuthCall)) continue;
    const { lineIgnores, fileIgnores } = parseAuthFlowIgnores(fnInfo.source.split(/\r?\n/));
    const diag: AuditDiagnostic = hasWeakApikeyGuard
      ? {
          code: "VRD-A206",
          severity: "warning",
          risk: "critical",
          subcode: "weak_apikey_guard",
          category: "auth_flow",
          message: `Edge Function '${sec.name}' sets verify_jwt = false and guards with 'if (!apikey && !authHeader)', allowing callers with a public anon apikey to bypass authentication.`,
          span: makeSpan(fnInfo.relPath, 1),
          fixHint:
            "Require and verify a caller JWT (getUser/verifyJwt) or a server-side secret with crypto.timingSafeEqual instead of accepting an arbitrary apikey header.",
        }
      : {
          code: "VRD-A206",
          severity: "warning",
          risk: "critical",
          subcode: "unauth_service_role",
          category: "auth_flow",
          message: `Edge Function '${sec.name}' sets verify_jwt = false with service-role/DB access and no apparent authentication check.`,
          span: makeSpan(fnInfo.relPath, 1),
          fixHint:
            "Enable verify_jwt = true in supabase/config.toml or verify a caller JWT, admin role, API key, or webhook signature before using SUPABASE_SERVICE_ROLE_KEY.",
        };
    if (!isAuthFlowDiagnosticSuppressed(diag, lineIgnores, fileIgnores)) {
      findings.push(diag);
    }
  }
  return findings;
}

const COMMENT_LINE_RE = /^\s*(?:\/\/|\/\*|\*|#)/;

const ENCRYPT_FN_DECL_RE =
  /^\s*(?:(?:export\s+)?(?:async\s+)?function\s+encrypt\w*\s*\(|(?:export\s+)?const\s+encrypt\w*\s*=\s*(?:async\s*)?\(|(?:async\s+)?def\s+encrypt\w*\s*\(|func\s+(?:\([^)]+\)\s*)?Encrypt\w*\s*\()/i;
const MISSING_KEY_GUARD_RE =
  /\bif\s*\(?\s*(?:!\s*(?:key|cryptoKey|secretKey|encryptionKey|encKey)\b|\b(?:key|cryptoKey|secretKey|encryptionKey|encKey)\s*(?:===?|==)\s*(?:null|undefined|["']["']|None)|\b(?:key|cryptoKey|secretKey|encryptionKey|encKey)\s+is\s+None|\bnot\s+(?:key|secret_?key|encryption_?key|enc_?key)\b|len\s*\(\s*(?:key|secretKey|encryptionKey|encKey)\s*\)\s*==\s*0|\b(?:key|cryptoKey|secretKey|encryptionKey|encKey)\.(?:length|byteLength)\s*(?:===?|==)\s*0)/i;
const RETURN_PLAINTEXT_RE =
  /\breturn\s+(?:plaintext|plainText|value|text|input|token|data|raw|secret)\b(?:\s*;|\s*$|\s*,|\s*\/\/|\s*#)/i;
const TOP_LEVEL_FN_DECL_RE =
  /^\s*(?:export\s+)?(?:(?:async\s+)?function\s+\w+|const\s+\w+\s*=\s*(?:async\s*)?\(|(?:async\s+)?def\s+\w+|func\s+)/;

function checkFailOpenCrypto(
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const reportedLines = new Set<number>();
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (COMMENT_LINE_RE.test(line)) continue;
    if (!ENCRYPT_FN_DECL_RE.test(line)) continue;

    const end = Math.min(lines.length, i + 25);
    for (let j = i + 1; j < end; j += 1) {
      const bodyLine = lines[j]!;
      if (COMMENT_LINE_RE.test(bodyLine)) continue;
      if (j > i + 1 && TOP_LEVEL_FN_DECL_RE.test(bodyLine)) break;
      if (!MISSING_KEY_GUARD_RE.test(bodyLine)) continue;

      const branchEnd = Math.min(end, j + 5);
      for (let k = j; k < branchEnd; k += 1) {
        const branchLine = lines[k]!;
        if (COMMENT_LINE_RE.test(branchLine)) continue;
        if (k > j && /\b(?:throw|raise|return\s+new\s+Error)\b/i.test(branchLine)) break;
        if (RETURN_PLAINTEXT_RE.test(branchLine)) {
          const lineNum = k + 1;
          if (!reportedLines.has(lineNum)) {
            reportedLines.add(lineNum);
            out.push({
              code: "VRD-A210",
              severity: "warning",
              risk: "high",
              subcode: "fail_open_guard",
              category: "auth_flow",
              message:
                "Fail-open encryption helper returns plaintext input when the encryption key is missing or empty.",
              span: makeSpan(relativePath, lineNum),
              fixHint:
                "Fail closed by throwing or returning an error when the encryption key is missing, empty, or invalid instead of returning plaintext.",
            });
          }
          break;
        }
      }
    }
  }
}

const SSRF_FETCH_CONTEXT_RE =
  /(?:validateSafeUrl|safeUrl|isSafeUrl|ssrf|image[-_]?proxy|url[-_]?proxy|userUrl|targetUrl|req\.query|searchParams\.get)/i;
const REDIRECT_FOLLOW_JS_RE = /\bredirect\s*:\s*["']follow["']/i;
const REDIRECT_FOLLOW_PY_RE = /\b(?:allow_redirects|follow_redirects)\s*=\s*True\b/;
const DNS_GUARD_FN_RE = /(?:validateSafeUrlWithDns|checkDns|resolveSafe|ssrfDns)/i;
const DNS_RESOLVE_CALL_RE =
  /\b(?:Deno\.resolveDns|dns\.lookup|dns\.resolve|socket\.getaddrinfo)\b/;
const DNS_URL_CONTEXT_RE = /(?:safeUrl|ssrf|validate\w*url|isSafe)/i;
const EMPTY_IP_CHECK_RE = /\bif\s*\([^)]*\.length\s*(?:===?|==)\s*0\b/;
const FAIL_OPEN_RETURN_RE = /\breturn\s+(?:true|True|textCheck|ok|valid)\b/;

function checkSsrfFailOpen(
  source: string,
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const reportedLines = new Set<number>();
  const combined = `${relativePath}\n${source}`;

  if (SSRF_FETCH_CONTEXT_RE.test(combined)) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      if (COMMENT_LINE_RE.test(line)) continue;
      if (REDIRECT_FOLLOW_PY_RE.test(line)) {
        const lineNum = i + 1;
        if (!reportedLines.has(lineNum)) {
          reportedLines.add(lineNum);
          out.push({
            code: "VRD-A210",
            severity: "warning",
            risk: "high",
            subcode: "fail_open_guard",
            category: "auth_flow",
            message:
              "Outbound URL fetch enables automatic redirects in an SSRF-sensitive context; a redirect target can bypass URL allowlist checks.",
            span: makeSpan(relativePath, lineNum),
            fixHint:
              "Disable automatic redirects (allow_redirects=False / follow_redirects=False) and re-validate each redirect Location hop against your SSRF allowlist.",
          });
        }
        continue;
      }
      if (/\bfetch\s*\(/.test(line)) {
        const end = Math.min(lines.length, i + 9);
        for (let j = i; j < end; j += 1) {
          const optLine = lines[j]!;
          if (COMMENT_LINE_RE.test(optLine)) continue;
          if (REDIRECT_FOLLOW_JS_RE.test(optLine)) {
            const lineNum = j + 1;
            if (!reportedLines.has(lineNum)) {
              reportedLines.add(lineNum);
              out.push({
                code: "VRD-A210",
                severity: "warning",
                risk: "high",
                subcode: "fail_open_guard",
                category: "auth_flow",
                message:
                  "fetch() sets redirect: 'follow' in an SSRF-sensitive context; an HTTP redirect can target internal or metadata hosts.",
                span: makeSpan(relativePath, lineNum),
                fixHint:
                  "Set redirect: 'manual' (or 'error') and re-validate every redirect Location URL and resolved IP before following.",
              });
            }
            break;
          }
        }
      }
    }
  }

  const scanDnsWindow = (startIdx: number, endIdx: number): void => {
    for (let j = startIdx; j < endIdx; j += 1) {
      const line = lines[j]!;
      if (COMMENT_LINE_RE.test(line)) continue;
      if (j > startIdx + 1 && TOP_LEVEL_FN_DECL_RE.test(line)) break;

      if (EMPTY_IP_CHECK_RE.test(line)) {
        const wEnd = Math.min(endIdx, j + 4);
        for (let k = j; k < wEnd; k += 1) {
          const wLine = lines[k]!;
          if (COMMENT_LINE_RE.test(wLine)) continue;
          if (FAIL_OPEN_RETURN_RE.test(wLine)) {
            const lineNum = k + 1;
            if (!reportedLines.has(lineNum)) {
              reportedLines.add(lineNum);
              out.push({
                code: "VRD-A210",
                severity: "warning",
                risk: "high",
                subcode: "fail_open_guard",
                category: "auth_flow",
                message:
                  "DNS-based SSRF check fails open when DNS resolution returns no IP addresses.",
                span: makeSpan(relativePath, lineNum),
                fixHint:
                  "Return false (deny) or throw when DNS resolution returns an empty result.",
              });
            }
            break;
          }
        }
      }

      if (/\b(?:catch|except)\b/.test(line)) {
        const wEnd = Math.min(endIdx, j + 5);
        for (let k = j; k < wEnd; k += 1) {
          const wLine = lines[k]!;
          if (COMMENT_LINE_RE.test(wLine)) continue;
          if (FAIL_OPEN_RETURN_RE.test(wLine)) {
            const lineNum = k + 1;
            if (!reportedLines.has(lineNum)) {
              reportedLines.add(lineNum);
              out.push({
                code: "VRD-A210",
                severity: "warning",
                risk: "high",
                subcode: "fail_open_guard",
                category: "auth_flow",
                message:
                  "DNS-based SSRF check fails open inside a catch/except handler.",
                span: makeSpan(relativePath, lineNum),
                fixHint:
                  "Return false (deny) or abort the request when DNS resolution fails.",
              });
            }
            break;
          }
        }
      }
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (COMMENT_LINE_RE.test(line)) continue;
    if (DNS_GUARD_FN_RE.test(line) && TOP_LEVEL_FN_DECL_RE.test(line)) {
      scanDnsWindow(i, Math.min(lines.length, i + 45));
    } else if (DNS_RESOLVE_CALL_RE.test(line) && DNS_URL_CONTEXT_RE.test(combined)) {
      scanDnsWindow(i, Math.min(lines.length, i + 30));
    }
  }

  // Flag sync-only URL validation called before fetch() when a DNS SSRF validator exists in the same file.
  const hasDnsValidatorInFile = DNS_GUARD_FN_RE.test(source);
  if (hasDnsValidatorInFile) {
    const syncValidatorRe = /\b(?:validateSafeUrl|isSafeUrl)\s*\(/;
    let fnStart = 0;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      if (COMMENT_LINE_RE.test(line)) continue;
      if (i > fnStart && TOP_LEVEL_FN_DECL_RE.test(line)) {
        fnStart = i;
        continue;
      }
      if (!syncValidatorRe.test(line)) continue;
      const lineNum = i + 1;
      if (reportedLines.has(lineNum)) continue;
      let fnEnd = lines.length;
      for (let j = i + 1; j < lines.length; j += 1) {
        if (TOP_LEVEL_FN_DECL_RE.test(lines[j]!)) {
          fnEnd = j;
          break;
        }
      }
      const fnBody = lines
        .slice(fnStart, fnEnd)
        .filter((l) => !COMMENT_LINE_RE.test(l))
        .join("\n");
      if (!/\bfetch\s*\(/.test(fnBody)) continue;
      const invokedDns = new RegExp(`(?<!\\bfunction\\s+)${DNS_GUARD_FN_RE.source}\\s*\\(`, "i").test(fnBody);
      if (invokedDns) continue;
      reportedLines.add(lineNum);
      out.push({
        code: "VRD-A210",
        severity: "warning",
        risk: "high",
        subcode: "ssrf_sync_bypass",
        category: "auth_flow",
        message:
          "Handler uses a synchronous string-only URL validator before fetch() even though a DNS-resolving SSRF guard exists in this file.",
        span: makeSpan(relativePath, lineNum),
        fixHint:
          "Call the DNS-resolving SSRF validator (e.g. validateSafeUrlWithDns) before forwarding or fetching user-supplied URLs.",
      });
    }
  }
}

const IDEMPOTENCY_TABLE_RE =
  /(?:webhook_events|processed_webhooks|idempotency|processed_events|event_id)/i;
const IDEMPOTENCY_ERROR_BRANCH_RE =
  /\b(?:if\s*\(\s*(?:insert|claim|event|dup)?(?:Err|Error|err|error)\b|catch\b|except\b)/;
const DESTRUCTURED_INSERT_ERROR_RE =
  /\bconst\s*\{[^}]*\berror\b(?:\s*:\s*([a-zA-Z_$][a-zA-Z0-9_$]*))?[^}]*\}\s*=\s*await\b/;
const HTTP_200_RETURN_RE =
  /(?:\bstatus\s*:\s*200\b|\.status\s*\(\s*200\s*\)|\bstatus_code\s*=\s*200\b)/;
const DUPLICATE_CODE_CHECK_RE =
  /(?:23505|SQLITE_CONSTRAINT|ER_DUP_ENTRY|1062|P2002|duplicate|conflict|unique)/i;
const EXPLICIT_DUP_CODE_IF_RE =
  /\bif\s*\([^)]*(?:23505|SQLITE_CONSTRAINT|ER_DUP_ENTRY|1062|P2002)\b/i;
const FAIL_CLOSED_STATUS_OR_THROW_RE =
  /(?:\bstatus\s*:\s*5\d\d\b|\.status\s*\(\s*5\d\d\s*\)|\bstatus_code\s*=\s*5\d\d\b|\bthrow\b)/;

function findBalancedEnd(text: string, openIdx: number, openCh: string, closeCh: string): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inSingle) {
      if (ch === "\\" && i + 1 < text.length) { i += 1; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < text.length) { i += 1; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\" && i + 1 < text.length) { i += 1; continue; }
      if (ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    else if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findSingleStatementEnd(text: string, startIdx: number): number {
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  for (let i = startIdx; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inSingle) {
      if (ch === "\\" && i + 1 < text.length) { i += 1; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < text.length) { i += 1; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\" && i + 1 < text.length) { i += 1; continue; }
      if (ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    else if (ch === "(") parenDepth += 1;
    else if (ch === ")" && parenDepth > 0) parenDepth -= 1;
    else if (ch === "{") braceDepth += 1;
    else if (ch === "}" && braceDepth > 0) braceDepth -= 1;
    else if (ch === "[") bracketDepth += 1;
    else if (ch === "]" && bracketDepth > 0) bracketDepth -= 1;
    else if (ch === ";" && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      return i;
    } else if (ch === "\n" && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      return i;
    }
  }
  return text.length;
}

function hasAttachedFailClosedElse(codeLines: string[], ifLineIdx: number): boolean {
  const sliceText = codeLines.slice(ifLineIdx, Math.min(codeLines.length, ifLineIdx + 30)).join("\n");
  const ifMatch = /\bif\s*\(/.exec(sliceText);
  if (ifMatch === null) return false;
  const condOpenIdx = ifMatch.index + ifMatch[0].length - 1;
  const condCloseIdx = findBalancedEnd(sliceText, condOpenIdx, "(", ")");
  if (condCloseIdx === -1) return false;

  let afterCond = condCloseIdx + 1;
  while (afterCond < sliceText.length && /\s/.test(sliceText[afterCond]!)) afterCond += 1;
  if (afterCond >= sliceText.length) return false;

  let afterIfBody: number;
  if (sliceText[afterCond] === "{") {
    const closeBrace = findBalancedEnd(sliceText, afterCond, "{", "}");
    if (closeBrace === -1) return false;
    afterIfBody = closeBrace + 1;
  } else {
    const stmtEnd = findSingleStatementEnd(sliceText, afterCond);
    afterIfBody = stmtEnd < sliceText.length ? stmtEnd + 1 : stmtEnd;
  }

  const tail = sliceText.slice(afterIfBody);
  const elseMatch = /^\s*else\b/.exec(tail);
  if (elseMatch === null) return false;

  let elseStart = afterIfBody + elseMatch[0].length;
  while (elseStart < sliceText.length && /\s/.test(sliceText[elseStart]!)) elseStart += 1;
  if (elseStart >= sliceText.length) return false;

  let elseBody: string;
  if (sliceText[elseStart] === "{") {
    const closeBrace = findBalancedEnd(sliceText, elseStart, "{", "}");
    elseBody = sliceText.slice(elseStart, closeBrace === -1 ? sliceText.length : closeBrace + 1);
  } else if (/^if\s*\(/.test(sliceText.slice(elseStart))) {
    const elseIfOpen = sliceText.indexOf("(", elseStart);
    const elseIfClose = findBalancedEnd(sliceText, elseIfOpen, "(", ")");
    let bStart = elseIfClose === -1 ? sliceText.length : elseIfClose + 1;
    while (bStart < sliceText.length && /\s/.test(sliceText[bStart]!)) bStart += 1;
    if (sliceText[bStart] === "{") {
      const closeBrace = findBalancedEnd(sliceText, bStart, "{", "}");
      elseBody = sliceText.slice(bStart, closeBrace === -1 ? sliceText.length : closeBrace + 1);
    } else {
      const stmtEnd = findSingleStatementEnd(sliceText, bStart);
      elseBody = sliceText.slice(bStart, stmtEnd + 1);
    }
  } else {
    const stmtEnd = findSingleStatementEnd(sliceText, elseStart);
    elseBody = sliceText.slice(elseStart, stmtEnd + 1);
  }

  return FAIL_CLOSED_STATUS_OR_THROW_RE.test(elseBody);
}

function checkWebhookIdempotencySwallow(
  codeOnly: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  if (
    !WEBHOOK_RECEIVER_RE.test(relativePath) &&
    !/x-[a-z0-9-]*signature|webhook-signature/i.test(codeOnly)
  ) {
    return;
  }
  if (!IDEMPOTENCY_TABLE_RE.test(codeOnly)) return;

  const codeLines = codeOnly.split(/\r?\n/);
  const reportedLines = new Set<number>();
  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i]!;
    if (line.trim().length === 0) continue;
    if (!IDEMPOTENCY_ERROR_BRANCH_RE.test(line)) continue;

    const priorCtx = codeLines.slice(Math.max(0, i - 12), i + 1).join("\n");
    if (!/(?:insert|upsert|create|claim|webhook_events|processed_webhooks|processed_events|idempotency|event_id)/i.test(priorCtx)) {
      continue;
    }

    if (
      /^\s*(?:\}\s*)?(?:catch|except)\b/.test(line) &&
      EXPLICIT_DUP_CODE_IF_RE.test(priorCtx)
    ) {
      continue;
    }

    const end = Math.min(codeLines.length, i + 11);
    let has200Line = -1;
    for (let j = i; j < end; j += 1) {
      const bLine = codeLines[j]!;
      if (bLine.trim().length === 0) continue;
      if (j > i && TOP_LEVEL_FN_DECL_RE.test(bLine)) break;
      if (HTTP_200_RETURN_RE.test(bLine)) {
        has200Line = j;
        break;
      }
    }
    if (has200Line === -1) continue;

    const branchText = codeLines.slice(i, has200Line + 1).join("\n");
    if (DUPLICATE_CODE_CHECK_RE.test(branchText)) continue;

    const lineNum = has200Line + 1;
    if (!reportedLines.has(lineNum)) {
      reportedLines.add(lineNum);
      out.push({
        code: "VRD-A210",
        severity: "warning",
        risk: "high",
        subcode: "fail_open_guard",
        category: "auth_flow",
        message:
          "Webhook idempotency error handler returns HTTP 200 without checking for a unique/duplicate constraint error code.",
        span: makeSpan(relativePath, lineNum),
        fixHint:
          "Return HTTP 200 only for duplicate/unique constraint errors (e.g. Postgres 23505, SQLite SQLITE_CONSTRAINT, MySQL 1062/ER_DUP_ENTRY, Prisma P2002); return 5xx on unexpected DB errors so the sender retries.",
      });
    }
  }

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i]!;
    if (line.trim().length === 0) continue;
    const m = DESTRUCTURED_INSERT_ERROR_RE.exec(line);
    if (m === null) continue;

    const insertCtx = codeLines
      .slice(i, Math.min(codeLines.length, i + 4))
      .join("\n");
    if (!/\.(?:insert|upsert)\s*\(/.test(insertCtx) || !IDEMPOTENCY_TABLE_RE.test(insertCtx)) {
      continue;
    }

    const errVar = m[1] ?? "error";
    const escErrVar = escapeRegExp(errVar);
    const dupCodeIfRe = new RegExp(
      `\\bif\\s*\\([^)]*\\b${escErrVar}\\s*\\??\\.\\s*code\\b\\s*(?:===?|\\??\\.\\s*includes\\s*\\()`,
    );
    const generalGuardRe = new RegExp(
      `\\bif\\s*\\(\\s*(?:${escErrVar}\\s*\\)|${escErrVar}\\s*!==?\\s*null\\b\\s*(?:\\)|&&\\s*${escErrVar}\\s*\\??\\.\\s*code\\s*!==?)|${escErrVar}\\s*&&\\s*${escErrVar}\\s*\\??\\.\\s*code\\s*!==?)`,
    );

    const lookEnd = Math.min(codeLines.length, i + 11);
    for (let j = i + 1; j < lookEnd; j += 1) {
      const lookLine = codeLines[j]!;
      if (lookLine.trim().length === 0) continue;
      if (TOP_LEVEL_FN_DECL_RE.test(lookLine)) break;

      if (dupCodeIfRe.test(lookLine)) {
        const condText = codeLines
          .slice(j, Math.min(codeLines.length, j + 2))
          .join("\n");
        if (!DUPLICATE_CODE_CHECK_RE.test(condText)) continue;

        if (hasAttachedFailClosedElse(codeLines, j)) break;

        const followLines: string[] = [];
        const followEnd = Math.min(codeLines.length, j + 11);
        for (let k = j + 1; k < followEnd; k += 1) {
          const fLine = codeLines[k]!;
          if (fLine.trim().length === 0) continue;
          if (TOP_LEVEL_FN_DECL_RE.test(fLine)) break;
          followLines.push(fLine);
        }
        if (followLines.some((l) => generalGuardRe.test(l))) break;

        const lineNum = j + 1;
        if (!reportedLines.has(lineNum)) {
          reportedLines.add(lineNum);
          out.push({
            code: "VRD-A210",
            severity: "warning",
            risk: "high",
            subcode: "fail_open_guard",
            category: "auth_flow",
            message: `Webhook idempotency insert handles duplicate error code on '${errVar}' but ignores other database errors (fail-open).`,
            span: makeSpan(relativePath, lineNum),
            fixHint: `Check 'if (${errVar})' before returning 200 on duplicate code (23505) and return 5xx or throw on all other database errors so the webhook sender retries.`,
          });
        }
        break;
      }

      if (generalGuardRe.test(lookLine)) {
        break;
      }
    }
  }
}

const MANUAL_JWT_SPLIT_RE = /\.split\s*\(\s*["']\.["']\s*\)\s*\[\s*1\s*\]/;
const MANUAL_JWT_DECODE_CTX_RE = /\b(?:atob|Buffer\.from|base64|JSON\.parse)\b/i;

function checkUnverifiedJwtDecode(
  source: string,
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const isUiFile = /\.[jt]sx$/i.test(relativePath);
  if (isUiFile && !/\b(?:authorization|cookie)\b/i.test(source)) {
    return;
  }

  const isPython = /\.py$/i.test(relativePath);
  const codeText = lines.filter((l) => !COMMENT_LINE_RE.test(l)).join("\n");
  const hasJwtVerify = /\b(?:jwt\.verify|jwtVerify)\s*\(/.test(codeText);
  const hasJoseVerify = /\bjwtVerify\s*\(/.test(codeText);
  const hasAnyCryptoVerify =
    /\b(?:jwt\.verify|jwtVerify|verifyJwt|crypto\.subtle\.verify|createVerify|createHmac|getUser)\s*\(/.test(
      codeText,
    );
  const hasGetUser = /\.auth\.getUser\s*\(/.test(codeText);

  const reportedLines = new Set<number>();
  const emit = (
    lineNum: number,
    message: string,
    fixHint: string,
    risk: "high" | "medium" = "high",
    subcode = "unverified_jwt",
  ): void => {
    if (reportedLines.has(lineNum)) return;
    reportedLines.add(lineNum);
    out.push({
      code: "VRD-A211",
      severity: "warning",
      risk,
      subcode,
      category: "auth_flow",
      message,
      span: makeSpan(relativePath, lineNum),
      fixHint,
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (COMMENT_LINE_RE.test(line)) continue;

    if (/\bjwt\.decode\s*\(/.test(line)) {
      const windowText = lines
        .slice(i, Math.min(lines.length, i + 5))
        .filter((l) => !COMMENT_LINE_RE.test(l))
        .join("\n");
      if (
        /verify_signature["']?\s*[:=]\s*False/i.test(windowText) ||
        /\bverify\s*=\s*False\b/i.test(windowText)
      ) {
        emit(
          i + 1,
          "JWT decoded with signature verification explicitly disabled.",
          "Remove verify_signature=False / verify=False and verify the token signature, issuer, audience, and expiration.",
        );
        continue;
      }
      if (!isPython && !hasJwtVerify) {
        emit(
          i + 1,
          "Unverified jwt.decode() used without jwt.verify()/jwtVerify() in this file.",
          "Verify JWT signatures cryptographically with jwt.verify() or jose jwtVerify() before trusting claims.",
        );
        continue;
      }
    }

    if (/\bdecodeJwt\s*\(/.test(line) && !hasJoseVerify) {
      emit(
        i + 1,
        "Unverified jose decodeJwt() used without jwtVerify() in this file.",
        "Replace decodeJwt() with jwtVerify() against your issuer JWKS or secret key before trusting claims.",
      );
      continue;
    }

    if (MANUAL_JWT_SPLIT_RE.test(line) && !hasAnyCryptoVerify) {
      const windowText = lines
        .slice(Math.max(0, i - 3), Math.min(lines.length, i + 4))
        .filter((l) => !COMMENT_LINE_RE.test(l))
        .join("\n");
      if (MANUAL_JWT_DECODE_CTX_RE.test(windowText)) {
        emit(
          i + 1,
          "Manual base64 JWT payload parsing detected without cryptographic signature verification.",
          "Verify the JWT signature using a standard library (e.g. jwtVerify, jwt.verify, or crypto.subtle.verify) instead of splitting and decoding the payload.",
        );
        continue;
      }
    }

    if (/\.auth\.getClaims\s*\(/.test(line) && !hasGetUser) {
      emit(
        i + 1,
        "Offline .auth.getClaims() used without server-side .auth.getUser() verification in this file.",
        "Validate the session against the auth server with .auth.getUser() before authorizing privileged operations.",
        "medium",
        "offline_jwt_claims",
      );
    }
  }
}

const RAW_JS_QUERY_INTERP_RE = /\.(?:query|execute|raw)\s*\(\s*`[^`]*\$\{/;
const RAW_POSTGREST_INTERP_RE = /\.(?:or|filter)\s*\(\s*`([^`]*\$\{[^`]*)/;
const RAW_PY_QUERY_INTERP_RE = /\.execute\s*\(\s*f(?:"[^"]*\{|'[^']*\{)/;
const RAW_GO_QUERY_INTERP_RE = /\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*fmt\.Sprintf\s*\(/;
const PY_NUMERIC_PRAGMA_RE =
  /^\s*(?:await\s+)?(?:[a-zA-Z_$][\w$]*\.)*(?:query|execute|raw)\s*\(\s*f(["'])\s*PRAGMA\s+(?:user_version|application_id|busy_timeout|cache_size|mmap_size|page_size|journal_size_limit|wal_autocheckpoint)\s*=\s*\{([^}]+)\}\s*;?\s*\1\s*\)\s*;?\s*$/i;
const JS_NUMERIC_PRAGMA_RE =
  /^\s*(?:await\s+)?(?:[a-zA-Z_$][\w$]*\.)*(?:query|execute|raw)\s*\(\s*`\s*PRAGMA\s+(?:user_version|application_id|busy_timeout|cache_size|mmap_size|page_size|journal_size_limit|wal_autocheckpoint)\s*=\s*\$\{([^}]+)\}\s*;?\s*`\s*\)\s*;?\s*$/i;
const UPPER_SNAKE_NUMERIC_EXPR_RE =
  /^(?:[A-Z][A-Z0-9_]*|(?:int|Number|Math\.trunc)\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\))$/;

function isSafeNumericPragmaInterpolation(codeLine: string): boolean {
  const pyMatch = PY_NUMERIC_PRAGMA_RE.exec(codeLine);
  const jsMatch = pyMatch === null ? JS_NUMERIC_PRAGMA_RE.exec(codeLine) : null;
  const expr = (pyMatch?.[2] ?? jsMatch?.[1])?.trim();
  return expr !== undefined && UPPER_SNAKE_NUMERIC_EXPR_RE.test(expr);
}

const ALLOWLIST_PRECHECK_RE =
  /(?:\/\^[^/]+\$\/.*\.test\s*\(|\.test\s*\(|ALLOWLIST|allowlist|isValid\w*\s*\(|sanitize(?!Html|Dom|Url|Svg|Xml)\w*\s*\()/;
const CORS_WILDCARD_ORIGIN_RE = /["']Access-Control-Allow-Origin["']\s*[:=,]\s*["']\*["']/i;
const CORS_CREDENTIALS_TRUE_RE =
  /["']Access-Control-Allow-Credentials["']\s*[:=,]\s*["']?true["']?/i;
const CORS_CALLER_AUTH_RE =
  /\b(?:getUser|authenticateUser|requireUser|verifyJwt|jwt\.verify|jwtVerify|req\.cookies|SUPABASE_SERVICE_ROLE_KEY)\b|["']set-cookie["']/i;
const CORS_ORIGIN_ALLOWLIST_RE =
  /(?:allowed_?origins|origin_?allowlist|allowlist)\b/i;

const SAFE_POSTGREST_ENCODER_NAME_RE = /^encodeURIComponent\s*\(/;
const SAFE_POSTGREST_HELPER_NAME_RE =
  /^(?:pgrstQuote|postgrestQuote|escapePostgrest\w*|quotePostgrest\w*)\s*\(/;
const IDENT_CHAIN_TS_METHOD_RE =
  /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\.(?:toISOString|getTime)\s*\(\s*\)$/;
const NEW_DATE_CALL_PREFIX_RE = /^new\s+Date\s*\(/;
const DATE_TS_METHOD_SUFFIX_RE = /^\.(?:toISOString|getTime)\s*\(\s*\)$/;

function isSafePostgrestTimestampExpr(expr: string): boolean {
  const trimmed = expr.trim();
  if (/^Date\.now\s*\(\s*\)$/.test(trimmed)) {
    return true;
  }
  if (IDENT_CHAIN_TS_METHOD_RE.test(trimmed)) {
    return true;
  }
  const newDateMatch = NEW_DATE_CALL_PREFIX_RE.exec(trimmed);
  if (newDateMatch !== null) {
    const openIdx = newDateMatch[0].length - 1;
    const closeIdx = findBalancedEnd(trimmed, openIdx, "(", ")");
    if (closeIdx !== -1) {
      const tail = trimmed.slice(closeIdx + 1).trim();
      if (DATE_TS_METHOD_SUFFIX_RE.test(tail)) {
        return true;
      }
    }
  }
  return false;
}

const FN_BOUNDARY_RE = /\bfunction\b[^{]*\{/;
const ARROW_BOUNDARY_RE = /=>\s*\{/;
const METHOD_BOUNDARY_RE =
  /^\s*(?:async\s+)?(?!(?:if|for|while|switch|catch|with)\b)[a-zA-Z_$][a-zA-Z0-9_$]*\s*\([^)]*\)\s*(?::[^{]+)?\{/;

function isSingleCallWrapping(expr: string, fnNameRe: RegExp): boolean {
  const trimmed = expr.trim();
  const match = fnNameRe.exec(trimmed);
  if (match === null || match.index !== 0) return false;
  const openIdx = match[0].length - 1;
  if (trimmed[openIdx] !== "(") return false;
  const closeIdx = findBalancedEnd(trimmed, openIdx, "(", ")");
  return closeIdx === trimmed.length - 1;
}

function buildExtraPostgrestHelperRe(
  extraHelperNames: ReadonlySet<string> | undefined,
): RegExp | undefined {
  if (extraHelperNames === undefined || extraHelperNames.size === 0) {
    return undefined;
  }
  const joined = [...extraHelperNames].map(escapeRegExp).join("|");
  return new RegExp(`^(?:${joined})\\s*\\(`);
}

const NUMERIC_LIT_RE = /^-?\d+(?:\.\d+)?$/;
const IDENT_CHAIN_DATE_NUM_METHOD_RE =
  /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\.(?:get(?:UTC)?(?:FullYear|Month|Date|Day|Hours|Minutes|Seconds|Milliseconds)|getTime)\s*\(\s*\)$/;
const DATE_NUM_METHOD_SUFFIX_RE =
  /^\.(?:get(?:UTC)?(?:FullYear|Month|Date|Day|Hours|Minutes|Seconds|Milliseconds)|getTime)\s*\(\s*\)$/;
const SAFE_NUMERIC_CALL_RE =
  /^(?:Number|parseInt|Math\.(?:floor|ceil|round|trunc|abs|min|max))\s*\(/;
const STRING_PADSTART_PREFIX_RE = /^String\s*\(/;
const PADSTART_SUFFIX_RE =
  /^\.padStart\s*\(\s*\d+\s*(?:,\s*["'][0-9a-zA-Z_-]*["']\s*)?\)$/;

function splitTopLevelAddSubMul(expr: string): string[] | undefined {
  const parts: string[] = [];
  let parenDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i]!;
    if (inSingle) {
      if (ch === "\\" && i + 1 < expr.length) {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < expr.length) {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "(") parenDepth += 1;
    else if (ch === ")" && parenDepth > 0) parenDepth -= 1;
    else if (parenDepth === 0 && (ch === "+" || ch === "-" || ch === "*")) {
      const prev = expr.slice(start, i).trim();
      if (prev.length === 0) {
        // Unary sign at start of expression
        continue;
      }
      parts.push(prev);
      start = i + 1;
    }
  }
  if (parts.length === 0) return undefined;
  const tail = expr.slice(start).trim();
  if (tail.length === 0) return undefined;
  parts.push(tail);
  return parts;
}

function isSafePostgrestNumericExpr(
  expr: string,
  codeLines: string[],
  lineIdx: number,
  depth = 0,
): boolean {
  const trimmed = expr.trim();
  if (trimmed.length === 0 || depth > 3) return false;
  if (NUMERIC_LIT_RE.test(trimmed)) return true;
  if (/^Date\.now\s*\(\s*\)$/.test(trimmed)) return true;
  if (IDENT_CHAIN_DATE_NUM_METHOD_RE.test(trimmed)) return true;

  const newDateMatch = NEW_DATE_CALL_PREFIX_RE.exec(trimmed);
  if (newDateMatch !== null) {
    const openIdx = newDateMatch[0].length - 1;
    const closeIdx = findBalancedEnd(trimmed, openIdx, "(", ")");
    if (closeIdx !== -1 && DATE_NUM_METHOD_SUFFIX_RE.test(trimmed.slice(closeIdx + 1).trim())) {
      return true;
    }
  }

  if (isSingleCallWrapping(trimmed, SAFE_NUMERIC_CALL_RE)) {
    return true;
  }

  const strMatch = STRING_PADSTART_PREFIX_RE.exec(trimmed);
  if (strMatch !== null) {
    const openIdx = strMatch[0].length - 1;
    const closeIdx = findBalancedEnd(trimmed, openIdx, "(", ")");
    if (closeIdx !== -1 && PADSTART_SUFFIX_RE.test(trimmed.slice(closeIdx + 1).trim())) {
      const inner = trimmed.slice(openIdx + 1, closeIdx);
      return isSafePostgrestNumericExpr(inner, codeLines, lineIdx, depth + 1);
    }
  }

  if (trimmed.startsWith("(") && findBalancedEnd(trimmed, 0, "(", ")") === trimmed.length - 1) {
    return isSafePostgrestNumericExpr(trimmed.slice(1, -1), codeLines, lineIdx, depth + 1);
  }

  const parts = splitTopLevelAddSubMul(trimmed);
  if (parts !== undefined) {
    return parts.every((p) => isSafePostgrestNumericExpr(p, codeLines, lineIdx, depth + 1));
  }

  if (depth < 2 && BARE_IDENT_RE.test(trimmed)) {
    return isSafeConstPostgrestBinding(trimmed, codeLines, lineIdx, undefined, depth + 1, true);
  }

  return false;
}

function isSafeDirectPostgrestExpr(
  expr: string,
  extraHelperRe: RegExp | undefined,
  codeLines?: string[],
  lineIdx?: number,
  numericOnly = false,
): boolean {
  if (
    codeLines !== undefined &&
    lineIdx !== undefined &&
    isSafePostgrestNumericExpr(expr, codeLines, lineIdx)
  ) {
    return true;
  }
  if (numericOnly) {
    return false;
  }
  return (
    isSingleCallWrapping(expr, SAFE_POSTGREST_ENCODER_NAME_RE) ||
    isSingleCallWrapping(expr, SAFE_POSTGREST_HELPER_NAME_RE) ||
    (extraHelperRe !== undefined && isSingleCallWrapping(expr, extraHelperRe)) ||
    isSafePostgrestTimestampExpr(expr)
  );
}

function isSafeConstPostgrestBinding(
  ident: string,
  codeLines: string[],
  lineIdx: number,
  extraHelperNames: ReadonlySet<string> | undefined,
  depth = 0,
  numericOnly = false,
): boolean {
  if (depth > 2) return false;
  const extraHelperRe = buildExtraPostgrestHelperRe(extraHelperNames);
  const escIdent = escapeRegExp(ident);
  const declRe = new RegExp(
    `\\b(const|let|var)\\s+${escIdent}(?:\\s*:\\s*[A-Za-z0-9_<>|&\\s]+)?\\s*=\\s*([^;\\n]+)`,
  );
  const objDestructRe = new RegExp(
    `\\b(?:const|let|var)\\s*\\{[^}]*\\b${escIdent}\\b[^}]*\\}\\s*=`,
  );
  const arrDestructRe = new RegExp(
    `\\b(?:const|let|var)\\s*\\[[^\\]]*\\b${escIdent}\\b[^\\]]*\\]\\s*=`,
  );
  const paramListRe = new RegExp(
    `\\([^)]*(?:^|[,\\s{\\[])${escIdent}\\b[^)]*\\)\\s*(?::[^{=>]+)?(?:=>|\\{)`,
  );
  const reassignRe = new RegExp(
    `(?<![.\\w$])${escIdent}\\s*(?:[+\\-*/]?=(?![=>]))`,
  );

  let seenNonEmpty = 0;
  for (let j = lineIdx - 1; j >= 0 && seenNonEmpty < 30; j -= 1) {
    const prev = codeLines[j]!;
    if (prev.trim().length === 0) continue;
    seenNonEmpty += 1;

    if (
      TOP_LEVEL_FN_DECL_RE.test(prev) ||
      FN_BOUNDARY_RE.test(prev) ||
      ARROW_BOUNDARY_RE.test(prev) ||
      METHOD_BOUNDARY_RE.test(prev)
    ) {
      return false;
    }

    if (
      objDestructRe.test(prev) ||
      arrDestructRe.test(prev) ||
      paramListRe.test(prev)
    ) {
      return false;
    }

    const dm = declRe.exec(prev);
    if (dm !== null) {
      if (dm[1] !== "const") return false;
      const rhs = dm[2]!.trim();
      if (isSafeDirectPostgrestExpr(rhs, extraHelperRe, codeLines, j, numericOnly)) {
        return true;
      }
      if (!numericOnly && depth < 1 && rhs.startsWith("`") && rhs.endsWith("`") && rhs.length >= 2) {
        const inner = rhs.slice(1, -1);
        if (!inner.includes("`")) {
          return allInterpolationsSafeForPostgrest(
            inner,
            codeLines,
            j,
            extraHelperNames,
            depth + 1,
          );
        }
      }
      return false;
    }

    if (reassignRe.test(prev)) {
      return false;
    }
  }
  return false;
}

function allInterpolationsSafeForPostgrest(
  templateTail: string,
  codeLines: string[],
  lineIdx: number,
  extraHelperNames?: ReadonlySet<string>,
  depth = 0,
): boolean {
  const extraHelperRe = buildExtraPostgrestHelperRe(extraHelperNames);
  const exprRe = /\$\{([^}]+)\}/g;
  let found = false;
  let m: RegExpExecArray | null;
  while ((m = exprRe.exec(templateTail)) !== null) {
    found = true;
    const expr = m[1]!.trim();
    if (isSafeDirectPostgrestExpr(expr, extraHelperRe, codeLines, lineIdx)) {
      continue;
    }
    if (
      BARE_IDENT_RE.test(expr) &&
      isSafeConstPostgrestBinding(expr, codeLines, lineIdx, extraHelperNames, depth)
    ) {
      continue;
    }
    return false;
  }
  return found;
}

function checkRawQueryInterpolation(
  codeLines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
  importedPostgrestLocals?: ReadonlySet<string>,
): void {
  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i]!;
    if (line.trim().length === 0) continue;

    if (
      RAW_JS_QUERY_INTERP_RE.test(line) ||
      RAW_PY_QUERY_INTERP_RE.test(line) ||
      RAW_GO_QUERY_INTERP_RE.test(line)
    ) {
      if (isSafeNumericPragmaInterpolation(line)) continue;
      out.push({
        code: "VRD-A212",
        severity: "warning",
        risk: "high",
        subcode: "query_injection",
        category: "auth_flow",
        message:
          "Raw SQL/query string interpolation detected; interpolated input can enable SQL or query injection.",
        span: makeSpan(relativePath, i + 1),
        fixHint:
          "Use parameterized queries / bound placeholders ($1, ?, %s) instead of interpolating values into query strings.",
      });
      continue;
    }

    const pgMatch = RAW_POSTGREST_INTERP_RE.exec(line);
    if (pgMatch !== null) {
      const templateTail = pgMatch[1]!;
      if (allInterpolationsSafeForPostgrest(templateTail, codeLines, i, importedPostgrestLocals)) {
        continue;
      }
      const prevLines = codeLines
        .slice(Math.max(0, i - 5), i)
        .filter((l) => l.trim().length > 0)
        .join("\n");
      if (ALLOWLIST_PRECHECK_RE.test(prevLines)) continue;
      out.push({
        code: "VRD-A212",
        severity: "warning",
        risk: "high",
        subcode: "query_injection",
        category: "auth_flow",
        message:
          "Unencoded filter interpolation in .or()/.filter() template literal can enable query filter injection.",
        span: makeSpan(relativePath, i + 1),
        fixHint:
          "Validate interpolated values against a strict allowlist regex or wrap each dynamic value with encodeURIComponent() / parameterized filters.",
      });
    }
  }
}

function checkUnsafeAuthenticatedCors(
  lines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const codeText = lines.filter((l) => !COMMENT_LINE_RE.test(l)).join("\n");
  const hasCredentials = CORS_CREDENTIALS_TRUE_RE.test(codeText);
  const hasCallerAuth = CORS_CALLER_AUTH_RE.test(codeText);
  if (!hasCredentials && !hasCallerAuth) return;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (COMMENT_LINE_RE.test(line)) continue;
    if (!CORS_WILDCARD_ORIGIN_RE.test(line)) continue;

    const nearWindow = lines
      .slice(Math.max(0, i - 15), Math.min(lines.length, i + 16))
      .filter((l) => !COMMENT_LINE_RE.test(l))
      .join("\n");
    if (CORS_ORIGIN_ALLOWLIST_RE.test(nearWindow)) continue;

    out.push({
      code: "VRD-A212",
      severity: "warning",
      risk: "medium",
      subcode: "wildcard_cors",
      category: "auth_flow",
      message: hasCredentials
        ? "Wildcard Access-Control-Allow-Origin: '*' combined with Access-Control-Allow-Credentials: true creates an unsafe CORS configuration."
        : "Wildcard Access-Control-Allow-Origin: '*' used in an authenticated/cookie-handling endpoint without an origin allowlist.",
      span: makeSpan(relativePath, i + 1),
      fixHint:
        "Reflect only origins matched against an explicit server-side allowlist and include 'Vary: Origin' on credentialed or authenticated responses.",
    });
  }
}

const MUTATING_PAYMENT_CREATE_RE =
  /\bstripe\.(?:(?:paymentIntents|PaymentIntent|charges|Charge|refunds|Refund|transfers|Transfer|payouts|Payout|subscriptions|Subscription|checkout\.(?:sessions|Session))\.create|(?:invoices|Invoice)\.pay)\s*\(/g;
const MUTATING_PAYMENT_RATE_LIMIT_RE =
  /\bstripe\.(?:(?:paymentIntents|PaymentIntent|charges|Charge|refunds|Refund|transfers|Transfer|payouts|Payout|subscriptions|Subscription|checkout\.(?:sessions|Session))\.create|(?:invoices|Invoice)\.pay|(?:subscriptions\.(?:cancel|del)|Subscription\.delete))\s*\(/;
const STRIPE_CUSTOMER_LIST_RE = /\bstripe\.(?:customers|Customer)\.list\s*\(/g;
const PAYMENT_WEBHOOK_PATH_RE = /(?:^|[/_-])webhooks?(?:[/_.-]|$)/i;
const WEBHOOK_NON_RECEIVER_PATH_RE =
  /(?:^|[/_-])webhooks?[/_-](?:settings?|configs?|configuration|admin|list|manage|management|logs?|history|ui|dashboard|status|test)(?:[/_.-]|$)/i;
const WEBHOOK_SIGNATURE_VERIFY_RE =
  /stripe-signature|x-[a-z0-9-]*signature|webhook-signature|constructEvent(?:Async)?\s*\(/i;
const IDEMPOTENCY_KEY_RE = /\b(?:idempotencyKey|idempotency_key)\b/;
const IDEMPOTENCY_PROP_KEY_RE =
  /(?:^|[{,(\s])["']?(?:idempotencyKey|idempotency_key)["']?\s*[:=]|(?:^|[,{\s])(?:idempotencyKey|idempotency_key)\s*(?:[,}]|$)/;
const EMAIL_KEY_RE = /(?:^|[{,(\s])["']?email["']?\s*[:=]|[{,]\s*email\s*[,}]/;
const BARE_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function isWebhookReceiverPath(relativePath: string): boolean {
  return (
    PAYMENT_WEBHOOK_PATH_RE.test(relativePath) &&
    !WEBHOOK_NON_RECEIVER_PATH_RE.test(relativePath)
  );
}

function splitTopLevelCallArgs(blankedCall: string): string[] {
  if (!blankedCall.startsWith("(")) return [];
  const end = blankedCall.endsWith(")") ? blankedCall.length - 1 : blankedCall.length;
  const args: string[] = [];
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let argStart = 1;

  for (let i = 1; i < end; i += 1) {
    const ch = blankedCall[i]!;
    if (ch === "(") parenDepth += 1;
    else if (ch === ")" && parenDepth > 0) parenDepth -= 1;
    else if (ch === "{") braceDepth += 1;
    else if (ch === "}" && braceDepth > 0) braceDepth -= 1;
    else if (ch === "[") bracketDepth += 1;
    else if (ch === "]" && bracketDepth > 0) bracketDepth -= 1;
    else if (ch === "," && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      args.push(blankedCall.slice(argStart, i).trim());
      argStart = i + 1;
    }
  }
  const last = blankedCall.slice(argStart, end).trim();
  if (last.length > 0) {
    args.push(last);
  }
  return args;
}

function hasLocalIdempotencyOptionsBinding(
  codeBlanked: string,
  blankedCall: string,
  callStartIndex: number,
  allowHash: boolean,
): boolean {
  const args = splitTopLevelCallArgs(blankedCall);
  if (args.length < 2) return false;
  const optsArg = args[1]!;
  if (!BARE_IDENT_RE.test(optsArg)) return false;

  const lookbackStart = Math.max(0, callStartIndex - 4000);
  const before = codeBlanked.slice(lookbackStart, callStartIndex);
  const escIdent = escapeRegExp(optsArg);
  const defRe = allowHash
    ? new RegExp(`\\b${escIdent}\\s*=\\s*\\{([^}]*)\\}`, "g")
    : new RegExp(`\\b(?:const|let|var)\\s+${escIdent}\\s*=\\s*\\{([^}]*)\\}`, "g");

  let lastBody: string | undefined;
  let defMatch: RegExpExecArray | null;
  while ((defMatch = defRe.exec(before)) !== null) {
    lastBody = defMatch[1]!;
  }
  if (lastBody === undefined) return false;
  return IDEMPOTENCY_PROP_KEY_RE.test(lastBody);
}

function extractActionSwitchBranches(
  codeOnly: string,
  codeBlanked: string,
): { firstDispatchIdx: number; branches: Array<{ name: string; startIdx: number; endIdx: number }> } | undefined {
  const switchMatch = /\bswitch\s*\([^)]*\baction\b[^)]*\)\s*\{/.exec(codeBlanked);
  if (switchMatch !== null) {
    const openBrace = switchMatch.index + switchMatch[0].length - 1;
    const closeBrace = findBalancedEnd(codeBlanked, openBrace, "{", "}");
    if (closeBrace !== -1) {
      const caseRe = /\bcase\s+["'`]([^"'`]+)["'`]\s*:/g;
      const rawCases: Array<{ name: string; startIdx: number }> = [];
      let cm: RegExpExecArray | null;
      const switchBodySlice = codeOnly.slice(openBrace + 1, closeBrace);
      while ((cm = caseRe.exec(switchBodySlice)) !== null) {
        rawCases.push({ name: cm[1]!, startIdx: openBrace + 1 + cm.index });
      }
      if (rawCases.length >= 2) {
        const branches = rawCases.map((c, idx) => ({
          name: c.name,
          startIdx: c.startIdx,
          endIdx: idx + 1 < rawCases.length ? rawCases[idx + 1]!.startIdx : closeBrace,
        }));
        return { firstDispatchIdx: switchMatch.index, branches };
      }
    }
  }

  const ifActionRe = /\bif\s*\([^)]*\baction\s*===?\s*["'`]([^"'`]+)["'`][^)]*\)\s*\{/g;
  const ifBranches: Array<{ name: string; startIdx: number; endIdx: number }> = [];
  let im: RegExpExecArray | null;
  let firstIdx = -1;
  while ((im = ifActionRe.exec(codeOnly)) !== null) {
    if (firstIdx === -1) firstIdx = im.index;
    const openBrace = im.index + im[0].length - 1;
    const closeBrace = findBalancedEnd(codeOnly, openBrace, "{", "}");
    if (closeBrace === -1) continue;
    ifBranches.push({ name: im[1]!, startIdx: openBrace, endIdx: closeBrace + 1 });
  }
  if (ifBranches.length >= 2 && firstIdx !== -1) {
    return { firstDispatchIdx: firstIdx, branches: ifBranches };
  }
  return undefined;
}

function checkUnsafePaymentSdkCalls(
  source: string,
  codeOnly: string,
  codeBlanked: string,
  allowHash: boolean,
  allowTripleQuotes: boolean,
  routes: ReturnType<typeof discoverRoutesInSource>,
  relativePath: string,
  out: AuditDiagnostic[],
  importedRateLimitLocals?: ReadonlySet<string>,
): void {
  const windowOpts = {
    allowHash,
    allowTripleQuotes,
    allowRegex: !allowHash,
    maxChars: 8192,
    maxLines: 120,
  };

  let m: RegExpExecArray | null;
  MUTATING_PAYMENT_CREATE_RE.lastIndex = 0;
  while ((m = MUTATING_PAYMENT_CREATE_RE.exec(codeBlanked)) !== null) {
    const callLineNum = lineNumberAt(codeBlanked, m.index);
    const openParenIdx = m.index + m[0].length - 1;
    const callWindow = extractBalancedCallWindow(source, openParenIdx, windowOpts);
    const hasInlineKey = IDEMPOTENCY_KEY_RE.test(callWindow.blanked);
    const hasBoundKey =
      !hasInlineKey &&
      hasLocalIdempotencyOptionsBinding(codeBlanked, callWindow.blanked, m.index, allowHash);
    if (!hasInlineKey && !hasBoundKey) {
      out.push({
        code: "VRD-A213",
        severity: "warning",
        risk: "high",
        subcode: "payment_safety",
        category: "auth_flow",
        message: `Mutating Stripe call '${m[0].trim().slice(0, -1).trim()}' appears to be missing an idempotency key; retries can cause duplicate charges, refunds, or subscriptions.`,
        span: makeSpan(relativePath, callLineNum),
        fixHint:
          "Pass a deterministic per-operation idempotencyKey (JS/TS options object) or idempotency_key (Python keyword argument).",
      });
    }
  }

  STRIPE_CUSTOMER_LIST_RE.lastIndex = 0;
  while ((m = STRIPE_CUSTOMER_LIST_RE.exec(codeBlanked)) !== null) {
    const callLineNum = lineNumberAt(codeBlanked, m.index);
    const openParenIdx = m.index + m[0].length - 1;
    const callWindow = extractBalancedCallWindow(source, openParenIdx, windowOpts);
    if (EMAIL_KEY_RE.test(callWindow.blanked)) {
      out.push({
        code: "VRD-A213",
        severity: "warning",
        risk: "high",
        subcode: "payment_safety",
        category: "auth_flow",
        message:
          "Stripe customer lookup by email risks cross-tenant billing hijack or phantom downgrade when multiple accounts share or change an email address.",
        span: makeSpan(relativePath, callLineNum),
        fixHint:
          "Query Stripe using the tenant's verified, persisted stripe_customer_id via stripe.customers.retrieve(customerId) instead of listing by email.",
      });
    }
  }

  if (
    routes.length > 0 &&
    !isWebhookReceiverPath(relativePath) &&
    !WEBHOOK_SIGNATURE_VERIFY_RE.test(codeOnly) &&
    MUTATING_PAYMENT_RATE_LIMIT_RE.test(codeBlanked)
  ) {
    const fileHasRateLimit = hasRateLimitGuard(codeOnly, codeBlanked, importedRateLimitLocals);
    if (!fileHasRateLimit) {
      out.push({
        code: "VRD-A213",
        severity: "warning",
        risk: "medium",
        subcode: "payment_rate_limit",
        category: "auth_flow",
        message:
          "Route handler executes a mutating payment SDK call without an apparent rate-limiting guard in this file.",
        span: makeSpan(relativePath, routes[0]!.sourceLine ?? 1),
        fixHint:
          "Enforce per-user and per-IP rate limiting (e.g. checkRateLimit or Verdict @rate_limit) on payment creation, refund, and cancellation endpoints.",
      });
    } else if (!allowHash) {
      const dispatch = extractActionSwitchBranches(codeOnly, codeBlanked);
      if (dispatch !== undefined) {
        const preludeCodeOnly = codeOnly.slice(0, dispatch.firstDispatchIdx);
        const preludeCodeBlanked = codeBlanked.slice(0, dispatch.firstDispatchIdx);
        if (!hasRateLimitGuard(preludeCodeOnly, preludeCodeBlanked, importedRateLimitLocals)) {
          for (const branch of dispatch.branches) {
            const branchOnly = codeOnly.slice(branch.startIdx, branch.endIdx);
            const branchBlanked = codeBlanked.slice(branch.startIdx, branch.endIdx);
            const payMatch = MUTATING_PAYMENT_RATE_LIMIT_RE.exec(branchBlanked);
            if (payMatch === null) continue;
            if (!hasRateLimitGuard(branchOnly, branchBlanked, importedRateLimitLocals)) {
              const callLineNum = lineNumberAt(codeBlanked, branch.startIdx + payMatch.index);
              out.push({
                code: "VRD-A213",
                severity: "warning",
                risk: "medium",
                subcode: "payment_rate_limit",
                category: "auth_flow",
                message: `Mutating payment call inside action branch '${branch.name}' has no rate-limiting guard in this branch or before action dispatch.`,
                span: makeSpan(relativePath, callLineNum),
                fixHint:
                  "Enforce rate limiting before the action switch/dispatch or inside every mutating payment action branch.",
              });
            }
          }
        }
      }
    }
  }
}

const SERVERLESS_PATH_RE = /(?:^|\/)(?:supabase\/functions\/|workers?\/)/i;
const SERVERLESS_RUNTIME_RE = /\b(?:Deno\.serve|EdgeRuntime)\b/;
const IN_MEMORY_LIMIT_MAP_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*(?:rate|limit|throttle|quota|attempt|bucket)[A-Za-z0-9_$]*)\s*=\s*new\s+(?:Map|Set)\b/gi;
const DURABLE_RATE_LIMIT_RE =
  /(?:\.rpc\s*\(\s*["'`][^"'`]*rate|\.from\s*\(\s*["'`][^"'`]*rate|\bupstash\b|\bredis\b|\bkv\.|\bcreateRateLimiter\b)/i;

function checkServerlessInMemoryRateLimit(
  codeOnly: string,
  codeBlanked: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  if (!SERVERLESS_PATH_RE.test(relativePath) && !SERVERLESS_RUNTIME_RE.test(codeBlanked)) {
    return;
  }
  if (DURABLE_RATE_LIMIT_RE.test(codeOnly)) return;
  IN_MEMORY_LIMIT_MAP_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IN_MEMORY_LIMIT_MAP_RE.exec(codeBlanked)) !== null) {
    out.push({
      code: "VRD-A204",
      severity: "warning",
      risk: "medium",
      subcode: "in_memory_serverless_rate_limit",
      category: "auth_flow",
      message: `In-memory '${m[1]}' Map/Set rate limiter is ineffective across serverless isolates and cold starts.`,
      span: makeSpan(relativePath, lineNumberAt(codeBlanked, m.index)),
      fixHint:
        "Use a durable shared rate-limit store (e.g. Postgres/Supabase RPC, Redis/Upstash, Cloudflare KV/Durable Object, or Verdict createRateLimiter).",
    });
  }
}

const ORIGIN_REFERER_HEADER_RE =
  /(?:headers\.get\s*\(\s*["'`](?:origin|referer)["'`]\s*\)|\.headers\.(?:origin|referer)\b)/i;
const ORIGIN_AUTH_ASSIGN_RE =
  /\b(?:isAuthorized|authorized|authOk|isAllowedRequest|hasValidAuth)\b\s*=\s*[^;\n]*(?:origin|referer)\b/i;
const ORIGIN_BYPASS_IF_RE =
  /\bif\s*\([^)]*(?:isAllowedOrigin|validOrigin|allowedOrigin|isAllowedReferer|validReferer)\b[^)]*\)\s*(?:\{[^}]{0,120})?(?:return\s+(?:true|next)\b|authorized\s*=\s*true\b)/i;
const ORIGIN_OR_AUTH_GUARD_RE =
  /\bif\s*\(\s*!(?:user|actor|session|token|auth\w*)\s*&&\s*!(?:isAllowedOrigin|validOrigin|allowedOrigin|isAllowedReferer|validReferer)\b/i;

function checkOriginRefererAuthBypass(
  codeOnly: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  if (!ORIGIN_REFERER_HEADER_RE.test(codeOnly)) return;
  const match =
    ORIGIN_AUTH_ASSIGN_RE.exec(codeOnly) ??
    ORIGIN_BYPASS_IF_RE.exec(codeOnly) ??
    ORIGIN_OR_AUTH_GUARD_RE.exec(codeOnly);
  if (match === null) return;
  out.push({
    code: "VRD-A206",
    severity: "warning",
    risk: "high",
    subcode: "origin_referer_auth",
    category: "auth_flow",
    message:
      "Spoofable Origin/Referer header is used as an authorization check or auth bypass.",
    span: makeSpan(relativePath, lineNumberAt(codeOnly, match.index)),
    fixHint:
      "Require cryptographic caller authentication (verified JWT, signed token, or server secret) instead of trusting Origin or Referer headers. Reserve Origin checks strictly for CORS headers.",
  });
}

const QUERY_SECRET_SEARCHPARAMS_RE =
  /searchParams\.get\s*\(\s*["'`](secret|webhook_secret|api_key|apikey|cron_secret|internal_secret|auth_token|access_token)["'`]\s*\)/gi;
const QUERY_SECRET_REQQUERY_RE =
  /\breq\.query\.(secret|webhook_secret|api_key|apikey|cron_secret|internal_secret)\b/gi;
const NON_UI_ROUTE_FILE_RE =
  /(?:webhook|supabase\/functions\/|\/api\/|routes?\/|server\/|handlers?\/)/i;

function checkQueryStringSecret(
  codeOnly: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  if (/\.[jt]sx$/i.test(relativePath)) return;
  if (!NON_UI_ROUTE_FILE_RE.test(relativePath.replaceAll("\\", "/")) && !WEBHOOK_RECEIVER_RE.test(codeOnly)) {
    return;
  }
  const reported = new Set<number>();
  const scanRe = (re: RegExp): void => {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(codeOnly)) !== null) {
      const lineNum = lineNumberAt(codeOnly, m.index);
      if (reported.has(lineNum)) continue;
      reported.add(lineNum);
      out.push({
        code: "VRD-A206",
        severity: "warning",
        risk: "high",
        subcode: "query_string_secret",
        category: "auth_flow",
        message: `Secret/credential parameter '${m[1]}' is read from the URL query string, exposing it in logs, proxies, and Referer headers.`,
        span: makeSpan(relativePath, lineNum),
        fixHint:
          "Pass secrets and API keys in HTTP headers (e.g. Authorization or a custom X-*-Signature/Secret header) and compare with crypto.timingSafeEqual.",
      });
    }
  };
  scanRe(QUERY_SECRET_SEARCHPARAMS_RE);
  scanRe(QUERY_SECRET_REQQUERY_RE);
}

const LOGGING_TABLE_RE =
  /^(?:audit_logs?|logs?|rate_limits?|metrics?|analytics|page_views?|sessions?|telemetry)$/i;
const SUPABASE_MUTATION_AFTER_FROM_RE =
  /\.from\s*\(\s*["'`]([A-Za-z0-9_]+)["'`]\s*\)(?:(?!\.from\s*\()[\s\S]){0,160}\.(insert|update|delete|upsert)\s*\(/g;
const PRISMA_MUTATION_CALL_RE =
  /\bprisma\.([A-Za-z0-9_]+)\.(create|update|delete|upsert)(?:Many)?\s*\(/g;

function checkStateChangingGet(
  codeOnly: string,
  routes: ReturnType<typeof discoverRoutesInSource>,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const getRoutes = routes.filter((r) => r.method === "GET");
  if (getRoutes.length === 0) return;
  if (
    getRoutes.some(
      (r) =>
        OAUTH_CALLBACK_ROUTE_RE.test(r.route) ||
        /(?:^|\/|[-_])callback(?:\/|$|\?)/i.test(r.route),
    )
  ) {
    return;
  }
  const hasNonGetRoute = routes.some((r) => r.method !== "GET");
  const isExplicitGetEdgeFn =
    relativePath.replaceAll("\\", "/").includes("supabase/functions/") &&
    /\bmethod\s*===?\s*["']GET["']/i.test(codeOnly) &&
    !/\bmethod\s*===?\s*["'](?:POST|PUT|PATCH|DELETE)["']/i.test(codeOnly);
  if (hasNonGetRoute && !isExplicitGetEdgeFn) return;
  if (
    relativePath.replaceAll("\\", "/").includes("supabase/functions/") &&
    getRoutes[0]!.methodAgnostic === true
  ) {
    return;
  }

  const checkMutation = (re: RegExp): { table: string; op: string; line: number } | undefined => {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(codeOnly)) !== null) {
      const table = m[1]!;
      if (LOGGING_TABLE_RE.test(table)) continue;
      return { table, op: m[2]!, line: lineNumberAt(codeOnly, m.index) };
    }
    return undefined;
  };

  const hit =
    checkMutation(SUPABASE_MUTATION_AFTER_FROM_RE) ??
    checkMutation(PRISMA_MUTATION_CALL_RE);
  if (hit === undefined) return;

  out.push({
    code: "VRD-A212",
    severity: "warning",
    risk: "medium",
    subcode: "state_changing_get",
    category: "auth_flow",
    message: `GET handler ${getRoutes[0]!.route} mutates '${hit.table}' via .${hit.op}(), risking accidental triggers from link prefetchers, crawlers, or mail scanners.`,
    span: makeSpan(relativePath, hit.line),
    fixHint:
      "Perform state-changing actions only on POST/PUT/PATCH/DELETE (e.g. render a confirmation button on GET that submits a POST with CSRF protection).",
  });
}

const NAN_INLINE_GUARD_RE =
  /\bif\s*\([^)]*\b(?:Number|parseFloat|parseInt)\s*\([^)]+\)\s*(?:<=?|<)\s*0\b/g;
const NAN_NUM_BINDING_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:Number|parseFloat|parseInt)\s*\(/g;
const NAN_FINITE_GUARD_RE =
  /\b(?:Number\.isFinite|isFinite|Number\.isNaN|isNaN|Number\.isInteger)\s*\(/;

function checkNanNumericGuardBypass(
  codeOnly: string,
  codeLines: string[],
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const lower = relativePath.toLowerCase();
  if (/\.[jt]sx$/.test(lower) || lower.endsWith(".py") || lower.endsWith(".rb")) {
    return;
  }
  const reported = new Set<number>();

  NAN_INLINE_GUARD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = NAN_INLINE_GUARD_RE.exec(codeOnly)) !== null) {
    const lineNum = lineNumberAt(codeOnly, m.index);
    const windowText = codeLines
      .slice(Math.max(0, lineNum - 5), Math.min(codeLines.length, lineNum + 1))
      .join("\n");
    if (NAN_FINITE_GUARD_RE.test(windowText)) continue;
    if (reported.has(lineNum)) continue;
    reported.add(lineNum);
    out.push({
      code: "VRD-A210",
      severity: "warning",
      risk: "medium",
      subcode: "nan_guard_bypass",
      category: "auth_flow",
      message:
        "Numeric guard compares parsed value against 0 without Number.isFinite()/isNaN(); NaN evaluates '<= 0' as false and bypasses the check.",
      span: makeSpan(relativePath, lineNum),
      fixHint:
        "Check '!Number.isFinite(val) || val <= 0' (or use Zod z.number().finite().positive()) before accepting numeric input.",
    });
  }

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i]!;
    NAN_NUM_BINDING_RE.lastIndex = 0;
    let bm: RegExpExecArray | null;
    while ((bm = NAN_NUM_BINDING_RE.exec(line)) !== null) {
      const varName = bm[1]!;
      const cmpRe = new RegExp(`\\bif\\s*\\([^)]*\\b${escapeRegExp(varName)}\\s*(?:<=?|<)\\s*0\\b`);
      const guardRe = new RegExp(
        `\\b(?:Number\\.isFinite|isFinite|Number\\.isNaN|isNaN|Number\\.isInteger)\\s*\\(\\s*${escapeRegExp(varName)}\\b`,
      );
      let nonEmpty = 0;
      for (let j = i + 1; j < codeLines.length && nonEmpty < 6; j += 1) {
        const nextLine = codeLines[j]!;
        if (nextLine.trim().length === 0) continue;
        if (TOP_LEVEL_FN_DECL_RE.test(nextLine)) break;
        nonEmpty += 1;
        if (!cmpRe.test(nextLine)) continue;
        const winStart = Math.max(i, j - 3);
        const winEnd = Math.min(codeLines.length, j + 2);
        const windowText = codeLines.slice(winStart, winEnd).join("\n");
        if (guardRe.test(windowText)) break;
        const lineNum = j + 1;
        if (!reported.has(lineNum)) {
          reported.add(lineNum);
          out.push({
            code: "VRD-A210",
            severity: "warning",
            risk: "medium",
            subcode: "nan_guard_bypass",
            category: "auth_flow",
            message: `Numeric guard compares parsed value '${varName}' against 0 without Number.isFinite()/isNaN(); NaN evaluates '<= 0' as false and bypasses the check.`,
            span: makeSpan(relativePath, lineNum),
            fixHint: `Check '!Number.isFinite(${varName}) || ${varName} <= 0' (or use Zod z.number().finite().positive()) before accepting numeric input.`,
          });
        }
        break;
      }
    }
  }
}

const LOG_CALL_RE = /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug))\s*\(/g;
const LOG_SECRET_IDENT_RE =
  /\b(password|passwd|passwordHash|secret|apiKey|api_key|accessToken|access_token|refreshToken|refresh_token|privateKey|private_key|authHeader|authorization)\b/;
const LOG_PII_IDENT_RE =
  /\b(userEmail|customerEmail|ownerEmail|memberEmail|clientEmail|emailAddress|phoneNumber|ssn|taxId|pesel|creditCard|cardNumber)\b|\.(email|phone|phoneNumber|ssn|taxId|pesel)\b/;
const SAFE_LOG_WRAPPER_RE = /\b(?:redact|anonymize|mask|hash|sha256|Boolean)\s*\(/g;

function extractLogInspectableText(rawArgs: string): string {
  const parts: string[] = [];
  let i = 0;
  while (i < rawArgs.length) {
    const ch = rawArgs[i]!;
    if (ch === "'" || ch === '"') {
      const q = ch;
      i += 1;
      while (i < rawArgs.length) {
        if (rawArgs[i] === "\\" && i + 1 < rawArgs.length) {
          i += 2;
          continue;
        }
        if (rawArgs[i] === q) {
          i += 1;
          break;
        }
        i += 1;
      }
      parts.push(" ");
      continue;
    }
    if (ch === "`") {
      i += 1;
      while (i < rawArgs.length) {
        if (rawArgs[i] === "\\" && i + 1 < rawArgs.length) {
          i += 2;
          continue;
        }
        if (rawArgs[i] === "`") {
          i += 1;
          break;
        }
        if (rawArgs[i] === "$" && rawArgs[i + 1] === "{") {
          let depth = 1;
          i += 2;
          const exprStart = i;
          while (i < rawArgs.length && depth > 0) {
            if (rawArgs[i] === "{") depth += 1;
            else if (rawArgs[i] === "}") depth -= 1;
            i += 1;
          }
          parts.push(` ${rawArgs.slice(exprStart, Math.max(exprStart, i - 1))} `);
          continue;
        }
        i += 1;
      }
      continue;
    }
    parts.push(ch);
    i += 1;
  }
  return parts.join("");
}

function stripSafeLogWrappers(expr: string): string {
  let out = expr;
  let match: RegExpExecArray | null;
  SAFE_LOG_WRAPPER_RE.lastIndex = 0;
  while ((match = SAFE_LOG_WRAPPER_RE.exec(out)) !== null) {
    const openIdx = match.index + match[0].length - 1;
    const closeIdx = findBalancedEnd(out, openIdx, "(", ")");
    if (closeIdx === -1) break;
    out = `${out.slice(0, match.index)} ${out.slice(closeIdx + 1)}`;
    SAFE_LOG_WRAPPER_RE.lastIndex = match.index + 1;
  }
  out = out.replace(/\btypeof\s+[A-Za-z_$][A-Za-z0-9_$.]*/g, " ");
  out = out.replace(/[A-Za-z_$][A-Za-z0-9_$.]*\.length\b/g, " ");
  out = out.replace(/!\s*[A-Za-z_$][A-Za-z0-9_$.]*/g, " ");
  out = out.replace(/\b[A-Za-z_$][A-Za-z0-9_$.]*\s*\?/g, " ");
  return out;
}

function checkServerLogPiiOrSecret(
  source: string,
  codeBlanked: string,
  relativePath: string,
  out: AuditDiagnostic[],
): void {
  const lower = relativePath.toLowerCase();
  if (
    /\.[jt]sx$/.test(lower) ||
    lower.endsWith(".py") ||
    lower.endsWith(".rb") ||
    TEST_OR_MOCK_PATH_RE.test(relativePath.replaceAll("\\", "/"))
  ) {
    return;
  }

  LOG_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LOG_CALL_RE.exec(codeBlanked)) !== null) {
    const openParenIdx = m.index + m[0].length - 1;
    const win = extractBalancedCallWindow(source, openParenIdx, {
      allowHash: false,
      allowTripleQuotes: false,
      allowRegex: true,
      maxChars: 2048,
      maxLines: 40,
    });
    const inspectable = stripSafeLogWrappers(extractLogInspectableText(win.raw));
    const lineNum = lineNumberAt(codeBlanked, m.index);

    const secretMatch = LOG_SECRET_IDENT_RE.exec(inspectable);
    if (secretMatch !== null) {
      out.push({
        code: "VRD-A214",
        severity: "warning",
        risk: "high",
        subcode: "secret_in_logs",
        category: "auth_flow",
        message: `Credential/secret identifier '${secretMatch[1]}' appears to be written to server logs.`,
        span: makeSpan(relativePath, lineNum),
        fixHint:
          "Never log passwords, API keys, tokens, or Authorization headers. Remove the value or log only a boolean presence flag.",
      });
      continue;
    }

    const piiMatch = LOG_PII_IDENT_RE.exec(inspectable);
    if (piiMatch !== null) {
      const matchedName = piiMatch[1] ?? piiMatch[2]!;
      out.push({
        code: "VRD-A214",
        severity: "warning",
        risk: "medium",
        subcode: "pii_in_logs",
        category: "auth_flow",
        message: `PII identifier '${matchedName}' appears to be written to server logs without redaction.`,
        span: makeSpan(relativePath, lineNum),
        fixHint:
          "Remove raw PII from logs or wrap the value in redact(), anonymize(), or mask() before logging.",
      });
    }
  }
}

export function scanSourceForAuthFlowFindings(
  source: string,
  relativePath: string,
  helperIndex?: ProjectHelperIndex,
  precomputedRoutes?: ReturnType<typeof discoverRoutesInSource>,
): AuditDiagnostic[] {
  const findings: AuditDiagnostic[] = [];
  const lines = source.split(/\r?\n/);
  const lowerPath = relativePath.toLowerCase();
  const allowHash = lowerPath.endsWith(".py") || lowerPath.endsWith(".rb");
  const allowTripleQuotes = lowerPath.endsWith(".py");
  const codeOnly = scanCode(source, {
    allowHash,
    allowTripleQuotes,
    allowRegex: !allowHash,
    blankStrings: false,
  });
  const codeLines = codeOnly.split(/\r?\n/);
  let cachedCodeBlanked: string | undefined;
  const getCodeBlanked = (): string => {
    if (cachedCodeBlanked === undefined) {
      cachedCodeBlanked = scanCode(source, {
        allowHash,
        allowTripleQuotes,
        allowRegex: !allowHash,
        blankStrings: true,
        preserveQuotedKeys: true,
      });
    }
    return cachedCodeBlanked;
  };
  const { rateLimitLocals, postgrestLocals } = allowHash
    ? { rateLimitLocals: new Set<string>(), postgrestLocals: new Set<string>() }
    : collectImportedHelperLocals(codeOnly, helperIndex);
  const routes = precomputedRoutes ?? discoverRoutesInSource(source, relativePath);

  checkWeakPasswordHashing(lines, relativePath, findings);
  checkInsecureAuthCookies(source, lines, relativePath, findings);
  checkAccountEnumeration(source, routes, relativePath, findings);
  checkAuthEndpointRateLimit(codeOnly, getCodeBlanked, routes, relativePath, findings, rateLimitLocals);
  checkServerlessInMemoryRateLimit(codeOnly, getCodeBlanked(), relativePath, findings);
  checkOAuthCallback(source, codeOnly, routes, relativePath, findings);
  checkWebhookReplayNaN(codeOnly, relativePath, findings);
  checkWebhookMissingReplayGuard(codeOnly, relativePath, findings);
  checkOriginRefererAuthBypass(codeOnly, relativePath, findings);
  checkQueryStringSecret(codeOnly, relativePath, findings);
  checkUnsafeEnvSecretComparison(lines, relativePath, findings);
  checkFailOpenCrypto(lines, relativePath, findings);
  checkSsrfFailOpen(source, lines, relativePath, findings);
  checkWebhookIdempotencySwallow(codeOnly, relativePath, findings);
  checkNanNumericGuardBypass(codeOnly, codeLines, relativePath, findings);
  checkUnverifiedJwtDecode(source, lines, relativePath, findings);
  checkRawQueryInterpolation(codeLines, relativePath, findings, postgrestLocals);
  checkUnsafeAuthenticatedCors(lines, relativePath, findings);
  checkStateChangingGet(codeOnly, routes, relativePath, findings);
  checkServerLogPiiOrSecret(source, getCodeBlanked(), relativePath, findings);
  if (/\bstripe\b/i.test(codeOnly)) {
    checkUnsafePaymentSdkCalls(
      source,
      codeOnly,
      getCodeBlanked(),
      allowHash,
      allowTripleQuotes,
      routes,
      relativePath,
      findings,
      rateLimitLocals,
    );
  }

  const { lineIgnores, fileIgnores } = parseAuthFlowIgnores(lines);
  if (lineIgnores.size === 0 && fileIgnores.size === 0) {
    return findings;
  }
  return findings.filter((d) => !isAuthFlowDiagnosticSuppressed(d, lineIgnores, fileIgnores));
}
