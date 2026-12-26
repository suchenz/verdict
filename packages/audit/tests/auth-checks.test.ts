import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  findOpenRlsPolicyFindings,
  importSqlDdl,
  initAuditProject,
  runAuditCheck,
  scanAuthFlowInDir,
  scanSourceForAuthFlowFindings,
  scanSupabaseConfigAuthFindings,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, "../../cli/dist/cli.js");

const tmpDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "verdict-auth-audit-"));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("auth-flow audit checks", () => {
  it("flags weak password hashing (VRD-A201) and ignores KDFs and non-password hashes", () => {
    const bad = scanSourceForAuthFlowFindings(
      `import { createHash } from "node:crypto";
export function hashPassword(password: string) {
  return createHash("sha256").update(password).digest("hex");
}`,
      "src/auth.ts",
    );
    expect(bad.map((f) => f.code)).toEqual(["VRD-A201"]);
    expect(bad[0]?.category).toBe("auth_flow");
    expect(bad[0]?.severity).toBe("warning");
    expect(bad[0]?.span.startLine).toBe(3);

    const goodKdf = scanSourceForAuthFlowFindings(
      `import argon2 from "argon2";
export async function hashPassword(password: string) {
  return argon2.hash(password);
}`,
      "src/auth.ts",
    );
    expect(goodKdf).toEqual([]);

    const apiKeyHash = scanSourceForAuthFlowFindings(
      `import { createHash } from "node:crypto";
export function hashApiKey(apiKey: string) {
  return createHash("sha256").update(apiKey).digest("hex");
}`,
      "src/keys.ts",
    );
    expect(apiKeyHash).toEqual([]);
  });

  it("flags insecure session cookies (VRD-A202) and passes hardened cookies", () => {
    const bad = scanSourceForAuthFlowFindings(
      `res.cookie("session_id", token, { httpOnly: true });`,
      "src/session.ts",
    );
    expect(bad).toHaveLength(1);
    expect(bad[0]?.code).toBe("VRD-A202");
    expect(bad[0]?.message).toContain("Secure");
    expect(bad[0]?.message).toContain("SameSite");

    const badHeader = scanSourceForAuthFlowFindings(
      `res.setHeader("Set-Cookie", "auth_token=abc; Path=/");`,
      "src/session.ts",
    );
    expect(badHeader).toHaveLength(1);
    expect(badHeader[0]?.code).toBe("VRD-A202");
    expect(badHeader[0]?.message).toContain("HttpOnly");

    const good = scanSourceForAuthFlowFindings(
      `res.cookie("session_id", token, { httpOnly: true, secure: true, sameSite: "lax" });`,
      "src/session.ts",
    );
    expect(good).toEqual([]);
  });

  it("flags potential account enumeration (VRD-A203) when distinct messages appear on login", () => {
    const bad = scanSourceForAuthFlowFindings(
      `app.post("/auth/login", async (req, res) => {
  if (!user) return res.status(401).json({ error: "User not found" });
  if (!ok) return res.status(401).json({ error: "Wrong password" });
});`,
      "src/login.ts",
    );
    expect(bad.some((f) => f.code === "VRD-A203")).toBe(true);

    const good = scanSourceForAuthFlowFindings(
      `import rateLimit from "express-rate-limit";
app.post("/auth/login", rateLimit(), async (req, res) => {
  if (!user || !ok) return res.status(401).json({ error: "Invalid credentials" });
});`,
      "src/login.ts",
    );
    expect(good).toEqual([]);
  });

  it("flags auth endpoints missing rate limiting (VRD-A204)", () => {
    const bad = scanSourceForAuthFlowFindings(
      `router.post("/reset-password", async (req, res) => res.json({ ok: true }));`,
      "src/reset.ts",
    );
    expect(bad.map((f) => f.code)).toEqual(["VRD-A204"]);

    const good = scanSourceForAuthFlowFindings(
      `router.post("/reset-password", limiter, async (req, res) => res.json({ ok: true }));`,
      "src/reset.ts",
    );
    expect(good).toEqual([]);
  });

  it("flags OAuth callbacks missing state or PKCE (VRD-A205)", () => {
    const bad = scanSourceForAuthFlowFindings(
      `router.get("/oauth/callback", async (req, res) => {
  const code = req.query.code;
  return exchangeCode(code);
});`,
      "src/oauth.ts",
    );
    expect(bad).toHaveLength(1);
    expect(bad[0]?.code).toBe("VRD-A205");
    expect(bad[0]?.message).toContain("state");
    expect(bad[0]?.message).toContain("PKCE");

    const good = scanSourceForAuthFlowFindings(
      `router.get("/oauth/callback", async (req, res) => {
  const { code, state } = req.query;
  const codeVerifier = req.session.codeVerifier;
  if (state !== req.session.oauthState) return res.status(400).end();
  return exchangeCode({ code, code_verifier: codeVerifier });
});`,
      "src/oauth.ts",
    );
    expect(good).toEqual([]);

    const splitOAuthNoPkce = scanSourceForAuthFlowFindings(
      `export function buildOAuthConsentUrl(state: string) {
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("state", state);
  return url.toString();
}`,
      "supabase/functions/_shared/oauth-provider.ts",
    );
    expect(splitOAuthNoPkce.some((f) => f.code === "VRD-A205")).toBe(true);

    const supabaseCallback = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const target = new URL("https://app.example.com/settings");
  target.searchParams.set("oauth_code", code ?? "");
  return Response.redirect(target.toString(), 302);
});`,
      "supabase/functions/oauth-auth-callback/index.ts",
    );
    expect(supabaseCallback.some((f) => f.code === "VRD-A204")).toBe(true);
    expect(
      supabaseCallback.filter((f) => f.code === "VRD-A205").length,
    ).toBeGreaterThanOrEqual(2);

    const camelRateLimited = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const rl = await checkRateLimit(req);
  if (!rl.allowed) return new Response("too many", { status: 429 });
  return new Response("ok");
});`,
      "supabase/functions/mcp-oauth-token/index.ts",
    );
    expect(camelRateLimited.some((f) => f.code === "VRD-A204")).toBe(false);

    const wellKnown = scanSourceForAuthFlowFindings(
      `Deno.serve(async () => Response.json({
  authorization_endpoint: "https://example.com/oauth/authorize",
  code_challenge_methods_supported: ["S256"],
}));`,
      "supabase/functions/mcp-oauth-well-known/index.ts",
    );
    expect(wellKnown.some((f) => f.code === "VRD-A205")).toBe(false);

    const reactRoute = scanSourceForAuthFlowFindings(
      `export const Routes = () => <Route path="/oauth/authorize" element={<AuthPage />} />;`,
      "src/App.tsx",
    );
    expect(reactRoute).toEqual([]);

    const bareUrlConst = scanSourceForAuthFlowFindings(
      `export const IDP_AUTHORIZE = "https://idp.example.com/oauth/authorize";`,
      "supabase/functions/_shared/idpClient.ts",
    );
    expect(bareUrlConst).toEqual([]);

    const metaConnectNoPkce = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const url = new URL("https://www.facebook.com/v19.0/dialog/oauth");
  url.searchParams.set("client_id", "123");
  url.searchParams.set("response_type", "code");
  return Response.redirect(url.toString(), 302);
});`,
      "supabase/functions/social-oauth-connect/index.ts",
    );
    expect(metaConnectNoPkce.some((f) => f.code === "VRD-A205")).toBe(true);

    const multiHandlerCallback = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => new Response("ok"));
async function handlePkceProvider(code: string, codeVerifier: string) {
  return exchangeCode({ grant_type: "authorization_code", code, code_verifier: codeVerifier });
}
async function handleLegacyProvider(code: string) {
  return exchangeCode({ grant_type: "authorization_code", code });
}`,
      "supabase/functions/oauth-callback/index.ts",
    );
    expect(
      multiHandlerCallback.some(
        (f) => f.code === "VRD-A205" && f.message.includes("handleLegacyProvider"),
      ),
    ).toBe(true);

    const replayBypass = scanSourceForAuthFlowFindings(
      `export function verifyTimestamp(tsHeader: string) {
  if (Math.abs(Date.now() - Number(tsHeader)) > 5 * 60 * 1000) return false;
  return true;
}`,
      "supabase/functions/partner-webhook/index.ts",
    );
    expect(replayBypass.some((f) => f.code === "VRD-A206")).toBe(true);

    const replaySafe = scanSourceForAuthFlowFindings(
      `export function verifyTimestamp(tsHeader: string) {
  const ts = Number(tsHeader);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - Number(tsHeader)) > 5 * 60 * 1000) return false;
  return true;
}`,
      "supabase/functions/partner-webhook/index.ts",
    );
    expect(replaySafe.some((f) => f.code === "VRD-A206")).toBe(false);

    const configFindings = scanSupabaseConfigAuthFindings(
      `[functions.sync-unprotected]
verify_jwt = false
[functions.secured-fn]
verify_jwt = false`,
      (fnName) => {
        if (fnName === "sync-unprotected") {
          return {
            relPath: "supabase/functions/sync-unprotected/index.ts",
            source: `const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"); createClient(url, key);`,
          };
        }
        return {
          relPath: "supabase/functions/secured-fn/index.ts",
          source: `const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"); const u = await authenticateUser(req);`,
        };
      },
    );
    expect(configFindings).toHaveLength(1);
    expect(configFindings[0]?.code).toBe("VRD-A206");
    expect(configFindings[0]?.span.file).toContain("sync-unprotected");

    const cronFindings = scanSupabaseConfigAuthFindings(
      `[functions.metrics-rollup]
verify_jwt = false
[functions.ignored-fn]
verify_jwt = false`,
      (fnName) => {
        if (fnName === "metrics-rollup") {
          return {
            relPath: "supabase/functions/metrics-rollup/index.ts",
            source: `import { authenticateCron } from "../_shared/authUtils.ts"; const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"); createClient(url, key);`,
          };
        }
        return {
          relPath: "supabase/functions/ignored-fn/index.ts",
          source: `// verdict-ignore-file VRD-A206: protected by upstream gateway
const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"); createClient(url, key);`,
        };
      },
    );
    expect(cronFindings).toEqual([]);

    const ignoredRoute = scanSourceForAuthFlowFindings(
      `// verdict-ignore VRD-A204: protected by Cloudflare WAF rule
router.post("/login", async (req, res) => res.json({ ok: true }));`,
      "src/login.ts",
    );
    expect(ignoredRoute.some((f) => f.code === "VRD-A204")).toBe(false);

    const ignoreWithoutReason = scanSourceForAuthFlowFindings(
      `// verdict-ignore VRD-A204
router.post("/login", async (req, res) => res.json({ ok: true }));`,
      "src/login.ts",
    );
    expect(ignoreWithoutReason.some((f) => f.code === "VRD-A204")).toBe(true);

    const templateRedirect = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const redirectUrl = \`\${base}\${separator}oauth_code=\${code}&oauth_state=\${state}\`;
  return Response.redirect(redirectUrl, 302);
});`,
      "supabase/functions/oauth-auth-callback/index.ts",
    );
    expect(
      templateRedirect.some(
        (f) => f.code === "VRD-A205" && f.message.includes("Referrer-Policy"),
      ),
    ).toBe(true);
  });

  it("integrates into runAuditCheck as warnings and supports authChecks: false opt-out", async () => {
    const dir = createTempDir();
    mkdirSync(path.join(dir, "db"), { recursive: true });
    mkdirSync(path.join(dir, "src"), { recursive: true });
    writeFileSync(
      path.join(dir, "db", "schema.sql"),
      `CREATE TABLE users (id uuid PRIMARY KEY, email text NOT NULL, password_hash text NOT NULL);\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "src", "auth.ts"),
      `import { createHash } from "node:crypto";
export function register(router: any) {
  router.post("/login", async (req: any, res: any) => {
    const h = createHash("md5").update(req.body.password).digest("hex");
    res.cookie("session", h);
    return res.json({ ok: true });
  });
}
`,
      "utf8",
    );

    await initAuditProject({ rootDir: dir });

    const withAuthChecks = await runAuditCheck({ target: dir, solver: "builtin" });
    expect(withAuthChecks.ok).toBe(true);
    const codes = withAuthChecks.auditDiagnostics.map((d) => d.code);
    expect(codes).toContain("VRD-A201");
    expect(codes).toContain("VRD-A202");
    expect(codes).toContain("VRD-A204");

    const withoutAuthChecks = await runAuditCheck({
      target: dir,
      solver: "builtin",
      authChecks: false,
    });
    expect(withoutAuthChecks.auditDiagnostics.some((d) => d.category === "auth_flow")).toBe(false);
  }, 30_000);

  it("supports CLI --no-auth-checks flag on verdict audit check", async () => {
    const dir = createTempDir();
    mkdirSync(path.join(dir, "db"), { recursive: true });
    mkdirSync(path.join(dir, "src"), { recursive: true });
    writeFileSync(
      path.join(dir, "db", "schema.sql"),
      `CREATE TABLE users (id uuid PRIMARY KEY, email text NOT NULL, password_hash text NOT NULL);\n`,
      "utf8",
    );
    writeFileSync(
      path.join(dir, "src", "auth.ts"),
      `import { createHash } from "node:crypto";
export function register(router: any) {
  router.post("/login", async (req: any, res: any) => {
    const h = createHash("md5").update(req.body.password).digest("hex");
    res.cookie("session", h);
    return res.json({ ok: true });
  });
}
`,
      "utf8",
    );

    await initAuditProject({ rootDir: dir });

    const defaultJson = execFileSync(
      process.execPath,
      [CLI_PATH, "audit", "check", dir, "--solver", "builtin", "--format", "json"],
      { encoding: "utf8" },
    );
    const defaultParsed = JSON.parse(defaultJson) as {
      ok: boolean;
      auditDiagnostics: Array<{ code: string; category: string }>;
    };
    expect(defaultParsed.ok).toBe(true);
    const defaultCodes = defaultParsed.auditDiagnostics.map((d) => d.code);
    expect(defaultCodes).toContain("VRD-A201");
    expect(defaultCodes).toContain("VRD-A202");
    expect(defaultCodes).toContain("VRD-A204");

    const disabledJson = execFileSync(
      process.execPath,
      [
        CLI_PATH,
        "audit",
        "check",
        dir,
        "--solver",
        "builtin",
        "--no-auth-checks",
        "--format",
        "json",
      ],
      { encoding: "utf8" },
    );
    const disabledParsed = JSON.parse(disabledJson) as {
      ok: boolean;
      auditDiagnostics: Array<{ code: string; category: string }>;
    };
    expect(disabledParsed.ok).toBe(true);
    expect(disabledParsed.auditDiagnostics.some((d) => d.category === "auth_flow")).toBe(false);
  }, 30_000);

  it("flags unguarded env secret comparisons (VRD-A207) and honors guards and verdict-ignore", () => {
    const directTemplate = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  const authHeader = req.headers.get("authorization");
  if (authHeader !== \`Bearer \${process.env.CRON_SECRET}\`) {
    return new Response("Unauthorized", { status: 401 });
  }
  return new Response("ok");
}`,
      "src/app/api/cron/archive-orders/route.ts",
    );
    expect(directTemplate.some((f) => f.code === "VRD-A207")).toBe(true);

    const aliasTemplate = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  const secret = process.env.CRON_SECRET;
  const authHeader = req.headers.get("authorization");
  if (authHeader !== \`Bearer \${secret}\`) return new Response("Unauthorized", { status: 401 });
  return new Response("ok");
}`,
      "src/app/api/cron/cleanup/route.ts",
    );
    expect(aliasTemplate.some((f) => f.code === "VRD-A207")).toBe(true);

    const guardedDirect = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  if (!process.env.CRON_SECRET) return new Response("misconfigured", { status: 500 });
  if (req.headers.get("authorization") !== \`Bearer \${process.env.CRON_SECRET}\`) {
    return new Response("Unauthorized", { status: 401 });
  }
  return new Response("ok");
}`,
      "src/app/api/cron/safe/route.ts",
    );
    expect(guardedDirect.some((f) => f.code === "VRD-A207")).toBe(false);

    const guardedAlias = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  const secret = process.env.CRON_SECRET;
  if (!secret) return new Response("misconfigured", { status: 500 });
  if (req.headers.get("authorization") !== \`Bearer \${secret}\`) return new Response("Unauthorized", { status: 401 });
  return new Response("ok");
}`,
      "src/app/api/cron/safe-alias/route.ts",
    );
    expect(guardedAlias.some((f) => f.code === "VRD-A207")).toBe(false);

    const nonSecret = scanSourceForAuthFlowFindings(
      `export const isProd = process.env.NODE_ENV === "production";
export const missing = process.env.CRON_SECRET === undefined;`,
      "src/config.ts",
    );
    expect(nonSecret.some((f) => f.code === "VRD-A207")).toBe(false);

    const suppressed = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  // verdict-ignore VRD-A207: enforced by platform edge middleware
  if (req.headers.get("authorization") !== \`Bearer \${process.env.CRON_SECRET}\`) return new Response("Unauthorized", { status: 401 });
  return new Response("ok");
}`,
      "src/app/api/cron/ignored/route.ts",
    );
    expect(suppressed.some((f) => f.code === "VRD-A207")).toBe(false);
  });

  it("flags password-reset message divergence (VRD-A203) and weak apikey||authHeader Edge Function guard (VRD-A206)", () => {
    const resetEnum = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  if (!user) return Response.json({ message: "If an account exists with this email, a password reset link has been sent." });
  return Response.json({ message: "Password reset email sent!" });
});`,
      "supabase/functions/send-password-reset/index.ts",
    );
    expect(resetEnum.some((f) => f.code === "VRD-A203")).toBe(true);

    const resetUniform = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  if (!user) return Response.json({ message: "If an account exists with this email, a password reset link has been sent." });
  return Response.json({ message: "If an account exists with this email, a password reset link has been sent." });
});`,
      "supabase/functions/send-password-reset/index.ts",
    );
    expect(resetUniform.some((f) => f.code === "VRD-A203")).toBe(false);

    const weakApikey = scanSupabaseConfigAuthFindings(
      `[functions.send-welcome-email]\nverify_jwt = false\n`,
      () => ({
        relPath: "supabase/functions/send-welcome-email/index.ts",
        source: `const authHeader = req.headers.get("authorization");
const apikey = req.headers.get("apikey");
if (!apikey && !authHeader) return new Response("Unauthorized", { status: 401 });
const db = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);`,
      }),
    );
    expect(weakApikey.some((f) => f.code === "VRD-A206" && f.message.includes("apikey"))).toBe(true);
  });

  it("flags permissive mutating RLS policies without TO service_role (VRD-A208) and skips SELECT/service_role", () => {
    const sql = `
      CREATE TABLE public.app_settings (key text PRIMARY KEY, value text);
      CREATE POLICY "Open all" ON public.app_settings FOR ALL TO public USING (true) WITH CHECK (true);
      CREATE POLICY "Public read" ON public.public_announcements FOR SELECT USING (true);
      CREATE POLICY "Service only" ON public.internal_secrets FOR ALL TO service_role USING (true) WITH CHECK (true);
    `;
    const ir = importSqlDdl(sql, "schema.sql");
    const findings = findOpenRlsPolicyFindings(ir.rlsHints);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.code).toBe("VRD-A208");
    expect(findings[0]?.message).toContain("Open all");
    expect(findings[0]?.message).toContain("[TO public]");
    expect(findings[0]?.span.file).toBe("schema.sql");
  });

  it("skips bare OAuth authorize URL constants (VRD-A205) and catches authorize builders", () => {
    const idpConst = scanSourceForAuthFlowFindings(
      `export const IDP_OAUTH_AUTHORIZE = "https://idp.example.com/oauth/authorize";
export function buildBody(companyId: string, locationId: string) {
  return new URLSearchParams({ companyId, locationId });
}`,
      "supabase/functions/_shared/idpClient.ts",
    );
    expect(idpConst.filter((f) => f.code === "VRD-A205")).toEqual([]);

    const ssoConst = scanSourceForAuthFlowFindings(
      `export const SSO_AUTHORIZE = "https://sso.example.com/oauth2/authorize";
export async function exchange(code: string, clientId: string, clientSecret: string, redirectUri: string) {
  return fetch("https://sso.example.com/oauth2/token", {
    body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, client_secret: clientSecret, redirect_uri: redirectUri, code }),
  });
}`,
      "supabase/functions/_shared/ssoClient.ts",
    );
    expect(ssoConst.filter((f) => f.code === "VRD-A205")).toEqual([]);

    const idpConnect = scanSourceForAuthFlowFindings(
      `const authUrl = new URL(IDP_AUTHORIZE);
authUrl.searchParams.set("client_id", clientId);
authUrl.searchParams.set("redirect_uri", redirectUri);
authUrl.searchParams.set("state", state);`,
      "supabase/functions/oauth-connect/index.ts",
    );
    expect(idpConnect.filter((f) => f.code === "VRD-A205")).toHaveLength(1);

    const portalConnect = scanSourceForAuthFlowFindings(
      `const authUrl = new URL("https://portal.example.com/oauth2/authorize");
authUrl.searchParams.set("app_id", appId);
authUrl.searchParams.set("redirect_uri", redirectUri);
authUrl.searchParams.set("state", state);`,
      "supabase/functions/social-portal-connect/index.ts",
    );
    expect(portalConnect.filter((f) => f.code === "VRD-A205")).toHaveLength(1);
  });

  it("flags manual webhook signature verification without replay/timestamp guard (VRD-A206)", () => {
    const noReplay = scanSourceForAuthFlowFindings(
      `async function verifyEd25519(raw: string, sig: string, key: CryptoKey) {
  return crypto.subtle.verify("Ed25519", key, decode(sig), encode(raw));
}
Deno.serve(async (req) => {
  const sig = req.headers.get("x-partner-signature");
  const ok = await verifyEd25519(await req.text(), sig!, key);
  return Response.json({ ok });
});`,
      "supabase/functions/partner-ed25519-webhook/index.ts",
    );
    expect(noReplay.filter((f) => f.code === "VRD-A206")).toHaveLength(1);

    const withTimestamp = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const ts = Number(req.headers.get("webhook-timestamp"));
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > 300_000) return new Response("stale", { status: 400 });
  const ok = await crypto.subtle.verify("HMAC", key, sig, body);
  return Response.json({ ok });
});`,
      "supabase/functions/custom-webhook/index.ts",
    );
    expect(withTimestamp.filter((f) => f.code === "VRD-A206")).toEqual([]);
  });

  it("flags fail-open encryption, SSRF redirects/DNS fallbacks, and swallowed webhook idempotency errors (VRD-A210)", () => {
    const failOpenTs = scanSourceForAuthFlowFindings(
      `export function encryptToken(plaintext: string, key?: string) {
  if (!key) return plaintext;
  return seal(plaintext, key);
}`,
      "src/lib/crypto.ts",
    );
    expect(failOpenTs.filter((f) => f.code === "VRD-A210")).toHaveLength(1);

    const failOpenPy = scanSourceForAuthFlowFindings(
      `def encrypt_secret(token: str, key: str | None) -> str:
    if key is None:
        return token
    return seal(token, key)`,
      "app/crypto.py",
    );
    expect(failOpenPy.filter((f) => f.code === "VRD-A210")).toHaveLength(1);

    const failOpenGo = scanSourceForAuthFlowFindings(
      `func EncryptValue(plaintext string, key []byte) (string, error) {
    if len(key) == 0 {
        return plaintext, nil
    }
    return seal(plaintext, key)
}`,
      "pkg/crypto.go",
    );
    expect(failOpenGo.filter((f) => f.code === "VRD-A210")).toHaveLength(1);

    const failClosedTs = scanSourceForAuthFlowFindings(
      `export function encryptToken(plaintext: string, key?: string) {
  if (!key) {
    throw new Error("Encryption key missing");
  }
  return seal(plaintext, key);
}`,
      "src/lib/crypto.ts",
    );
    expect(failClosedTs.filter((f) => f.code === "VRD-A210")).toEqual([]);

    const ssrfRedirect = scanSourceForAuthFlowFindings(
      `export async function proxyImage(targetUrl: string) {
  if (!isSafeUrl(targetUrl)) return new Response("blocked", { status: 400 });
  return fetch(targetUrl, { redirect: "follow" });
}`,
      "src/routes/image-proxy.ts",
    );
    expect(ssrfRedirect.filter((f) => f.code === "VRD-A210")).toHaveLength(1);

    const ssrfRedirectSafe = scanSourceForAuthFlowFindings(
      `export async function proxyImage(targetUrl: string) {
  if (!isSafeUrl(targetUrl)) return new Response("blocked", { status: 400 });
  return fetch(targetUrl, { redirect: "manual" });
}`,
      "src/routes/image-proxy.ts",
    );
    expect(ssrfRedirectSafe.filter((f) => f.code === "VRD-A210")).toEqual([]);

    const ssrfDns = scanSourceForAuthFlowFindings(
      `async function validateSafeUrlWithDns(url: string): Promise<boolean> {
  try {
    const ips = await Deno.resolveDns(new URL(url).hostname, "A");
    if (ips.length === 0) return true;
    return ips.every((ip) => !isPrivateIp(ip));
  } catch {
    return true;
  }
}`,
      "supabase/functions/_shared/ssrf.ts",
    );
    expect(ssrfDns.filter((f) => f.code === "VRD-A210")).toHaveLength(2);

    const ssrfDnsSafe = scanSourceForAuthFlowFindings(
      `async function validateSafeUrlWithDns(url: string): Promise<boolean> {
  try {
    const ips = await Deno.resolveDns(new URL(url).hostname, "A");
    if (ips.length === 0) return false;
    return ips.every((ip) => !isPrivateIp(ip));
  } catch {
    return false;
  }
}`,
      "supabase/functions/_shared/ssrf.ts",
    );
    expect(ssrfDnsSafe.filter((f) => f.code === "VRD-A210")).toEqual([]);

    const webhookSwallow = scanSourceForAuthFlowFindings(
      `export async function handleWebhook(req: Request) {
  const { error: insertError } = await db.from("webhook_events").insert({ event_id: id });
  if (insertError) {
    return Response.json({ ok: true }, { status: 200 });
  }
  return Response.json({ ok: true });
}`,
      "src/routes/webhook.ts",
    );
    expect(webhookSwallow.filter((f) => f.code === "VRD-A210")).toHaveLength(1);

    const webhookSafe = scanSourceForAuthFlowFindings(
      `export async function handleWebhook(req: Request) {
  const { error: insertError } = await db.from("webhook_events").insert({ event_id: id });
  if (insertError) {
    if (insertError.code === "23505") return Response.json({ ok: true }, { status: 200 });
    return Response.json({ error: "db error" }, { status: 500 });
  }
  return Response.json({ ok: true });
}`,
      "src/routes/webhook.ts",
    );
    expect(webhookSafe.filter((f) => f.code === "VRD-A210")).toEqual([]);

    const suppressed = scanSourceForAuthFlowFindings(
      `export function encryptToken(plaintext: string, key?: string) {
  // verdict-ignore VRD-A210: local dev mock only
  if (!key) return plaintext;
  return seal(plaintext, key);
}`,
      "src/lib/crypto.ts",
    );
    expect(suppressed.filter((f) => f.code === "VRD-A210")).toEqual([]);
  });

  it("flags unverified/offline JWT decoding and supports Python/TS suppressions (VRD-A211)", () => {
    const jsDecode = scanSourceForAuthFlowFindings(
      `import jwt from "jsonwebtoken";
export function getSub(token: string) {
  return jwt.decode(token);
}`,
      "src/auth/jwt.ts",
    );
    expect(jsDecode.filter((f) => f.code === "VRD-A211")).toHaveLength(1);

    const jsVerify = scanSourceForAuthFlowFindings(
      `import jwt from "jsonwebtoken";
export function getSub(token: string, secret: string) {
  jwt.verify(token, secret);
  return jwt.decode(token);
}`,
      "src/auth/jwt.ts",
    );
    expect(jsVerify.filter((f) => f.code === "VRD-A211")).toEqual([]);

    const joseDecode = scanSourceForAuthFlowFindings(
      `import { decodeJwt } from "jose";
export function parse(token: string) {
  return decodeJwt(token);
}`,
      "src/auth/jose.ts",
    );
    expect(joseDecode.filter((f) => f.code === "VRD-A211")).toHaveLength(1);

    const pyNoVerify = scanSourceForAuthFlowFindings(
      `import jwt
def read_claims(token: str):
    return jwt.decode(token, options={"verify_signature": False})`,
      "app/auth.py",
    );
    expect(pyNoVerify.filter((f) => f.code === "VRD-A211")).toHaveLength(1);

    const pySafe = scanSourceForAuthFlowFindings(
      `import jwt
def read_claims(token: str, key: str):
    return jwt.decode(token, key, algorithms=["HS256"])`,
      "app/auth.py",
    );
    expect(pySafe.filter((f) => f.code === "VRD-A211")).toEqual([]);

    const manualSplit = scanSourceForAuthFlowFindings(
      `export function parseActor(token: string) {
  const payload = JSON.parse(atob(token.split(".")[1]));
  return payload.sub;
}`,
      "src/auth/parse.ts",
    );
    expect(manualSplit.filter((f) => f.code === "VRD-A211")).toHaveLength(1);

    const offlineClaims = scanSourceForAuthFlowFindings(
      `export async function check(supabase: any) {
  const { data } = await supabase.auth.getClaims();
  return data;
}`,
      "src/auth/session.ts",
    );
    expect(offlineClaims.filter((f) => f.code === "VRD-A211")).toHaveLength(1);

    const uiSkipped = scanSourceForAuthFlowFindings(
      `export function Profile({ token }: { token: string }) {
  const payload = JSON.parse(atob(token.split(".")[1]));
  return <div>{payload.name}</div>;
}`,
      "src/components/Profile.tsx",
    );
    expect(uiSkipped.filter((f) => f.code === "VRD-A211")).toEqual([]);

    const pySuppressed = scanSourceForAuthFlowFindings(
      `import jwt
def read_claims(token: str):
    # verdict-ignore VRD-A211: debug inspection only
    return jwt.decode(token, options={"verify_signature": False})`,
      "app/auth.py",
    );
    expect(pySuppressed.filter((f) => f.code === "VRD-A211")).toEqual([]);
  });

  it("flags raw query/filter interpolation and unsafe authenticated wildcard CORS (VRD-A212)", () => {
    const jsRaw = scanSourceForAuthFlowFindings(
      `export async function findUser(db: any, email: string) {
  return db.query(\`SELECT * FROM users WHERE email = '\${email}'\`);
}`,
      "src/db/users.ts",
    );
    expect(jsRaw.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const pgRaw = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  return sb.from("users").select("id").or(\`name.ilike.%\${term}%\`);
}`,
      "src/db/search.ts",
    );
    expect(pgRaw.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const pgEncoded = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  return sb.from("users").select("id").or(\`name.ilike.%\${encodeURIComponent(term)}%\`);
}`,
      "src/db/search.ts",
    );
    expect(pgEncoded.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const pgAllowlist = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  if (!/^[a-z0-9_-]+$/i.test(term)) throw new Error("invalid");
  return sb.from("users").select("id").or(\`name.eq.\${term}\`);
}`,
      "src/db/search.ts",
    );
    expect(pgAllowlist.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const pyRaw = scanSourceForAuthFlowFindings(
      `def find_user(cur, email):
    cur.execute(f"SELECT * FROM users WHERE email = '{email}'")`,
      "app/users.py",
    );
    expect(pyRaw.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const goRaw = scanSourceForAuthFlowFindings(
      `func findUser(db *sql.DB, email string) {
    db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM users WHERE email = '%s'", email))
}`,
      "pkg/users.go",
    );
    expect(goRaw.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const unsafeCors = scanSourceForAuthFlowFindings(
      `export async function handler(req: Request) {
  const user = await requireUser(req);
  return new Response(JSON.stringify(user), {
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Credentials": "true",
    },
  });
}`,
      "src/routes/me.ts",
    );
    expect(unsafeCors.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const safeCors = scanSourceForAuthFlowFindings(
      `const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);
export async function handler(req: Request) {
  const origin = req.headers.get("origin") ?? "";
  const allow = ALLOWED_ORIGINS.has(origin) ? origin : "https://app.example.com";
  const user = await requireUser(req);
  return new Response(JSON.stringify(user), {
    headers: {
      "Access-Control-Allow-Origin": allow,
      "Access-Control-Allow-Credentials": "true",
    },
  });
}`,
      "src/routes/me.ts",
    );
    expect(safeCors.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const suppressed = scanSourceForAuthFlowFindings(
      `export async function findUser(db: any, email: string) {
  // verdict-ignore VRD-A212: static migration table name
  return db.query(\`SELECT * FROM users WHERE email = '\${email}'\`);
}`,
      "src/db/users.ts",
    );
    expect(suppressed.filter((f) => f.code === "VRD-A212")).toEqual([]);
  });

  it("ignores comment keywords for suppression, rejects string-literal verdict-ignore, checks all replay NaN sites, and validates Supabase fnName", () => {
    const commentRateLimit = scanSourceForAuthFlowFindings(
      `// TODO: add rateLimit later
router.post("/login", async (req, res) => res.json({ ok: true }));`,
      "src/login.ts",
    );
    expect(commentRateLimit.some((f) => f.code === "VRD-A204")).toBe(true);

    const fakeIgnoreInString = scanSourceForAuthFlowFindings(
      `const msg = "// verdict-ignore VRD-A212: fake";
export async function findUser(db: any, email: string) {
  return db.query(\`SELECT * FROM users WHERE email = '\${email}'\`);
}`,
      "src/db/users.ts",
    );
    expect(fakeIgnoreInString.some((f) => f.code === "VRD-A212")).toBe(true);

    const secondReplayUnguarded = scanSourceForAuthFlowFindings(
      `export function verify(ts1: string, ts2: string) {
  const n1 = Number(ts1);
  if (!Number.isFinite(n1) || Math.abs(Date.now() - Number(ts1)) > 300_000) return false;
  // separator
  // separator
  // separator
  // separator
  // separator
  // separator
  if (Math.abs(Date.now() - Number(ts2)) > 300_000) return false;
  return true;
}`,
      "src/webhook.ts",
    );
    expect(secondReplayUnguarded.filter((f) => f.code === "VRD-A206")).toHaveLength(1);
    expect(secondReplayUnguarded[0]?.span.startLine).toBe(10);

    let called = false;
    const traversalFn = scanSupabaseConfigAuthFindings(
      `[functions."../evil"]\nverify_jwt = false\n[functions.../evil]\nverify_jwt = false\n`,
      () => {
        called = true;
        return { relPath: "evil/index.ts", source: "createClient(url, SUPABASE_SERVICE_ROLE_KEY);" };
      },
    );
    expect(called).toBe(false);
    expect(traversalFn).toEqual([]);
  });

  it("flags unsafe payment SDK calls (VRD-A213) across idempotency, email lookup, and missing route rate limits", () => {
    const missingIdemTs = scanSourceForAuthFlowFindings(
      `export async function refund(chargeId: string) {
  return stripe.refunds.create({ charge: chargeId, amount: 1000 });
}`,
      "src/lib/billing.ts",
    );
    expect(missingIdemTs.filter((f) => f.code === "VRD-A213")).toHaveLength(1);

    const withIdemTs = scanSourceForAuthFlowFindings(
      `export async function refund(chargeId: string, key: string) {
  return stripe.refunds.create(
    { charge: chargeId, amount: 1000 },
    { idempotencyKey: key },
  );
}`,
      "src/lib/billing.ts",
    );
    expect(withIdemTs.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const missingIdemPy = scanSourceForAuthFlowFindings(
      `def charge(amount: int):
    return stripe.PaymentIntent.create(amount=amount, currency="usd")`,
      "app/billing.py",
    );
    expect(missingIdemPy.filter((f) => f.code === "VRD-A213")).toHaveLength(1);

    const withIdemPy = scanSourceForAuthFlowFindings(
      `def charge(amount: int, key: str):
    return stripe.PaymentIntent.create(
        amount=amount,
        currency="usd",
        idempotency_key=key,
    )`,
      "app/billing.py",
    );
    expect(withIdemPy.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const emailLookupJs = scanSourceForAuthFlowFindings(
      `export async function lookup(email: string) {
  return stripe.customers.list({ email });
}`,
      "src/lib/customers.ts",
    );
    expect(emailLookupJs.filter((f) => f.code === "VRD-A213")).toHaveLength(1);
    expect(emailLookupJs[0]?.fixHint).toContain("stripe_customer_id");

    const emailLookupPy = scanSourceForAuthFlowFindings(
      `def lookup(email: str):
    return stripe.Customer.list(email=email)`,
      "app/customers.py",
    );
    expect(emailLookupPy.filter((f) => f.code === "VRD-A213")).toHaveLength(1);

    const safeRetrieve = scanSourceForAuthFlowFindings(
      `export async function lookup(stripeCustomerId: string) {
  return stripe.customers.retrieve(stripeCustomerId);
}`,
      "src/lib/customers.ts",
    );
    expect(safeRetrieve.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const unthrottledRoute = scanSourceForAuthFlowFindings(
      `app.post("/billing/cancel", async (req, res) => {
  await stripe.subscriptions.cancel(req.body.subId);
  return res.json({ ok: true });
});`,
      "src/routes/billing.ts",
    );
    expect(unthrottledRoute.filter((f) => f.code === "VRD-A213")).toHaveLength(1);

    const throttledRoute = scanSourceForAuthFlowFindings(
      `app.post("/billing/cancel", async (req, res) => {
  await checkRateLimit(req);
  await stripe.subscriptions.cancel(req.body.subId);
  return res.json({ ok: true });
});`,
      "src/routes/billing.ts",
    );
    expect(throttledRoute.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const webhookRoute = scanSourceForAuthFlowFindings(
      `app.post("/webhooks/stripe", async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], secret);
  await stripe.subscriptions.cancel(event.data.object.id);
  return res.json({ ok: true });
});`,
      "src/routes/stripe-webhook.ts",
    );
    expect(webhookRoute.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const suppressedTs = scanSourceForAuthFlowFindings(
      `export async function refund(chargeId: string) {
  // verdict-ignore VRD-A213: upstream retry deduplication layer
  return stripe.refunds.create({ charge: chargeId, amount: 1000 });
}`,
      "src/lib/billing.ts",
    );
    expect(suppressedTs.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const suppressedPy = scanSourceForAuthFlowFindings(
      `def charge(amount: int):
    # verdict-ignore VRD-A213: upstream retry deduplication layer
    return stripe.PaymentIntent.create(amount=amount, currency="usd")`,
      "app/billing.py",
    );
    expect(suppressedPy.filter((f) => f.code === "VRD-A213")).toEqual([]);
  });

  it("handles regexes, nested templates, long calls, string-blind keys, local reqOpts, rate-limit ignore isolation, and webhook paths (VRD-A213)", () => {
    const regexWithParenNoKey = scanSourceForAuthFlowFindings(
      `export async function charge(raw: string) {
  return stripe.paymentIntents.create({
    description: raw.replace(/\\)/g, "").replace(/\\(/g, ""),
    amount: 1000,
    currency: "usd",
  });
}`,
      "src/lib/billing.ts",
    );
    expect(regexWithParenNoKey.filter((f) => f.code === "VRD-A213")).toHaveLength(1);

    const regexWithParenHasKey = scanSourceForAuthFlowFindings(
      `export async function charge(raw: string, key: string) {
  return stripe.paymentIntents.create(
    { description: raw.replace(/\\)/g, "").replace(/\\(/g, ""), amount: 1000, currency: "usd" },
    { idempotencyKey: key },
  );
}`,
      "src/lib/billing.ts",
    );
    expect(regexWithParenHasKey.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const nestedTplNoOverrun = scanSourceForAuthFlowFindings(
      `export async function chargeBoth(x: string, key2: string) {
  const first = await stripe.paymentIntents.create({
    description: \`a \${x.replace("\`", "")} b\`,
    amount: 1000,
    currency: "usd",
  });
  const second = await stripe.refunds.create(
    { charge: first.id, amount: 500 },
    { idempotencyKey: key2 },
  );
  return second;
}`,
      "src/lib/billing.ts",
    );
    expect(nestedTplNoOverrun.filter((f) => f.code === "VRD-A213")).toHaveLength(1);
    expect(nestedTplNoOverrun[0]?.span.startLine).toBe(2);

    const fillerLines = Array.from({ length: 20 }, (_, i) => `    meta_${i}: "${i}",`).join("\n");
    const longCallWithKey = scanSourceForAuthFlowFindings(
      `export async function charge(key: string) {
  return stripe.paymentIntents.create(
    {
      amount: 1000,
      currency: "usd",
${fillerLines}
    },
    { idempotencyKey: key },
  );
}`,
      "src/lib/billing.ts",
    );
    expect(longCallWithKey.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const stringNotSuppressing = scanSourceForAuthFlowFindings(
      `export async function refund(chargeId: string) {
  return stripe.refunds.create({
    charge: chargeId,
    description: "missing idempotencyKey",
  });
}`,
      "src/lib/billing.ts",
    );
    expect(stringNotSuppressing.filter((f) => f.code === "VRD-A213")).toHaveLength(1);

    const stringEmailNotTriggering = scanSourceForAuthFlowFindings(
      `export async function listAll() {
  return stripe.customers.list({ query: "email: support" });
}`,
      "src/lib/customers.ts",
    );
    expect(stringEmailNotTriggering.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const localReqOpts = scanSourceForAuthFlowFindings(
      `export async function charge(params: any, idempotencyKey: string) {
  const reqOpts = { idempotencyKey };
  return stripe.paymentIntents.create(params, reqOpts);
}`,
      "src/lib/billing.ts",
    );
    expect(localReqOpts.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const callIgnoreDoesNotSuppressRateLimit = scanSourceForAuthFlowFindings(
      `app.post("/billing/charge", async (req, res) => {
  // verdict-ignore VRD-A213: upstream retry dedupe
  await stripe.paymentIntents.create({ amount: 1000, currency: "usd" });
  return res.json({ ok: true });
});`,
      "src/routes/billing.ts",
    );
    const remaining = callIgnoreDoesNotSuppressRateLimit.filter((f) => f.code === "VRD-A213");
    expect(remaining).toHaveLength(1);
    expect(remaining[0]?.message).toContain("rate-limiting");
    expect(remaining[0]?.span.startLine).toBe(1);

    const stripeSignatureExempt = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  const sig = req.headers.get("stripe-signature");
  if (!sig) return new Response("missing", { status: 400 });
  await stripe.subscriptions.cancel("sub_123");
  return Response.json({ ok: true });
}`,
      "app/api/stripe/route.ts",
    );
    expect(stripeSignatureExempt.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const webhookSettingsNotExempt = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  await stripe.subscriptions.cancel("sub_123");
  return Response.json({ ok: true });
}`,
      "app/api/billing/webhook-settings/route.ts",
    );
    expect(webhookSettingsNotExempt.filter((f) => f.code === "VRD-A213")).toHaveLength(1);
    expect(webhookSettingsNotExempt[0]?.message).toContain("rate-limiting");
  });

  it("recognizes inline DB rate_limits table checks (VRD-A213) and case-sensitive authenticate* custom helpers (VRD-A206)", () => {
    const inlineRateLimitStripe = scanSourceForAuthFlowFindings(
      `app.post("/billing/checkout", async (req, res) => {
  const { count } = await db.from("rate_limits").select("*").eq("user_id", req.user.id);
  if ((count ?? 0) > 10) return res.status(429).json({ error: "too many" });
  const customers = await stripe.customers.list({ email: req.body.email });
  const intent = await stripe.paymentIntents.create({ amount: 1000, currency: "usd" });
  return res.json({ customers, intent });
});`,
      "src/routes/checkout.ts",
    );
    const a213 = inlineRateLimitStripe.filter((f) => f.code === "VRD-A213");
    expect(a213.some((f) => f.message.includes("rate-limiting"))).toBe(false);
    expect(a213.some((f) => f.message.includes("idempotency key"))).toBe(true);
    expect(a213.some((f) => f.message.includes("email"))).toBe(true);

    const supabaseConfig = `[functions.custom-auth]
verify_jwt = false
[functions.weak-apikey]
verify_jwt = false
[functions.unauth-word]
verify_jwt = false`;

    const configFindings = scanSupabaseConfigAuthFindings(supabaseConfig, (fnName) => {
      if (fnName === "custom-auth") {
        return {
          relPath: "supabase/functions/custom-auth/index.ts",
          source: `const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const actor = await authenticateRequest(req, admin, orgId);
return Response.json({ actor });`,
        };
      }
      if (fnName === "weak-apikey") {
        return {
          relPath: "supabase/functions/weak-apikey/index.ts",
          source: `const apikey = req.headers.get("apikey");
const authHeader = req.headers.get("authorization");
if (!apikey && !authHeader) return new Response("Unauthorized", { status: 401 });
const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);`,
        };
      }
      return {
        relPath: "supabase/functions/unauth-word/index.ts",
        source: `const role = "authenticated";
const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
return Response.json({ role });`,
      };
    });

    expect(configFindings.filter((f) => f.span.file.includes("custom-auth"))).toEqual([]);
    expect(configFindings.filter((f) => f.code === "VRD-A206" && f.span.file.includes("weak-apikey"))).toHaveLength(1);
    expect(configFindings.filter((f) => f.code === "VRD-A206" && f.span.file.includes("unauth-word"))).toHaveLength(1);
  });

  it("ignores UPPER_SNAKE_CASE numeric PRAGMA constants while still flagging dynamic or chained queries (VRD-A212)", () => {
    const pySafe = scanSourceForAuthFlowFindings(
      `SCHEMA_VERSION = 1
def init(self):
    self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
`,
      "shared/sqlite_store.py",
    );
    expect(pySafe.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const jsSafe = scanSourceForAuthFlowFindings(
      `const BUSY_TIMEOUT_MS = 5000;
db.execute(\`PRAGMA busy_timeout = \${BUSY_TIMEOUT_MS}\`);
`,
      "src/db.ts",
    );
    expect(jsSafe.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const pyUnsafeVar = scanSourceForAuthFlowFindings(
      `self._conn.execute(f"PRAGMA user_version={user_ver}")`,
      "shared/sqlite_store.py",
    );
    expect(pyUnsafeVar.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const pyUnsafeChain = scanSourceForAuthFlowFindings(
      `self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}; DROP TABLE users")`,
      "shared/sqlite_store.py",
    );
    expect(pyUnsafeChain.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const pyUnsafeSelect = scanSourceForAuthFlowFindings(
      `self._conn.execute(f"SELECT * FROM t WHERE id={SCHEMA_VERSION}")`,
      "shared/sqlite_store.py",
    );
    expect(pyUnsafeSelect.filter((f) => f.code === "VRD-A212")).toHaveLength(1);
  });

  it("matches check_rate_limit_key for rate-limit guards (VRD-A213)", () => {
    const throttled = scanSourceForAuthFlowFindings(
      `app.post("/billing/checkout", async (req, res) => {
  await check_rate_limit_key(req.user.id);
  await stripe.subscriptions.cancel(req.body.subId);
  return res.json({ ok: true });
});`,
      "src/routes/billing.ts",
    );
    expect(throttled.filter((f) => f.code === "VRD-A213")).toEqual([]);

    const rpcThrottled = scanSourceForAuthFlowFindings(
      `Deno.serve(async (request) => {
  const { data: allowed } = await admin.rpc("check_rate_limit_key", { p_action: "checkout" });
  if (allowed !== true) return new Response("Too many requests", { status: 429 });
  await stripe.subscriptions.cancel(subId);
  return Response.json({ ok: true });
});`,
      "supabase/functions/stripe-checkout/index.ts",
    );
    expect(rpcThrottled.filter((f) => f.code === "VRD-A213")).toEqual([]);
  });

  it("accepts PostgREST quote helpers and local const timestamps while flagging unsafe interpolations and let bindings (VRD-A212)", () => {
    const quoted = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  return sb.from("users").select("id").or(\`full_name.ilike.%\${pgrstQuote(term)}%\`);
}`,
      "src/db/search.ts",
    );
    expect(quoted.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const constNow = scanSourceForAuthFlowFindings(
      `export async function recent(sb: any) {
  const nowIso = new Date().toISOString();
  return sb.from("events").select("id").or(\`expires_at.is.null,expires_at.gt.\${nowIso}\`);
}`,
      "src/db/events.ts",
    );
    expect(constNow.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const constCutoff = scanSourceForAuthFlowFindings(
      `export async function recent(sb: any) {
  const cutoff = new Date(Date.now() - 86400000).toISOString();
  return sb.from("events").select("id").or(\`created_at.gt.\${cutoff}\`);
}`,
      "src/db/events.ts",
    );
    expect(constCutoff.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const rawSearch = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, search: string) {
  return sb.from("users").select("id").or(\`full_name.ilike.%\${search}%\`);
}`,
      "src/db/search.ts",
    );
    expect(rawSearch.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const letBinding = scanSourceForAuthFlowFindings(
      `export async function recent(sb: any) {
  let x = new Date().toISOString();
  return sb.from("events").select("id").or(\`a.eq.\${x}\`);
}`,
      "src/db/events.ts",
    );
    expect(letBinding.filter((f) => f.code === "VRD-A212")).toHaveLength(1);
  });

  it("flags unguarded duplicate-code-only idempotency checks without flagging outer catch (VRD-A210)", () => {
    const unguardedDupOnly = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  try {
    const { error: dupError } = await supabase.from("processed_webhooks").insert({ event_id });
    if (dupError?.code === "23505") {
      return NextResponse.json({ ok: true }, { status: 200 });
    }
    return NextResponse.json({ ok: true });
  } catch (error) {
    return new NextResponse("OK", { status: 200 });
  }
}`,
      "src/app/api/webhooks/events/route.ts",
    );
    const a210Bad = unguardedDupOnly.filter((f) => f.code === "VRD-A210");
    expect(a210Bad).toHaveLength(1);
    expect(a210Bad[0]?.span.startLine).toBe(4);
    expect(a210Bad[0]?.message).toContain("dupError");
    expect(a210Bad[0]?.message).toContain("ignores other database errors");

    const guardedDupCheck = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  try {
    const { error: dupError } = await supabase.from("processed_webhooks").insert({ event_id });
    if (dupError) {
      if (dupError.code === "23505") return Response.json({ ok: true }, { status: 200 });
      return Response.json({ error: "db" }, { status: 500 });
    }
    return Response.json({ ok: true });
  } catch (error) {
    return new NextResponse("OK", { status: 200 });
  }
}`,
      "src/app/api/webhooks/events/route.ts",
    );
    expect(guardedDupCheck.filter((f) => f.code === "VRD-A210")).toEqual([]);
  });

  it("hardens VRD-A210 webhook idempotency checks (dupError &&, sibling destructuring, comments/onConflict before catch, attached else)", () => {
    const dupAndStyle = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  const { data, error: dupError } = await supabase.from("processed_webhooks").insert({ event_id });
  if (dupError && dupError.code === "23505") {
    return Response.json({ ok: true }, { status: 200 });
  }
  return Response.json({ ok: true, data });
}`,
      "src/app/api/webhooks/stripe/route.ts",
    );
    const dupAndFindings = dupAndStyle.filter((f) => f.code === "VRD-A210");
    expect(dupAndFindings).toHaveLength(1);
    expect(dupAndFindings[0]?.span.startLine).toBe(3);

    const unrelatedElse = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  const { data, error: dupError } = await supabase.from("processed_webhooks").insert({ event_id });
  if (dupError?.code === "23505") {
    return Response.json({ ok: true }, { status: 200 });
  }
  const ok = Boolean(data);
  if (ok) {
    return Response.json({ ok: true });
  } else {
    return Response.json({ error: "unexpected" }, { status: 500 });
  }
}`,
      "src/app/api/webhooks/stripe/route.ts",
    );
    expect(unrelatedElse.filter((f) => f.code === "VRD-A210")).toHaveLength(1);

    const attachedElseSafe = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  const { data, error: dupError } = await supabase.from("processed_webhooks").insert({ event_id });
  if (dupError && dupError.code === "23505") {
    return Response.json({ ok: true }, { status: 200 });
  } else {
    return Response.json({ error: "db error" }, { status: 500 });
  }
}`,
      "src/app/api/webhooks/stripe/route.ts",
    );
    expect(attachedElseSafe.filter((f) => f.code === "VRD-A210")).toEqual([]);

    const notEqualGuardSafe = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  const { data, error: dupError } = await supabase.from("processed_webhooks").insert({ event_id });
  if (dupError && dupError.code !== "23505") {
    return Response.json({ error: "db error" }, { status: 500 });
  }
  return Response.json({ ok: true, data });
}`,
      "src/app/api/webhooks/stripe/route.ts",
    );
    expect(notEqualGuardSafe.filter((f) => f.code === "VRD-A210")).toEqual([]);

    const commentBeforeCatch = scanSourceForAuthFlowFindings(
      `export async function POST(req: Request) {
  try {
    // 23505 duplicate conflict unique
    await supabase.from("webhook_events").upsert({ event_id }, { onConflict: "event_id" });
  } catch (err) {
    return Response.json({ ok: true }, { status: 200 });
  }
}`,
      "src/app/api/webhooks/stripe/route.ts",
    );
    const catchFindings = commentBeforeCatch.filter((f) => f.code === "VRD-A210");
    expect(catchFindings).toHaveLength(1);
    expect(catchFindings[0]?.span.startLine).toBe(6);
  });

  it("hardens VRD-A212 PostgREST wrappers, timestamp scope/destructuring, and single-call numeric PRAGMA", () => {
    const pgrstConcat = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, a: string, raw: string) {
  return sb.from("users").select("id").or(\`name.eq.\${pgrstQuote(a) + raw}\`);
}`,
      "src/db/search.ts",
    );
    expect(pgrstConcat.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const encodeConcat = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, a: string, x: unknown) {
  return sb.from("users").select("id").or(\`name.eq.\${encodeURIComponent(a) + String(x)}\`);
}`,
      "src/db/search.ts",
    );
    expect(encodeConcat.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const sanitizeHtmlNotExempt = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, userInput: string) {
  return sb.from("users").select("id").or(\`name.ilike.%\${sanitizeHtml(userInput)}%\`);
}`,
      "src/db/search.ts",
    );
    expect(sanitizeHtmlNotExempt.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const crossFnCutoff = scanSourceForAuthFlowFindings(
      `export function helper() {
  const cutoff = new Date(Date.now() - 86400000).toISOString();
  return cutoff;
}
export async function listEvents(sb: any, cutoff: string) {
  return sb.from("events").select("id").or(\`created_at.gt.\${cutoff}\`);
}`,
      "src/db/events.ts",
    );
    expect(crossFnCutoff.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const destructuredCutoff = scanSourceForAuthFlowFindings(
      `export async function listEvents(sb: any, req: any) {
  const cutoff = new Date(Date.now() - 86400000).toISOString();
  const { cutoff } = req.query;
  return sb.from("events").select("id").or(\`created_at.gt.\${cutoff}\`);
}`,
      "src/db/events.ts",
    );
    expect(destructuredCutoff.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const multiStmtPragma = scanSourceForAuthFlowFindings(
      `SCHEMA_VERSION = 1
def init(conn, table):
    conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}"); conn.execute(f"SELECT * FROM {table}")
`,
      "app/store.py",
    );
    expect(multiStmtPragma.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const coercedPragmaSafe = scanSourceForAuthFlowFindings(
      `def init(conn, timeout_ms):
    conn.execute(f"PRAGMA busy_timeout={int(timeout_ms)}")
`,
      "app/store.py",
    );
    expect(coercedPragmaSafe.filter((f) => f.code === "VRD-A212")).toEqual([]);
  });

  it("hardens VRD-A206 custom auth call matching and rate-limit detection precision", () => {
    const config = `[functions.weak-with-decl]
verify_jwt = false
[functions.service-key]
verify_jwt = false
[functions.string-fake]
verify_jwt = false
[functions.custom-auth-real]
verify_jwt = false`;

    const configFindings = scanSupabaseConfigAuthFindings(config, (fnName) => {
      if (fnName === "weak-with-decl") {
        return {
          relPath: "supabase/functions/weak-with-decl/index.ts",
          source: `function authenticateCaller(req: Request) { return true; }
const apikey = req.headers.get("apikey");
const authHeader = req.headers.get("authorization");
if (!apikey && !authHeader) return new Response("Unauthorized", { status: 401 });
const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);`,
        };
      }
      if (fnName === "service-key") {
        return {
          relPath: "supabase/functions/service-key/index.ts",
          source: `const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const access = await authenticateServiceAccountKey(key);
return Response.json({ access });`,
        };
      }
      if (fnName === "string-fake") {
        return {
          relPath: "supabase/functions/string-fake/index.ts",
          source: `const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const msg = "authenticateRequest(req)";
return Response.json({ msg });`,
        };
      }
      return {
        relPath: "supabase/functions/custom-auth-real/index.ts",
        source: `const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const actor = await authenticateRequest(req, admin, orgId);
return Response.json({ actor });`,
      };
    });

    expect(configFindings.filter((f) => f.span.file.includes("weak-with-decl"))).toHaveLength(1);
    expect(configFindings.filter((f) => f.span.file.includes("service-key"))).toHaveLength(1);
    expect(configFindings.filter((f) => f.span.file.includes("string-fake"))).toHaveLength(1);
    expect(configFindings.filter((f) => f.span.file.includes("custom-auth-real"))).toEqual([]);

    const falseRateLimitObj = scanSourceForAuthFlowFindings(
      `router.post("/login", async (req, res) => {
  const cfg = { rate_limits: tier.limits };
  console.log("rate_limits");
  return res.json(cfg);
});`,
      "src/routes/login.ts",
    );
    expect(falseRateLimitObj.filter((f) => f.code === "VRD-A204")).toHaveLength(1);

    const deleteOnlyRateLimitTable = scanSourceForAuthFlowFindings(
      `router.post("/login", async (req, res) => {
  const limit = 10;
  await db.from("rate_limits").delete().eq("user_id", req.body.userId);
  return res.json({ limit });
});`,
      "src/routes/login.ts",
    );
    expect(deleteOnlyRateLimitTable.filter((f) => f.code === "VRD-A204")).toHaveLength(1);
  });

  it("tracks local const sanitized bindings and Date.toISOString() expressions (VRD-A212)", () => {
    const localQuoted = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  const safe = pgrstQuote(term);
  return sb.from("users").select("id").or(\`full_name.ilike.%\${safe}%\`);
}`,
      "src/repositories/users.ts",
    );
    expect(localQuoted.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const localTemplate = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  const pattern = \`%\${pgrstQuote(term)}%\`;
  return sb.from("users").select("id").or(\`full_name.ilike.\${pattern}\`);
}`,
      "src/repositories/users.ts",
    );
    expect(localTemplate.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const varDateIso = scanSourceForAuthFlowFindings(
      `export async function recent(sb: any, cutoffDate: Date) {
  const ts = cutoffDate.toISOString();
  return sb.from("events").select("id").or(\`created_at.gt.\${ts}\`);
}`,
      "supabase/functions/_shared/events.ts",
    );
    expect(varDateIso.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const inlineDateIso = scanSourceForAuthFlowFindings(
      `export async function recent(sb: any, cutoffDate: Date) {
  return sb.from("events").select("id").or(\`created_at.gt.\${cutoffDate.toISOString()}\`);
}`,
      "supabase/functions/_shared/events.ts",
    );
    expect(inlineDateIso.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const localHtmlSanitize = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string) {
  const bad = sanitizeHtml(term);
  return sb.from("users").select("id").or(\`full_name.ilike.%\${bad}%\`);
}`,
      "src/repositories/users.ts",
    );
    expect(localHtmlSanitize.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const localConcat = scanSourceForAuthFlowFindings(
      `export async function search(sb: any, term: string, raw: string) {
  const concat = pgrstQuote(term) + raw;
  return sb.from("users").select("id").or(\`full_name.ilike.%\${concat}%\`);
}`,
      "src/repositories/users.ts",
    );
    expect(localConcat.filter((f) => f.code === "VRD-A212")).toHaveLength(1);
  });

  it("tracks cross-file exported rate-limit and PostgREST quoting helpers only when imported and called", () => {
    const dir = createTempDir();
    mkdirSync(path.join(dir, "supabase", "functions", "_shared"), { recursive: true });
    mkdirSync(path.join(dir, "supabase", "functions", "auth-start"), { recursive: true });
    mkdirSync(path.join(dir, "supabase", "functions", "login"), { recursive: true });
    mkdirSync(path.join(dir, "src", "repositories"), { recursive: true });

    writeFileSync(
      path.join(dir, "supabase", "functions", "_shared", "helpers.ts"),
      `export async function enforceTenantQuota(admin: any, tenantId: string) {
  const { data } = await admin.rpc("check_rate_limit_key", { p_key: tenantId });
  if (data !== true) return new Response("Too many requests", { status: 429 });
  return null;
}

export function quoteFilterValue(raw: string): string {
  return raw.replace(/[\\\\,"()]/g, "\\\\$&");
}
`,
      "utf8",
    );

    writeFileSync(
      path.join(dir, "supabase", "functions", "auth-start", "index.ts"),
      `import { enforceTenantQuota } from "../_shared/helpers.ts";
Deno.serve(async (req) => {
  const limited = await enforceTenantQuota(admin, req.headers.get("x-tenant") ?? "");
  if (limited) return limited;
  return Response.json({ ok: true });
});
`,
      "utf8",
    );

    writeFileSync(
      path.join(dir, "supabase", "functions", "login", "index.ts"),
      `import { enforceTenantQuota } from "../_shared/helpers.ts";
Deno.serve(async () => {
  return Response.json({ ok: true });
});
`,
      "utf8",
    );

    writeFileSync(
      path.join(dir, "src", "repositories", "search.ts"),
      `import { quoteFilterValue } from "../../supabase/functions/_shared/helpers.ts";
export async function searchUsers(sb: any, term: string) {
  const q = quoteFilterValue(term);
  return sb.from("users").select("id").or(\`name.ilike.%\${q}%\`);
}
`,
      "utf8",
    );

    writeFileSync(
      path.join(dir, "src", "repositories", "search-unimported.ts"),
      `export async function searchUsers(sb: any, term: string) {
  const q = quoteFilterValue(term);
  return sb.from("users").select("id").or(\`name.ilike.%\${q}%\`);
}
`,
      "utf8",
    );

    const findings = scanAuthFlowInDir(dir);
    expect(findings.filter((f) => f.span.file.includes("auth-start"))).toEqual([]);
    expect(findings.some((f) => f.code === "VRD-A204" && f.span.file.includes("login"))).toBe(true);
    expect(findings.filter((f) => f.span.file.endsWith("search.ts"))).toEqual([]);
    expect(findings.some((f) => f.code === "VRD-A212" && f.span.file.includes("search-unimported.ts"))).toBe(true);
  });

  it("flags unthrottled payment action branch inside multi-action Edge Function (VRD-A213)", () => {
    const partialRateLimit = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const { action, id } = await req.json();
  switch (action) {
    case "ping": {
      await checkRateLimit(req);
      return Response.json({ ok: true });
    }
    case "refund": {
      await stripe.refunds.create({ charge: id }, { idempotencyKey: id });
      return Response.json({ ok: true });
    }
  }
  return Response.json({ ok: false });
});`,
      "supabase/functions/billing/index.ts",
    );
    const a213 = partialRateLimit.filter((f) => f.code === "VRD-A213");
    expect(a213).toHaveLength(1);
    expect(a213[0]?.message).toContain("refund");

    const topLevelRateLimit = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  await checkRateLimit(req);
  const { action, id } = await req.json();
  switch (action) {
    case "ping":
      return Response.json({ ok: true });
    case "refund":
      await stripe.refunds.create({ charge: id }, { idempotencyKey: id });
      return Response.json({ ok: true });
  }
  return Response.json({ ok: false });
});`,
      "supabase/functions/billing/index.ts",
    );
    expect(topLevelRateLimit.filter((f) => f.code === "VRD-A213")).toEqual([]);
  });

  it("allows safe numeric and calendar expressions in PostgREST .or()/.filter() while still flagging unsafe concat or let (VRD-A212)", () => {
    const calendarSafe = scanSourceForAuthFlowFindings(
      `export async function monthly(sb: any, now: Date, limit: string) {
  const year = now.getFullYear();
  const month = now.getMonth() + 1;
  const padded = String(month).padStart(2, "0");
  const nextYear = year + 1;
  return sb.from("events").select("id").or(\`year.eq.\${year},month.eq.\${padded},next.eq.\${nextYear},lim.lt.\${Number(limit)},fl.eq.\${Math.floor(month)}\`);
}`,
      "src/hooks/useMonthly.ts",
    );
    expect(calendarSafe.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const inlineCalendar = scanSourceForAuthFlowFindings(
      `export async function monthly(sb: any, now: Date) {
  return sb.from("events").select("id").or(\`year.eq.\${now.getFullYear()},month.eq.\${now.getMonth() + 1}\`);
}`,
      "src/hooks/useMonthly.ts",
    );
    expect(inlineCalendar.filter((f) => f.code === "VRD-A212")).toEqual([]);

    const unsafeConcat = scanSourceForAuthFlowFindings(
      `export async function monthly(sb: any, now: Date, raw: string) {
  const year = now.getFullYear();
  return sb.from("events").select("id").or(\`year.eq.\${year + raw}\`);
}`,
      "src/hooks/useMonthly.ts",
    );
    expect(unsafeConcat.filter((f) => f.code === "VRD-A212")).toHaveLength(1);

    const letYear = scanSourceForAuthFlowFindings(
      `export async function monthly(sb: any, now: Date) {
  let year = now.getFullYear();
  return sb.from("events").select("id").or(\`year.eq.\${year}\`);
}`,
      "src/hooks/useMonthly.ts",
    );
    expect(letYear.filter((f) => f.code === "VRD-A212")).toHaveLength(1);
  });

  it("detects in-memory serverless rate limiters, Origin/Referer auth bypass, query-string secrets, state-changing GET, and sync SSRF bypass", () => {
    const inMem = scanSourceForAuthFlowFindings(
      `const rateLimitMap = new Map<string, number>();
Deno.serve(async (req) => {
  return Response.json({ size: rateLimitMap.size });
});`,
      "supabase/functions/portal/index.ts",
    );
    expect(inMem.some((f) => f.code === "VRD-A204" && f.subcode === "in_memory_serverless_rate_limit")).toBe(true);

    const durable = scanSourceForAuthFlowFindings(
      `const rateLimitMap = new Map<string, number>();
Deno.serve(async (req) => {
  await admin.rpc("check_rate_limit_key", { p_key: "k" });
  return Response.json({ size: rateLimitMap.size });
});`,
      "supabase/functions/portal/index.ts",
    );
    expect(durable.filter((f) => f.subcode === "in_memory_serverless_rate_limit")).toEqual([]);

    const originBypass = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  const isAuthorized = origin === "https://app.example.com";
  if (!isAuthorized) return new Response("denied", { status: 403 });
  return Response.json({ ok: true });
});`,
      "supabase/functions/img-proxy/index.ts",
    );
    expect(originBypass.some((f) => f.code === "VRD-A206" && f.subcode === "origin_referer_auth" && f.risk === "high")).toBe(true);

    const corsOnly = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  return Response.json({ ok: true }, { headers: { "Access-Control-Allow-Origin": origin } });
});`,
      "supabase/functions/public/index.ts",
    );
    expect(corsOnly.filter((f) => f.subcode === "origin_referer_auth")).toEqual([]);

    const qsSecret = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const url = new URL(req.url);
  const secret = url.searchParams.get("webhook_secret");
  return Response.json({ ok: Boolean(secret) });
});`,
      "supabase/functions/partner-webhook/index.ts",
    );
    expect(qsSecret.some((f) => f.code === "VRD-A206" && f.subcode === "query_string_secret" && f.risk === "high")).toBe(true);

    const oauthCode = scanSourceForAuthFlowFindings(
      `Deno.serve(async (req) => {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  return Response.json({ code, state });
});`,
      "supabase/functions/oauth-callback/index.ts",
    );
    expect(oauthCode.filter((f) => f.subcode === "query_string_secret")).toEqual([]);

    const mutatingGet = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  await supabase.from("subscribers").update({ opted_out: true }).eq("id", "1");
  return new Response("unsubscribed");
}`,
      "src/app/api/unsubscribe/route.ts",
    );
    expect(mutatingGet.some((f) => f.code === "VRD-A212" && f.subcode === "state_changing_get")).toBe(true);

    const auditLogGet = scanSourceForAuthFlowFindings(
      `export async function GET(req: Request) {
  await supabase.from("audit_logs").insert({ event: "view" });
  return new Response("ok");
}`,
      "src/app/api/status/route.ts",
    );
    expect(auditLogGet.filter((f) => f.subcode === "state_changing_get")).toEqual([]);

    const syncSsrf = scanSourceForAuthFlowFindings(
      `async function validateSafeUrlWithDns(url: string) {
  const ips = await Deno.resolveDns(new URL(url).hostname, "A");
  if (ips.length === 0) return false;
  return true;
}
export async function scrape(targetUrl: string) {
  if (!isSafeUrl(targetUrl)) throw new Error("blocked");
  return fetch(targetUrl, { redirect: "manual" });
}`,
      "supabase/functions/scrape/index.ts",
    );
    expect(syncSsrf.some((f) => f.code === "VRD-A210" && f.subcode === "ssrf_sync_bypass" && f.risk === "high")).toBe(true);

    const dnsSsrfOk = scanSourceForAuthFlowFindings(
      `async function validateSafeUrlWithDns(url: string) {
  const ips = await Deno.resolveDns(new URL(url).hostname, "A");
  if (ips.length === 0) return false;
  return true;
}
export async function scrape(targetUrl: string) {
  if (!await validateSafeUrlWithDns(targetUrl)) throw new Error("blocked");
  return fetch(targetUrl, { redirect: "manual" });
}`,
      "supabase/functions/scrape/index.ts",
    );
    expect(dnsSsrfOk.filter((f) => f.subcode === "ssrf_sync_bypass")).toEqual([]);
  });

  it("flags NaN numeric guard bypasses (VRD-A210) and PII/secret writes to server logs (VRD-A214)", () => {
    const nanBypass = scanSourceForAuthFlowFindings(
      `export async function adjust(req: Request) {
  const { raw } = await req.json();
  const amount = Number(raw);
  if (amount <= 0) return new Response("bad", { status: 400 });
  return Response.json({ amount });
}`,
      "src/app/api/wallet/route.ts",
    );
    expect(nanBypass.some((f) => f.code === "VRD-A210" && f.subcode === "nan_guard_bypass")).toBe(true);

    const nanInline = scanSourceForAuthFlowFindings(
      `export async function adjust(raw: string) {
  if (parseFloat(raw) < 0) return false;
  return true;
}`,
      "src/app/api/wallet/route.ts",
    );
    expect(nanInline.some((f) => f.code === "VRD-A210" && f.subcode === "nan_guard_bypass")).toBe(true);

    const nanSafe = scanSourceForAuthFlowFindings(
      `export async function adjust(raw: string) {
  const amount = Number(raw);
  if (!Number.isFinite(amount) || amount <= 0) return false;
  return true;
}`,
      "src/app/api/wallet/route.ts",
    );
    expect(nanSafe.filter((f) => f.subcode === "nan_guard_bypass")).toEqual([]);

    const logPiiProp = scanSourceForAuthFlowFindings(
      `export function handle(user: { email: string; emailVerified: boolean }) {
  console.log("updating user", user.email);
  console.log("verified", user.emailVerified);
}`,
      "src/app/api/admin/route.ts",
    );
    expect(logPiiProp.filter((f) => f.code === "VRD-A214")).toHaveLength(1);
    expect(logPiiProp.find((f) => f.code === "VRD-A214")).toMatchObject({
      risk: "medium",
      subcode: "pii_in_logs",
    });

    const logPiiTpl = scanSourceForAuthFlowFindings(
      `export function handle(userEmail: string) {
  logger.info(\`sending reset to \${userEmail}\`);
}`,
      "src/app/api/admin/route.ts",
    );
    expect(logPiiTpl.some((f) => f.code === "VRD-A214" && f.subcode === "pii_in_logs")).toBe(true);

    const logSecret = scanSourceForAuthFlowFindings(
      `export function handle(apiKey: string) {
  console.error("auth failed", apiKey);
}`,
      "src/app/api/admin/route.ts",
    );
    expect(logSecret.some((f) => f.code === "VRD-A214" && f.subcode === "secret_in_logs" && f.risk === "high")).toBe(true);

    const logClean = scanSourceForAuthFlowFindings(
      `export function handle(user: { email: string }, apiKey: string) {
  console.log("invalid email format");
  console.log("redacted", redact(user.email));
  console.log("hasKey", Boolean(apiKey));
  // verdict-ignore VRD-A214: local diagnostic trace
  console.log("debug", user.email);
}`,
      "src/app/api/admin/route.ts",
    );
    expect(logClean.filter((f) => f.code === "VRD-A214")).toEqual([]);
  });
});
