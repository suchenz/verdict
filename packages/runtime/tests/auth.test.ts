import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  computeApprovalArgsHash,
  createApiKeyActorResolver,
  createHmacApprovalVerifier,
  createJwksVerifier,
  createJwtActorResolver,
  hashApiKey,
  signApprovalToken,
  signHmacWebhook,
  timingSafeEqualBytes,
  verifyApiKeyHash,
  verifyApprovalToken,
  verifyHmacWebhook,
  verifyJwt,
  verifyStripeStyleWebhook,
} from "../src/auth.js";
import { VerdictHttpError, createApprovalStore } from "../src/index.js";
import { createPostgresApprovalStore, type PgQueryable } from "../src/postgres.js";
import { createSqliteApprovalStore } from "../src/sqlite.js";

const enc = new TextEncoder();

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

function encodeJsonSegment(value: unknown): string {
  return base64UrlEncode(enc.encode(JSON.stringify(value)));
}

async function signHs256Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  secret: string,
): Promise<string> {
  const head = encodeJsonSegment(header);
  const body = encodeJsonSegment(payload);
  const input = enc.encode(`${head}.${body}`);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, input));
  return `${head}.${body}.${base64UrlEncode(sig)}`;
}

async function signRsaJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const head = encodeJsonSegment(header);
  const body = encodeJsonSegment(payload);
  const input = enc.encode(`${head}.${body}`);
  const sig = new Uint8Array(
    await globalThis.crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, input),
  );
  return `${head}.${body}.${base64UrlEncode(sig)}`;
}

async function signEcJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const head = encodeJsonSegment(header);
  const body = encodeJsonSegment(payload);
  const input = enc.encode(`${head}.${body}`);
  const sig = new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      input,
    ),
  );
  return `${head}.${body}.${base64UrlEncode(sig)}`;
}

async function generateRsaPair(): Promise<CryptoKeyPair> {
  return globalThis.crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
}

async function generateEcPair(): Promise<CryptoKeyPair> {
  return globalThis.crypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    true,
    ["sign", "verify"],
  );
}

async function exportPublicJwk(
  key: CryptoKey,
  kid: string,
  alg: "RS256" | "ES256",
): Promise<JsonWebKey> {
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", key);
  return { ...jwk, kid, alg, use: "sig" };
}

describe("@verdict-lang/runtime/auth", () => {
  describe("timingSafeEqualBytes", () => {
    it("compares equal, differing content, differing length, and empty arrays", () => {
      expect(timingSafeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
      expect(timingSafeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
      expect(timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0]))).toBe(false);
      expect(timingSafeEqualBytes(new Uint8Array([]), new Uint8Array([]))).toBe(true);
      expect(timingSafeEqualBytes(new Uint8Array([]), new Uint8Array([0]))).toBe(false);
    });
  });

  describe("HMAC webhooks", () => {
    const secret = "whsec_test_secret_value";
    const payload = '{"event":"invoice.paid","amount":1200}';
    const nowMs = 1_700_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);

    it("signs and verifies across SHA-256, SHA-384, SHA-512 and hex, base64, base64url", async () => {
      const algorithms = ["SHA-256", "SHA-384", "SHA-512"] as const;
      const encodings = ["hex", "base64", "base64url"] as const;
      for (const algorithm of algorithms) {
        for (const encoding of encodings) {
          const sig = await signHmacWebhook(payload, secret, { algorithm, encoding });
          const ok = await verifyHmacWebhook({
            payload,
            signature: sig,
            secret,
            algorithm,
            encoding,
          });
          expect(ok).toBe(true);
        }
      }
    });

    it("supports sha256= prefix and rejects missing prefix, tampering, wrong secret, and empty secret", async () => {
      const sig = await signHmacWebhook(payload, secret);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: `sha256=${sig}`,
          secret,
          prefix: "sha256=",
        }),
      ).toBe(true);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret,
          prefix: "sha256=",
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload: '{"event":"invoice.paid","amount":9999}',
          signature: sig,
          secret,
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: `${sig.slice(0, -1)}${sig.endsWith("0") ? "1" : "0"}`,
          secret,
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret: "wrong-secret",
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret: "",
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: "not-valid-hex!",
          secret,
        }),
      ).toBe(false);
      await expect(signHmacWebhook(payload, "")).rejects.toMatchObject({
        status: 500,
      });
    });

    it("enforces replay timestamp tolerance", async () => {
      const sig = await signHmacWebhook(payload, secret, { timestamp: nowSec });
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret,
          timestamp: nowSec,
          toleranceSec: 300,
          now: () => nowMs + 250_000,
        }),
      ).toBe(true);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret,
          timestamp: nowSec,
          toleranceSec: 300,
          now: () => nowMs + 301_000,
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret,
          timestamp: nowSec,
          toleranceSec: 300,
          now: () => nowMs - 301_000,
        }),
      ).toBe(false);
      expect(
        await verifyHmacWebhook({
          payload,
          signature: sig,
          secret,
          timestamp: Number.NaN,
          now: () => nowMs,
        }),
      ).toBe(false);
    });

    it("verifies Stripe-style headers including rotated v1 signatures", async () => {
      const validSig = await signHmacWebhook(payload, secret, { timestamp: nowSec });
      const oldSig = await signHmacWebhook(payload, "old_secret", { timestamp: nowSec });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=${nowSec},v1=${validSig}`,
          secret,
          now: () => nowMs,
        }),
      ).toEqual({ ok: true, timestamp: nowSec });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=${nowSec},v1=${oldSig},v1=${validSig}`,
          secret,
          now: () => nowMs,
        }),
      ).toEqual({ ok: true, timestamp: nowSec });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=${nowSec - 301},v1=${validSig}`,
          secret,
          toleranceSec: 300,
          now: () => nowMs,
        }),
      ).toEqual({ ok: false });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=${nowSec + 301},v1=${validSig}`,
          secret,
          toleranceSec: 300,
          now: () => nowMs,
        }),
      ).toEqual({ ok: false });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: "malformed-header",
          secret,
          now: () => nowMs,
        }),
      ).toEqual({ ok: false });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=abc,v1=${validSig}`,
          secret,
          now: () => nowMs,
        }),
      ).toEqual({ ok: false });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=${nowSec},v0=${validSig}`,
          secret,
          now: () => nowMs,
        }),
      ).toEqual({ ok: false });

      expect(
        await verifyStripeStyleWebhook({
          payload,
          header: `t=${nowSec},v1=${validSig}`,
          secret: "",
          now: () => nowMs,
        }),
      ).toEqual({ ok: false });
    });
  });

  describe("API keys", () => {
    it("hashes and verifies plain SHA-256 and peppered HMAC-SHA-256 API keys", async () => {
      const rawKey = "vrd_live_secret_token_12345";
      const plainHash = await hashApiKey(rawKey);
      const pepperedHash = await hashApiKey(rawKey, { pepper: "server-pepper" });

      expect(plainHash).toMatch(/^[0-9a-f]{64}$/);
      expect(pepperedHash).toMatch(/^[0-9a-f]{64}$/);
      expect(pepperedHash).not.toBe(plainHash);

      expect(await verifyApiKeyHash(rawKey, plainHash)).toBe(true);
      expect(await verifyApiKeyHash(rawKey, pepperedHash, { pepper: "server-pepper" })).toBe(true);
      expect(await verifyApiKeyHash(rawKey, pepperedHash, { pepper: "wrong-pepper" })).toBe(false);
      expect(await verifyApiKeyHash("wrong", plainHash)).toBe(false);
      expect(await verifyApiKeyHash("", plainHash)).toBe(false);
      expect(await verifyApiKeyHash(rawKey, "not-hex!")).toBe(false);
      await expect(hashApiKey("")).rejects.toMatchObject({ status: 400 });
      await expect(hashApiKey(rawKey, { pepper: "" })).rejects.toMatchObject({ status: 500 });
      await expect(hashApiKey(rawKey, { pepper: new Uint8Array(0) })).rejects.toMatchObject({
        status: 500,
      });
    });

    it("resolves actors from x-api-key and Bearer fallback without leaking key or hash", async () => {
      const rawKey = "vrd_live_supersecret_999";
      const expiredKey = "vrd_live_expired_111";
      const revokedKey = "vrd_live_revoked_222";
      const pepper = "api-pepper";
      const nowMs = 1_700_000_000_000;

      const store = new Map([
        [
          await hashApiKey(rawKey, { pepper }),
          {
            actor: {
              id: "svc-1",
              role: "service",
              isActive: true,
              kind: "agent" as const,
              scopes: ["tickets:reply"],
            },
            expiresAt: nowMs + 60_000,
          },
        ],
        [
          await hashApiKey(expiredKey, { pepper }),
          {
            actor: {
              id: "svc-exp",
              role: "service",
              isActive: true,
              kind: "agent" as const,
            },
            expiresAt: nowMs,
          },
        ],
        [
          await hashApiKey(revokedKey, { pepper }),
          {
            actor: {
              id: "svc-rev",
              role: "service",
              isActive: true,
              kind: "agent" as const,
            },
            revoked: true,
          },
        ],
      ]);

      const resolver = createApiKeyActorResolver({
        pepper,
        requiredPrefix: "vrd_live_",
        now: () => nowMs,
        lookupByHash: (h) => store.get(h),
      });

      const actorFromHeader = await resolver(
        new Request("http://verdict.local/test", {
          headers: { "x-api-key": rawKey },
        }),
      );
      expect(actorFromHeader.id).toBe("svc-1");

      const actorFromBearer = await resolver(
        new Request("http://verdict.local/test", {
          headers: { authorization: `Bearer ${rawKey}` },
        }),
      );
      expect(actorFromBearer.id).toBe("svc-1");

      const unknownKey = "vrd_live_unknown_777";
      const unknownHash = await hashApiKey(unknownKey, { pepper });
      const badPrefix = "other_prefix_token";

      for (const req of [
        new Request("http://verdict.local/test"),
        new Request("http://verdict.local/test", { headers: { "x-api-key": badPrefix } }),
        new Request("http://verdict.local/test", { headers: { "x-api-key": unknownKey } }),
        new Request("http://verdict.local/test", { headers: { "x-api-key": revokedKey } }),
        new Request("http://verdict.local/test", { headers: { "x-api-key": expiredKey } }),
      ]) {
        try {
          await resolver(req);
          expect.unreachable("Expected 401");
        } catch (err) {
          expect(err).toBeInstanceOf(VerdictHttpError);
          expect((err as VerdictHttpError).status).toBe(401);
          const msg = (err as Error).message;
          expect(msg).not.toContain(unknownKey);
          expect(msg).not.toContain(unknownHash);
          expect(msg).not.toContain(revokedKey);
          expect(msg).not.toContain(expiredKey);
          expect(msg).not.toContain(badPrefix);
        }
      }
    });
  });

  describe("Web Crypto JWT verification", () => {
    const nowMs = 1_700_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);

    it("verifies HS256, RS256, and ES256 tokens and enforces claims and clock skew", async () => {
      const hsSecret = "super-secret-hs256-key-material";
      const hsToken = await signHs256Jwt(
        { alg: "HS256", typ: "JWT" },
        {
          sub: "user-1",
          iss: "https://issuer.example",
          aud: ["api-a", "api-b"],
          nbf: nowSec + 3,
          exp: nowSec + 60,
        },
        hsSecret,
      );
      const hsVerified = await verifyJwt(hsToken, {
        algorithms: ["HS256"],
        key: hsSecret,
        issuer: "https://issuer.example",
        audience: "api-b",
        clockSkewSec: 5,
        now: () => nowMs,
      });
      expect(hsVerified.payload.sub).toBe("user-1");

      const rsaPair = await generateRsaPair();
      const rsToken = await signRsaJwt(
        { alg: "RS256", typ: "JWT", kid: "rsa-1" },
        { sub: "rsa-user", iss: "https://issuer.example", aud: "api", exp: nowSec + 60 },
        rsaPair.privateKey,
      );
      const rsVerified = await verifyJwt(rsToken, {
        algorithms: ["RS256"],
        key: rsaPair.publicKey,
        issuer: "https://issuer.example",
        audience: "api",
        now: () => nowMs,
      });
      expect(rsVerified.payload.sub).toBe("rsa-user");

      const ecPair = await generateEcPair();
      const esToken = await signEcJwt(
        { alg: "ES256", typ: "JWT", kid: "ec-1" },
        { sub: "ec-user", iss: "https://issuer.example", aud: "api", exp: nowSec + 60 },
        ecPair.privateKey,
      );
      const esVerified = await verifyJwt(esToken, {
        algorithms: ["ES256"],
        key: ecPair.publicKey,
        issuer: "https://issuer.example",
        audience: "api",
        now: () => nowMs,
      });
      expect(esVerified.payload.sub).toBe("ec-user");
    });

    it("rejects alg none, HS256-vs-RSA confusion, tampering, expired, nbf, missing exp, wrong iss/aud", async () => {
      const rsaPair = await generateRsaPair();
      const ecPair = await generateEcPair();
      const secret = "hs-secret";

      const noneLower = `${encodeJsonSegment({ alg: "none", typ: "JWT" })}.${encodeJsonSegment({ sub: "evil", exp: nowSec + 60 })}.c2ln`;
      const noneUpper = `${encodeJsonSegment({ alg: "NONE", typ: "JWT" })}.${encodeJsonSegment({ sub: "evil", exp: nowSec + 60 })}.c2ln`;
      await expect(
        verifyJwt(noneLower, { algorithms: ["RS256", "HS256"], key: secret, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });
      await expect(
        verifyJwt(noneUpper, { algorithms: ["RS256", "HS256"], key: secret, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });

      const confusedToken = await signHs256Jwt(
        { alg: "HS256", typ: "JWT" },
        { sub: "attacker", exp: nowSec + 60 },
        "public-key-as-secret",
      );
      await expect(
        verifyJwt(confusedToken, {
          algorithms: ["HS256", "RS256"],
          key: rsaPair.publicKey,
          now: () => nowMs,
        }),
      ).rejects.toMatchObject({ status: 401 });

      const validRs = await signRsaJwt(
        { alg: "RS256", typ: "JWT" },
        { sub: "u1", iss: "https://good.example", aud: "app", exp: nowSec + 60 },
        rsaPair.privateKey,
      );
      const [h, , s] = validRs.split(".");
      const tampered = `${h}.${encodeJsonSegment({ sub: "admin", iss: "https://good.example", aud: "app", exp: nowSec + 60 })}.${s}`;
      await expect(
        verifyJwt(tampered, { algorithms: ["RS256"], key: rsaPair.publicKey, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });

      await expect(
        verifyJwt(validRs.slice(0, -1) + (validRs.endsWith("A") ? "B" : "A"), {
          algorithms: ["RS256"],
          key: rsaPair.publicKey,
          now: () => nowMs,
        }),
      ).rejects.toMatchObject({ status: 401 });

      const expired = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", exp: nowSec - 10 },
        secret,
      );
      await expect(
        verifyJwt(expired, { algorithms: ["HS256"], key: secret, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });

      const notYetValid = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", nbf: nowSec + 30, exp: nowSec + 120 },
        secret,
      );
      await expect(
        verifyJwt(notYetValid, { algorithms: ["HS256"], key: secret, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });

      const missingExp = await signHs256Jwt({ alg: "HS256" }, { sub: "u1" }, secret);
      await expect(
        verifyJwt(missingExp, { algorithms: ["HS256"], key: secret, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });

      const wrongClaims = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", iss: "https://evil.example", aud: "other", exp: nowSec + 60 },
        secret,
      );
      await expect(
        verifyJwt(wrongClaims, {
          algorithms: ["HS256"],
          key: secret,
          issuer: "https://good.example",
          now: () => nowMs,
        }),
      ).rejects.toMatchObject({ status: 401 });
      await expect(
        verifyJwt(wrongClaims, {
          algorithms: ["HS256"],
          key: secret,
          audience: "expected-aud",
          now: () => nowMs,
        }),
      ).rejects.toMatchObject({ status: 401 });

      const wrongCurveEs = await signEcJwt(
        { alg: "ES256" },
        { sub: "u1", exp: nowSec + 60 },
        ecPair.privateKey,
      );
      const [eh, ep] = wrongCurveEs.split(".");
      const badSigLen = `${eh}.${ep}.${base64UrlEncode(new Uint8Array(32))}`;
      await expect(
        verifyJwt(badSigLen, { algorithms: ["ES256"], key: ecPair.publicKey, now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401 });

      const critToken = await signHs256Jwt(
        { alg: "HS256", crit: ["exp"] },
        { sub: "u1", exp: nowSec + 60 },
        "secret",
      );
      await expect(
        verifyJwt(critToken, { algorithms: ["HS256"], key: "secret", now: () => nowMs }),
      ).rejects.toMatchObject({ status: 401, message: "Unsupported critical JWT header" });
    });
  });

  describe("createJwksVerifier", () => {
    it("rejects SSRF and non-HTTPS JWKS URIs eagerly with 400", () => {
      const badUris = [
        "http://auth.example.com/.well-known/jwks.json",
        "https://localhost/.well-known/jwks.json",
        "https://127.0.0.1/.well-known/jwks.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/jwks.json",
        "https://user:pass@auth.example.com/jwks.json",
        "not-a-url",
      ];
      for (const uri of badUris) {
        expect(() => createJwksVerifier({ jwksUri: uri })).toThrowError(VerdictHttpError);
        try {
          createJwksVerifier({ jwksUri: uri });
        } catch (err) {
          expect((err as VerdictHttpError).status).toBe(400);
        }
      }
    });

    it("caches JWKS, rotates on unknown kid, enforces refresh flood protection, and blocks HS256 confusion", async () => {
      let currentTime = 1_700_000_000_000;
      const nowSec = Math.floor(currentTime / 1000);
      const pair1 = await generateRsaPair();
      const pair2 = await generateRsaPair();
      const jwk1 = await exportPublicJwk(pair1.publicKey, "k1", "RS256");
      const jwk2 = await exportPublicJwk(pair2.publicKey, "k2", "RS256");

      let activeKeys: JsonWebKey[] = [jwk1];
      let fetchCount = 0;

      const fetchImpl: typeof fetch = async () => {
        fetchCount += 1;
        return new Response(JSON.stringify({ keys: activeKeys }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };

      const verifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        issuer: "https://auth.example.com",
        audience: "verdict-api",
        cacheTtlMs: 300_000,
        minRefreshIntervalMs: 10_000,
        fetchImpl,
        now: () => currentTime,
      });

      const tok1 = await signRsaJwt(
        { alg: "RS256", kid: "k1" },
        { sub: "u1", iss: "https://auth.example.com", aud: "verdict-api", exp: nowSec + 600 },
        pair1.privateKey,
      );
      expect((await verifier.verify(tok1)).payload.sub).toBe("u1");
      expect((await verifier.verify(tok1)).payload.sub).toBe("u1");
      expect(fetchCount).toBe(1);

      const tok2 = await signRsaJwt(
        { alg: "RS256", kid: "k2" },
        { sub: "u2", iss: "https://auth.example.com", aud: "verdict-api", exp: nowSec + 600 },
        pair2.privateKey,
      );
      activeKeys = [jwk1, jwk2];

      await expect(verifier.verify(tok2)).rejects.toMatchObject({ status: 401 });
      expect(fetchCount).toBe(1);

      currentTime += 10_001;
      expect((await verifier.verify(tok2)).payload.sub).toBe("u2");
      expect(fetchCount).toBe(2);

      const hsToken = await signHs256Jwt(
        { alg: "HS256", kid: "k1" },
        { sub: "attacker", iss: "https://auth.example.com", aud: "verdict-api", exp: nowSec + 600 },
        "fake-secret",
      );
      await expect(verifier.verify(hsToken)).rejects.toMatchObject({ status: 401 });
      expect(fetchCount).toBe(2);
    });

    it("deduplicates concurrent cold-start refreshes and retries immediately after cold-start failure", async () => {
      const nowMs = 1_700_000_000_000;
      const nowSec = Math.floor(nowMs / 1000);
      const pair = await generateRsaPair();
      const jwk = await exportPublicJwk(pair.publicKey, "k1", "RS256");
      const token = await signRsaJwt(
        { alg: "RS256", kid: "k1" },
        { sub: "u1", exp: nowSec + 600 },
        pair.privateKey,
      );

      let fetchCalls = 0;
      let shouldFail = true;
      const verifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        minRefreshIntervalMs: 10_000,
        now: () => nowMs,
        fetchImpl: async () => {
          fetchCalls += 1;
          await new Promise((r) => setTimeout(r, 20));
          if (shouldFail) {
            return new Response("boom", { status: 503 });
          }
          return new Response(JSON.stringify({ keys: [jwk] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        },
      });

      const failed = await Promise.allSettled([verifier.verify(token), verifier.verify(token)]);
      expect(failed[0]?.status).toBe("rejected");
      expect(failed[1]?.status).toBe("rejected");
      expect(fetchCalls).toBe(1);

      shouldFail = false;
      const ok = await Promise.all([verifier.verify(token), verifier.verify(token)]);
      expect(ok[0].payload.sub).toBe("u1");
      expect(ok[1].payload.sub).toBe("u1");
      expect(fetchCalls).toBe(2);
    });

    it("rejects oversized JWKS bodies, >64 keys, and fetch timeouts with 401", async () => {
      const nowMs = 1_700_000_000_000;
      const nowSec = Math.floor(nowMs / 1000);
      const pair = await generateRsaPair();
      const jwk = await exportPublicJwk(pair.publicKey, "k1", "RS256");
      const token = await signRsaJwt(
        { alg: "RS256", kid: "k1" },
        { sub: "u1", exp: nowSec + 600 },
        pair.privateKey,
      );

      const bigVerifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        now: () => nowMs,
        fetchImpl: async () =>
          new Response(JSON.stringify({ keys: [jwk], pad: "x".repeat(260 * 1024) }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      });
      await expect(bigVerifier.verify(token)).rejects.toMatchObject({ status: 401 });

      const manyKeysVerifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        now: () => nowMs,
        fetchImpl: async () =>
          new Response(JSON.stringify({ keys: Array.from({ length: 65 }, () => jwk) }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      });
      await expect(manyKeysVerifier.verify(token)).rejects.toMatchObject({ status: 401 });

      const timeoutVerifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        fetchTimeoutMs: 25,
        now: () => nowMs,
        fetchImpl: async (_url, init) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              reject(new Error("aborted"));
            });
          }),
      });
      await expect(timeoutVerifier.verify(token)).rejects.toMatchObject({ status: 401 });
    });
  });

  describe("createJwtActorResolver", () => {
    it("maps human and agent JWT claims including scopes/scope and tenantId/org_id", async () => {
      const secret = "actor-resolver-secret";
      const nowMs = 1_700_000_000_000;
      const nowSec = Math.floor(nowMs / 1000);

      const resolver = createJwtActorResolver({
        defaultKind: "human",
        verifier: (token) =>
          verifyJwt(token, {
            algorithms: ["HS256"],
            key: secret,
            now: () => nowMs,
          }),
      });

      const humanToken = await signHs256Jwt(
        { alg: "HS256" },
        {
          sub: "h1",
          role: "admin",
          org_id: "org-99",
          scope: "invoices:read invoices:write",
          exp: nowSec + 60,
        },
        secret,
      );
      const human = await resolver(
        new Request("http://verdict.local/me", {
          headers: { authorization: `bearer ${humanToken}` },
        }),
      );
      expect(human).toEqual({
        id: "h1",
        role: "admin",
        isActive: true,
        kind: "human",
        tenantId: "org-99",
        scopes: ["invoices:read", "invoices:write"],
      });

      const agentToken = await signHs256Jwt(
        { alg: "HS256" },
        {
          sub: "a1",
          kind: "agent",
          role: "agent",
          isActive: true,
          tenantId: "tenant-7",
          scopes: ["tickets:reply"],
          exp: nowSec + 60,
        },
        secret,
      );
      const agent = await resolver(
        new Request("http://verdict.local/me", {
          headers: { authorization: `Bearer ${agentToken}` },
        }),
      );
      expect(agent).toEqual({
        id: "a1",
        role: "agent",
        isActive: true,
        kind: "agent",
        tenantId: "tenant-7",
        scopes: ["tickets:reply"],
      });

      await expect(resolver(new Request("http://verdict.local/me"))).rejects.toMatchObject({
        status: 401,
      });
      await expect(
        resolver(
          new Request("http://verdict.local/me", {
            headers: { authorization: "Basic dXNlcjpwYXNz" },
          }),
        ),
      ).rejects.toMatchObject({ status: 401 });
    });

    it("enforces isRevoked (sync and async), requiredAmr, and requiredAcr hooks", async () => {
      const secret = "step-up-secret";
      const nowMs = 1_700_000_000_000;
      const nowSec = Math.floor(nowMs / 1000);
      const revokedJtis = new Set(["jti-revoked"]);

      const resolver = createJwtActorResolver({
        defaultKind: "human",
        verifier: (token) =>
          verifyJwt(token, {
            algorithms: ["HS256"],
            key: secret,
            now: () => nowMs,
          }),
        isRevoked: async (payload) =>
          typeof payload.jti === "string" && revokedJtis.has(payload.jti),
        requiredAmr: ["mfa", "hwk"],
        requiredAcr: ["urn:mfa:strict", "aal2"],
      });

      const validToken = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", jti: "jti-ok", amr: ["pwd", "mfa"], acr: "aal2", exp: nowSec + 60 },
        secret,
      );
      const actor = await resolver(
        new Request("http://verdict.local/admin", {
          headers: { authorization: `Bearer ${validToken}` },
        }),
      );
      expect(actor.id).toBe("u1");

      const revokedToken = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", jti: "jti-revoked", amr: ["mfa"], acr: "aal2", exp: nowSec + 60 },
        secret,
      );
      await expect(
        resolver(
          new Request("http://verdict.local/admin", {
            headers: { authorization: `Bearer ${revokedToken}` },
          }),
        ),
      ).rejects.toMatchObject({ status: 401, message: "JWT revoked" });

      const noMfaToken = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", jti: "jti-nomfa", amr: ["pwd"], acr: "aal2", exp: nowSec + 60 },
        secret,
      );
      await expect(
        resolver(
          new Request("http://verdict.local/admin", {
            headers: { authorization: `Bearer ${noMfaToken}` },
          }),
        ),
      ).rejects.toMatchObject({ status: 403, message: "MFA authentication required" });

      const weakAcrToken = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", jti: "jti-weakacr", amr: ["hwk"], acr: "aal1", exp: nowSec + 60 },
        secret,
      );
      await expect(
        resolver(
          new Request("http://verdict.local/admin", {
            headers: { authorization: `Bearer ${weakAcrToken}` },
          }),
        ),
      ).rejects.toMatchObject({ status: 403, message: "Insufficient authentication assurance" });
    });

    it("rejects missing kind without defaultKind and invalid/conflicting JWT claims (H-13)", async () => {
      const secret = "h13-secret";
      const nowMs = 1_700_000_000_000;
      const nowSec = Math.floor(nowMs / 1000);
      const resolver = createJwtActorResolver({
        verifier: (token) =>
          verifyJwt(token, {
            algorithms: ["HS256"],
            key: secret,
            now: () => nowMs,
          }),
      });

      const makeReq = async (payload: Record<string, unknown>) => {
        const token = await signHs256Jwt({ alg: "HS256" }, { exp: nowSec + 60, ...payload }, secret);
        return new Request("http://verdict.local/me", {
          headers: { authorization: `Bearer ${token}` },
        });
      };

      await expect(resolver(await makeReq({ sub: "u1" }))).rejects.toMatchObject({
        status: 401,
        message: "JWT missing valid kind claim ('human' | 'agent')",
      });
      await expect(resolver(await makeReq({ sub: "   ", kind: "human" }))).rejects.toMatchObject({
        status: 401,
      });
      await expect(resolver(await makeReq({ sub: "u1", kind: "human", role: "" }))).rejects.toMatchObject({
        status: 401,
      });
      await expect(resolver(await makeReq({ sub: "u1", kind: "human", role: 123 }))).rejects.toMatchObject({
        status: 401,
      });
      await expect(
        resolver(await makeReq({ sub: "u1", kind: "human", tenantId: "t1", org_id: "t2" })),
      ).rejects.toMatchObject({ status: 401 });
      await expect(
        resolver(await makeReq({ sub: "u1", kind: "human", tenantId: "  " })),
      ).rejects.toMatchObject({ status: 401 });
      await expect(
        resolver(await makeReq({ sub: "u1", kind: "human", scope: ["not-a-string"] })),
      ).rejects.toMatchObject({ status: 401 });
    });
  });

  describe("H-14 JWKS hardening, API key NaN expiry, and direct approval TTL/self-approval", () => {
    it("enforces hard JWKS cache expiry, multi-alg duplicate kids, option validation, and body cancellation", async () => {
      expect(() =>
        createJwksVerifier({
          jwksUri: "https://auth.example.com/.well-known/jwks.json",
          cacheTtlMs: 0,
        }),
      ).toThrowError(expect.objectContaining({ status: 400 }));
      expect(() =>
        createJwksVerifier({
          jwksUri: "https://auth.example.com/.well-known/jwks.json",
          maxStaleMs: -1,
        }),
      ).toThrowError(expect.objectContaining({ status: 400 }));
      expect(() =>
        createJwksVerifier({
          jwksUri: "https://auth.example.com/.well-known/jwks.json",
          fetchTimeoutMs: Number.NaN,
        }),
      ).toThrowError(expect.objectContaining({ status: 400 }));
      expect(() =>
        createJwksVerifier({
          jwksUri: "https://auth.example.com/.well-known/jwks.json",
          minRefreshIntervalMs: -5,
        }),
      ).toThrowError(expect.objectContaining({ status: 400 }));

      let nowMs = 1_700_000_000_000;
      const nowSec = Math.floor(nowMs / 1000);
      const rsaPair = await generateRsaPair();
      const ecPair = await generateEcPair();
      const rsaJwk = await exportPublicJwk(rsaPair.publicKey, "shared-kid", "RS256");
      const ecJwk = await exportPublicJwk(ecPair.publicKey, "shared-kid", "ES256");
      const rsaToken = await signRsaJwt(
        { alg: "RS256", kid: "shared-kid" },
        { sub: "rsa-user", exp: nowSec + 3600 },
        rsaPair.privateKey,
      );
      const ecToken = await signEcJwt(
        { alg: "ES256", kid: "shared-kid" },
        { sub: "ec-user", exp: nowSec + 3600 },
        ecPair.privateKey,
      );

      let failRefresh = false;
      const verifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        cacheTtlMs: 1_000,
        minRefreshIntervalMs: 5_000,
        maxStaleMs: 0,
        now: () => nowMs,
        fetchImpl: async () => {
          if (failRefresh) {
            return new Response("down", { status: 503 });
          }
          return new Response(JSON.stringify({ keys: [rsaJwk, ecJwk] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        },
      });

      expect((await verifier.verify(rsaToken)).payload.sub).toBe("rsa-user");
      expect((await verifier.verify(ecToken)).payload.sub).toBe("ec-user");

      nowMs += 1_500;
      await expect(verifier.verify(rsaToken)).rejects.toMatchObject({
        status: 401,
        message: "JWKS cache expired",
      });

      nowMs += 10_000;
      failRefresh = true;
      await expect(verifier.verify(rsaToken)).rejects.toMatchObject({ status: 401 });

      let cancelled = false;
      const cancelVerifier = createJwksVerifier({
        jwksUri: "https://auth.example.com/.well-known/jwks.json",
        now: () => nowMs,
        fetchImpl: async () => {
          const stream = new ReadableStream<Uint8Array>({
            cancel() {
              cancelled = true;
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "content-length": String(1024 * 1024) },
          });
        },
      });
      await expect(cancelVerifier.verify(rsaToken)).rejects.toMatchObject({ status: 401 });
      expect(cancelled).toBe(true);
    });

    it("fails closed on non-finite clocks, non-string aud entries, and >32 Stripe v1 candidates", async () => {
      const secret = "h14-clock-secret";
      const token = await signHs256Jwt(
        { alg: "HS256" },
        { sub: "u1", aud: ["api", 123], exp: 1_700_000_600 },
        secret,
      );
      await expect(
        verifyJwt(token, {
          algorithms: ["HS256"],
          key: secret,
          audience: "api",
          now: () => 1_700_000_000_000,
        }),
      ).rejects.toMatchObject({ status: 401, message: "Invalid JWT audience" });

      await expect(
        verifyJwt(token, {
          algorithms: ["HS256"],
          key: secret,
          now: () => Number.NaN,
        }),
      ).rejects.toMatchObject({ status: 401 });

      const sig = await signHmacWebhook('{"a":1}', secret, { timestamp: 1_700_000_000 });
      expect(
        await verifyHmacWebhook({
          payload: '{"a":1}',
          signature: sig,
          secret,
          timestamp: 1_700_000_000,
          now: () => Number.NaN,
        }),
      ).toBe(false);

      expect(
        await verifyStripeStyleWebhook({
          payload: '{"a":1}',
          header: `t=1700000000,v1=${sig}`,
          secret,
          now: () => Number.NaN,
        }),
      ).toEqual({ ok: false });

      const manySigs = Array.from({ length: 33 }, (_, i) => `v1=${i.toString(16).padStart(64, "0")}`).join(",");
      expect(
        await verifyStripeStyleWebhook({
          payload: '{"a":1}',
          header: `t=1700000000,${manySigs}`,
          secret,
          now: () => 1_700_000_000_000,
        }),
      ).toEqual({ ok: false });
    });

    it("fails closed on NaN API key expiry and non-finite clock", async () => {
      const key = "vrd_test_key";
      const keyHash = await hashApiKey(key);
      const actor = { id: "a1", role: "user", isActive: true, kind: "human" as const };
      const nanExpResolver = createApiKeyActorResolver({
        lookupByHash: async (h) => (h === keyHash ? { actor, expiresAt: Number.NaN } : null),
        now: () => 1_700_000_000_000,
      });
      await expect(
        nanExpResolver(new Request("http://verdict.local/x", { headers: { "x-api-key": key } })),
      ).rejects.toMatchObject({ status: 401 });

      const nanClockResolver = createApiKeyActorResolver({
        lookupByHash: async (h) => (h === keyHash ? { actor } : null),
        now: () => Number.NaN,
      });
      await expect(
        nanClockResolver(new Request("http://verdict.local/x", { headers: { "x-api-key": key } })),
      ).rejects.toMatchObject({ status: 401 });
    });

    it("enforces default maxTtlSeconds, normalized self-approval, and rejects getters/symbols directly in verifyApprovalToken", async () => {
      const secret = "direct-approval-secret";
      const nowMs = 1_700_000_000_000;
      const now = () => nowMs;
      const longToken = await signApprovalToken(
        {
          endpoint: "transfer",
          actorId: "agent-1",
          args: { amount: 10 },
          approverId: "human-1",
          ttlSeconds: 3601,
          now,
        },
        secret,
      );
      expect(
        await verifyApprovalToken(
          longToken,
          { endpoint: "transfer", actorId: "agent-1", args: { amount: 10 } },
          { secret, now },
        ),
      ).toEqual({ ok: false, reason: "ttl_exceeded" });
      expect(
        await verifyApprovalToken(
          longToken,
          { endpoint: "transfer", actorId: "agent-1", args: { amount: 10 } },
          { secret, now, maxTtlSeconds: null },
        ),
      ).toMatchObject({ ok: true });

      const caseSelfToken = await signApprovalToken(
        {
          endpoint: "transfer",
          actorId: "Human-1",
          args: { amount: 10 },
          approverId: " human-1 ",
          now,
        },
        secret,
      );
      expect(
        await verifyApprovalToken(
          caseSelfToken,
          { endpoint: "transfer", actorId: "Human-1", args: { amount: 10 } },
          { secret, now },
        ),
      ).toEqual({ ok: false, reason: "self_approval_forbidden" });

      const withGetter: Record<string, unknown> = {};
      Object.defineProperty(withGetter, "amount", { enumerable: true, get: () => 10 });
      await expect(computeApprovalArgsHash(withGetter)).rejects.toMatchObject({ status: 400 });

      const withSymbol = { amount: 10, [Symbol("secret")]: true } as unknown as Record<string, unknown>;
      await expect(computeApprovalArgsHash(withSymbol)).rejects.toMatchObject({ status: 400 });
    });
  });

  describe("approval tokens & stores", () => {
    it("computes canonical args hash independent of key order", async () => {
      const h1 = await computeApprovalArgsHash({ b: 2, a: 1 });
      const h2 = await computeApprovalArgsHash({ a: 1, b: 2 });
      const h3 = await computeApprovalArgsHash({ a: 1, b: 3 });
      expect(h1).toMatch(/^[0-9a-f]{64}$/);
      expect(h1).toBe(h2);
      expect(h1).not.toBe(h3);
    });

    it("signs, verifies, and consumes HMAC approval tokens with single-use replay protection", async () => {
      const secret = "super-secret-approval-key";
      let nowMs = 1_700_000_000_000;
      const now = () => nowMs;
      const store = createApprovalStore(now);
      const token = await signApprovalToken(
        {
          endpoint: "handleTicket",
          actorId: "agent-1",
          args: { ticketId: "t1", amount: 500 },
          approverId: "human-1",
          ttlSeconds: 120,
          now,
        },
        secret,
      );
      expect(token.startsWith("vrd_appr_v1.")).toBe(true);

      const first = await verifyApprovalToken(
        token,
        { endpoint: "handleTicket", actorId: "agent-1", args: { amount: 500, ticketId: "t1" } },
        { secret, store, now, maxTtlSeconds: 300 },
      );
      expect(first.ok).toBe(true);
      if (first.ok) {
        expect(first.payload.approverId).toBe("human-1");
        expect(first.payload.approverKind).toBe("human");
      }

      const replay = await verifyApprovalToken(
        token,
        { endpoint: "handleTicket", actorId: "agent-1", args: { ticketId: "t1", amount: 500 } },
        { secret, store, now },
      );
      expect(replay).toEqual({ ok: false, reason: "replay" });

      const verifier = createHmacApprovalVerifier({ secret, now });
      const token2 = await signApprovalToken(
        {
          endpoint: "handleTicket",
          actorId: "agent-1",
          args: { ticketId: "t2", amount: 100 },
          approverId: "human-1",
          now,
        },
        secret,
      );
      const actor = { id: "agent-1", role: "agent", isActive: true, kind: "agent" as const };
      expect(
        await verifier({ endpoint: "handleTicket", actor, token: token2, args: { ticketId: "t2", amount: 100 } }),
      ).toBe(true);
      expect(
        await verifier({ endpoint: "handleTicket", actor, token: token2, args: { ticketId: "t2", amount: 100 } }),
      ).toBe(false);
    });

    it("supports SQLite and Postgres approval replay stores", async () => {
      let nowMs = 1_700_000_000_000;
      const sqliteStore = createSqliteApprovalStore(":memory:", { now: () => nowMs });
      try {
        expect(sqliteStore.consume("", nowMs + 10_000)).toBe(false);
        expect(sqliteStore.consume("jti-1", Number.NaN)).toBe(false);
        expect(sqliteStore.consume("jti-1", nowMs + 1000)).toBe(true);
        expect(sqliteStore.consume("jti-1", nowMs + 1000)).toBe(false);
        nowMs += 1000;
        expect(sqliteStore.consume("jti-1", nowMs + 5000)).toBe(true);
      } finally {
        sqliteStore.close();
      }

      const pgRows = new Map<string, number>();
      const executedSql: string[] = [];
      const mockPg: PgQueryable = {
        async query<R extends Record<string, unknown>>(sql: string, params: readonly unknown[] = []) {
          executedSql.push(sql);
          if (sql.startsWith("DELETE ")) {
            const cutoff = Number(params[0]);
            for (const [k, exp] of pgRows) {
              if (exp <= cutoff) pgRows.delete(k);
            }
            return { rows: [] as R[] };
          }
          if (sql.startsWith("INSERT ")) {
            const jti = String(params[0]);
            const exp = Number(params[1]);
            const nowCutoff = params[2] !== undefined ? Number(params[2]) : undefined;
            const existingExp = pgRows.get(jti);
            if (existingExp !== undefined) {
              if (nowCutoff !== undefined && existingExp <= nowCutoff) {
                pgRows.set(jti, exp);
                return { rows: [{ jti } as unknown as R] };
              }
              return { rows: [] as R[] };
            }
            pgRows.set(jti, exp);
            return { rows: [{ jti } as unknown as R] };
          }
          return { rows: [] as R[] };
        },
      };

      const pgStore = createPostgresApprovalStore(mockPg, { now: () => nowMs, schema: "public" });
      expect(await pgStore.consume("", nowMs + 10_000)).toBe(false);
      expect(await pgStore.consume("pg-jti-1", Number.POSITIVE_INFINITY)).toBe(false);
      expect(await pgStore.consume("pg-jti-1", nowMs + 1000.5)).toBe(false);
      expect(await pgStore.consume("x".repeat(257), nowMs + 10_000)).toBe(false);
      expect(await pgStore.consume("pg-jti-1", nowMs + 1000)).toBe(true);
      expect(await pgStore.consume("pg-jti-1", nowMs + 1000)).toBe(false);
      nowMs += 1000;
      expect(await pgStore.consume("pg-jti-1", nowMs + 5000)).toBe(true);
      expect(executedSql.some((s) => s.includes("CREATE INDEX IF NOT EXISTS") && s.includes('"expires_at"'))).toBe(true);
    });

    it("rejects non-JSON / lossy / circular / toJSON inputs in computeApprovalArgsHash", async () => {
      await expect(computeApprovalArgsHash({ amount: 1n })).rejects.toMatchObject({ status: 400 });
      await expect(computeApprovalArgsHash({ s: new Set(["a"]) })).rejects.toMatchObject({ status: 400 });
      await expect(computeApprovalArgsHash({ m: new Map([["a", 1]]) })).rejects.toMatchObject({ status: 400 });
      await expect(computeApprovalArgsHash({ n: Number.NaN })).rejects.toMatchObject({ status: 400 });
      await expect(computeApprovalArgsHash({ n: Number.POSITIVE_INFINITY })).rejects.toMatchObject({ status: 400 });
      await expect(computeApprovalArgsHash({ arr: [undefined] })).rejects.toMatchObject({ status: 400 });
      await expect(
        computeApprovalArgsHash({ toJSON: () => "spoof", amount: 999999 }),
      ).rejects.toMatchObject({ status: 400 });

      const circular: Record<string, unknown> = { a: 1 };
      circular["self"] = circular;
      await expect(computeApprovalArgsHash(circular)).rejects.toMatchObject({ status: 400 });

      // -0 normalizes to 0 and undefined object properties are omitted cleanly
      const hNegZero = await computeApprovalArgsHash({ n: -0, opt: undefined });
      const hZero = await computeApprovalArgsHash({ n: 0 });
      expect(hNegZero).toBe(hZero);
    });

    it("enforces finite clock, default maxTtlSeconds (3600), max jti length (256), and expires_at index", async () => {
      const secret = "round3-approval-secret";
      const nowMs = 1_700_000_000_000;
      const now = () => nowMs;

      const shortToken = await signApprovalToken(
        {
          endpoint: "refund",
          actorId: "agent-1",
          args: { id: "1" },
          approverId: "human-1",
          ttlSeconds: 60,
          now,
        },
        secret,
      );
      expect(
        await verifyApprovalToken(
          shortToken,
          { endpoint: "refund", actorId: "agent-1", args: { id: "1" } },
          { secret, now: () => Number.NaN },
        ),
      ).toEqual({ ok: false, reason: "invalid_clock" });

      // Exact exp + skew boundary rejected
      expect(
        await verifyApprovalToken(
          shortToken,
          { endpoint: "refund", actorId: "agent-1", args: { id: "1" } },
          { secret, now: () => nowMs + (60 + 5) * 1000 },
        ),
      ).toEqual({ ok: false, reason: "expired" });

      // Default maxTtlSeconds (3600) in createHmacApprovalVerifier rejects TTL > 3600
      const longToken = await signApprovalToken(
        {
          endpoint: "refund",
          actorId: "agent-1",
          args: { id: "1" },
          approverId: "human-1",
          ttlSeconds: 3601,
          now,
        },
        secret,
      );
      const defaultVerifier = createHmacApprovalVerifier({ secret, now });
      const actor = { id: "agent-1", role: "agent", isActive: true, kind: "agent" as const };
      expect(
        await defaultVerifier({ endpoint: "refund", actor, token: longToken, args: { id: "1" } }),
      ).toBe(false);

      // jti > 256 rejected by signer and stores
      await expect(
        signApprovalToken(
          {
            endpoint: "refund",
            actorId: "agent-1",
            args: { id: "1" },
            approverId: "human-1",
            jti: "j".repeat(257),
            now,
          },
          secret,
        ),
      ).rejects.toMatchObject({ status: 400 });

      const memStore = createApprovalStore(now);
      expect(memStore.consume("j".repeat(257), nowMs + 10_000)).toBe(false);
      expect(memStore.consume("jti-float", nowMs + 1000.5)).toBe(false);

      const sqliteDb = new DatabaseSync(":memory:");
      const sqliteStore = createSqliteApprovalStore(sqliteDb, { now });
      try {
        expect(sqliteStore.consume("j".repeat(257), nowMs + 10_000)).toBe(false);
        expect(sqliteStore.consume("jti-float", nowMs + 1000.5)).toBe(false);
        const idxRows = sqliteDb
          .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'verdict_approval_tokens'")
          .all() as Array<{ name: string }>;
        expect(idxRows.some((r) => r.name.includes("expires_at"))).toBe(true);
      } finally {
        sqliteStore.close();
        sqliteDb.close();
      }
    });
  });
});
