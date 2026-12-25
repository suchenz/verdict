import {
  VerdictHttpError,
  canonicalJson,
  createApprovalStore,
  isBlockedHostname,
  type ApprovalStore,
  type ApprovalVerificationRequest,
  type ApprovalVerifier,
  type AuthUser,
} from "./index.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function getSubtle(): SubtleCrypto {
  return globalThis.crypto.subtle;
}

function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function toRawBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  return typeof input === "string" ? utf8Encode(input) : toArrayBufferBytes(input);
}

function concatBytes(
  a: Uint8Array,
  b: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function utf8Encode(value: string): Uint8Array<ArrayBuffer> {
  return toArrayBufferBytes(textEncoder.encode(value));
}

function utf8Decode(bytes: Uint8Array): string | null {
  try {
    return textDecoder.decode(bytes);
  } catch {
    return null;
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const byte = bytes[i] ?? 0;
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i / 2] = Number.parseInt(hex.slice(i, i + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array<ArrayBuffer> | null {
  if (
    value.length === 0 ||
    value.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(value)
  ) {
    return null;
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  if (bytesToBase64(out) !== value) {
    return null;
  }
  return out;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> | null {
  if (
    value.length === 0 ||
    value.length % 4 === 1 ||
    !/^[A-Za-z0-9\-_]+$/.test(value)
  ) {
    return null;
  }
  const padLen = (4 - (value.length % 4)) % 4;
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat(padLen);
  return base64ToBytes(padded);
}

function encodeSignature(bytes: Uint8Array, encoding: SignatureEncoding): string {
  if (encoding === "base64") {
    return bytesToBase64(bytes);
  }
  if (encoding === "base64url") {
    return bytesToBase64Url(bytes);
  }
  return bytesToHex(bytes);
}

function decodeSignature(
  signature: string,
  encoding: SignatureEncoding,
): Uint8Array<ArrayBuffer> | null {
  if (signature.length === 0) {
    return null;
  }
  if (encoding === "base64") {
    return base64ToBytes(signature);
  }
  if (encoding === "base64url") {
    return base64UrlToBytes(signature);
  }
  return hexToBytes(signature);
}

async function computeHmac(
  algorithm: HmacAlgorithm,
  secretBytes: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await getSubtle().importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: algorithm },
    false,
    ["sign"],
  );
  const sig = await getSubtle().sign("HMAC", key, data);
  return new Uint8Array(sig);
}

function buildWebhookMessage(
  payload: string | Uint8Array,
  timestamp?: number,
): Uint8Array<ArrayBuffer> {
  const payloadBytes = toRawBytes(payload);
  if (timestamp === undefined) {
    return payloadBytes;
  }
  return concatBytes(utf8Encode(`${timestamp}.`), payloadBytes);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return typeof CryptoKey !== "undefined" && value instanceof CryptoKey;
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.get("authorization");
  if (authHeader === null) {
    return null;
  }
  const trimmed = authHeader.trim();
  if (trimmed.length < 7 || trimmed.slice(0, 7).toLowerCase() !== "bearer ") {
    return null;
  }
  const token = trimmed.slice(7).trim();
  if (token.length === 0 || /\s/.test(token)) {
    return null;
  }
  return token;
}

export type HmacAlgorithm = "SHA-256" | "SHA-384" | "SHA-512";
export type SignatureEncoding = "hex" | "base64" | "base64url";

export interface SignHmacWebhookOptions {
  algorithm?: HmacAlgorithm;
  encoding?: SignatureEncoding;
  timestamp?: number;
}

export async function signHmacWebhook(
  payload: string | Uint8Array,
  secret: string | Uint8Array,
  options?: SignHmacWebhookOptions,
): Promise<string> {
  const secretBytes = toRawBytes(secret);
  if (secretBytes.byteLength === 0) {
    throw new VerdictHttpError(500, "Webhook secret must be non-empty");
  }
  const algorithm = options?.algorithm ?? "SHA-256";
  const encoding = options?.encoding ?? "hex";
  const message = buildWebhookMessage(payload, options?.timestamp);
  const mac = await computeHmac(algorithm, secretBytes, message);
  return encodeSignature(mac, encoding);
}

export interface VerifyHmacWebhookOptions {
  payload: string | Uint8Array;
  signature: string;
  secret: string | Uint8Array;
  algorithm?: HmacAlgorithm;
  encoding?: SignatureEncoding;
  prefix?: string;
  timestamp?: number;
  toleranceSec?: number;
  now?: () => number;
}

export async function verifyHmacWebhook(
  options: VerifyHmacWebhookOptions,
): Promise<boolean> {
  const secretBytes = toRawBytes(options.secret);
  if (secretBytes.byteLength === 0 || options.signature.length === 0) {
    return false;
  }
  let rawSignature = options.signature;
  if (options.prefix !== undefined) {
    if (!rawSignature.startsWith(options.prefix)) {
      return false;
    }
    rawSignature = rawSignature.slice(options.prefix.length);
  }
  const encoding = options.encoding ?? "hex";
  const providedBytes = decodeSignature(rawSignature, encoding);
  if (providedBytes === null || providedBytes.byteLength === 0) {
    return false;
  }
  if (options.timestamp !== undefined) {
    const toleranceSec = options.toleranceSec ?? 300;
    const now = options.now ?? Date.now;
    if (
      typeof options.timestamp !== "number" ||
      !Number.isFinite(options.timestamp) ||
      !Number.isInteger(options.timestamp) ||
      !Number.isFinite(toleranceSec) ||
      toleranceSec < 0
    ) {
      return false;
    }
    const nowMs = now();
    if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
      return false;
    }
    const nowSec = Math.floor(nowMs / 1000);
    if (Math.abs(nowSec - options.timestamp) > toleranceSec) {
      return false;
    }
  }
  const algorithm = options.algorithm ?? "SHA-256";
  const message = buildWebhookMessage(options.payload, options.timestamp);
  const expectedBytes = await computeHmac(algorithm, secretBytes, message);
  return timingSafeEqualBytes(providedBytes, expectedBytes);
}

export interface VerifyStripeStyleWebhookOptions {
  payload: string | Uint8Array;
  header: string;
  secret: string | Uint8Array;
  toleranceSec?: number;
  now?: () => number;
}

export async function verifyStripeStyleWebhook(
  options: VerifyStripeStyleWebhookOptions,
): Promise<{ ok: boolean; timestamp?: number }> {
  const secretBytes = toRawBytes(options.secret);
  const toleranceSec = options.toleranceSec ?? 300;
  if (
    secretBytes.byteLength === 0 ||
    options.header.length === 0 ||
    !Number.isFinite(toleranceSec) ||
    toleranceSec < 0
  ) {
    return { ok: false };
  }
  let timestamp: number | undefined;
  const v1Signatures: string[] = [];
  for (const part of options.header.split(",")) {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (key === "t") {
      if (!/^\d+$/.test(value)) {
        return { ok: false };
      }
      const parsed = Number(value);
      if (!Number.isSafeInteger(parsed)) {
        return { ok: false };
      }
      if (timestamp !== undefined && timestamp !== parsed) {
        return { ok: false };
      }
      timestamp = parsed;
    } else if (key === "v1" && value.length > 0) {
      if (v1Signatures.length >= 32) {
        return { ok: false };
      }
      v1Signatures.push(value);
    }
  }
  if (timestamp === undefined || v1Signatures.length === 0) {
    return { ok: false };
  }
  const now = options.now ?? Date.now;
  const nowMs = now();
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    return { ok: false };
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false };
  }
  const message = buildWebhookMessage(options.payload, timestamp);
  const expectedBytes = await computeHmac("SHA-256", secretBytes, message);
  let matchedMask = 0;
  for (const candidate of v1Signatures) {
    const candidateBytes = hexToBytes(candidate);
    if (candidateBytes !== null && candidateBytes.byteLength > 0) {
      const equal = timingSafeEqualBytes(candidateBytes, expectedBytes);
      matchedMask |= equal ? 1 : 0;
    }
  }
  const matched = matchedMask === 1;
  return matched ? { ok: true, timestamp } : { ok: false };
}

export interface ApiKeyHashOptions {
  pepper?: string | Uint8Array;
}

export async function hashApiKey(
  rawKey: string,
  options?: ApiKeyHashOptions,
): Promise<string> {
  if (rawKey.length === 0) {
    throw new VerdictHttpError(400, "API key must be non-empty");
  }
  const data = utf8Encode(rawKey);
  if (options?.pepper !== undefined) {
    const pepperBytes = toRawBytes(options.pepper);
    if (pepperBytes.byteLength === 0) {
      throw new VerdictHttpError(500, "API key pepper must be non-empty when provided");
    }
    const mac = await computeHmac("SHA-256", pepperBytes, data);
    return bytesToHex(mac);
  }
  const digest = await getSubtle().digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

export async function verifyApiKeyHash(
  rawKey: string,
  expectedHashHex: string,
  options?: ApiKeyHashOptions,
): Promise<boolean> {
  if (rawKey.length === 0 || expectedHashHex.length === 0) {
    return false;
  }
  const expectedBytes = hexToBytes(expectedHashHex);
  if (expectedBytes === null || expectedBytes.byteLength === 0) {
    return false;
  }
  const actualHex = await hashApiKey(rawKey, options);
  const actualBytes = hexToBytes(actualHex);
  if (actualBytes === null) {
    return false;
  }
  return timingSafeEqualBytes(actualBytes, expectedBytes);
}

export interface ApiKeyRecord {
  actor: AuthUser;
  expiresAt?: number;
  revoked?: boolean;
}

export interface ApiKeyActorResolverOptions {
  lookupByHash: (
    keyHash: string,
  ) => ApiKeyRecord | null | undefined | Promise<ApiKeyRecord | null | undefined>;
  pepper?: string | Uint8Array;
  headerName?: string;
  allowBearer?: boolean;
  requiredPrefix?: string;
  now?: () => number;
}

export function createApiKeyActorResolver(
  options: ApiKeyActorResolverOptions,
): (req: Request) => Promise<AuthUser> {
  const headerName = options.headerName ?? "x-api-key";
  const allowBearer = options.allowBearer ?? true;
  const now = options.now ?? Date.now;

  return async (req: Request): Promise<AuthUser> => {
    const headerValue = req.headers.get(headerName);
    let rawKey: string | null;
    if (headerValue !== null) {
      const trimmed = headerValue.trim();
      rawKey = trimmed.length > 0 ? trimmed : null;
    } else if (allowBearer) {
      rawKey = extractBearerToken(req);
    } else {
      rawKey = null;
    }
    if (rawKey === null || rawKey.length === 0) {
      throw new VerdictHttpError(401, "Missing or invalid API key");
    }
    if (
      options.requiredPrefix !== undefined &&
      !rawKey.startsWith(options.requiredPrefix)
    ) {
      throw new VerdictHttpError(401, "Missing or invalid API key");
    }
    const keyHash = await hashApiKey(
      rawKey,
      options.pepper !== undefined ? { pepper: options.pepper } : undefined,
    );
    const record = await options.lookupByHash(keyHash);
    const nowMs = now();
    if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
      throw new VerdictHttpError(401, "Missing or invalid API key");
    }
    if (
      record === null ||
      record === undefined ||
      record.revoked === true ||
      (record.expiresAt !== undefined &&
        (typeof record.expiresAt !== "number" ||
          !Number.isFinite(record.expiresAt) ||
          nowMs >= record.expiresAt))
    ) {
      throw new VerdictHttpError(401, "Missing or invalid API key");
    }
    return record.actor;
  };
}

export type JwtAlgorithm = "RS256" | "ES256" | "HS256";

export interface JwtHeader {
  alg: string;
  typ?: string;
  kid?: string;
  [key: string]: unknown;
}

export interface JwtPayload {
  sub?: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  [key: string]: unknown;
}

export interface VerifiedJwt {
  header: JwtHeader;
  payload: JwtPayload;
}

export interface VerifyJwtOptions {
  algorithms: readonly JwtAlgorithm[];
  key?: CryptoKey | string | Uint8Array;
  resolveKey?: (
    header: JwtHeader,
  ) =>
    | CryptoKey
    | string
    | Uint8Array
    | null
    | undefined
    | Promise<CryptoKey | string | Uint8Array | null | undefined>;
  issuer?: string;
  audience?: string | readonly string[];
  clockSkewSec?: number;
  requireExp?: boolean;
  now?: () => number;
}

function decodeJwtJsonSegment(segment: string): Record<string, unknown> | null {
  const bytes = base64UrlToBytes(segment);
  if (bytes === null) {
    return null;
  }
  const text = utf8Decode(bytes);
  if (text === null) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  return isPlainObject(parsed) ? parsed : null;
}

async function verifyJwtSignature(
  alg: JwtAlgorithm,
  resolvedKey: CryptoKey | string | Uint8Array,
  signingInput: Uint8Array<ArrayBuffer>,
  signatureBytes: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  if (alg === "HS256") {
    if (typeof resolvedKey === "string" || resolvedKey instanceof Uint8Array) {
      const secretBytes = toRawBytes(resolvedKey);
      if (secretBytes.byteLength === 0) {
        return false;
      }
      const expected = await computeHmac("SHA-256", secretBytes, signingInput);
      return timingSafeEqualBytes(signatureBytes, expected);
    }
    if (!isCryptoKey(resolvedKey) || resolvedKey.algorithm.name !== "HMAC") {
      return false;
    }
    const hmacAlgo = resolvedKey.algorithm as HmacKeyAlgorithm;
    if (hmacAlgo.hash?.name !== "SHA-256") {
      return false;
    }
    try {
      if (resolvedKey.usages.includes("sign")) {
        const expected = await getSubtle().sign("HMAC", resolvedKey, signingInput);
        return timingSafeEqualBytes(signatureBytes, new Uint8Array(expected));
      }
      if (resolvedKey.usages.includes("verify")) {
        return await getSubtle().verify(
          "HMAC",
          resolvedKey,
          signatureBytes,
          signingInput,
        );
      }
      return false;
    } catch {
      return false;
    }
  }
  if (!isCryptoKey(resolvedKey)) {
    return false;
  }
  if (alg === "RS256") {
    if (resolvedKey.algorithm.name !== "RSASSA-PKCS1-v1_5") {
      return false;
    }
    const rsaAlgo = resolvedKey.algorithm as RsaHashedKeyAlgorithm;
    if (rsaAlgo.hash?.name !== "SHA-256") {
      return false;
    }
    if (!resolvedKey.usages.includes("verify")) {
      return false;
    }
    try {
      return await getSubtle().verify(
        "RSASSA-PKCS1-v1_5",
        resolvedKey,
        signatureBytes,
        signingInput,
      );
    } catch {
      return false;
    }
  }
  if (resolvedKey.algorithm.name !== "ECDSA") {
    return false;
  }
  const ecAlgo = resolvedKey.algorithm as EcKeyAlgorithm;
  if (ecAlgo.namedCurve !== "P-256" || signatureBytes.byteLength !== 64) {
    return false;
  }
  if (!resolvedKey.usages.includes("verify")) {
    return false;
  }
  try {
    return await getSubtle().verify(
      { name: "ECDSA", hash: "SHA-256" },
      resolvedKey,
      signatureBytes,
      signingInput,
    );
  } catch {
    return false;
  }
}

export async function verifyJwt(
  token: string,
  options: VerifyJwtOptions,
): Promise<VerifiedJwt> {
  const segments = token.split(".");
  if (segments.length !== 3) {
    throw new VerdictHttpError(401, "Invalid JWT format");
  }
  const [headerSeg, payloadSeg, sigSeg] = segments;
  if (
    headerSeg === undefined ||
    payloadSeg === undefined ||
    sigSeg === undefined ||
    headerSeg.length === 0 ||
    payloadSeg.length === 0 ||
    sigSeg.length === 0
  ) {
    throw new VerdictHttpError(401, "Invalid JWT format");
  }
  const rawHeader = decodeJwtJsonSegment(headerSeg);
  const rawPayload = decodeJwtJsonSegment(payloadSeg);
  if (rawHeader === null || rawPayload === null) {
    throw new VerdictHttpError(401, "Invalid JWT encoding");
  }
  if (rawHeader["crit"] !== undefined) {
    throw new VerdictHttpError(401, "Unsupported critical JWT header");
  }
  const algValue = rawHeader["alg"];
  if (typeof algValue !== "string" || algValue.toLowerCase() === "none") {
    throw new VerdictHttpError(401, "Disallowed JWT algorithm");
  }
  if (!options.algorithms.includes(algValue as JwtAlgorithm)) {
    throw new VerdictHttpError(401, "Disallowed JWT algorithm");
  }
  const alg = algValue as JwtAlgorithm;
  const header = rawHeader as JwtHeader;
  const payload = rawPayload as JwtPayload;
  const resolvedKey = options.resolveKey
    ? await options.resolveKey(header)
    : options.key;
  if (resolvedKey === null || resolvedKey === undefined) {
    throw new VerdictHttpError(401, "JWT verification key not found");
  }
  const signatureBytes = base64UrlToBytes(sigSeg);
  if (signatureBytes === null) {
    throw new VerdictHttpError(401, "Invalid JWT signature encoding");
  }
  const signingInput = utf8Encode(`${headerSeg}.${payloadSeg}`);
  const valid = await verifyJwtSignature(
    alg,
    resolvedKey,
    signingInput,
    signatureBytes,
  );
  if (!valid) {
    throw new VerdictHttpError(401, "Invalid JWT signature");
  }
  const now = options.now ?? Date.now;
  const nowMs = now();
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    throw new VerdictHttpError(401, "Invalid clock");
  }
  const nowSec = Math.floor(nowMs / 1000);
  const skew = options.clockSkewSec ?? 5;
  if (!Number.isFinite(skew) || skew < 0) {
    throw new VerdictHttpError(400, "Invalid clock skew");
  }
  const exp = payload["exp"];
  if (options.requireExp !== false) {
    if (typeof exp !== "number" || !Number.isFinite(exp)) {
      throw new VerdictHttpError(401, "JWT missing exp claim");
    }
  }
  if (
    exp !== undefined &&
    (typeof exp !== "number" || !Number.isFinite(exp) || nowSec >= exp + skew)
  ) {
    throw new VerdictHttpError(401, "JWT expired");
  }
  const nbf = payload["nbf"];
  if (
    nbf !== undefined &&
    (typeof nbf !== "number" || !Number.isFinite(nbf) || nowSec + skew < nbf)
  ) {
    throw new VerdictHttpError(401, "JWT not yet valid");
  }
  if (options.issuer !== undefined && payload["iss"] !== options.issuer) {
    throw new VerdictHttpError(401, "Invalid JWT issuer");
  }
  if (options.audience !== undefined) {
    const expected =
      typeof options.audience === "string"
        ? [options.audience]
        : options.audience;
    const aud = payload["aud"];
    const matched =
      typeof aud === "string"
        ? expected.includes(aud)
        : Array.isArray(aud)
          ? aud.every((entry) => typeof entry === "string") &&
            aud.some((entry) => expected.includes(entry))
          : false;
    if (!matched) {
      throw new VerdictHttpError(401, "Invalid JWT audience");
    }
  }
  return { header, payload };
}

export interface JwksVerifierOptions {
  jwksUri: string;
  issuer?: string;
  audience?: string | readonly string[];
  algorithms?: readonly ("RS256" | "ES256")[];
  cacheTtlMs?: number;
  minRefreshIntervalMs?: number;
  fetchTimeoutMs?: number;
  maxStaleMs?: number;
  clockSkewSec?: number;
  requireExp?: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

const MAX_JWKS_BYTES = 256 * 1024;
const MAX_JWKS_KEYS = 64;

async function readJwksBodyText(res: Response): Promise<string> {
  const contentLengthHeader = res.headers?.get?.("content-length");
  if (contentLengthHeader !== null && contentLengthHeader !== undefined) {
    const trimmed = contentLengthHeader.trim();
    if (/^\d+$/.test(trimmed)) {
      const declared = Number.parseInt(trimmed, 10);
      if (declared > MAX_JWKS_BYTES) {
        await res.body?.cancel().catch(() => undefined);
        throw new VerdictHttpError(401, "JWKS response exceeds size limit");
      }
    }
  }

  if (res.body !== null && res.body !== undefined && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value !== undefined) {
          total += value.byteLength;
          if (total > MAX_JWKS_BYTES) {
            await reader.cancel().catch(() => {});
            throw new VerdictHttpError(401, "JWKS response exceeds size limit");
          }
          chunks.push(value);
        }
      }
    } catch (err: unknown) {
      if (err instanceof VerdictHttpError) {
        throw err;
      }
      throw new VerdictHttpError(401, "Failed to fetch JWKS");
    }
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const decoded = utf8Decode(combined);
    if (decoded === null) {
      throw new VerdictHttpError(401, "Invalid JWKS payload");
    }
    return decoded;
  }

  let text: string;
  try {
    text = await res.text();
  } catch {
    throw new VerdictHttpError(401, "Failed to fetch JWKS");
  }
  if (utf8Encode(text).byteLength > MAX_JWKS_BYTES) {
    throw new VerdictHttpError(401, "JWKS response exceeds size limit");
  }
  return text;
}

export interface JwtVerifier {
  verify(token: string): Promise<VerifiedJwt>;
}

interface CachedJwksKey {
  alg: "RS256" | "ES256";
  key: CryptoKey;
}

interface JwksCache {
  byKid: Map<string, CachedJwksKey[]>;
  all: CachedJwksKey[];
  fetchedAt: number;
}

async function importPublicJwk(
  jwk: Record<string, unknown>,
): Promise<{ kid?: string; entry: CachedJwksKey } | null> {
  const use = jwk["use"];
  if (use !== undefined && use !== "sig") {
    return null;
  }
  const kid =
    typeof jwk["kid"] === "string" && jwk["kid"].length > 0
      ? jwk["kid"]
      : undefined;
  const kty = jwk["kty"];
  const jwkAlg = jwk["alg"];
  try {
    if (kty === "RSA") {
      if (jwkAlg !== undefined && jwkAlg !== "RS256") {
        return null;
      }
      const key = await getSubtle().importKey(
        "jwk",
        jwk as JsonWebKey,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      return { kid, entry: { alg: "RS256", key } };
    }
    if (kty === "EC" && jwk["crv"] === "P-256") {
      if (jwkAlg !== undefined && jwkAlg !== "ES256") {
        return null;
      }
      const key = await getSubtle().importKey(
        "jwk",
        jwk as JsonWebKey,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      return { kid, entry: { alg: "ES256", key } };
    }
  } catch {
    return null;
  }
  return null;
}

function findCachedJwksKey(
  cache: JwksCache | null,
  header: JwtHeader,
  alg: "RS256" | "ES256",
): CryptoKey | null {
  if (cache === null) {
    return null;
  }
  if (header.kid !== undefined) {
    const entries = cache.byKid.get(header.kid);
    if (entries === undefined) {
      return null;
    }
    const matched = entries.find((entry) => entry.alg === alg);
    return matched !== undefined ? matched.key : null;
  }
  if (cache.all.length === 1) {
    const only = cache.all[0];
    return only !== undefined && only.alg === alg ? only.key : null;
  }
  return null;
}

export function createJwksVerifier(options: JwksVerifierOptions): JwtVerifier {
  let parsedUri: URL;
  try {
    parsedUri = new URL(options.jwksUri);
  } catch {
    throw new VerdictHttpError(400, "Invalid or blocked JWKS URI");
  }
  if (
    parsedUri.protocol !== "https:" ||
    parsedUri.username !== "" ||
    parsedUri.password !== "" ||
    isBlockedHostname(parsedUri.hostname)
  ) {
    throw new VerdictHttpError(400, "Invalid or blocked JWKS URI");
  }

  const targetUrl = parsedUri.toString();
  const algorithms = options.algorithms ?? ["RS256", "ES256"];
  const cacheTtlMs = options.cacheTtlMs ?? 300_000;
  const minRefreshIntervalMs = options.minRefreshIntervalMs ?? 10_000;
  const fetchTimeoutMs = options.fetchTimeoutMs ?? 5_000;
  const maxStaleMs = options.maxStaleMs ?? 0;
  if (!Number.isFinite(cacheTtlMs) || cacheTtlMs <= 0) {
    throw new VerdictHttpError(400, "Invalid JWKS cacheTtlMs");
  }
  if (!Number.isFinite(minRefreshIntervalMs) || minRefreshIntervalMs < 0) {
    throw new VerdictHttpError(400, "Invalid JWKS minRefreshIntervalMs");
  }
  if (!Number.isFinite(fetchTimeoutMs) || fetchTimeoutMs <= 0) {
    throw new VerdictHttpError(400, "Invalid JWKS fetchTimeoutMs");
  }
  if (!Number.isFinite(maxStaleMs) || maxStaleMs < 0) {
    throw new VerdictHttpError(400, "Invalid JWKS maxStaleMs");
  }
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const now = options.now ?? Date.now;

  let cache: JwksCache | null = null;
  let hasFetched = false;
  let lastFetchAt = 0;
  let inflightRefresh: Promise<void> | null = null;

  async function refresh(): Promise<void> {
    if (inflightRefresh !== null) {
      return inflightRefresh;
    }
    inflightRefresh = (async () => {
      const attemptTime = now();
      if (typeof attemptTime !== "number" || !Number.isFinite(attemptTime)) {
        throw new VerdictHttpError(401, "Invalid clock");
      }
      if (cache !== null) {
        hasFetched = true;
        lastFetchAt = attemptTime;
      }
      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort();
      }, fetchTimeoutMs);
      let res: Response;
      let text: string;
      try {
        res = await fetchImpl(targetUrl, {
          method: "GET",
          headers: { accept: "application/json" },
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) {
          throw new VerdictHttpError(401, "Failed to fetch JWKS");
        }
        text = await readJwksBodyText(res);
      } catch (err: unknown) {
        if (err instanceof VerdictHttpError) {
          throw err;
        }
        throw new VerdictHttpError(401, "Failed to fetch JWKS");
      } finally {
        clearTimeout(timer);
      }
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        throw new VerdictHttpError(401, "Invalid JWKS payload");
      }
      if (!isPlainObject(body) || !Array.isArray(body["keys"])) {
        throw new VerdictHttpError(401, "Invalid JWKS payload");
      }
      if (body["keys"].length > MAX_JWKS_KEYS) {
        throw new VerdictHttpError(401, "JWKS contains too many keys");
      }
      const byKid = new Map<string, CachedJwksKey[]>();
      const all: CachedJwksKey[] = [];
      for (const rawKey of body["keys"]) {
        if (!isPlainObject(rawKey)) {
          continue;
        }
        const imported = await importPublicJwk(rawKey);
        if (imported === null) {
          continue;
        }
        all.push(imported.entry);
        if (imported.kid !== undefined) {
          const list = byKid.get(imported.kid);
          if (list === undefined) {
            byKid.set(imported.kid, [imported.entry]);
          } else {
            list.push(imported.entry);
          }
        }
      }
      hasFetched = true;
      lastFetchAt = attemptTime;
      cache = { byKid, all, fetchedAt: attemptTime };
    })();
    try {
      await inflightRefresh;
    } finally {
      inflightRefresh = null;
    }
  }

  return {
    async verify(token: string): Promise<VerifiedJwt> {
      return verifyJwt(token, {
        algorithms,
        issuer: options.issuer,
        audience: options.audience,
        clockSkewSec: options.clockSkewSec,
        requireExp: options.requireExp,
        now,
        async resolveKey(header: JwtHeader): Promise<CryptoKey | null> {
          if (header.alg !== "RS256" && header.alg !== "ES256") {
            return null;
          }
          const alg = header.alg;
          let refreshed = false;
          const currentTime = now();
          if (typeof currentTime !== "number" || !Number.isFinite(currentTime)) {
            throw new VerdictHttpError(401, "Invalid clock");
          }
          const hardExpired =
            cache !== null && currentTime - cache.fetchedAt >= cacheTtlMs + maxStaleMs;
          const needsRefresh =
            cache === null || currentTime - cache.fetchedAt >= cacheTtlMs;
          if (needsRefresh) {
            if (!hasFetched || currentTime - lastFetchAt >= minRefreshIntervalMs) {
              try {
                await refresh();
                refreshed = true;
              } catch (err) {
                if (cache === null || hardExpired) {
                  throw err;
                }
              }
            } else if (cache === null || hardExpired) {
              throw new VerdictHttpError(401, "JWKS cache expired");
            }
          }
          const checkTime = now();
          if (typeof checkTime !== "number" || !Number.isFinite(checkTime)) {
            throw new VerdictHttpError(401, "Invalid clock");
          }
          if (cache === null || checkTime - cache.fetchedAt >= cacheTtlMs + maxStaleMs) {
            throw new VerdictHttpError(401, "JWKS cache expired");
          }
          const existing = findCachedJwksKey(cache, header, alg);
          if (existing !== null) {
            return existing;
          }
          if (
            !refreshed &&
            header.kid !== undefined &&
            checkTime - lastFetchAt >= minRefreshIntervalMs
          ) {
            await refresh();
            const postRefreshTime = now();
            if (
              typeof postRefreshTime !== "number" ||
              !Number.isFinite(postRefreshTime) ||
              cache === null ||
              postRefreshTime - cache.fetchedAt >= cacheTtlMs + maxStaleMs
            ) {
              throw new VerdictHttpError(401, "JWKS cache expired");
            }
            return findCachedJwksKey(cache, header, alg);
          }
          return null;
        },
      });
    },
  };
}

export interface JwtActorResolverOptions {
  verifier: JwtVerifier | ((token: string) => Promise<VerifiedJwt>);
  mapClaims?: (payload: JwtPayload) => AuthUser;
  defaultKind?: "human" | "agent";
  isRevoked?: (payload: JwtPayload, token: string) => boolean | Promise<boolean>;
  requiredAmr?: readonly string[];
  requiredAcr?: readonly string[];
}

function defaultMapJwtClaims(
  payload: JwtPayload,
  defaultKind?: "human" | "agent",
): AuthUser {
  const sub = payload["sub"];
  if (typeof sub !== "string" || sub.trim().length === 0) {
    throw new VerdictHttpError(401, "JWT missing valid sub claim");
  }
  const rawRole = payload["role"];
  let role: string;
  if (rawRole === undefined) {
    role = "user";
  } else if (typeof rawRole === "string" && rawRole.trim().length > 0) {
    role = rawRole;
  } else {
    throw new VerdictHttpError(401, "Invalid JWT role claim");
  }
  const rawIsActive = payload["isActive"];
  if (rawIsActive !== undefined && typeof rawIsActive !== "boolean") {
    throw new VerdictHttpError(401, "Invalid JWT isActive claim");
  }
  const isActive = rawIsActive ?? true;
  const rawKind = payload["kind"];
  let kind: "human" | "agent";
  if (rawKind === undefined) {
    if (defaultKind === undefined) {
      throw new VerdictHttpError(401, "JWT missing valid kind claim ('human' | 'agent')");
    }
    kind = defaultKind;
  } else if (rawKind === "human" || rawKind === "agent") {
    kind = rawKind;
  } else {
    throw new VerdictHttpError(401, "Invalid JWT kind claim");
  }
  const tenantIdClaim = payload["tenantId"];
  if (
    tenantIdClaim !== undefined &&
    (typeof tenantIdClaim !== "string" || tenantIdClaim.trim().length === 0)
  ) {
    throw new VerdictHttpError(401, "Invalid JWT tenantId claim");
  }
  const orgIdClaim = payload["org_id"];
  if (
    orgIdClaim !== undefined &&
    (typeof orgIdClaim !== "string" || orgIdClaim.trim().length === 0)
  ) {
    throw new VerdictHttpError(401, "Invalid JWT org_id claim");
  }
  if (
    tenantIdClaim !== undefined &&
    orgIdClaim !== undefined &&
    tenantIdClaim !== orgIdClaim
  ) {
    throw new VerdictHttpError(401, "Conflicting JWT tenantId and org_id claims");
  }
  const rawTenantId = tenantIdClaim ?? orgIdClaim;
  let scopes: string[] | undefined;
  const rawScopes = payload["scopes"];
  const rawScope = payload["scope"];
  if (rawScopes !== undefined) {
    if (
      !Array.isArray(rawScopes) ||
      !rawScopes.every((entry): entry is string => typeof entry === "string")
    ) {
      throw new VerdictHttpError(401, "Invalid JWT scopes claim");
    }
    scopes = rawScopes;
  } else if (rawScope !== undefined) {
    if (typeof rawScope !== "string") {
      throw new VerdictHttpError(401, "Invalid JWT scope claim");
    }
    scopes = rawScope
      .trim()
      .split(/\s+/)
      .filter((entry) => entry.length > 0);
  }
  const actor: AuthUser = { id: sub, role, isActive, kind };
  if (rawTenantId !== undefined) {
    actor.tenantId = rawTenantId;
  }
  if (scopes !== undefined) {
    actor.scopes = scopes;
  }
  return actor;
}

export function createJwtActorResolver(
  options: JwtActorResolverOptions,
): (req: Request) => Promise<AuthUser> {
  if (
    options.defaultKind !== undefined &&
    options.defaultKind !== "human" &&
    options.defaultKind !== "agent"
  ) {
    throw new VerdictHttpError(400, "Invalid defaultKind");
  }
  const mapClaims =
    options.mapClaims ??
    ((payload: JwtPayload) => defaultMapJwtClaims(payload, options.defaultKind));
  return async (req: Request): Promise<AuthUser> => {
    const token = extractBearerToken(req);
    if (token === null) {
      throw new VerdictHttpError(401, "Missing or invalid bearer token");
    }
    const verified =
      typeof options.verifier === "function"
        ? await options.verifier(token)
        : await options.verifier.verify(token);
    if (options.isRevoked !== undefined && (await options.isRevoked(verified.payload, token))) {
      throw new VerdictHttpError(401, "JWT revoked");
    }
    if (options.requiredAmr !== undefined && options.requiredAmr.length > 0) {
      const amr = verified.payload["amr"];
      const matched =
        Array.isArray(amr) &&
        amr.some((entry) => typeof entry === "string" && options.requiredAmr!.includes(entry));
      if (!matched) {
        throw new VerdictHttpError(403, "MFA authentication required");
      }
    }
    if (options.requiredAcr !== undefined && options.requiredAcr.length > 0) {
      const acr = verified.payload["acr"];
      if (typeof acr !== "string" || !options.requiredAcr.includes(acr)) {
        throw new VerdictHttpError(403, "Insufficient authentication assurance");
      }
    }
    return mapClaims(verified.payload);
  };
}

const APPROVAL_TOKEN_PREFIX = "vrd_appr_v1";
const MAX_APPROVAL_EPOCH_SECONDS = 32_503_680_000;
const MAX_APPROVAL_JTI_LENGTH = 256;
const DEFAULT_MAX_APPROVAL_TTL_SECONDS = 3600;

function serializeStrictApprovalValue(
  value: unknown,
  seen: Set<object>,
): string {
  if (value === null) {
    return "null";
  }
  const kind = typeof value;
  if (kind === "boolean") {
    return value ? "true" : "false";
  }
  if (kind === "string") {
    return JSON.stringify(value);
  }
  if (kind === "number") {
    if (!Number.isFinite(value)) {
      throw new VerdictHttpError(400, "Invalid approval arguments: non-finite number");
    }
    const normalized = Object.is(value, -0) ? 0 : value;
    return JSON.stringify(normalized);
  }
  if (
    kind === "bigint" ||
    kind === "symbol" ||
    kind === "function" ||
    kind === "undefined"
  ) {
    throw new VerdictHttpError(
      400,
      `Invalid approval arguments: unsupported value type '${kind}'`,
    );
  }

  const obj = value as object;
  if (seen.has(obj)) {
    throw new VerdictHttpError(400, "Invalid approval arguments: circular reference");
  }
  seen.add(obj);
  try {
    if (Object.getOwnPropertySymbols(obj).length > 0) {
      throw new VerdictHttpError(
        400,
        "Invalid approval arguments: symbol keys are forbidden",
      );
    }
    if (Array.isArray(obj)) {
      if (Object.prototype.hasOwnProperty.call(obj, "toJSON")) {
        throw new VerdictHttpError(
          400,
          "Invalid approval arguments: custom toJSON property is forbidden",
        );
      }
      const items: string[] = [];
      for (let i = 0; i < obj.length; i += 1) {
        if (!(i in obj)) {
          throw new VerdictHttpError(
            400,
            "Invalid approval arguments: sparse array elements are forbidden",
          );
        }
        const elemDesc = Object.getOwnPropertyDescriptor(obj, i);
        if (elemDesc === undefined || !("value" in elemDesc)) {
          throw new VerdictHttpError(
            400,
            "Invalid approval arguments: accessor properties are forbidden",
          );
        }
        const elem = elemDesc.value;
        if (elem === undefined) {
          throw new VerdictHttpError(
            400,
            "Invalid approval arguments: undefined array elements are forbidden",
          );
        }
        items.push(serializeStrictApprovalValue(elem, seen));
      }
      return `[${items.join(",")}]`;
    }

    if (!isPlainObject(obj)) {
      throw new VerdictHttpError(
        400,
        "Invalid approval arguments: non-plain object is forbidden",
      );
    }

    if (Object.prototype.hasOwnProperty.call(obj, "toJSON")) {
      throw new VerdictHttpError(
        400,
        "Invalid approval arguments: custom toJSON property is forbidden",
      );
    }

    const sortedKeys = Object.keys(obj).sort();
    const sortedMap = Object.create(null) as Record<string, string>;
    const orderedKeys: string[] = [];
    for (const key of sortedKeys) {
      const desc = Object.getOwnPropertyDescriptor(obj, key);
      if (desc === undefined) {
        continue;
      }
      if (!("value" in desc)) {
        throw new VerdictHttpError(
          400,
          "Invalid approval arguments: accessor properties are forbidden",
        );
      }
      const prop = desc.value;
      if (prop === undefined) {
        continue;
      }
      sortedMap[key] = serializeStrictApprovalValue(prop, seen);
      orderedKeys.push(key);
    }
    return `{${orderedKeys.map((k) => `${JSON.stringify(k)}:${sortedMap[k]}`).join(",")}}`;
  } finally {
    seen.delete(obj);
  }
}

export function strictCanonicalApprovalArgs(value: unknown): string {
  if (!isPlainObject(value)) {
    throw new VerdictHttpError(400, "Invalid approval arguments: expected a plain object");
  }
  return serializeStrictApprovalValue(value, new Set<object>());
}

export interface ApprovalTokenPayload {
  v: 1;
  endpoint: string;
  actorId: string;
  argsHash: string;
  approverId: string;
  approverKind?: "human" | "agent";
  jti: string;
  iat: number;
  exp: number;
}

export interface SignApprovalTokenInput {
  endpoint: string;
  actorId: string;
  args: Record<string, unknown>;
  approverId: string;
  approverKind?: "human" | "agent";
  jti?: string;
  ttlSeconds?: number;
  now?: () => number;
}

export interface HmacApprovalVerifierOptions {
  secret: string | Uint8Array;
  store?: ApprovalStore;
  now?: () => number;
  allowSelfApproval?: boolean;
  requireHumanApprover?: boolean;
  maxTtlSeconds?: number | null;
  clockSkewSeconds?: number;
}

export async function computeApprovalArgsHash(
  args: Record<string, unknown>,
): Promise<string> {
  const canonical = strictCanonicalApprovalArgs(args);
  const digest = await getSubtle().digest("SHA-256", utf8Encode(canonical));
  return bytesToHex(new Uint8Array(digest));
}

export async function signApprovalToken(
  input: SignApprovalTokenInput,
  secret: string | Uint8Array,
): Promise<string> {
  const secretBytes = toRawBytes(secret);
  if (secretBytes.byteLength === 0) {
    throw new VerdictHttpError(500, "Approval token secret must not be empty");
  }
  if (typeof input.endpoint !== "string" || input.endpoint.length === 0) {
    throw new VerdictHttpError(400, "Approval token endpoint must not be empty");
  }
  if (typeof input.actorId !== "string" || input.actorId.length === 0) {
    throw new VerdictHttpError(400, "Approval token actorId must not be empty");
  }
  if (typeof input.approverId !== "string" || input.approverId.length === 0) {
    throw new VerdictHttpError(400, "Approval token approverId must not be empty");
  }
  const approverKind = input.approverKind ?? "human";
  if (approverKind !== "human" && approverKind !== "agent") {
    throw new VerdictHttpError(400, "Approval token approverKind must be 'human' or 'agent'");
  }
  const ttlSeconds = input.ttlSeconds ?? 300;
  if (!Number.isFinite(ttlSeconds) || !Number.isInteger(ttlSeconds) || ttlSeconds <= 0) {
    throw new VerdictHttpError(400, "Approval token ttlSeconds must be a positive integer");
  }
  if (!isPlainObject(input.args)) {
    throw new VerdictHttpError(400, "Approval token args must be a plain object");
  }
  let jti: string;
  if (input.jti !== undefined) {
    if (
      typeof input.jti !== "string" ||
      input.jti.length === 0 ||
      input.jti.length > MAX_APPROVAL_JTI_LENGTH
    ) {
      throw new VerdictHttpError(
        400,
        `Approval token jti must be 1..${MAX_APPROVAL_JTI_LENGTH} characters`,
      );
    }
    jti = input.jti;
  } else {
    jti = globalThis.crypto.randomUUID();
  }
  const argsHash = await computeApprovalArgsHash(input.args);
  const nowMs = (input.now ?? Date.now)();
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    throw new VerdictHttpError(400, "Approval token clock must return a finite number");
  }
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + ttlSeconds;
  if (
    !Number.isSafeInteger(iat) ||
    !Number.isSafeInteger(exp) ||
    iat < 0 ||
    exp <= iat ||
    exp > MAX_APPROVAL_EPOCH_SECONDS
  ) {
    throw new VerdictHttpError(400, "Approval token timestamp out of bounds");
  }
  const payload: ApprovalTokenPayload = {
    v: 1,
    endpoint: input.endpoint,
    actorId: input.actorId,
    argsHash,
    approverId: input.approverId,
    approverKind,
    jti,
    iat,
    exp,
  };
  const payloadB64 = bytesToBase64Url(utf8Encode(canonicalJson(payload)));
  const signingInput = `${APPROVAL_TOKEN_PREFIX}.${payloadB64}`;
  const sigBytes = await computeHmac("SHA-256", secretBytes, utf8Encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(sigBytes)}`;
}

function parseApprovalTokenPayload(raw: unknown): ApprovalTokenPayload | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  if (raw["v"] !== 1) {
    return null;
  }
  const endpoint = raw["endpoint"];
  const actorId = raw["actorId"];
  const argsHash = raw["argsHash"];
  const approverId = raw["approverId"];
  const jti = raw["jti"];
  const iat = raw["iat"];
  const exp = raw["exp"];
  const approverKind = raw["approverKind"];
  if (
    typeof endpoint !== "string" || endpoint.length === 0 ||
    typeof actorId !== "string" || actorId.length === 0 ||
    typeof argsHash !== "string" || argsHash.length === 0 ||
    typeof approverId !== "string" || approverId.length === 0 ||
    typeof jti !== "string" || jti.length === 0 || jti.length > MAX_APPROVAL_JTI_LENGTH
  ) {
    return null;
  }
  if (
    typeof iat !== "number" || !Number.isSafeInteger(iat) ||
    typeof exp !== "number" || !Number.isSafeInteger(exp) ||
    iat < 0 ||
    exp > MAX_APPROVAL_EPOCH_SECONDS ||
    exp <= iat
  ) {
    return null;
  }
  if (approverKind !== undefined && approverKind !== "human" && approverKind !== "agent") {
    return null;
  }
  const payload: ApprovalTokenPayload = {
    v: 1,
    endpoint,
    actorId,
    argsHash,
    approverId,
    jti,
    iat,
    exp,
  };
  if (approverKind !== undefined) {
    payload.approverKind = approverKind;
  }
  return payload;
}

export async function verifyApprovalToken(
  token: string,
  expected: { endpoint: string; actorId: string; args: Record<string, unknown> },
  options: HmacApprovalVerifierOptions,
): Promise<{ ok: true; payload: ApprovalTokenPayload } | { ok: false; reason: string }> {
  const secretBytes = toRawBytes(options.secret);
  if (secretBytes.byteLength === 0) {
    throw new VerdictHttpError(500, "Approval token secret must not be empty");
  }
  const skew = options.clockSkewSeconds ?? 5;
  if (!Number.isFinite(skew) || skew < 0) {
    throw new VerdictHttpError(400, "Invalid clock skew");
  }
  const maxTtlSeconds =
    options.maxTtlSeconds === undefined
      ? DEFAULT_MAX_APPROVAL_TTL_SECONDS
      : options.maxTtlSeconds;
  if (
    maxTtlSeconds !== null &&
    (!Number.isFinite(maxTtlSeconds) || maxTtlSeconds <= 0)
  ) {
    throw new VerdictHttpError(400, "Invalid maxTtlSeconds");
  }
  if (!isPlainObject(expected.args)) {
    return { ok: false, reason: "invalid_args" };
  }
  if (typeof token !== "string" || token.length === 0) {
    return { ok: false, reason: "missing" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "malformed" };
  }
  const [prefix, payloadB64, sigB64] = parts;
  if (
    prefix !== APPROVAL_TOKEN_PREFIX ||
    payloadB64 === undefined || payloadB64.length === 0 ||
    sigB64 === undefined || sigB64.length === 0
  ) {
    return { ok: false, reason: "malformed" };
  }
  const providedSig = base64UrlToBytes(sigB64);
  if (providedSig === null || providedSig.byteLength === 0) {
    return { ok: false, reason: "malformed_signature" };
  }
  const signingInput = `${prefix}.${payloadB64}`;
  const expectedSig = await computeHmac("SHA-256", secretBytes, utf8Encode(signingInput));
  if (!timingSafeEqualBytes(providedSig, expectedSig)) {
    return { ok: false, reason: "invalid_signature" };
  }

  const payloadBytes = base64UrlToBytes(payloadB64);
  if (payloadBytes === null) {
    return { ok: false, reason: "malformed_payload" };
  }
  const payloadText = utf8Decode(payloadBytes);
  if (payloadText === null) {
    return { ok: false, reason: "malformed_payload" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(payloadText);
  } catch {
    return { ok: false, reason: "malformed_payload" };
  }
  const payload = parseApprovalTokenPayload(parsed);
  if (payload === null) {
    return { ok: false, reason: "invalid_payload" };
  }

  const nowMs = (options.now ?? Date.now)();
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    return { ok: false, reason: "invalid_clock" };
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (!Number.isSafeInteger(nowSec) || nowSec < 0) {
    return { ok: false, reason: "invalid_clock" };
  }
  if (nowSec >= payload.exp + skew) {
    return { ok: false, reason: "expired" };
  }
  if (payload.iat > nowSec + skew) {
    return { ok: false, reason: "not_yet_valid" };
  }
  if (
    maxTtlSeconds !== null &&
    payload.exp - payload.iat > maxTtlSeconds
  ) {
    return { ok: false, reason: "ttl_exceeded" };
  }
  if (payload.endpoint !== expected.endpoint) {
    return { ok: false, reason: "endpoint_mismatch" };
  }
  if (payload.actorId !== expected.actorId) {
    return { ok: false, reason: "actor_mismatch" };
  }
  if (
    options.allowSelfApproval !== true &&
    payload.approverId.trim().toLowerCase() === expected.actorId.trim().toLowerCase()
  ) {
    return { ok: false, reason: "self_approval_forbidden" };
  }
  if (options.requireHumanApprover !== false && payload.approverKind !== "human") {
    return { ok: false, reason: "human_approver_required" };
  }

  let expectedArgsHash: string;
  try {
    expectedArgsHash = await computeApprovalArgsHash(expected.args);
  } catch {
    return { ok: false, reason: "invalid_args" };
  }
  if (!timingSafeEqualBytes(utf8Encode(payload.argsHash), utf8Encode(expectedArgsHash))) {
    return { ok: false, reason: "args_mismatch" };
  }

  if (options.store !== undefined) {
    const rawExpSec = Math.floor(payload.exp + skew);
    const storeExpiresAtMs = rawExpSec * 1000;
    if (
      !Number.isSafeInteger(rawExpSec) ||
      !Number.isSafeInteger(storeExpiresAtMs) ||
      storeExpiresAtMs <= nowMs
    ) {
      return { ok: false, reason: "expired" };
    }
    const fresh = await options.store.consume(payload.jti, storeExpiresAtMs);
    if (!fresh) {
      return { ok: false, reason: "replay" };
    }
  }

  return { ok: true, payload };
}

export function createHmacApprovalVerifier(
  options: HmacApprovalVerifierOptions,
): ApprovalVerifier {
  const secretBytes = toRawBytes(options.secret);
  if (secretBytes.byteLength === 0) {
    throw new VerdictHttpError(500, "Approval token secret must not be empty");
  }
  const maxTtlSeconds =
    options.maxTtlSeconds === undefined
      ? DEFAULT_MAX_APPROVAL_TTL_SECONDS
      : options.maxTtlSeconds;
  if (
    maxTtlSeconds !== null &&
    (!Number.isFinite(maxTtlSeconds) || maxTtlSeconds <= 0)
  ) {
    throw new VerdictHttpError(400, "Invalid maxTtlSeconds");
  }
  const resolvedOptions: HmacApprovalVerifierOptions = {
    ...options,
    secret: secretBytes,
    maxTtlSeconds,
    store: options.store ?? createApprovalStore(options.now),
  };

  return async (req: ApprovalVerificationRequest): Promise<boolean> => {
    if (typeof req.token !== "string" || req.token.length === 0) {
      return false;
    }
    const result = await verifyApprovalToken(
      req.token,
      {
        endpoint: req.endpoint,
        actorId: req.actor.id,
        args: req.args,
      },
      resolvedOptions,
    );
    return result.ok;
  };
}
