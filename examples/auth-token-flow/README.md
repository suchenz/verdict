# Auth Token Flow Example

Demonstrates a single-use password-reset / magic-link token lifecycle in Verdict (`.vrd`) paired with `@verdict-lang/runtime/auth` revocation and MFA step-up hooks.

Verdict verifies access policies, `@secret` (`tokenHash`) and `@pii` (`email`) boundaries, server-clock expiry guards (`clock.nowSeconds()`), and atomic one-time state transitions (`Issued -> Used | Revoked | Expired`, enforced with `409 Conflict` at runtime). Identity proofing (verifying passwords, sending mail, issuing JWTs, and running OAuth/MFA challenges) stays in your authentication boundary / Trusted Computing Base (TCB).

## Commands

```bash
# Verify with both solvers
node packages/cli/dist/cli.js check examples/auth-token-flow/app.vrd --solver builtin
node packages/cli/dist/cli.js check examples/auth-token-flow/app.vrd --solver z3

# Generate server.ts, client.ts, schema.sql, verdict.json, openapi.json, and mcp-tools.ts
node packages/cli/dist/cli.js build examples/auth-token-flow/app.vrd --dialect postgres --out dist/auth-token-flow
```

## Wiring `createVerdictApp` with JWKS, revocation, and step-up MFA

```ts
import { createJwksVerifier, createJwtActorResolver } from "@verdict-lang/runtime/auth";
import { createVerdictApp } from "./dist/auth-token-flow/server.js";

const jwksVerifier = createJwksVerifier({
  jwksUri: "https://auth.example.com/.well-known/jwks.json",
  issuer: "https://auth.example.com",
  audience: "verdict-api",
});

const getActor = createJwtActorResolver({
  verifier: jwksVerifier,
  isRevoked: async (payload) => {
    if (typeof payload.jti !== "string") return false;
    return await isTokenJtiRevoked(payload.jti);
  },
  requiredAmr: ["mfa", "hwk"],
  requiredAcr: ["aal2"],
});

const app = createVerdictApp({ db, getActor });
```
