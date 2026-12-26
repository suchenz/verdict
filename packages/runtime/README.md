# @verdict-lang/runtime

Runtime helpers and database adapters for Verdict-generated Hono/Zod servers.

## Exports

- `@verdict-lang/runtime` (browser-pure): `createMemoryDb`, `canonicalJson`, `createRateLimiter`, `createIdempotencyStore` (TTL and `maxEntries` bounded), `createAgentBudgetStore`, `createApprovalStore`, `createExternCaller`, `createSafeHttpClient`, `assertStateTransition`, `redact`, `anonymize`, `sanitize`, `isBlockedHostname`.
- `@verdict-lang/runtime/auth` (browser-pure Web Crypto): `timingSafeEqualBytes`, `signHmacWebhook`, `verifyHmacWebhook`, `verifyStripeStyleWebhook`, `computeApprovalArgsHash`, `signApprovalToken`, `verifyApprovalToken`, `createHmacApprovalVerifier`, `hashApiKey`, `verifyApiKeyHash`, `createApiKeyActorResolver`, `verifyJwt`, `createJwksVerifier`, `createJwtActorResolver` (with optional `isRevoked`, `requiredAmr`, and `requiredAcr` hooks).
- `@verdict-lang/runtime/sqlite` (`node:sqlite`): `createSqliteDb` (exposing `db: DatabaseSync`), `createSqliteRateLimiter`, `createSqliteIdempotencyStore`, `createSqliteAgentBudgetStore`, `createSqliteApprovalStore`.
- `@verdict-lang/runtime/postgres` (browser-pure): `createPostgresDb` (with `PgPoolClient` checkout), `createPostgresRateLimiter`, `createPostgresIdempotencyStore`, `createPostgresAgentBudgetStore`, `createPostgresApprovalStore` (advisory-locked).

## License

Apache-2.0. See the [Verdict repository](https://github.com/suchenz/verdict).
