# Verdict Full-Stack Demo

End-to-end runnable demo that compiles `app.vrd`, initializes an in-memory SQLite database from generated `schema.sql`, starts a real HTTP server backed by Hono, and runs authorized and unauthorized calls through the generated typed client.

## Run

From the repository root (after `pnpm build`):

```bash
node examples/fullstack-demo/run-demo.mjs
```

Expected output:

- `PASS alice.getTask(t1) -> 200 Review access policy`
- `PASS bob.getTask(t1) -> 403 (IDOR blocked)`
- `PASS alice.listTasks() -> 200 (1 scoped row: t1)`
- `PASS alice.getTask(nonexistent) -> 404`
