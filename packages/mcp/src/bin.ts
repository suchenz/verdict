#!/usr/bin/env node
import { startVerdictMcpServer } from "./server.js";

void startVerdictMcpServer().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Fatal error: ${msg}\n`);
  process.exitCode = 1;
});
