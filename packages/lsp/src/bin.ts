#!/usr/bin/env node
import type { SolverMode } from "@verdict-lang/compiler";
import { startVerdictLspServer } from "./server.js";

function parseSolverArg(argv: string[]): SolverMode {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--solver") {
      const value = argv[i + 1];
      if (value === "auto" || value === "builtin" || value === "z3") {
        return value;
      }
      throw new Error("Option --solver must be 'auto', 'builtin', or 'z3'.");
    }
    if (arg !== undefined && arg.startsWith("--solver=")) {
      const value = arg.slice("--solver=".length);
      if (value === "auto" || value === "builtin" || value === "z3") {
        return value;
      }
      throw new Error("Option --solver must be 'auto', 'builtin', or 'z3'.");
    }
    if (arg === "--stdio" || arg === undefined) {
      continue;
    }
    throw new Error(`Unknown option '${arg}'.`);
  }
  return "builtin";
}

try {
  const solver = parseSolverArg(process.argv.slice(2));
  startVerdictLspServer({ solver });
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Fatal error: ${msg}\n`);
  process.exitCode = 1;
}
