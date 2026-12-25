import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { VALID_TEMPLATES, type TemplateName } from "../src/templates.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(THIS_DIR, "../dist/cli.js");

function runCli(args: string[]): {
  status: number | null;
  stdout: string;
  stderr: string;
} {
  const result = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
  });
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

const TEMPLATE_CONFIG: Record<
  TemplateName,
  { entry: string; dialect: "sqlite" | "postgres" }
> = {
  minimal: { entry: "app.vrd", dialect: "sqlite" },
  saas: { entry: "spec/app.vrd", dialect: "sqlite" },
  "agent-api": { entry: "spec/app.vrd", dialect: "sqlite" },
  workers: { entry: "spec/app.vrd", dialect: "postgres" },
};

const EXPECTED_ARTIFACTS = [
  "server.ts",
  "client.ts",
  "schema.sql",
  "verdict.json",
  "openapi.json",
  "mcp-tools.ts",
] as const;

describe("verdict init templates", () => {
  for (const template of VALID_TEMPLATES) {
    it(`scaffolds, checks cleanly, and builds '${template}'`, () => {
      const tmpDir = mkdtempSync(path.join(os.tmpdir(), `verdict-init-${template}-`));
      const projectDir = path.join(tmpDir, `My ${template} App`);
      const outDir = path.join(tmpDir, "generated");
      const cfg = TEMPLATE_CONFIG[template];

      try {
        const initRes = runCli(["init", projectDir, "--template", template]);
        expect(initRes.status, initRes.stderr).toBe(0);

        const entryPath = path.join(projectDir, cfg.entry);
        expect(existsSync(entryPath)).toBe(true);

        const checkRes = runCli([
          "check",
          entryPath,
          "--solver",
          "auto",
          "--format",
          "json",
        ]);
        expect(checkRes.status, `${checkRes.stdout}\n${checkRes.stderr}`).toBe(0);
        const checkJson = JSON.parse(checkRes.stdout) as {
          ok: boolean;
          errorCount: number;
          warningCount: number;
          diagnostics: unknown[];
        };
        expect(checkJson.ok).toBe(true);
        expect(checkJson.errorCount).toBe(0);
        expect(checkJson.warningCount).toBe(0);

        const buildRes = runCli([
          "build",
          entryPath,
          "--dialect",
          cfg.dialect,
          "--out",
          outDir,
        ]);
        expect(buildRes.status, `${buildRes.stdout}\n${buildRes.stderr}`).toBe(0);

        for (const artifact of EXPECTED_ARTIFACTS) {
          expect(existsSync(path.join(outDir, artifact))).toBe(true);
        }

        if (template === "agent-api") {
          const mcpTools = readFileSync(path.join(outDir, "mcp-tools.ts"), "utf8");
          expect(mcpTools).toContain("resolveTicket");
          expect(mcpTools).toContain(
            'verdictExcludedHumanOnlyEndpoints: readonly string[] = ["purgeTicket"]',
          );
          expect(mcpTools).not.toContain('case "purgeTicket":');
          expect(mcpTools).not.toContain('name: "purgeTicket"');
        }

        if (template === "workers") {
          const workerSrc = readFileSync(
            path.join(projectDir, "src/worker.ts"),
            "utf8",
          );
          expect(workerSrc).not.toMatch(/from\s+["']node:/);
          expect(workerSrc).not.toMatch(/import\s+["']node:/);
          expect(existsSync(path.join(projectDir, "wrangler.jsonc"))).toBe(true);
        }
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  }

  it("refuses to overwrite existing files without --force and allows overwrite with --force", () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-init-force-"));
    try {
      const first = runCli(["init", tmpDir, "--template", "saas"]);
      expect(first.status).toBe(0);

      const readmePath = path.join(tmpDir, "README.md");
      writeFileSync(readmePath, "custom\n", "utf8");

      const refused = runCli(["init", tmpDir, "--template", "saas"]);
      expect(refused.status).toBe(1);
      expect(readFileSync(readmePath, "utf8")).toBe("custom\n");

      const forced = runCli(["init", tmpDir, "--template", "saas", "--force"]);
      expect(forced.status).toBe(0);
      expect(readFileSync(readmePath, "utf8")).not.toBe("custom\n");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects unknown template names", () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-init-invalid-"));
    try {
      const res = runCli(["init", tmpDir, "--template", "invalid"]);
      expect(res.status).toBe(1);
      expect(res.stderr).toContain("--template");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports --template= and -t flags and defaults to minimal", () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-init-flags-"));
    try {
      const defaultDir = path.join(tmpDir, "default");
      expect(runCli(["init", defaultDir]).status).toBe(0);
      expect(existsSync(path.join(defaultDir, "app.vrd"))).toBe(true);

      const eqDir = path.join(tmpDir, "eq");
      expect(runCli(["init", eqDir, "--template=workers"]).status).toBe(0);
      expect(existsSync(path.join(eqDir, "wrangler.jsonc"))).toBe(true);

      const shortDir = path.join(tmpDir, "short");
      expect(runCli(["init", shortDir, "-t", "agent-api"]).status).toBe(0);
      expect(existsSync(path.join(shortDir, "spec/app.vrd"))).toBe(true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects unknown flags and extra positional args", () => {
    const unknownFlag = runCli(["init", "--nope"]);
    expect(unknownFlag.status).toBe(1);

    const extraArg = runCli(["init", "a", "b"]);
    expect(extraArg.status).toBe(1);
  });

  it("rejects empty --flag= values in import/audit and hardens saas, agent-api, and workers templates", () => {
    expect(runCli(["import", "--from="]).status).toBe(1);
    expect(runCli(["import", "--sql="]).status).toBe(1);
    expect(runCli(["audit", "init", "--out="]).status).toBe(1);
    expect(runCli(["audit", "check", "--lock="]).status).toBe(1);
    expect(runCli(["audit", "sync", "--endpoint="]).status).toBe(1);

    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-init-hardened-"));
    try {
      const saasDir = path.join(tmpDir, "saas");
      expect(runCli(["init", saasDir, "--template", "saas"]).status).toBe(0);
      const saasServer = readFileSync(path.join(saasDir, "src/server.ts"), "utf8");
      expect(saasServer).toContain("Missing required environment variable API_KEY_PEPPER");
      const saasPkg = JSON.parse(readFileSync(path.join(saasDir, "package.json"), "utf8")) as {
        dependencies: Record<string, string>;
      };
      expect(saasPkg.dependencies["zod"]).toBe("^4.6.7");
      expect(saasPkg.dependencies["hono"]).toBe("^4.12.23");

      const agentDir = path.join(tmpDir, "agent");
      expect(runCli(["init", agentDir, "--template", "agent-api"]).status).toBe(0);
      const agentServer = readFileSync(path.join(agentDir, "src/server.ts"), "utf8");
      expect(agentServer).toContain("Missing required environment variable API_KEY_PEPPER");
      expect(agentServer).toContain("Missing required environment variable APPROVAL_SECRET");
      expect(agentServer).toContain("createHmacApprovalVerifier");
      const agentPkg = JSON.parse(readFileSync(path.join(agentDir, "package.json"), "utf8")) as {
        dependencies: Record<string, string>;
      };
      expect(agentPkg.dependencies["zod"]).toBe("^4.6.7");
      expect(agentPkg.dependencies["hono"]).toBe("^4.12.23");

      const workerDir = path.join(tmpDir, "worker");
      expect(runCli(["init", workerDir, "--template", "workers"]).status).toBe(0);
      const workerSrc = readFileSync(path.join(workerDir, "src/worker.ts"), "utf8");
      expect(workerSrc).toContain("cachedVerifier");
      expect(JSON.parse(readFileSync(path.join(workerDir, "wrangler.jsonc"), "utf8")).name).toBe("worker");
      const workerPkg = JSON.parse(readFileSync(path.join(workerDir, "package.json"), "utf8")) as {
        dependencies: Record<string, string>;
      };
      expect(workerPkg.dependencies["zod"]).toBe("^4.6.7");
      expect(workerPkg.dependencies["hono"]).toBe("^4.12.23");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 30_000);
});
