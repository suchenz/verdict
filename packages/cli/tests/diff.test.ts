import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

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

describe("verdict diff CLI", () => {
  it("exits 1 with --fail-on-widening on widened policy and 0 on equivalent/narrowing", () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-cli-diff-"));
    try {
      const oldPath = path.join(tmpDir, "old.vrd");
      const widePath = path.join(tmpDir, "wide.vrd");
      const narrowPath = path.join(tmpDir, "narrow.vrd");
      const lockPath = path.join(tmpDir, "old.lock.json");

      writeFileSync(
        oldPath,
        `model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin"
}
`,
        "utf8",
      );
      writeFileSync(
        widePath,
        `model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.id == row.ownerId || actor.role == "admin" || actor.role == "contractor"
}
`,
        "utf8",
      );
      writeFileSync(
        narrowPath,
        `model Project {
  id: Id
  ownerId: Id
}

policy Project.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}
`,
        "utf8",
      );

      const lockRes = runCli(["lock", oldPath, "--out", lockPath]);
      expect(lockRes.status, lockRes.stderr).toBe(0);

      // Widening with JSON output and --fail-on-widening
      const wideJsonRes = runCli([
        "diff",
        lockPath,
        widePath,
        "--format",
        "json",
        "--fail-on-widening",
      ]);
      expect(wideJsonRes.status).toBe(1);
      const wideJson = JSON.parse(wideJsonRes.stdout) as {
        ok: boolean;
        hasWidening: boolean;
        items: Array<{
          target: string;
          classification: string;
          wideningCounterexample?: Record<string, string | number | boolean>;
        }>;
      };
      expect(wideJson.ok).toBe(false);
      expect(wideJson.hasWidening).toBe(true);
      expect(wideJson.items[0]?.wideningCounterexample?.["actor.role"]).toBe("contractor");

      // Markdown output without --fail-on-widening exits 0
      const mdRes = runCli(["diff", oldPath, widePath, "--format", "markdown"]);
      expect(mdRes.status).toBe(0);
      expect(mdRes.stdout).toContain("## Verdict Semantic Diff:");
      expect(mdRes.stdout).toContain("`widening`");

      // Human output on narrowing with --fail-on-widening exits 0
      const narrowRes = runCli([
        "diff",
        oldPath,
        narrowPath,
        "--format",
        "human",
        "--fail-on-widening",
      ]);
      expect(narrowRes.status, narrowRes.stderr).toBe(0);
      expect(narrowRes.stdout).toContain("NARROWING");

      // Tampered lockfile fails closed with exit 1
      const tamperedPath = path.join(tmpDir, "tampered.lock.json");
      const lockObj = JSON.parse(readFileSync(lockPath, "utf8")) as {
        spec: { policies: Array<{ body: string }> };
      };
      lockObj.spec.policies[0]!.body = "true";
      writeFileSync(tamperedPath, JSON.stringify(lockObj, null, 2), "utf8");

      const tamperedRes = runCli(["diff", tamperedPath, narrowPath]);
      expect(tamperedRes.status).toBe(1);
      expect(tamperedRes.stderr).toMatch(/hash mismatch/i);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 30_000);
});
