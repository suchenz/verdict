import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  compileAndCheck,
  compileProgram,
  compileWithResolver,
  loadProgram,
  parse,
  type ModuleResolver,
} from "../src/index.js";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);

const nodeResolver: ModuleResolver = {
  resolve(fromFile, specifier) {
    return path.resolve(path.dirname(fromFile), specifier);
  },
  read(resolvedFile) {
    return readFileSync(resolvedFile, "utf8");
  },
};

function memoryResolver(files: Record<string, string>): ModuleResolver {
  return {
    resolve(fromFile, specifier) {
      return path.posix.normalize(
        path.posix.join(path.posix.dirname(fromFile), specifier),
      );
    },
    read(resolvedFile) {
      const content = files[resolvedFile];
      if (content === undefined) {
        throw new Error(`File not found: ${resolvedFile}`);
      }
      return content;
    },
  };
}

describe("multi-file module loader", () => {
  it("loads and verifies diamond DAG in examples/modular-saas/app.vrd", async () => {
    const entry = path.join(REPO_ROOT, "examples", "modular-saas", "app.vrd");
    const loaded = loadProgram(entry, nodeResolver);

    expect(loaded.diagnostics).toEqual([]);
    expect(loaded.files).toHaveLength(3);
    expect(loaded.files.map((f) => path.basename(f))).toEqual([
      "models.vrd",
      "policies.vrd",
      "app.vrd",
    ]);

    const result = await compileProgram(loaded.program, { solver: "auto" });
    expect(result.diagnostics).toEqual([]);

    const getProjectClaims = result.provedClaims.filter(
      (c) => c.endpoint === "getProject",
    );
    const listClaims = result.provedClaims.filter(
      (c) => c.endpoint === "listOrgProjects",
    );
    expect(getProjectClaims.length).toBeGreaterThanOrEqual(1);
    expect(listClaims.length).toBeGreaterThanOrEqual(3);
    expect(
      listClaims.some((c) => c.description.includes("Pagination limit")),
    ).toBe(true);
    expect(
      listClaims.some((c) => c.description.includes("Pagination offset")),
    ).toBe(true);
  });

  it("emits VRD-E020 with full cycle chain on circular imports", () => {
    const resolver = memoryResolver({
      "a.vrd": 'import "./b.vrd"\nmodel A { id: Id }\n',
      "b.vrd": 'import "./a.vrd"\nmodel B { id: Id }\n',
    });

    const loaded = loadProgram("a.vrd", resolver);
    const cycleDiag = loaded.diagnostics.find((d) => d.code === "VRD-E020");
    expect(cycleDiag).toBeDefined();
    expect(cycleDiag?.category).toBe("syntax");
    expect(cycleDiag?.message).toContain("a.vrd -> b.vrd -> a.vrd");
  });

  it("emits VRD-E021 when an imported module cannot be read", () => {
    const resolver = memoryResolver({
      "app.vrd": 'import "./missing.vrd"\nmodel A { id: Id }\n',
    });

    const loaded = loadProgram("app.vrd", resolver);
    const missingDiag = loaded.diagnostics.find((d) => d.code === "VRD-E021");
    expect(missingDiag).toBeDefined();
    expect(missingDiag?.category).toBe("syntax");
    expect(missingDiag?.message).toContain("./missing.vrd");
    expect(missingDiag?.message).toContain("app.vrd");
  });

  it("parses named import syntax with contextual 'from'", () => {
    const parsed = parse(
      'import { Org, Project } from "./models.vrd"\nmodel Local { id: Id }\n',
      "app.vrd",
    );

    expect(parsed.diagnostics).toEqual([]);
    expect(parsed.program.imports).toHaveLength(1);
    expect(parsed.program.imports?.[0]?.path).toBe("./models.vrd");
    expect(parsed.program.imports?.[0]?.names).toEqual(["Org", "Project"]);
  });

  it("keeps 'from' usable as an identifier in examples/wallet-transfer/app.vrd", async () => {
    const file = path.join(REPO_ROOT, "examples", "wallet-transfer", "app.vrd");
    const source = readFileSync(file, "utf8");
    const result = await compileAndCheck(source, file, { solver: "auto" });
    expect(result.diagnostics).toEqual([]);
    expect(result.provedClaims.length).toBeGreaterThanOrEqual(1);
  });

  it("compiles multi-file specs and short-circuits on VRD-E021 via compileWithResolver", async () => {
    const entry = path.join(REPO_ROOT, "examples", "modular-saas", "app.vrd");
    const ok = await compileWithResolver(entry, nodeResolver, {
      solver: "builtin",
    });
    expect(ok.diagnostics).toEqual([]);
    expect(ok.provedClaims.length).toBeGreaterThanOrEqual(4);

    const missing = await compileWithResolver(
      "app.vrd",
      memoryResolver({
        "app.vrd": 'import "./absent.vrd"\nmodel A { id: Id }\n',
      }),
      { solver: "builtin" },
    );
    expect(missing.diagnostics.some((d) => d.code === "VRD-E021")).toBe(true);
    expect(missing.provedClaims).toEqual([]);
  });
});
