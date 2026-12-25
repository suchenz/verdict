import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const compilerPkg = path.resolve(here, "../../compiler/package.json");
const requireFromCompiler = createRequire(compilerPkg);
const z3PkgPath = requireFromCompiler.resolve("z3-solver/package.json");
const z3BuildDir = path.join(path.dirname(z3PkgPath), "build");
const destDir = path.resolve(here, "../public/z3");

mkdirSync(destDir, { recursive: true });

for (const file of ["z3-built.js", "z3-built.wasm"]) {
  const src = path.join(z3BuildDir, file);
  const dst = path.join(destDir, file);
  if (!existsSync(src)) {
    throw new Error(`Missing z3-solver asset: ${src}`);
  }
  copyFileSync(src, dst);
}
