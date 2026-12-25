import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  rmSync,
  statSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EXAMPLES = [
  "saas-invoices",
  "wallet-transfer",
  "ai-support-agent",
  "org-projects",
  "modular-saas",
  "fullstack-demo",
  "auth-token-flow",
];

const here = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(here, "../../../examples");
const destRoot = path.resolve(here, "../examples");

rmSync(destRoot, { recursive: true, force: true });
mkdirSync(destRoot, { recursive: true });

for (const name of EXAMPLES) {
  const srcDir = path.join(srcRoot, name);
  if (!existsSync(srcDir) || !statSync(srcDir).isDirectory()) {
    throw new Error(`Missing example directory: ${srcDir}`);
  }
  const appPath = path.join(srcDir, "app.vrd");
  if (!existsSync(appPath) || !statSync(appPath).isFile()) {
    throw new Error(`Missing required example entry file: ${appPath}`);
  }
  const destDir = path.join(destRoot, name);
  mkdirSync(destDir, { recursive: true });
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".vrd")) {
      continue;
    }
    copyFileSync(path.join(srcDir, entry.name), path.join(destDir, entry.name));
  }
}
