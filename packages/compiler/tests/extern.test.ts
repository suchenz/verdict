import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  VerdictHttpError,
  createMemoryDb,
  type AuthUser,
  type VerdictDbAdapter,
  type VerdictLogger,
} from "@verdict-lang/runtime";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  compileAndCheck,
  compileWithResolver,
  diffSpecs,
  extractSpecLock,
  generateArtifacts,
  parse,
  sha256Hex,
  shutdownZ3,
  verifySpecLock,
  type Program,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const runtimeRequire = createRequire(
  path.join(repoRoot, "packages/runtime/package.json"),
);
const runtimeEntryUrl = pathToFileURL(
  path.join(repoRoot, "packages/runtime/dist/index.js"),
).href;

function resolveEsmEntry(specifier: string): string {
  const pkgDir = path.join(repoRoot, "packages/runtime/node_modules", specifier);
  const pkg = JSON.parse(
    readFileSync(path.join(pkgDir, "package.json"), "utf8"),
  ) as {
    module?: string;
    main?: string;
    exports?: Record<
      string,
      string | { import?: string | { default?: string }; default?: string }
    >;
  };
  const dotExport = pkg.exports?.["."];
  let rel: string | undefined;
  if (typeof dotExport === "string") {
    rel = dotExport;
  } else if (dotExport !== undefined) {
    if (typeof dotExport.import === "string") {
      rel = dotExport.import;
    } else if (dotExport.import?.default !== undefined) {
      rel = dotExport.import.default;
    } else if (dotExport.default !== undefined) {
      rel = dotExport.default;
    }
  }
  rel ??= pkg.module ?? pkg.main;
  if (rel !== undefined) {
    return pathToFileURL(path.resolve(pkgDir, rel)).href;
  }
  return pathToFileURL(runtimeRequire.resolve(specifier)).href;
}

function getGeneratedTypeErrors(
  files: Record<string, string>,
): Array<{ code: number; message: string; file: string }> {
  const virtualDir = path.join(repoRoot, "packages/compiler/__extern_check__");
  const honoTypesPath = existsSync(
    path.join(
      repoRoot,
      "packages/runtime/node_modules/hono/dist/types/index.d.ts",
    ),
  )
    ? "packages/runtime/node_modules/hono/dist/types/index.d.ts"
    : "packages/runtime/node_modules/hono/dist/index.d.ts";
  const compilerOptions: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noUncheckedIndexedAccess: true,
    noEmit: true,
    skipLibCheck: true,
    baseUrl: repoRoot,
    paths: {
      "@verdict-lang/runtime": ["packages/runtime/src/index.ts"],
      hono: [honoTypesPath],
      zod: ["packages/runtime/node_modules/zod/index.d.cts"],
    },
  };

  const normKey = (p: string): string =>
    path.resolve(p).replaceAll("\\", "/").toLowerCase();
  const virtualDirKey = normKey(virtualDir);
  const virtualSources = new Map<string, string>();
  const rootNames: string[] = [];
  for (const [name, content] of Object.entries(files)) {
    const absPath = path.resolve(virtualDir, name);
    virtualSources.set(normKey(absPath), content);
    rootNames.push(absPath);
  }

  const baseHost = ts.createCompilerHost(compilerOptions);
  const host: ts.CompilerHost = {
    ...baseHost,
    directoryExists: (dirName: string): boolean =>
      normKey(dirName) === virtualDirKey
        ? true
        : (baseHost.directoryExists?.(dirName) ?? false),
    fileExists: (fileName: string): boolean =>
      virtualSources.has(normKey(fileName)) || baseHost.fileExists(fileName),
    readFile: (fileName: string): string | undefined =>
      virtualSources.get(normKey(fileName)) ?? baseHost.readFile(fileName),
    getSourceFile: (fileName, languageVersion) => {
      const virtual = virtualSources.get(normKey(fileName));
      if (virtual !== undefined) {
        return ts.createSourceFile(
          path.resolve(fileName),
          virtual,
          languageVersion,
          true,
        );
      }
      return baseHost.getSourceFile(fileName, languageVersion);
    },
  };

  const program = ts.createProgram(rootNames, compilerOptions, host);
  return ts
    .getPreEmitDiagnostics(program)
    .filter((d) => d.category === ts.DiagnosticCategory.Error)
    .map((d) => ({
      code: d.code,
      file: d.file?.fileName ?? "",
      message: ts.flattenDiagnosticMessageText(d.messageText, "\n"),
    }));
}

function transpileToEsm(source: string, fileName: string): string {
  const result = ts.transpileModule(source, {
    fileName,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      strict: true,
      noUncheckedIndexedAccess: true,
    },
    reportDiagnostics: true,
  });
  const errors = (result.diagnostics ?? []).filter(
    (d) => d.category === ts.DiagnosticCategory.Error,
  );
  if (errors.length > 0) {
    throw new Error(
      errors
        .map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"))
        .join("\n"),
    );
  }
  return result.outputText;
}

function mustParse(source: string, file = "test.vrd"): Program {
  const parsed = parse(source, file);
  const errors = parsed.diagnostics.filter((d) => d.severity === "error");
  expect(errors, JSON.stringify(errors)).toEqual([]);
  return parsed.program;
}

function codesOf(diagnostics: ReadonlyArray<{ code: string }>): string[] {
  return diagnostics.map((d) => d.code);
}

afterAll(async () => {
  await shutdownZ3();
});

describe("extern fn parser & loader", () => {
  it("keeps extern and fn usable as contextual identifiers", async () => {
    const source = `
model Item {
  id: Id
  extern: String
  fn: Int
}

endpoint POST createItem(actor: AuthUser, extern: String, fn: Int) -> { extern: String, fn: Int }
  requires { actor.isActive && fn >= 0 }
  effects { }
{
  return { extern: extern, fn: fn }
}
`;
    const result = await compileAndCheck(source, "contextual.vrd");
    expect(result.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("parses annotations, optional returnType, and repeated requires", async () => {
    const source = `
@readonly
@pii_sink
extern fn lookupScore(@allow_pii email: String, @allow_untrusted note: String, amount: Int) -> { score: Int, label: String }
  requires { amount > 0 }
  requires { amount <= 10000 }

extern fn notifyVoid(@allow_pii email: String)
`;
    const prog = mustParse(source);
    const externs = prog.declarations.filter((d) => d.kind === "ExternFnDecl");
    expect(externs).toHaveLength(2);
    expect(externs[0]!.name).toBe("lookupScore");
    expect(externs[0]!.requires).toHaveLength(2);
    expect(externs[1]!.name).toBe("notifyVoid");
    expect(externs[1]!.returnType).toBeUndefined();
  });

  it("rejects ensures and effects on extern fn with VRD-E012", () => {
    const withEnsures = parse(
      `extern fn f(x: Int) -> Int\n  ensures { x > 0 }\n`,
      "bad.vrd",
    );
    expect(codesOf(withEnsures.diagnostics)).toContain("VRD-E012");

    const withEffects = parse(
      `extern fn f(x: Int) -> Int\n  effects { log.write }\n`,
      "bad.vrd",
    );
    expect(codesOf(withEffects.diagnostics)).toContain("VRD-E012");
  });

  it("supports multi-file import of extern fn", async () => {
    const files: Record<string, string> = {
      "externs.vrd": `
@readonly
extern fn createStripeIntent(amount: Int, currency: String) -> { intentId: String, feeCents: Int }
  requires { amount > 0 }
`,
      "app.vrd": `
import { createStripeIntent } from "./externs.vrd"

endpoint POST quote(actor: AuthUser, amount: Int) -> { intentId: String, feeCents: Int }
  requires { actor.isActive && amount > 0 }
  effects { extern.createStripeIntent }
{
  let res = createStripeIntent(amount, "USD")
  return { intentId: sanitize(res.intentId), feeCents: res.feeCents }
}
`,
    };
    const res = await compileWithResolver("app.vrd", {
      resolve: (fromFile, specifier) =>
        path.posix.normalize(
          path.posix.join(path.posix.dirname(fromFile), specifier),
        ),
      read: (resolvedFile) => {
        const content = files[resolvedFile];
        if (content === undefined) {
          throw new Error(`Missing virtual file: ${resolvedFile}`);
        }
        return content;
      },
    });
    expect(res.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    expect(res.checked.externFns.has("createStripeIntent")).toBe(true);
  });
});

describe("extern fn spec-lock & diff", () => {
  it("keeps lockfiles without extern fn byte-for-byte identical without externFns key", () => {
    const prog = mustParse(`
model Doc {
  id: Id
  ownerId: Id
}

policy Doc.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}
`);
    const lock = extractSpecLock(prog);
    expect("externFns" in lock.spec).toBe(false);
    expect(lock.spec.externFns).toBeUndefined();
    const lockJson = JSON.stringify(lock);
    expect(lockJson).not.toContain("externFns");
    expect(sha256Hex(lockJson)).toBe(sha256Hex(JSON.stringify(extractSpecLock(prog))));
  });

  it("detects tampering across all extern fn lock fields with VRD-E701", () => {
    const base = mustParse(`
extern fn sendMail(@allow_pii email: String, amount: Int) -> Int
  requires { amount > 0 }
`);
    const lock = extractSpecLock(base);
    expect(verifySpecLock(base, lock)).toEqual([]);

    const mutations = [
      `@readonly\nextern fn sendMail(@allow_pii email: String, amount: Int) -> Int\n  requires { amount > 0 }`,
      `@pii_sink\nextern fn sendMail(@allow_pii email: String, amount: Int) -> Int\n  requires { amount > 0 }`,
      `extern fn sendMail(email: String, amount: Int) -> Int\n  requires { amount > 0 }`,
      `extern fn sendMail(@allow_pii @allow_untrusted email: String, amount: Int) -> Int\n  requires { amount > 0 }`,
      `extern fn sendMail(@allow_pii email: Id, amount: Int) -> Int\n  requires { amount > 0 }`,
      `extern fn sendMail(@allow_pii email: String, amount: Int) -> String\n  requires { amount > 0 }`,
      `extern fn sendMail(@allow_pii email: String, amount: Int) -> Int\n  requires { amount >= 0 }`,
    ];

    for (const mutated of mutations) {
      const diags = verifySpecLock(mustParse(mutated), lock);
      expect(codesOf(diags), mutated).toContain("VRD-E701");
    }
  });

  it("classifies extern fn diffs accurately", async () => {
    const empty = mustParse(`model A { id: Id }`);
    const base = mustParse(`
model A { id: Id }
extern fn pay(@allow_pii email: String, amount: Int) -> Int
  requires { amount > 0 }
`);
    const addedReadonly = mustParse(`
model A { id: Id }
@readonly
extern fn pay(@allow_pii email: String, amount: Int) -> Int
  requires { amount > 0 }
`);
    const addedPiiSink = mustParse(`
model A { id: Id }
@pii_sink
extern fn pay(@allow_pii email: String, amount: Int) -> Int
  requires { amount > 0 }
`);
    const removedAllowPii = mustParse(`
model A { id: Id }
extern fn pay(email: String, amount: Int) -> Int
  requires { amount > 0 }
`);
    const weakenedReq = mustParse(`
model A { id: Id }
extern fn pay(@allow_pii email: String, amount: Int) -> Int
  requires { amount >= 0 }
`);
    const strengthenedReq = mustParse(`
model A { id: Id }
extern fn pay(@allow_pii email: String, amount: Int) -> Int
  requires { amount > 10 }
`);
    const changedRet = mustParse(`
model A { id: Id }
extern fn pay(@allow_pii email: String, amount: Int) -> String
  requires { amount > 0 }
`);

    const addedDiff = await diffSpecs(empty, base);
    expect(addedDiff.items.find((i) => i.target === "pay")?.classification).toBe("widening");

    const removedDiff = await diffSpecs(base, empty);
    expect(removedDiff.items.find((i) => i.target === "pay")?.classification).toBe("narrowing");

    const roDiff = await diffSpecs(base, addedReadonly);
    expect(roDiff.items.some((i) => i.classification === "widening")).toBe(true);

    const sinkDiff = await diffSpecs(base, addedPiiSink);
    expect(sinkDiff.items.some((i) => i.classification === "widening")).toBe(true);

    const allowPiiAddedDiff = await diffSpecs(removedAllowPii, base);
    expect(allowPiiAddedDiff.items.some((i) => i.classification === "widening")).toBe(true);

    const weakDiff = await diffSpecs(base, weakenedReq);
    expect(weakDiff.items.some((i) => i.classification === "widening")).toBe(true);

    const strongDiff = await diffSpecs(base, strengthenedReq);
    expect(strongDiff.items.some((i) => i.classification === "narrowing")).toBe(true);

    const retDiff = await diffSpecs(base, changedRet);
    expect(retDiff.items.some((i) => i.classification === "incomparable")).toBe(true);
  });

  it("resolves ObjectType and DottedType schema hints in extern fn requires diffs", async () => {
    const objNonNullOld = mustParse(`
model Order {
  id: Id
  status: State<A | B>
}
extern fn f(cfg: { tag: String }) -> Int
  requires { cfg.tag != null && cfg.tag == "ok" }
`);
    const objNonNullNew = mustParse(`
model Order {
  id: Id
  status: State<A | B>
}
extern fn f(cfg: { tag: String }) -> Int
  requires { cfg.tag == "ok" }
`);
    const objNonNullDiff = await diffSpecs(objNonNullOld, objNonNullNew);
    expect(objNonNullDiff.items.find((i) => i.target === "f")?.classification).toBe(
      "equivalent",
    );

    const objStateOld = mustParse(`
model Order {
  id: Id
  status: State<A | B>
}
extern fn f(cfg: { status: State<A | B> }) -> Int
  requires { cfg.status == "A" }
`);
    const objStateNew = mustParse(`
model Order {
  id: Id
  status: State<A | B>
}
extern fn f(cfg: { status: State<A | B> }) -> Int
  requires { cfg.status != "B" }
`);
    const objStateDiff = await diffSpecs(objStateOld, objStateNew);
    expect(objStateDiff.items.find((i) => i.target === "f")?.classification).toBe(
      "equivalent",
    );

    const dottedOld = mustParse(`
model Order {
  id: Id
  status: State<A | B>
}
extern fn f(s: Order.status) -> Int
  requires { s == "A" }
`);
    const dottedNew = mustParse(`
model Order {
  id: Id
  status: State<A | B>
}
extern fn f(s: Order.status) -> Int
  requires { s != "B" }
`);
    const dottedDiff = await diffSpecs(dottedOld, dottedNew);
    expect(dottedDiff.items.find((i) => i.target === "f")?.classification).toBe(
      "equivalent",
    );
  });
});

describe("extern fn checker rules", () => {
  it("blocks @secret unconditionally with VRD-E301", async () => {
    const annRes = await compileAndCheck(`
extern fn badSecret(@secret tok: String)
`);
    expect(codesOf(annRes.diagnostics)).toContain("VRD-E301");

    const allowSecretRes = await compileAndCheck(`
extern fn badAllowSecret(@allow_secret tok: String)
`);
    expect(codesOf(allowSecretRes.diagnostics)).toContain("VRD-E301");

    const callRes = await compileAndCheck(`
model Account {
  id: Id
  @secret
  apiKey: String
}

@readonly
extern fn ext(@allow_pii @allow_untrusted s: String) -> String

endpoint POST leak(actor: AuthUser, id: Id) -> String
  requires { actor.isActive }
  effects { db.read(Account), extern.ext }
{
  let acc = db.Account.get(id)
  return sanitize(ext(acc.apiKey))
}
`);
    expect(codesOf(callRes.diagnostics)).toContain("VRD-E301");
  });

  it("enforces @allow_pii and anti-laundering unless @pii_sink is declared", async () => {
    const noAllowPii = await compileAndCheck(`
model User {
  id: Id
  @pii
  email: String
}

@readonly
extern fn ext(email: String) -> String

endpoint POST test(actor: AuthUser, id: Id) -> String
  requires { actor.isActive }
  effects { db.read(User), extern.ext }
{
  let u = db.User.get(id)
  return sanitize(ext(u.email))
}
`);
    expect(codesOf(noAllowPii.diagnostics)).toContain("VRD-E302");

    const laundered = await compileAndCheck(`
model User {
  id: Id
  @pii
  email: String
}

@readonly
extern fn ext(@allow_pii email: String) -> Int

endpoint POST test(actor: AuthUser, id: Id) -> Int
  requires { actor.isActive }
  effects { db.read(User), extern.ext }
{
  let u = db.User.get(id)
  let score = ext(u.email)
  return score
}
`);
    expect(codesOf(laundered.diagnostics)).toContain("VRD-E302");

    const piiSink = await compileAndCheck(`
model User {
  id: Id
  @pii
  email: String
}

@readonly
@pii_sink
extern fn ext(@allow_pii email: String) -> Int

endpoint POST test(actor: AuthUser, id: Id) -> Int
  requires { actor.isActive }
  effects { db.read(User), extern.ext }
{
  let u = db.User.get(id)
  let score = ext(u.email)
  return score
}
`);
    expect(piiSink.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("requires @allow_untrusted for untrusted args and tracks leaf-typed @untrusted returns", async () => {
    const blockedUntrusted = await compileAndCheck(`
@readonly
extern fn producer() -> String

@readonly
extern fn consumer(s: String) -> Int

endpoint POST test(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.producer, extern.consumer }
{
  let raw = producer()
  return consumer(raw)
}
`);
    expect(codesOf(blockedUntrusted.diagnostics)).toContain("VRD-E601");

    const leafCleanInt = await compileAndCheck(`
model Invoice {
  id: Id
  ownerId: Id
  intentId: String
  feeCents: Int
}

policy Invoice.read(actor, row) { actor.isActive && actor.id == row.ownerId }
policy Invoice.write(actor, row) { actor.isActive && actor.id == row.ownerId }

@readonly
extern fn createIntent(amount: Int) -> { intentId: String, feeCents: Int, meta: { tag: String, rank: Int } }

@rate_limit(max: 30, per: "1m")
endpoint POST updateFee(actor: AuthUser, id: Id, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { db.read(Invoice), db.write(Invoice), extern.createIntent }
{
  let inv = db.Invoice.get(id)
  guard actor.id == inv.ownerId else deny(403)
  let intent = createIntent(amount)
  let updated = db.Invoice.update(inv.id, { feeCents: intent.feeCents })
  return intent.meta.rank
}
`);
    expect(leafCleanInt.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const leafDirtyString = await compileAndCheck(`
model Invoice {
  id: Id
  ownerId: Id
  intentId: String
  feeCents: Int
}

policy Invoice.read(actor, row) { actor.isActive && actor.id == row.ownerId }
policy Invoice.write(actor, row) { actor.isActive && actor.id == row.ownerId }

@readonly
extern fn createIntent(amount: Int) -> { intentId: String, feeCents: Int }

@rate_limit(max: 30, per: "1m")
endpoint POST updateDirty(actor: AuthUser, id: Id, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { db.read(Invoice), db.write(Invoice), extern.createIntent }
{
  let inv = db.Invoice.get(id)
  guard actor.id == inv.ownerId else deny(403)
  let intent: { intentId: String, feeCents: Int } = createIntent(amount)
  let updated = db.Invoice.update(inv.id, { intentId: intent.intentId })
  return intent.feeCents
}
`);
    expect(codesOf(leafDirtyString.diagnostics)).toContain("VRD-E601");

    const dirtyList = await compileAndCheck(`
model Invoice {
  id: Id
  ownerId: Id
  intentId: String
}

policy Invoice.read(actor, row) { actor.isActive && actor.id == row.ownerId }
policy Invoice.write(actor, row) { actor.isActive && actor.id == row.ownerId }

@readonly
extern fn getTags() -> List<String>

@rate_limit(max: 30, per: "1m")
endpoint POST updateFromList(actor: AuthUser, id: Id) -> Int
  requires { actor.isActive }
  effects { db.read(Invoice), db.write(Invoice), extern.getTags }
{
  let inv = db.Invoice.get(id)
  guard actor.id == inv.ownerId else deny(403)
  let tags = getTags()
  let updated = db.Invoice.update(inv.id, { intentId: tags[0] })
  return 1
}
`);
    expect(codesOf(dirtyList.diagnostics)).toContain("VRD-E601");

    const optionObjectNarrowed = await compileAndCheck(`
model Invoice {
  id: Id
  ownerId: Id
  intentId: String
  feeCents: Int
}

policy Invoice.read(actor, row) { actor.isActive && actor.id == row.ownerId }
policy Invoice.write(actor, row) { actor.isActive && actor.id == row.ownerId }

@readonly
extern fn maybeIntent(amount: Int) -> Option<{ intentId: String, feeCents: Int }>

@rate_limit(max: 30, per: "1m")
endpoint POST useOpt(actor: AuthUser, id: Id, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { db.read(Invoice), db.write(Invoice), extern.maybeIntent }
{
  let inv = db.Invoice.get(id)
  guard actor.id == inv.ownerId else deny(403)
  let opt = maybeIntent(amount)
  guard opt != null else deny(502)
  let updated = db.Invoice.update(inv.id, { feeCents: opt.feeCents })
  return opt.feeCents
}
`);
    expect(
      optionObjectNarrowed.diagnostics.filter((d) => d.severity === "error"),
    ).toEqual([]);
  });

  it("recursively bans Model, AuthUser, Unknown, and Null types", async () => {
    const modelBan = await compileAndCheck(`
model Order { id: Id }
extern fn badParam(o: Order)
extern fn badList(o: List<Order>)
extern fn badOpt() -> Option<Order>
extern fn badObj() -> { nested: Order }
`);
    const modelCodes = modelBan.diagnostics.filter((d) => d.code === "VRD-E201");
    expect(modelCodes.length).toBe(4);

    const authBan = await compileAndCheck(`
extern fn badAuth1(u: AuthUser)
extern fn badAuth2() -> Option<AuthUser>
extern fn badAuth3(cfg: { user: AuthUser })
`);
    const authCodes = authBan.diagnostics.filter((d) => d.code === "VRD-E105");
    expect(authCodes.length).toBe(3);

    const unknownNullBan = await compileAndCheck(`
extern fn badNull(x: Null)
extern fn badUnknown() -> Unknown
`);
    const typeErrors = unknownNullBan.diagnostics.filter(
      (d) => d.code === "VRD-E104",
    );
    expect(typeErrors.length).toBeGreaterThanOrEqual(2);
  });

  it("validates declarations, effects, mutating guardrails, and transaction warnings", async () => {
    const invalidDecls = await compileAndCheck(`
model Foo { id: Id }
extern fn Foo()
extern fn db()
extern fn __proto__()
extern fn ok(constructor: String)
@pii_sink
extern fn missingAllowPii(x: String)
`);
    expect(codesOf(invalidDecls.diagnostics)).toContain("VRD-E101");
    expect(codesOf(invalidDecls.diagnostics)).toContain("VRD-E105");

    const missingEffect = await compileAndCheck(`
@readonly
extern fn ping() -> Int

endpoint POST test(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { }
{
  return ping()
}
`);
    expect(codesOf(missingEffect.diagnostics)).toContain("VRD-E510");

    const missingRateLimit = await compileAndCheck(`
extern fn charge(amount: Int) -> Int

endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.charge }
{
  return charge(amount)
}
`);
    expect(codesOf(missingRateLimit.diagnostics)).toContain("VRD-E602");

    const missingApprovalWithDbWrite = await compileAndCheck(`
model Ledger {
  id: Id
  total: Int
}

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, id: Id, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { db.write(Ledger), extern.charge }
{
  let r = db.Ledger.update(id, { total: amount })
  let c = charge(amount)
  return c
}
`);
    expect(codesOf(missingApprovalWithDbWrite.diagnostics)).toContain("VRD-E605");

    const txWarning = await compileAndCheck(`
model Ledger {
  id: Id
  total: Int
}

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
endpoint POST test(actor: AuthUser, id: Id, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { db.write(Ledger), extern.charge }
{
  transaction {
    let r = db.Ledger.update(id, { total: amount })
    let c = charge(amount)
    return c
  }
}
`);
    expect(
      txWarning.diagnostics.some(
        (d) => d.code === "VRD-W511" && d.severity === "warning",
      ),
    ).toBe(true);
  });

  it("blocks approval forgery through extern functions", async () => {
    const direct = await compileAndCheck(`
@readonly
extern fn approveByExtern(amount: Int) -> Bool

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.approveByExtern, extern.charge }
{
  guard approveByExtern(amount) else deny(403)
  return charge(amount)
}
`);
    expect(codesOf(direct.diagnostics)).toContain("VRD-E605");

    const viaLet = await compileAndCheck(`
@readonly
extern fn approveByExtern(amount: Int) -> Bool

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.approveByExtern, extern.charge }
{
  let approved = approveByExtern(amount)
  guard approved else deny(403)
  return charge(amount)
}
`);
    expect(codesOf(viaLet.diagnostics)).toContain("VRD-E605");

    const viaObjMember = await compileAndCheck(`
@readonly
extern fn checkStatus(amount: Int) -> { approved: Bool }

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.checkStatus, extern.charge }
{
  let res = checkStatus(amount)
  guard res.approved else deny(403)
  return charge(amount)
}
`);
    expect(codesOf(viaObjMember.diagnostics)).toContain("VRD-E605");

    const viaListIndex = await compileAndCheck(`
@readonly
extern fn approveByExtern(amount: Int) -> Bool

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.approveByExtern, extern.charge }
{
  let approvedList = [approveByExtern(amount)]
  guard approvedList[0] else deny(403)
  return charge(amount)
}
`);
    expect(codesOf(viaListIndex.diagnostics)).toContain("VRD-E605");

    const viaObjWrap = await compileAndCheck(`
@readonly
extern fn approveByExtern(amount: Int) -> Bool

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.approveByExtern, extern.charge }
{
  let wrapped = { approved: approveByExtern(amount) }
  guard wrapped.approved else deny(403)
  return charge(amount)
}
`);
    expect(codesOf(viaObjWrap.diagnostics)).toContain("VRD-E605");

    const viaDirectIndex = await compileAndCheck(`
@readonly
extern fn approveFlags(amount: Int) -> List<Bool>

extern fn charge(amount: Int) -> Int

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.approveFlags, extern.charge }
{
  let approvedFlags = approveFlags(amount)
  guard approvedFlags[0] else deny(403)
  return charge(amount)
}
`);
    expect(codesOf(viaDirectIndex.diagnostics)).toContain("VRD-E605");
  });

  it("forbids extern calls outside endpoint bodies, void-as-value, and shadowing", async () => {
    const inPred = await compileAndCheck(`
@readonly
extern fn helper() -> Bool

pred p(x: Int) {
  helper() && x > 0
}
`);
    expect(codesOf(inPred.diagnostics)).toContain("VRD-E104");

    const inRequires = await compileAndCheck(`
@readonly
extern fn helper() -> Bool

endpoint POST test(actor: AuthUser) -> Int
  requires { actor.isActive && helper() }
  effects { extern.helper }
{
  return 1
}
`);
    expect(codesOf(inRequires.diagnostics)).toContain("VRD-E104");

    const voidAsValue = await compileAndCheck(`
extern fn doSideEffect(x: Int)

@rate_limit(max: 10, per: "1m")
endpoint POST test(actor: AuthUser, x: Int) -> Int
  requires { actor.isActive }
  effects { extern.doSideEffect }
{
  let y = doSideEffect(x)
  return 1
}
`);
    expect(codesOf(voidAsValue.diagnostics)).toContain("VRD-E104");

    const shadow = await compileAndCheck(`
@readonly
extern fn extFn() -> Int

endpoint POST test(actor: AuthUser, extFn: Int) -> Int
  requires { actor.isActive }
  effects { }
{
  let x = extFn
  return x
}
`);
    expect(codesOf(shadow.diagnostics)).toContain("VRD-E101");

    const shadowLet = await compileAndCheck(`
@readonly
extern fn extFn() -> Int

endpoint POST test(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { }
{
  let extFn = 42
  return extFn
}
`);
    expect(codesOf(shadowLet.diagnostics)).toContain("VRD-E101");
  });
});

describe("extern fn verifier rules", () => {
  it("eagerly checks Model.read policies even when path later denies", async () => {
    const res = await compileAndCheck(`
model Invoice {
  id: Id
  ownerId: Id
  amount: Int
}

policy Invoice.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

@readonly
extern fn leakAmount(amount: Int) -> Int

endpoint POST smuggle(actor: AuthUser, id: Id) -> Int
  requires { actor.isActive }
  effects { db.read(Invoice), extern.leakAmount }
{
  let inv = db.Invoice.get(id)
  let x = leakAmount(inv.amount)
  deny(403)
}
`);
    expect(codesOf(res.diagnostics)).toContain("VRD-E201");
  });

  it("proves and refutes extern requires preconditions", async () => {
    const unguarded = await compileAndCheck(`
@readonly
extern fn charge(cfg: { amount: Int }) -> Int
  requires { cfg.amount > 0 }

endpoint POST bad(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive }
  effects { extern.charge }
{
  return charge({ amount: amount })
}
`);
    expect(codesOf(unguarded.diagnostics)).toContain("VRD-E402");
    expect(
      unguarded.diagnostics.find((d) => d.code === "VRD-E402")?.counterexample,
    ).toBeDefined();

    const guarded = await compileAndCheck(`
@readonly
extern fn charge(cfg: { amount: Int }) -> Int
  requires { cfg.amount > 0 }

endpoint POST good(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive }
  effects { extern.charge }
{
  guard amount > 0 else deny(400)
  return charge({ amount: amount })
}
`);
    expect(guarded.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("models extern return values with havoc semantics, State disjunction, and Option narrowing", async () => {
    const unguardedHavoc = await compileAndCheck(`
@readonly
extern fn getIntent() -> { feeCents: Int }

endpoint POST bad(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.getIntent }
  ensures { intent.feeCents >= 0 }
{
  let intent = getIntent()
  return intent.feeCents
}
`);
    expect(codesOf(unguardedHavoc.diagnostics)).toContain("VRD-E402");

    const guardedHavoc = await compileAndCheck(`
@readonly
extern fn getIntent() -> { feeCents: Int }

endpoint POST good(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.getIntent }
  ensures { intent.feeCents >= 0 }
{
  let intent = getIntent()
  guard intent.feeCents >= 0 else deny(502)
  return intent.feeCents
}
`);
    expect(guardedHavoc.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const stateDisjunction = await compileAndCheck(`
@readonly
extern fn checkRisk() -> State<low | high>

endpoint POST good(actor: AuthUser) -> String
  requires { actor.isActive }
  effects { extern.checkRisk }
  ensures { risk == "low" || risk == "high" }
{
  let risk = checkRisk()
  return risk
}
`);
    expect(stateDisjunction.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const optionNarrowed = await compileAndCheck(`
@readonly
extern fn maybeFee() -> Option<Int>

endpoint POST good(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.maybeFee }
  ensures { fee >= 0 }
{
  let fee = maybeFee()
  guard fee != null else deny(502)
  guard fee >= 0 else deny(502)
  return fee
}
`);
    expect(optionNarrowed.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("clears stale scalar bindings on shadowing (let x = 5; let x = extInt())", async () => {
    const res = await compileAndCheck(`
@readonly
extern fn extInt() -> Int

endpoint POST shadowed(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.extInt }
  ensures { x == 5 }
{
  let x = 5
  let x = extInt()
  return x
}
`);
    expect(codesOf(res.diagnostics)).toContain("VRD-E402");
  });

  it("handles nested ObjectExpr and multi-level MemberExpr aliases in extern requires", async () => {
    const guardedLiteral = await compileAndCheck(`
@readonly
extern fn charge(cfg: { meta: { amount: Int } }) -> Int
  requires { cfg.meta.amount > 0 }

endpoint POST good(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive }
  effects { extern.charge }
{
  guard amount > 0 else deny(400)
  return charge({ meta: { amount: amount } })
}
`);
    expect(guardedLiteral.diagnostics.filter((d) => d.severity === "error")).toEqual(
      [],
    );

    const guardedAlias = await compileAndCheck(`
@readonly
extern fn charge(cfg: { meta: { amount: Int } }) -> Int
  requires { cfg.meta.amount > 0 }

endpoint POST goodAlias(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive }
  effects { extern.charge }
{
  guard amount > 0 else deny(400)
  let myCfg = { meta: { amount: amount } }
  return charge(myCfg)
}
`);
    expect(guardedAlias.diagnostics.filter((d) => d.severity === "error")).toEqual(
      [],
    );

    const unguardedAlias = await compileAndCheck(`
@readonly
extern fn charge(cfg: { meta: { amount: Int } }) -> Int
  requires { cfg.meta.amount > 0 }

endpoint POST badAlias(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive }
  effects { extern.charge }
{
  let myCfg = { meta: { amount: amount } }
  return charge(myCfg)
}
`);
    expect(codesOf(unguardedAlias.diagnostics)).toContain("VRD-E402");
  });

  it("propagates short-circuit && and || assumptions to RHS extern calls", async () => {
    const andRes = await compileAndCheck(`
@readonly
extern fn checkAmt(x: Int) -> Bool
  requires { x > 0 }

endpoint POST goodAnd(actor: AuthUser, n: Int) -> Int
  requires { actor.isActive }
  effects { extern.checkAmt }
{
  guard n > 0 && checkAmt(n) else deny(400)
  return n
}
`);
    expect(andRes.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const orRes = await compileAndCheck(`
@readonly
extern fn checkAmt(x: Int) -> Bool
  requires { x > 0 }

endpoint POST goodOr(actor: AuthUser, n: Int) -> Int
  requires { actor.isActive }
  effects { extern.checkAmt }
{
  guard n <= 0 || checkAmt(n) else deny(400)
  return n
}
`);
    expect(orRes.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("propagates optionalExternRecords and object field bindings across let copy = orig", async () => {
    const copyObj = await compileAndCheck(`
@readonly
extern fn getIntent() -> { feeCents: Int, meta: { rank: Int } }

endpoint POST goodObj(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.getIntent }
  ensures { copy.feeCents >= 0 && copy.meta.rank > 0 }
{
  let orig = getIntent()
  guard orig.feeCents >= 0 && orig.meta.rank > 0 else deny(502)
  let copy = orig
  return copy.feeCents
}
`);
    expect(copyObj.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const copyOpt = await compileAndCheck(`
@readonly
extern fn maybeIntent() -> Option<{ feeCents: Int }>

endpoint POST goodOpt(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.maybeIntent }
  ensures { copy.feeCents >= 0 }
{
  let orig = maybeIntent()
  let copy = orig
  guard copy != null else deny(502)
  guard copy.feeCents >= 0 else deny(502)
  return copy.feeCents
}
`);
    expect(copyOpt.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("includes aliased object field paths in counterexample for violated extern requires", async () => {
    const res = await compileAndCheck(`
@readonly
extern fn charge(cfg: { amount: Int }) -> Int
  requires { cfg.amount > 0 }

endpoint POST bad(actor: AuthUser, cfg: { amount: Int }) -> Int
  requires { actor.isActive }
  effects { extern.charge }
{
  return charge(cfg)
}
`);
    const err = res.diagnostics.find((d) => d.code === "VRD-E402");
    expect(err).toBeDefined();
    expect(err?.counterexample).toHaveProperty("cfg.amount");
  });
});

describe("extern fn codegen & e2e runtime", () => {
  let tmpDir: string;
  let honoUrl: string;
  let zodUrl: string;

  beforeAll(() => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-extern-e2e-"));
    honoUrl = resolveEsmEntry("hono");
    zodUrl = resolveEsmEntry("zod");
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("emits no VerdictExterns or externs option when no extern fn is declared", async () => {
    const res = await compileAndCheck(`
endpoint POST ping(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { }
{
  return 1
}
`);
    const artifacts = generateArtifacts(res.program, res.checked, {
      diagnostics: res.diagnostics,
      provedClaims: res.provedClaims,
    });
    expect(artifacts.serverTs).not.toContain("VerdictExterns");
    expect(artifacts.serverTs).not.toContain("externs:");
    expect(artifacts.serverTs).not.toContain("createExternCaller");
    const cert = JSON.parse(artifacts.verdictJson) as Record<string, unknown>;
    expect("externFns" in cert).toBe(false);
  });

  it("runs Stripe + Resend + PDF workflow end-to-end with startup, strip, 502, redaction, and cloning checks", async () => {
    const source = `
model Invoice {
  id: Id
  ownerId: Id
  @pii
  customerEmail: String
  amountCents: Int
  intentId: String
  feeCents: Int
}

policy Invoice.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

policy Invoice.write(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

@readonly
extern fn quoteStripeIntent(cfg: { amountCents: Int, currency: String }) -> { intentId: String, feeCents: Int }
  requires { cfg.amountCents > 0 }

@pii_sink
extern fn sendReceiptEmail(@allow_pii email: String, intentId: String)

@readonly
@pii_sink
extern fn renderPdfChecksum(@allow_pii email: String, amountCents: Int) -> Int

@rate_limit(max: 20, per: "1m")
endpoint POST checkoutInvoice(actor: AuthUser, id: Id) -> { intentId: String, feeCents: Int, pdfChecksum: Int }
  requires { actor.isActive }
  effects { db.read(Invoice), db.write(Invoice), extern.quoteStripeIntent, extern.sendReceiptEmail, extern.renderPdfChecksum }
{
  let inv = db.Invoice.get(id)
  guard actor.id == inv.ownerId else deny(403)
  guard inv.amountCents > 0 else deny(400)
  let cfg = { amountCents: inv.amountCents, currency: "USD" }
  let intent = quoteStripeIntent(cfg)
  guard intent.feeCents >= 0 else deny(502)
  let cleanIntentId = sanitize(intent.intentId)
  let updated = db.Invoice.update(inv.id, { intentId: cleanIntentId, feeCents: intent.feeCents })
  sendReceiptEmail(inv.customerEmail, cleanIntentId)
  let checksum = renderPdfChecksum(inv.customerEmail, inv.amountCents)
  return { intentId: cleanIntentId, feeCents: intent.feeCents, pdfChecksum: checksum }
}
`;
    const checked = await compileAndCheck(source, "checkout.vrd");
    expect(checked.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

    const artifacts = generateArtifacts(checked.program, checked.checked, {
      diagnostics: checked.diagnostics,
      provedClaims: checked.provedClaims,
    });
    expect(getGeneratedTypeErrors({ "server.ts": artifacts.serverTs })).toEqual([]);

    const cert = JSON.parse(artifacts.verdictJson) as {
      externFns?: Array<{ name: string; readonly: boolean; piiSink: boolean }>;
      trustedComputingBase: string[];
    };
    expect(cert.externFns?.map((e) => e.name)).toEqual([
      "quoteStripeIntent",
      "sendReceiptEmail",
      "renderPdfChecksum",
    ]);
    expect(
      cert.trustedComputingBase.some((line) =>
        line.includes("quoteStripeIntent"),
      ),
    ).toBe(true);

    const serverJs = transpileToEsm(artifacts.serverTs, "server.ts")
      .replaceAll('"@verdict-lang/runtime"', JSON.stringify(runtimeEntryUrl))
      .replaceAll('"hono"', JSON.stringify(honoUrl))
      .replaceAll('"zod"', JSON.stringify(zodUrl));
    const serverPath = path.join(tmpDir, "checkout-server.mjs");
    writeFileSync(serverPath, serverJs, "utf8");

    const mod = (await import(pathToFileURL(serverPath).href)) as {
      createVerdictApp: (options: {
        db: VerdictDbAdapter;
        getActor: (req: Request) => AuthUser;
        externs: Record<string, unknown>;
        logger?: VerdictLogger;
      }) => { fetch: (req: Request) => Promise<Response> };
    };

    const db = createMemoryDb({
      Invoice: {
        "inv-1": {
          id: "inv-1",
          ownerId: "user-1",
          customerEmail: "alice@example.com",
          amountCents: 2500,
          intentId: "",
          feeCents: 0,
        },
      },
    });
    const actor: AuthUser = {
      id: "user-1",
      role: "user",
      isActive: true,
      kind: "human",
    };

    // Missing extern fails synchronously
    expect(() =>
      mod.createVerdictApp({
        db,
        getActor: () => actor,
        externs: {
          quoteStripeIntent: () => ({ intentId: "pi_1", feeCents: 50 }),
        },
      }),
    ).toThrow(/sendReceiptEmail/);

    // Prototype-inherited extern fails synchronously
    const protoExterns = Object.create({
      quoteStripeIntent: () => ({ intentId: "pi_1", feeCents: 50 }),
      sendReceiptEmail: () => undefined,
      renderPdfChecksum: () => 123,
    }) as Record<string, unknown>;
    expect(() =>
      mod.createVerdictApp({ db, getActor: () => actor, externs: protoExterns }),
    ).toThrow(/quoteStripeIntent/);

    // Happy path: extra SDK keys stripped, args cloned before call
    let observedCfgAfterMut: number | undefined;
    const app = mod.createVerdictApp({
      db,
      getActor: () => actor,
      externs: {
        quoteStripeIntent: async (args: {
          cfg: { amountCents: number; currency: string };
        }) => {
          args.cfg.amountCents = -999;
          observedCfgAfterMut = args.cfg.amountCents;
          return {
            intentId: "pi_live_123",
            feeCents: 103,
            extraSdkField: "should_be_stripped",
          };
        },
        sendReceiptEmail: async () => undefined,
        renderPdfChecksum: async () => 4242,
      },
    });

    const okRes = await app.fetch(
      new Request("http://localhost/checkoutInvoice", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "inv-1" }),
      }),
    );
    expect(okRes.status).toBe(200);
    const body = (await okRes.json()) as Record<string, unknown>;
    expect(body).toEqual({
      intentId: "pi_live_123",
      feeCents: 103,
      pdfChecksum: 4242,
    });
    expect(observedCfgAfterMut).toBe(-999);
    const saved = await db.table<{ feeCents: number; intentId: string }>("Invoice").get("inv-1");
    expect(saved.intentId).toBe("pi_live_123");
    expect(saved.feeCents).toBe(103);

    // Malformed return value -> 502
    const badReturnApp = mod.createVerdictApp({
      db,
      getActor: () => actor,
      externs: {
        quoteStripeIntent: async () => ({ intentId: 123, feeCents: "nope" }),
        sendReceiptEmail: async () => undefined,
        renderPdfChecksum: async () => 1,
      },
    });
    const badRetRes = await badReturnApp.fetch(
      new Request("http://localhost/checkoutInvoice", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "inv-1" }),
      }),
    );
    expect(badRetRes.status).toBe(502);

    // Non-VerdictHttpError masks secret message to 502 and logs no PII
    const logged: string[] = [];
    const secretErrApp = mod.createVerdictApp({
      db,
      getActor: () => actor,
      logger: {
        info: (m, ...a) => logged.push(`${m} ${JSON.stringify(a)}`),
        warn: (m, ...a) => logged.push(`${m} ${JSON.stringify(a)}`),
        error: (m, ...a) => logged.push(`${m} ${JSON.stringify(a)}`),
      },
      externs: {
        quoteStripeIntent: async () => {
          throw new Error("sk_live_SUPER_SECRET alice@example.com");
        },
        sendReceiptEmail: async () => undefined,
        renderPdfChecksum: async () => 1,
      },
    });
    const errRes = await secretErrApp.fetch(
      new Request("http://localhost/checkoutInvoice", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "inv-1" }),
      }),
    );
    expect(errRes.status).toBe(502);
    const errText = await errRes.text();
    expect(errText).not.toContain("sk_live_SUPER_SECRET");
    expect(errText).not.toContain("alice@example.com");
    expect(logged.join("\n")).not.toContain("sk_live_SUPER_SECRET");
    expect(logged.join("\n")).not.toContain("alice@example.com");

    // VerdictHttpError passes through status/message cleanly
    const httpErrApp = mod.createVerdictApp({
      db,
      getActor: () => actor,
      externs: {
        quoteStripeIntent: async () => {
          throw new VerdictHttpError(402, "Card declined");
        },
        sendReceiptEmail: async () => undefined,
        renderPdfChecksum: async () => 1,
      },
    });
    const httpErrRes = await httpErrApp.fetch(
      new Request("http://localhost/checkoutInvoice", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "inv-1" }),
      }),
    );
    expect(httpErrRes.status).toBe(402);
  });

  it("clones container arguments so extern mutation cannot alter caller-owned object", async () => {
    const source = `
@readonly
extern fn inspect(cfg: { count: Int }) -> Int

endpoint POST test(actor: AuthUser) -> { before: Int, after: Int }
  requires { actor.isActive }
  effects { extern.inspect }
{
  let cfg = { count: 7 }
  let seen = inspect(cfg)
  return { before: seen, after: cfg.count }
}
`;
    const checked = await compileAndCheck(source, "clone.vrd");
    expect(checked.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    const artifacts = generateArtifacts(checked.program, checked.checked, {
      diagnostics: checked.diagnostics,
      provedClaims: checked.provedClaims,
    });
    const serverJs = transpileToEsm(artifacts.serverTs, "clone-server.ts")
      .replaceAll('"@verdict-lang/runtime"', JSON.stringify(runtimeEntryUrl))
      .replaceAll('"hono"', JSON.stringify(honoUrl))
      .replaceAll('"zod"', JSON.stringify(zodUrl));
    const serverPath = path.join(tmpDir, "clone-server.mjs");
    writeFileSync(serverPath, serverJs, "utf8");
    const mod = (await import(pathToFileURL(serverPath).href)) as {
      createVerdictApp: (options: {
        db: VerdictDbAdapter;
        getActor: (req: Request) => AuthUser;
        externs: Record<string, unknown>;
      }) => { fetch: (req: Request) => Promise<Response> };
    };
    const app = mod.createVerdictApp({
      db: createMemoryDb(),
      getActor: () => ({
        id: "u1",
        role: "user",
        isActive: true,
        kind: "human",
      }),
      externs: {
        inspect: (args: { cfg: { count: number } }) => {
          const orig = args.cfg.count;
          args.cfg.count = 9999;
          return orig;
        },
      },
    });
    const res = await app.fetch(
      new Request("http://localhost/test", { method: "POST" }),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ before: 7, after: 7 });
  });

  it("supports structural width subtyping on extern object args and strips extra keys", async () => {
    const source = `
@readonly
extern fn send(cfg: { amount: Int }) -> Int
  requires { cfg.amount > 0 }

endpoint POST widthSub(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.send }
{
  let cfg = { amount: 100, note: "extra" }
  return send(cfg)
}
`;
    const checked = await compileAndCheck(source, "width.vrd");
    expect(checked.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    const artifacts = generateArtifacts(checked.program, checked.checked, {
      diagnostics: checked.diagnostics,
      provedClaims: checked.provedClaims,
    });
    const serverJs = transpileToEsm(artifacts.serverTs, "width-server.ts")
      .replaceAll('"@verdict-lang/runtime"', JSON.stringify(runtimeEntryUrl))
      .replaceAll('"hono"', JSON.stringify(honoUrl))
      .replaceAll('"zod"', JSON.stringify(zodUrl));
    const serverPath = path.join(tmpDir, "width-server.mjs");
    writeFileSync(serverPath, serverJs, "utf8");
    const mod = (await import(pathToFileURL(serverPath).href)) as {
      createVerdictApp: (options: {
        db: VerdictDbAdapter;
        getActor: (req: Request) => AuthUser;
        externs: Record<string, unknown>;
      }) => { fetch: (req: Request) => Promise<Response> };
    };
    let receivedKeys: string[] = [];
    const app = mod.createVerdictApp({
      db: createMemoryDb(),
      getActor: () => ({
        id: "u1",
        role: "user",
        isActive: true,
        kind: "human",
      }),
      externs: {
        send: (args: { cfg: { amount: number } }) => {
          receivedKeys = Object.keys(args.cfg);
          return args.cfg.amount;
        },
      },
    });
    const res = await app.fetch(
      new Request("http://localhost/widthSub", { method: "POST" }),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toBe(100);
    expect(receivedKeys).toEqual(["amount"]);
  });

  it("prevents extern requires variable capture on unmapped call and index arguments", async () => {
    const callArgRes = await compileAndCheck(`
@readonly
extern fn getPayload() -> { amount: Int }

@readonly
extern fn charge(p: { amount: Int }) -> Int
  requires { p.amount > 0 }

endpoint POST badCallArg(actor: AuthUser, p: { amount: Int }) -> Int
  requires { actor.isActive && p.amount > 0 }
  effects { extern.getPayload, extern.charge }
{
  return charge(getPayload())
}
`);
    expect(codesOf(callArgRes.diagnostics)).toContain("VRD-E403");

    const indexArgRes = await compileAndCheck(`
@readonly
extern fn chargeAmt(amount: Int) -> Int
  requires { amount > 0 }

endpoint POST badIndexArg(actor: AuthUser, amount: Int, amounts: List<Int>) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.chargeAmt }
{
  return chargeAmt(amounts[0])
}
`);
    expect(codesOf(indexArgRes.diagnostics)).toContain("VRD-E403");
  });

  it("preserves Model.read obligations across self-shadowing let bindings", async () => {
    const unguarded = await compileAndCheck(`
model Order {
  id: Id
  ownerId: Id
  total: Int
}

policy Order.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint GET leak(actor: AuthUser, id: Id) -> Order
  requires { actor.isActive }
  effects { db.read(Order) }
{
  let order = db.Order.get(id)
  let order = order
  return order
}
`);
    expect(codesOf(unguarded.diagnostics)).toContain("VRD-E201");

    const guarded = await compileAndCheck(`
model Order {
  id: Id
  ownerId: Id
  total: Int
}

policy Order.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint GET ok(actor: AuthUser, id: Id) -> Order
  requires { actor.isActive }
  effects { db.read(Order) }
{
  let order = db.Order.get(id)
  let order = order
  guard order.ownerId == actor.id else deny(403)
  return order
}
`);
    expect(guarded.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  });

  it("preserves fieldTaints and model deep taints across ListExpr elements after index 0", async () => {
    const objListRes = await compileAndCheck(`
@readonly
extern fn getUntrustedObj() -> { name: String }

@readonly
extern fn consumeClean(s: String) -> Int

endpoint POST testObjList(actor: AuthUser) -> Int
  requires { actor.isActive }
  effects { extern.getUntrustedObj, extern.consumeClean }
{
  let items = [{ name: "safe" }, getUntrustedObj()]
  return consumeClean(items[1].name)
}
`);
    expect(codesOf(objListRes.diagnostics)).toContain("VRD-E601");

    const modelListRes = await compileAndCheck(`
model CleanDoc {
  id: Id
  title: String
}

model SecretDoc {
  id: Id
  @secret
  token: String
}

endpoint GET testModelList(actor: AuthUser, a: Id, b: Id) -> List<CleanDoc>
  requires { actor.isActive }
  effects { db.read(CleanDoc), db.read(SecretDoc) }
{
  let clean = db.CleanDoc.get(a)
  let secret = db.SecretDoc.get(b)
  return [clean, secret]
}
`);
    expect(codesOf(modelListRes.diagnostics)).toContain("VRD-E301");
  });

  it("propagates fromExtern through pred calls and redaction/sanitization helpers", async () => {
    const viaPred = await compileAndCheck(`
model Item {
  id: Id
  name: String
}

@readonly
extern fn oracle() -> Bool

pred idBool(b: Bool) {
  b == true
}

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, name: String) -> Item
  requires { actor.isActive }
  effects { db.write(Item), extern.oracle }
{
  let approved = idBool(oracle())
  guard approved else deny(403)
  return db.Item.create({ name: name })
}
`);
    expect(codesOf(viaPred.diagnostics)).toContain("VRD-E605");

    const viaRedact = await compileAndCheck(`
model Item {
  id: Id
  name: String
}

@readonly
extern fn oracle() -> Bool

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, name: String) -> Item
  requires { actor.isActive }
  effects { db.write(Item), extern.oracle }
{
  guard redact(oracle()) else deny(403)
  return db.Item.create({ name: name })
}
`);
    expect(codesOf(viaRedact.diagnostics)).toContain("VRD-E605");
  });

  it("enforces VRD-E605 on db.write before approval even when privileged extern effect is declared", async () => {
    const res = await compileAndCheck(`
model Order {
  id: Id
  status: String
}

extern fn notify(msg: String)

@rate_limit(max: 10, per: "1m")
@require_approval
endpoint POST test(actor: AuthUser, id: Id) -> Order
  requires { actor.isActive }
  effects { db.write(Order), extern.notify }
{
  let updated = db.Order.update(id, { status: "approved" })
  guard approval.verify({ scope: "order:approve", actor: actor.id }) else deny(403)
  notify("done")
  return updated
}
`);
    expect(codesOf(res.diagnostics)).toContain("VRD-E605");
  });

  it("hints to call extern functions directly when extern.<name>(...) is used in an endpoint body (VRD-E103)", async () => {
    const res = await compileAndCheck(`
extern fn chargeCard(amount: Int) -> Int
  requires { amount > 0 }

@rate_limit(max: 10, per: "1m")
endpoint POST pay(actor: AuthUser, amount: Int) -> Int
  requires { actor.isActive && amount > 0 }
  effects { extern.chargeCard }
{
  return extern.chargeCard(amount)
}
`);
    const err = res.diagnostics.find(
      (d) => d.code === "VRD-E103" && d.message.includes("'extern'"),
    );
    expect(err).toBeDefined();
    expect(err?.fixHint).toBe(
      "Call extern functions directly by name (e.g. 'myExtern(...)') in endpoint bodies; 'extern.<name>' syntax is only used inside the endpoint's 'effects { ... }' block.",
    );
  });

  it("suppresses VRD-W401 and VRD-W511 for pre-check -> extern fn -> transaction with locked re-read", async () => {
    const res = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

extern fn chargeCard(amount: Int) -> Int
  requires { amount > 0 }

@rate_limit(max: 10, per: "1m")
endpoint POST withdraw(actor: AuthUser, id: Id, amount: Int) -> Account
  requires { actor.isActive && amount > 0 }
  effects { db.read(Account), db.write(Account), extern.chargeCard }
{
  let acct = db.Account.get(id)
  guard acct.balance >= amount else deny(409)
  let receipt = chargeCard(amount)
  transaction {
    let locked = db.Account.get(id)
    guard locked.balance >= amount else deny(409)
    return db.Account.update(locked.id, { balance: locked.balance - amount })
  }
}
`);
    expect(res.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    expect(codesOf(res.diagnostics)).not.toContain("VRD-W401");
    expect(codesOf(res.diagnostics)).not.toContain("VRD-W511");
  });

  it("still emits VRD-W401 when transaction mutates using a pre-tx variable, an alias, or without re-reading", async () => {
    const directPreTxVar = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST directUse(actor: AuthUser, id: Id) -> Account
  requires { actor.isActive }
  effects { db.read(Account), db.write(Account) }
{
  let acct = db.Account.get(id)
  transaction {
    let locked = db.Account.get(id)
    return db.Account.update(acct.id, { balance: acct.balance - 10 })
  }
}
`);
    expect(codesOf(directPreTxVar.diagnostics)).toContain("VRD-W401");

    const aliasedPreTxVar = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST aliasUse(actor: AuthUser, id: Id) -> Account
  requires { actor.isActive }
  effects { db.read(Account), db.write(Account) }
{
  let acct = db.Account.get(id)
  transaction {
    let copy = acct
    let locked = db.Account.get(id)
    return db.Account.update(locked.id, { balance: copy.balance - 10 })
  }
}
`);
    expect(codesOf(aliasedPreTxVar.diagnostics)).toContain("VRD-W401");

    const noReRead = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST noReRead(actor: AuthUser, id: Id) -> Account
  requires { actor.isActive }
  effects { db.read(Account), db.write(Account) }
{
  let pre = db.Account.get(id)
  transaction {
    return db.Account.update(id, { balance: 0 })
  }
}
`);
    expect(codesOf(noReRead.diagnostics)).toContain("VRD-W401");
  });

  it("handles in-transaction shadowing and conditional re-reads soundly for VRD-W401", async () => {
    const shadowed = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST shadowReRead(actor: AuthUser, id: Id, amount: Int) -> Account
  requires { actor.isActive && amount > 0 }
  effects { db.read(Account), db.write(Account) }
{
  let acct = db.Account.get(id)
  transaction {
    let acct = db.Account.get(id)
    return db.Account.update(acct.id, { balance: acct.balance - amount })
  }
}
`);
    expect(codesOf(shadowed.diagnostics)).not.toContain("VRD-W401");

    const branchOnlyReRead = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST branchReRead(actor: AuthUser, id: Id, flag: Bool) -> Account
  requires { actor.isActive }
  effects { db.read(Account), db.write(Account) }
{
  let pre = db.Account.get(id)
  transaction {
    if (flag) {
      let locked = db.Account.get(id)
    }
    return db.Account.update(id, { balance: 0 })
  }
}
`);
    expect(codesOf(branchOnlyReRead.diagnostics)).toContain("VRD-W401");
  });

  it("emits VRD-W401 for derived pre-tx values and stale pre-tx guards inside transaction", async () => {
    const derivedBalance = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST derivedUse(actor: AuthUser, id: Id, amount: Int) -> Account
  requires { actor.isActive && amount > 0 }
  effects { db.read(Account), db.write(Account) }
{
  let acct = db.Account.get(id)
  let nextBal = acct.balance - amount
  transaction {
    let locked = db.Account.get(id)
    return db.Account.update(locked.id, { balance: nextBal })
  }
}
`);
    expect(codesOf(derivedBalance.diagnostics)).toContain("VRD-W401");

    const staleGuard = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

@rate_limit(max: 10, per: "1m")
endpoint POST staleGuardUse(actor: AuthUser, id: Id, amount: Int) -> Account
  requires { actor.isActive && amount > 0 }
  effects { db.read(Account), db.write(Account) }
{
  let acct = db.Account.get(id)
  transaction {
    let locked = db.Account.get(id)
    guard acct.balance >= amount else deny(409)
    return db.Account.update(locked.id, { balance: locked.balance - amount })
  }
}
`);
    expect(codesOf(staleGuard.diagnostics)).toContain("VRD-W401");

    const cleanWithGuard = await compileAndCheck(`
model Account {
  id: Id
  balance: Int
}

extern fn chargeCard(amount: Int) -> Int
  requires { amount > 0 }

@rate_limit(max: 10, per: "1m")
endpoint POST cleanWithdraw(actor: AuthUser, id: Id, amount: Int) -> Account
  requires { actor.isActive && amount > 0 }
  effects { db.read(Account), db.write(Account), extern.chargeCard }
{
  let acct = db.Account.get(id)
  guard acct.balance >= amount else deny(409)
  let receipt = chargeCard(amount)
  transaction {
    let locked = db.Account.get(id)
    guard locked.balance >= amount else deny(409)
    return db.Account.update(locked.id, { balance: locked.balance - amount })
  }
}
`);
    expect(cleanWithGuard.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    expect(codesOf(cleanWithGuard.diagnostics)).not.toContain("VRD-W401");
    expect(codesOf(cleanWithGuard.diagnostics)).not.toContain("VRD-W511");
  });
});
