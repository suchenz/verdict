import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  formatDiagnosticHuman,
  formatDiagnosticsJson,
  parse,
  tokenize,
  type Diagnostic,
  type EndpointDecl,
  type JsonDiagnosticReport,
  type ModelDecl,
  type PolicyDecl,
  type StateDecl,
} from "../src/index.js";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);

function readExample(name: string): { file: string; source: string } {
  const file = path.join(REPO_ROOT, "examples", name, "app.vrd");
  return { file, source: readFileSync(file, "utf8") };
}

describe("lexer", () => {
  it("skips line and block comments and tracks escapes", () => {
    const src = [
      "// line comment",
      "/* block",
      "comment */",
      '"a\\"b\\\\c\\nd\\te\\rf"',
    ].join("\n");

    const { tokens, diagnostics } = tokenize(src, "test.vrd");
    expect(diagnostics).toEqual([]);
    expect(tokens.map((t) => t.kind)).toEqual(["string", "eof"]);
    expect(tokens[0]?.value).toBe('a"b\\c\nd\te\rf');
    expect(tokens[0]?.span).toEqual({
      file: "test.vrd",
      startLine: 4,
      startCol: 1,
      endLine: 4,
      endCol: 19,
    });
  });

  it("tokenizes all operators and tracks CRLF positions", () => {
    const src = "-> && || == != <=\r\n>= < > + - * / = !";
    const { tokens, diagnostics } = tokenize(src, "ops.vrd");
    expect(diagnostics).toEqual([]);
    expect(tokens.map((t) => t.kind)).toEqual([
      "->",
      "&&",
      "||",
      "==",
      "!=",
      "<=",
      ">=",
      "<",
      ">",
      "+",
      "-",
      "*",
      "/",
      "=",
      "!",
      "eof",
    ]);
    const gte = tokens.find((t) => t.kind === ">=");
    expect(gte?.span).toEqual({
      file: "ops.vrd",
      startLine: 2,
      startCol: 1,
      endLine: 2,
      endCol: 3,
    });
  });

  it("emits VRD-E001 for unterminated string", () => {
    const { diagnostics } = tokenize('"hello', "s.vrd");
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.code).toBe("VRD-E001");
    expect(diagnostics[0]?.category).toBe("syntax");
    expect(diagnostics[0]?.span.startLine).toBe(1);
    expect(diagnostics[0]?.span.startCol).toBe(1);
  });

  it("emits VRD-E002 for unterminated block comment", () => {
    const { diagnostics } = tokenize("/* never closed", "c.vrd");
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.code).toBe("VRD-E002");
    expect(diagnostics[0]?.category).toBe("syntax");
  });

  it("emits VRD-E003 for unexpected characters", () => {
    const { diagnostics } = tokenize("model Foo { $ }", "u.vrd");
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.code).toBe("VRD-E003");
    expect(diagnostics[0]?.span.startCol).toBe(13);
  });
});

describe("parser examples", () => {
  it("parses examples/saas-invoices/app.vrd with zero diagnostics", () => {
    const { file, source } = readExample("saas-invoices");
    const { program, diagnostics } = parse(source, file);
    expect(diagnostics).toEqual([]);
    expect(program.kind).toBe("Program");
    expect(program.declarations).toHaveLength(6);

    const model = program.declarations[0] as ModelDecl;
    expect(model.kind).toBe("ModelDecl");
    expect(model.name).toBe("Invoice");
    const amountField = model.fields.find((f) => f.name === "amount");
    expect(amountField?.invariant?.kind).toBe("BinaryExpr");
    const taxField = model.fields.find((f) => f.name === "taxId");
    expect(taxField?.annotations.map((a) => a.name)).toEqual(["pii"]);
    const statusField = model.fields.find((f) => f.name === "status");
    expect(statusField?.type).toMatchObject({
      kind: "StateType",
      variants: ["Draft", "Issued", "Paid", "Cancelled"],
    });

    const state = program.declarations[1] as StateDecl;
    expect(state.kind).toBe("StateDecl");
    expect(state.transitions).toHaveLength(2);
    expect(state.transitions[0]).toMatchObject({
      from: "Draft",
      to: ["Issued", "Cancelled"],
    });

    const readPolicy = program.declarations[2] as PolicyDecl;
    expect(readPolicy.kind).toBe("PolicyDecl");
    expect(readPolicy.params.map((p) => p.name)).toEqual(["actor", "row"]);

    const getInvoice = program.declarations[4] as EndpointDecl;
    expect(getInvoice.kind).toBe("EndpointDecl");
    expect(getInvoice.method).toBe("GET");
    expect(getInvoice.name).toBe("getInvoice");
    expect(getInvoice.annotations.map((a) => a.name)).toEqual(["rate_limit"]);
    expect(getInvoice.effects).toHaveLength(1);
    expect(getInvoice.effects[0]?.path).toEqual(["db", "read"]);
    expect(getInvoice.requires).toHaveLength(1);
    expect(getInvoice.body[1]?.kind).toBe("GuardStmt");
    expect(getInvoice.body[2]?.kind).toBe("ReturnStmt");

    const deleteInvoice = program.declarations[5] as EndpointDecl;
    expect(deleteInvoice.annotations.map((a) => a.name)).toEqual([
      "human_only",
      "rate_limit",
    ]);
    expect(deleteInvoice.method).toBe("DELETE");
    expect(deleteInvoice.body[2]).toMatchObject({
      kind: "TransitionStmt",
      toState: "Cancelled",
    });
  });

  it("parses examples/wallet-transfer/app.vrd with zero diagnostics", () => {
    const { file, source } = readExample("wallet-transfer");
    const { program, diagnostics } = parse(source, file);
    expect(diagnostics).toEqual([]);

    const account = program.declarations[0] as ModelDecl;
    expect(account.fields.find((f) => f.name === "signingKey")?.annotations[0]?.name).toBe(
      "secret",
    );

    const transfer = program.declarations[2] as EndpointDecl;
    expect(transfer.kind).toBe("EndpointDecl");
    expect(transfer.annotations.map((a) => a.name)).toEqual([
      "idempotent",
      "agent_allowed",
      "rate_limit",
    ]);
    expect(transfer.requires).toHaveLength(1);
    expect(transfer.ensures).toHaveLength(1);
    expect(transfer.effects).toHaveLength(2);
  });

  it("parses examples/ai-support-agent/app.vrd with zero diagnostics", () => {
    const { file, source } = readExample("ai-support-agent");
    const { program, diagnostics } = parse(source, file);
    expect(diagnostics).toEqual([]);

    const ticket = program.declarations[0] as ModelDecl;
    expect(ticket.fields.find((f) => f.name === "body")?.annotations[0]?.name).toBe(
      "untrusted",
    );

    const handleTicket = program.declarations[3] as EndpointDecl;
    expect(handleTicket.kind).toBe("EndpointDecl");
    const egress = handleTicket.annotations.find((a) => a.name === "egress_allow");
    expect(egress?.args[0]?.value).toMatchObject({
      kind: "ListExpr",
      elements: [{ kind: "StringLit", value: "https://api.stripe.com" }],
    });
    expect(handleTicket.body[5]?.kind).toBe("IfStmt");
  });

  it("supports typed policy params, bare return, and reordered clauses", () => {
    const src = `
policy Invoice.update(actor: AuthUser, row: Invoice) {
  actor.id == row.ownerId
}

endpoint ping()
  ensures { true }
  requires { true }
  effects { log.write }
{
  return
  log.write("done")
}
`;
    const { program, diagnostics } = parse(src, "extra.vrd");
    expect(diagnostics).toEqual([]);
    const policy = program.declarations[0] as PolicyDecl;
    expect(policy.params[0]?.type).toMatchObject({ kind: "NamedType", name: "AuthUser" });
    const ep = program.declarations[1] as EndpointDecl;
    expect(ep.method).toBeUndefined();
    expect(ep.body.map((s) => s.kind)).toEqual(["ReturnStmt", "ExprStmt"]);
  });
});

describe("parser errors and formatting", () => {
  it("reports missing brace on model with exact span and VRD-E010", () => {
    const src = ["model Broken {", "  id: Id", ""].join("\n");
    const { diagnostics } = parse(src, "broken.vrd");
    expect(diagnostics.length).toBeGreaterThanOrEqual(1);
    const err = diagnostics[0];
    expect(err?.code).toBe("VRD-E010");
    expect(err?.span.startLine).toBe(3);
    expect(err?.span.startCol).toBe(1);
  });

  it("reports invalid declaration, bad clause, and missing expression across recovery", () => {
    const src = [
      "bogus thing",
      "endpoint foo() badclause { 1 } { let x = }",
    ].join("\n");
    const { diagnostics } = parse(src, "multi.vrd");
    const codes = diagnostics.map((d) => d.code);
    expect(codes).toContain("VRD-E011");
    expect(codes).toContain("VRD-E012");
    expect(codes).toContain("VRD-E013");
  });

  it("formats diagnostics in JSON and human formats", () => {
    const diag: Diagnostic = {
      code: "VRD-E010",
      severity: "error",
      category: "syntax",
      message: "Expected '}' to close model body",
      span: {
        file: "app.vrd",
        startLine: 2,
        startCol: 3,
        endLine: 2,
        endCol: 7,
      },
      counterexample: { actorId: "u1", ownerId: "u2" },
      fixHint: "Add a closing '}'.",
    };

    const jsonText = formatDiagnosticsJson("app.vrd", [diag]);
    const parsed = JSON.parse(jsonText) as JsonDiagnosticReport;
    expect(parsed).toEqual({
      ok: false,
      version: "0.8.0",
      file: "app.vrd",
      errorCount: 1,
      warningCount: 0,
      diagnostics: [diag],
    });

    const human = formatDiagnosticHuman(diag, "model A {\n  oops\n");
    expect(human).toContain("error[VRD-E010]: Expected '}' to close model body");
    expect(human).toContain("--> app.vrd:2:3");
    expect(human).toContain("  ^^^^");
    expect(human).toContain("counterexample: actorId=u1, ownerId=u2");
    expect(human).toContain("fix: Add a closing '}'.");
  });

  it("ignores a leading UTF-8 BOM", () => {
    const source = "\uFEFFmodel User {\n  id: Id\n}\n";
    const { program, diagnostics } = parse(source, "bom.vrd");
    expect(diagnostics).toHaveLength(0);
    expect(program.declarations).toHaveLength(1);
    const decl = program.declarations[0];
    expect(decl?.span.startLine).toBe(1);
    expect(decl?.span.startCol).toBe(1);
  });

  it("emits a targeted VRD-E010 hint for @untrusted on endpoint parameters without cascading errors", () => {
    const source = `
endpoint POST search(actor: AuthUser, @untrusted q: String) -> { ok: Bool }
  effects { }
{
  return { ok: true }
}
`;
    const { diagnostics } = parse(source, "search.vrd");
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.code).toBe("VRD-E010");
    expect(diagnostics[0]?.message).toContain("@untrusted");
    expect(diagnostics[0]?.fixHint).toContain("model fields");

    const externSource = `
extern fn callAi(@allow_untrusted prompt: String, @allow_pii email: String) -> { text: String }
`;
    expect(parse(externSource, "extern.vrd").diagnostics).toEqual([]);
  });
});
