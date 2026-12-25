import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  createVerdictLspServer,
  fsPathToUri,
  LspTransport,
  type JsonRpcMessage,
  type LspCodeAction,
  type LspCompletionItem,
  type LspDiagnostic,
  type LspDocumentSymbol,
  type LspHover,
  type LspLocation,
} from "../src/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(THIS_DIR, "../dist/bin.js");

function encodeFrame(msg: JsonRpcMessage): Buffer {
  const body = Buffer.from(JSON.stringify(msg), "utf8");
  const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
  return Buffer.concat([header, body]);
}

class TestLspClient {
  private readonly input = new PassThrough();
  private readonly output = new PassThrough();
  private readonly transport: LspTransport;
  private readonly messages: JsonRpcMessage[] = [];
  private readonly waiters: Array<{
    predicate: (msg: JsonRpcMessage) => boolean;
    resolve: (msg: JsonRpcMessage) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];
  private nextId = 1;
  private exitCode: number | undefined;
  readonly server: ReturnType<typeof createVerdictLspServer>;

  constructor() {
    this.server = createVerdictLspServer({
      solver: "builtin",
      input: this.input,
      output: this.output,
      onExit: (code) => {
        this.exitCode = code;
      },
    });
    this.transport = new LspTransport(this.output, this.input);
    this.transport.onMessage((msg) => {
      const idx = this.waiters.findIndex((w) => w.predicate(msg));
      if (idx !== -1) {
        const waiter = this.waiters.splice(idx, 1)[0]!;
        clearTimeout(waiter.timer);
        waiter.resolve(msg);
      } else {
        this.messages.push(msg);
      }
    });
    this.transport.start();
    this.server.start();
  }

  get lastExitCode(): number | undefined {
    return this.exitCode;
  }

  async request<T = unknown>(method: string, params?: unknown): Promise<T> {
    const id = this.nextId++;
    const promise = this.waitFor((m) => m.id === id);
    this.transport.send({ jsonrpc: "2.0", id, method, params });
    const response = await promise;
    if (response.error !== undefined) {
      throw new Error(`LSP error ${response.error.code}: ${response.error.message}`);
    }
    return response.result as T;
  }

  notify(method: string, params?: unknown): void {
    this.transport.notify(method, params);
  }

  waitForDiagnostics(uri: string): Promise<LspDiagnostic[]> {
    return this.waitFor(
      (m) =>
        m.method === "textDocument/publishDiagnostics" &&
        (m.params as { uri?: string } | undefined)?.uri === uri,
    ).then((m) => (m.params as { diagnostics: LspDiagnostic[] }).diagnostics);
  }

  private waitFor(
    predicate: (msg: JsonRpcMessage) => boolean,
    timeoutMs = 5000,
  ): Promise<JsonRpcMessage> {
    const existingIdx = this.messages.findIndex(predicate);
    if (existingIdx !== -1) {
      return Promise.resolve(this.messages.splice(existingIdx, 1)[0]!);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((w) => w.timer === timer);
        if (idx !== -1) {
          this.waiters.splice(idx, 1);
        }
        reject(new Error(`Timed out waiting for LSP message after ${timeoutMs}ms`));
      }, timeoutMs);
      this.waiters.push({ predicate, resolve, reject, timer });
    });
  }

  async dispose(): Promise<void> {
    this.transport.close();
    await this.server.close();
  }
}

describe("LspTransport framing", () => {
  it("handles fragmented chunks, multi-byte UTF-8, coalesced frames, and malformed headers", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const transport = new LspTransport(input, output);
    const received: JsonRpcMessage[] = [];
    transport.onMessage((msg) => {
      received.push(msg);
    });
    transport.start();

    const m1: JsonRpcMessage = { jsonrpc: "2.0", id: 1, method: "test/utf8", params: { text: "zażółć gęślą jaźń 🚀" } };
    const m2: JsonRpcMessage = { jsonrpc: "2.0", id: 2, method: "test/second" };
    const malformed = Buffer.from("Content-Length: abc\r\n\r\n", "ascii");
    const combined = Buffer.concat([malformed, encodeFrame(m1), encodeFrame(m2)]);

    for (let i = 0; i < combined.length; i += 3) {
      input.write(combined.subarray(i, Math.min(i + 3, combined.length)));
    }

    await new Promise((r) => setTimeout(r, 20));
    expect(received).toHaveLength(2);
    expect(received[0]).toEqual(m1);
    expect(received[1]).toEqual(m2);

    const written: Buffer[] = [];
    output.on("data", (chunk: Buffer) => written.push(chunk));
    transport.respond(1, { label: "ok✓" });
    const outBuf = Buffer.concat(written);
    const sep = outBuf.indexOf("\r\n\r\n");
    const header = outBuf.subarray(0, sep).toString("ascii");
    const body = outBuf.subarray(sep + 4);
    expect(header).toBe(`Content-Length: ${body.length}`);
    expect(JSON.parse(body.toString("utf8"))).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { label: "ok✓" },
    });

    transport.close();
  });
});

describe("Verdict LSP server", () => {
  it("completes initialize handshake with expected capabilities", async () => {
    const client = new TestLspClient();
    try {
      const init = await client.request<{
        capabilities: Record<string, unknown>;
        serverInfo: { name: string; version: string };
      }>("initialize", { capabilities: {} });
      expect(init.serverInfo).toEqual({ name: "verdict-lsp", version: "0.8.0" });
      expect(init.capabilities.textDocumentSync).toBe(1);
      expect(init.capabilities.hoverProvider).toBe(true);
      expect(init.capabilities.completionProvider).toEqual({ triggerCharacters: ["@", "."] });
      expect(init.capabilities.definitionProvider).toBe(true);
      expect(init.capabilities.documentSymbolProvider).toBe(true);
      expect(init.capabilities.codeActionProvider).toBe(true);

      await client.request("shutdown");
      client.notify("exit");
      await new Promise((r) => setTimeout(r, 10));
      expect(client.lastExitCode).toBe(0);
    } finally {
      await client.dispose();
    }
  });

  it("publishes VRD-E201 with counterexample on didOpen and clears after didChange fix", async () => {
    const client = new TestLspClient();
    const uri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-idor.vrd"));
    const buggy = `model Ticket {
  id: Id
  ownerId: Id
  title: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint GET getTicket(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  return { id: ticket.id, title: ticket.title }
}
`;
    const fixed = `model Ticket {
  id: Id
  ownerId: Id
  title: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint GET getTicket(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  guard actor.id == ticket.ownerId else deny(403)
  return { id: ticket.id, title: ticket.title }
}
`;
    try {
      const diagPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri, languageId: "verdict", version: 1, text: buggy },
      });
      const diags = await diagPromise;
      const idor = diags.find((d) => d.code === "VRD-E201");
      expect(idor).toBeDefined();
      expect(idor?.source).toBe("verdict");
      expect(idor?.severity).toBe(1);
      expect(idor?.message).toContain("Counterexample:");
      expect(idor?.message).toContain("Hint:");

      const fixedPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didChange", {
        textDocument: { uri, version: 2 },
        contentChanges: [{ text: fixed }],
      });
      const afterFix = await fixedPromise;
      expect(afterFix).toHaveLength(0);

      const closePromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didClose", { textDocument: { uri } });
      expect(await closePromise).toHaveLength(0);
    } finally {
      await client.dispose();
    }
  });

  it("shifts VRD-E201 diagnostic line when blank lines are inserted above a failing endpoint", async () => {
    const client = new TestLspClient();
    const uri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-shift.vrd"));
    const buggy = `model Ticket {
  id: Id
  ownerId: Id
  title: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint GET getTicket(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  return { id: ticket.id, title: ticket.title }
}
`;
    const shifted = `\n\n\n${buggy}`;
    try {
      const firstPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri, languageId: "verdict", version: 1, text: buggy },
      });
      const firstDiags = await firstPromise;
      const firstIdor = firstDiags.find((d) => d.code === "VRD-E201");
      expect(firstIdor).toBeDefined();

      const secondPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didChange", {
        textDocument: { uri, version: 2 },
        contentChanges: [{ text: shifted }],
      });
      const secondDiags = await secondPromise;
      const secondIdor = secondDiags.find((d) => d.code === "VRD-E201");
      expect(secondIdor).toBeDefined();
      expect(secondIdor?.range.start.line).toBe(firstIdor!.range.start.line + 3);
      expect(secondIdor?.range.end.line).toBe(firstIdor!.range.end.line + 3);
    } finally {
      await client.dispose();
    }
  });

  it("overlays unsaved open buffers across imported files and resolves cross-file definitions", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-lsp-multifile-"));
    const modelsPath = path.join(tmpDir, "models.vrd");
    const appPath = path.join(tmpDir, "app.vrd");
    const modelsUri = fsPathToUri(modelsPath);
    const appUri = fsPathToUri(appPath);

    const diskModels = `model Ticket {
  id: Id
  ownerId: Id
  title: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}
`;
    const appSource = `import "./models.vrd"

endpoint GET getTicket(actor: AuthUser, id: Id) -> { id: Id, title: String }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  guard actor.id == ticket.ownerId else deny(403)
  return { id: ticket.id, title: ticket.title }
}
`;
    writeFileSync(modelsPath, diskModels, "utf8");
    writeFileSync(appPath, appSource, "utf8");

    const client = new TestLspClient();
    try {
      const pModels = client.waitForDiagnostics(modelsUri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri: modelsUri, languageId: "verdict", version: 1, text: diskModels },
      });
      await pModels;

      const pApp = client.waitForDiagnostics(appUri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri: appUri, languageId: "verdict", version: 1, text: appSource },
      });
      expect(await pApp).toHaveLength(0);

      const def = await client.request<LspLocation>("textDocument/definition", {
        textDocument: { uri: appUri },
        position: { line: 6, character: 20 },
      });
      expect(def.uri).toBe(modelsUri);
      expect(def.range.start.line).toBe(0);

      const updatedModels = `model Ticket {
  id: Id
  ownerId: Id
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}
`;
      const appRevalidated = client.waitForDiagnostics(appUri);
      const modelsRevalidated = client.waitForDiagnostics(modelsUri);
      client.notify("textDocument/didChange", {
        textDocument: { uri: modelsUri, version: 2 },
        contentChanges: [{ text: updatedModels }],
      });
      await modelsRevalidated;
      const appDiags = await appRevalidated;
      expect(appDiags.some((d) => d.code === "VRD-E103")).toBe(true);
    } finally {
      await client.dispose();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("serves hover, completion, and documentSymbol", async () => {
    const client = new TestLspClient();
    const uri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-features.vrd"));
    const source = `model Ticket {
  id: Id
  ownerId: Id
  @pii
  email: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

@agent_allowed(scopes: ["read"], maxTotal: 100, per: "1h")
@rate_limit(max: 60, per: "1m")
endpoint GET getTicket(actor: AuthUser, id: Id) -> { id: Id }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  guard actor.id == ticket.ownerId else deny(403)
  let x = db.
  let y = db.Ticket.
  let z = ticket.
  let a = @
  return { id: ticket.id }
}
`;
    try {
      const diagPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri, languageId: "verdict", version: 1, text: source },
      });
      await diagPromise;

      const modelHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 0, character: 8 },
      });
      expect(modelHover.contents.value).toContain("model Ticket");
      expect(modelHover.contents.value).toContain("ownerId: Id");
      expect(modelHover.contents.value).toContain("Policies: read");

      const endpointHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 13, character: 15 },
      });
      expect(endpointHover.contents.value).toContain("endpoint GET getTicket");
      expect(endpointHover.contents.value).toContain("db.read");

      const annHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 11, character: 3 },
      });
      expect(annHover.contents.value).toContain("@agent_allowed");

      const atItems = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri },
        position: { line: 22, character: 11 },
      });
      expect(atItems.map((i) => i.label)).toContain("@agent_allowed");
      expect(atItems.map((i) => i.label)).toContain("@egress_allow");
      expect(atItems.map((i) => i.label)).toContain("@readonly");
      expect(atItems.map((i) => i.label)).toContain("@pii_sink");
      expect(atItems.map((i) => i.label)).toContain("@allow_pii");
      expect(atItems.map((i) => i.label)).toContain("@allow_untrusted");
      expect(atItems).toHaveLength(16);

      const dbModels = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri },
        position: { line: 19, character: 13 },
      });
      expect(dbModels.map((i) => i.label)).toContain("Ticket");

      const dbMethods = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri },
        position: { line: 20, character: 20 },
      });
      expect(dbMethods.map((i) => i.label)).toEqual([
        "get",
        "find",
        "findFirst",
        "list",
        "create",
        "update",
        "increment",
        "delete",
      ]);

      const fields = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri },
        position: { line: 21, character: 17 },
      });
      expect(fields.map((i) => i.label)).toEqual(["id", "ownerId", "email"]);

      const symbols = await client.request<LspDocumentSymbol[]>("textDocument/documentSymbol", {
        textDocument: { uri },
      });
      const ticketSym = symbols.find((s) => s.name === "Ticket");
      expect(ticketSym?.children?.map((c) => c.name)).toEqual(["id", "ownerId", "email"]);
      expect(symbols.some((s) => s.name === "Ticket.read")).toBe(true);
      expect(symbols.some((s) => s.name === "getTicket")).toBe(true);
    } finally {
      await client.dispose();
    }
  });

  it("provides quick-fix code actions for VRD-E602, VRD-E106, and VRD-E510", async () => {
    const client = new TestLspClient();
    const uri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-actions.vrd"));
    const source = `model Ticket {
  id: Id
  ownerId: Id
  title: String
}

policy Ticket.read(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

endpoint POST updateTicket(actor: AuthUser, id: Id, title: String) -> { id: Id }
  effects { db.read(Ticket) }
  requires { actor.isActive }
{
  let ticket = db.Ticket.find({ id: id })
  let t = ticket.title
  let saved = db.Ticket.update(id, { title: t })
  return { id: saved.id }
}
`;
    try {
      const diagPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri, languageId: "verdict", version: 1, text: source },
      });
      const diags = await diagPromise;

      const e602 = diags.find((d) => d.code === "VRD-E602");
      const e106 = diags.find((d) => d.code === "VRD-E106");
      const e510 = diags.find((d) => d.code === "VRD-E510");
      expect(e602).toBeDefined();
      expect(e106).toBeDefined();
      expect(e510).toBeDefined();

      const actions = await client.request<LspCodeAction[]>("textDocument/codeAction", {
        textDocument: { uri },
        range: { start: { line: 0, character: 0 }, end: { line: 18, character: 0 } },
        context: { diagnostics: [e602!, e106!, e510!] },
      });

      const rateAction = actions.find((a) => a.title.includes("@rate_limit"));
      expect(rateAction?.edit?.changes?.[uri]?.[0]?.newText).toBe('@rate_limit(max: 60, per: "1m")\n');

      const guardAction = actions.find((a) => a.title.includes("guard ticket != null"));
      expect(guardAction?.edit?.changes?.[uri]?.[0]?.newText).toBe("  guard ticket != null else deny(404)\n");

      const effectAction = actions.find((a) => a.title.includes("db.write(Ticket)"));
      expect(effectAction?.edit?.changes?.[uri]?.[0]?.newText).toBe(", db.write(Ticket)");
    } finally {
      await client.dispose();
    }
  });

  it("exits cleanly with code 0 when spawned over stdio", async () => {
    const child = spawn(process.execPath, [BIN_PATH, "--stdio", "--solver", "builtin"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const transport = new LspTransport(child.stdout, child.stdin);
    const responses: JsonRpcMessage[] = [];
    transport.onMessage((msg) => {
      responses.push(msg);
    });
    transport.start();

    transport.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { capabilities: {} } });
    await new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + 5000;
      const check = (): void => {
        if (responses.some((m) => m.id === 1)) {
          resolve();
        } else if (Date.now() > deadline) {
          reject(new Error("Timed out waiting for initialize response"));
        } else {
          setTimeout(check, 15);
        }
      };
      check();
    });
    expect(
      (responses.find((m) => m.id === 1)?.result as { serverInfo?: { name?: string } })?.serverInfo?.name,
    ).toBe("verdict-lsp");

    transport.send({ jsonrpc: "2.0", id: 2, method: "shutdown" });
    await new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + 5000;
      const check = (): void => {
        if (responses.some((m) => m.id === 2)) {
          resolve();
        } else if (Date.now() > deadline) {
          reject(new Error("Timed out waiting for shutdown response"));
        } else {
          setTimeout(check, 15);
        }
      };
      check();
    });

    const exitCode = await new Promise<number | null>((resolve) => {
      child.once("exit", (code) => resolve(code));
      transport.notify("exit");
    });
    transport.close();
    expect(exitCode).toBe(0);
  });

  it("blocks out-of-workspace and non-.vrd imports in LSP resolver", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-lsp-confine-"));
    const wsDir = path.join(tmpDir, "ws");
    const outsideVrd = path.join(tmpDir, "secret.vrd");
    const appPath = path.join(wsDir, "app.vrd");
    const outsideTxt = path.join(wsDir, "notes.txt");
    mkdirSync(wsDir, { recursive: true });
    writeFileSync(outsideVrd, "model Secret { id: Id }\n", "utf8");
    writeFileSync(outsideTxt, "not a verdict file\n", "utf8");
    const appSource = `import "../secret.vrd"
import "./notes.txt"

model Item { id: Id }
`;
    writeFileSync(appPath, appSource, "utf8");
    const appUri = fsPathToUri(appPath);

    const client = new TestLspClient();
    try {
      await client.request("initialize", {
        capabilities: {},
        workspaceFolders: [{ uri: fsPathToUri(wsDir), name: "ws" }],
      });
      const diagPromise = client.waitForDiagnostics(appUri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri: appUri, languageId: "verdict", version: 1, text: appSource },
      });
      const diags = await diagPromise;
      expect(diags.length).toBeGreaterThan(0);
      const messages = diags.map((d) => d.message).join("\n");
      expect(messages).toContain("escapes workspace root");
      expect(messages).toContain("Only '.vrd' module imports are allowed");
    } finally {
      await client.dispose();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("closes transport on oversized headers or Content-Length and returns -32603 on malformed file URI", async () => {
    const bigHeaderIn = new PassThrough();
    const bigHeaderOut = new PassThrough();
    const bigHeaderTransport = new LspTransport(bigHeaderIn, bigHeaderOut);
    bigHeaderTransport.start();
    bigHeaderIn.write(Buffer.from(`X-Pad: ${"a".repeat(9000)}\r\n\r\n`, "ascii"));
    expect((bigHeaderTransport as unknown as { closed: boolean }).closed).toBe(true);

    const bigLenIn = new PassThrough();
    const bigLenOut = new PassThrough();
    const bigLenTransport = new LspTransport(bigLenIn, bigLenOut);
    bigLenTransport.start();
    bigLenIn.write(Buffer.from(`Content-Length: ${17 * 1024 * 1024}\r\n\r\n`, "ascii"));
    expect((bigLenTransport as unknown as { closed: boolean }).closed).toBe(true);

    const client = new TestLspClient();
    try {
      await expect(
        client.request("textDocument/hover", {
          textDocument: { uri: "file://invalid host with spaces/bad" },
          position: { line: 0, character: 0 },
        }),
      ).rejects.toThrow(/LSP error -32603/);
    } finally {
      await client.dispose();
    }
  });

  it("provides quick fixes for unquoted State variants (VRD-E103) and unbounded pagination (VRD-E607)", async () => {
    const client = new TestLspClient();
    const stateUri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-state-qf.vrd"));
    const pageUri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-page-qf.vrd"));
    try {
      await client.request("initialize", { capabilities: {} });
      client.notify("initialized", {});

      const stateDiagPromise = client.waitForDiagnostics(stateUri);
      client.notify("textDocument/didOpen", {
        textDocument: {
          uri: stateUri,
          languageId: "verdict",
          version: 1,
          text: `model Booking {
  id: Id
  status: State<Pending | Confirmed>
}
@rate_limit(max: 10, per: "1m")
endpoint POST check(actor: AuthUser, id: Id) -> { ok: Bool }
  effects { db.read(Booking) }
{
  let b = db.Booking.get(id)
  guard b.status == Pending else deny(409)
  return { ok: true }
}
`,
        },
      });
      const stateDiags = await stateDiagPromise;
      const e103 = stateDiags.find((d) => d.code === "VRD-E103");
      expect(e103).toBeDefined();
      const stateActions = await client.request<LspCodeAction[]>("textDocument/codeAction", {
        textDocument: { uri: stateUri },
        context: { diagnostics: [e103!] },
      });
      expect(stateActions.some((a) => a.title === 'Quote state variant as "Pending"')).toBe(true);

      const pageDiagPromise = client.waitForDiagnostics(pageUri);
      client.notify("textDocument/didOpen", {
        textDocument: {
          uri: pageUri,
          languageId: "verdict",
          version: 1,
          text: `model Item {
  id: Id
  ownerId: Id
}
policy Item.read(actor, row) {
  actor.isActive && row.ownerId == actor.id
}
@rate_limit(max: 10, per: "1m")
endpoint GET listItems(actor: AuthUser, limit: Int) -> List<Item>
  effects { db.read(Item) }
  requires { actor.isActive }
{
  return db.Item.list({ ownerId: actor.id }, { limit: limit })
}
`,
        },
      });
      const pageDiags = await pageDiagPromise;
      const e607 = pageDiags.find((d) => d.code === "VRD-E607");
      expect(e607).toBeDefined();
      const pageActions = await client.request<LspCodeAction[]>("textDocument/codeAction", {
        textDocument: { uri: pageUri },
        context: { diagnostics: [e607!] },
      });
      expect(
        pageActions.some((a) => a.title.includes("limit >= 1 && limit <= 100")),
      ).toBe(true);
    } finally {
      await client.dispose();
    }
  });

  it("serves completions and hover docs for clock. and approval.", async () => {
    const client = new TestLspClient();
    const uri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-clock-approval.vrd"));
    const source = `@require_approval
@rate_limit(max: 10, per: "1m")
endpoint POST check(actor: AuthUser, id: Id) -> { ts: Int }
{
  let t = clock.now()
  guard approval.verify({ id: id }) else deny(403)
  let c = clock.
  let a = approval.
  return { ts: t }
}
`;
    try {
      const diagPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri, languageId: "verdict", version: 1, text: source },
      });
      await diagPromise;

      const clockItems = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri },
        position: { line: 6, character: 16 },
      });
      expect(clockItems.map((i) => i.label)).toEqual(["now", "nowSeconds"]);

      const approvalItems = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri },
        position: { line: 7, character: 19 },
      });
      expect(approvalItems.map((i) => i.label)).toEqual(["verify"]);

      const clockHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 4, character: 11 },
      });
      expect(clockHover.contents.value).toContain("clock.now()");

      const clockMethodHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 4, character: 17 },
      });
      expect(clockMethodHover.contents.value).toContain("clock.now");

      const approvalHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 5, character: 10 },
      });
      expect(approvalHover.contents.value).toContain("approval.verify");

      const approvalMethodHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri },
        position: { line: 5, character: 18 },
      });
      expect(approvalMethodHover.contents.value).toContain("x-verdict-approval");
    } finally {
      await client.dispose();
    }
  });

  it("rejects conflicting Content-Length, high-bit headers, non-file/remote URIs, repeated initialize, and unsafe VRD-E510 code actions", async () => {
    const conflictIn = new PassThrough();
    const conflictTransport = new LspTransport(conflictIn, new PassThrough());
    conflictTransport.start();
    conflictIn.write(Buffer.from("Content-Length: 10\r\nContent-Length: 20\r\n\r\n", "ascii"));
    expect((conflictTransport as unknown as { closed: boolean }).closed).toBe(true);

    const hiIn = new PassThrough();
    const hiTransport = new LspTransport(hiIn, new PassThrough());
    hiTransport.start();
    hiIn.write(Buffer.from([0x58, 0x3a, 0x20, 0x80, 0x0d, 0x0a, 0x0d, 0x0a]));
    expect((hiTransport as unknown as { closed: boolean }).closed).toBe(true);

    const client = new TestLspClient();
    const uri = fsPathToUri(path.join(os.tmpdir(), "verdict-lsp-hardened.vrd"));
    try {
      await client.request("initialize", { capabilities: {}, rootPath: "" });
      await expect(client.request("initialize", { capabilities: {} })).rejects.toThrow(/LSP error -32600/);

      await expect(
        client.request("textDocument/hover", {
          textDocument: { uri: "http://example.com/a.vrd" },
          position: { line: 0, character: 0 },
        }),
      ).rejects.toThrow(/LSP error -32603/);

      await expect(
        client.request("textDocument/hover", {
          textDocument: { uri: "file://remote-host/share/a.vrd" },
          position: { line: 0, character: 0 },
        }),
      ).rejects.toThrow(/LSP error -32603/);

      const diagPromise = client.waitForDiagnostics(uri);
      client.notify("textDocument/didOpen", {
        textDocument: {
          uri,
          languageId: "verdict",
          version: 1,
          text: `model Item { id: Id }
@rate_limit(max: 10, per: "1m")
endpoint GET getItem(actor: AuthUser, id: Id) -> { id: Id }
  effects { }
{
  let it = db.Item.get(id)
  return { id: it.id }
}
`,
        },
      });
      await diagPromise;

      const actions = await client.request<LspCodeAction[]>("textDocument/codeAction", {
        textDocument: { uri },
        context: {
          diagnostics: [
            {
              range: { start: { line: 5, character: 0 }, end: { line: 5, character: 10 } },
              severity: 1,
              code: "VRD-E510",
              message: "Undeclared effect 'db.read(Item); injected'",
            },
            {
              range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } },
              severity: 1,
              code: "VRD-E510",
              message: "Undeclared effect 'db.read(Item)'",
            },
          ],
        },
      });
      expect(actions).toEqual([]);
    } finally {
      await client.dispose();
    }
  });

  it("supports extern fn hover, definition (call + effects + cross-file), documentSymbol, completion, and VRD-E510 quick fix", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "verdict-lsp-extern-"));
    const externsPath = path.join(tmpDir, "externs.vrd");
    const appPath = path.join(tmpDir, "app.vrd");
    const externsUri = fsPathToUri(externsPath);
    const appUri = fsPathToUri(appPath);

    const externsSource = `@readonly
@pii_sink
extern fn sendEmail(@allow_pii to: String, @allow_untrusted body: String) -> { messageId: String }
  requires { to != "" }
`;
    const appSource = `import "./externs.vrd"

@rate_limit(max: 10, per: "1m")
endpoint POST notify(actor: AuthUser, email: String, msg: String) -> { id: String }
  effects { }
{
  let res = sendEmail(email, msg)
  return { id: sanitize(res.messageId) }
}
`;
    writeFileSync(externsPath, externsSource, "utf8");
    writeFileSync(appPath, appSource, "utf8");

    const client = new TestLspClient();
    try {
      const pExterns = client.waitForDiagnostics(externsUri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri: externsUri, languageId: "verdict", version: 1, text: externsSource },
      });
      await pExterns;

      const pApp = client.waitForDiagnostics(appUri);
      client.notify("textDocument/didOpen", {
        textDocument: { uri: appUri, languageId: "verdict", version: 1, text: appSource },
      });
      const appDiags = await pApp;

      // VRD-E510 quick fix inserts extern.sendEmail
      const e510 = appDiags.find((d) => d.code === "VRD-E510");
      expect(e510).toBeDefined();
      const actions = await client.request<LspCodeAction[]>("textDocument/codeAction", {
        textDocument: { uri: appUri },
        context: { diagnostics: [e510!] },
      });
      const effectAction = actions.find((a) => a.title === "Add effect 'extern.sendEmail'");
      expect(effectAction?.edit?.changes?.[appUri]?.[0]?.newText).toBe("extern.sendEmail");

      // Document symbol for extern fn (FUNCTION = 12)
      const symbols = await client.request<LspDocumentSymbol[]>("textDocument/documentSymbol", {
        textDocument: { uri: externsUri },
      });
      const extSym = symbols.find((s) => s.name === "sendEmail");
      expect(extSym).toBeDefined();
      expect(extSym?.kind).toBe(12);
      expect(extSym?.detail).toContain("@allow_pii to: String");

      // Hover on call site in app.vrd
      const callHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri: appUri },
        position: { line: 6, character: 15 },
      });
      expect(callHover.contents.value).toContain("@readonly");
      expect(callHover.contents.value).toContain("@pii_sink");
      expect(callHover.contents.value).toContain("extern fn sendEmail");
      expect(callHover.contents.value).toContain("@allow_pii to: String");
      expect(callHover.contents.value).toContain("@allow_untrusted body: String");
      expect(callHover.contents.value).toContain("-> { messageId: String }");
      expect(callHover.contents.value).toContain('requires { to != "" }');
      expect(callHover.contents.value).toContain("@untrusted");
      expect(callHover.contents.value).toContain("unconstrained in SMT");

      // Cross-file go-to-definition from call site
      const callDef = await client.request<LspLocation>("textDocument/definition", {
        textDocument: { uri: appUri },
        position: { line: 6, character: 15 },
      });
      expect(callDef.uri).toBe(externsUri);
      expect(callDef.range.start.line).toBe(0);

      // Update app.vrd with extern.sendEmail inside effects { }
      const updatedApp = `import "./externs.vrd"

@rate_limit(max: 10, per: "1m")
endpoint POST notify(actor: AuthUser, email: String, msg: String) -> { id: String }
  effects { extern.sendEmail }
{
  guard email != "" else deny(400)
  let res = sendEmail(email, msg)
  return { id: sanitize(res.messageId) }
}
`;
      const pUpdated = client.waitForDiagnostics(appUri);
      client.notify("textDocument/didChange", {
        textDocument: { uri: appUri, version: 2 },
        contentChanges: [{ text: updatedApp }],
      });
      expect(await pUpdated).toHaveLength(0);

      // Go-to-definition from extern.sendEmail (both on 'extern' and on 'sendEmail')
      const effDefName = await client.request<LspLocation>("textDocument/definition", {
        textDocument: { uri: appUri },
        position: { line: 4, character: 21 },
      });
      expect(effDefName.uri).toBe(externsUri);
      expect(effDefName.range.start.line).toBe(0);

      const effDefPrefix = await client.request<LspLocation>("textDocument/definition", {
        textDocument: { uri: appUri },
        position: { line: 4, character: 14 },
      });
      expect(effDefPrefix.uri).toBe(externsUri);
      expect(effDefPrefix.range.start.line).toBe(0);

      // Hover on extern.sendEmail inside effects { }
      const effHover = await client.request<LspHover>("textDocument/hover", {
        textDocument: { uri: appUri },
        position: { line: 4, character: 21 },
      });
      expect(effHover.contents.value).toContain("extern fn sendEmail");

      // Completions: top-level extern fn snippet, effects { } extern.<name>, and endpoint body extern fn name
      const topLevelItems = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri: externsUri },
        position: { line: 4, character: 0 },
      });
      expect(topLevelItems.map((i) => i.label)).toContain("extern fn");
      expect(topLevelItems.map((i) => i.label)).toContain("extern");
      expect(topLevelItems.map((i) => i.label)).toContain("fn");

      const effectsItems = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri: appUri },
        position: { line: 4, character: 12 },
      });
      expect(effectsItems.map((i) => i.label)).toContain("extern.sendEmail");

      const bodyItems = await client.request<LspCompletionItem[]>("textDocument/completion", {
        textDocument: { uri: appUri },
        position: { line: 6, character: 2 },
      });
      expect(bodyItems.map((i) => i.label)).toContain("sendEmail");
    } finally {
      await client.dispose();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
