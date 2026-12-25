"use strict";

const { spawn } = require("node:child_process");
const vscode = require("vscode");

const HEADER_DELIMITER = Buffer.from("\r\n\r\n", "ascii");
const MAX_HEADER_BYTES = 8 * 1024;
const MAX_CONTENT_LENGTH = 16 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 30_000;
const DOCUMENT_SELECTOR = [{ scheme: "file", language: "verdict" }];

let client;

function isVerdictDoc(doc) {
  return doc && doc.languageId === "verdict" && doc.uri && doc.uri.scheme === "file";
}

function toVscodeRange(range) {
  const start = range && range.start ? range.start : { line: 0, character: 0 };
  const end = range && range.end ? range.end : start;
  return new vscode.Range(start.line, start.character, end.line, end.character);
}

function toLspPosition(pos) {
  return { line: pos.line, character: pos.character };
}

function toLspRange(range) {
  return {
    start: toLspPosition(range.start),
    end: toLspPosition(range.end),
  };
}

function toVscodeSeverity(severity) {
  switch (severity) {
    case 1:
      return vscode.DiagnosticSeverity.Error;
    case 2:
      return vscode.DiagnosticSeverity.Warning;
    case 3:
      return vscode.DiagnosticSeverity.Information;
    case 4:
      return vscode.DiagnosticSeverity.Hint;
    default:
      return vscode.DiagnosticSeverity.Error;
  }
}

function toLspSeverity(severity) {
  switch (severity) {
    case vscode.DiagnosticSeverity.Error:
      return 1;
    case vscode.DiagnosticSeverity.Warning:
      return 2;
    case vscode.DiagnosticSeverity.Information:
      return 3;
    case vscode.DiagnosticSeverity.Hint:
      return 4;
    default:
      return 1;
  }
}

function toLspDiagnostic(diag) {
  const out = {
    range: toLspRange(diag.range),
    severity: toLspSeverity(diag.severity),
    message: diag.message,
  };
  if (diag.code !== undefined) {
    out.code = typeof diag.code === "object" && diag.code !== null ? diag.code.value : diag.code;
  }
  if (diag.source !== undefined) {
    out.source = diag.source;
  }
  return out;
}

function toVscodeDiagnostic(diag) {
  const out = new vscode.Diagnostic(
    toVscodeRange(diag.range),
    typeof diag.message === "string" ? diag.message : "",
    toVscodeSeverity(diag.severity),
  );
  if (diag.code !== undefined) {
    out.code = diag.code;
  }
  if (diag.source !== undefined) {
    out.source = diag.source;
  }
  return out;
}

function toVscodeDocumentSymbol(sym) {
  const kind = typeof sym.kind === "number" ? Math.max(0, sym.kind - 1) : vscode.SymbolKind.Variable;
  const node = new vscode.DocumentSymbol(
    sym.name,
    sym.detail || "",
    kind,
    toVscodeRange(sym.range),
    toVscodeRange(sym.selectionRange || sym.range),
  );
  if (Array.isArray(sym.children) && sym.children.length > 0) {
    node.children = sym.children.map(toVscodeDocumentSymbol);
  }
  return node;
}

function parseContentLength(headerText) {
  const lines = headerText.split("\r\n");
  let found;
  let sawInvalid = false;
  for (const line of lines) {
    const colon = line.indexOf(":");
    if (colon === -1) {
      continue;
    }
    const name = line.slice(0, colon).trim().toLowerCase();
    if (name !== "content-length") {
      continue;
    }
    const rawValue = line.slice(colon + 1).trim();
    if (!/^\d+$/.test(rawValue)) {
      sawInvalid = true;
      continue;
    }
    const value = Number.parseInt(rawValue, 10);
    if (!Number.isSafeInteger(value) || value < 0) {
      sawInvalid = true;
      continue;
    }
    if (found !== undefined && found !== value) {
      return "conflict";
    }
    found = value;
  }
  if (sawInvalid) {
    return found === undefined ? undefined : "conflict";
  }
  return found;
}

function createBuiltinLspClient(command, args) {
  const diagnostics = vscode.languages.createDiagnosticCollection("verdict");
  const disposables = [];
  const pending = new Map();
  let chunks = [];
  let bufferedBytes = 0;
  let nextId = 1;
  let child;
  let disposed = false;
  let initialized = false;
  let warned = false;
  let stopPromise;
  let resolveReady;
  const ready = new Promise((resolve) => {
    resolveReady = resolve;
  });

  function warnOnce(message) {
    if (warned || disposed) {
      return;
    }
    warned = true;
    vscode.window.showWarningMessage(message);
  }

  function rejectAllPending(err) {
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    pending.clear();
  }

  function writeMessage(msg) {
    if (disposed || !child || !child.stdin || child.stdin.destroyed) {
      return false;
    }
    const body = JSON.stringify(msg);
    const byteLength = Buffer.byteLength(body, "utf8");
    const frame = Buffer.concat([
      Buffer.from(`Content-Length: ${byteLength}\r\n\r\n`, "ascii"),
      Buffer.from(body, "utf8"),
    ]);
    try {
      child.stdin.write(frame);
      return true;
    } catch {
      return false;
    }
  }

  function notify(method, params) {
    const msg = { jsonrpc: "2.0", method };
    if (params !== undefined) {
      msg.params = params;
    }
    writeMessage(msg);
  }

  function request(method, params, timeoutMs = REQUEST_TIMEOUT_MS) {
    if (disposed || !child) {
      return Promise.reject(new Error("Verdict LSP client is not running"));
    }
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Verdict LSP request timed out: ${method}`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      const msg = { jsonrpc: "2.0", id, method };
      if (params !== undefined) {
        msg.params = params;
      }
      if (!writeMessage(msg)) {
        clearTimeout(timer);
        pending.delete(id);
        reject(new Error(`Failed to write Verdict LSP request: ${method}`));
      }
    });
  }

  function handleMessage(msg) {
    if (msg.id !== undefined && msg.method === undefined) {
      const entry = pending.get(msg.id);
      if (!entry) {
        return;
      }
      pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        entry.reject(new Error(msg.error.message || `LSP error ${msg.error.code}`));
      } else {
        entry.resolve(msg.result);
      }
      return;
    }

    if (msg.method === "textDocument/publishDiagnostics" && msg.params && typeof msg.params.uri === "string") {
      const uri = vscode.Uri.parse(msg.params.uri);
      const list = Array.isArray(msg.params.diagnostics)
        ? msg.params.diagnostics.map(toVscodeDiagnostic)
        : [];
      diagnostics.set(uri, list);
    }
  }

  function resetBuffer() {
    chunks = [];
    bufferedBytes = 0;
  }

  function onData(chunk) {
    if (disposed) {
      return;
    }
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    if (bufChunk.length === 0) {
      return;
    }
    chunks.push(bufChunk);
    bufferedBytes += bufChunk.length;

    while (bufferedBytes > 0) {
      const buffer = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, bufferedBytes);
      chunks = [buffer];

      const headerEnd = buffer.indexOf(HEADER_DELIMITER);
      if (headerEnd === -1) {
        if (bufferedBytes > MAX_HEADER_BYTES) {
          resetBuffer();
          void stop();
        }
        return;
      }

      if (headerEnd > MAX_HEADER_BYTES) {
        resetBuffer();
        void stop();
        return;
      }

      for (let i = 0; i < headerEnd; i += 1) {
        if (buffer[i] >= 0x80) {
          resetBuffer();
          void stop();
          return;
        }
      }

      const headerText = buffer.subarray(0, headerEnd).toString("ascii");
      const contentLength = parseContentLength(headerText);
      const bodyStart = headerEnd + HEADER_DELIMITER.length;

      if (contentLength === "conflict" || (contentLength !== undefined && contentLength > MAX_CONTENT_LENGTH)) {
        resetBuffer();
        void stop();
        return;
      }

      if (contentLength === undefined) {
        const rest = buffer.subarray(bodyStart);
        chunks = rest.length > 0 ? [rest] : [];
        bufferedBytes = rest.length;
        continue;
      }

      const frameEnd = bodyStart + contentLength;
      if (buffer.length < frameEnd) {
        return;
      }

      const bodyText = buffer.subarray(bodyStart, frameEnd).toString("utf8");
      const rest = buffer.subarray(frameEnd);
      chunks = rest.length > 0 ? [rest] : [];
      bufferedBytes = rest.length;

      let parsed;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        continue;
      }
      if (parsed && typeof parsed === "object") {
        handleMessage(parsed);
      }
    }
  }

  function sendDidOpen(doc) {
    if (!initialized || !isVerdictDoc(doc)) {
      return;
    }
    notify("textDocument/didOpen", {
      textDocument: {
        uri: doc.uri.toString(),
        languageId: doc.languageId,
        version: doc.version,
        text: doc.getText(),
      },
    });
  }

  function disposeRegistrations() {
    while (disposables.length > 0) {
      const item = disposables.pop();
      try {
        item.dispose();
      } catch {
      }
    }
    diagnostics.clear();
    diagnostics.dispose();
  }

  function stop() {
    if (stopPromise) {
      return stopPromise;
    }
    stopPromise = (async () => {
      if (disposed) {
        return;
      }
      const activeChild = child;
      const wasInitialized = initialized;
      if (activeChild && wasInitialized && !activeChild.killed && activeChild.exitCode === null) {
        try {
          await request("shutdown", null, 2_000);
          notify("exit");
        } catch {
        }
      }
      disposed = true;
      initialized = false;
      resolveReady(false);
      rejectAllPending(new Error("Verdict LSP client stopped"));
      if (activeChild && !activeChild.killed && activeChild.exitCode === null) {
        try {
          activeChild.kill();
        } catch {
        }
      }
      disposeRegistrations();
    })();
    return stopPromise;
  }

  function registerHandlers() {
    disposables.push(
      vscode.workspace.onDidOpenTextDocument((doc) => {
        sendDidOpen(doc);
      }),
      vscode.workspace.onDidChangeTextDocument((event) => {
        const doc = event.document;
        if (!initialized || !isVerdictDoc(doc) || event.contentChanges.length === 0) {
          return;
        }
        notify("textDocument/didChange", {
          textDocument: {
            uri: doc.uri.toString(),
            version: doc.version,
          },
          contentChanges: [{ text: doc.getText() }],
        });
      }),
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (!initialized || !isVerdictDoc(doc)) {
          return;
        }
        notify("textDocument/didSave", {
          textDocument: { uri: doc.uri.toString() },
        });
      }),
      vscode.workspace.onDidCloseTextDocument((doc) => {
        if (!isVerdictDoc(doc)) {
          return;
        }
        if (initialized) {
          notify("textDocument/didClose", {
            textDocument: { uri: doc.uri.toString() },
          });
        }
        diagnostics.delete(doc.uri);
      }),
      vscode.languages.registerHoverProvider(DOCUMENT_SELECTOR, {
        async provideHover(doc, position) {
          if (!(await ready) || !initialized) {
            return null;
          }
          try {
            const res = await request("textDocument/hover", {
              textDocument: { uri: doc.uri.toString() },
              position: toLspPosition(position),
            });
            if (!res || !res.contents) {
              return null;
            }
            let contents;
            if (typeof res.contents === "string") {
              contents = res.contents;
            } else if (res.contents.kind === "markdown") {
              contents = new vscode.MarkdownString(res.contents.value);
            } else if (typeof res.contents.value === "string") {
              contents = res.contents.value;
            } else {
              return null;
            }
            return new vscode.Hover(contents, res.range ? toVscodeRange(res.range) : undefined);
          } catch {
            return null;
          }
        },
      }),
      vscode.languages.registerCompletionItemProvider(
        DOCUMENT_SELECTOR,
        {
          async provideCompletionItems(doc, position) {
            if (!(await ready) || !initialized) {
              return [];
            }
            try {
              const res = await request("textDocument/completion", {
                textDocument: { uri: doc.uri.toString() },
                position: toLspPosition(position),
              });
              const items = Array.isArray(res) ? res : res && Array.isArray(res.items) ? res.items : [];
              return items.map((item) => {
                const kind = typeof item.kind === "number" ? Math.max(0, item.kind - 1) : undefined;
                const ci = new vscode.CompletionItem(item.label, kind);
                if (item.detail !== undefined) {
                  ci.detail = item.detail;
                }
                if (item.documentation !== undefined) {
                  ci.documentation = typeof item.documentation === "string"
                    ? new vscode.MarkdownString(item.documentation)
                    : item.documentation;
                }
                if (item.insertText !== undefined) {
                  ci.insertText = item.insertText;
                }
                return ci;
              });
            } catch {
              return [];
            }
          },
        },
        "@",
        ".",
      ),
      vscode.languages.registerDefinitionProvider(DOCUMENT_SELECTOR, {
        async provideDefinition(doc, position) {
          if (!(await ready) || !initialized) {
            return null;
          }
          try {
            const res = await request("textDocument/definition", {
              textDocument: { uri: doc.uri.toString() },
              position: toLspPosition(position),
            });
            if (!res) {
              return null;
            }
            if (Array.isArray(res)) {
              return res.map((loc) => new vscode.Location(vscode.Uri.parse(loc.uri), toVscodeRange(loc.range)));
            }
            if (res.uri && res.range) {
              return new vscode.Location(vscode.Uri.parse(res.uri), toVscodeRange(res.range));
            }
            return null;
          } catch {
            return null;
          }
        },
      }),
      vscode.languages.registerDocumentSymbolProvider(DOCUMENT_SELECTOR, {
        async provideDocumentSymbols(doc) {
          if (!(await ready) || !initialized) {
            return [];
          }
          try {
            const res = await request("textDocument/documentSymbol", {
              textDocument: { uri: doc.uri.toString() },
            });
            if (!Array.isArray(res)) {
              return [];
            }
            return res.map(toVscodeDocumentSymbol);
          } catch {
            return [];
          }
        },
      }),
      vscode.languages.registerCodeActionsProvider(DOCUMENT_SELECTOR, {
        async provideCodeActions(doc, range, context) {
          if (!(await ready) || !initialized) {
            return [];
          }
          try {
            const res = await request("textDocument/codeAction", {
              textDocument: { uri: doc.uri.toString() },
              range: toLspRange(range),
              context: {
                diagnostics: (context.diagnostics || []).map(toLspDiagnostic),
              },
            });
            if (!Array.isArray(res)) {
              return [];
            }
            return res.map((item) => {
              const kind = item.kind === "quickfix"
                ? vscode.CodeActionKind.QuickFix
                : item.kind
                  ? new vscode.CodeActionKind(item.kind)
                  : undefined;
              const action = new vscode.CodeAction(item.title, kind);
              if (Array.isArray(item.diagnostics)) {
                action.diagnostics = item.diagnostics.map(toVscodeDiagnostic);
              }
              if (item.edit && item.edit.changes && typeof item.edit.changes === "object") {
                const wsEdit = new vscode.WorkspaceEdit();
                for (const [uriStr, edits] of Object.entries(item.edit.changes)) {
                  if (!Array.isArray(edits)) {
                    continue;
                  }
                  const targetUri = vscode.Uri.parse(uriStr);
                  for (const edit of edits) {
                    wsEdit.replace(targetUri, toVscodeRange(edit.range), edit.newText || "");
                  }
                }
                action.edit = wsEdit;
              }
              return action;
            });
          } catch {
            return [];
          }
        },
      }),
    );
  }

  function start() {
    try {
      child = spawn(command, args, {
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
      });
    } catch (err) {
      warnOnce(
        `Verdict LSP could not start '${command}': ${err && err.message ? err.message : String(err)}`,
      );
      disposed = true;
      resolveReady(false);
      disposeRegistrations();
      return;
    }

    child.stdout.on("data", onData);
    if (child.stderr) {
      child.stderr.resume();
    }

    child.on("error", (err) => {
      const code = err && err.code ? ` (${err.code})` : "";
      warnOnce(
        `Verdict LSP failed to launch '${command}'${code}. Install Verdict CLI or configure 'verdict.lsp.command'.`,
      );
      disposed = true;
      initialized = false;
      resolveReady(false);
      rejectAllPending(err);
      disposeRegistrations();
    });

    child.on("exit", () => {
      if (!disposed) {
        disposed = true;
        initialized = false;
        resolveReady(false);
        rejectAllPending(new Error("Verdict LSP server exited"));
        disposeRegistrations();
      }
    });

    registerHandlers();

    const folders = vscode.workspace.workspaceFolders;
    const workspaceFolders = Array.isArray(folders)
      ? folders.map((f) => ({ uri: f.uri.toString(), name: f.name }))
      : null;
    const rootUri = workspaceFolders && workspaceFolders.length > 0
      ? workspaceFolders[0].uri
      : null;

    request("initialize", {
      processId: process.pid,
      workspaceFolders,
      rootUri,
      capabilities: {},
    }).then(
      () => {
        if (disposed) {
          resolveReady(false);
          return;
        }
        initialized = true;
        notify("initialized", {});
        resolveReady(true);
        for (const doc of vscode.workspace.textDocuments) {
          sendDidOpen(doc);
        }
      },
      (err) => {
        if (!disposed) {
          warnOnce(
            `Verdict LSP initialization failed: ${err && err.message ? err.message : String(err)}`,
          );
          resolveReady(false);
          void stop();
        }
      },
    );
  }

  return {
    start,
    stop,
    dispose() {
      void stop();
    },
  };
}

function activate(context) {
  if (!vscode.workspace.isTrusted) {
    return;
  }
  const config = vscode.workspace.getConfiguration("verdict.lsp");
  if (!config.get("enabled", true)) {
    return;
  }

  const command = config.get("command", "verdict");
  const baseArgs = config.get("args", ["lsp"]);
  const solver = config.get("solver", "builtin");
  const args = Array.isArray(baseArgs) ? [...baseArgs] : ["lsp"];
  if (!args.some((a) => a === "--solver" || String(a).startsWith("--solver="))) {
    args.push("--solver", solver);
  }

  let LanguageClient;
  let TransportKind;
  try {
    ({ LanguageClient, TransportKind } = require("vscode-languageclient/node"));
  } catch {
    const builtinClient = createBuiltinLspClient(command, args);
    client = builtinClient;
    builtinClient.start();
    context.subscriptions.push(builtinClient);
    return;
  }

  const serverOptions = {
    command,
    args,
    transport: TransportKind.stdio,
  };

  const clientOptions = {
    documentSelector: DOCUMENT_SELECTOR,
    synchronize: {
      fileEvents: vscode.workspace.createFileSystemWatcher("**/*.vrd"),
    },
  };

  client = new LanguageClient(
    "verdict-lsp",
    "Verdict Language Server",
    serverOptions,
    clientOptions,
  );

  context.subscriptions.push(client.start());
}

function deactivate() {
  if (!client) {
    return undefined;
  }
  return client.stop();
}

module.exports = { activate, deactivate };
