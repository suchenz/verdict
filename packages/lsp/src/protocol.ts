import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";

export interface LspPosition {
  line: number;
  character: number;
}

export interface LspRange {
  start: LspPosition;
  end: LspPosition;
}

export interface LspLocation {
  uri: string;
  range: LspRange;
}

export interface LspDiagnostic {
  range: LspRange;
  severity?: number;
  code?: string | number;
  source?: string;
  message: string;
  data?: unknown;
}

export interface LspHover {
  contents: {
    kind: "markdown" | "plaintext";
    value: string;
  };
  range?: LspRange;
}

export interface LspCompletionItem {
  label: string;
  kind?: number;
  detail?: string;
  documentation?: string;
  insertText?: string;
}

export interface LspDocumentSymbol {
  name: string;
  detail?: string;
  kind: number;
  range: LspRange;
  selectionRange: LspRange;
  children?: LspDocumentSymbol[];
}

export interface LspTextEdit {
  range: LspRange;
  newText: string;
}

export interface LspWorkspaceEdit {
  changes?: Record<string, LspTextEdit[]>;
}

export interface LspCodeAction {
  title: string;
  kind?: string;
  diagnostics?: LspDiagnostic[];
  edit?: LspWorkspaceEdit;
}

export type JsonRpcId = string | number | null;

export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export function uriToFsPath(uri: string): string {
  if (typeof uri !== "string") {
    throw new Error("Document URI must be a string");
  }
  if (uri.includes("\0") || !/^file:/i.test(uri)) {
    throw new Error(`Invalid or unsupported document URI: ${uri}`);
  }
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    throw new Error(`Invalid file URI: ${uri}`);
  }
  if (parsed.protocol !== "file:" || parsed.hostname !== "") {
    throw new Error(`Unsupported file URI (remote hosts are not allowed): ${uri}`);
  }
  let raw: string;
  try {
    raw = fileURLToPath(parsed);
  } catch {
    throw new Error(`Invalid file URI: ${uri}`);
  }
  if (raw.includes("\0") || raw.startsWith("\\\\")) {
    throw new Error(`Invalid file URI path: ${uri}`);
  }
  const resolved = path.resolve(raw);
  if (/^[a-z]:[\\/]/.test(resolved)) {
    return `${resolved.charAt(0).toUpperCase()}${resolved.slice(1)}`;
  }
  return resolved;
}

export function fsPathToUri(fsPath: string): string {
  return pathToFileURL(path.resolve(fsPath)).toString();
}

export function normalizeFsPathKey(fsPath: string): string {
  const resolved = path.resolve(fsPath);
  const normalized = resolved.replaceAll("\\", "/");
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

const HEADER_DELIMITER = Buffer.from("\r\n\r\n", "ascii");
const MAX_HEADER_BYTES = 8 * 1024;
const MAX_CONTENT_LENGTH = 16 * 1024 * 1024;

export class LspTransport {
  private chunks: Buffer[] = [];
  private bufferedBytes = 0;
  private handler: ((msg: JsonRpcMessage) => void | Promise<void>) | undefined;
  private started = false;
  private closed = false;
  private readonly onDataListener = (chunk: Buffer | string): void => {
    this.handleChunk(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8"));
  };

  constructor(
    private readonly input: Readable,
    private readonly output: Writable,
  ) {}

  onMessage(handler: (msg: JsonRpcMessage) => void | Promise<void>): void {
    this.handler = handler;
  }

  start(): void {
    if (this.started || this.closed) {
      return;
    }
    this.started = true;
    this.input.on("data", this.onDataListener);
  }

  close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.input.off("data", this.onDataListener);
  }

  send(msg: JsonRpcMessage): void {
    if (this.closed) {
      return;
    }
    const body = Buffer.from(JSON.stringify(msg), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
    this.output.write(Buffer.concat([header, body]));
  }

  notify(method: string, params?: unknown): void {
    const msg: JsonRpcMessage = { jsonrpc: "2.0", method };
    if (params !== undefined) {
      msg.params = params;
    }
    this.send(msg);
  }

  respond(id: JsonRpcId, result: unknown): void {
    this.send({ jsonrpc: "2.0", id, result });
  }

  respondError(id: JsonRpcId, code: number, message: string): void {
    this.send({ jsonrpc: "2.0", id, error: { code, message } });
  }

  private resetBuffer(): void {
    this.chunks = [];
    this.bufferedBytes = 0;
  }

  private flattenBuffer(): Buffer {
    if (this.chunks.length === 0) {
      return Buffer.alloc(0);
    }
    if (this.chunks.length === 1) {
      return this.chunks[0]!;
    }
    const merged = Buffer.concat(this.chunks, this.bufferedBytes);
    this.chunks = [merged];
    return merged;
  }

  private handleChunk(chunk: Buffer): void {
    if (this.closed || chunk.length === 0) {
      return;
    }
    this.chunks.push(chunk);
    this.bufferedBytes += chunk.length;

    while (this.bufferedBytes > 0) {
      const buffer = this.flattenBuffer();
      const headerEnd = buffer.indexOf(HEADER_DELIMITER);
      if (headerEnd === -1) {
        if (this.bufferedBytes > MAX_HEADER_BYTES) {
          this.resetBuffer();
          this.close();
        }
        return;
      }

      if (headerEnd > MAX_HEADER_BYTES) {
        this.resetBuffer();
        this.close();
        return;
      }

      for (let i = 0; i < headerEnd; i += 1) {
        if (buffer[i]! >= 0x80) {
          this.resetBuffer();
          this.close();
          return;
        }
      }

      const headerText = buffer.subarray(0, headerEnd).toString("ascii");
      const contentLength = parseContentLength(headerText);
      const bodyStart = headerEnd + HEADER_DELIMITER.length;

      if (contentLength === "conflict") {
        this.resetBuffer();
        this.close();
        return;
      }

      if (contentLength === undefined) {
        const rest = buffer.subarray(bodyStart);
        this.chunks = rest.length > 0 ? [rest] : [];
        this.bufferedBytes = rest.length;
        continue;
      }

      if (contentLength > MAX_CONTENT_LENGTH) {
        this.resetBuffer();
        this.close();
        return;
      }

      const frameEnd = bodyStart + contentLength;
      if (buffer.length < frameEnd) {
        return;
      }

      const bodyText = buffer.subarray(bodyStart, frameEnd).toString("utf8");
      const rest = buffer.subarray(frameEnd);
      this.chunks = rest.length > 0 ? [rest] : [];
      this.bufferedBytes = rest.length;

      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        continue;
      }

      if (typeof parsed !== "object" || parsed === null) {
        continue;
      }

      const msg = parsed as JsonRpcMessage;
      if (this.handler !== undefined) {
        try {
          const result = this.handler(msg);
          if (result !== undefined) {
            void Promise.resolve(result).catch((err: unknown) => {
              if (msg.id !== undefined) {
                this.respondError(
                  msg.id,
                  -32603,
                  err instanceof Error ? err.message : String(err),
                );
              }
            });
          }
        } catch (err: unknown) {
          if (msg.id !== undefined) {
            this.respondError(
              msg.id,
              -32603,
              err instanceof Error ? err.message : String(err),
            );
          }
          continue;
        }
      }
    }
  }
}

function parseContentLength(headerText: string): number | "conflict" | undefined {
  const lines = headerText.split("\r\n");
  let found: number | undefined;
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
