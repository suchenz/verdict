import type { Diagnostic, Span } from "./diagnostics.js";

export type KeywordKind =
  | "model"
  | "state"
  | "policy"
  | "pred"
  | "endpoint"
  | "import"
  | "effects"
  | "requires"
  | "ensures"
  | "invariant"
  | "let"
  | "guard"
  | "else"
  | "deny"
  | "if"
  | "transition"
  | "transaction"
  | "return"
  | "true"
  | "false"
  | "null";

export type OperatorKind =
  | "->"
  | "&&"
  | "||"
  | "=="
  | "!="
  | "<="
  | ">="
  | "<"
  | ">"
  | "+"
  | "-"
  | "*"
  | "/"
  | "="
  | "!";

export type PunctuationKind =
  | "{"
  | "}"
  | "("
  | ")"
  | "["
  | "]"
  | ":"
  | ","
  | "."
  | "|"
  | "@";

export type TokenKind =
  | KeywordKind
  | OperatorKind
  | PunctuationKind
  | "ident"
  | "int"
  | "string"
  | "eof";

export interface Token {
  kind: TokenKind;
  value: string;
  span: Span;
}

const KEYWORDS = new Map<string, KeywordKind>([
  ["model", "model"],
  ["state", "state"],
  ["policy", "policy"],
  ["pred", "pred"],
  ["endpoint", "endpoint"],
  ["import", "import"],
  ["effects", "effects"],
  ["requires", "requires"],
  ["ensures", "ensures"],
  ["invariant", "invariant"],
  ["let", "let"],
  ["guard", "guard"],
  ["else", "else"],
  ["deny", "deny"],
  ["if", "if"],
  ["transition", "transition"],
  ["transaction", "transaction"],
  ["return", "return"],
  ["true", "true"],
  ["false", "false"],
  ["null", "null"],
]);

const TWO_CHAR_OPS = new Map<string, OperatorKind>([
  ["->", "->"],
  ["&&", "&&"],
  ["||", "||"],
  ["==", "=="],
  ["!=", "!="],
  ["<=", "<="],
  [">=", ">="],
]);

const SINGLE_CHAR_TOKENS = new Map<string, OperatorKind | PunctuationKind>([
  ["<", "<"],
  [">", ">"],
  ["+", "+"],
  ["-", "-"],
  ["*", "*"],
  ["/", "/"],
  ["=", "="],
  ["!", "!"],
  ["{", "{"],
  ["}", "}"],
  ["(", "("],
  [")", ")"],
  ["[", "["],
  ["]", "]"],
  [":", ":"],
  [",", ","],
  [".", "."],
  ["|", "|"],
  ["@", "@"],
]);

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

function isIdentStart(ch: string): boolean {
  return (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || ch === "_";
}

function isIdentPart(ch: string): boolean {
  return isIdentStart(ch) || isDigit(ch);
}

export function tokenize(
  source: string,
  file = "<input>",
): { tokens: Token[]; diagnostics: Diagnostic[] } {
  const tokens: Token[] = [];
  const diagnostics: Diagnostic[] = [];

  let i = 0;
  let line = 1;
  let col = 1;

  if (source.charCodeAt(0) === 0xfeff) {
    i = 1;
  }

  const advance = (): string => {
    const ch = source[i] ?? "";
    i += 1;
    if (ch === "\r") {
      if (source[i] === "\n") {
        i += 1;
      }
      line += 1;
      col = 1;
      return "\n";
    }
    if (ch === "\n") {
      line += 1;
      col = 1;
      return "\n";
    }
    col += 1;
    return ch;
  };

  const makeSpan = (
    startLine: number,
    startCol: number,
    endLine: number,
    endCol: number,
  ): Span => ({ file, startLine, startCol, endLine, endCol });

  while (i < source.length) {
    const ch = source[i] ?? "";

    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      advance();
      continue;
    }

    if (ch === "/" && source[i + 1] === "/") {
      advance();
      advance();
      while (i < source.length && source[i] !== "\n" && source[i] !== "\r") {
        advance();
      }
      continue;
    }

    if (ch === "/" && source[i + 1] === "*") {
      const startLine = line;
      const startCol = col;
      advance();
      advance();
      let closed = false;
      while (i < source.length) {
        if (source[i] === "*" && source[i + 1] === "/") {
          advance();
          advance();
          closed = true;
          break;
        }
        advance();
      }
      if (!closed) {
        diagnostics.push({
          code: "VRD-E002",
          severity: "error",
          category: "syntax",
          message: "Unterminated block comment",
          span: makeSpan(startLine, startCol, line, col),
          fixHint: "Add a closing '*/' to terminate the block comment.",
        });
      }
      continue;
    }

    if (ch === '"') {
      const startLine = line;
      const startCol = col;
      advance();
      let value = "";
      let closed = false;

      while (i < source.length) {
        const c = source[i] ?? "";
        if (c === '"') {
          advance();
          closed = true;
          break;
        }
        if (c === "\n" || c === "\r") {
          break;
        }
        if (c === "\\") {
          const escLine = line;
          const escCol = col;
          advance();
          if (i >= source.length) {
            break;
          }
          const esc = source[i] ?? "";
          if (esc === "\n" || esc === "\r") {
            break;
          }
          advance();
          switch (esc) {
            case '"':
              value += '"';
              break;
            case "\\":
              value += "\\";
              break;
            case "n":
              value += "\n";
              break;
            case "t":
              value += "\t";
              break;
            case "r":
              value += "\r";
              break;
            default:
              diagnostics.push({
                code: "VRD-E003",
                severity: "error",
                category: "syntax",
                message: `Unexpected escape sequence '\\${esc}'`,
                span: makeSpan(escLine, escCol, line, col),
                fixHint:
                  "Use a supported escape sequence: \\\", \\\\, \\n, \\t, or \\r.",
              });
              value += esc;
          }
          continue;
        }
        value += advance();
      }

      if (!closed) {
        diagnostics.push({
          code: "VRD-E001",
          severity: "error",
          category: "syntax",
          message: "Unterminated string literal",
          span: makeSpan(startLine, startCol, line, col),
          fixHint: 'Add a closing \'"\' to terminate the string literal.',
        });
        continue;
      }

      tokens.push({
        kind: "string",
        value,
        span: makeSpan(startLine, startCol, line, col),
      });
      continue;
    }

    if (isDigit(ch)) {
      const startLine = line;
      const startCol = col;
      let raw = "";
      while (i < source.length && isDigit(source[i] ?? "")) {
        raw += advance();
      }
      tokens.push({
        kind: "int",
        value: raw,
        span: makeSpan(startLine, startCol, line, col),
      });
      continue;
    }

    if (isIdentStart(ch)) {
      const startLine = line;
      const startCol = col;
      let ident = "";
      while (i < source.length && isIdentPart(source[i] ?? "")) {
        ident += advance();
      }
      const kind = KEYWORDS.get(ident) ?? "ident";
      tokens.push({
        kind,
        value: ident,
        span: makeSpan(startLine, startCol, line, col),
      });
      continue;
    }

    const pair = source.slice(i, i + 2);
    const twoChar = TWO_CHAR_OPS.get(pair);
    if (twoChar !== undefined) {
      const startLine = line;
      const startCol = col;
      advance();
      advance();
      tokens.push({
        kind: twoChar,
        value: pair,
        span: makeSpan(startLine, startCol, line, col),
      });
      continue;
    }

    const single = SINGLE_CHAR_TOKENS.get(ch);
    if (single !== undefined) {
      const startLine = line;
      const startCol = col;
      advance();
      tokens.push({
        kind: single,
        value: ch,
        span: makeSpan(startLine, startCol, line, col),
      });
      continue;
    }

    const startLine = line;
    const startCol = col;
    advance();
    diagnostics.push({
      code: "VRD-E003",
      severity: "error",
      category: "syntax",
      message: `Unexpected character '${ch}'`,
      span: makeSpan(startLine, startCol, line, col),
      fixHint: "Remove the unexpected character or replace it with valid Verdict syntax.",
    });
  }

  tokens.push({
    kind: "eof",
    value: "",
    span: makeSpan(line, col, line, col),
  });

  return { tokens, diagnostics };
}
