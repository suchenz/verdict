export interface CodeScanOptions {
  /** Strip `# ...` single-line comments (Python, Ruby, etc.). */
  allowHash?: boolean;
  /** Recognize Python triple-quoted strings (`"""..."""` and `'''...'''`). */
  allowTripleQuotes?: boolean;
  /** Recognize JS/TS regex literals (`/.../`) using a preceding-token heuristic. Defaults to `!allowHash`. */
  allowRegex?: boolean;
  /** Replace string literal, triple-quoted docstring, and static template-text interiors with spaces (preserving delimiters and newlines). */
  blankStrings?: boolean;
  /** Replace regex literal interiors with spaces when `blankStrings` is true. Defaults to `blankStrings`. */
  blankRegex?: boolean;
  /**
   * When `blankStrings` is true, preserve simple identifier interiors of single/double-quoted
   * strings in object/dict key position (preceded by `{` or `,` and followed by `:`).
   */
  preserveQuotedKeys?: boolean;
}

export interface CallWindowOptions {
  allowHash?: boolean;
  allowTripleQuotes?: boolean;
  allowRegex?: boolean;
  maxChars?: number;
  maxLines?: number;
}

export interface CallWindowResult {
  /** Slice from opening `(` through matching `)` (or bounded end) with comments stripped. */
  raw: string;
  /** Same slice with comments stripped and string/docstring/template-text/regex interiors blanked (quoted object keys preserved). */
  blanked: string;
  /** Start offset (inclusive) in the original source. */
  start: number;
  /** End offset (exclusive) in the original source. */
  end: number;
  /** True when the closing `)` matching the opening `(` was found within bounds. */
  balanced: boolean;
}

const REGEX_PRECEDING_KEYWORDS = new Set<string>([
  "return",
  "throw",
  "case",
  "in",
  "of",
  "instanceof",
  "typeof",
  "void",
  "delete",
  "await",
  "yield",
  "new",
  "else",
  "do",
  "export",
  "default",
]);

const REGEX_PRECEDING_PUNCT = new Set<string>([
  "(",
  "[",
  "{",
  ",",
  ";",
  ":",
  "?",
  "=",
  "!",
  "&",
  "|",
  "^",
  "~",
  "+",
  "-",
  "*",
  "%",
  "<",
  ">",
  "/",
]);

const SIMPLE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function isIdentStart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 95 ||
    c === 36
  );
}

function isIdentPart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95 ||
    c === 36
  );
}

function isAsciiLetter(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

function blankSpan(source: string, start: number, end: number): string {
  let out = "";
  for (let i = start; i < end; i += 1) {
    const ch = source[i]!;
    out += ch === "\n" || ch === "\r" ? ch : " ";
  }
  return out;
}

function findQuotedStringEnd(source: string, startIndex: number, quote: string): number {
  let i = startIndex + 1;
  while (i < source.length) {
    const ch = source[i]!;
    if (ch === "\\" && i + 1 < source.length) {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i;
    }
    i += 1;
  }
  return source.length;
}

function findTripleQuotedEnd(source: string, startIndex: number, delim: string): number {
  let i = startIndex + 3;
  while (i < source.length) {
    const ch = source[i]!;
    if (ch === "\\" && i + 1 < source.length) {
      i += 2;
      continue;
    }
    if (source.startsWith(delim, i)) {
      return i;
    }
    i += 1;
  }
  return source.length;
}

function findRegexEnd(source: string, startIndex: number): number {
  let inCharClass = false;
  let i = startIndex + 1;
  while (i < source.length) {
    const ch = source[i]!;
    if (ch === "\n" || ch === "\r") {
      return -1;
    }
    if (ch === "\\") {
      if (i + 1 >= source.length) return -1;
      const esc = source[i + 1]!;
      if (esc === "\n" || esc === "\r") return -1;
      i += 2;
      continue;
    }
    if (ch === "[" && !inCharClass) {
      inCharClass = true;
      i += 1;
      continue;
    }
    if (ch === "]" && inCharClass) {
      inCharClass = false;
      i += 1;
      continue;
    }
    if (ch === "/" && !inCharClass) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function nextNonWhitespaceChar(source: string, startIndex: number): string {
  let i = startIndex;
  while (i < source.length && isWhitespace(source[i]!)) {
    i += 1;
  }
  return i < source.length ? source[i]! : "";
}

/**
 * Browser-pure scanner that strips comments and optionally blanks string/docstring/regex
 * interiors while preserving exact character offsets and line structure (`\n`, `\r`).
 */
export function scanCode(source: string, options: CodeScanOptions = {}): string {
  const allowHash = options.allowHash === true;
  const allowTripleQuotes = options.allowTripleQuotes === true;
  const allowRegex = options.allowRegex ?? !allowHash;
  const blankStrings = options.blankStrings === true;
  const blankRegex = options.blankRegex ?? blankStrings;
  const preserveQuotedKeys = options.preserveQuotedKeys === true;

  let out = "";
  let i = 0;
  let inTemplateText = false;
  const templateStack: number[] = [];
  let canStartRegex = true;
  let prevWasDot = false;
  let lastCodeChar = "";

  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (inTemplateText) {
      if (ch === "\\" && next !== undefined) {
        out += blankStrings ? blankSpan(source, i, i + 2) : source.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === "`") {
        out += "`";
        inTemplateText = false;
        canStartRegex = false;
        prevWasDot = false;
        lastCodeChar = "`";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        out += "${";
        templateStack.push(0);
        inTemplateText = false;
        canStartRegex = true;
        prevWasDot = false;
        lastCodeChar = "{";
        i += 2;
        continue;
      }
      out += blankStrings && ch !== "\n" && ch !== "\r" ? " " : ch;
      i += 1;
      continue;
    }

    if (isWhitespace(ch)) {
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      const start = i;
      i += 2;
      while (i < source.length && source[i] !== "\n" && source[i] !== "\r") {
        i += 1;
      }
      out += blankSpan(source, start, i);
      continue;
    }

    if (ch === "/" && next === "*") {
      const start = i;
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        i += 1;
      }
      if (i < source.length) {
        i += 2;
      }
      out += blankSpan(source, start, i);
      continue;
    }

    if (allowHash && ch === "#") {
      const start = i;
      i += 1;
      while (i < source.length && source[i] !== "\n" && source[i] !== "\r") {
        i += 1;
      }
      out += blankSpan(source, start, i);
      continue;
    }

    if (allowTripleQuotes && (ch === '"' || ch === "'")) {
      const delim = ch + ch + ch;
      if (source.startsWith(delim, i)) {
        const closeIdx = findTripleQuotedEnd(source, i, delim);
        if (closeIdx < source.length) {
          out += delim;
          out += blankStrings
            ? blankSpan(source, i + 3, closeIdx)
            : source.slice(i + 3, closeIdx);
          out += delim;
          i = closeIdx + 3;
        } else {
          out += delim;
          out += blankStrings
            ? blankSpan(source, i + 3, source.length)
            : source.slice(i + 3);
          i = source.length;
        }
        canStartRegex = false;
        prevWasDot = false;
        lastCodeChar = ch;
        continue;
      }
    }

    if (ch === "'" || ch === '"') {
      const closeIdx = findQuotedStringEnd(source, i, ch);
      if (closeIdx < source.length) {
        const interior = source.slice(i + 1, closeIdx);
        const keepKey =
          preserveQuotedKeys &&
          SIMPLE_IDENT_RE.test(interior) &&
          (lastCodeChar === "{" || lastCodeChar === ",") &&
          nextNonWhitespaceChar(source, closeIdx + 1) === ":";
        out += ch;
        out += blankStrings && !keepKey ? blankSpan(source, i + 1, closeIdx) : interior;
        out += ch;
        i = closeIdx + 1;
      } else {
        out += ch;
        out += blankStrings
          ? blankSpan(source, i + 1, source.length)
          : source.slice(i + 1);
        i = source.length;
      }
      canStartRegex = false;
      prevWasDot = false;
      lastCodeChar = ch;
      continue;
    }

    if (ch === "`") {
      out += "`";
      inTemplateText = true;
      i += 1;
      continue;
    }

    if (ch === "/" && allowRegex && canStartRegex) {
      const closeIdx = findRegexEnd(source, i);
      if (closeIdx !== -1) {
        let flagsEnd = closeIdx + 1;
        while (flagsEnd < source.length && isAsciiLetter(source[flagsEnd]!)) {
          flagsEnd += 1;
        }
        out += "/";
        out += blankRegex
          ? blankSpan(source, i + 1, closeIdx)
          : source.slice(i + 1, closeIdx);
        out += source.slice(closeIdx, flagsEnd);
        i = flagsEnd;
        canStartRegex = false;
        prevWasDot = false;
        lastCodeChar = "/";
        continue;
      }
    }

    if (ch === "{") {
      if (templateStack.length > 0) {
        templateStack[templateStack.length - 1] = templateStack[templateStack.length - 1]! + 1;
      }
      out += ch;
      canStartRegex = true;
      prevWasDot = false;
      lastCodeChar = ch;
      i += 1;
      continue;
    }

    if (ch === "}") {
      if (templateStack.length > 0) {
        const top = templateStack[templateStack.length - 1]!;
        if (top === 0) {
          templateStack.pop();
          out += ch;
          inTemplateText = true;
          i += 1;
          continue;
        }
        templateStack[templateStack.length - 1] = top - 1;
      }
      out += ch;
      canStartRegex = false;
      prevWasDot = false;
      lastCodeChar = ch;
      i += 1;
      continue;
    }

    if (isIdentStart(ch)) {
      const start = i;
      i += 1;
      while (i < source.length && isIdentPart(source[i]!)) {
        i += 1;
      }
      const word = source.slice(start, i);
      out += word;
      canStartRegex = !prevWasDot && REGEX_PRECEDING_KEYWORDS.has(word);
      prevWasDot = false;
      lastCodeChar = word[word.length - 1]!;
      continue;
    }

    if ((ch === "+" && next === "+") || (ch === "-" && next === "-")) {
      out += ch + next;
      prevWasDot = false;
      lastCodeChar = ch;
      i += 2;
      continue;
    }

    out += ch;
    if (ch === ".") {
      canStartRegex = false;
      prevWasDot = true;
    } else if (REGEX_PRECEDING_PUNCT.has(ch)) {
      canStartRegex = true;
      prevWasDot = false;
    } else {
      canStartRegex = false;
      prevWasDot = false;
    }
    lastCodeChar = ch;
    i += 1;
  }

  return out;
}

/**
 * Extracts a balanced call argument slice starting at `openParenIndex` (`(`),
 * handling comments, strings, Python triple-quoted strings, regex literals,
 * and nested template literals (`${...}`).
 */
export function extractBalancedCallWindow(
  source: string,
  openParenIndex: number,
  options: CallWindowOptions = {},
): CallWindowResult {
  if (openParenIndex < 0 || openParenIndex >= source.length || source[openParenIndex] !== "(") {
    return { raw: "", blanked: "", start: openParenIndex, end: openParenIndex, balanced: false };
  }

  const allowHash = options.allowHash === true;
  const allowTripleQuotes = options.allowTripleQuotes === true;
  const allowRegex = options.allowRegex ?? !allowHash;
  const maxChars = options.maxChars ?? 8192;
  const maxLines = options.maxLines ?? 120;
  const limit = Math.min(source.length, openParenIndex + maxChars);

  let i = openParenIndex;
  let parenDepth = 0;
  let lineCount = 1;
  let inTemplateText = false;
  const templateStack: number[] = [];
  let canStartRegex = true;
  let prevWasDot = false;
  let balanced = false;

  const countNewlines = (from: number, to: number): void => {
    for (let k = from; k < to; k += 1) {
      if (source.charCodeAt(k) === 10) lineCount += 1;
    }
  };

  while (i < limit && lineCount <= maxLines) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (inTemplateText) {
      if (ch === "\\" && next !== undefined) {
        if (next === "\n") lineCount += 1;
        i += 2;
        continue;
      }
      if (ch === "\n") {
        lineCount += 1;
        i += 1;
        continue;
      }
      if (ch === "`") {
        inTemplateText = false;
        canStartRegex = false;
        prevWasDot = false;
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        templateStack.push(0);
        inTemplateText = false;
        canStartRegex = true;
        prevWasDot = false;
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }

    if (ch === "\n") {
      lineCount += 1;
      i += 1;
      continue;
    }
    if (isWhitespace(ch)) {
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < limit && source[i] !== "\n" && source[i] !== "\r") i += 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      const start = i;
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        i += 1;
      }
      if (i < source.length) i += 2;
      countNewlines(start, i);
      continue;
    }

    if (allowHash && ch === "#") {
      i += 1;
      while (i < limit && source[i] !== "\n" && source[i] !== "\r") i += 1;
      continue;
    }

    if (allowTripleQuotes && (ch === '"' || ch === "'")) {
      const delim = ch + ch + ch;
      if (source.startsWith(delim, i)) {
        const closeIdx = findTripleQuotedEnd(source, i, delim);
        const endPos = closeIdx < source.length ? closeIdx + 3 : source.length;
        countNewlines(i, endPos);
        i = endPos;
        canStartRegex = false;
        prevWasDot = false;
        continue;
      }
    }

    if (ch === "'" || ch === '"') {
      const closeIdx = findQuotedStringEnd(source, i, ch);
      const endPos = closeIdx < source.length ? closeIdx + 1 : source.length;
      countNewlines(i, endPos);
      i = endPos;
      canStartRegex = false;
      prevWasDot = false;
      continue;
    }

    if (ch === "`") {
      inTemplateText = true;
      i += 1;
      continue;
    }

    if (ch === "/" && allowRegex && canStartRegex) {
      const closeIdx = findRegexEnd(source, i);
      if (closeIdx !== -1) {
        let flagsEnd = closeIdx + 1;
        while (flagsEnd < source.length && isAsciiLetter(source[flagsEnd]!)) {
          flagsEnd += 1;
        }
        i = flagsEnd;
        canStartRegex = false;
        prevWasDot = false;
        continue;
      }
    }

    if (ch === "(") {
      parenDepth += 1;
      canStartRegex = true;
      prevWasDot = false;
      i += 1;
      continue;
    }

    if (ch === ")") {
      parenDepth -= 1;
      i += 1;
      if (parenDepth === 0) {
        balanced = true;
        break;
      }
      canStartRegex = false;
      prevWasDot = false;
      continue;
    }

    if (ch === "{") {
      if (templateStack.length > 0) {
        templateStack[templateStack.length - 1] = templateStack[templateStack.length - 1]! + 1;
      }
      canStartRegex = true;
      prevWasDot = false;
      i += 1;
      continue;
    }

    if (ch === "}") {
      if (templateStack.length > 0) {
        const top = templateStack[templateStack.length - 1]!;
        if (top === 0) {
          templateStack.pop();
          inTemplateText = true;
          i += 1;
          continue;
        }
        templateStack[templateStack.length - 1] = top - 1;
      }
      canStartRegex = false;
      prevWasDot = false;
      i += 1;
      continue;
    }

    if (isIdentStart(ch)) {
      const start = i;
      i += 1;
      while (i < source.length && isIdentPart(source[i]!)) i += 1;
      const word = source.slice(start, i);
      canStartRegex = !prevWasDot && REGEX_PRECEDING_KEYWORDS.has(word);
      prevWasDot = false;
      continue;
    }

    if ((ch === "+" && next === "+") || (ch === "-" && next === "-")) {
      prevWasDot = false;
      i += 2;
      continue;
    }

    if (ch === ".") {
      canStartRegex = false;
      prevWasDot = true;
    } else if (REGEX_PRECEDING_PUNCT.has(ch)) {
      canStartRegex = true;
      prevWasDot = false;
    } else {
      canStartRegex = false;
      prevWasDot = false;
    }
    i += 1;
  }

  const end = Math.min(i, limit);
  const slice = source.slice(openParenIndex, end);
  return {
    raw: scanCode(slice, {
      allowHash,
      allowTripleQuotes,
      allowRegex,
      blankStrings: false,
    }),
    blanked: scanCode(slice, {
      allowHash,
      allowTripleQuotes,
      allowRegex,
      blankStrings: true,
      preserveQuotedKeys: true,
    }),
    start: openParenIndex,
    end,
    balanced,
  };
}
