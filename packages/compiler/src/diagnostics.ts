export interface Span {
  file: string;
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

export type DiagnosticSeverity = "error" | "warning";

export type DiagnosticCategory =
  | "syntax"
  | "type"
  | "access_control"
  | "pii"
  | "invariant"
  | "state_machine"
  | "effect"
  | "agentic_security"
  | "spec_tamper";

export type Counterexample = Record<string, string | number | boolean>;

export interface Diagnostic {
  code: string;
  severity: DiagnosticSeverity;
  category: DiagnosticCategory;
  message: string;
  span: Span;
  counterexample?: Counterexample;
  fixHint: string;
  docRef?: string;
}

export interface JsonDiagnosticReport {
  ok: boolean;
  version: "0.8.0";
  file: string;
  errorCount: number;
  warningCount: number;
  diagnostics: Diagnostic[];
}

export function formatDiagnosticHuman(d: Diagnostic, source?: string): string {
  const lines: string[] = [];
  lines.push(`${d.severity}[${d.code}]: ${d.message}`);
  lines.push(`  --> ${d.span.file}:${d.span.startLine}:${d.span.startCol}`);

  if (source !== undefined) {
    const srcLines = source.split(/\r?\n/);
    const srcLine = srcLines[d.span.startLine - 1];
    if (srcLine !== undefined) {
      const lineNum = String(d.span.startLine);
      const pad = " ".repeat(lineNum.length);
      const colOffset = Math.max(0, d.span.startCol - 1);
      const spanLen =
        d.span.endLine === d.span.startLine
          ? d.span.endCol - d.span.startCol
          : srcLine.length - colOffset;
      const caretLen = Math.max(1, spanLen);
      lines.push(`${pad} |`);
      lines.push(`${lineNum} | ${srcLine}`);
      lines.push(`${pad} | ${" ".repeat(colOffset)}${"^".repeat(caretLen)}`);
    }
  }

  if (d.counterexample !== undefined) {
    const entries = Object.entries(d.counterexample);
    if (entries.length > 0) {
      const formatted = entries.map(([k, v]) => `${k}=${v}`).join(", ");
      lines.push(`  counterexample: ${formatted}`);
    }
  }

  lines.push(`  fix: ${d.fixHint}`);

  if (d.docRef !== undefined) {
    lines.push(`  doc: ${d.docRef}`);
  }

  return lines.join("\n");
}

export function formatDiagnosticsJson(
  file: string,
  diagnostics: Diagnostic[],
): string {
  let errorCount = 0;
  let warningCount = 0;
  for (const d of diagnostics) {
    if (d.severity === "error") {
      errorCount += 1;
    } else {
      warningCount += 1;
    }
  }

  const report: JsonDiagnosticReport = {
    ok: errorCount === 0,
    version: "0.8.0",
    file,
    errorCount,
    warningCount,
    diagnostics,
  };

  return JSON.stringify(report, null, 2);
}
