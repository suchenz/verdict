import type { Declaration, Program } from "./ast.js";
import type { Diagnostic, Span } from "./diagnostics.js";
import { parse } from "./parser.js";

export interface ModuleResolver {
  resolve(fromFile: string, specifier: string): string;
  read(resolvedFile: string): string;
}

export interface LoadResult {
  program: Program;
  files: string[];
  diagnostics: Diagnostic[];
}

function defaultSpan(file: string): Span {
  return { file, startLine: 1, startCol: 1, endLine: 1, endCol: 1 };
}

export function loadProgram(
  entryFile: string,
  resolver: ModuleResolver,
): LoadResult {
  const visiting: string[] = [];
  const visited = new Set<string>();
  const fileExports = new Map<string, Set<string>>();
  const files: string[] = [];
  const declarations: Declaration[] = [];
  const diagnostics: Diagnostic[] = [];
  let entrySpan: Span = defaultSpan(entryFile);

  const collectExportedNames = (decls: readonly Declaration[]): Set<string> => {
    const names = new Set<string>();
    for (const decl of decls) {
      switch (decl.kind) {
        case "ModelDecl":
        case "PredDecl":
        case "EndpointDecl":
        case "ExternFnDecl":
          names.add(decl.name);
          break;
        case "StateDecl":
          names.add(decl.modelName);
          names.add(`${decl.modelName}.${decl.fieldName}`);
          break;
        case "PolicyDecl":
          names.add(decl.modelName);
          names.add(`${decl.modelName}.${decl.action}`);
          break;
      }
    }
    return names;
  };

  const visit = (
    file: string,
    importSpan?: Span,
    fromFile?: string,
    specifier?: string,
  ): void => {
    let source: string;
    try {
      source = resolver.read(file);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      const message =
        fromFile !== undefined && specifier !== undefined
          ? `Cannot load imported module '${specifier}' from '${fromFile}': ${reason}`
          : `Cannot load module '${file}': ${reason}`;
      diagnostics.push({
        code: "VRD-E021",
        severity: "error",
        category: "syntax",
        message,
        span: importSpan ?? defaultSpan(file),
        fixHint:
          "Verify the relative import path and ensure the target .vrd file exists.",
      });
      return;
    }

    visiting.push(file);
    try {
      const parsed = parse(source, file);
      diagnostics.push(...parsed.diagnostics);
      if (file === entryFile) {
        entrySpan = parsed.program.span;
      }

      if (parsed.program.imports !== undefined) {
        for (const imp of parsed.program.imports) {
          let resolved: string;
          try {
            resolved = resolver.resolve(file, imp.path);
          } catch (err) {
            const reason = err instanceof Error ? err.message : String(err);
            diagnostics.push({
              code: "VRD-E021",
              severity: "error",
              category: "syntax",
              message: `Cannot resolve import '${imp.path}' from '${file}': ${reason}`,
              span: imp.span,
              fixHint:
                "Verify the relative import path and ensure the target .vrd file exists.",
            });
            continue;
          }

          const cycleIndex = visiting.indexOf(resolved);
          if (cycleIndex !== -1) {
            const cycle = [...visiting.slice(cycleIndex), resolved].join(" -> ");
            diagnostics.push({
              code: "VRD-E020",
              severity: "error",
              category: "syntax",
              message: `Circular import detected: ${cycle}`,
              span: imp.span,
              fixHint:
                "Break the circular import by moving shared models or predicates into a common file.",
            });
            continue;
          }

          if (!visited.has(resolved)) {
            visit(resolved, imp.span, file, imp.path);
          }

          if (imp.names !== undefined && imp.names.length > 0) {
            const exported = fileExports.get(resolved);
            if (exported !== undefined) {
              for (const name of imp.names) {
                if (!exported.has(name)) {
                  diagnostics.push({
                    code: "VRD-E021",
                    severity: "error",
                    category: "syntax",
                    message: `Imported symbol '${name}' is not declared in '${imp.path}'.`,
                    span: imp.span,
                    fixHint: `Verify that '${name}' is declared in '${imp.path}' or remove it from the import list.`,
                  });
                }
              }
            }
          }
        }
      }

      fileExports.set(file, collectExportedNames(parsed.program.declarations));
      visited.add(file);
      files.push(file);
      declarations.push(...parsed.program.declarations);
    } finally {
      visiting.pop();
    }
  };

  visit(entryFile);

  const program: Program = {
    kind: "Program",
    file: entryFile,
    declarations,
    span: entrySpan,
  };

  return { program, files, diagnostics };
}
