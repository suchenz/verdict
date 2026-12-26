import type {
  Annotation,
  AnnotationArg,
  BinaryOp,
  Declaration,
  EffectDecl,
  EndpointDecl,
  Expr,
  ExternFnDecl,
  FieldDecl,
  HttpMethod,
  IfStmt,
  ImportDecl,
  LetStmt,
  ModelDecl,
  ObjectProperty,
  ObjectTypeField,
  Param,
  PolicyDecl,
  PredDecl,
  Program,
  StateDecl,
  StateTransition,
  Statement,
  TypeExpr,
  UnaryOp,
} from "./ast.js";
import type { Diagnostic, Span } from "./diagnostics.js";
import { type Token, type TokenKind, tokenize } from "./lexer.js";

const HTTP_METHODS = new Set<string>(["GET", "POST", "PUT", "PATCH", "DELETE"]);

const TOP_LEVEL_STARTERS = new Set<TokenKind>([
  "@",
  "import",
  "model",
  "state",
  "policy",
  "pred",
  "endpoint",
]);

const STMT_STARTERS = new Set<TokenKind>([
  "let",
  "guard",
  "if",
  "transition",
  "transaction",
  "return",
]);

function isHttpMethod(value: string): value is HttpMethod {
  return HTTP_METHODS.has(value);
}

function mergeSpan(start: Span, end: Span): Span {
  return {
    file: start.file,
    startLine: start.startLine,
    startCol: start.startCol,
    endLine: end.endLine,
    endCol: end.endCol,
  };
}

function formatToken(tok: Token): string {
  if (tok.kind === "eof") return "end of file";
  return `'${tok.value}'`;
}

class Parser {
  private pos = 0;
  readonly diagnostics: Diagnostic[] = [];

  constructor(
    private readonly tokens: Token[],
    private readonly file: string,
  ) {}

  parseProgram(): Program {
    const first = this.peek();
    const imports: ImportDecl[] = [];
    const declarations: Declaration[] = [];

    while (!this.isAtEnd()) {
      if (this.check("import")) {
        const imp = this.parseImportDecl();
        if (imp !== undefined) {
          imports.push(imp);
        }
        continue;
      }
      const decl = this.parseDeclaration();
      if (decl !== undefined) {
        declarations.push(decl);
      }
    }

    const last = this.previous() ?? first;
    const program: Program = {
      kind: "Program",
      file: this.file,
      declarations,
      span: mergeSpan(first.span, last.span),
    };
    if (imports.length > 0) {
      program.imports = imports;
    }
    return program;
  }

  private parseImportDecl(): ImportDecl | undefined {
    const startTok = this.advance();

    if (this.match("{") !== undefined) {
      const names: string[] = [];
      if (!this.check("}")) {
        while (!this.isAtEnd() && !this.check("}")) {
          const nameTok = this.expect(
            "ident",
            "VRD-E010",
            `Expected imported name, got ${formatToken(this.peek())}`,
            "Write named imports as 'import { Org, Project } from \"./models.vrd\"'.",
          );
          if (nameTok === undefined) {
            break;
          }
          names.push(nameTok.value);
          if (this.match(",") === undefined) {
            break;
          }
        }
      } else {
        this.report(
          "VRD-E010",
          "Expected at least one imported name inside '{ ... }'",
          this.peek().span,
          "Write named imports as 'import { Org, Project } from \"./models.vrd\"'.",
        );
      }

      if (
        this.expect(
          "}",
          "VRD-E010",
          `Expected '}' to close import list, got ${formatToken(this.peek())}`,
          "Add a closing '}' after the imported names.",
        ) === undefined
      ) {
        if (!this.isTopLevelStarter() && !this.isAtEnd()) {
          this.synchronizeTopLevel();
        }
        return undefined;
      }

      if (!this.check("ident") || this.peek().value !== "from") {
        this.report(
          "VRD-E010",
          `Expected 'from' after imported names, got ${formatToken(this.peek())}`,
          this.peek().span,
          "Write named imports as 'import { Org, Project } from \"./models.vrd\"'.",
        );
        if (!this.isTopLevelStarter() && !this.isAtEnd()) {
          this.synchronizeTopLevel();
        }
        return undefined;
      }
      this.advance();

      const pathTok = this.expect(
        "string",
        "VRD-E010",
        `Expected string literal module path after 'from', got ${formatToken(this.peek())}`,
        "Provide a relative path string, e.g. 'import { Org } from \"./models.vrd\"'.",
      );
      if (pathTok === undefined) {
        if (!this.isTopLevelStarter() && !this.isAtEnd()) {
          this.synchronizeTopLevel();
        }
        return undefined;
      }

      return {
        kind: "ImportDecl",
        path: pathTok.value,
        names,
        span: mergeSpan(startTok.span, pathTok.span),
      };
    }

    if (this.check("string")) {
      const pathTok = this.advance();
      return {
        kind: "ImportDecl",
        path: pathTok.value,
        span: mergeSpan(startTok.span, pathTok.span),
      };
    }

    this.report(
      "VRD-E010",
      `Expected module path string or '{ ... } from "..."' after 'import', got ${formatToken(this.peek())}`,
      this.peek().span,
      "Write imports as 'import \"./models.vrd\"' or 'import { Org } from \"./models.vrd\"'.",
    );
    if (!this.isTopLevelStarter() && !this.isAtEnd()) {
      this.synchronizeTopLevel();
    }
    return undefined;
  }

  private peek(offset = 0): Token {
    const idx = this.pos + offset;
    const tok = this.tokens[idx];
    if (tok !== undefined) return tok;
    const last = this.tokens[this.tokens.length - 1];
    if (last !== undefined) return last;
    return {
      kind: "eof",
      value: "",
      span: { file: this.file, startLine: 1, startCol: 1, endLine: 1, endCol: 1 },
    };
  }

  private previous(): Token | undefined {
    return this.pos > 0 ? this.tokens[this.pos - 1] : undefined;
  }

  private isAtEnd(): boolean {
    return this.peek().kind === "eof";
  }

  private advance(): Token {
    const tok = this.peek();
    if (tok.kind !== "eof") {
      this.pos += 1;
    }
    return tok;
  }

  private check(kind: TokenKind): boolean {
    return this.peek().kind === kind;
  }

  private match(kind: TokenKind): Token | undefined {
    if (this.check(kind)) {
      return this.advance();
    }
    return undefined;
  }

  private expect(
    kind: TokenKind,
    code: string,
    message: string,
    fixHint: string,
  ): Token | undefined {
    if (this.check(kind)) {
      return this.advance();
    }
    this.report(code, message, this.peek().span, fixHint);
    return undefined;
  }

  private report(
    code: string,
    message: string,
    span: Span,
    fixHint: string,
  ): void {
    this.diagnostics.push({
      code,
      severity: "error",
      category: "syntax",
      message,
      span,
      fixHint,
    });
  }

  private isExternFnStarter(offset = 0): boolean {
    const tok = this.peek(offset);
    if (tok.kind !== "ident" || tok.value !== "extern") {
      return false;
    }
    const next = this.peek(offset + 1);
    return next.kind === "ident" && next.value === "fn";
  }

  private isTopLevelStarter(offset = 0): boolean {
    return (
      TOP_LEVEL_STARTERS.has(this.peek(offset).kind) ||
      this.isExternFnStarter(offset)
    );
  }

  private skipBracedClause(): void {
    if (this.match("{") !== undefined) {
      let depth = 1;
      while (!this.isAtEnd() && depth > 0) {
        const inner = this.advance();
        if (inner.kind === "{") depth += 1;
        else if (inner.kind === "}") depth -= 1;
      }
    }
  }

  private synchronizeTopLevel(): void {
    if (!this.isAtEnd()) {
      this.advance();
    }
    while (!this.isAtEnd() && !this.isTopLevelStarter()) {
      this.advance();
    }
  }

  private synchronizeStmt(): void {
    if (!this.isAtEnd() && !this.check("}")) {
      this.advance();
    }
    while (!this.isAtEnd()) {
      const k = this.peek().kind;
      if (k === "}" || STMT_STARTERS.has(k) || this.isTopLevelStarter()) {
        break;
      }
      this.advance();
    }
  }

  private parseAnnotations(): Annotation[] {
    const annotations: Annotation[] = [];
    while (this.check("@")) {
      const atTok = this.advance();
      const nameTok = this.expect(
        "ident",
        "VRD-E010",
        `Expected annotation name after '@', got ${formatToken(this.peek())}`,
        "Provide a valid annotation name such as @pii or @rate_limit.",
      );
      if (nameTok === undefined) {
        continue;
      }

      const args: AnnotationArg[] = [];
      let endSpan = nameTok.span;

      if (this.match("(") !== undefined) {
        while (!this.check(")") && !this.isAtEnd()) {
          const arg = this.parseAnnotationArg();
          if (arg !== undefined) {
            args.push(arg);
          }
          if (this.match(",") === undefined) {
            break;
          }
        }
        const closeTok = this.expect(
          ")",
          "VRD-E010",
          `Expected ')' to close annotation '@${nameTok.value}' arguments`,
          "Add a closing ')' after the annotation arguments.",
        );
        endSpan = closeTok?.span ?? this.previous()?.span ?? endSpan;
      }

      annotations.push({
        kind: "Annotation",
        name: nameTok.value,
        args,
        span: mergeSpan(atTok.span, endSpan),
      });
    }
    return annotations;
  }

  private parseAnnotationArg(): AnnotationArg | undefined {
    const startTok = this.peek();
    let name: string | undefined;

    if (this.check("ident") && this.peek(1).kind === ":") {
      name = this.advance().value;
      this.advance();
    }

    const value = this.parseExpr(true);
    if (value === undefined) {
      return undefined;
    }

    const arg: AnnotationArg = {
      kind: "AnnotationArg",
      value,
      span: mergeSpan(startTok.span, value.span),
    };
    if (name !== undefined) {
      arg.name = name;
    }
    return arg;
  }

  private parseDeclaration(): Declaration | undefined {
    const annotations = this.parseAnnotations();
    const tok = this.peek();

    if (this.isExternFnStarter()) {
      return this.parseExternFnDecl(annotations);
    }

    switch (tok.kind) {
      case "model":
        return this.parseModelDecl(annotations);
      case "state":
        return this.parseStateDecl(annotations);
      case "policy":
        return this.parsePolicyDecl(annotations);
      case "pred":
        return this.parsePredDecl(annotations);
      case "endpoint":
        return this.parseEndpointDecl(annotations);
      case "eof":
        if (annotations.length > 0) {
          this.report(
            "VRD-E011",
            "Expected declaration after annotation",
            tok.span,
            "Follow annotations with a model, state, policy, pred, endpoint, or extern fn declaration.",
          );
        }
        return undefined;
      default:
        this.report(
          "VRD-E011",
          `Unexpected top-level token ${formatToken(tok)}`,
          tok.span,
          "Start top-level declarations with model, state, policy, pred, endpoint, extern fn, or an @annotation.",
        );
        this.synchronizeTopLevel();
        return undefined;
    }
  }

  private parseExternFnDecl(
    annotations: Annotation[],
  ): ExternFnDecl | undefined {
    const externTok = this.advance();
    this.advance();

    const nameTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected function name after 'extern fn', got ${formatToken(this.peek())}`,
      "Declare external functions as 'extern fn name(param: Type) -> ReturnType'.",
    );
    if (nameTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const params = this.parseExternParamList();
    let endSpan = this.previous()?.span ?? nameTok.span;

    let returnType: TypeExpr | undefined;
    if (this.match("->") !== undefined) {
      returnType = this.parseType();
      endSpan = returnType?.span ?? this.previous()?.span ?? endSpan;
    }

    const requires: Expr[] = [];
    while (!this.isAtEnd() && !this.isTopLevelStarter()) {
      const clauseTok = this.peek();
      if (clauseTok.kind === "requires") {
        this.advance();
        const expr = this.parseExprClause("requires");
        if (expr !== undefined) {
          requires.push(expr);
        }
        endSpan = this.previous()?.span ?? endSpan;
      } else if (clauseTok.kind === "ensures" || clauseTok.kind === "effects") {
        this.advance();
        this.report(
          "VRD-E012",
          `Extern function '${nameTok.value}' cannot declare '${clauseTok.kind}' clause`,
          clauseTok.span,
          "Use @readonly for read-only extern functions instead of 'effects', and guard the return value at call sites instead of 'ensures'.",
        );
        this.skipBracedClause();
        endSpan = this.previous()?.span ?? endSpan;
      } else {
        break;
      }
    }

    const startSpan = annotations[0]?.span ?? externTok.span;
    const decl: ExternFnDecl = {
      kind: "ExternFnDecl",
      name: nameTok.value,
      annotations,
      params,
      requires,
      span: mergeSpan(startSpan, endSpan),
    };
    if (returnType !== undefined) {
      decl.returnType = returnType;
    }
    return decl;
  }

  private parseExternParamList(): Param[] {
    const params: Param[] = [];
    if (
      this.expect(
        "(",
        "VRD-E010",
        `Expected '(' to start extern parameter list, got ${formatToken(this.peek())}`,
        "Wrap extern function parameters in '( ... )'.",
      ) === undefined
    ) {
      return params;
    }

    while (!this.check(")") && !this.isAtEnd()) {
      const paramAnnotations = this.parseAnnotations();
      const nameTok = this.expect(
        "ident",
        "VRD-E010",
        `Expected parameter name, got ${formatToken(this.peek())}`,
        "Write extern parameters as 'name: Type'.",
      );
      if (nameTok === undefined) {
        while (!this.isAtEnd() && !this.check(",") && !this.check(")")) {
          this.advance();
        }
      } else {
        const colonTok = this.expect(
          ":",
          "VRD-E010",
          `Expected ':' after extern parameter '${nameTok.value}'`,
          "Extern function parameters require explicit type annotations: 'name: Type'.",
        );
        if (colonTok !== undefined) {
          const type = this.parseType();
          if (type !== undefined) {
            const startSpan = paramAnnotations[0]?.span ?? nameTok.span;
            const param: Param = {
              kind: "Param",
              name: nameTok.value,
              type,
              span: mergeSpan(startSpan, type.span),
            };
            if (paramAnnotations.length > 0) {
              param.annotations = paramAnnotations;
            }
            params.push(param);
          }
        }
      }

      if (this.match(",") === undefined) {
        break;
      }
    }

    this.expect(
      ")",
      "VRD-E010",
      "Expected ')' to close extern parameter list",
      "Add a closing ')' after the parameter list.",
    );
    return params;
  }

  private parseModelDecl(annotations: Annotation[]): ModelDecl | undefined {
    const startTok = this.advance();
    const nameTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected model name after 'model', got ${formatToken(this.peek())}`,
      "Provide an identifier for the model name, e.g. model Invoice { ... }.",
    );
    if (nameTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const openTok = this.expect(
      "{",
      "VRD-E010",
      `Expected '{' to open model '${nameTok.value}' body`,
      "Add '{' before the model field declarations.",
    );
    if (openTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const fields: FieldDecl[] = [];
    while (!this.check("}") && !this.isAtEnd()) {
      if (
        this.peek().kind === "model" ||
        this.peek().kind === "state" ||
        this.peek().kind === "policy" ||
        this.peek().kind === "pred" ||
        this.peek().kind === "endpoint" ||
        this.isExternFnStarter()
      ) {
        break;
      }
      const field = this.parseFieldDecl();
      if (field !== undefined) {
        fields.push(field);
      } else {
        while (
          !this.isAtEnd() &&
          !this.check("}") &&
          !this.isTopLevelStarter() &&
          !this.check("ident")
        ) {
          this.advance();
        }
        if (this.check("ident") && this.peek(1).kind !== ":") {
          this.advance();
        }
      }
    }

    const closeTok = this.expect(
      "}",
      "VRD-E010",
      `Expected '}' to close model '${nameTok.value}' body`,
      "Add a closing '}' after the last field declaration.",
    );
    const startSpan = annotations[0]?.span ?? startTok.span;
    const endSpan = closeTok?.span ?? this.previous()?.span ?? openTok.span;

    return {
      kind: "ModelDecl",
      name: nameTok.value,
      annotations,
      fields,
      span: mergeSpan(startSpan, endSpan),
    };
  }

  private parseFieldDecl(): FieldDecl | undefined {
    const annotations = this.parseAnnotations();
    const nameTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected field name in model body, got ${formatToken(this.peek())}`,
      "Declare fields as 'name: Type'.",
    );
    if (nameTok === undefined) {
      return undefined;
    }

    const colonTok = this.expect(
      ":",
      "VRD-E010",
      `Expected ':' after field name '${nameTok.value}'`,
      "Add ':' between the field name and its type.",
    );
    if (colonTok === undefined) {
      return undefined;
    }

    const type = this.parseType();
    if (type === undefined) {
      return undefined;
    }

    let invariant: Expr | undefined;
    let endSpan = type.span;

    if (this.match("invariant") !== undefined) {
      const invOpen = this.expect(
        "{",
        "VRD-E010",
        "Expected '{' after 'invariant'",
        "Wrap the invariant expression in '{ ... }'.",
      );
      if (invOpen !== undefined) {
        const expr = this.parseExpr(true);
        if (expr !== undefined) {
          invariant = expr;
        }
        const invClose = this.expect(
          "}",
          "VRD-E010",
          "Expected '}' to close invariant block",
          "Add a closing '}' after the invariant expression.",
        );
        endSpan = invClose?.span ?? this.previous()?.span ?? invOpen.span;
      }
    }

    const startSpan = annotations[0]?.span ?? nameTok.span;
    const field: FieldDecl = {
      kind: "FieldDecl",
      name: nameTok.value,
      annotations,
      type,
      span: mergeSpan(startSpan, endSpan),
    };
    if (invariant !== undefined) {
      field.invariant = invariant;
    }
    return field;
  }

  private parseStateDecl(annotations: Annotation[]): StateDecl | undefined {
    const startTok = this.advance();
    const modelTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected model name after 'state', got ${formatToken(this.peek())}`,
      "Declare state machines as 'state Model.field { ... }'.",
    );
    if (modelTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }
    if (
      this.expect(
        ".",
        "VRD-E010",
        `Expected '.' after model name '${modelTok.value}' in state declaration`,
        "Use 'state Model.field { ... }' syntax.",
      ) === undefined
    ) {
      this.synchronizeTopLevel();
      return undefined;
    }
    const fieldTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected field name in state declaration, got ${formatToken(this.peek())}`,
      "Provide the state field name after '.'.",
    );
    if (fieldTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }
    const openTok = this.expect(
      "{",
      "VRD-E010",
      `Expected '{' to open state '${modelTok.value}.${fieldTok.value}' body`,
      "Add '{' before the transition rules.",
    );
    if (openTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const transitions: StateTransition[] = [];
    while (!this.check("}") && !this.isAtEnd()) {
      if (this.isTopLevelStarter()) {
        break;
      }
      const tr = this.parseStateTransition();
      if (tr !== undefined) {
        transitions.push(tr);
      } else {
        while (
          !this.isAtEnd() &&
          !this.check("}") &&
          !this.isTopLevelStarter() &&
          !this.check("ident")
        ) {
          this.advance();
        }
        if (this.check("ident") && this.peek(1).kind !== "->") {
          this.advance();
        }
      }
    }

    const closeTok = this.expect(
      "}",
      "VRD-E010",
      `Expected '}' to close state '${modelTok.value}.${fieldTok.value}' body`,
      "Add a closing '}' after the last transition rule.",
    );
    const startSpan = annotations[0]?.span ?? startTok.span;
    const endSpan = closeTok?.span ?? this.previous()?.span ?? openTok.span;

    return {
      kind: "StateDecl",
      modelName: modelTok.value,
      fieldName: fieldTok.value,
      annotations,
      transitions,
      span: mergeSpan(startSpan, endSpan),
    };
  }

  private parseStateTransition(): StateTransition | undefined {
    const fromTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected source state name, got ${formatToken(this.peek())}`,
      "Write transitions as 'FromState -> ToState | OtherState'.",
    );
    if (fromTok === undefined) {
      return undefined;
    }
    if (
      this.expect(
        "->",
        "VRD-E010",
        `Expected '->' after source state '${fromTok.value}'`,
        "Use '->' to separate the source state from target states.",
      ) === undefined
    ) {
      return undefined;
    }
    const firstTo = this.expect(
      "ident",
      "VRD-E010",
      `Expected target state after '->', got ${formatToken(this.peek())}`,
      "Provide at least one target state name after '->'.",
    );
    if (firstTo === undefined) {
      return undefined;
    }

    const to: string[] = [firstTo.value];
    let endSpan = firstTo.span;

    while (this.match("|") !== undefined) {
      const nextTo = this.expect(
        "ident",
        "VRD-E010",
        `Expected target state after '|', got ${formatToken(this.peek())}`,
        "Provide a target state name after '|'.",
      );
      if (nextTo === undefined) {
        break;
      }
      to.push(nextTo.value);
      endSpan = nextTo.span;
    }

    return {
      kind: "StateTransition",
      from: fromTok.value,
      to,
      span: mergeSpan(fromTok.span, endSpan),
    };
  }

  private parsePolicyDecl(annotations: Annotation[]): PolicyDecl | undefined {
    const startTok = this.advance();
    const modelTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected model name after 'policy', got ${formatToken(this.peek())}`,
      "Declare policies as 'policy Model.action(actor, row) { expr }'.",
    );
    if (modelTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }
    if (
      this.expect(
        ".",
        "VRD-E010",
        `Expected '.' after model name '${modelTok.value}' in policy declaration`,
        "Use 'policy Model.action(...) { ... }' syntax.",
      ) === undefined
    ) {
      this.synchronizeTopLevel();
      return undefined;
    }
    const actionTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected action name in policy declaration, got ${formatToken(this.peek())}`,
      "Provide the action name after '.'.",
    );
    if (actionTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const params = this.parseParamList();
    const openTok = this.expect(
      "{",
      "VRD-E010",
      `Expected '{' to open policy '${modelTok.value}.${actionTok.value}' body`,
      "Wrap the policy boolean expression in '{ ... }'.",
    );
    if (openTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const body = this.parseExpr(true);
    const closeTok = this.expect(
      "}",
      "VRD-E010",
      `Expected '}' to close policy '${modelTok.value}.${actionTok.value}' body`,
      "Add a closing '}' after the policy expression.",
    );

    if (body === undefined) {
      return undefined;
    }

    const startSpan = annotations[0]?.span ?? startTok.span;
    const endSpan = closeTok?.span ?? this.previous()?.span ?? body.span;

    return {
      kind: "PolicyDecl",
      modelName: modelTok.value,
      action: actionTok.value,
      annotations,
      params,
      body,
      span: mergeSpan(startSpan, endSpan),
    };
  }

  private parsePredDecl(annotations: Annotation[]): PredDecl | undefined {
    const startTok = this.advance();
    const nameTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected predicate name after 'pred', got ${formatToken(this.peek())}`,
      "Declare predicates as 'pred name(actor, row) { expr }'.",
    );
    if (nameTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const params = this.parseParamList();
    const openTok = this.expect(
      "{",
      "VRD-E010",
      `Expected '{' to open predicate '${nameTok.value}' body`,
      "Wrap the predicate boolean expression in '{ ... }'.",
    );
    if (openTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const body = this.parseExpr(true);
    const closeTok = this.expect(
      "}",
      "VRD-E010",
      `Expected '}' to close predicate '${nameTok.value}' body`,
      "Add a closing '}' after the predicate expression.",
    );

    if (body === undefined) {
      return undefined;
    }

    const startSpan = annotations[0]?.span ?? startTok.span;
    const endSpan = closeTok?.span ?? this.previous()?.span ?? body.span;

    return {
      kind: "PredDecl",
      name: nameTok.value,
      annotations,
      params,
      body,
      span: mergeSpan(startSpan, endSpan),
    };
  }

  private parseEndpointDecl(
    annotations: Annotation[],
  ): EndpointDecl | undefined {
    const startTok = this.advance();
    let method: HttpMethod | undefined;

    if (
      this.check("ident") &&
      isHttpMethod(this.peek().value) &&
      this.peek(1).kind === "ident"
    ) {
      const methodTok = this.advance();
      if (isHttpMethod(methodTok.value)) {
        method = methodTok.value;
      }
    }

    const nameTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected endpoint name, got ${formatToken(this.peek())}`,
      "Declare endpoints as 'endpoint [METHOD] name(params) { ... }'.",
    );
    if (nameTok === undefined) {
      this.synchronizeTopLevel();
      return undefined;
    }

    const params = this.parseParamList();

    let returnType: TypeExpr | undefined;
    if (this.match("->") !== undefined) {
      returnType = this.parseType();
    }

    const effects: EffectDecl[] = [];
    const requires: Expr[] = [];
    const ensures: Expr[] = [];

    while (!this.check("{") && !this.isAtEnd()) {
      const clauseTok = this.peek();
      if (clauseTok.kind === "effects") {
        this.advance();
        const parsedEffects = this.parseEffectsClause();
        effects.push(...parsedEffects);
      } else if (clauseTok.kind === "requires") {
        this.advance();
        const expr = this.parseExprClause("requires");
        if (expr !== undefined) {
          requires.push(expr);
        }
      } else if (clauseTok.kind === "ensures") {
        this.advance();
        const expr = this.parseExprClause("ensures");
        if (expr !== undefined) {
          ensures.push(expr);
        }
      } else {
        this.report(
          "VRD-E012",
          `Invalid endpoint clause ${formatToken(clauseTok)}`,
          clauseTok.span,
          "Use 'effects { ... }', 'requires { ... }', 'ensures { ... }', or start the endpoint body with '{'.",
        );
        if (this.isTopLevelStarter()) {
          break;
        }
        this.advance();
        this.skipBracedClause();
      }
    }

    const bodyResult = this.parseBlock();
    const startSpan = annotations[0]?.span ?? startTok.span;
    const endSpan = bodyResult.endSpan;

    const decl: EndpointDecl = {
      kind: "EndpointDecl",
      name: nameTok.value,
      annotations,
      params,
      effects,
      requires,
      ensures,
      body: bodyResult.statements,
      span: mergeSpan(startSpan, endSpan),
    };
    if (method !== undefined) {
      decl.method = method;
    }
    if (returnType !== undefined) {
      decl.returnType = returnType;
    }
    return decl;
  }

  private parseEffectsClause(): EffectDecl[] {
    const effects: EffectDecl[] = [];
    if (
      this.expect(
        "{",
        "VRD-E012",
        "Expected '{' to open 'effects' clause",
        "Write effects as 'effects { db.read(Model), ... }'.",
      ) === undefined
    ) {
      return effects;
    }

    while (!this.check("}") && !this.isAtEnd()) {
      const effect = this.parseEffectDecl();
      if (effect !== undefined) {
        effects.push(effect);
      } else {
        while (!this.isAtEnd() && !this.check(",") && !this.check("}")) {
          this.advance();
        }
      }
      if (this.match(",") === undefined) {
        break;
      }
    }

    this.expect(
      "}",
      "VRD-E012",
      "Expected '}' to close 'effects' clause",
      "Add a closing '}' after the effect declarations.",
    );
    return effects;
  }

  private parseEffectDecl(): EffectDecl | undefined {
    const first = this.expect(
      "ident",
      "VRD-E012",
      `Expected effect name, got ${formatToken(this.peek())}`,
      "Declare effects like 'db.read(Invoice)' or 'http.post'.",
    );
    if (first === undefined) {
      return undefined;
    }

    const path: string[] = [first.value];
    let endSpan = first.span;

    while (this.match(".") !== undefined) {
      const part = this.expect(
        "ident",
        "VRD-E012",
        `Expected identifier after '.' in effect path, got ${formatToken(this.peek())}`,
        "Provide a valid segment name after '.'.",
      );
      if (part === undefined) {
        break;
      }
      path.push(part.value);
      endSpan = part.span;
    }

    const args: Expr[] = [];
    if (this.match("(") !== undefined) {
      while (!this.check(")") && !this.isAtEnd()) {
        const arg = this.parseExpr(true);
        if (arg !== undefined) {
          args.push(arg);
        }
        if (this.match(",") === undefined) {
          break;
        }
      }
      const closeTok = this.expect(
        ")",
        "VRD-E012",
        "Expected ')' to close effect arguments",
        "Add a closing ')' after the effect arguments.",
      );
      endSpan = closeTok?.span ?? this.previous()?.span ?? endSpan;
    }

    return {
      kind: "EffectDecl",
      path,
      args,
      span: mergeSpan(first.span, endSpan),
    };
  }

  private parseExprClause(clause: "requires" | "ensures"): Expr | undefined {
    if (
      this.expect(
        "{",
        "VRD-E012",
        `Expected '{' to open '${clause}' clause`,
        `Write ${clause} clauses as '${clause} { expr }'.`,
      ) === undefined
    ) {
      return undefined;
    }
    const expr = this.parseExpr(true);
    this.expect(
      "}",
      "VRD-E012",
      `Expected '}' to close '${clause}' clause`,
      `Add a closing '}' after the ${clause} expression.`,
    );
    return expr;
  }

  private parseParamList(): Param[] {
    const params: Param[] = [];
    if (
      this.expect(
        "(",
        "VRD-E010",
        `Expected '(' to start parameter list, got ${formatToken(this.peek())}`,
        "Wrap parameters in '( ... )'.",
      ) === undefined
    ) {
      return params;
    }

    while (!this.check(")") && !this.isAtEnd()) {
      if (this.check("@")) {
        const paramAnns = this.parseAnnotations();
        if (paramAnns.length > 0) {
          const names = paramAnns.map((a) => `@${a.name}`).join(", ");
          this.report(
            "VRD-E010",
            `Annotations (${names}) are not supported on endpoint, policy, or pred parameters.`,
            paramAnns[0]!.span,
            "Place @untrusted, @pii, or @secret on model fields (or use @allow_pii / @allow_untrusted on extern fn parameters), and call sanitize(...) inside the endpoint body.",
          );
        }
        if (this.check(")") || this.isAtEnd()) {
          break;
        }
      }
      const nameTok = this.expect(
        "ident",
        "VRD-E010",
        `Expected parameter name, got ${formatToken(this.peek())}`,
        "Provide a valid parameter name.",
      );
      if (nameTok === undefined) {
        while (!this.isAtEnd() && !this.check(",") && !this.check(")")) {
          this.advance();
        }
      } else {
        let type: TypeExpr | undefined;
        let endSpan = nameTok.span;
        if (this.match(":") !== undefined) {
          type = this.parseType();
          if (type !== undefined) {
            endSpan = type.span;
          }
        }
        const param: Param = {
          kind: "Param",
          name: nameTok.value,
          span: mergeSpan(nameTok.span, endSpan),
        };
        if (type !== undefined) {
          param.type = type;
        }
        params.push(param);
      }

      if (this.match(",") === undefined) {
        break;
      }
    }

    this.expect(
      ")",
      "VRD-E010",
      "Expected ')' to close parameter list",
      "Add a closing ')' after the parameter list.",
    );
    return params;
  }

  private parseType(): TypeExpr | undefined {
    const tok = this.peek();

    if (tok.kind === "{") {
      const openTok = this.advance();
      const fields: ObjectTypeField[] = [];
      while (!this.check("}") && !this.isAtEnd()) {
        const fName = this.expect(
          "ident",
          "VRD-E010",
          `Expected field name in object type, got ${formatToken(this.peek())}`,
          "Write object types as '{ field: Type, ... }'.",
        );
        if (fName === undefined) {
          while (!this.isAtEnd() && !this.check(",") && !this.check("}")) {
            this.advance();
          }
        } else if (
          this.expect(
            ":",
            "VRD-E010",
            `Expected ':' after field '${fName.value}' in object type`,
            "Add ':' between the object type field name and its type.",
          ) !== undefined
        ) {
          const fType = this.parseType();
          if (fType !== undefined) {
            fields.push({
              kind: "ObjectTypeField",
              name: fName.value,
              type: fType,
              span: mergeSpan(fName.span, fType.span),
            });
          }
        }
        if (this.match(",") === undefined) {
          break;
        }
      }
      const closeTok = this.expect(
        "}",
        "VRD-E010",
        "Expected '}' to close object type",
        "Add a closing '}' after the object type fields.",
      );
      return {
        kind: "ObjectType",
        fields,
        span: mergeSpan(openTok.span, closeTok?.span ?? openTok.span),
      };
    }

    if (tok.kind === "ident") {
      const nameTok = this.advance();

      if (nameTok.value === "State" && this.match("<") !== undefined) {
        const variants: string[] = [];
        const firstVar = this.expect(
          "ident",
          "VRD-E010",
          `Expected state variant name in State<...>, got ${formatToken(this.peek())}`,
          "Write state types as 'State<A | B | C>'.",
        );
        if (firstVar !== undefined) {
          variants.push(firstVar.value);
          while (this.match("|") !== undefined) {
            const nextVar = this.expect(
              "ident",
              "VRD-E010",
              `Expected state variant name after '|', got ${formatToken(this.peek())}`,
              "Provide a variant identifier after '|'.",
            );
            if (nextVar === undefined) break;
            variants.push(nextVar.value);
          }
        }
        const closeTok = this.expect(
          ">",
          "VRD-E010",
          "Expected '>' to close State<...> type",
          "Add a closing '>' after the state variants.",
        );
        return {
          kind: "StateType",
          variants,
          span: mergeSpan(
            nameTok.span,
            closeTok?.span ?? this.previous()?.span ?? nameTok.span,
          ),
        };
      }

      if (this.match("<") !== undefined) {
        const typeArgs: TypeExpr[] = [];
        while (!this.check(">") && !this.isAtEnd()) {
          const arg = this.parseType();
          if (arg !== undefined) {
            typeArgs.push(arg);
          }
          if (this.match(",") === undefined) {
            break;
          }
        }
        const closeTok = this.expect(
          ">",
          "VRD-E010",
          `Expected '>' to close generic type '${nameTok.value}<...>'`,
          "Add a closing '>' after the type arguments.",
        );
        return {
          kind: "GenericType",
          name: nameTok.value,
          typeArgs,
          span: mergeSpan(
            nameTok.span,
            closeTok?.span ?? this.previous()?.span ?? nameTok.span,
          ),
        };
      }

      if (this.check(".")) {
        const parts: string[] = [nameTok.value];
        let endSpan = nameTok.span;
        while (this.match(".") !== undefined) {
          const part = this.expect(
            "ident",
            "VRD-E010",
            `Expected identifier after '.' in type name, got ${formatToken(this.peek())}`,
            "Write dotted types as 'Model.field'.",
          );
          if (part === undefined) break;
          parts.push(part.value);
          endSpan = part.span;
        }
        return {
          kind: "DottedType",
          parts,
          span: mergeSpan(nameTok.span, endSpan),
        };
      }

      return {
        kind: "NamedType",
        name: nameTok.value,
        span: nameTok.span,
      };
    }

    this.report(
      "VRD-E010",
      `Expected type expression, got ${formatToken(tok)}`,
      tok.span,
      "Provide a type name, dotted type, generic type, State<...>, or object type.",
    );
    return undefined;
  }

  private parseBlock(): { statements: Statement[]; endSpan: Span } {
    const openTok = this.expect(
      "{",
      "VRD-E010",
      `Expected '{' to open block, got ${formatToken(this.peek())}`,
      "Wrap block statements in '{ ... }'.",
    );
    if (openTok === undefined) {
      return { statements: [], endSpan: this.peek().span };
    }

    const statements: Statement[] = [];
    while (!this.check("}") && !this.isAtEnd()) {
      if (this.isTopLevelStarter()) {
        break;
      }
      const stmt = this.parseStatement();
      if (stmt !== undefined) {
        statements.push(stmt);
      } else {
        this.synchronizeStmt();
      }
    }

    const closeTok = this.expect(
      "}",
      "VRD-E010",
      "Expected '}' to close block",
      "Add a closing '}' to end the block.",
    );
    return {
      statements,
      endSpan: closeTok?.span ?? this.previous()?.span ?? openTok.span,
    };
  }

  private parseStatement(): Statement | undefined {
    switch (this.peek().kind) {
      case "let":
        return this.parseLetStmt();
      case "guard":
        return this.parseGuardStmt();
      case "if":
        return this.parseIfStmt();
      case "transition":
        return this.parseTransitionStmt();
      case "transaction":
        return this.parseTransactionStmt();
      case "return":
        return this.parseReturnStmt();
      default: {
        const expr = this.parseExpr(true);
        if (expr === undefined) {
          return undefined;
        }
        return {
          kind: "ExprStmt",
          expr,
          span: expr.span,
        };
      }
    }
  }

  private parseLetStmt(): Statement | undefined {
    const letTok = this.advance();
    const nameTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected variable name after 'let', got ${formatToken(this.peek())}`,
      "Write bindings as 'let name = expr' or 'let name: Type = expr'.",
    );
    if (nameTok === undefined) {
      return undefined;
    }

    let type: TypeExpr | undefined;
    if (this.match(":") !== undefined) {
      type = this.parseType();
    }

    if (
      this.expect(
        "=",
        "VRD-E010",
        `Expected '=' after 'let ${nameTok.value}'`,
        "Assign an initializer expression using '='.",
      ) === undefined
    ) {
      return undefined;
    }

    const value = this.parseExpr(true);
    if (value === undefined) {
      return undefined;
    }

    const stmt: LetStmt = {
      kind: "LetStmt",
      name: nameTok.value,
      value,
      span: mergeSpan(letTok.span, value.span),
    };
    if (type !== undefined) {
      stmt.type = type;
    }
    return stmt;
  }

  private parseGuardStmt(): Statement | undefined {
    const guardTok = this.advance();
    const condition = this.parseExpr(false);
    if (condition === undefined) {
      return undefined;
    }

    if (
      this.expect(
        "else",
        "VRD-E010",
        "Expected 'else' after guard condition",
        "Write guards as 'guard cond else deny(403)' or 'guard cond else { ... }'.",
      ) === undefined
    ) {
      return undefined;
    }

    if (this.check("{")) {
      const block = this.parseBlock();
      return {
        kind: "GuardStmt",
        condition,
        otherwise: block.statements,
        span: mergeSpan(guardTok.span, block.endSpan),
      };
    }

    const expr = this.parseExpr(true);
    if (expr === undefined) {
      return undefined;
    }
    if (expr.kind !== "CallExpr") {
      this.report(
        "VRD-E010",
        "Expected call expression or block after 'else' in guard statement",
        expr.span,
        "Use a call expression like 'deny(403)' or a '{ ... }' block after 'else'.",
      );
      return undefined;
    }

    return {
      kind: "GuardStmt",
      condition,
      otherwise: expr,
      span: mergeSpan(guardTok.span, expr.span),
    };
  }

  private parseIfStmt(): IfStmt | undefined {
    const ifTok = this.advance();
    const condition = this.parseExpr(false);
    if (condition === undefined) {
      return undefined;
    }

    const thenBlock = this.parseBlock();
    let elseBranch: IfStmt | Statement[] | undefined;
    let endSpan = thenBlock.endSpan;

    if (this.match("else") !== undefined) {
      if (this.check("if")) {
        const nested = this.parseIfStmt();
        if (nested !== undefined) {
          elseBranch = nested;
          endSpan = nested.span;
        }
      } else {
        const elseBlock = this.parseBlock();
        elseBranch = elseBlock.statements;
        endSpan = elseBlock.endSpan;
      }
    }

    const stmt: IfStmt = {
      kind: "IfStmt",
      condition,
      thenBranch: thenBlock.statements,
      span: mergeSpan(ifTok.span, endSpan),
    };
    if (elseBranch !== undefined) {
      stmt.elseBranch = elseBranch;
    }
    return stmt;
  }

  private parseTransitionStmt(): Statement | undefined {
    const trTok = this.advance();
    const target = this.parseExpr(false);
    if (target === undefined) {
      return undefined;
    }

    if (
      this.expect(
        "->",
        "VRD-E010",
        "Expected '->' in transition statement",
        "Write transitions as 'transition record.status -> NewState'.",
      ) === undefined
    ) {
      return undefined;
    }

    const toTok = this.expect(
      "ident",
      "VRD-E010",
      `Expected target state name after '->', got ${formatToken(this.peek())}`,
      "Provide a target state identifier after '->'.",
    );
    if (toTok === undefined) {
      return undefined;
    }

    return {
      kind: "TransitionStmt",
      target,
      toState: toTok.value,
      span: mergeSpan(trTok.span, toTok.span),
    };
  }

  private parseTransactionStmt(): Statement {
    const txTok = this.advance();
    const block = this.parseBlock();
    return {
      kind: "TransactionStmt",
      body: block.statements,
      span: mergeSpan(txTok.span, block.endSpan),
    };
  }

  private parseReturnStmt(): Statement | undefined {
    const retTok = this.advance();
    const next = this.peek();

    if (
      next.kind === "}" ||
      next.kind === "eof" ||
      STMT_STARTERS.has(next.kind) ||
      next.span.startLine !== retTok.span.endLine
    ) {
      return {
        kind: "ReturnStmt",
        span: retTok.span,
      };
    }

    const value = this.parseExpr(true);
    if (value === undefined) {
      return {
        kind: "ReturnStmt",
        span: retTok.span,
      };
    }

    return {
      kind: "ReturnStmt",
      value,
      span: mergeSpan(retTok.span, value.span),
    };
  }

  private parseExpr(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseLogicalOr(allowObjectLiteral);
  }

  private parseBinary(
    ops: readonly BinaryOp[],
    nextLevel: (allowObjectLiteral: boolean) => Expr | undefined,
    allowObjectLiteral: boolean,
  ): Expr | undefined {
    let left = nextLevel(allowObjectLiteral);
    if (left === undefined) {
      return undefined;
    }

    while (true) {
      const k = this.peek().kind;
      const op = ops.find((candidate) => candidate === k);
      if (op === undefined) {
        break;
      }
      this.advance();
      const right = nextLevel(allowObjectLiteral);
      if (right === undefined) {
        break;
      }
      left = {
        kind: "BinaryExpr",
        op,
        left,
        right,
        span: mergeSpan(left.span, right.span),
      };
    }

    return left;
  }

  private parseLogicalOr(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseBinary(
      ["||"],
      (allow) => this.parseLogicalAnd(allow),
      allowObjectLiteral,
    );
  }

  private parseLogicalAnd(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseBinary(
      ["&&"],
      (allow) => this.parseEquality(allow),
      allowObjectLiteral,
    );
  }

  private parseEquality(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseBinary(
      ["==", "!="],
      (allow) => this.parseComparison(allow),
      allowObjectLiteral,
    );
  }

  private parseComparison(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseBinary(
      ["<", "<=", ">", ">="],
      (allow) => this.parseAdditive(allow),
      allowObjectLiteral,
    );
  }

  private parseAdditive(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseBinary(
      ["+", "-"],
      (allow) => this.parseMultiplicative(allow),
      allowObjectLiteral,
    );
  }

  private parseMultiplicative(allowObjectLiteral: boolean): Expr | undefined {
    return this.parseBinary(
      ["*", "/"],
      (allow) => this.parseUnary(allow),
      allowObjectLiteral,
    );
  }

  private parseUnary(allowObjectLiteral: boolean): Expr | undefined {
    const k = this.peek().kind;
    if (k === "!" || k === "-") {
      const opTok = this.advance();
      const op: UnaryOp = k;
      const operand = this.parseUnary(allowObjectLiteral);
      if (operand === undefined) {
        return undefined;
      }
      return {
        kind: "UnaryExpr",
        op,
        operand,
        span: mergeSpan(opTok.span, operand.span),
      };
    }
    return this.parsePostfix(allowObjectLiteral);
  }

  private parsePostfix(allowObjectLiteral: boolean): Expr | undefined {
    let expr = this.parsePrimary(allowObjectLiteral);
    if (expr === undefined) {
      return undefined;
    }

    while (true) {
      if (this.match(".") !== undefined) {
        const propTok = this.expect(
          "ident",
          "VRD-E010",
          `Expected property name after '.', got ${formatToken(this.peek())}`,
          "Provide a valid identifier after '.'.",
        );
        if (propTok === undefined) {
          break;
        }
        expr = {
          kind: "MemberExpr",
          object: expr,
          property: propTok.value,
          span: mergeSpan(expr.span, propTok.span),
        };
        continue;
      }

      if (this.match("(") !== undefined) {
        const args: Expr[] = [];
        while (!this.check(")") && !this.isAtEnd()) {
          const arg = this.parseExpr(true);
          if (arg !== undefined) {
            args.push(arg);
          }
          if (this.match(",") === undefined) {
            break;
          }
        }
        const closeTok = this.expect(
          ")",
          "VRD-E010",
          "Expected ')' to close call arguments",
          "Add a closing ')' after the argument list.",
        );
        expr = {
          kind: "CallExpr",
          callee: expr,
          args,
          span: mergeSpan(
            expr.span,
            closeTok?.span ?? this.previous()?.span ?? expr.span,
          ),
        };
        continue;
      }

      if (this.match("[") !== undefined) {
        const index = this.parseExpr(true);
        const closeTok = this.expect(
          "]",
          "VRD-E010",
          "Expected ']' to close index expression",
          "Add a closing ']' after the index expression.",
        );
        if (index === undefined) {
          break;
        }
        expr = {
          kind: "IndexExpr",
          object: expr,
          index,
          span: mergeSpan(expr.span, closeTok?.span ?? index.span),
        };
        continue;
      }

      break;
    }

    return expr;
  }

  private parsePrimary(allowObjectLiteral: boolean): Expr | undefined {
    const tok = this.peek();

    switch (tok.kind) {
      case "int": {
        this.advance();
        const num = Number(tok.value);
        if (!Number.isSafeInteger(num)) {
          this.report(
            "VRD-E002",
            `Integer literal '${tok.value}' exceeds safe integer range`,
            tok.span,
            "Use an integer literal between -9007199254740991 and 9007199254740991.",
          );
        }
        return {
          kind: "IntLit",
          value: num,
          raw: tok.value,
          span: tok.span,
        };
      }
      case "string": {
        this.advance();
        return {
          kind: "StringLit",
          value: tok.value,
          span: tok.span,
        };
      }
      case "true": {
        this.advance();
        return {
          kind: "BoolLit",
          value: true,
          span: tok.span,
        };
      }
      case "false": {
        this.advance();
        return {
          kind: "BoolLit",
          value: false,
          span: tok.span,
        };
      }
      case "null": {
        this.advance();
        return {
          kind: "NullLit",
          span: tok.span,
        };
      }
      case "ident": {
        this.advance();
        return {
          kind: "IdentExpr",
          name: tok.value,
          span: tok.span,
        };
      }
      case "deny": {
        if (this.peek(1).kind === "(") {
          this.advance();
          return {
            kind: "IdentExpr",
            name: tok.value,
            span: tok.span,
          };
        }
        break;
      }
      case "(": {
        this.advance();
        const inner = this.parseExpr(true);
        this.expect(
          ")",
          "VRD-E010",
          "Expected ')' to close parenthesized expression",
          "Add a closing ')' after the expression.",
        );
        return inner;
      }
      case "[": {
        const openTok = this.advance();
        const elements: Expr[] = [];
        while (!this.check("]") && !this.isAtEnd()) {
          const elem = this.parseExpr(true);
          if (elem !== undefined) {
            elements.push(elem);
          }
          if (this.match(",") === undefined) {
            break;
          }
        }
        const closeTok = this.expect(
          "]",
          "VRD-E010",
          "Expected ']' to close list literal",
          "Add a closing ']' after the list elements.",
        );
        return {
          kind: "ListExpr",
          elements,
          span: mergeSpan(
            openTok.span,
            closeTok?.span ?? this.previous()?.span ?? openTok.span,
          ),
        };
      }
      case "{": {
        if (allowObjectLiteral) {
          return this.parseObjectLiteral();
        }
        break;
      }
      default:
        break;
    }

    this.report(
      "VRD-E013",
      `Expected expression, got ${formatToken(tok)}`,
      tok.span,
      "Provide a valid literal, identifier, parenthesized expression, list, or object.",
    );
    return undefined;
  }

  private parseObjectLiteral(): Expr {
    const openTok = this.advance();
    const properties: ObjectProperty[] = [];

    while (!this.check("}") && !this.isAtEnd()) {
      const keyTok = this.expect(
        "ident",
        "VRD-E010",
        `Expected property name in object literal, got ${formatToken(this.peek())}`,
        "Write object literals as '{ key: value, ... }'.",
      );
      if (keyTok === undefined) {
        while (!this.isAtEnd() && !this.check(",") && !this.check("}")) {
          this.advance();
        }
      } else if (
        this.expect(
          ":",
          "VRD-E010",
          `Expected ':' after property '${keyTok.value}' in object literal`,
          "Add ':' between the property name and value expression.",
        ) !== undefined
      ) {
        const value = this.parseExpr(true);
        if (value !== undefined) {
          properties.push({
            kind: "ObjectProperty",
            key: keyTok.value,
            value,
            span: mergeSpan(keyTok.span, value.span),
          });
        }
      }
      if (this.match(",") === undefined) {
        break;
      }
    }

    const closeTok = this.expect(
      "}",
      "VRD-E010",
      "Expected '}' to close object literal",
      "Add a closing '}' after the object properties.",
    );

    return {
      kind: "ObjectExpr",
      properties,
      span: mergeSpan(
        openTok.span,
        closeTok?.span ?? this.previous()?.span ?? openTok.span,
      ),
    };
  }
}

export function parse(
  source: string,
  file = "<input>",
): { program: Program; diagnostics: Diagnostic[] } {
  const lexResult = tokenize(source, file);
  const parser = new Parser(lexResult.tokens, file);
  const program = parser.parseProgram();
  return {
    program,
    diagnostics: [...lexResult.diagnostics, ...parser.diagnostics],
  };
}
