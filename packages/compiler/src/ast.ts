import type { Span } from "./diagnostics.js";

export interface ImportDecl {
  kind: "ImportDecl";
  path: string;
  names?: string[];
  span: Span;
}

export interface Program {
  kind: "Program";
  file: string;
  imports?: ImportDecl[];
  declarations: Declaration[];
  span: Span;
}

export type Declaration =
  | ModelDecl
  | StateDecl
  | PolicyDecl
  | PredDecl
  | EndpointDecl
  | ExternFnDecl;

export interface AnnotationArg {
  kind: "AnnotationArg";
  name?: string;
  value: Expr;
  span: Span;
}

export interface Annotation {
  kind: "Annotation";
  name: string;
  args: AnnotationArg[];
  span: Span;
}

export interface ModelDecl {
  kind: "ModelDecl";
  name: string;
  annotations: Annotation[];
  fields: FieldDecl[];
  span: Span;
}

export interface FieldDecl {
  kind: "FieldDecl";
  name: string;
  annotations: Annotation[];
  type: TypeExpr;
  invariant?: Expr;
  span: Span;
}

export interface StateDecl {
  kind: "StateDecl";
  modelName: string;
  fieldName: string;
  annotations: Annotation[];
  transitions: StateTransition[];
  span: Span;
}

export interface StateTransition {
  kind: "StateTransition";
  from: string;
  to: string[];
  span: Span;
}

export interface PolicyDecl {
  kind: "PolicyDecl";
  modelName: string;
  action: string;
  annotations: Annotation[];
  params: Param[];
  body: Expr;
  span: Span;
}

export interface PredDecl {
  kind: "PredDecl";
  name: string;
  annotations: Annotation[];
  params: Param[];
  body: Expr;
  span: Span;
}

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface EndpointDecl {
  kind: "EndpointDecl";
  name: string;
  method?: HttpMethod;
  annotations: Annotation[];
  params: Param[];
  returnType?: TypeExpr;
  effects: EffectDecl[];
  requires: Expr[];
  ensures: Expr[];
  body: Statement[];
  span: Span;
}

export interface ExternFnDecl {
  kind: "ExternFnDecl";
  name: string;
  annotations: Annotation[];
  params: Param[];
  returnType?: TypeExpr;
  requires: Expr[];
  span: Span;
}

export interface Param {
  kind: "Param";
  name: string;
  type?: TypeExpr;
  annotations?: Annotation[];
  span: Span;
}

export interface EffectDecl {
  kind: "EffectDecl";
  path: string[];
  args: Expr[];
  span: Span;
}

export type TypeExpr =
  | NamedType
  | DottedType
  | StateType
  | GenericType
  | ObjectType;

export interface NamedType {
  kind: "NamedType";
  name: string;
  span: Span;
}

export interface DottedType {
  kind: "DottedType";
  parts: string[];
  span: Span;
}

export interface StateType {
  kind: "StateType";
  variants: string[];
  span: Span;
}

export interface GenericType {
  kind: "GenericType";
  name: string;
  typeArgs: TypeExpr[];
  span: Span;
}

export interface ObjectTypeField {
  kind: "ObjectTypeField";
  name: string;
  type: TypeExpr;
  span: Span;
}

export interface ObjectType {
  kind: "ObjectType";
  fields: ObjectTypeField[];
  span: Span;
}

export type Statement =
  | LetStmt
  | GuardStmt
  | IfStmt
  | TransitionStmt
  | TransactionStmt
  | ReturnStmt
  | ExprStmt;

export interface LetStmt {
  kind: "LetStmt";
  name: string;
  type?: TypeExpr;
  value: Expr;
  span: Span;
}

export interface GuardStmt {
  kind: "GuardStmt";
  condition: Expr;
  otherwise: CallExpr | Statement[];
  span: Span;
}

export interface IfStmt {
  kind: "IfStmt";
  condition: Expr;
  thenBranch: Statement[];
  elseBranch?: IfStmt | Statement[];
  span: Span;
}

export interface TransitionStmt {
  kind: "TransitionStmt";
  target: Expr;
  toState: string;
  span: Span;
}

export interface TransactionStmt {
  kind: "TransactionStmt";
  body: Statement[];
  span: Span;
}

export interface ReturnStmt {
  kind: "ReturnStmt";
  value?: Expr;
  span: Span;
}

export interface ExprStmt {
  kind: "ExprStmt";
  expr: Expr;
  span: Span;
}

export type Expr =
  | IntLit
  | StringLit
  | BoolLit
  | NullLit
  | IdentExpr
  | UnaryExpr
  | BinaryExpr
  | MemberExpr
  | CallExpr
  | IndexExpr
  | ListExpr
  | ObjectExpr;

export interface IntLit {
  kind: "IntLit";
  value: number;
  raw: string;
  span: Span;
}

export interface StringLit {
  kind: "StringLit";
  value: string;
  span: Span;
}

export interface BoolLit {
  kind: "BoolLit";
  value: boolean;
  span: Span;
}

export interface NullLit {
  kind: "NullLit";
  span: Span;
}

export interface IdentExpr {
  kind: "IdentExpr";
  name: string;
  span: Span;
}

export type UnaryOp = "!" | "-";

export interface UnaryExpr {
  kind: "UnaryExpr";
  op: UnaryOp;
  operand: Expr;
  span: Span;
}

export type BinaryOp =
  | "||"
  | "&&"
  | "=="
  | "!="
  | "<"
  | "<="
  | ">"
  | ">="
  | "+"
  | "-"
  | "*"
  | "/";

export interface BinaryExpr {
  kind: "BinaryExpr";
  op: BinaryOp;
  left: Expr;
  right: Expr;
  span: Span;
}

export interface MemberExpr {
  kind: "MemberExpr";
  object: Expr;
  property: string;
  span: Span;
}

export interface CallExpr {
  kind: "CallExpr";
  callee: Expr;
  args: Expr[];
  span: Span;
}

export interface IndexExpr {
  kind: "IndexExpr";
  object: Expr;
  index: Expr;
  span: Span;
}

export interface ListExpr {
  kind: "ListExpr";
  elements: Expr[];
  span: Span;
}

export interface ObjectProperty {
  kind: "ObjectProperty";
  key: string;
  value: Expr;
  span: Span;
}

export interface ObjectExpr {
  kind: "ObjectExpr";
  properties: ObjectProperty[];
  span: Span;
}
