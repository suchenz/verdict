export interface Preset {
  id: string;
  label: string;
  summary: string;
  code: string;
  fixedCode?: string;
}

const SAAS_INVOICES_CLEAN = `// Multi-tenant SaaS invoices: IDOR protection, PII boundaries, and state transitions.

model Invoice {
  id: Id
  ownerId: Id
  amount: Int invariant { amount >= 0 }
  @pii taxId: String
  status: State<Draft | Issued | Paid | Cancelled>
}

state Invoice.status {
  Draft -> Issued | Cancelled
  Issued -> Paid | Cancelled
}

policy Invoice.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

policy Invoice.delete(actor, row) {
  actor.isActive && actor.role == "admin"
}

@rate_limit(max: 60, per: "1m")
endpoint GET getInvoice(actor: AuthUser, id: Id) -> { id: Id, amount: Int, status: Invoice.status }
  effects { db.read(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  guard actor.id == inv.ownerId || actor.role == "admin" else deny(403)
  return { id: inv.id, amount: inv.amount, status: inv.status }
}

@human_only
@rate_limit(max: 10, per: "1m")
endpoint DELETE deleteInvoice(actor: AuthUser, id: Id) -> { deleted: Bool }
  effects { db.read(Invoice), db.delete(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  guard actor.role == "admin" else deny(403)
  transition inv.status -> Cancelled
  db.Invoice.delete(id)
  return { deleted: true }
}`;

const SAAS_INVOICES_IDOR = `// Multi-tenant SaaS invoices: missing ownership guard allows cross-tenant read (IDOR).

model Invoice {
  id: Id
  ownerId: Id
  amount: Int invariant { amount >= 0 }
  @pii taxId: String
  status: State<Draft | Issued | Paid | Cancelled>
}

state Invoice.status {
  Draft -> Issued | Cancelled
  Issued -> Paid | Cancelled
}

policy Invoice.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

policy Invoice.delete(actor, row) {
  actor.isActive && actor.role == "admin"
}

@rate_limit(max: 60, per: "1m")
endpoint GET getInvoice(actor: AuthUser, id: Id) -> { id: Id, amount: Int, status: Invoice.status }
  effects { db.read(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  return { id: inv.id, amount: inv.amount, status: inv.status }
}

@human_only
@rate_limit(max: 10, per: "1m")
endpoint DELETE deleteInvoice(actor: AuthUser, id: Id) -> { deleted: Bool }
  effects { db.read(Invoice), db.delete(Invoice) }
  requires { actor.isActive }
{
  let inv = db.Invoice.get(id)
  guard actor.role == "admin" else deny(403)
  transition inv.status -> Cancelled
  db.Invoice.delete(id)
  return { deleted: true }
}`;

const AI_AGENT_CLEAN = `// Flagship agentic AI defense: untrusted prompt inputs, approval gates, PII redaction, and egress allowlists.

model Ticket {
  id: Id
  customerId: Id
  @untrusted body: String
  @pii customerEmail: String
  note: String
  reply: String
  refundCents: Int invariant { refundCents >= 0 }
  status: State<Open | PendingApproval | Resolved | Closed>
}

state Ticket.status {
  Open -> PendingApproval | Resolved | Closed
  PendingApproval -> Resolved | Closed
  Resolved -> Closed
}

policy Ticket.reply(actor, row) {
  actor.isActive && (actor.role == "support" || actor.role == "agent")
}

@egress_allow(["https://api.stripe.com"])
@agent_allowed(scopes: ["tickets:reply"])
@require_approval
@rate_limit(max: 30, per: "1m")
endpoint POST handleTicket(actor: AuthUser, id: Id, reply: String) -> { status: Ticket.status }
  effects { db.read(Ticket), db.write(Ticket), log.write, http.post }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  guard actor.role == "support" || actor.role == "agent" else deny(403)
  let cleanBody = sanitize(ticket.body)
  let maskedEmail = redact(ticket.customerEmail)
  log.info("handling ticket", maskedEmail)
  if ticket.refundCents > 0 {
    guard approval.verify({ ticketId: ticket.id, amount: ticket.refundCents }) else deny(403)
    http.post("https://api.stripe.com/v1/refunds", { ticketId: ticket.id, amount: ticket.refundCents })
  }
  transition ticket.status -> Resolved
  db.Ticket.update(id, { status: "Resolved", note: cleanBody, reply: reply })
  return { status: ticket.status }
}`;

const AI_AGENT_VULNERABLE = `// Agentic AI support handler: unsanitized prompt input, unredacted PII log, and SSRF metadata egress.

model Ticket {
  id: Id
  customerId: Id
  @untrusted body: String
  @pii customerEmail: String
  note: String
  reply: String
  refundCents: Int invariant { refundCents >= 0 }
  status: State<Open | PendingApproval | Resolved | Closed>
}

state Ticket.status {
  Open -> PendingApproval | Resolved | Closed
  PendingApproval -> Resolved | Closed
  Resolved -> Closed
}

policy Ticket.reply(actor, row) {
  actor.isActive && (actor.role == "support" || actor.role == "agent")
}

@egress_allow(["https://api.stripe.com"])
@agent_allowed(scopes: ["tickets:reply"])
@require_approval
@rate_limit(max: 30, per: "1m")
endpoint POST handleTicket(actor: AuthUser, id: Id, reply: String, humanApproved: Bool) -> { status: Ticket.status }
  effects { db.read(Ticket), db.write(Ticket), log.write, http.post }
  requires { actor.isActive }
{
  let ticket = db.Ticket.get(id)
  guard actor.role == "support" || actor.role == "agent" else deny(403)
  log.info("handling ticket", ticket.customerEmail)
  if ticket.refundCents > 0 {
    guard humanApproved == true else deny(403)
    http.post("http://169.254.169.254/latest/meta-data/", { ticketId: ticket.id, amount: ticket.refundCents })
  }
  transition ticket.status -> Resolved
  db.Ticket.update(id, { status: "Resolved", note: ticket.body, reply: reply })
  return { status: ticket.status }
}`;

const WALLET_CLEAN = `// Wallet transfers: numeric invariants, conservation law, and bounded agent access.

model Account {
  id: Id
  ownerId: Id
  balance: Int invariant { balance >= 0 }
  @secret signingKey: String
}

policy Account.debit(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

@idempotent
@agent_allowed(maxAmount: 500)
@rate_limit(max: 20, per: "1m")
endpoint POST transfer(actor: AuthUser, fromId: Id, toId: Id, amount: Int) -> { ok: Bool }
  effects { db.read(Account), db.write(Account) }
  requires { actor.isActive && amount > 0 && fromId != toId }
  ensures { fromAfter + toAfter == fromBefore + toBefore && fromAfter >= 0 }
{
  transaction {
    let from = db.Account.get(fromId)
    let to = db.Account.get(toId)
    guard actor.id == from.ownerId else deny(403)
    guard from.balance >= amount else deny(409)
    let fromBefore = from.balance
    let toBefore = to.balance
    let fromAfter = fromBefore - amount
    let toAfter = toBefore + amount
    db.Account.update(fromId, { balance: fromAfter })
    db.Account.update(toId, { balance: toAfter })
    return { ok: true }
  }
}`;

const WALLET_NEGATIVE = `// Wallet transfers: missing balance check lets an account go negative.

model Account {
  id: Id
  ownerId: Id
  balance: Int invariant { balance >= 0 }
  @secret signingKey: String
}

policy Account.debit(actor, row) {
  actor.isActive && actor.id == row.ownerId
}

@idempotent
@agent_allowed(maxAmount: 500)
@rate_limit(max: 20, per: "1m")
endpoint POST transfer(actor: AuthUser, fromId: Id, toId: Id, amount: Int) -> { ok: Bool }
  effects { db.read(Account), db.write(Account) }
  requires { actor.isActive && amount > 0 && fromId != toId }
  ensures { fromAfter + toAfter == fromBefore + toBefore && fromAfter >= 0 }
{
  let from = db.Account.get(fromId)
  let to = db.Account.get(toId)
  guard actor.id == from.ownerId else deny(403)
  let fromBefore = from.balance
  let toBefore = to.balance
  let fromAfter = fromBefore - amount
  let toAfter = toBefore + amount
  db.Account.update(fromId, { balance: fromAfter })
  db.Account.update(toId, { balance: toAfter })
  return { ok: true }
}`;

const ORG_PROJECTS_CLEAN = `// Multi-tenant relational RBAC: actor -> Membership -> Project chain with foreign keys and scoped list queries.

model Org {
  id: Id
  name: String
}

model Membership {
  id: Id
  userId: Id
  @ref(Org) orgId: Id
  role: String
  active: Bool
}

model Project {
  id: Id
  @ref(Org) orgId: Id
  name: String
  status: State<Active | Archived>
}

state Project.status {
  Active -> Archived
}

policy Project.read(actor, row, membership) {
  actor.isActive && (actor.role == "admin" || (membership.userId == actor.id && membership.orgId == row.orgId && membership.active))
}

@rate_limit(max: 60, per: "1m")
endpoint GET getProject(actor: AuthUser, projectId: Id, membershipId: Id) -> { id: Id, orgId: Id, name: String, status: Project.status }
  effects { db.read(Project), db.read(Membership) }
  requires { actor.isActive }
{
  let project = db.Project.get(projectId)
  let membership = db.Membership.get(membershipId)
  guard actor.role == "admin" || (membership.userId == actor.id && membership.orgId == project.orgId && membership.active) else deny(403)
  return { id: project.id, orgId: project.orgId, name: project.name, status: project.status }
}

@rate_limit(max: 60, per: "1m")
endpoint GET listOrgProjects(actor: AuthUser, membershipId: Id) -> List<{ id: Id, orgId: Id, name: String, status: Project.status }>
  effects { db.read(Project), db.read(Membership) }
  requires { actor.isActive }
{
  let membership = db.Membership.get(membershipId)
  guard membership.userId == actor.id && membership.active else deny(403)
  let projects = db.Project.list({ orgId: membership.orgId })
  return project(projects, ["id", "orgId", "name", "status"])
}`;

const ORG_PROJECTS_IDOR = `// Multi-tenant relational RBAC: missing org link and unfiltered list allow cross-org reads.

model Org {
  id: Id
  name: String
}

model Membership {
  id: Id
  userId: Id
  @ref(Org) orgId: Id
  role: String
  active: Bool
}

model Project {
  id: Id
  @ref(Org) orgId: Id
  name: String
  status: State<Active | Archived>
}

state Project.status {
  Active -> Archived
}

policy Project.read(actor, row, membership) {
  actor.isActive && (actor.role == "admin" || (membership.userId == actor.id && membership.orgId == row.orgId && membership.active))
}

@rate_limit(max: 60, per: "1m")
endpoint GET getProject(actor: AuthUser, projectId: Id, membershipId: Id) -> { id: Id, orgId: Id, name: String, status: Project.status }
  effects { db.read(Project), db.read(Membership) }
  requires { actor.isActive }
{
  let project = db.Project.get(projectId)
  let membership = db.Membership.get(membershipId)
  guard actor.role == "admin" || (membership.userId == actor.id && membership.active) else deny(403)
  return { id: project.id, orgId: project.orgId, name: project.name, status: project.status }
}

@rate_limit(max: 60, per: "1m")
endpoint GET listOrgProjects(actor: AuthUser, membershipId: Id) -> List<{ id: Id, orgId: Id, name: String, status: Project.status }>
  effects { db.read(Project), db.read(Membership) }
  requires { actor.isActive }
{
  let membership = db.Membership.get(membershipId)
  guard membership.userId == actor.id && membership.active else deny(403)
  let projects = db.Project.list()
  return project(projects, ["id", "orgId", "name", "status"])
}`;

const TASKS_NULL_CREATE_VULNERABLE = `// Nullable find() dereference (VRD-E106) and unguarded create policy.

model Task {
  id: Id
  ownerId: Id
  budget: Int invariant { budget >= 0 }
  title: String
  status: State<Todo | Done>
}

state Task.status {
  Todo -> Done
}

policy Task.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

policy Task.create(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

@rate_limit(max: 60, per: "1m")
endpoint GET getTask(actor: AuthUser, id: Id) -> { id: Id, title: String, status: Task.status }
  effects { db.read(Task) }
  requires { actor.isActive }
{
  let task = db.Task.find(id)
  return { id: task.id, title: task.title, status: task.status }
}

@rate_limit(max: 30, per: "1m")
endpoint POST createTask(actor: AuthUser, id: Id, ownerId: Id, budget: Int, title: String) -> { ok: Bool }
  effects { db.write(Task) }
  requires { actor.isActive }
{
  db.Task.create({ id: id, ownerId: ownerId, budget: budget, title: title, status: "Todo" })
  return { ok: true }
}`;

const TASKS_NULL_CREATE_CLEAN = `// Nullable find() with null narrowing and guarded Task.create policy and invariant.

model Task {
  id: Id
  ownerId: Id
  budget: Int invariant { budget >= 0 }
  title: String
  status: State<Todo | Done>
}

state Task.status {
  Todo -> Done
}

policy Task.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

policy Task.create(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

@rate_limit(max: 60, per: "1m")
endpoint GET getTask(actor: AuthUser, id: Id) -> { id: Id, title: String, status: Task.status }
  effects { db.read(Task) }
  requires { actor.isActive }
{
  let task = db.Task.find(id)
  guard task != null else deny(404)
  guard actor.id == task.ownerId || actor.role == "admin" else deny(403)
  return { id: task.id, title: task.title, status: task.status }
}

@rate_limit(max: 30, per: "1m")
endpoint POST createTask(actor: AuthUser, id: Id, ownerId: Id, budget: Int, title: String) -> { ok: Bool }
  effects { db.write(Task) }
  requires { actor.isActive }
{
  guard budget >= 0 else deny(400)
  guard actor.id == ownerId || actor.role == "admin" else deny(403)
  db.Task.create({ id: id, ownerId: ownerId, budget: budget, title: title, status: "Todo" })
  return { ok: true }
}`;

export const AGENT_BUDGET_VULNERABLE = `@unique(["tenantId", "slug"])
@index(["tenantId", "status"])
model Case {
  id: Id
  @index tenantId: Id
  ownerId: Id
  slug: String
  amount: Int invariant { amount >= 0 }
  summary: String
  status: State<Open | Resolved>
}

state Case.status {
  Open -> Resolved
}

policy Case.read(actor, c) {
  actor.isActive && (c.ownerId == actor.id || actor.role == "admin")
}

policy Case.write(actor, c) {
  actor.isActive && (c.ownerId == actor.id || actor.role == "admin")
}

policy Case.delete(actor, c) {
  actor.isActive && actor.role == "admin"
}

@agent_allowed(scopes: ["cases:resolve"], maxTotal: 2000)
@egress_allow(["https://api.stripe.com"])
@rate_limit(max: 30, per: "1m")
endpoint POST resolveCase(actor: AuthUser, slug: String, amount: Int) -> Case
  effects { http.get, db.read(Case), db.write(Case) }
  requires { actor.isActive && amount > 0 }
{
  let res = http.get("https://api.stripe.com/v1/status")
  transaction {
    let found = db.Case.findFirst({ ownerId: actor.id, slug: slug })
    transition found.status -> Resolved
    return db.Case.update(found.id, { status: "Resolved", summary: res.body })
  }
}

@human_only
@rate_limit(max: 10, per: "1m")
endpoint DELETE purgeCase(actor: AuthUser, id: Id) -> Bool
  effects { db.read(Case), db.delete(Case) }
  requires { actor.isActive && actor.role == "admin" }
{
  transaction {
    let c = db.Case.get(id)
    guard actor.role == "admin" else deny(403)
    return db.Case.delete(c.id)
  }
}
`;

export const AGENT_BUDGET_CLEAN = `@unique(["tenantId", "slug"])
@index(["tenantId", "status"])
model Case {
  id: Id
  @index tenantId: Id
  ownerId: Id
  slug: String
  amount: Int invariant { amount >= 0 }
  summary: String
  status: State<Open | Resolved>
}

state Case.status {
  Open -> Resolved
}

policy Case.read(actor, c) {
  actor.isActive && (c.ownerId == actor.id || actor.role == "admin")
}

policy Case.write(actor, c) {
  actor.isActive && (c.ownerId == actor.id || actor.role == "admin")
}

policy Case.delete(actor, c) {
  actor.isActive && actor.role == "admin"
}

@rate_limit(max: 60, per: "1m")
endpoint GET listCases(actor: AuthUser, limit: Int, offset: Int) -> List<Case>
  effects { db.read(Case) }
  requires { actor.isActive }
{
  guard limit >= 1 && limit <= 100 && offset >= 0 else deny(400)
  return db.Case.list({ ownerId: actor.id }, { limit: limit, offset: offset, orderBy: { amount: "desc", id: "asc" } })
}

@agent_allowed(scopes: ["cases:resolve"], maxAmount: 500, maxTotal: 2000, per: "24h")
@idempotent
@egress_allow(["https://api.stripe.com"])
@rate_limit(max: 30, per: "1m")
endpoint POST resolveCase(actor: AuthUser, slug: String, amount: Int) -> Case
  effects { http.get, db.read(Case), db.write(Case) }
  requires { actor.isActive && amount > 0 }
{
  let res = http.get("https://api.stripe.com/v1/status")
  let cleanSummary = sanitize(res.body)
  transaction {
    let found = db.Case.findFirst({ ownerId: actor.id, slug: slug })
    guard found != null else deny(404)
    transition found.status -> Resolved
    return db.Case.update(found.id, { status: "Resolved", summary: cleanSummary })
  }
}

@human_only
@rate_limit(max: 10, per: "1m")
endpoint DELETE purgeCase(actor: AuthUser, id: Id) -> Bool
  effects { db.read(Case), db.delete(Case) }
  requires { actor.isActive && actor.role == "admin" }
{
  transaction {
    let c = db.Case.get(id)
    guard actor.role == "admin" else deny(403)
    return db.Case.delete(c.id)
  }
}
`;

export const PRESETS: readonly Preset[] = [
  {
    id: "agent-budget-saas",
    label: "Agent Budget SaaS (Rolling Budget + findFirst + MCP Tools)",
    summary:
      "Demonstrates @agent_allowed(maxTotal, per), @untrusted http.get responses, Option<T> narrowing on findFirst, orderBy, @unique/@index DDL, OpenAPI 3.1, and @human_only exclusion in mcp-tools.ts.",
    code: AGENT_BUDGET_VULNERABLE,
    fixedCode: AGENT_BUDGET_CLEAN,
  },
  {
    id: "org-projects-idor",
    label: "Org Projects (Multi-Tenant Relation + List IDOR)",
    summary:
      "Multi-tenant relation across Org, Membership, and Project. Missing org link fires VRD-E201 and unfiltered list() fires VRD-E202.",
    code: ORG_PROJECTS_IDOR,
    fixedCode: ORG_PROJECTS_CLEAN,
  },
  {
    id: "tasks-null-create",
    label: "Tasks API (Null Deref + Create Policy)",
    summary:
      "Nullable db.Task.find() fails without a null guard (VRD-E106). Load Fixed Version to see null narrowing plus Task.create policy and invariant proofs.",
    code: TASKS_NULL_CREATE_VULNERABLE,
    fixedCode: TASKS_NULL_CREATE_CLEAN,
  },
  {
    id: "saas-idor",
    label: "SaaS Invoices (IDOR Attack)",
    summary:
      "getInvoice omits the ownership guard, so Z3 finds a concrete cross-tenant read counterexample (VRD-E201).",
    code: SAAS_INVOICES_IDOR,
    fixedCode: SAAS_INVOICES_CLEAN,
  },
  {
    id: "ai-agent-ssrf",
    label: "AI Support Agent (Prompt Injection + SSRF)",
    summary:
      "Static taint and egress checks catch unsanitized @untrusted input, unredacted @pii logging, and an SSRF metadata URL.",
    code: AI_AGENT_VULNERABLE,
    fixedCode: AI_AGENT_CLEAN,
  },
  {
    id: "wallet-negative",
    label: "Wallet Transfer (Negative Balance)",
    summary:
      "transfer omits the balance check, so Z3 disproves the non-negative balance invariant and postcondition (VRD-E401, VRD-E402).",
    code: WALLET_NEGATIVE,
    fixedCode: WALLET_CLEAN,
  },
  {
    id: "saas-clean",
    label: "Verified SaaS Invoices (Clean)",
    summary:
      "All static checks and Z3 proofs succeed, producing typed Hono server code, client SDK, and verdict.json certificate.",
    code: SAAS_INVOICES_CLEAN,
  },
];
