import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  compileAndCheck,
  extractSpecLock,
  parse,
  parseSpecLock,
  sha256Hex,
  verifySpecLock,
  type SpecLockFile,
} from "../src/index.js";

const BASE_SPEC = `model Account {
  id: Id
  ownerId: Id
  @pii email: String
  @untrusted bio: String
  balance: Int invariant { balance >= 0 }
  status: State<Active | Frozen | Closed>
}

state Account.status {
  Active -> Frozen | Closed
  Frozen -> Active | Closed
}

policy Account.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

@agent_allowed(scopes: ["accounts:read"], maxAmount: 500)
endpoint GET getAccount(actor: AuthUser, id: Id) -> { id: Id, balance: Int }
  effects { db.read(Account) }
  requires { actor.isActive }
{
  let acc = db.Account.get(id)
  guard actor.id == acc.ownerId || actor.role == "admin" else deny(403)
  return { id: acc.id, balance: acc.balance }
}

@human_only
endpoint POST closeAccount(actor: AuthUser, id: Id) -> { status: Account.status }
  effects { db.read(Account), db.write(Account) }
  requires { actor.isActive }
{
  let acc = db.Account.get(id)
  guard actor.role == "admin" else deny(403)
  transition acc.status -> Closed
  db.Account.update(id, { status: "Closed" })
  return { status: acc.status }
}
`;

function lockFromSource(source: string, file = "app.vrd"): SpecLockFile {
  const { program, diagnostics } = parse(source, file);
  expect(diagnostics).toEqual([]);
  return extractSpecLock(program);
}

describe("spec-lock", () => {
  it("matches standard SHA-256 vectors and node:crypto", () => {
    expect(sha256Hex("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(sha256Hex("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    const unicode = "verdict lock 🔒 zażółć gęślą jaźń";
    expect(sha256Hex(unicode)).toBe(
      createHash("sha256").update(unicode, "utf8").digest("hex"),
    );
  });

  it("produces deterministic lock hashes across declaration reordering", () => {
    const reordered = `@human_only
endpoint POST closeAccount(actor: AuthUser, id: Id) -> { status: Account.status }
  effects { db.write(Account), db.read(Account) }
  requires { actor.isActive }
{
  let acc = db.Account.get(id)
  return { status: acc.status }
}

policy Account.read(actor, row) {
  actor.isActive && (actor.id == row.ownerId || actor.role == "admin")
}

@agent_allowed(maxAmount: 500, scopes: ["accounts:read"])
endpoint GET getAccount(actor: AuthUser, id: Id) -> { balance: Int, id: Id }
  effects { db.read(Account) }
  requires { actor.isActive }
{
  let record = db.Account.get(id)
  return { id: record.id, balance: record.balance }
}

state Account.status {
  Frozen -> Closed | Active
  Active -> Closed | Frozen
}

model Account {
  status: State<Active | Frozen | Closed>
  balance: Int invariant { balance >= 0 }
  @untrusted bio: String
  @pii email: String
  ownerId: Id
  id: Id
}
`;
    const baseLock = lockFromSource(BASE_SPEC);
    const reorderedLock = lockFromSource(reordered);
    expect(reorderedLock.hash).toBe(baseLock.hash);
    expect(reorderedLock.spec).toEqual(baseLock.spec);
  });

  it("allows endpoint body edits without changing hash or triggering VRD-E701", () => {
    const lock = lockFromSource(BASE_SPEC);
    const editedBody = BASE_SPEC.replace(
      `  let acc = db.Account.get(id)
  guard actor.id == acc.ownerId || actor.role == "admin" else deny(403)
  return { id: acc.id, balance: acc.balance }`,
      `  let account = db.Account.get(id)
  let cleanBio = sanitize(account.bio)
  guard account.balance >= 0 else deny(400)
  guard actor.id == account.ownerId || actor.role == "admin" else deny(403)
  let unused = cleanBio
  return { id: account.id, balance: account.balance }`,
    );
    expect(editedBody).not.toBe(BASE_SPEC);

    const parsed = parse(editedBody, "app.vrd");
    expect(parsed.diagnostics).toEqual([]);

    const editedLock = extractSpecLock(parsed.program);
    expect(editedLock.hash).toBe(lock.hash);
    expect(verifySpecLock(parsed.program, lock)).toEqual([]);
  });

  it("detects weakening a policy predicate", () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace(
      `actor.isActive && (actor.id == row.ownerId || actor.role == "admin")`,
      `actor.isActive`,
    );
    const parsed = parse(tampered, "app.vrd");
    const diags = verifySpecLock(parsed.program, lock);
    expect(diags.length).toBeGreaterThan(0);
    expect(diags.every((d) => d.code === "VRD-E701")).toBe(true);
    expect(diags.every((d) => d.category === "spec_tamper")).toBe(true);
  });

  it("detects removing @pii annotation from a field", () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace("@pii email: String", "email: String");
    const parsed = parse(tampered, "app.vrd");
    const diags = verifySpecLock(parsed.program, lock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.category).toBe("spec_tamper");
    expect(diags[0]?.message).toContain("Account.email");
  });

  it("detects removing @human_only from an endpoint", () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace("@human_only\n", "");
    const parsed = parse(tampered, "app.vrd");
    const diags = verifySpecLock(parsed.program, lock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.category).toBe("spec_tamper");
    expect(diags[0]?.message).toContain("closeAccount");
  });

  it("detects raising @agent_allowed maxAmount", () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace("maxAmount: 500", "maxAmount: 50000");
    const parsed = parse(tampered, "app.vrd");
    const diags = verifySpecLock(parsed.program, lock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.category).toBe("spec_tamper");
    expect(diags[0]?.message).toContain("500");
    expect(diags[0]?.message).toContain("50000");
  });

  it("detects removing a field invariant", () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace(
      "balance: Int invariant { balance >= 0 }",
      "balance: Int",
    );
    const parsed = parse(tampered, "app.vrd");
    const diags = verifySpecLock(parsed.program, lock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.category).toBe("spec_tamper");
    expect(diags[0]?.message).toContain("invariant");
  });

  it("detects removing a state transition", () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace(
      "  Frozen -> Active | Closed\n",
      "",
    );
    const parsed = parse(tampered, "app.vrd");
    const diags = verifySpecLock(parsed.program, lock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.category).toBe("spec_tamper");
    expect(diags[0]?.message).toContain("Account.status");
  });

  it("detects manually corrupted lock.hash", () => {
    const lock = lockFromSource(BASE_SPEC);
    const corruptedJson = JSON.stringify({
      ...lock,
      hash: "0".repeat(64),
    });
    const parsedLock = parseSpecLock(corruptedJson);
    const parsed = parse(BASE_SPEC, "app.vrd");
    const diags = verifySpecLock(parsed.program, parsedLock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.category).toBe("spec_tamper");
    expect(diags[0]?.message).toBe(
      "Spec lock hash mismatch: lock file was modified manually.",
    );
  });

  it("surfaces VRD-E701 via compileAndCheck when lock mismatches", async () => {
    const lock = lockFromSource(BASE_SPEC);
    const tampered = BASE_SPEC.replace("@human_only\n", "");
    const res = await compileAndCheck(tampered, "app.vrd", { lock });
    const tamperDiags = res.diagnostics.filter(
      (d) => d.code === "VRD-E701" && d.category === "spec_tamper",
    );
    expect(tamperDiags.length).toBeGreaterThan(0);
    expect(res.provedClaims).toEqual([]);
  });

  it("rejects malformed JSON and missing fields in parseSpecLock", () => {
    expect(() => parseSpecLock("{not json")).toThrow(/Invalid spec lock JSON/);
    expect(() => parseSpecLock("[]")).toThrow(/must be an object/);
    expect(() =>
      parseSpecLock(JSON.stringify({ version: "0.1.0", file: "a", hash: "x", spec: {} })),
    ).toThrow(/unsupported version/);
    expect(() =>
      parseSpecLock(JSON.stringify({ version: "0.2.0", file: "a", hash: "", spec: {} })),
    ).toThrow(/non-empty string/);
    expect(() =>
      parseSpecLock(
        JSON.stringify({
          version: "0.2.0",
          file: "a.vrd",
          hash: "abc",
          spec: { models: [], states: [], policies: [] },
        }),
      ),
    ).toThrow(/spec\.endpoints/);
    expect(() =>
      parseSpecLock(
        JSON.stringify({
          version: "0.2.0",
          file: "a.vrd",
          hash: "abc",
          spec: {
            models: [{ name: "M", annotations: [], fields: [{ name: "f" }] }],
            states: [],
            policies: [],
            endpoints: [],
          },
        }),
      ),
    ).toThrow(/spec\.models\[0\]\.fields\[0\]\.type/);
  });

  it("locks reusable pred declarations and detects edits with VRD-E701", () => {
    const withPred = `${BASE_SPEC}
pred isActiveOwner(actor, row) {
  actor.isActive && actor.id == row.ownerId
}
`;
    const baseLock = lockFromSource(BASE_SPEC);
    expect(baseLock.spec.preds).toBeUndefined();

    const predLock = lockFromSource(withPred);
    expect(predLock.spec.preds).toHaveLength(1);
    expect(predLock.spec.preds?.[0]?.name).toBe("isActiveOwner");

    const parsedBase = parse(BASE_SPEC, "app.vrd");
    expect(verifySpecLock(parsedBase.program, baseLock)).toEqual([]);

    const tamperedBody = withPred.replace(
      "actor.isActive && actor.id == row.ownerId",
      "actor.isActive",
    );
    const bodyDiags = verifySpecLock(
      parse(tamperedBody, "app.vrd").program,
      predLock,
    );
    expect(bodyDiags).toHaveLength(1);
    expect(bodyDiags[0]?.code).toBe("VRD-E701");
    expect(bodyDiags[0]?.message).toContain("isActiveOwner");

    const removedDiags = verifySpecLock(parsedBase.program, predLock);
    expect(removedDiags).toHaveLength(1);
    expect(removedDiags[0]?.code).toBe("VRD-E701");
    expect(removedDiags[0]?.message).toContain("removed");

    const addedDiags = verifySpecLock(
      parse(withPred, "app.vrd").program,
      baseLock,
    );
    expect(addedDiags).toHaveLength(1);
    expect(addedDiags[0]?.code).toBe("VRD-E701");
    expect(addedDiags[0]?.message).toContain("added");
  });

  it("emits version 0.8.0 and stays backwards-compatible with 0.7.0, 0.6.0, 0.5.0, and 0.4.0 lockfiles", () => {
    const parsed = parse(BASE_SPEC, "app.vrd");
    const v8Lock = extractSpecLock(parsed.program);
    expect(v8Lock.version).toBe("0.8.0");

    const v7LockJson = JSON.stringify({ ...v8Lock, version: "0.7.0" });
    const parsedV7 = parseSpecLock(v7LockJson);
    expect(parsedV7.version).toBe("0.7.0");
    expect(verifySpecLock(parsed.program, parsedV7)).toEqual([]);

    const v6LockJson = JSON.stringify({ ...v8Lock, version: "0.6.0" });
    const parsedV6 = parseSpecLock(v6LockJson);
    expect(parsedV6.version).toBe("0.6.0");
    expect(verifySpecLock(parsed.program, parsedV6)).toEqual([]);

    const v5LockJson = JSON.stringify({ ...v8Lock, version: "0.5.0" });
    const parsedV5 = parseSpecLock(v5LockJson);
    expect(parsedV5.version).toBe("0.5.0");
    expect(verifySpecLock(parsed.program, parsedV5)).toEqual([]);

    const v4LockJson = JSON.stringify({ ...v8Lock, version: "0.4.0" });
    const parsedV4 = parseSpecLock(v4LockJson);
    expect(parsedV4.version).toBe("0.4.0");
    expect(verifySpecLock(parsed.program, parsedV4)).toEqual([]);
  });

  it("locks field-level and composite model-level @unique and @index annotations", () => {
    const schemaSpec = `@unique(["orgId", "slug"])
@index(["orgId", "status"])
model Ticket {
  id: Id
  @index orgId: Id
  @unique code: String
  slug: String
  status: State<Open | Closed>
}
`;
    const baseLock = lockFromSource(schemaSpec);
    expect(verifySpecLock(parse(schemaSpec, "app.vrd").program, baseLock)).toEqual(
      [],
    );

    const removedFieldUnique = schemaSpec.replace("@unique code: String", "code: String");
    expect(
      verifySpecLock(parse(removedFieldUnique, "app.vrd").program, baseLock).map(
        (d) => d.code,
      ),
    ).toEqual(["VRD-E701"]);

    const removedFieldIndex = schemaSpec.replace("@index orgId: Id", "orgId: Id");
    expect(
      verifySpecLock(parse(removedFieldIndex, "app.vrd").program, baseLock).map(
        (d) => d.code,
      ),
    ).toEqual(["VRD-E701"]);

    const alteredModelUnique = schemaSpec.replace(
      '@unique(["orgId", "slug"])',
      '@unique(["slug"])',
    );
    expect(
      verifySpecLock(parse(alteredModelUnique, "app.vrd").program, baseLock).map(
        (d) => d.code,
      ),
    ).toEqual(["VRD-E701"]);

    const removedModelIndex = schemaSpec.replace('@index(["orgId", "status"])\n', "");
    expect(
      verifySpecLock(parse(removedModelIndex, "app.vrd").program, baseLock).map(
        (d) => d.code,
      ),
    ).toEqual(["VRD-E701"]);
  });

  it("detects tampering with maxTotal or per in @agent_allowed", () => {
    const budgetSpec = `model Wallet {
  id: Id
  balance: Int invariant { balance >= 0 }
}

@agent_allowed(maxAmount: 500, maxTotal: 1000, per: "1h")
@rate_limit(max: 20, per: "1m")
endpoint POST spend(actor: AuthUser, walletId: Id, amount: Int) -> { ok: Bool }
  effects { db.write(Wallet) }
  requires { actor.isActive && amount > 0 }
{
  return { ok: true }
}
`;
    const lock = lockFromSource(budgetSpec);

    const raisedTotal = budgetSpec.replace("maxTotal: 1000", "maxTotal: 5000");
    expect(
      verifySpecLock(parse(raisedTotal, "app.vrd").program, lock).map(
        (d) => d.code,
      ),
    ).toEqual(["VRD-E701"]);

    const changedPer = budgetSpec.replace('per: "1h"', 'per: "1m"');
    expect(
      verifySpecLock(parse(changedPer, "app.vrd").program, lock).map(
        (d) => d.code,
      ),
    ).toEqual(["VRD-E701"]);
  });

  it("explains policyLockFile wiring when a policies-only lockfile is checked against endpoints", () => {
    const policiesOnly = `
      model Booking {
        id: Id
        tenantId: Id
      }
      policy Booking.read(actor, row) {
        actor.isActive && row.tenantId == actor.tenantId
      }
    `;
    const policyLock = lockFromSource(policiesOnly);
    const appSpec = `
      model Booking {
        id: Id
        tenantId: Id
      }
      policy Booking.read(actor, row) {
        actor.isActive && row.tenantId == actor.tenantId
      }
      @rate_limit(max: 20, per: "1m")
      endpoint GET getBooking(actor: AuthUser, id: Id) -> Booking
        effects { db.read(Booking) }
      {
        let b = db.Booking.get(id)
        guard b.tenantId == actor.tenantId else deny(403)
        return b
      }
    `;
    const diags = verifySpecLock(parse(appSpec, "app.vrd").program, policyLock);
    expect(diags.map((d) => d.code)).toEqual(["VRD-E701"]);
    expect(diags[0]?.fixHint).toContain("policyLockFile");
    expect(diags[0]?.fixHint).toContain("verdict audit lock");
  });

  it("round-trips scope: policy and emits a single VRD-E701 against specs with endpoints and extern fns", () => {
    const policiesOnly = `
      model Booking {
        id: Id
        tenantId: Id
      }
      policy Booking.read(actor, row) {
        actor.isActive && row.tenantId == actor.tenantId
      }
    `;
    const parsedPolicies = parse(policiesOnly, "policies.vrd");
    expect(parsedPolicies.diagnostics).toEqual([]);
    const policyLock = extractSpecLock(parsedPolicies.program, { scope: "policy" });
    expect(policyLock.scope).toBe("policy");

    const reparsed = parseSpecLock(JSON.stringify(policyLock));
    expect(reparsed.scope).toBe("policy");
    expect(verifySpecLock(parsedPolicies.program, reparsed)).toEqual([]);

    const appWithMultiple = `
      model Booking {
        id: Id
        tenantId: Id
      }
      policy Booking.read(actor, row) {
        actor.isActive && row.tenantId == actor.tenantId
      }
      extern fn sendNotice(msg: String) -> { ok: Bool }
      extern fn chargeCard(amount: Int) -> { ok: Bool }
      @rate_limit(max: 20, per: "1m")
      endpoint GET getBooking(actor: AuthUser, id: Id) -> Booking
        effects { db.read(Booking) }
      {
        let b = db.Booking.get(id)
        guard b.tenantId == actor.tenantId else deny(403)
        return b
      }
      @rate_limit(max: 20, per: "1m")
      endpoint POST pingBooking(actor: AuthUser) -> { ok: Bool }
        effects { extern.sendNotice }
      {
        let r = sendNotice("hi")
        return r
      }
    `;
    const appDiags = verifySpecLock(parse(appWithMultiple, "app.vrd").program, reparsed);
    expect(appDiags).toHaveLength(1);
    expect(appDiags[0]?.code).toBe("VRD-E701");
    expect(appDiags[0]?.message).toContain("2 endpoint(s)");
    expect(appDiags[0]?.message).toContain("2 extern function(s)");
    expect(appDiags[0]?.fixHint).toContain("policyLockFile");
    expect(appDiags[0]?.fixHint).toContain("verdict audit check");

    const tamperedPolicyApp = appWithMultiple.replace(
      "actor.isActive && row.tenantId == actor.tenantId",
      "actor.isActive",
    );
    const tamperedDiags = verifySpecLock(parse(tamperedPolicyApp, "app.vrd").program, reparsed);
    expect(tamperedDiags).toHaveLength(2);
    expect(tamperedDiags.some((d) => d.message.includes("Booking.read"))).toBe(true);
    expect(tamperedDiags.some((d) => d.message.includes("Policy-only lockfile"))).toBe(true);

    expect(() =>
      parseSpecLock(JSON.stringify({ ...policyLock, scope: "partial" })),
    ).toThrow(/'scope' must be 'full' or 'policy'/);
  });

  it("includes policyLockFile hint on legacy policy-only lockfiles for unlocked extern fns", () => {
    const policiesOnly = `
      model Booking {
        id: Id
        tenantId: Id
      }
      policy Booking.read(actor, row) {
        actor.isActive && row.tenantId == actor.tenantId
      }
    `;
    const legacyLock = lockFromSource(policiesOnly);
    expect(legacyLock.scope).toBeUndefined();
    const withExtern = `${policiesOnly}
      extern fn sendNotice(msg: String) -> { ok: Bool }
    `;
    const diags = verifySpecLock(parse(withExtern, "app.vrd").program, legacyLock);
    expect(diags).toHaveLength(1);
    expect(diags[0]?.code).toBe("VRD-E701");
    expect(diags[0]?.fixHint).toContain("policyLockFile");
  });
});
