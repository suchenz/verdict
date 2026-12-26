import { scanCode } from "../code-scan.js";
import {
  normalizeEndpointName,
  toCamelIdentifier,
  toPascalIdentifier,
  type ImportedEndpoint,
  type ImportedExternHint,
  type ImportedHttpMethod,
} from "../ir.js";

const VALID_METHODS = new Set<string>(["GET", "POST", "PUT", "PATCH", "DELETE"]);

function lineNumberAt(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function normalizePosix(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "");
}

function nextRoutePath(relativePath: string): string | undefined {
  const posix = normalizePosix(relativePath);
  const match = /(?:^|\/)app\/(.+)\/route\.(?:[cm]?[jt]sx?)$/.exec(posix);
  if (match === null) {
    if (/(?:^|\/)app\/route\.(?:[cm]?[jt]sx?)$/.test(posix)) {
      return "/";
    }
    return undefined;
  }
  const rawSegments = match[1]!.split("/");
  const cleanSegments = rawSegments.filter((seg) => !(seg.startsWith("(") && seg.endsWith(")")));
  return `/${cleanSegments.join("/")}`;
}

function svelteKitRoutePath(relativePath: string): string | undefined {
  const posix = normalizePosix(relativePath);
  const match = /(?:^|\/)routes\/(.+)\/\+server\.(?:[cm]?[jt]s)$/.exec(posix);
  if (match === null) {
    if (/(?:^|\/)routes\/\+server\.(?:[cm]?[jt]s)$/.test(posix)) {
      return "/";
    }
    return undefined;
  }
  const cleanSegments = match[1]!
    .split("/")
    .filter((seg) => !(seg.startsWith("(") && seg.endsWith(")")));
  return `/${cleanSegments.join("/")}`;
}

function hasTopLevelUseServerDirective(source: string): boolean {
  let i = 0;
  if (source.charCodeAt(0) === 0xfeff) i = 1;
  while (i < source.length) {
    while (i < source.length && /\s/.test(source[i]!)) i += 1;
    if (source[i] === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") i += 1;
      continue;
    }
    if (source[i] === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    break;
  }
  return /^(?:"use server"|'use server')(?:\s*;|\s*$|\r|\n)/.test(source.slice(i));
}

function serverActionModuleSlug(normPath: string): string {
  let slug = normPath
    .replace(/\.[cm]?[jt]sx?$/i, "")
    .replace(/\.(?:actions|action|server)$/i, "")
    .replace(/^src\//i, "")
    .replace(/^app\//i, "")
    .replace(/^actions\//i, "")
    .replace(/\/actions$/i, "")
    .replace(/\/index$/i, "")
    .replace(/^\/+|\/+$/g, "");
  if (slug.length === 0 || slug.toLowerCase() === "actions") {
    slug = "root";
  }
  return slug;
}

interface SdkExternRule {
  pattern: RegExp;
  hint: ImportedExternHint;
}

// Receiver-root anchoring (?<![.\w$]) is used intentionally instead of requiring raw package imports
// so shared local SDK wrappers (e.g. @/lib/stripe, ../lib/s3) still match while nested property accesses
// (obj.model.generateContent, mock.s3.putObject) are ignored. All emitted stubs are commented-out heuristics.
const SDK_EXTERN_RULES: readonly SdkExternRule[] = [
  {
    pattern: /(?<![.\w$])stripe\.(?:paymentIntents|PaymentIntent)\.create\s*\(/,
    hint: {
      name: "stripeCreatePaymentIntent",
      sdk: "stripe",
      operation: "paymentIntents.create",
      params: [
        { name: "amountCents", type: "Int" },
        { name: "currency", type: "String" },
      ],
      returnType: "{ id: String }",
      requires: "amountCents > 0",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:refunds|Refund)\.create\s*\(/,
    hint: {
      name: "stripeCreateRefund",
      sdk: "stripe",
      operation: "refunds.create",
      params: [
        { name: "chargeId", type: "String" },
        { name: "amountCents", type: "Int" },
      ],
      returnType: "{ id: String }",
      requires: "amountCents > 0",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:charges|Charge)\.create\s*\(/,
    hint: {
      name: "stripeCreateCharge",
      sdk: "stripe",
      operation: "charges.create",
      params: [
        { name: "amountCents", type: "Int" },
        { name: "currency", type: "String" },
      ],
      returnType: "{ id: String }",
      requires: "amountCents > 0",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.checkout\.(?:sessions|Session)\.create\s*\(/,
    hint: {
      name: "stripeCreateCheckoutSession",
      sdk: "stripe",
      operation: "checkout.sessions.create",
      params: [
        { name: "customerId", type: "String" },
        { name: "priceId", type: "String" },
      ],
      returnType: "{ id: String, url: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:subscriptions|Subscription)\.create\s*\(/,
    hint: {
      name: "stripeCreateSubscription",
      sdk: "stripe",
      operation: "subscriptions.create",
      params: [
        { name: "customerId", type: "String" },
        { name: "priceId", type: "String" },
      ],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:subscriptions\.update|Subscription\.modify)\s*\(/,
    hint: {
      name: "stripeUpdateSubscription",
      sdk: "stripe",
      operation: "subscriptions.update",
      params: [{ name: "subscriptionId", type: "String" }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:subscriptions\.(?:cancel|del)|Subscription\.delete)\s*\(/,
    hint: {
      name: "stripeCancelSubscription",
      sdk: "stripe",
      operation: "subscriptions.cancel",
      params: [{ name: "subscriptionId", type: "String" }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.billingPortal\.sessions\.create\s*\(/,
    hint: {
      name: "stripeCreateBillingPortal",
      sdk: "stripe",
      operation: "billingPortal.sessions.create",
      params: [{ name: "customerId", type: "String" }],
      returnType: "{ url: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:customers|Customer)\.create\s*\(/,
    hint: {
      name: "stripeCreateCustomer",
      sdk: "stripe",
      operation: "customers.create",
      piiSink: true,
      params: [{ name: "email", type: "String", allowPii: true }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:customers|Customer)\.(?:retrieve|list)\s*\(/,
    hint: {
      name: "stripeGetCustomer",
      sdk: "stripe",
      operation: "customers.retrieve",
      readonly: true,
      params: [{ name: "customerId", type: "String" }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:subscriptions|Subscription)\.(?:retrieve|list)\s*\(/,
    hint: {
      name: "stripeGetSubscription",
      sdk: "stripe",
      operation: "subscriptions.retrieve",
      readonly: true,
      params: [{ name: "subscriptionId", type: "String" }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:invoices|Invoice)\.(?:retrieve|list)\s*\(/,
    hint: {
      name: "stripeGetInvoice",
      sdk: "stripe",
      operation: "invoices.retrieve",
      readonly: true,
      params: [{ name: "invoiceId", type: "String" }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])stripe\.(?:paymentIntents|PaymentIntent)\.retrieve\s*\(/,
    hint: {
      name: "stripeGetPaymentIntent",
      sdk: "stripe",
      operation: "paymentIntents.retrieve",
      readonly: true,
      params: [{ name: "paymentIntentId", type: "String" }],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])resend\.(?:emails|Emails)\.send\s*\(/,
    hint: {
      name: "resendSendEmail",
      sdk: "resend",
      operation: "emails.send",
      piiSink: true,
      params: [
        { name: "to", type: "String", allowPii: true },
        { name: "subject", type: "String" },
      ],
      returnType: "{ id: String }",
    },
  },
  {
    pattern: /(?<![.\w$])(?:sgMail|sendgrid)\.send\s*\(/,
    hint: {
      name: "sendgridSendEmail",
      sdk: "sendgrid",
      operation: "send",
      piiSink: true,
      params: [
        { name: "to", type: "String", allowPii: true },
        { name: "subject", type: "String" },
      ],
      returnType: "{ ok: Bool }",
    },
  },
  {
    pattern: /(?<![.\w$])(?:transporter|mailer)\.sendMail\s*\(/,
    hint: {
      name: "smtpSendMail",
      sdk: "smtp",
      operation: "sendMail",
      piiSink: true,
      params: [
        { name: "to", type: "String", allowPii: true },
        { name: "subject", type: "String" },
      ],
      returnType: "{ messageId: String }",
    },
  },
  {
    pattern: /(?<![.\w$])twilio\w*\.messages\.create\s*\(/,
    hint: {
      name: "twilioSendSms",
      sdk: "twilio",
      operation: "messages.create",
      piiSink: true,
      params: [
        { name: "to", type: "String", allowPii: true },
        { name: "body", type: "String" },
      ],
      returnType: "{ sid: String }",
    },
  },
  {
    pattern: /(?<![.\w$])openai\.(?:chat\.completions|responses)\.create\s*\(/,
    hint: {
      name: "openaiGenerate",
      sdk: "openai",
      operation: "responses.create",
      readonly: true,
      params: [{ name: "prompt", type: "String", allowUntrusted: true }],
      returnType: "{ text: String }",
    },
  },
  {
    pattern: /(?<![.\w$])anthropic\.messages\.create\s*\(/,
    hint: {
      name: "anthropicGenerate",
      sdk: "anthropic",
      operation: "messages.create",
      readonly: true,
      params: [{ name: "prompt", type: "String", allowUntrusted: true }],
      returnType: "{ text: String }",
    },
  },
  {
    pattern: /(?<![.\w$])(?:(?:ai|genAI|gemini|vertex)\.models|genAI|gemini|vertex|models|model)\.generateContent\s*\(/,
    hint: {
      name: "aiGenerateContent",
      sdk: "ai",
      operation: "generateContent",
      readonly: true,
      params: [{ name: "prompt", type: "String", allowUntrusted: true }],
      returnType: "{ text: String }",
    },
  },
  {
    pattern: /\bnew\s+PutObjectCommand\s*\(|(?<![.\w$])s3\.(?:putObject|upload)\s*\(/,
    hint: {
      name: "s3PutObject",
      sdk: "s3",
      operation: "putObject",
      params: [{ name: "key", type: "String" }],
      returnType: "{ ok: Bool }",
    },
  },
  {
    pattern: /\bnew\s+DeleteObjectCommand\s*\(|(?<![.\w$])s3\.deleteObject\s*\(/,
    hint: {
      name: "s3DeleteObject",
      sdk: "s3",
      operation: "deleteObject",
      params: [{ name: "key", type: "String" }],
      returnType: "{ ok: Bool }",
    },
  },
  {
    pattern: /\bnew\s+GetObjectCommand\s*\(|(?<![.\w$])s3\.getObject\s*\(/,
    hint: {
      name: "s3GetObject",
      sdk: "s3",
      operation: "getObject",
      readonly: true,
      params: [{ name: "key", type: "String" }],
      returnType: "{ url: String }",
    },
  },
];

const SWITCH_ACTION_RE = /\bswitch\s*\([^)]*\baction\b[^)]*\)\s*\{/g;
const CASE_ACTION_LIT_RE = /\bcase\s+["'`]([A-Za-z0-9_.:/-]+)["'`]\s*:/g;
const IF_ACTION_EQ_RE =
  /\b(?:(?:body|payload|data|input|params|req\.body|request\.body)\.)?action\s*===?\s*["'`]([A-Za-z0-9_.:/-]+)["'`]/g;

function inferMultiplexedActions(codeOnly: string): string[] {
  const actions = new Set<string>();
  const maxActions = 16;

  SWITCH_ACTION_RE.lastIndex = 0;
  let sm: RegExpExecArray | null;
  while ((sm = SWITCH_ACTION_RE.exec(codeOnly)) !== null && actions.size < maxActions) {
    const openIdx = sm.index + sm[0].length - 1;
    let depth = 0;
    let closeIdx = -1;
    for (let i = openIdx; i < codeOnly.length; i += 1) {
      const ch = codeOnly[i]!;
      if (ch === "{") depth += 1;
      else if (ch === "}") {
        depth -= 1;
        if (depth === 0) {
          closeIdx = i;
          break;
        }
      }
    }
    if (closeIdx === -1) continue;
    const body = codeOnly.slice(openIdx + 1, closeIdx);
    CASE_ACTION_LIT_RE.lastIndex = 0;
    let cm: RegExpExecArray | null;
    while ((cm = CASE_ACTION_LIT_RE.exec(body)) !== null && actions.size < maxActions) {
      actions.add(cm[1]!);
    }
  }

  IF_ACTION_EQ_RE.lastIndex = 0;
  let im: RegExpExecArray | null;
  while ((im = IF_ACTION_EQ_RE.exec(codeOnly)) !== null && actions.size < maxActions) {
    actions.add(im[1]!);
  }

  return actions.size >= 2 ? [...actions] : [];
}

function inferEndpointHints(
  source: string,
  allowHash: boolean,
  allowTripleQuotes: boolean,
): { effects: string[]; tables: string[]; externs: ImportedExternHint[]; actions: string[] } {
  const tables = new Set<string>();
  const dbEffects = new Set<string>();
  const externEffects = new Set<string>();
  const externMap = new Map<string, ImportedExternHint>();
  const maxItems = 16;

  const supabaseFromRe = /\.from\s*\(\s*["'`]([a-zA-Z_][a-zA-Z0-9_]*)["'`]\s*\)/g;
  let m: RegExpExecArray | null;
  while ((m = supabaseFromRe.exec(source)) !== null && tables.size < maxItems) {
    const modelName = toPascalIdentifier(m[1]!, { singularize: true });
    tables.add(modelName);
    const tail = source.slice(m.index + m[0].length, m.index + m[0].length + 240);
    if (/\.delete\s*\(/.test(tail)) dbEffects.add(`db.delete(${modelName})`);
    if (/\.(?:insert|update|upsert)\s*\(/.test(tail)) dbEffects.add(`db.write(${modelName})`);
    if (/\.select\s*\(/.test(tail)) dbEffects.add(`db.read(${modelName})`);
  }

  const prismaRe =
    /\bprisma\.([a-zA-Z_][a-zA-Z0-9_]*)\.(find\w*|get\w*|count|aggregate|create\w*|update\w*|upsert|delete\w*)\s*\(/gi;
  while ((m = prismaRe.exec(source)) !== null && tables.size < maxItems) {
    const modelName = toPascalIdentifier(m[1]!, { singularize: true });
    const op = m[2]!.toLowerCase();
    tables.add(modelName);
    if (op.startsWith("delete")) dbEffects.add(`db.delete(${modelName})`);
    else if (op.startsWith("create") || op.startsWith("update") || op === "upsert") {
      dbEffects.add(`db.write(${modelName})`);
    } else {
      dbEffects.add(`db.read(${modelName})`);
    }
  }

  if (/\bfetch\s*\(/.test(source) && dbEffects.size < maxItems) {
    if (/method\s*:\s*["'`](?:POST|PUT|PATCH)["'`]/i.test(source)) {
      dbEffects.add("http.post");
    } else {
      dbEffects.add("http.get");
    }
  }

  const codeOnly = scanCode(source, {
    allowHash,
    allowTripleQuotes,
    allowRegex: !allowHash,
    blankStrings: true,
  });
  for (const rule of SDK_EXTERN_RULES) {
    if (!rule.pattern.test(codeOnly)) continue;
    if (!externMap.has(rule.hint.name) && externMap.size < maxItems) {
      externMap.set(rule.hint.name, {
        ...rule.hint,
        params: rule.hint.params.map((p) => ({ ...p })),
      });
      externEffects.add(`extern.${rule.hint.name}`);
    }
  }

  const codeOnlyWithStrings = allowHash
    ? codeOnly
    : scanCode(source, {
        allowHash,
        allowTripleQuotes,
        allowRegex: true,
        blankStrings: false,
      });
  const actions = allowHash ? [] : inferMultiplexedActions(codeOnlyWithStrings);

  return {
    effects: [...[...dbEffects].slice(0, maxItems), ...externEffects],
    tables: [...tables].slice(0, maxItems),
    externs: [...externMap.values()],
    actions,
  };
}

function extractHandlerScope(
  source: string,
  startIndex: number,
  maxEndIndex: number,
): string {
  let i = startIndex;
  const limit = Math.min(maxEndIndex, source.length);
  let parenDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;
  let braceDepth = 0;
  let openBrace = -1;

  while (i < limit) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      i += 1;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }
    if (inSingle) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (inTemplate) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "`") inTemplate = false;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 2;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      i += 1;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      i += 1;
      continue;
    }

    if (openBrace === -1) {
      if (ch === "(") parenDepth += 1;
      else if (ch === ")" && parenDepth > 0) parenDepth -= 1;
      else if (ch === "{" && parenDepth === 0) {
        // Check if this looks like a destructured return type annotation?
        // In JS/TS handlers (`function GET(...) {` or `=> {`), skip `: { ... }` before `=>`.
        const before = source.slice(Math.max(startIndex, i - 16), i).trimEnd();
        const isArrowOrFn = before.endsWith(")") || before.endsWith("=>") || before.endsWith("async");
        const afterColonType =
          !isArrowOrFn &&
          /(?::\s*Promise\s*<[^>{]*$|:\s*$)/.test(source.slice(Math.max(startIndex, i - 40), i));
        if (!afterColonType) {
          openBrace = i;
          braceDepth = 1;
        }
      }
      i += 1;
      continue;
    }

    if (ch === "{") braceDepth += 1;
    else if (ch === "}") {
      braceDepth -= 1;
      if (braceDepth === 0) {
        return source.slice(startIndex, i + 1);
      }
    }
    i += 1;
  }

  return source.slice(startIndex, limit);
}

interface RawRouteEntry {
  method: ImportedHttpMethod;
  route: string;
  index: number;
  explicitName?: string;
  symbol?: string;
  methodAgnostic?: boolean;
}

export function discoverRoutesInSource(
  source: string,
  relativePath: string,
): ImportedEndpoint[] {
  const normPath = normalizePosix(relativePath);
  const rawEntries: RawRouteEntry[] = [];
  const seen = new Set<string>();

  const push = (
    methodRaw: string,
    routeRaw: string,
    index: number,
    explicitName?: string,
    symbol?: string,
    methodAgnostic?: boolean,
  ): void => {
    const methodUpper = methodRaw.toUpperCase();
    if (!VALID_METHODS.has(methodUpper)) return;
    const method = methodUpper as ImportedHttpMethod;
    const route = routeRaw.trim().startsWith("/") ? routeRaw.trim() : `/${routeRaw.trim()}`;
    const key = `${method}|${route}|${normPath}`;
    if (seen.has(key)) return;
    seen.add(key);

    rawEntries.push({
      method,
      route,
      index,
      ...(explicitName !== undefined ? { explicitName } : {}),
      ...(symbol !== undefined ? { symbol } : {}),
      ...(methodAgnostic === true ? { methodAgnostic: true } : {}),
    });
  };

  const directiveRe =
    /(?:\/\/|#|\/\*|--)\s*@verdict-endpoint\s+(GET|POST|PUT|PATCH|DELETE)\s+(\S+)(?:\s+([A-Za-z_][A-Za-z0-9_]*))?/gi;
  let m: RegExpExecArray | null;
  while ((m = directiveRe.exec(source)) !== null) {
    push(m[1]!, m[2]!, m.index, m[3]);
  }

  const nextPath = nextRoutePath(normPath);
  if (nextPath !== undefined) {
    const nextExportRe =
      /\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b/g;
    while ((m = nextExportRe.exec(source)) !== null) {
      push(m[1]!, nextPath, m.index, undefined, m[1]!);
    }
  }

  const sveltePath = svelteKitRoutePath(normPath);
  if (sveltePath !== undefined) {
    const svelteExportRe =
      /\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b/g;
    while ((m = svelteExportRe.exec(source)) !== null) {
      push(m[1]!, sveltePath, m.index, undefined, m[1]!);
    }
  }

  if (
    nextPath === undefined &&
    sveltePath === undefined &&
    /\.[cm]?[jt]sx?$/i.test(normPath) &&
    hasTopLevelUseServerDirective(source)
  ) {
    const slug = serverActionModuleSlug(normPath);
    const serverActionRe =
      /\bexport\s+(?:async\s+function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*async\b)/g;
    while ((m = serverActionRe.exec(source)) !== null) {
      const fnName = m[1] ?? m[2]!;
      push("POST", `/_actions/${slug}/${fnName}`, m.index, fnName, fnName);
    }
  }

  const jsRouterRe =
    /\b(?:app|router|server|api|v\d+)\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]/gi;
  while ((m = jsRouterRe.exec(source)) !== null) {
    push(m[1]!, m[2]!, m.index);
  }

  const pyFastApiRe =
    /@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']/gi;
  while ((m = pyFastApiRe.exec(source)) !== null) {
    push(m[1]!, m[2]!, m.index);
  }

  const pyFlaskRe =
    /@(?:app|router|bp|blueprint)\.route\s*\(\s*["']([^"']+)["'][^)@\r\n]{0,256}methods\s*=\s*\[([^\]]+)\]/gi;
  while ((m = pyFlaskRe.exec(source)) !== null) {
    const route = m[1]!;
    const methodList = m[2]!.match(/["'](GET|POST|PUT|PATCH|DELETE)["']/gi) ?? [];
    for (const rawM of methodList) {
      push(rawM.replaceAll('"', "").replaceAll("'", ""), route, m.index);
    }
  }

  const goRouterRe =
    /\.(Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\s*\(\s*"([^"]+)"/g;
  while ((m = goRouterRe.exec(source)) !== null) {
    push(m[1]!, m[2]!, m.index);
  }

  const goHandleFuncRe =
    /\bHandleFunc\s*\(\s*"(?:(GET|POST|PUT|PATCH|DELETE)\s+)?([^"]+)"/g;
  while ((m = goHandleFuncRe.exec(source)) !== null) {
    const method = m[1] ?? "GET";
    push(method, m[2]!, m.index);
  }

  const edgeFnMatch =
    /(?:^|\/)supabase\/functions\/([^/]+)\/index\.(?:[cm]?[jt]sx?)$/i.exec(normPath);
  if (edgeFnMatch !== null) {
    const fnName = edgeFnMatch[1]!;
    if (fnName.toLowerCase() !== "_shared") {
      const serveMatch = /\b(?:Deno\.serve|serve)\s*\(/.exec(source);
      if (serveMatch !== null) {
        const isCallback = /(?:^|[-_])callback$/i.test(fnName);
        const hasExplicitMethodCheck =
          /\bmethod\s*(?:===?|!==?)\s*["'](?:GET|POST|PUT|PATCH|DELETE)["']/i.test(source);
        const onlyGet =
          /\bmethod\s*===?\s*["']GET["']/i.test(source) &&
          !/\bmethod\s*===?\s*["']POST["']/i.test(source);
        const isBrowserGetName =
          /^(?:serve)[-_]|(?:^|[-_])(?:sitemap|rss|feed|robots|health|ping|well-known|jwks|metadata)$/i.test(
            fnName,
          );
        const readsRequestBody =
          /\b(?:req|request)\.(?:json|text|formData|arrayBuffer|blob)\s*\(/i.test(source) ||
          /\bmethod\s*===?\s*["'](?:POST|PUT|PATCH|DELETE)["']/i.test(source);
        const method =
          isCallback || onlyGet || (isBrowserGetName && !readsRequestBody) ? "GET" : "POST";
        const methodAgnostic = !hasExplicitMethodCheck && !isCallback;
        push(
          method,
          `/functions/v1/${fnName}`,
          serveMatch.index,
          undefined,
          "handler",
          methodAgnostic,
        );
      }
    }
  }

  rawEntries.sort((a, b) => a.index - b.index);
  const lowerPath = normPath.toLowerCase();
  const allowHash = lowerPath.endsWith(".py") || lowerPath.endsWith(".rb");
  const allowTripleQuotes = lowerPath.endsWith(".py");
  const endpoints: ImportedEndpoint[] = [];
  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i]!;
    const hints =
      rawEntries.length === 1
        ? inferEndpointHints(source, allowHash, allowTripleQuotes)
        : inferEndpointHints(
            extractHandlerScope(
              source,
              entry.index,
              i + 1 < rawEntries.length ? rawEntries[i + 1]!.index : source.length,
            ),
            allowHash,
            allowTripleQuotes,
          );
    endpoints.push({
      name:
        entry.explicitName !== undefined && entry.explicitName.trim().length > 0
          ? toCamelIdentifier(entry.explicitName, "Endpoint")
          : normalizeEndpointName(entry.method, entry.route),
      method: entry.method,
      route: entry.route,
      sourceFile: normPath,
      sourceLine: lineNumberAt(source, entry.index),
      ...(entry.symbol !== undefined ? { sourceSymbol: entry.symbol } : {}),
      ...(entry.methodAgnostic === true ? { methodAgnostic: true } : {}),
      ...(hints.effects.length > 0 ? { inferredEffects: hints.effects } : {}),
      ...(hints.tables.length > 0 ? { inferredTables: hints.tables } : {}),
      ...(hints.externs.length > 0 ? { inferredExterns: hints.externs } : {}),
      ...(hints.actions.length >= 2 && (entry.method === "POST" || normPath.includes("supabase/functions/"))
        ? { inferredActions: hints.actions }
        : {}),
    });
  }

  return endpoints;
}
