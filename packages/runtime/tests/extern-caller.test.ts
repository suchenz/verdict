import { describe, expect, it, vi } from "vitest";
import {
  createExternCaller,
  noopLogger,
  VerdictHttpError,
  type ExternParseResult,
  type VerdictLogger,
} from "../src/index.js";

function createTestLogger(): {
  logger: VerdictLogger;
  errorCalls: Array<{ message: string; args: unknown[] }>;
} {
  const errorCalls: Array<{ message: string; args: unknown[] }> = [];
  return {
    logger: {
      info: () => {},
      warn: () => {},
      error: (message: string, ...args: unknown[]) => {
        errorCalls.push({ message, args });
      },
    },
    errorCalls,
  };
}

const passString = (raw: unknown): ExternParseResult<string> =>
  typeof raw === "string" ? { success: true, data: raw } : { success: false };

const passObj = (
  raw: unknown,
): ExternParseResult<{ amount: number; items: string[] }> => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { success: false };
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj["amount"] !== "number" || !Array.isArray(obj["items"])) {
    return { success: false };
  }
  return {
    success: true,
    data: {
      amount: obj["amount"],
      items: obj["items"] as string[],
    },
  };
};

describe("createExternCaller", () => {
  it("handles sync and async extern functions", async () => {
    const syncCall = createExternCaller({
      name: "syncFn",
      fn: (x: string) => x.toUpperCase(),
      parseArgs: passString,
      parseReturn: passString,
      logger: noopLogger,
    });
    const asyncCall = createExternCaller({
      name: "asyncFn",
      fn: async (x: string) => `${x}!`,
      parseArgs: passString,
      parseReturn: passString,
      logger: noopLogger,
    });

    await expect(syncCall("hello")).resolves.toBe("HELLO");
    await expect(asyncCall("world")).resolves.toBe("world!");
  });

  it("throws 500 when parseArgs fails without invoking fn", async () => {
    const fn = vi.fn(() => "ok");
    const call = createExternCaller({
      name: "charge",
      fn,
      parseArgs: passString,
      parseReturn: passString,
      logger: noopLogger,
    });

    await expect(call(123)).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 500,
      message: "Invalid arguments for extern function 'charge'",
    });
    expect(fn).not.toHaveBeenCalled();
  });

  it("throws 500 when checkRequires fails without invoking fn", async () => {
    const fn = vi.fn(() => "ok");
    const call = createExternCaller({
      name: "refund",
      fn,
      parseArgs: passObj,
      parseReturn: passString,
      checkRequires: (args) => args.amount > 0,
      logger: noopLogger,
    });

    await expect(call({ amount: 0, items: [] })).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 500,
      message: "Precondition failed for extern function 'refund'",
    });
    expect(fn).not.toHaveBeenCalled();
  });

  it("clones arguments when cloneArgs is true to prevent mutation leaks", async () => {
    const input = { amount: 42, items: ["a", "b"] };
    const call = createExternCaller({
      name: "mutatingSdk",
      fn: (args: { amount: number; items: string[] }) => {
        args.amount = 999;
        args.items.push("corrupted");
        return "done";
      },
      parseArgs: passObj,
      parseReturn: passString,
      cloneArgs: true,
      logger: noopLogger,
    });

    await expect(call(input)).resolves.toBe("done");
    expect(input).toEqual({ amount: 42, items: ["a", "b"] });
  });

  it("times out with 502, clears timer on success, and suppresses late rejections", async () => {
    const clearSpy = vi.spyOn(globalThis, "clearTimeout");
    const fastCall = createExternCaller({
      name: "fastOp",
      fn: async (x: string) => x,
      parseArgs: passString,
      parseReturn: passString,
      logger: noopLogger,
      timeoutMs: 5_000,
    });

    await expect(fastCall("ok")).resolves.toBe("ok");
    expect(clearSpy).toHaveBeenCalled();
    clearSpy.mockRestore();

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const slowCall = createExternCaller({
        name: "slowOp",
        fn: () =>
          new Promise<string>((_, reject) => {
            setTimeout(() => reject(new Error("late failure")), 60);
          }),
        parseArgs: passString,
        parseReturn: passString,
        logger: noopLogger,
        timeoutMs: 15,
      });

      await expect(slowCall("arg")).rejects.toMatchObject({
        name: "VerdictHttpError",
        status: 502,
        message: "External service call timed out",
      });
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("masks non-VerdictHttpError exceptions as 502 with PII-free logging", async () => {
    const { logger, errorCalls } = createTestLogger();
    const call = createExternCaller({
      name: "sendEmail",
      fn: async () => {
        throw new TypeError("secret=sk_live_123 email=alice@example.com");
      },
      parseArgs: passString,
      parseReturn: passString,
      logger,
    });

    await expect(call("alice@example.com")).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 502,
      message: "External service call failed",
    });
    expect(errorCalls).toEqual([
      {
        message: "Extern call failed",
        args: [{ extern: "sendEmail", errorType: "TypeError" }],
      },
    ]);
    const serialized = JSON.stringify(errorCalls);
    expect(serialized).not.toContain("sk_live_123");
    expect(serialized).not.toContain("alice@example.com");
    expect(serialized).not.toContain("stack");
  });

  it("logs typeof for non-Error thrown values", async () => {
    const { logger, errorCalls } = createTestLogger();
    const call = createExternCaller({
      name: "weirdThrow",
      fn: () => {
        throw "raw secret string";
      },
      parseArgs: passString,
      parseReturn: passString,
      logger,
    });

    await expect(call("x")).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 502,
      message: "External service call failed",
    });
    expect(errorCalls).toEqual([
      {
        message: "Extern call failed",
        args: [{ extern: "weirdThrow", errorType: "string" }],
      },
    ]);
  });

  it("passes through 4xx/5xx VerdictHttpError and masks out-of-range status to 502", async () => {
    const { logger, errorCalls } = createTestLogger();
    const passThroughCall = createExternCaller({
      name: "rateLimited",
      fn: async () => {
        throw new VerdictHttpError(429, "Too many requests");
      },
      parseArgs: passString,
      parseReturn: passString,
      logger,
    });

    await expect(passThroughCall("x")).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 429,
      message: "Too many requests",
    });
    expect(errorCalls).toHaveLength(0);

    const outOfRangeCall = createExternCaller({
      name: "badStatus",
      fn: async () => {
        throw new VerdictHttpError(200, "unexpected");
      },
      parseArgs: passString,
      parseReturn: passString,
      logger,
    });

    await expect(outOfRangeCall("x")).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 502,
      message: "External service call failed",
    });
    expect(errorCalls).toEqual([
      {
        message: "Extern call failed",
        args: [{ extern: "badStatus", errorType: "VerdictHttpError" }],
      },
    ]);
  });

  it("throws 502 when parseReturn fails", async () => {
    const call = createExternCaller({
      name: "badReturn",
      fn: async () => 999 as unknown as string,
      parseArgs: passString,
      parseReturn: passString,
      logger: noopLogger,
    });

    await expect(call("ok")).rejects.toMatchObject({
      name: "VerdictHttpError",
      status: 502,
      message: "Invalid return value from extern function 'badReturn'",
    });
  });
});
