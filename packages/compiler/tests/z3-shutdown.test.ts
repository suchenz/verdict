import { afterEach, describe, expect, it, vi } from "vitest";

const state: {
  capturedPrintErr: ((text: string) => void) | undefined;
  killThreadsImpl: (em: unknown) => Promise<void> | void;
} = {
  capturedPrintErr: undefined,
  killThreadsImpl: () => undefined,
};

vi.mock("z3-solver", () => ({
  init: async (opts?: { printErr?: (text: string) => void }) => {
    state.capturedPrintErr = opts?.printErr;
    return { em: { mocked: true } };
  },
  killThreads: (em: unknown) => state.killThreadsImpl(em),
}));

afterEach(() => {
  state.capturedPrintErr = undefined;
  state.killThreadsImpl = () => undefined;
  vi.restoreAllMocks();
});

describe("shutdownZ3", () => {
  it("resolves within the bounded timeout using a ref'd timer when killThreads never settles and keeps cleanupThread suppressed", async () => {
    vi.resetModules();
    const { getZ3, shutdownZ3 } = await import("../src/z3.js");

    let rejectKill!: (err: unknown) => void;
    state.killThreadsImpl = () =>
      new Promise<void>((_resolve, reject) => {
        rejectKill = reject;
      });

    const realSetTimeout = globalThis.setTimeout;
    const unrefCallsOnTimeout: number[] = [];
    vi.spyOn(globalThis, "setTimeout").mockImplementation(((
      fn: (...args: unknown[]) => void,
      delay?: number,
      ...args: unknown[]
    ) => {
      const handle = realSetTimeout(fn, delay, ...args);
      if (
        delay === 1500 &&
        handle !== null &&
        typeof handle === "object" &&
        "unref" in handle
      ) {
        const origUnref = (handle as NodeJS.Timeout).unref.bind(handle);
        vi.spyOn(handle as NodeJS.Timeout, "unref").mockImplementation(() => {
          unrefCallsOnTimeout.push(delay);
          return origUnref();
        });
      }
      return handle;
    }) as typeof setTimeout);

    const consoleErrorSpy = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);

    try {
      await getZ3();
      expect(state.capturedPrintErr).toBeDefined();

      const startedAt = Date.now();
      await shutdownZ3();
      const elapsed = Date.now() - startedAt;

      expect(elapsed).toBeGreaterThanOrEqual(1450);
      expect(elapsed).toBeLessThan(2500);
      expect(unrefCallsOnTimeout).toEqual([]);

      const noise = 'received "cleanupThread" command from terminated worker';
      state.capturedPrintErr!(noise);
      expect(consoleErrorSpy).not.toHaveBeenCalled();

      // Late rejection must be swallowed cleanly and decrement pendingShutdowns.
      rejectKill(new Error("worker terminated late"));
      await new Promise<void>((resolve) => {
        realSetTimeout(resolve, 25);
      });
      expect(unhandled).toEqual([]);

      state.capturedPrintErr!(noise);
      expect(consoleErrorSpy).toHaveBeenCalledWith(noise);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});
