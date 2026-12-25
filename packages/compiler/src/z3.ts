export type Z3Api = Awaited<ReturnType<typeof import("z3-solver").init>>;

export interface Z3InitOptions {
  locateFile?: (file: string, prefix: string) => string;
  beforeInit?: () => Promise<void>;
}

let configuredOptions: Z3InitOptions | undefined;
let z3Promise: Promise<Z3Api> | undefined;
let pendingShutdowns = 0;

export function configureZ3(options: Z3InitOptions): void {
  if (z3Promise !== undefined) {
    return;
  }
  configuredOptions = options;
}

export async function getZ3(): Promise<Z3Api> {
  if (z3Promise === undefined) {
    const options = configuredOptions;
    const printErr = (text: string): void => {
      if (
        pendingShutdowns > 0 &&
        text.includes('received "cleanupThread" command from terminated worker')
      ) {
        return;
      }
      console.error(text);
    };
    const { beforeInit, ...moduleOverrides } = options ?? {};
    const promise = (async (): Promise<Z3Api> => {
      if (beforeInit !== undefined) {
        await beforeInit();
      }
      const mod = await import("z3-solver");
      return mod.init({ ...moduleOverrides, printErr });
    })();
    z3Promise = promise;
    promise.catch(() => {
      if (z3Promise === promise) {
        z3Promise = undefined;
      }
    });
  }
  return z3Promise;
}

export async function shutdownZ3(): Promise<void> {
  const pending = z3Promise;
  if (pending === undefined) {
    return;
  }
  z3Promise = undefined;
  pendingShutdowns += 1;
  let trackedByKillThreads = false;
  try {
    const api = await pending;
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 25);
    });
    const mod = await import("z3-solver");
    if (typeof mod.killThreads === "function") {
      trackedByKillThreads = true;
      const killPromise = Promise.resolve()
        .then(() => mod.killThreads(api.em))
        .catch(() => undefined)
        .finally(() => {
          pendingShutdowns -= 1;
        });
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          killPromise,
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, 1500);
          }),
        ]);
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
      }
    }
  } finally {
    if (!trackedByKillThreads) {
      pendingShutdowns -= 1;
    }
  }
}
