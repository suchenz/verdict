import {
  compileAndCheck,
  configureZ3,
  createVerificationCache,
  extractSpecLock,
  generateArtifacts,
  parse,
  type Diagnostic,
  type GeneratedArtifacts,
  type ProvedClaim,
  type SolverEngine,
  type SolverMode,
  type SpecLockFile,
  type VerificationCache,
} from "@verdict-lang/compiler";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type KeyboardEvent,
} from "react";
import { PRESETS, type Preset } from "./presets";

type OutputTab =
  | "diagnostics"
  | "server.ts"
  | "client.ts"
  | "schema.sql"
  | "verdict.json"
  | "openapi.json"
  | "mcp-tools.ts";

const OUTPUT_TABS: readonly { id: OutputTab; label: string; mono: boolean }[] = [
  { id: "diagnostics", label: "Diagnostics", mono: false },
  { id: "server.ts", label: "server.ts", mono: true },
  { id: "client.ts", label: "client.ts", mono: true },
  { id: "schema.sql", label: "schema.sql", mono: true },
  { id: "verdict.json", label: "verdict.json", mono: true },
  { id: "openapi.json", label: "openapi.json", mono: true },
  { id: "mcp-tools.ts", label: "mcp-tools.ts", mono: true },
];

interface CheckState {
  diagnostics: Diagnostic[];
  provedClaims: ProvedClaim[];
  artifacts: GeneratedArtifacts | null;
  elapsedMs: number;
  errorCount: number;
  warningCount: number;
  fileName: string;
  solverUsed?: SolverEngine;
  cacheStats?: { hits: number; misses: number };
}

function formatSolverEngine(engine: SolverEngine): string {
  return engine === "builtin" ? "Builtin QF_LIA" : "Z3 WASM";
}

const Z3_ENABLED = import.meta.env.VITE_ENABLE_Z3 === "1";

let z3Configured = false;
let z3ScriptPromise: Promise<void> | undefined;

function loadZ3Script(): Promise<void> {
  if (typeof (globalThis as { initZ3?: unknown }).initZ3 === "function") {
    return Promise.resolve();
  }
  if (z3ScriptPromise !== undefined) {
    return z3ScriptPromise;
  }
  const promise = new Promise<void>((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "/z3/z3-built.js";
    script.async = true;
    script.onload = () => resolve();
    script.onerror = () => {
      script.remove();
      z3ScriptPromise = undefined;
      reject(new Error("Failed to load Z3 WASM runtime (/z3/z3-built.js)."));
    };
    document.head.appendChild(script);
  });
  z3ScriptPromise = promise;
  return promise;
}

function ensureZ3Configured(): void {
  if (z3Configured) {
    return;
  }
  configureZ3({
    locateFile: (file) => `/z3/${file}`,
    beforeInit: loadZ3Script,
  });
  z3Configured = true;
}

function getLineStartOffset(source: string, targetLine: number): number {
  if (targetLine <= 1) {
    return 0;
  }
  let line = 1;
  for (let i = 0; i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) {
      line += 1;
      if (line === targetLine) {
        return i + 1;
      }
    }
  }
  return source.length;
}

function formatCounterexampleValue(value: string | number | boolean): string {
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  return String(value);
}

const DEFAULT_PRESET: Preset = PRESETS[0] ?? {
  id: "app",
  label: "Empty",
  summary: "",
  code: "",
};

export function App() {
  const [presetId, setPresetId] = useState<string>(DEFAULT_PRESET.id);
  const [solver, setSolver] = useState<SolverMode>(Z3_ENABLED ? "auto" : "builtin");
  const [code, setCode] = useState<string>(DEFAULT_PRESET.code);
  const [activeTab, setActiveTab] = useState<OutputTab>("diagnostics");
  const [checking, setChecking] = useState<boolean>(true);
  const [runtimeError, setRuntimeError] = useState<string | null>(null);
  const [checkState, setCheckState] = useState<CheckState | null>(null);
  const [copiedTab, setCopiedTab] = useState<OutputTab | null>(null);
  const [lockedSpec, setLockedSpec] = useState<SpecLockFile | null>(null);

  const runIdRef = useRef<number>(0);
  const cacheRef = useRef<VerificationCache>(createVerificationCache());
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const tabRefs = useRef<Partial<Record<OutputTab, HTMLButtonElement | null>>>({});
  const copyTimerRef = useRef<number | null>(null);

  const activePreset = useMemo<Preset>(() => {
    return PRESETS.find((p) => p.id === presetId) ?? DEFAULT_PRESET;
  }, [presetId]);

  const canLoadFixed =
    activePreset.fixedCode !== undefined && code !== activePreset.fixedCode;
  const isLoadedFixed =
    activePreset.fixedCode !== undefined && code === activePreset.fixedCode;

  const lineCount = useMemo<number>(() => {
    let count = 1;
    for (let i = 0; i < code.length; i += 1) {
      if (code.charCodeAt(i) === 10) {
        count += 1;
      }
    }
    return count;
  }, [code]);

  const runVerification = useCallback(
    async (
      source: string,
      fileName: string,
      lockOverride: SpecLockFile | null,
      nextSolver: SolverMode,
    ) => {
      const effectiveSolver: SolverMode = Z3_ENABLED ? nextSolver : "builtin";
      if (Z3_ENABLED) {
        ensureZ3Configured();
      }
      const runId = runIdRef.current + 1;
      runIdRef.current = runId;
      setChecking(true);
      setRuntimeError(null);

      const startedAt = performance.now();
      try {
        const result = await compileAndCheck(source, fileName, {
          solver: effectiveSolver,
          cache: cacheRef.current,
          ...(lockOverride !== null ? { lock: lockOverride } : {}),
        });
      if (runId !== runIdRef.current) {
        return;
      }

      let errorCount = 0;
      let warningCount = 0;
      for (const diag of result.diagnostics) {
        if (diag.severity === "error") {
          errorCount += 1;
        } else {
          warningCount += 1;
        }
      }

      const artifacts =
        errorCount === 0
          ? generateArtifacts(result.program, result.checked, {
              diagnostics: result.diagnostics,
              provedClaims: result.provedClaims,
            })
          : null;

      setCheckState({
        diagnostics: result.diagnostics,
        provedClaims: result.provedClaims,
        artifacts,
        elapsedMs: Math.round(performance.now() - startedAt),
        errorCount,
        warningCount,
        fileName,
        ...(result.solverUsed !== undefined
          ? { solverUsed: result.solverUsed }
          : {}),
        ...(result.cacheStats !== undefined
          ? { cacheStats: result.cacheStats }
          : {}),
      });
    } catch (err) {
      if (runId !== runIdRef.current) {
        return;
      }
      const message =
        err instanceof Error ? err.message : "Unexpected verification error.";
      setRuntimeError(message);
      setCheckState(null);
    } finally {
      if (runId === runIdRef.current) {
        setChecking(false);
      }
    }
  }, []);

  useEffect(() => {
    ensureZ3Configured();
    void runVerification(
      DEFAULT_PRESET.code,
      `${DEFAULT_PRESET.id}.vrd`,
      null,
      "auto",
    );
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, [runVerification]);

  const handlePresetChange = (event: ChangeEvent<HTMLSelectElement>) => {
    const nextId = event.target.value;
    const nextPreset = PRESETS.find((p) => p.id === nextId);
    if (nextPreset === undefined) {
      return;
    }
    setPresetId(nextPreset.id);
    setCode(nextPreset.code);
    setActiveTab("diagnostics");
    setLockedSpec(null);
    void runVerification(nextPreset.code, `${nextPreset.id}.vrd`, null, solver);
  };

  const handleSolverChange = (event: ChangeEvent<HTMLSelectElement>) => {
    if (!Z3_ENABLED) {
      return;
    }
    const value = event.target.value;
    if (value !== "auto" && value !== "builtin" && value !== "z3") {
      return;
    }
    setSolver(value);
    void runVerification(code, `${activePreset.id}.vrd`, lockedSpec, value);
  };

  const handleVerifyClick = () => {
    void runVerification(code, `${activePreset.id}.vrd`, lockedSpec, solver);
  };

  const handleLockSpec = () => {
    const fileName = `${activePreset.id}.vrd`;
    try {
      const parsed = parse(code, fileName);
      if (parsed.diagnostics.some((d) => d.severity === "error")) {
        setRuntimeError("Fix syntax errors before locking the specification.");
        return;
      }
      const lock = extractSpecLock(parsed.program);
      setLockedSpec(lock);
      void runVerification(code, fileName, lock, solver);
    } catch (err) {
      setRuntimeError(
        err instanceof Error ? err.message : "Failed to lock specification.",
      );
    }
  };

  const handleUnlockSpec = () => {
    setLockedSpec(null);
    void runVerification(code, `${activePreset.id}.vrd`, null, solver);
  };

  const handleLoadFixed = () => {
    if (activePreset.fixedCode === undefined) {
      return;
    }
    const fixed = activePreset.fixedCode;
    setCode(fixed);
    setActiveTab("diagnostics");
    void runVerification(fixed, `${activePreset.id}.vrd`, lockedSpec, solver);
  };

  const handleResetVulnerable = () => {
    setCode(activePreset.code);
    setActiveTab("diagnostics");
    void runVerification(
      activePreset.code,
      `${activePreset.id}.vrd`,
      lockedSpec,
      solver,
    );
  };

  const handleEditorScroll = () => {
    if (textareaRef.current !== null && gutterRef.current !== null) {
      gutterRef.current.scrollTop = textareaRef.current.scrollTop;
    }
  };

  const handleEditorKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      if (!checking) {
        void runVerification(
          code,
          `${activePreset.id}.vrd`,
          lockedSpec,
          solver,
        );
      }
      return;
    }

    if (event.key === "Tab" && !event.shiftKey) {
      event.preventDefault();
      const target = event.currentTarget;
      const start = target.selectionStart;
      const end = target.selectionEnd;
      const nextValue = `${code.slice(0, start)}  ${code.slice(end)}`;
      setCode(nextValue);
      window.requestAnimationFrame(() => {
        target.selectionStart = start + 2;
        target.selectionEnd = start + 2;
      });
    }
  };

  const jumpToLine = (line: number, col: number) => {
    const target = textareaRef.current;
    if (target === null) {
      return;
    }
    const offset = getLineStartOffset(code, line) + Math.max(0, col - 1);
    target.focus();
    target.setSelectionRange(offset, offset);
  };

  const handleTabKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number,
  ) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % OUTPUT_TABS.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + OUTPUT_TABS.length) % OUTPUT_TABS.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = OUTPUT_TABS.length - 1;
    }
    if (nextIndex === null) {
      return;
    }
    const nextTab = OUTPUT_TABS[nextIndex];
    if (nextTab === undefined) {
      return;
    }
    event.preventDefault();
    setActiveTab(nextTab.id);
    tabRefs.current[nextTab.id]?.focus();
  };

  const getArtifactContent = (tab: OutputTab): string | null => {
    if (checkState?.artifacts === null || checkState === null) {
      return null;
    }
    switch (tab) {
      case "server.ts":
        return checkState.artifacts.serverTs;
      case "client.ts":
        return checkState.artifacts.clientTs;
      case "schema.sql":
        return checkState.artifacts.schemaSql;
      case "verdict.json":
        return checkState.artifacts.verdictJson;
      case "openapi.json":
        return checkState.artifacts.openapiJson;
      case "mcp-tools.ts":
        return checkState.artifacts.mcpToolsTs;
      case "diagnostics":
        return null;
    }
  };

  const handleCopyArtifact = async (tab: OutputTab, content: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedTab(tab);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedTab(null);
      }, 1800);
    } catch {
      setRuntimeError("Could not write to clipboard.");
    }
  };

  const renderStatusBadge = () => {
    if (checking) {
      return (
        <span className="status-badge status-badge-checking">Checking</span>
      );
    }
    if (runtimeError !== null) {
      return <span className="status-badge status-badge-error">Error</span>;
    }
    if (checkState === null) {
      return null;
    }
    if (checkState.errorCount === 0) {
      return <span className="status-badge status-badge-pass">Verified</span>;
    }
    return (
      <span className="status-badge status-badge-error">
        {checkState.errorCount} {checkState.errorCount === 1 ? "error" : "errors"}
      </span>
    );
  };

  const activeArtifact = getArtifactContent(activeTab);

  return (
    <div className="playground">
      <header className="header">
        <div className="brand">
          <span className="brand-mark">Verdict Playground</span>
          <span className="brand-sub">
            {Z3_ENABLED
              ? "Browser compiler, builtin QF_LIA, and Z3 WASM verifier"
              : "Browser compiler and builtin QF_LIA verifier"}
          </span>
        </div>

        <div className="header-controls">
          <div className="preset-group">
            <label htmlFor="preset-select" className="control-label">
              Preset
            </label>
            <select
              id="preset-select"
              className="preset-select"
              value={presetId}
              onChange={handlePresetChange}
            >
              {PRESETS.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  {preset.label}
                </option>
              ))}
            </select>
          </div>

          <div className="preset-group">
            {Z3_ENABLED ? (
              <>
                <label htmlFor="solver-select" className="control-label">
                  Solver
                </label>
                <select
                  id="solver-select"
                  className="preset-select solver-select"
                  value={solver}
                  onChange={handleSolverChange}
                >
                  <option value="auto">Auto</option>
                  <option value="builtin">Builtin QF_LIA</option>
                  <option value="z3">Z3 WASM</option>
                </select>
              </>
            ) : (
              <>
                <span className="control-label">Solver</span>
                <span
                  className="solver-badge"
                  title="Full Z3 WASM fallback is available in the local CLI (verdict check --solver z3)"
                >
                  Builtin QF_LIA
                </span>
              </>
            )}
          </div>

          {canLoadFixed && (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleLoadFixed}
              disabled={checking}
            >
              Load Fixed Version
            </button>
          )}
          {isLoadedFixed && (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleResetVulnerable}
              disabled={checking}
            >
              Reset to Vulnerable
            </button>
          )}

          {lockedSpec === null ? (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleLockSpec}
              disabled={checking}
            >
              Lock Spec
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleUnlockSpec}
              disabled={checking}
            >
              Unlock Spec
            </button>
          )}

          <button
            type="button"
            className="btn btn-primary"
            onClick={handleVerifyClick}
            disabled={checking}
          >
            {checking ? "Checking..." : "Verify"}
          </button>
        </div>
      </header>

      <div className="preset-bar">
        <p className="preset-summary">
          {isLoadedFixed
            ? Z3_ENABLED
              ? "Fixed version loaded. All static checks and Z3 SMT proofs pass."
              : "Fixed version loaded. All static checks and builtin QF_LIA proofs pass."
            : activePreset.summary}
        </p>
        <div className="runtime-meta">
          {lockedSpec !== null && (
            <span className="lock-badge">
              Spec Locked ({lockedSpec.hash.slice(0, 8)})
            </span>
          )}
          {checkState?.solverUsed !== undefined && (
            <span className="solver-badge">
              {formatSolverEngine(checkState.solverUsed)}
            </span>
          )}
          {checkState?.cacheStats !== undefined &&
            checkState.cacheStats.hits > 0 && (
              <span className="cache-badge">
                Cache {checkState.cacheStats.hits}/
                {checkState.cacheStats.hits + checkState.cacheStats.misses}
              </span>
            )}
          {renderStatusBadge()}
          {checkState !== null && !checking && (
            <span>{checkState.elapsedMs} ms</span>
          )}
        </div>
      </div>

      {runtimeError !== null && (
        <div className="runtime-error-banner" role="alert">
          <div className="runtime-error-title">Verification failed to run</div>
          <p className="runtime-error-message">{runtimeError}</p>
        </div>
      )}

      <main className="workspace">
        <section className="panel" aria-label="Source editor">
          <div className="panel-header">
            <div className="panel-title-group">
              <span className="file-name">{activePreset.id}.vrd</span>
            </div>
            <span className="editor-hint">Ctrl+Enter to verify</span>
          </div>

          <div className="editor-shell">
            <div
              ref={gutterRef}
              className="editor-gutter"
              aria-hidden="true"
            >
              {Array.from({ length: lineCount }, (_, idx) => (
                <div key={idx + 1} className="editor-gutter-line">
                  {idx + 1}
                </div>
              ))}
            </div>

            <label htmlFor="verdict-source" className="sr-only">
              Verdict source code
            </label>
            <textarea
              id="verdict-source"
              ref={textareaRef}
              className="editor-textarea"
              value={code}
              onChange={(event) => setCode(event.target.value)}
              onScroll={handleEditorScroll}
              onKeyDown={handleEditorKeyDown}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              wrap="off"
            />
          </div>
        </section>

        <section className="panel" aria-label="Verification output">
          <div className="panel-header">
            <div
              className="tablist"
              role="tablist"
              aria-label="Output views"
            >
              {OUTPUT_TABS.map((tab, index) => {
                const isSelected = activeTab === tab.id;
                const count =
                  tab.id === "diagnostics" && checkState !== null
                    ? checkState.errorCount
                    : null;
                const hasWarnings =
                  tab.id === "diagnostics" &&
                  checkState !== null &&
                  checkState.errorCount === 0 &&
                  checkState.warningCount > 0;
                return (
                  <button
                    key={tab.id}
                    ref={(el) => {
                      tabRefs.current[tab.id] = el;
                    }}
                    id={`tab-${tab.id}`}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    aria-controls={`panel-${tab.id}`}
                    tabIndex={isSelected ? 0 : -1}
                    className={tab.mono ? "tab tab-mono" : "tab"}
                    onClick={() => setActiveTab(tab.id)}
                    onKeyDown={(event) => handleTabKeyDown(event, index)}
                  >
                    <span>{tab.label}</span>
                    {count !== null && count > 0 && (
                      <span className="tab-count tab-count-error">{count}</span>
                    )}
                    {count === 0 && hasWarnings && (
                      <span className="tab-count tab-count-neutral">
                        {checkState?.warningCount}
                      </span>
                    )}
                    {count === 0 && !hasWarnings && (
                      <span className="tab-count tab-count-pass">0</span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          <div
            id={`panel-${activeTab}`}
            role="tabpanel"
            aria-labelledby={`tab-${activeTab}`}
            className="tabpanel"
          >
            {activeTab === "diagnostics" ? (
              <div className="results-scroll" aria-live="polite">
                {checking && (
                  <div className="status-banner status-banner-loading">
                    <div>
                      <div className="status-banner-heading">
                        Checking {activePreset.id}.vrd...
                      </div>
                      <div className="status-banner-detail">
                        {Z3_ENABLED
                          ? "Running parser, static taint/effect checks, and Z3 WASM verification locally in your browser."
                          : "Running parser, static taint/effect checks, and builtin QF_LIA verification locally in your browser."}
                      </div>
                    </div>
                  </div>
                )}

                {!checking && checkState !== null && checkState.errorCount === 0 && (
                  <>
                    <div className="status-banner status-banner-pass">
                      <div>
                        <div className="status-banner-heading">
                          Verified ({checkState.provedClaims.length}{" "}
                          {checkState.provedClaims.length === 1
                            ? "claim"
                            : "claims"}{" "}
                          proved)
                        </div>
                        <div className="status-banner-detail">
                          Zero static or formal verification errors. Generated
                          artifacts are available in server.ts, client.ts,
                          schema.sql, and verdict.json.
                        </div>
                      </div>
                    </div>

                    {checkState.provedClaims.length > 0 && (
                      <div className="claims-section">
                        <div className="claims-header">
                          <span>Proved Claims</span>
                          <span>{checkState.provedClaims.length}</span>
                        </div>
                        <table className="claims-table">
                          <thead>
                            <tr>
                              <th scope="col">Kind</th>
                              <th scope="col">Endpoint</th>
                              <th scope="col">Obligation</th>
                            </tr>
                          </thead>
                          <tbody>
                            {checkState.provedClaims.map((claim, idx) => (
                              <tr
                                key={`${claim.endpoint}-${claim.kind}-${idx}`}
                              >
                                <td>
                                  <span className="claim-kind">
                                    {claim.kind}
                                  </span>
                                </td>
                                <td className="claim-endpoint">
                                  {claim.endpoint}
                                </td>
                                <td className="claim-desc">
                                  {claim.description}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}

                {!checking && checkState !== null && checkState.errorCount > 0 && (
                  <div className="status-banner status-banner-error">
                    <div>
                      <div className="status-banner-heading">
                        {checkState.errorCount}{" "}
                        {checkState.errorCount === 1 ? "error" : "errors"} found
                        {checkState.warningCount > 0
                          ? `, ${checkState.warningCount} ${checkState.warningCount === 1 ? "warning" : "warnings"}`
                          : ""}
                      </div>
                      <div className="status-banner-detail">
                        Fix the diagnostics below and run Verify to generate
                        server.ts, client.ts, schema.sql, and verdict.json.
                      </div>
                    </div>
                    {canLoadFixed && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-small"
                        onClick={handleLoadFixed}
                      >
                        Load Fixed Version
                      </button>
                    )}
                  </div>
                )}

                {!checking &&
                  checkState !== null &&
                  checkState.diagnostics.length > 0 && (
                    <div className="diagnostic-list">
                      {checkState.diagnostics.map((diag, idx) => {
                        const counterexampleEntries =
                          diag.counterexample !== undefined
                            ? Object.entries(diag.counterexample)
                            : [];
                        const isError = diag.severity === "error";
                        return (
                          <article
                            key={`${diag.code}-${diag.span.startLine}-${diag.span.startCol}-${idx}`}
                            className={`diagnostic-card ${isError ? "diagnostic-card-error" : "diagnostic-card-warning"}`}
                          >
                            <div className="diagnostic-top">
                              <div className="diagnostic-badges">
                                <span
                                  className={`code-badge ${isError ? "code-badge-error" : "code-badge-warning"}`}
                                >
                                  {diag.severity}[{diag.code}]
                                </span>
                                <span className="category-pill">
                                  {diag.category}
                                </span>
                              </div>
                              <button
                                type="button"
                                className="location-link"
                                onClick={() =>
                                  jumpToLine(
                                    diag.span.startLine,
                                    diag.span.startCol,
                                  )
                                }
                              >
                                {diag.span.file}:{diag.span.startLine}:
                                {diag.span.startCol}
                              </button>
                            </div>

                            <p className="diagnostic-message">{diag.message}</p>

                            {counterexampleEntries.length > 0 && (
                              <div className="counterexample-section">
                                <div className="counterexample-label">
                                  {checkState?.solverUsed === "z3"
                                    ? "Z3 Counterexample"
                                    : "Counterexample"}
                                </div>
                                <table className="counterexample-table">
                                  <thead>
                                    <tr>
                                      <th scope="col">Variable</th>
                                      <th scope="col">Value</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {counterexampleEntries.map(
                                      ([name, value]) => (
                                        <tr key={name}>
                                          <td className="counterexample-var">
                                            {name}
                                          </td>
                                          <td className="counterexample-val">
                                            {formatCounterexampleValue(value)}
                                          </td>
                                        </tr>
                                      ),
                                    )}
                                  </tbody>
                                </table>
                              </div>
                            )}

                            <p className="fix-hint">
                              <span className="fix-hint-label">Fix: </span>
                              {diag.fixHint}
                            </p>
                          </article>
                        );
                      })}
                    </div>
                  )}

                {!checking && checkState === null && runtimeError === null && (
                  <div className="empty-state">
                    <p className="empty-state-title">No results yet</p>
                    <p className="empty-state-body">
                      Click Verify to parse, statically check, and formally
                      verify the current specification.
                    </p>
                  </div>
                )}
              </div>
            ) : activeArtifact !== null ? (
              <>
                <div className="artifact-toolbar">
                  <span className="artifact-label">{activeTab}</span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-small"
                    onClick={() =>
                      void handleCopyArtifact(activeTab, activeArtifact)
                    }
                  >
                    {copiedTab === activeTab ? "Copied" : "Copy"}
                  </button>
                </div>
                <pre className="artifact-code">
                  <code>{activeArtifact}</code>
                </pre>
              </>
            ) : (
              <div className="empty-state">
                <p className="empty-state-title">
                  {checking
                    ? "Generating artifacts..."
                    : `${activeTab} unavailable`}
                </p>
                <p className="empty-state-body">
                  {checking
                    ? "Artifacts are generated once verification completes with zero errors."
                    : "Resolve the diagnostics on the Diagnostics tab before generating server.ts, client.ts, schema.sql, and verdict.json."}
                </p>
                {!checking && canLoadFixed && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-small"
                    onClick={handleLoadFixed}
                  >
                    Load Fixed Version
                  </button>
                )}
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
