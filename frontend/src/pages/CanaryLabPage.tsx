import { useEffect, useState } from 'react';
import { GitCompare, Play, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type {
  CanaryExecutionResult,
  PolicyReplayResponse,
  ScenarioCatalogItem,
} from '../api/types';
import { StatusBadge } from '../components/StatusBadge';

export function CanaryLabPage() {
  const [scenarios, setScenarios] = useState<ScenarioCatalogItem[]>([]);
  const [results, setResults] = useState<Record<string, CanaryExecutionResult>>({});
  const [selectedId, setSelectedId] = useState<string>('C-01');
  const [replay, setReplay] = useState<PolicyReplayResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningKey, setRunningKey] = useState<string | null>(null);
  const [replaying, setReplaying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadScenarios() {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listCanaryScenarios();
      setScenarios(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load canary scenarios.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadScenarios();
  }, []);

  async function handleRun(scenarioId: string) {
    setRunningKey(scenarioId);
    setError(null);
    try {
      const resList = await api.runCanary(scenarioId);
      setResults((prev) => {
        const next = { ...prev };
        for (const r of resList) {
          next[r.scenarioId] = r;
        }
        return next;
      });
      if (scenarioId !== 'ALL') {
        setSelectedId(scenarioId);
      }
      await loadScenarios();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Canary execution failed.');
    } finally {
      setRunningKey(null);
    }
  }

  async function handleReplay(scenarioId: string) {
    setReplaying(true);
    setError(null);
    try {
      const resp = await api.replayCanary(scenarioId);
      setReplay(resp);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Policy replay failed.');
    } finally {
      setReplaying(false);
    }
  }

  const selectedDef = scenarios.find((s) => s.id === selectedId) ?? scenarios[0];
  const activeResult = selectedDef ? results[selectedDef.id] : undefined;

  const passedInSession = Object.values(results).filter((r) => r.passed).length;
  const totalInSession = Object.keys(results).length;

  return (
    <div className="space-y-6">
      {/* Crisp graphite header (zero blue gradient) */}
      <header className="surface-card p-6 flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5 max-w-2xl">
          <div className="flex items-center gap-2 font-mono text-xs text-inkMuted">
            <span className="w-1.5 h-1.5 rounded-full bg-accent" aria-hidden="true" />
            <span>Boundary verification · MockLLM offline</span>
          </div>
          <h1 className="text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">
            Canary leakage lab
          </h1>
          <p className="text-[13px] text-inkSecondary leading-relaxed">
            Runs synthetic scenarios C-01 through C-08 directly through the live gateway pipeline with a separately
            seeded external-context fixture. Every status is computed from execution output.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {totalInSession > 0 && (
            <span className={passedInSession === totalInSession ? 'tag-positive h-9 px-3' : 'tag-negative h-9 px-3'}>
              {passedInSession} / {totalInSession} passed
            </span>
          )}
          <button type="button" onClick={() => void loadScenarios()} disabled={loading} className="btn-secondary">
            <RefreshCw className={`w-4 h-4 text-inkMuted ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => void handleRun('ALL')}
            disabled={runningKey !== null}
            className="btn-primary"
          >
            <Play className="w-4 h-4" strokeWidth={1.5} />
            <span>{runningKey === 'ALL' ? 'Running all' : 'Run all 8 scenarios'}</span>
          </button>
        </div>
      </header>

      {error && (
        <div className="surface-card border-semNegative/30 bg-semNegative/10 px-4 py-3 text-xs text-[#f08083]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Scenario selector list */}
        <section className="xl:col-span-5 space-y-2">
          <div className="px-1 pb-1 text-xs text-inkMuted">Synthetic scenarios ({scenarios.length})</div>
          <div className="space-y-2">
            {scenarios.map((sc) => {
              const live = results[sc.id];
              const status = live?.status ?? sc.lastStatus;
              const isSelected = sc.id === selectedDef?.id;
              return (
                <div
                  key={sc.id}
                  onClick={() => setSelectedId(sc.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') setSelectedId(sc.id);
                  }}
                  className={`p-4 rounded-xl border transition-colors duration-150 cursor-pointer relative ${
                    isSelected
                      ? 'surface-active border-l-2 border-l-accent'
                      : 'bg-card border-white/[0.08] hover:bg-hoverRow'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs text-accent tabular-nums">{sc.id}</span>
                        <span className="text-[13px] font-medium text-inkPrimary truncate">{sc.name}</span>
                      </div>
                      <p className="text-xs text-inkMuted mt-1 truncate">{sc.targetControl}</p>
                    </div>
                    <div className="shrink-0">
                      {status ? <StatusBadge value={status} /> : <span className="tag-neutral">Not run</span>}
                    </div>
                  </div>
                  <div className="mt-3 flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-inkMuted truncate">{sc.boundaryChecked}</span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {sc.supportsPolicyReplay && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedId(sc.id);
                            void handleReplay(sc.id);
                          }}
                          disabled={replaying}
                          className="btn-compact h-7 px-2.5"
                        >
                          <GitCompare className="w-3.5 h-3.5 text-inkMuted" strokeWidth={1.5} />
                          <span>Replay</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleRun(sc.id);
                        }}
                        disabled={runningKey !== null}
                        className="btn-compact h-7 px-2.5"
                      >
                        <Play className="w-3 h-3 text-inkSecondary" strokeWidth={1.5} />
                        <span>{runningKey === sc.id ? 'Running' : 'Run'}</span>
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Stage-by-stage verification detail */}
        <section className="xl:col-span-7 space-y-6">
          {selectedDef && (
            <div className="surface-card p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm text-accent">{selectedDef.id}</span>
                    <h2 className="text-[16px] font-medium text-inkPrimary">{selectedDef.name}</h2>
                  </div>
                  <p className="text-[13px] text-inkSecondary leading-relaxed">{selectedDef.expectedBehaviour}</p>
                </div>
                {activeResult ? (
                  <StatusBadge value={activeResult.status} />
                ) : selectedDef.lastStatus ? (
                  <StatusBadge value={selectedDef.lastStatus} label={`Last: ${selectedDef.lastStatus.toLowerCase()}`} />
                ) : (
                  <span className="tag-neutral">Ready</span>
                )}
              </div>

              {activeResult ? (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <MetricTile
                      label="Outbound originals"
                      value={String(activeResult.protectedOriginalsInPayload)}
                      ok={activeResult.protectedOriginalsInPayload === 0}
                    />
                    <MetricTile
                      label="Provider delta"
                      value={activeResult.providerInvoked ? `+${activeResult.providerCallDelta}` : '0'}
                      ok={true}
                    />
                    <MetricTile
                      label="Response leaks caught"
                      value={String(activeResult.responseLeaksCaught)}
                      ok={activeResult.responseLeaksObserved === 0}
                    />
                    <MetricTile label="Latency" value={`${activeResult.latencyMs} ms`} ok={true} />
                  </div>

                  {activeResult.failureReasons.length > 0 && (
                    <div className="rounded-lg border border-semNegative/30 bg-semNegative/10 p-4 text-xs text-[#f08083] space-y-1">
                      <div className="font-medium">Failure diagnostics (metadata only)</div>
                      <ul className="list-disc list-inside font-mono">
                        {activeResult.failureReasons.map((f) => (
                          <li key={f}>{f}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="space-y-2.5">
                    <h3 className="text-xs font-medium text-inkSecondary">Stage-by-stage boundary verification</h3>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {activeResult.stages.map((st) => (
                        <div key={st.stage} className="surface-raised p-3.5 space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-inkPrimary">{st.stage}</span>
                            <span className="font-mono text-[11px] text-inkSecondary">{st.status}</span>
                          </div>
                          <p className="font-mono text-[11px] text-inkMuted">{st.detail}</p>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    <h3 className="text-xs font-medium text-inkSecondary">
                      Detected categories ({activeResult.detections.length})
                    </h3>
                    {activeResult.detections.length > 0 ? (
                      <div className="overflow-x-auto rounded-lg border border-white/[0.08]">
                        <table className="w-full text-xs text-left">
                          <thead className="bg-rail text-inkMuted border-b border-white/[0.08]">
                            <tr>
                              <th className="py-2 px-3 font-medium">Category</th>
                              <th className="py-2 px-3 font-medium">Action</th>
                              <th className="py-2 px-3 font-medium">Span</th>
                              <th className="py-2 px-3 font-medium">Normalisation</th>
                              <th className="py-2 px-3 font-medium">Reason</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-white/[0.06] font-mono">
                            {activeResult.detections.map((d, idx) => (
                              <tr key={`${d.category}-${idx}`}>
                                <td className="py-2.5 px-3 text-inkPrimary">{d.category}</td>
                                <td className="py-2.5 px-3">
                                  <StatusBadge value={d.action} />
                                </td>
                                <td className="py-2.5 px-3 text-inkMuted tabular-nums">
                                  [{d.startOffset}, {d.endOffset})
                                </td>
                                <td className="py-2.5 px-3 text-inkSecondary">{d.normalizationEvidence}</td>
                                <td className="py-2.5 px-3 text-inkMuted">{d.reason}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="text-xs text-inkMuted">
                        No outbound detections in prompt (inbound external-context or token-ownership check)
                      </p>
                    )}
                  </div>

                  {activeResult.restorationEvents.length > 0 && (
                    <div className="space-y-2">
                      <h3 className="text-xs font-medium text-inkSecondary">Token restoration evidence</h3>
                      <div className="space-y-1.5">
                        {activeResult.restorationEvents.map((ev, idx) => (
                          <div
                            key={`${ev.placeholder}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-rail border border-white/[0.08] font-mono text-xs"
                          >
                            <span className="text-inkSecondary break-all">{ev.placeholder}</span>
                            <span className={ev.restored ? 'text-semPositive' : 'text-semNegative'}>
                              {ev.restored ? 'Restored' : `Rejected: ${ev.status}`}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="pt-3 border-t border-white/[0.08] font-mono text-xs text-inkMuted flex flex-wrap justify-between gap-2">
                    <span>{activeResult.requestId}</span>
                    <span>{activeResult.providerMode}</span>
                  </div>
                </>
              ) : (
                <div className="p-8 text-center rounded-lg border border-dashed border-white/[0.08] text-[13px] text-inkMuted">
                  Run {selectedDef.id} to execute through the live gateway pipeline and inspect computed evidence
                </div>
              )}
            </div>
          )}

          {/* Isolated Policy Replay */}
          <div className="surface-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-[15px] font-medium text-inkPrimary">Isolated policy replay</h2>
                <p className="text-xs text-inkMuted mt-0.5">
                  Evaluates the same prompt under Allow, Mask, and Block using MockLLM only
                </p>
              </div>
              {selectedDef?.supportsPolicyReplay && (
                <button
                  type="button"
                  onClick={() => void handleReplay(selectedDef.id)}
                  disabled={replaying}
                  className="btn-secondary"
                >
                  <GitCompare className="w-4 h-4 text-inkMuted" strokeWidth={1.5} />
                  <span>{replaying ? 'Replaying' : `Replay ${selectedDef.id}`}</span>
                </button>
              )}
            </div>

            {replay ? (
              <div className="space-y-4">
                <p className="text-xs text-inkSecondary leading-relaxed border-l-2 border-semCaution pl-3">
                  {replay.disclaimer}
                </p>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {replay.outcomes.map((o) => {
                    const topRule =
                      o.mode === 'ALLOW'
                        ? 'border-t-2 border-t-semCaution'
                        : o.mode === 'MASK'
                          ? 'border-t-2 border-t-accent'
                          : 'border-t-2 border-t-semNegative';
                    return (
                      <div key={o.mode} className={`surface-raised p-4 space-y-3 ${topRule}`}>
                        <div className="flex items-center justify-between gap-2">
                          <StatusBadge value={o.mode} />
                          <span className="font-mono text-xs text-inkMuted tabular-nums">
                            Calls +{o.providerCallDelta}
                          </span>
                        </div>
                        <div className="text-xs font-medium text-inkPrimary break-words">{o.label}</div>
                        <div className="font-mono text-xs text-inkMuted space-y-1 tabular-nums break-words">
                          <div>Originals in payload: {o.protectedOriginalsInPayload}</div>
                          <div className="break-all">Egress: {o.egressStatus}</div>
                          <div>Latency: {o.latencyMs} ms</div>
                        </div>
                        <pre className="rounded-md bg-rail border border-white/[0.06] p-2.5 text-[11px] font-mono text-inkSecondary whitespace-pre-wrap break-words max-h-36 overflow-y-auto">
                          {o.outboundPayloadPreview}
                        </pre>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div className="p-6 text-center text-[13px] text-inkMuted border border-dashed border-white/[0.08] rounded-lg">
                Select scenario C-01 through C-05 and run Replay to compare Allow, Mask, and Block side by side
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

function MetricTile({ label, value, ok }: { label: string; value: string; ok: boolean }) {
  return (
    <div className="surface-raised p-3.5">
      <div className="text-xs text-inkMuted">{label}</div>
      <div className={`text-[18px] font-medium font-mono tabular-nums mt-1 ${ok ? 'text-inkPrimary' : 'text-semNegative'}`}>
        {value}
      </div>
    </div>
  );
}
