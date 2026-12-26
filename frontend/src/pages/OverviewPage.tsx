import { useEffect, useState } from 'react';
import { Download, Play, RefreshCw } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, ApiError } from '../api/client';
import type { BenchmarkRunSummary, OverviewSummary, Role } from '../api/types';
import { StatusBadge } from '../components/StatusBadge';
import { formatStatusLabel, pluralize } from '../lib/format';

interface Props {
  role: Role;
  onOpenAudit?: (requestId: string) => void;
}

function pct(v: number) {
  return `${(v * 100).toFixed(1)}%`;
}

export function OverviewPage({ role, onOpenAudit }: Props) {
  const [summary, setSummary] = useState<OverviewSummary | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkRunSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningBench, setRunningBench] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [benchError, setBenchError] = useState<string | null>(null);

  const isAdmin = role === 'SECURITY_ADMIN';

  async function loadAll() {
    setLoading(true);
    setError(null);
    try {
      const s = await api.overviewSummary();
      setSummary(s);
      if (isAdmin) {
        try {
          setBenchmark(await api.latestBenchmark());
        } catch {
          setBenchmark(null);
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load overview metrics.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [role]);

  async function handleRunBenchmark() {
    setRunningBench(true);
    setBenchError(null);
    try {
      setBenchmark(await api.runBenchmark(20261210));
    } catch (err) {
      setBenchError(err instanceof ApiError ? err.message : 'Benchmark execution failed.');
    } finally {
      setRunningBench(false);
    }
  }

  const benchmarkChartData =
    benchmark?.configurations.map((c) => ({
      name: shortConfigName(c.configuration),
      fullName: formatConfigName(c.configuration),
      Precision: Number((c.precision * 100).toFixed(1)),
      Recall: Number((c.recall * 100).toFixed(1)),
      F1: Number((c.f1 * 100).toFixed(1)),
      'Clean FP': Number((c.cleanFalsePositiveRate * 100).toFixed(1)),
    })) ?? [];

  const catChartHeight = summary
    ? Math.max(160, Math.min(360, summary.categoryBreakdown.length * 36 + 56))
    : 180;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[24px] sm:text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">
            Overview
          </h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Live metadata computed from PostgreSQL audit events and full-path evaluation runs
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {summary && (
            <span className="font-mono text-xs text-inkMuted tabular-nums">
              Median {summary.medianLatencyMs} ms · P95 {summary.p95LatencyMs} ms · {formatStatusLabel(summary.vaultKeySource)}
            </span>
          )}
          <button type="button" onClick={() => void loadAll()} disabled={loading} className="btn-secondary">
            <RefreshCw className={`w-4 h-4 text-inkMuted ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
            <span>Refresh</span>
          </button>
        </div>
      </header>

      {error && (
        <div role="alert" className="surface-card border-semNegative/30 bg-semNegative/10 px-4 py-3 text-[13px] text-[#f08083]">
          {error}
        </div>
      )}

      {/* Four compact KPI cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total requests"
          value={summary ? String(summary.totalRequests) : '—'}
          detail={summary ? pluralize(summary.providerInvocationCount, 'provider call') : 'Loading'}
        />
        <StatCard
          label="Allowed"
          value={summary ? String(summary.allowedCount) : '—'}
          detail="Passed cleanly"
        />
        <StatCard
          label="Masked"
          value={summary ? String(summary.maskedCount) : '—'}
          detail={summary ? pluralize(summary.activeVaultEntries, 'vault entry', 'vault entries') : 'Loading'}
        />
        <StatCard
          label="Blocked"
          value={summary ? String(summary.blockedCount) : '—'}
          detail={summary ? pluralize(summary.responseLeaksCaught, 'response leak caught', 'response leaks caught') : 'Loading'}
        />
      </div>

      {/* Category chart + Recent activity */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-8 surface-card p-5 sm:p-6 space-y-4">
          <div>
            <h2 className="text-[15px] font-medium text-inkPrimary">Detected categories</h2>
            <p className="text-xs text-inkMuted mt-0.5">Counts across the most recent 1,000 audit events</p>
          </div>
          {summary && summary.categoryBreakdown.length > 0 ? (
            <div style={{ height: `${catChartHeight}px` }} className="w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.categoryBreakdown} layout="vertical" margin={{ left: 8, right: 24, top: 4, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(237,237,237,0.06)" horizontal={false} />
                  <XAxis
                    type="number"
                    domain={[0, 'dataMax']}
                    allowDecimals={false}
                    stroke="#85858b"
                    fontSize={11}
                    fontFamily="JetBrains Mono"
                  />
                  <YAxis
                    type="category"
                    dataKey="category"
                    stroke="#a1a1a6"
                    fontSize={11}
                    fontFamily="JetBrains Mono"
                    width={156}
                    tickFormatter={(v: string) => (v.length > 20 ? `${v.slice(0, 19)}…` : v)}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(237,237,237,0.04)' }}
                    contentStyle={{
                      backgroundColor: '#19191b',
                      border: '1px solid rgba(237,237,237,0.12)',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: '#ededed',
                    }}
                  />
                  <Bar dataKey="count" fill="#5b93e6" radius={[0, 4, 4, 0]} barSize={18} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="min-h-[160px] flex items-center justify-center p-6 text-center text-[13px] text-inkMuted border border-dashed border-white/[0.08] rounded-lg">
              No detections recorded yet. Submit a prompt in AI workspace or run Canary lab scenarios.
            </div>
          )}
        </section>

        <section className="xl:col-span-4 surface-card p-5 sm:p-6 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-[15px] font-medium text-inkPrimary">Recent activity</h2>
            <span className="font-mono text-xs text-inkMuted">Latest 10</span>
          </div>
          {summary && summary.recentActivity.length > 0 ? (
            <div className="divide-y divide-white/[0.06]">
              {summary.recentActivity.map((item) => {
                const content = (
                  <>
                    <div className="min-w-0 space-y-0.5 text-left">
                      <div className="font-mono text-xs text-inkPrimary truncate" title={item.requestId}>
                        {item.requestId}
                      </div>
                      <div className="font-mono text-xs text-inkMuted tabular-nums truncate">
                        {pluralize(item.detectionCount, 'hit')} · {item.latencyMs} ms
                      </div>
                    </div>
                    <StatusBadge value={item.verdict} />
                  </>
                );
                return isAdmin && onOpenAudit ? (
                  <button
                    key={item.requestId}
                    type="button"
                    onClick={() => onOpenAudit(item.requestId)}
                    className="w-full py-2.5 px-1 flex items-center justify-between gap-3 hover:bg-hoverRow rounded-md transition-colors"
                    title={`Inspect ${item.requestId} in Audit explorer`}
                  >
                    {content}
                  </button>
                ) : (
                  <div key={item.requestId} className="py-2.5 flex items-center justify-between gap-3">
                    {content}
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="min-h-[160px] flex items-center justify-center p-6 text-center text-[13px] text-inkMuted border border-dashed border-white/[0.08] rounded-lg">
              No gateway requests logged yet
            </div>
          )}
        </section>
      </div>

      {/* Admin Benchmark Comparison */}
      {isAdmin && (
        <section className="surface-card p-5 sm:p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-[15px] font-medium text-inkPrimary">
                Benchmark and ablation comparison (1,000 synthetic cases)
              </h2>
              <p className="text-xs text-inkMuted mt-0.5">
                Full in-process gateway path with instrumented MockLLM provider
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {benchmark && (
                <a href={api.benchmarkExportUrl} className="btn-secondary">
                  <Download className="w-4 h-4 text-inkMuted" strokeWidth={1.5} />
                  <span>Export CSV</span>
                </a>
              )}
              <button
                type="button"
                onClick={() => void handleRunBenchmark()}
                disabled={runningBench}
                className="btn-primary"
              >
                <Play className="w-4 h-4" strokeWidth={1.5} />
                <span>{runningBench ? 'Running benchmark' : 'Run benchmark'}</span>
              </button>
            </div>
          </div>

          {benchError && (
            <div role="alert" className="rounded-lg border border-semNegative/30 bg-semNegative/10 px-4 py-3 text-xs text-[#f08083]">
              {benchError}
            </div>
          )}

          {benchmark ? (
            <>
              <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-inkMuted tabular-nums">
                <span>Seed {benchmark.seed}</span>
                <span>Dataset {benchmark.datasetVersion}</span>
                <span>{benchmark.totalCases} cases</span>
                <span>Warmup {benchmark.warmupIterations}</span>
              </div>

              <div className="overflow-x-auto">
                <div className="h-[280px] min-w-[560px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={benchmarkChartData}
                      barGap={4}
                      barCategoryGap="24%"
                      margin={{ top: 8, right: 20, left: 0, bottom: 8 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(237,237,237,0.06)" vertical={false} />
                      <XAxis dataKey="name" stroke="#a1a1a6" fontSize={12} interval={0} />
                      <YAxis
                        domain={[0, 100]}
                        stroke="#85858b"
                        fontSize={11}
                        fontFamily="JetBrains Mono"
                        unit="%"
                      />
                      <Tooltip
                        cursor={{ fill: 'rgba(237,237,237,0.04)' }}
                        contentStyle={{
                          backgroundColor: '#19191b',
                          border: '1px solid rgba(237,237,237,0.12)',
                          borderRadius: '8px',
                          fontSize: '12px',
                          color: '#ededed',
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: '12px', color: '#a1a1a6', paddingTop: '8px' }} />
                      <Bar dataKey="F1" fill="#5b93e6" radius={[3, 3, 0, 0]} maxBarSize={28} isAnimationActive={false} />
                      <Bar dataKey="Precision" fill="#7c7d86" radius={[3, 3, 0, 0]} maxBarSize={28} isAnimationActive={false} />
                      <Bar dataKey="Recall" fill="#4cc38a" radius={[3, 3, 0, 0]} maxBarSize={28} isAnimationActive={false} />
                      <Bar dataKey="Clean FP" fill="#e5484d" radius={[3, 3, 0, 0]} maxBarSize={28} isAnimationActive={false} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="overflow-x-auto border-t border-white/[0.08] pt-4">
                <table className="w-full text-xs text-left min-w-[820px]">
                  <thead className="text-inkMuted border-b border-white/[0.08]">
                    <tr>
                      <th className="py-2.5 pr-4 font-medium sticky left-0 bg-card z-10">Configuration</th>
                      <th className="py-2.5 px-3 font-medium text-right">Precision</th>
                      <th className="py-2.5 px-3 font-medium text-right">Recall</th>
                      <th className="py-2.5 px-3 font-medium text-right">F1</th>
                      <th className="py-2.5 px-3 font-medium text-right">Clean FP</th>
                      <th className="py-2.5 px-3 font-medium text-right">Mask leak</th>
                      <th className="py-2.5 px-3 font-medium text-right">Block 0-call</th>
                      <th className="py-2.5 px-3 font-medium text-right">Resp guard</th>
                      <th className="py-2.5 pl-3 font-medium text-right">E2E P50 / P95 / P99</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06] font-mono tabular-nums">
                    {benchmark.configurations.map((c) => (
                      <tr key={c.configuration} className="hover:bg-hoverRow transition-colors duration-150">
                        <td className="py-3 pr-4 font-sans font-medium text-inkPrimary sticky left-0 bg-card z-10 whitespace-nowrap">
                          {formatConfigName(c.configuration)}
                        </td>
                        <td className="py-3 px-3 text-right text-inkSecondary">{pct(c.precision)}</td>
                        <td className="py-3 px-3 text-right text-inkSecondary">{pct(c.recall)}</td>
                        <td className="py-3 px-3 text-right text-inkPrimary">{pct(c.f1)}</td>
                        <td className="py-3 px-3 text-right text-inkSecondary whitespace-nowrap">
                          {pct(c.cleanFalsePositiveRate)} ({c.cleanFalsePositiveCases}/{c.cleanCasesTotal})
                        </td>
                        <td className="py-3 px-3 text-right text-inkSecondary whitespace-nowrap">
                          {c.outboundMaskLeakValues}/{c.outboundMaskTotalValues}
                        </td>
                        <td className="py-3 px-3 text-right text-inkSecondary whitespace-nowrap">
                          {c.blockCasesZeroProviderCalls}/{c.blockCasesTotal}
                        </td>
                        <td className="py-3 px-3 text-right text-inkSecondary whitespace-nowrap">
                          {pct(c.responseInterceptionRate)}
                        </td>
                        <td className="py-3 pl-3 text-right text-inkMuted whitespace-nowrap">
                          {c.endToEndMedianMs.toFixed(2)} / {c.endToEndP95Ms.toFixed(2)} / {(c.endToEndP99Ms ?? c.endToEndP95Ms).toFixed(2)} ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <p className="text-xs text-inkMuted leading-relaxed">{benchmark.limitationsNote}</p>
            </>
          ) : (
            <div className="p-8 text-center text-[13px] text-inkMuted border border-dashed border-white/[0.08] rounded-lg">
              No persisted benchmark run yet. Run the 1,000-case synthetic dataset to compute measured metrics.
            </div>
          )}
        </section>
      )}
    </div>
  );
}

function shortConfigName(raw: string): string {
  switch (raw) {
    case 'NAIVE_REGEX_BASELINE':
      return 'Naive regex';
    case 'FULL_AEGISAI_ENGINE':
      return 'Full engine';
    case 'ABLATION_NORMALIZATION_OFF':
      return 'No norm';
    case 'ABLATION_VALIDATION_OFF':
      return 'No validation';
    default:
      return raw.replace(/_/g, ' ');
  }
}

function formatConfigName(raw: string): string {
  switch (raw) {
    case 'NAIVE_REGEX_BASELINE':
      return 'Naive regex baseline';
    case 'FULL_AEGISAI_ENGINE':
      return 'Full Protectial engine';
    case 'ABLATION_NORMALIZATION_OFF':
      return 'Ablation: normalisation off';
    case 'ABLATION_VALIDATION_OFF':
      return 'Ablation: validation off';
    default:
      return raw.replace(/_/g, ' ');
  }
}

function StatCard({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="surface-card p-4 sm:p-5 flex flex-col gap-1.5 min-w-0">
      <div className="text-xs text-inkSecondary">{label}</div>
      <div className="text-[28px] sm:text-[30px] leading-none font-medium tabular-nums tracking-[-0.02em] text-inkPrimary">
        {value}
      </div>
      <div className="text-xs text-inkMuted leading-snug">{detail}</div>
    </div>
  );
}
