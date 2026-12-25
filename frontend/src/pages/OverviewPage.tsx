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

interface Props {
  role: Role;
}

function pct(v: number) {
  return `${(v * 100).toFixed(1)}%`;
}

export function OverviewPage({ role }: Props) {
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
          const b = await api.latestBenchmark();
          setBenchmark(b);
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
      const result = await api.runBenchmark(20261210);
      setBenchmark(result);
    } catch (err) {
      setBenchError(err instanceof ApiError ? err.message : 'Benchmark execution failed.');
    } finally {
      setRunningBench(false);
    }
  }

  const benchmarkChartData =
    benchmark?.configurations.map((c) => ({
      name: formatConfigName(c.configuration),
      Precision: Number((c.precision * 100).toFixed(1)),
      Recall: Number((c.recall * 100).toFixed(1)),
      F1: Number((c.f1 * 100).toFixed(1)),
      'Clean FP': Number((c.cleanFalsePositiveRate * 100).toFixed(1)),
    })) ?? [];

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">Overview</h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Live metadata computed from PostgreSQL audit events and evaluation runs
          </p>
        </div>
        <div className="flex items-center gap-3">
          {summary && (
            <span className="font-mono text-xs text-inkMuted tabular-nums">
              Median {summary.medianLatencyMs} ms · P95 {summary.p95LatencyMs} ms
            </span>
          )}
          <button type="button" onClick={() => void loadAll()} disabled={loading} className="btn-secondary">
            <RefreshCw className={`w-4 h-4 text-inkMuted ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
            <span>Refresh</span>
          </button>
        </div>
      </header>

      {error && (
        <div className="surface-card border-semNegative/30 bg-semNegative/10 px-4 py-3 text-[13px] text-[#f08083]">
          {error}
        </div>
      )}

      {/* Four compact number-only stat cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total requests"
          value={summary ? String(summary.totalRequests) : '—'}
          detail={summary ? `${summary.providerInvocationCount} provider calls` : 'Loading'}
        />
        <StatCard
          label="Allowed"
          value={summary ? String(summary.allowedCount) : '—'}
          detail="Passed without mask or block"
        />
        <StatCard
          label="Masked"
          value={summary ? String(summary.maskedCount) : '—'}
          detail={summary ? `${summary.activeVaultEntries} active vault entries` : 'Loading'}
        />
        <StatCard
          label="Blocked"
          value={summary ? String(summary.blockedCount) : '—'}
          detail={summary ? `${summary.responseLeaksCaught} response leaks caught` : 'Loading'}
          tone="negative"
        />
      </div>

      {/* Asymmetric split: dominant chart (8 cols) + narrow activity table (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <section className="xl:col-span-8 surface-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-[15px] font-medium text-inkPrimary">Detected categories</h2>
              <p className="text-xs text-inkMuted mt-0.5">Counts across the most recent 100 audit events</p>
            </div>
            <span className="font-mono text-xs text-inkMuted">Vault key: {summary?.vaultKeySource ?? '—'}</span>
          </div>
          {summary && summary.categoryBreakdown.length > 0 ? (
            <div className="h-[300px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.categoryBreakdown} layout="vertical" margin={{ left: 20, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(237,237,237,0.06)" horizontal={false} />
                  <XAxis type="number" stroke="#85858b" fontSize={11} fontFamily="JetBrains Mono" allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    stroke="#a1a1a6"
                    fontSize={11}
                    fontFamily="JetBrains Mono"
                    width={160}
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
                  <Bar dataKey="count" fill="#5b93e6" radius={[0, 4, 4, 0]} barSize={18} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-[300px] flex items-center justify-center text-[13px] text-inkMuted border border-dashed border-white/[0.08] rounded-lg">
              No detections recorded yet. Submit a prompt in AI workspace or run Canary lab scenarios.
            </div>
          )}
        </section>

        <section className="xl:col-span-4 surface-card p-6 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-[15px] font-medium text-inkPrimary">Recent activity</h2>
            <span className="font-mono text-xs text-inkMuted">Latest 10</span>
          </div>
          {summary && summary.recentActivity.length > 0 ? (
            <div className="divide-y divide-white/[0.06] overflow-y-auto">
              {summary.recentActivity.map((item) => (
                <div key={item.requestId} className="py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="font-mono text-xs text-inkPrimary truncate">{item.requestId.slice(0, 18)}</div>
                    <div className="font-mono text-xs text-inkMuted tabular-nums truncate">
                      {item.detectionCount} hits · {item.latencyMs} ms
                    </div>
                  </div>
                  <StatusBadge value={item.verdict} />
                </div>
              ))}
            </div>
          ) : (
            <div className="flex-1 min-h-[200px] flex items-center justify-center text-[13px] text-inkMuted border border-dashed border-white/[0.08] rounded-lg">
              No gateway requests logged yet
            </div>
          )}
        </section>
      </div>

      {/* Admin Benchmark Comparison */}
      {isAdmin && (
        <section className="surface-card p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-[15px] font-medium text-inkPrimary">
                Benchmark and ablation comparison (1,000 synthetic cases)
              </h2>
              <p className="text-xs text-inkMuted mt-0.5">
                Sequential fixed-seed evaluation across baseline, full engine, and two ablations
              </p>
            </div>
            <div className="flex items-center gap-2">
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
            <div className="rounded-lg border border-semNegative/30 bg-semNegative/10 px-4 py-3 text-xs text-[#f08083]">
              {benchError}
            </div>
          )}

          {benchmark ? (
            <>
              <div className="flex flex-wrap gap-4 font-mono text-xs text-inkMuted tabular-nums">
                <span>Seed {benchmark.seed}</span>
                <span>Dataset {benchmark.datasetVersion}</span>
                <span>{benchmark.totalCases} cases</span>
                <span>
                  Warmup {benchmark.warmupIterations} · Timed {benchmark.timedIterations}
                </span>
              </div>

              <div className="h-[300px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={benchmarkChartData} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(237,237,237,0.06)" vertical={false} />
                    <XAxis dataKey="name" stroke="#a1a1a6" fontSize={12} />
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
                    <Legend wrapperStyle={{ fontSize: '12px', color: '#a1a1a6' }} />
                    <Bar dataKey="F1" fill="#5b93e6" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Precision" fill="#7c7d86" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Recall" fill="#4cc38a" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Clean FP" fill="#e5484d" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="overflow-x-auto border-t border-white/[0.08] pt-4">
                <table className="w-full text-xs text-left">
                  <thead className="text-inkMuted border-b border-white/[0.08]">
                    <tr>
                      <th className="py-2.5 pr-4 font-medium">Configuration</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Precision</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Recall</th>
                      <th className="py-2.5 pr-4 font-medium text-right">F1</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Clean FP</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Policy acc</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Mask leak</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Resp intercept</th>
                      <th className="py-2.5 font-medium text-right">Det med / P95</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06] font-mono tabular-nums">
                    {benchmark.configurations.map((c) => (
                      <tr key={c.configuration} className="hover:bg-hoverRow transition-colors duration-150">
                        <td className="py-3 pr-4 font-sans font-medium text-inkPrimary">
                          {formatConfigName(c.configuration)}
                        </td>
                        <td className="py-3 pr-4 text-right text-inkSecondary">{pct(c.precision)}</td>
                        <td className="py-3 pr-4 text-right text-inkSecondary">{pct(c.recall)}</td>
                        <td className="py-3 pr-4 text-right text-inkPrimary">{pct(c.f1)}</td>
                        <td className="py-3 pr-4 text-right text-inkSecondary">
                          {pct(c.cleanFalsePositiveRate)} ({c.cleanFalsePositiveCases}/{c.cleanCasesTotal})
                        </td>
                        <td className="py-3 pr-4 text-right text-inkSecondary">{pct(c.policyDecisionAccuracy)}</td>
                        <td className="py-3 pr-4 text-right text-inkSecondary">
                          {pct(c.outboundCanaryLeakageRate)} ({c.outboundMaskLeakValues}/{c.outboundMaskTotalValues})
                        </td>
                        <td className="py-3 pr-4 text-right text-inkSecondary">
                          {pct(c.responseInterceptionRate)} ({c.responseCanariesIntercepted}/{c.responseCanariesSeeded})
                        </td>
                        <td className="py-3 text-right text-inkMuted">
                          {c.detectorMedianMs.toFixed(2)} / {c.detectorP95Ms.toFixed(2)} ms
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

function StatCard({
  label,
  value,
  detail,
  tone = 'default',
}: {
  label: string;
  value: string;
  detail: string;
  tone?: 'default' | 'negative';
}) {
  return (
    <div className="surface-card p-5 flex flex-col gap-2">
      <div className="text-xs text-inkSecondary">{label}</div>
      <div
        className={`text-[30px] leading-none font-medium tabular-nums tracking-[-0.02em] ${
          tone === 'negative' ? 'text-inkPrimary' : 'text-inkPrimary'
        }`}
      >
        {value}
      </div>
      <div className="text-xs text-inkMuted truncate">{detail}</div>
    </div>
  );
}
