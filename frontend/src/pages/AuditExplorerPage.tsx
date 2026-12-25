import { Fragment, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Download, RefreshCw, Search } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { AuditEventDto } from '../api/types';
import { StatusBadge } from '../components/StatusBadge';

export function AuditExplorerPage() {
  const [events, setEvents] = useState<AuditEventDto[]>([]);
  const [verdict, setVerdict] = useState('ALL');
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function loadAudit() {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listAudit({ verdict, search, limit: 100 });
      setEvents(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load audit metadata.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAudit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [verdict]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">Audit explorer</h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Metadata only — raw prompts, PII, token mappings, and full responses are never stored
          </p>
        </div>
        <a href={api.auditExportUrl(verdict, search)} className="btn-secondary">
          <Download className="w-4 h-4 text-inkMuted" strokeWidth={1.5} />
          <span>Export CSV</span>
        </a>
      </header>

      <div className="surface-card p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-inkMuted absolute left-3 top-2.5 pointer-events-none" strokeWidth={1.5} />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void loadAudit();
            }}
            placeholder="Search ID, user, category"
            className="field-input h-9 !pl-9"
          />
        </div>

        <select
          value={verdict}
          onChange={(e) => setVerdict(e.target.value)}
          className="field-input h-9 w-auto min-w-[140px]"
          aria-label="Filter by verdict"
        >
          <option value="ALL">All verdicts</option>
          <option value="ALLOW">Allow</option>
          <option value="MASK">Mask</option>
          <option value="BLOCK">Block</option>
          <option value="ERROR">Error</option>
        </select>

        <button type="button" onClick={() => void loadAudit()} disabled={loading} className="btn-primary">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
          <span>Apply</span>
        </button>

        <span className="font-mono text-xs text-inkMuted ml-auto">Zero plaintext stored</span>
      </div>

      {error && (
        <div className="surface-card border-semNegative/30 bg-semNegative/10 px-4 py-3 text-xs text-[#f08083]">
          {error}
        </div>
      )}

      <section className="surface-card overflow-hidden">
        {events.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-rail text-inkMuted border-b border-white/[0.08]">
                <tr>
                  <th className="py-3 px-2 w-6" />
                  <th className="py-3 px-2 font-medium">Timestamp</th>
                  <th className="py-3 px-2 font-medium">Request ID</th>
                  <th className="py-3 px-2 font-medium">User</th>
                  <th className="py-3 px-2 font-medium">Verdict</th>
                  <th className="py-3 px-2 font-medium text-right">Hits</th>
                  <th className="py-3 px-2 font-medium">Egress</th>
                  <th className="py-3 px-2 font-medium">Response</th>
                  <th className="py-3 px-3 font-medium text-right">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {events.map((ev) => {
                  const open = expandedId === ev.id;
                  return (
                    <Fragment key={ev.id}>
                      <tr
                        onClick={() => setExpandedId(open ? null : ev.id)}
                        className={`cursor-pointer transition-colors duration-150 ${
                          open ? 'bg-raised' : 'hover:bg-hoverRow'
                        }`}
                      >
                        <td className="py-3 px-2 text-inkMuted">
                          {open ? (
                            <ChevronDown className="w-4 h-4" strokeWidth={1.5} />
                          ) : (
                            <ChevronRight className="w-4 h-4" strokeWidth={1.5} />
                          )}
                        </td>
                        <td className="py-3 px-2 font-mono text-inkMuted tabular-nums whitespace-nowrap">
                          {new Date(ev.createdAt).toLocaleString()}
                        </td>
                        <td className="py-3 px-2 font-mono text-inkPrimary whitespace-nowrap max-w-[115px] truncate" title={ev.requestId}>
                          {ev.requestId}
                        </td>
                        <td className="py-3 px-2 text-inkSecondary whitespace-nowrap">{ev.username}</td>
                        <td className="py-3 px-2">
                          <StatusBadge value={ev.finalVerdict} />
                        </td>
                        <td className="py-3 px-2 font-mono text-inkSecondary text-right tabular-nums">
                          {ev.detectionCount}
                        </td>
                        <td className="py-3 px-2 font-mono text-inkMuted max-w-[130px] truncate" title={ev.egressStatus}>
                          {ev.egressStatus}
                        </td>
                        <td className="py-3 px-2 font-mono text-inkMuted max-w-[140px] truncate" title={ev.responseStatus}>
                          {ev.responseStatus}
                          {ev.responseLeaksCaught > 0 && (
                            <span className="ml-1 text-semCaution">({ev.responseLeaksCaught})</span>
                          )}
                        </td>
                        <td className="py-3 px-3 font-mono text-right text-inkSecondary tabular-nums whitespace-nowrap">
                          {ev.latencyMs} ms
                        </td>
                      </tr>
                      {open && (
                        <tr className="bg-rail">
                          <td colSpan={9} className="p-5">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-5 text-xs">
                              <div className="space-y-2">
                                <div className="text-inkSecondary font-medium">Category counts</div>
                                <pre className="rounded-lg bg-card border border-white/[0.08] p-3 font-mono text-inkSecondary overflow-x-auto">
                                  {prettyJson(ev.detectionCategoriesJson)}
                                </pre>
                                <div className="text-inkSecondary font-medium pt-1">Keyed HMAC-SHA-256 digest</div>
                                <div className="font-mono text-inkMuted break-all">{ev.promptHmacDigest ?? '—'}</div>
                                <div className="font-mono text-inkMuted tabular-nums">
                                  Tokenised {ev.tokenisedCount} · Restored {ev.restoredCount} · Provider{' '}
                                  {ev.providerInvoked ? 'invoked' : 'skipped'} · {ev.providerMode}
                                </div>
                              </div>
                              <div className="space-y-2">
                                <div className="text-inkSecondary font-medium">Policy decisions metadata</div>
                                <pre className="rounded-lg bg-card border border-white/[0.08] p-3 font-mono text-inkSecondary overflow-x-auto max-h-48 overflow-y-auto">
                                  {prettyJson(ev.policyDecisionsJson)}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-10 text-center text-[13px] text-inkMuted">No audit events match the current filter</div>
        )}
      </section>
    </div>
  );
}

function prettyJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}
