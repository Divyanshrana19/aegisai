import { Fragment, useEffect, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Download, Search } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { AuditEventDto } from '../api/types';
import { StatusBadge } from '../components/StatusBadge';
import { formatStatusLabel } from '../lib/format';

interface Props {
  initialSearch?: string;
}

interface ParsedCategory {
  category: string;
  count: number;
}

interface ParsedDecision {
  category?: string;
  action?: string;
  reason?: string;
  validatorStatus?: string;
}

export function AuditExplorerPage({ initialSearch = '' }: Props) {
  const [events, setEvents] = useState<AuditEventDto[]>([]);
  const [verdict, setVerdict] = useState('ALL');
  const [search, setSearch] = useState(initialSearch);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function loadAudit(nextSearch = search, nextVerdict = verdict) {
    setLoading(true);
    setError(null);
    try {
      setEvents(await api.listAudit({ verdict: nextVerdict, search: nextSearch, limit: 100 }));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load audit metadata.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setSearch(initialSearch);
    void loadAudit(initialSearch, verdict);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialSearch, verdict]);

  async function copyReqId(reqId: string) {
    try {
      await navigator.clipboard.writeText(reqId);
      setCopiedId(reqId);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Ignore if clipboard unavailable
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[24px] sm:text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">
            Audit explorer
          </h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Metadata only — raw prompts, PII, token mappings, and full responses are never stored
          </p>
        </div>
        <a href={api.auditExportUrl(verdict, search)} className="btn-secondary">
          <Download className="w-4 h-4 text-inkMuted" strokeWidth={1.5} />
          <span>Export CSV</span>
        </a>
      </header>

      {/* Single-row desktop filter toolbar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void loadAudit();
        }}
        className="surface-card p-3 sm:p-4 flex flex-col sm:flex-row sm:items-center gap-3"
      >
        <div className="relative flex-1 min-w-0">
          <label htmlFor="audit-search" className="sr-only">
            Search audit events
          </label>
          <Search className="w-4 h-4 text-inkMuted absolute left-3 top-2.5 pointer-events-none" strokeWidth={1.5} />
          <input
            id="audit-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search request ID, user, category"
            className="field-input h-9 !pl-9"
          />
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <label htmlFor="audit-verdict" className="sr-only">
            Filter by verdict
          </label>
          <select
            id="audit-verdict"
            value={verdict}
            onChange={(e) => setVerdict(e.target.value)}
            className="field-input h-9 w-auto min-w-[136px]"
          >
            <option value="ALL">All verdicts</option>
            <option value="ALLOW">Allow</option>
            <option value="MASK">Mask</option>
            <option value="BLOCK">Block</option>
            <option value="ERROR">Error</option>
          </select>

          <button type="submit" disabled={loading} className="btn-primary shrink-0">
            <Search className="w-4 h-4" strokeWidth={1.5} />
            <span>Apply</span>
          </button>
        </div>

        <span className="font-mono text-xs text-inkMuted whitespace-nowrap hidden xl:inline">
          Zero plaintext stored
        </span>
      </form>

      {error && (
        <div role="alert" className="surface-card border-semNegative/30 bg-semNegative/10 px-4 py-3 text-xs text-[#f08083]">
          {error}
        </div>
      )}

      <section className="surface-card overflow-hidden">
        {events.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left min-w-[820px]">
              <thead className="bg-rail text-inkMuted border-b border-white/[0.08]">
                <tr>
                  <th className="py-3 px-3 w-10">
                    <span className="sr-only">Expand</span>
                  </th>
                  <th className="py-3 px-2 font-medium">Timestamp</th>
                  <th className="py-3 px-2 font-medium">Request ID</th>
                  <th className="py-3 px-2 font-medium">User</th>
                  <th className="py-3 px-2 font-medium">Verdict</th>
                  <th className="py-3 px-2 font-medium text-right">Hits</th>
                  <th className="py-3 px-2 font-medium">Egress</th>
                  <th className="py-3 px-2 font-medium">Response</th>
                  <th className="py-3 px-4 font-medium text-right">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {events.map((ev) => {
                  const open = expandedId === ev.id;
                  const categories = parseCategories(ev.detectionCategoriesJson);
                  const decisions = parseDecisions(ev.policyDecisionsJson);
                  return (
                    <Fragment key={ev.id}>
                      <tr className={`transition-colors duration-150 ${open ? 'bg-raised' : 'hover:bg-hoverRow'}`}>
                        <td className="py-2.5 px-3">
                          <button
                            type="button"
                            onClick={() => setExpandedId(open ? null : ev.id)}
                            aria-expanded={open}
                            aria-controls={`audit-detail-${ev.id}`}
                            aria-label={`${open ? 'Collapse' : 'Expand'} audit event ${ev.requestId}`}
                            className="inline-flex items-center justify-center w-7 h-7 rounded-md text-inkMuted hover:text-inkPrimary hover:bg-white/[0.06]"
                          >
                            {open ? <ChevronDown className="w-4 h-4" strokeWidth={1.5} /> : <ChevronRight className="w-4 h-4" strokeWidth={1.5} />}
                          </button>
                        </td>
                        <td className="py-2.5 px-2 font-mono text-inkMuted tabular-nums whitespace-nowrap">
                          {new Date(ev.createdAt).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-2 font-mono text-inkPrimary whitespace-nowrap max-w-[140px] truncate" title={ev.requestId}>
                          {ev.requestId}
                        </td>
                        <td className="py-2.5 px-2 text-inkSecondary whitespace-nowrap">{ev.username}</td>
                        <td className="py-2.5 px-2">
                          <StatusBadge value={ev.finalVerdict} />
                        </td>
                        <td className="py-2.5 px-2 font-mono text-inkSecondary text-right tabular-nums">
                          {ev.detectionCount}
                        </td>
                        <td className="py-2.5 px-2 text-inkMuted whitespace-nowrap" title={ev.egressStatus}>
                          {formatStatusLabel(ev.egressStatus)}
                        </td>
                        <td className="py-2.5 px-2 text-inkMuted whitespace-nowrap" title={ev.responseStatus}>
                          {formatStatusLabel(ev.responseStatus)}
                          {ev.responseLeaksCaught > 0 && (
                            <span className="ml-1.5 text-semCaution font-mono">({ev.responseLeaksCaught})</span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-right text-inkSecondary tabular-nums whitespace-nowrap">
                          {ev.latencyMs} ms
                        </td>
                      </tr>
                      {open && (
                        <tr id={`audit-detail-${ev.id}`} className="bg-rail">
                          <td colSpan={9} className="p-5">
                            <div className="space-y-4 text-xs">
                              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-white/[0.08]">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="text-inkMuted">Full request ID:</span>
                                  <code className="font-mono text-inkPrimary break-all">{ev.requestId}</code>
                                  <button
                                    type="button"
                                    onClick={() => void copyReqId(ev.requestId)}
                                    className="inline-flex items-center gap-1 text-inkMuted hover:text-inkPrimary"
                                    aria-label="Copy full request ID"
                                  >
                                    {copiedId === ev.requestId ? (
                                      <Check className="w-3.5 h-3.5 text-semPositive" />
                                    ) : (
                                      <Copy className="w-3.5 h-3.5" />
                                    )}
                                  </button>
                                </div>
                                <div className="font-mono text-inkMuted tabular-nums">
                                  Tokenised {ev.tokenisedCount} · Restored {ev.restoredCount} · Provider{' '}
                                  {ev.providerInvoked ? 'invoked' : 'skipped'} ({formatStatusLabel(ev.providerMode)})
                                </div>
                              </div>

                              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                                <div className="space-y-3">
                                  <div className="text-inkSecondary font-medium">Detected categories</div>
                                  {categories.length > 0 ? (
                                    <div className="flex flex-wrap gap-2">
                                      {categories.map((c) => (
                                        <span key={c.category} className="tag-neutral font-mono">
                                          {c.category} · {c.count}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    <div className="text-inkMuted">None recorded</div>
                                  )}
                                  <div className="text-inkSecondary font-medium pt-2">Keyed HMAC-SHA-256 digest</div>
                                  <div className="font-mono text-inkMuted break-all">{ev.promptHmacDigest ?? '—'}</div>
                                </div>

                                <div className="space-y-2">
                                  <div className="text-inkSecondary font-medium">Policy decisions ({decisions.length})</div>
                                  {decisions.length > 0 ? (
                                    <div className="rounded-lg border border-white/[0.08] overflow-hidden">
                                      <table className="w-full text-xs text-left">
                                        <thead className="bg-card text-inkMuted border-b border-white/[0.08]">
                                          <tr>
                                            <th className="py-2 px-3 font-medium">Category</th>
                                            <th className="py-2 px-3 font-medium">Action</th>
                                            <th className="py-2 px-3 font-medium">Reason</th>
                                          </tr>
                                        </thead>
                                        <tbody className="divide-y divide-white/[0.06]">
                                          {decisions.map((d, idx) => (
                                            <tr key={`${d.category ?? 'd'}-${idx}`}>
                                              <td className="py-2 px-3 font-mono text-inkPrimary">{d.category ?? '—'}</td>
                                              <td className="py-2 px-3">
                                                {d.action ? <StatusBadge value={d.action} /> : '—'}
                                              </td>
                                              <td className="py-2 px-3 text-inkMuted">{d.reason ?? '—'}</td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  ) : (
                                    <div className="text-inkMuted">No policy decisions recorded.</div>
                                  )}
                                </div>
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
          <div className="p-10 text-center text-[13px] text-inkMuted">No audit events match the current filter.</div>
        )}
      </section>
    </div>
  );
}

function parseCategories(raw: string): ParsedCategory[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function parseDecisions(raw: string): ParsedDecision[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}
