import { useState, type FormEvent } from 'react';
import { Send } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { GatewayResult } from '../api/types';
import { StatusBadge } from '../components/StatusBadge';

const SAMPLE_PROMPTS = [
  {
    label: 'Clean prompt',
    text: 'Draft a short agenda for our weekly backend reliability review.',
  },
  {
    label: 'Indian IDs and contact',
    text: 'Please summarize verification steps for Aadhaar 4912 3456 7893, PAN ABCPK4321M, UPI arjun.v@okaxis, and email aarav.mehta@example.in (cc aarav.mehta@example.in).',
  },
  {
    label: 'API credential',
    text: 'Help debug why key aegis_key_workspaceDemoBlock987654321 returned HTTP 401.',
  },
  {
    label: 'Restricted term',
    text: 'Write an external summary describing PROJECT_GARUDA_SECRET milestones.',
  },
];

export function WorkspacePage() {
  const [prompt, setPrompt] = useState(SAMPLE_PROMPTS[1].text);
  const [result, setResult] = useState<GatewayResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!prompt.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.sendPrompt(prompt);
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to process prompt through gateway.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">AI workspace</h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Prompts pass through outbound detection, masking, egress verification, and inbound response inspection
          </p>
        </div>
        <div className="flex items-center gap-2 font-mono text-xs text-inkMuted">
          <span className="w-1.5 h-1.5 rounded-full bg-semPositive" aria-hidden="true" />
          <span>MockLLM · Local</span>
        </div>
      </header>

      <section className="surface-card p-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-inkMuted mr-1">Samples</span>
          {SAMPLE_PROMPTS.map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => setPrompt(sample.text)}
              className="btn-compact"
            >
              {sample.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <textarea
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            maxLength={8000}
            rows={4}
            placeholder="Enter a synthetic prompt"
            className="field-input font-mono text-[13px] leading-relaxed p-4 min-h-[120px]"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="font-mono text-xs text-inkMuted tabular-nums">
              {prompt.length} / 8,000 chars · Original prompts are never persisted
            </span>
            <button type="submit" disabled={submitting || !prompt.trim()} className="btn-primary">
              <Send className="w-4 h-4" strokeWidth={1.5} />
              <span>{submitting ? 'Inspecting' : 'Send via gateway'}</span>
            </button>
          </div>
        </form>

        {error && (
          <div className="rounded-lg border border-semNegative/30 bg-semNegative/10 px-4 py-3 text-xs text-[#f08083]">
            {error}
          </div>
        )}
      </section>

      {result && (
        <div className="space-y-6">
          {/* Privacy receipt summary bar */}
          <div className="surface-card p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-3">
              <StatusBadge value={result.verdict} />
              <span className="font-mono text-xs text-inkSecondary">{result.requestId}</span>
              <span className="font-mono text-xs text-inkMuted">
                Provider {result.providerInvoked ? 'invoked' : 'skipped (0 calls)'}
              </span>
              <span className="font-mono text-xs text-inkMuted">Egress {result.egressStatus}</span>
              <span className="font-mono text-xs text-inkMuted">Response {result.responseStatus}</span>
            </div>
            <div className="font-mono text-xs text-inkMuted tabular-nums">
              Det {result.detectorLatencyMs} ms · GW {result.gatewayLatencyMs} ms · E2E {result.endToEndLatencyMs} ms
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="surface-card p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-[15px] font-medium text-inkPrimary">Sanitised provider-bound payload</h2>
                <span className="font-mono text-xs tabular-nums text-inkMuted">
                  Originals leaked:{' '}
                  <strong className={result.knownOriginalsLeaked > 0 ? 'text-semNegative font-medium' : 'text-semPositive font-medium'}>
                    {result.knownOriginalsLeaked}
                  </strong>
                </span>
              </div>
              <pre className="rounded-lg bg-rail border border-white/[0.08] p-4 text-xs font-mono text-inkPrimary whitespace-pre-wrap break-words max-h-48 overflow-y-auto leading-relaxed">
                {result.sanitizedPrompt}
              </pre>
              {result.serializedOutboundPayload && (
                <div className="space-y-1.5">
                  <div className="text-xs text-inkMuted">Exact serialised JSON verified by egress guard</div>
                  <pre className="rounded-lg bg-rail border border-white/[0.06] p-3 text-[11px] font-mono text-inkSecondary whitespace-pre-wrap break-all max-h-28 overflow-y-auto">
                    {result.serializedOutboundPayload}
                  </pre>
                </div>
              )}
            </section>

            <section className="surface-card p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-[15px] font-medium text-inkPrimary">Inspected response</h2>
                <span className="font-mono text-xs tabular-nums text-inkMuted">
                  Tokenised {result.tokenisedCount} · Restored {result.restoredCount} · Rejected{' '}
                  {result.rejectedTokenCount}
                </span>
              </div>
              <div className="rounded-lg bg-rail border border-white/[0.08] p-4 text-[13px] text-inkPrimary whitespace-pre-wrap break-words leading-relaxed min-h-[120px]">
                {result.finalResponse}
              </div>
              <div className="font-mono text-xs text-inkMuted truncate">
                HMAC-SHA-256 digest: {result.promptHmacDigest}
              </div>
            </section>
          </div>

          <section className="surface-card p-6 space-y-4">
            <h2 className="text-[15px] font-medium text-inkPrimary">
              Detection and policy decisions ({result.outboundDecisions.length})
            </h2>
            {result.outboundDecisions.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="text-inkMuted border-b border-white/[0.08]">
                    <tr>
                      <th className="py-2.5 pr-4 font-medium">Category</th>
                      <th className="py-2.5 pr-4 font-medium">Action</th>
                      <th className="py-2.5 pr-4 font-medium">Span</th>
                      <th className="py-2.5 pr-4 font-medium">Ordinal / placeholder</th>
                      <th className="py-2.5 pr-4 font-medium">Validation</th>
                      <th className="py-2.5 pr-4 font-medium">Normalisation</th>
                      <th className="py-2.5 font-medium">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {result.outboundDecisions.map((d, idx) => (
                      <tr key={`${d.category}-${d.startOffset}-${idx}`} className="hover:bg-hoverRow transition-colors duration-150">
                        <td className="py-3 pr-4 font-mono text-inkPrimary whitespace-nowrap">{d.category}</td>
                        <td className="py-3 pr-4">
                          <StatusBadge value={d.action} />
                        </td>
                        <td className="py-3 pr-4 font-mono text-inkMuted tabular-nums whitespace-nowrap">
                          [{d.startOffset}, {d.endOffset})
                        </td>
                        <td className="py-3 pr-4 font-mono text-inkSecondary break-all">
                          {d.displayOrdinal ? `${d.displayOrdinal} · ${d.placeholder}` : '—'}
                        </td>
                        <td className="py-3 pr-4 font-mono text-inkMuted">{d.validatorStatus}</td>
                        <td className="py-3 pr-4 font-mono text-inkSecondary">{d.normalizationEvidence}</td>
                        <td className="py-3 text-inkMuted">{d.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-[13px] text-inkMuted">
                No supported sensitive patterns matched. Arbitrary free-text person NER is out of scope.
              </p>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
