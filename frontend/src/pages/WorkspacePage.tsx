import { useEffect, useState, type FormEvent } from 'react';
import { Send } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { GatewayResult, ProviderStatus } from '../api/types';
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
  const [providers, setProviders] = useState<ProviderStatus[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<string>('MOCK_LLM');
  const [useRag, setUseRag] = useState(false);
  const [enableTools, setEnableTools] = useState(false);
  const [result, setResult] = useState<GatewayResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const list = await api.listProviders();
        if (active && list.length > 0) {
          setProviders(list);
          const def = list.find((p) => p.isDefault) ?? list[0];
          setSelectedProvider(def.id);
        }
      } catch {
        // Keep safe offline default label
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!prompt.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.sendPrompt(prompt, {
        provider: selectedProvider,
        useRag,
        enableGovernedTools: enableTools,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to process prompt through gateway.');
    } finally {
      setSubmitting(false);
    }
  }

  const activeProviderMeta = providers.find((p) => p.id === selectedProvider);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">AI workspace</h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Prompts pass through outbound detection, masking, egress verification, and inbound response inspection
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedProvider}
            onChange={(e) => setSelectedProvider(e.target.value)}
            className="field-input h-8 py-1 px-2.5 w-auto font-mono text-xs"
            aria-label="Select AI provider"
          >
            {providers.length > 0 ? (
              providers.map((p) => (
                <option key={p.id} value={p.id} disabled={!p.configured}>
                  {p.id} ({p.isMock ? 'Mock · Offline' : p.configured ? 'Live' : 'Unconfigured'})
                </option>
              ))
            ) : (
              <option value="MOCK_LLM">MOCK_LLM (Mock · Offline)</option>
            )}
          </select>
          <span className="font-mono text-xs text-inkMuted flex items-center gap-1.5">
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                activeProviderMeta && !activeProviderMeta.isMock ? 'bg-semCaution' : 'bg-semPositive'
              }`}
              aria-hidden="true"
            />
            <span>{activeProviderMeta?.defaultModel ?? 'mock-offline-v1'}</span>
          </span>
        </div>
      </header>

      <section className="surface-card p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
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
          <div className="flex flex-wrap items-center gap-4 text-xs text-inkSecondary">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={useRag}
                onChange={(e) => setUseRag(e.target.checked)}
                className="accent-[#5b93e6]"
              />
              <span>Attach RAG context</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enableTools}
                onChange={(e) => setEnableTools(e.target.checked)}
                className="accent-[#5b93e6]"
              />
              <span>Governed tools</span>
            </label>
          </div>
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
          <div className="surface-card p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-3">
              <StatusBadge value={result.verdict} />
              <span className="tag-neutral font-mono">
                {result.providerMode} · {result.isMock === false ? 'LIVE' : 'MOCK'}
              </span>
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
              <div className="flex flex-wrap justify-between gap-2 font-mono text-xs text-inkMuted">
                <span className="truncate">HMAC-SHA-256: {result.promptHmacDigest}</span>
                {result.stageTimings && (
                  <span className="tabular-nums">
                    pol {result.stageTimings.policyMs.toFixed(2)}ms · tok {result.stageTimings.tokenizationMs.toFixed(2)}ms · eg {result.stageTimings.egressMs.toFixed(2)}ms
                  </span>
                )}
              </div>
            </section>
          </div>

          {result.ragSources && result.ragSources.length > 0 && (
            <section className="surface-card p-5 space-y-2">
              <h2 className="text-sm font-medium text-inkPrimary">Retrieved RAG sources ({result.ragSources.length})</h2>
              <div className="flex flex-wrap gap-2">
                {result.ragSources.map((s) => (
                  <span key={`${s.documentId}-${s.chunkIndex}`} className="tag-neutral font-mono text-[11px]">
                    {s.title}#{s.chunkIndex} ({s.score.toFixed(2)})
                    {s.injectionSuspected ? ' · injection-flagged' : ''}
                  </span>
                ))}
              </div>
            </section>
          )}

          {result.toolDecisions && result.toolDecisions.length > 0 && (
            <section className="surface-card p-5 space-y-2">
              <h2 className="text-sm font-medium text-inkPrimary">Governed tool decisions</h2>
              <div className="space-y-1.5 font-mono text-xs">
                {result.toolDecisions.map((td, idx) => (
                  <div key={`${td.toolName}-${idx}`} className="flex flex-wrap justify-between gap-2 bg-rail border border-white/[0.08] rounded-lg px-3 py-2">
                    <span className="text-inkPrimary">{td.toolName}</span>
                    <span className={td.allowed ? 'text-semPositive' : 'text-semNegative'}>
                      {td.status} — {td.reason}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}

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
                No supported sensitive patterns matched. Context-gated heuristics are not full ML NER.
              </p>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
