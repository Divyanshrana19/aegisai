import { ArrowRight, CheckCircle2, Cpu, Lock, ShieldAlert, ShieldCheck, ScanSearch, Scale } from 'lucide-react';
import type { GatewayResult } from '../api/types';
import { formatMs } from '../lib/format';

interface Props {
  result: GatewayResult;
}

interface StageItem {
  key: string;
  label: string;
  detail: string;
  state: 'ok' | 'caution' | 'blocked' | 'skipped';
  icon: React.ReactNode;
}

/**
 * Signature AegisAI instrumentation strip showing the real execution outcome
 * of a request passing through every privacy boundary.
 */
export function PrivacyPipeline({ result }: Props) {
  const t = result.stageTimings;
  const blocked = result.verdict === 'BLOCK';
  const errored = result.verdict === 'ERROR';

  const stages: StageItem[] = [
    {
      key: 'detect',
      label: 'Detection',
      detail: t ? formatMs(t.detectionMs) : `${result.detectorLatencyMs} ms`,
      state: result.outboundDecisions.length > 0 ? 'caution' : 'ok',
      icon: <ScanSearch className="w-4 h-4" strokeWidth={1.5} />,
    },
    {
      key: 'policy',
      label: 'Policy',
      detail: t ? formatMs(t.policyMs) : `${result.verdict}`,
      state: blocked ? 'blocked' : errored ? 'blocked' : result.tokenisedCount > 0 ? 'caution' : 'ok',
      icon: <Scale className="w-4 h-4" strokeWidth={1.5} />,
    },
    {
      key: 'mask',
      label: 'Masking',
      detail: blocked ? 'Halted' : `${result.tokenisedCount} tokenized`,
      state: blocked ? 'skipped' : result.tokenisedCount > 0 ? 'caution' : 'ok',
      icon: <Lock className="w-4 h-4" strokeWidth={1.5} />,
    },
    {
      key: 'egress',
      label: 'Egress check',
      detail: result.egressPassed ? 'Clean' : blocked ? 'Skipped' : 'Halted',
      state: blocked ? 'skipped' : result.egressPassed ? 'ok' : 'blocked',
      icon: result.egressPassed ? (
        <ShieldCheck className="w-4 h-4" strokeWidth={1.5} />
      ) : (
        <ShieldAlert className="w-4 h-4" strokeWidth={1.5} />
      ),
    },
    {
      key: 'provider',
      label: 'Provider',
      detail: result.providerInvoked
        ? t
          ? formatMs(t.providerMs)
          : 'Invoked'
        : '0 calls',
      state: result.providerInvoked ? (errored ? 'blocked' : 'ok') : 'skipped',
      icon: <Cpu className="w-4 h-4" strokeWidth={1.5} />,
    },
    {
      key: 'response',
      label: 'Response guard',
      detail: result.providerInvoked
        ? result.responseLeaksCaught > 0
          ? `${result.responseLeaksCaught} caught`
          : t
            ? formatMs(t.responseGuardMs)
            : 'Clean'
        : 'Skipped',
      state: !result.providerInvoked
        ? 'skipped'
        : result.responseLeaksCaught > 0
          ? 'caution'
          : result.responseStatus === 'RESPONSE_BLOCKED_BY_POLICY'
            ? 'blocked'
            : 'ok',
      icon: <CheckCircle2 className="w-4 h-4" strokeWidth={1.5} />,
    },
  ];

  const toneClass: Record<StageItem['state'], string> = {
    ok: 'border-semPositive/25 bg-semPositive/[0.06] text-[#6dd4a1]',
    caution: 'border-semCaution/30 bg-semCaution/[0.07] text-[#e6b968]',
    blocked: 'border-semNegative/35 bg-semNegative/[0.08] text-[#f08083]',
    skipped: 'border-white/[0.08] bg-rail text-inkMuted',
  };

  return (
    <div
      className="surface-card p-4 overflow-x-auto"
      role="region"
      aria-label="Privacy enforcement pipeline"
    >
      <div className="flex items-center justify-between gap-3 mb-3 min-w-[640px]">
        <span className="text-xs font-medium text-inkSecondary">Request pipeline</span>
        <span className="font-mono text-xs text-inkMuted tabular-nums">
          Total {t ? formatMs(t.totalMs) : `${result.endToEndLatencyMs} ms`}
        </span>
      </div>
      <ol className="flex items-center gap-2 min-w-[640px]">
        {stages.map((st, idx) => (
          <li key={st.key} className="flex items-center gap-2 flex-1 min-w-0">
            <div className={`flex-1 min-w-0 rounded-lg border px-3 py-2.5 flex items-center gap-2.5 ${toneClass[st.state]}`}>
              <span className="shrink-0">{st.icon}</span>
              <div className="min-w-0">
                <div className="text-xs font-medium text-inkPrimary truncate">{st.label}</div>
                <div className="font-mono text-[11px] tabular-nums truncate opacity-90">{st.detail}</div>
              </div>
            </div>
            {idx < stages.length - 1 && (
              <ArrowRight className="w-3.5 h-3.5 text-inkMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
            )}
          </li>
        ))}
      </ol>
    </div>
  );
}
