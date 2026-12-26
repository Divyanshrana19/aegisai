import { formatStatusLabel } from '../lib/format';

interface Props {
  value: string;
  label?: string;
  tone?: 'auto' | 'positive' | 'caution' | 'negative' | 'neutral';
}

/**
 * Quiet semantic status badge on the graphite ramp using a single 6px dot
 * and human-readable sentence-case labels (color is never the only signal).
 */
export function StatusBadge({ value, label, tone = 'auto' }: Props) {
  const upper = value.toUpperCase();
  const display = label ?? formatStatusLabel(upper);

  let cls = 'tag-neutral';
  let dot = 'bg-inkMuted';

  const resolvedTone =
    tone !== 'auto'
      ? tone
      : upper === 'ALLOW' || upper === 'PASS' || upper === 'EXECUTED_ALLOWED'
        ? 'positive'
        : upper === 'MASK' || upper === 'RESTORED' || upper === 'EXECUTED_MASKED' || upper.includes('EXPOSURE')
          ? 'caution'
          : upper === 'BLOCK' || upper === 'FAIL' || upper === 'ERROR' || upper.startsWith('REJECTED')
            ? 'negative'
            : 'neutral';

  if (resolvedTone === 'positive') {
    cls = 'tag-positive';
    dot = 'bg-semPositive';
  } else if (resolvedTone === 'caution') {
    cls = 'tag-caution';
    dot = 'bg-semCaution';
  } else if (resolvedTone === 'negative') {
    cls = 'tag-negative';
    dot = 'bg-semNegative';
  }

  return (
    <span className={cls} title={value}>
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dot}`} aria-hidden="true" />
      <span>{display}</span>
    </span>
  );
}
