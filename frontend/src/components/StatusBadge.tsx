interface Props {
  value: string;
  label?: string;
}

/**
 * Quiet semantic status badge on the graphite ramp using a single 6px dot
 * rather than loud colored pills or icons.
 */
export function StatusBadge({ value, label }: Props) {
  const upper = value.toUpperCase();
  const display = label ?? toSentenceLabel(upper);

  let cls = 'tag-neutral';
  let dot = 'bg-inkMuted';

  if (upper === 'ALLOW' || upper === 'PASS') {
    cls = 'tag-positive';
    dot = 'bg-semPositive';
  } else if (upper === 'MASK' || upper === 'RESTORED' || upper.includes('EXPOSURE')) {
    cls = 'tag-caution';
    dot = 'bg-semCaution';
  } else if (upper === 'BLOCK' || upper === 'FAIL' || upper === 'ERROR' || upper === 'REJECTED_INVALID') {
    cls = 'tag-negative';
    dot = 'bg-semNegative';
  }

  return (
    <span className={cls}>
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dot}`} aria-hidden="true" />
      <span>{display}</span>
    </span>
  );
}

function toSentenceLabel(upper: string): string {
  switch (upper) {
    case 'ALLOW':
      return 'Allow';
    case 'MASK':
      return 'Mask';
    case 'BLOCK':
      return 'Block';
    case 'PASS':
      return 'Pass';
    case 'FAIL':
      return 'Fail';
    case 'ERROR':
      return 'Error';
    case 'RESTORED':
      return 'Restored';
    case 'REJECTED_INVALID':
      return 'Rejected';
    default:
      return upper.charAt(0) + upper.slice(1).toLowerCase().replace(/_/g, ' ');
  }
}
