export function formatStatusLabel(raw: string): string {
  const upper = raw.toUpperCase();
  const map: Record<string, string> = {
    ALLOW: 'Allow',
    MASK: 'Mask',
    BLOCK: 'Block',
    PASS: 'Pass',
    FAIL: 'Fail',
    ERROR: 'Error',
    RESTORED: 'Restored',
    NOT_INVOKED: 'Not invoked',
    BLOCKED_PRE_PROVIDER: 'Blocked pre-provider',
    BLOCKED_PRE_EMBEDDING: 'Blocked pre-embedding',
    EGRESS_VERIFIED_CLEAN: 'Verified clean',
    POLICY_PERMITTED_ALLOW: 'Policy allowed raw',
    EGRESS_BLOCKED_ORIGINAL_SURVIVED: 'Original value survived',
    EGRESS_BLOCKED_RESIDUAL_ENTITY: 'Residual entity blocked',
    PROVIDER_ERROR: 'Provider error',
    PROVIDER_UNAVAILABLE: 'Provider unavailable',
    FAIL_CLOSED_ERROR: 'Fail-closed error',
    RESPONSE_INSPECTED_CLEAN: 'Inspected clean',
    RESPONSE_INSPECTED_AND_RESTORED: 'Inspected & restored',
    RESPONSE_MASKED_LEAK_CAUGHT: 'Leak masked',
    RESPONSE_BLOCKED_BY_POLICY: 'Blocked by policy',
    RESPONSE_UNRESOLVED_PLACEHOLDERS: 'Unresolved tokens',
    RESPONSE_REJECTED_SIZE_LIMIT: 'Size limit exceeded',
    RESPONSE_GUARD_FAILURE: 'Guard failed safe',
    RESPONSE_EMPTY: 'Empty response',
    MOCK_LLM: 'MockLLM',
    GEMINI: 'Gemini',
    OPENAI: 'OpenAI',
    LOCAL_HASH: 'Local hash',
    EXECUTED_ALLOWED: 'Allowed & executed',
    EXECUTED_MASKED: 'Executed (redacted)',
    REJECTED_UNKNOWN_TOOL: 'Unknown tool rejected',
    REJECTED_INVALID_ARGUMENTS: 'Invalid arguments',
    REJECTED_SENSITIVE_ARGUMENTS: 'Sensitive arguments blocked',
    REJECTED_SENSITIVE_OUTPUT: 'Sensitive output withheld',
    REJECTED_UNAUTHORIZED_ROLE: 'Unauthorized role',
    REJECTED_REQUEST_BLOCKED: 'Skipped (blocked request)',
    REJECTED_SERIALIZATION_FAILURE: 'Serialization failed',
    REJECTED_INSPECTION_FAILURE: 'Inspection failed closed',
    REJECTED_EGRESS_FAILURE: 'Egress re-check failed',
    MASKED_PROVIDER_BOUND_PAYLOAD: 'Masked outbound payload',
    OUTBOUND_POLICY_BLOCK: 'Outbound policy block',
    OUTBOUND_AND_RESTORATION: 'Outbound & restoration',
    RESPONSE_BOUNDARY: 'Response boundary',
    NORMALIZATION_EVASION: 'Normalisation evasion',
    EPHEMERAL_STARTUP: 'Ephemeral startup key',
    CONFIGURED: 'Configured key',
    PAN_FORMAT_VALID: 'PAN format valid',
    UPI_HANDLE_VALID: 'UPI handle valid',
    VERHOEFF_VALID: 'Verhoeff valid',
    LUHN_VALID: 'Luhn valid',
    EMAIL_FORMAT_VALID: 'Email format valid',
    IFSC_FORMAT_VALID: 'IFSC format valid',
    NONE: 'None',
  };
  if (map[upper]) return map[upper];
  const lower = raw.replace(/_/g, ' ').toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}

export function formatMs(val: number | undefined | null): string {
  if (val === undefined || val === null || Number.isNaN(val)) return '—';
  return val < 10 ? `${val.toFixed(2)} ms` : `${val.toFixed(1)} ms`;
}

export function formatProviderLabel(id: string, isMock: boolean, configured: boolean): string {
  const base = id === 'MOCK_LLM' ? 'MockLLM' : id === 'GEMINI' ? 'Gemini' : id === 'OPENAI' ? 'OpenAI' : id;
  if (isMock) return `${base} (offline mock)`;
  return configured ? `${base} (live)` : `${base} (unconfigured)`;
}

export function formatBoundaryLabel(raw: string): string {
  return formatStatusLabel(raw);
}
