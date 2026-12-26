interface Props {
  id?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  showLabel?: boolean;
  disabled?: boolean;
}

/**
 * Accessible dark-theme toggle switch matching the graphite control plane.
 */
export function ToggleSwitch({ id, checked, onChange, label, showLabel = true, disabled = false }: Props) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`inline-flex items-center gap-2 min-h-[36px] lg:min-h-[28px] px-1 rounded-md transition-colors disabled:opacity-50 ${
        disabled ? 'cursor-not-allowed' : 'cursor-pointer'
      }`}
    >
      <span
        className={`relative inline-flex h-5 w-9 shrink-0 rounded-full border transition-colors duration-150 ${
          checked
            ? 'bg-accent/25 border-accent/60'
            : 'bg-rail border-white/[0.14]'
        }`}
        aria-hidden="true"
      >
        <span
          className={`pointer-events-none inline-block h-3.5 w-3.5 rounded-full transform transition-transform duration-150 mt-[2px] ${
            checked ? 'translate-x-[18px] bg-accent' : 'translate-x-[2px] bg-inkMuted'
          }`}
        />
      </span>
      {showLabel && (
        <span className={`text-xs ${checked ? 'text-inkPrimary' : 'text-inkSecondary'}`}>{label}</span>
      )}
    </button>
  );
}
