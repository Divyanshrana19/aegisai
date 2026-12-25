interface LogoProps {
  size?: number;
  variant?: 'mark' | 'lockup';
  subtitle?: string;
}

/**
 * Protectial corporate emblem featuring a chamfered architectural shield crest
 * and integrated geometric PT monogram.
 */
export function ProtectialLogo({ size = 32, variant = 'lockup', subtitle }: LogoProps) {
  const emblem = (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      {/* Faceted corporate crest */}
      <path
        d="M9 3H31L37 9V25.2L20 37L3 25.2V9L9 3Z"
        fill="#19191b"
        stroke="rgba(237,237,237,0.88)"
        strokeWidth="1.75"
        strokeLinejoin="miter"
      />
      {/* Subtle inner architectural chamfer frame */}
      <path
        d="M10.8 6.5H29.2L33.5 10.8V23.4L20 32.8L6.5 23.4V10.8L10.8 6.5Z"
        stroke="rgba(237,237,237,0.14)"
        strokeWidth="1"
      />
      {/* Interlocking geometric P + T corporate monogram */}
      {/* P vertical stem + upper bowl */}
      <path
        d="M11 12H19.5V15H14.2V17.4H18.4V20.2H14.2V26.2H11V12Z"
        fill="#ededed"
      />
      {/* Precision notch dividing P and T */}
      {/* T roof bar + upright stem */}
      <path
        d="M20.9 12H29V15H26.5V26.2H23.3V15H20.9V12Z"
        fill="#ededed"
      />
      {/* Restrained corporate keyline mark */}
      <rect x="27.2" y="23.6" width="2.4" height="2.6" fill="#5b93e6" />
    </svg>
  );

  if (variant === 'mark') {
    return emblem;
  }

  return (
    <div className="flex items-center gap-3 min-w-0">
      {emblem}
      <div className="min-w-0">
        <div className="text-[16px] leading-none font-semibold tracking-[-0.015em] text-inkPrimary truncate">
          Protectial
        </div>
        {subtitle && (
          <div className="text-[11px] leading-tight text-inkMuted mt-1 truncate">
            {subtitle}
          </div>
        )}
      </div>
    </div>
  );
}
