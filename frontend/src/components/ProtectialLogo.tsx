interface LogoProps {
  size?: number;
  variant?: 'mark' | 'lockup';
  subtitle?: string;
}

/**
 * Protectial architectural shield crest with an unmistakable geometric P + T monogram.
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
      <path
        d="M8.5 3H31.5L37 8.5V24.5L20 37L3 24.5V8.5L8.5 3Z"
        fill="#19191b"
        stroke="rgba(237,237,237,0.88)"
        strokeWidth="1.6"
        strokeLinejoin="miter"
      />
      <path
        d="M10.2 6.2H29.8L33.8 10.2V22.8L20 32.8L6.2 22.8V10.2L10.2 6.2Z"
        stroke="rgba(237,237,237,0.14)"
        strokeWidth="1"
      />
      {/* Closed geometric P */}
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M10.5 12H17.2C19.2 12 20.5 13.3 20.5 15.6C20.5 17.9 19.2 19.2 17.2 19.2H13.5V25.5H10.5V12ZM13.5 14.5V16.7H16.6C17.3 16.7 17.7 16.3 17.7 15.6C17.7 14.9 17.3 14.5 16.6 14.5H13.5Z"
        fill="#ededed"
      />
      {/* Crisp geometric T */}
      <path d="M21.8 12H29.5V14.7H27.15V25.5H24.15V14.7H21.8V12Z" fill="#ededed" />
      <rect x="19.2" y="27.2" width="1.6" height="1.6" fill="#5b93e6" />
    </svg>
  );

  if (variant === 'mark') {
    return emblem;
  }

  return (
    <div className="flex items-center gap-3 min-w-0">
      {emblem}
      <div className="min-w-0">
        <div className="text-[15px] leading-none font-semibold tracking-[-0.015em] text-inkPrimary truncate">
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
