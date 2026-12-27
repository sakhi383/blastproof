interface LogoProps {
  className?: string;
}

export function Logo({ className = "" }: LogoProps) {
  return (
    <div className={`inline-flex shrink-0 items-center gap-2 whitespace-nowrap select-none ${className}`}>
      <svg
        width="20"
        height="20"
        viewBox="0 0 24 24"
        fill="none"
        aria-hidden="true"
        className="shrink-0"
      >
        <rect x="6" y="3" width="3.5" height="18" rx="1" fill="#edf0f5" />
        <rect x="14.5" y="3" width="3.5" height="18" rx="1" fill="#9ba3b2" />
        <line
          x1="3.5"
          y1="16.5"
          x2="20.5"
          y2="7.5"
          stroke="#e09b3d"
          strokeWidth="2.4"
          strokeLinecap="round"
        />
      </svg>
      <span className="font-sans text-[15px] font-semibold tracking-[-0.02em] text-[#edf0f5]">
        BlastProof
      </span>
    </div>
  );
}
