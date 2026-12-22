import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";

/** The radar mark from favicon.svg, drawn in the theme's accent so it follows light and dark. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden className={cn("size-7 shrink-0", className)}>
      <rect width="32" height="32" rx="7" className="fill-[oklch(0.17_0.01_265)]" />
      <rect x="0.5" y="0.5" width="31" height="31" rx="6.5" fill="none" className="stroke-accent" strokeOpacity="0.35" />
      <g className="stroke-accent" fill="none" strokeWidth="1.6">
        <circle cx="16" cy="16" r="9" />
        <circle cx="16" cy="16" r="4.5" strokeOpacity="0.7" />
      </g>
      <path d="M16 16 L23 11" className="stroke-accent" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="16" cy="16" r="1.6" className="fill-accent" />
    </svg>
  );
}

export function Brand({ className }: { className?: string }) {
  const { t } = useI18n();
  return (
    <span className={cn("flex items-center gap-2.5 font-semibold tracking-tight text-fg", className)}>
      <BrandMark />
      {t.product}
    </span>
  );
}
