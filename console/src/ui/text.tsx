import { Check, Copy } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { copyText } from "@/lib/clipboard";
import { cn } from "@/lib/cn";
import { Button } from "./button";
import { Tooltip } from "./controls";

/** Copies `value`; `name` says what it is, so a screen reader can tell two copy buttons apart. */
export function CopyButton({ value, name, className }: { value: string; name: string; className?: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <Tooltip content={copied ? t.common.copied : t.common.copy(name)}>
      <Button
        variant="ghost"
        size="icon-sm"
        className={cn("text-fg-subtle", className)}
        aria-label={t.common.copy(name)}
        onClick={(event) => void copyText(value, event.currentTarget).then(() => setCopied(true))}
      >
        {copied ? <Check className="text-accent-text" /> : <Copy />}
      </Button>
    </Tooltip>
  );
}

/** One line, cut with an ellipsis, full text on hover. Keeps long names from widening tables. */
export function Truncate({ children, title, className }: { children: ReactNode; title?: string; className?: string }) {
  const text = title ?? (typeof children === "string" ? children : undefined);
  return (
    <Tooltip content={text}>
      <span className={cn("block min-w-0 truncate", className)}>{children}</span>
    </Tooltip>
  );
}

/** A link inside running content: one look, so what can be followed is seen without hovering. */
export const linkClass = "text-accent-text underline-offset-2 hover:underline";

/**
 * A host name that keeps what tells it from its neighbours. Hosts of one service share their start and their domain and
 * differ at the end of the first label, so the domain gives way first, then the middle: "payments-api-…od-01".
 */
export function HostName({ children: name, className }: { children: string; className?: string }) {
  const dot = name.search(/\.(?=[^.]*[a-z])/i);
  const label = dot < 0 ? name : name.slice(0, dot);
  const cut = Math.max(0, label.length - 6);
  return (
    <Tooltip content={name}>
      <span className={cn("flex max-w-full min-w-0", className)}>
        <span className="truncate">{label.slice(0, cut)}</span>
        <span className="shrink-0">{label.slice(cut)}</span>
        {dot < 0 ? null : <span className="min-w-0 shrink-[9999] truncate opacity-70">{name.slice(dot)}</span>}
      </span>
    </Tooltip>
  );
}

/** An identifier in mono, truncated at the end, with a copy button when given a `name` for the button to announce. */
export function Identifier({ value, name, className }: { value: string; name?: string; className?: string }) {
  return (
    <span className={cn("inline-flex max-w-full min-w-0 items-center gap-0.5", className)}>
      <Truncate className="font-mono text-xs text-fg-muted">{value}</Truncate>
      {name === undefined ? null : <CopyButton value={value} name={name} className="size-6 shrink-0 [&_svg]:size-3.5" />}
    </span>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-border-strong bg-surface-2 px-1 font-sans text-[0.6875rem] font-medium text-fg-muted">
      {children}
    </kbd>
  );
}

/** A code or payload block with a copy button; wraps long lines instead of widening the page. */
export function CodeBlock({ value, name, className }: { value: string; name: string; className?: string }) {
  return (
    <div className={cn("relative flex max-h-96 min-w-0 flex-col rounded-lg border border-border bg-surface-2", className)}>
      <pre className="min-h-0 overflow-auto p-3 pr-10 font-mono text-xs leading-5 break-all whitespace-pre-wrap text-fg">{value}</pre>
      <CopyButton value={value} name={name} className="absolute top-1.5 right-1.5" />
    </div>
  );
}
