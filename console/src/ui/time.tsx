import { useSyncExternalStore } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Tooltip } from "./controls";

// One shared clock for every relative timestamp on the page, ticking every
// 15 seconds, instead of a timer per cell.
let now = Date.now();
const listeners = new Set<() => void>();
let timer: ReturnType<typeof setInterval> | undefined;

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (!timer) {
    timer = setInterval(() => {
      now = Date.now();
      listeners.forEach((l) => l());
    }, 15_000);
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer) {
      clearInterval(timer);
      timer = undefined;
    }
  };
}

export function useNow(): Date {
  return new Date(useSyncExternalStore(subscribe, () => now));
}

/** "3 minutes ago", with the full local date, time and zone on hover. */
export function RelativeTime({ value, className }: { value: string; className?: string }) {
  const { fmt } = useI18n();
  const current = useNow();
  return (
    <Tooltip content={fmt.dateTimeFull(value)}>
      <time dateTime={value} className={cn("whitespace-nowrap", className)}>
        {fmt.relative(value, current)}
      </time>
    </Tooltip>
  );
}

/** When an event happened, in a list: "03:40:12" today, "Dec 21, 03:40:12" before; how long ago on hover. */
export function Moment({ value, className }: { value: string; className?: string }) {
  const { fmt } = useI18n();
  const current = useNow();
  return (
    <Tooltip content={`${fmt.dateTimeFull(value)} · ${fmt.relative(value, current)}`}>
      <time dateTime={value} className={cn("whitespace-nowrap tnum", className)}>
        {fmt.moment(value, current)}
      </time>
    </Tooltip>
  );
}

/** When an event happened, on its own: exact to the second, with its zone and how long ago that is. */
export function ExactTime({ value }: { value: string }) {
  const { fmt } = useI18n();
  const current = useNow();
  return (
    <span className="flex flex-wrap items-baseline gap-x-2">
      <time dateTime={value} className="tnum">
        {fmt.dateTimeExact(value)}
      </time>
      <span className="text-xs text-fg-subtle">{fmt.relative(value, current)}</span>
    </span>
  );
}

export function DateTime({ value, className }: { value: string; className?: string }) {
  const { fmt } = useI18n();
  return (
    <Tooltip content={fmt.dateTimeFull(value)}>
      <time dateTime={value} className={cn("whitespace-nowrap tnum", className)}>
        {fmt.dateTime(value)}
      </time>
    </Tooltip>
  );
}
