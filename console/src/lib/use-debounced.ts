import { useEffect, useRef, useState } from "react";

/**
 * Local text that reports to `onCommit` after typing pauses, and follows `value` when it changes from outside. `flush`
 * reports pending text at once, for when the person is done typing before the pause ends.
 */
export function useDebouncedText(value: string, onCommit: (next: string) => void, delay = 300) {
  const [text, setText] = useState(value);
  const [seen, setSeen] = useState(value);
  if (value !== seen) {
    setSeen(value);
    setText(value);
  }
  const commit = useRef(onCommit);
  useEffect(() => void (commit.current = onCommit));
  useEffect(() => {
    if (text === value) return;
    const timer = window.setTimeout(() => commit.current(text), delay);
    return () => window.clearTimeout(timer);
  }, [text, value, delay]);
  const flush = () => {
    if (text !== value) commit.current(text);
  };
  return [text, setText, flush] as const;
}

/**
 * `value` once it has stopped changing for `delay` ms, compared by content (JSON), so an object rebuilt on every
 * render does not restart the timer. `settled` is false while a newer value waits.
 */
export function useDebounced<T>(value: T, delay = 300): { value: T; settled: boolean } {
  const key = JSON.stringify(value) ?? "";
  const [current, setCurrent] = useState({ key, value });
  const latest = useRef(value);
  useEffect(() => void (latest.current = value));
  useEffect(() => {
    if (key === current.key) return;
    const timer = window.setTimeout(() => setCurrent({ key, value: latest.current }), delay);
    return () => window.clearTimeout(timer);
  }, [key, current.key, delay]);
  return { value: current.value, settled: key === current.key };
}
