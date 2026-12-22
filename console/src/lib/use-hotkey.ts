import { useEffect, useEffectEvent } from "react";

/** Calls `handler` on ⌘/Ctrl + `key`, wherever focus is. */
export function useModKey(key: string, handler: () => void) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === key) {
        event.preventDefault();
        handler();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [key, handler]);
}

/** Calls the handler of a plain letter key, except while something is being typed or a dialog on top has the page. */
export function useLetterKeys(handlers: Readonly<Record<string, (() => void) | undefined>>) {
  const onKey = useEffectEvent((event: KeyboardEvent) => {
    if (event.metaKey || event.ctrlKey || event.altKey || event.defaultPrevented) return;
    const target = event.target;
    if (target instanceof Element && target.closest("input, textarea, select, [contenteditable=true], [role=menu], [role=listbox]")) return;
    if (document.querySelectorAll("[role=dialog][data-state=open], [role=alertdialog][data-state=open]").length > 1) return;
    handlers[event.key.toLowerCase()]?.();
  });
  useEffect(() => {
    const listener = (event: KeyboardEvent) => onKey(event);
    window.addEventListener("keydown", listener);
    return () => window.removeEventListener("keydown", listener);
  }, []);
}
