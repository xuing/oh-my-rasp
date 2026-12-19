import { Dialog as D } from "radix-ui";
import { type ComponentProps, useRef } from "react";
import { overlayContent } from "./overlay";

/**
 * The content of every modal surface (a dialog, a sheet, the navigation drawer, the command menu). They differ in
 * layout only; here they share being announced as modal, taking focus in on open and giving it back on close, and a
 * form inside submitting only itself.
 */
function Content(props: ComponentProps<typeof D.Content>) {
  const opener = useRef<HTMLElement | null>(null);
  return <D.Content {...props} {...overlayContent(opener)} aria-modal />;
}

/** Radix's dialog parts with the content that keeps the modal contract. Nothing else in the app imports them from Radix. */
export const Modal = { Root: D.Root, Portal: D.Portal, Overlay: D.Overlay, Title: D.Title, Description: D.Description, Close: D.Close, Content };
