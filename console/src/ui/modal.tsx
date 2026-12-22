import { Dialog as D } from "radix-ui";
import { type ComponentProps, createContext, useContext, useRef } from "react";
import { overlayContent } from "./overlay";

const Open = createContext(false);

function Root({ open, ...props }: ComponentProps<typeof D.Root> & { open: boolean }) {
  return (
    <Open.Provider value={open}>
      <D.Root open={open} {...props} />
    </Open.Provider>
  );
}

/**
 * The content of every modal surface (a dialog, a sheet, the navigation drawer, the command menu). They differ in
 * layout only; here they share being announced as modal, taking focus in on open and giving it back on close, and a
 * form inside submitting only itself. One that is closing is only a picture of itself: a form that was cancelled cannot
 * be sent while it fades out.
 */
function Content({ onPointerDownOutside, onInteractOutside, onFocusOutside, ...props }: ComponentProps<typeof D.Content>) {
  const opener = useRef<HTMLElement | null>(null);
  return (
    <D.Content
      {...props}
      {...overlayContent(opener)}
      inert={!useContext(Open)}
      onPointerDownOutside={notToasts(onPointerDownOutside)}
      onInteractOutside={notToasts(onInteractOutside)}
      onFocusOutside={notToasts(onFocusOutside)}
      aria-modal
    />
  );
}

/**
 * A notification answers for what the person just did, often inside this surface (Undo after moving an event to the bin
 * from its sheet), so using it is not leaving the surface: it neither dismisses it nor counts as outside.
 */
function notToasts<E extends CustomEvent<{ originalEvent: Event }>>(handler: ((event: E) => void) | undefined) {
  return (event: E) => {
    if (event.detail.originalEvent.target instanceof Element && event.detail.originalEvent.target.closest("[data-sonner-toaster]")) {
      event.preventDefault();
      return;
    }
    handler?.(event);
  };
}

/** Radix's dialog parts with the root and the content that keep the modal contract. Nothing else in the app imports them from Radix. */
export const Modal = { Root, Portal: D.Portal, Overlay: D.Overlay, Title: D.Title, Description: D.Description, Close: D.Close, Content };
