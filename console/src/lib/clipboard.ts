/**
 * Copies `text` from a click on `near`. Browsers offer the clipboard API only over https and on localhost, and a console
 * is often opened at http://<host>:18090, so there the text is selected and copied as a reader would do it. The selection
 * is made beside `near` because an open dialog takes the focus back from anything outside it.
 */
export async function copyText(text: string, near: HTMLElement) {
  if (window.isSecureContext) return navigator.clipboard.writeText(text);
  const field = document.createElement("textarea");
  field.value = text;
  field.readOnly = true;
  field.className = "sr-only";
  near.after(field);
  field.select();
  const copied = document.execCommand("copy");
  field.remove();
  near.focus();
  if (!copied) throw new Error("The browser refused to copy.");
}
