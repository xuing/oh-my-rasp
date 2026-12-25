package io.ohmyrasp.agent.core;

/**
 * Content that is being interpreted or rebuilt right now.
 *
 * @param text what is being interpreted, or null when it cannot be shown
 * @param outside whether a request brought it. Then whatever it decides, the request decides.
 * @param by who sent that request, when it came earlier. Null when it is the one being served.
 */
public record Content(Kind kind, String text, boolean outside, Request.Caller by) {
  public Content(Kind kind, String text, boolean outside) {
    this(kind, text, outside, null);
  }

  Author author() {
    return outside ? Author.OUTSIDE : Author.CONTENT;
  }

  public enum Kind {
    /** A programming language. Running code is what it is for. */
    SCRIPT,
    /** An expression or a template. It computes values and text; running programs is not what it is for. */
    EXPRESSION,
    /** An object graph being rebuilt from bytes or text. */
    OBJECTS,
    /** A structured document, such as XML. */
    DOCUMENT,
    /** An archive being unpacked; the text is the name of the current entry. */
    ARCHIVE
  }
}
