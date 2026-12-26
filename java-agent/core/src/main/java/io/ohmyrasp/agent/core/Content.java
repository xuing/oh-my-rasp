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

  /**
   * Whether {@code piece} of an operation stands in the text. Anybody can send a script of the program along, and that does not
   * say what the script works on.
   */
  boolean holds(String piece) {
    return text != null && new Written(text).all().holds(piece, false);
  }

  /** Whether it is an expression that nobody outside sent, as far as we can see. Most of them stand in configuration files. */
  boolean isConfigured() {
    return kind == Kind.EXPRESSION && !outside && text != null && !text.isBlank();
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
