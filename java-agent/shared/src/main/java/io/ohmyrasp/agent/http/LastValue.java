package io.ohmyrasp.agent.http;

/**
 * The last value in a body, as far as it was read. A program may work on the beginning of a long body before it reads the
 * rest. What it reads next means nothing without the beginning of that value, because a quote may open a value or close
 * one.
 */
final class LastValue {
  // What a body is written in, as its first letter says.
  private static final int UNKNOWN = 0;
  private static final int QUOTES = 1;
  private static final int TAGS = 2;
  private static final int FIELDS = 3;
  private static final int LINES = 4;

  private final boolean isForm;
  private int language;
  private int read;
  private int begin;
  private int finished;
  /** The letter that opened what is still open: a quote, a tag, or in one a comment or a part that is taken as it is. */
  private int inside;

  LastValue(int kind) {
    isForm = kind == RequestBody.FORM;
  }

  /** Where it begins. */
  int begin() {
    return begin;
  }

  /** Up to where everything is finished. */
  int finished() {
    return finished;
  }

  /**
   * Reads on until {@code size}.
   *
   * @param bytes the body when it is there as bytes, of which each stands for a letter when it is below 128
   * @param chars the body when it is there as characters, or null
   */
  void read(byte[] bytes, char[] chars, int size) {
    for (; read < size; read++) {
      int c = chars == null ? bytes[read] : chars[read];
      if (language == UNKNOWN) language = language(c);
      if (language == QUOTES) readQuoted(c);
      else if (language == TAGS) readMarkup(c, bytes, chars);
      else if (c == (language == FIELDS ? '&' : '\n')) finished = begin = read + 1;
    }
  }

  private void readQuoted(int c) {
    if (c == '\\' && inside == '"') read++;
    // A value ends with its line at the latest. So a quote too many does no harm behind that line.
    if (c == '\n') inside = 0;
    if (c != '"') return;
    inside ^= '"';
    if (inside == '"') begin = read;
    else finished = read + 1;
  }

  private void readMarkup(int c, byte[] bytes, char[] chars) {
    if (inside == 0 && c == '<') {
      finished = begin = read;
      inside = c;
    } else if (inside == '<' && (c == '"' || c == '\'' || c == '-' && endsWith("<!--", bytes, chars) || c == '[' && endsWith("<![CDATA[", bytes, chars))) {
      inside = c;
    } else if (c == inside && c != '-' && c != '[') {
      inside = '<';
    } else if (c == '>' && (inside == '<' || inside == '-' && endsWith("-->", bytes, chars) || inside == '[' && endsWith("]]>", bytes, chars))) {
      finished = read + 1;
      inside = 0;
    }
  }

  private int language(int c) {
    if (c == '{' || c == '[' || c == '"') return QUOTES;
    if (c == '<') return TAGS;
    // Before the first letter there may be blanks and a mark that says how the text is encoded.
    if (c <= ' ' || c == '\uFEFF') return UNKNOWN;
    return isForm ? FIELDS : LINES;
  }

  private boolean endsWith(String text, byte[] bytes, char[] chars) {
    int from = read + 1 - text.length();
    if (from < 0) return false;
    for (int i = 0; i < text.length(); i++) if ((chars == null ? bytes[from + i] : chars[from + i]) != text.charAt(i)) return false;
    return true;
  }
}
