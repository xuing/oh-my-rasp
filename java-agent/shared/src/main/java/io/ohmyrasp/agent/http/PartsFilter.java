package io.ohmyrasp.agent.http;

/**
 * Goes through a multipart body while the program reads it, and keeps the headers of every part and the beginning of
 * its content. The rest of a large file is left out, so that the parts behind it are still seen. What is kept reads like
 * a multipart body again.
 *
 * <p>Servers disagree about the boundary when a request names several. So a part starts wherever a line starts with two
 * dashes and the next line is a header, which is what every server has to see.
 */
final class PartsFilter {
  /** Bytes kept of the content of one part, and of its headers. */
  static final int CONTENT_KEPT = 1 << 14;
  static final int HEADERS_KEPT = 1 << 13;
  /** The line between two parts is shorter than this, and so is the name of a header. */
  private static final int SHORT = 256;

  // Where in the body we are. From DASH to NAME it is not clear yet whether a part starts here.
  private static final int CONTENT = 0;
  private static final int DASH = 1;
  private static final int LINE = 2;
  private static final int NAME = 3;
  private static final int HEADERS = 4;

  private int place = CONTENT;
  /** Bytes in the current line so far, without a carriage return. */
  private int line;
  /** How many bytes may have been kept before the next part starts. */
  private int limit = CONTENT_KEPT;

  /**
   * Copies what is to be kept of {@code count} bytes to {@code target}, which holds {@code size} bytes and has room for
   * {@code count} more.
   *
   * @return how many bytes it holds now. That may be fewer than before, when a line turns out not to start a part.
   */
  int read(byte[] source, int from, int count, byte[] target, int size) {
    int to = from + count;
    for (int at = from; at < to; at++) {
      if (place == CONTENT && size >= limit && line > 0) while (at + 1 < to && source[at] != '\n') at++;
      byte next = source[at];
      int before = place;
      place = after(next);
      if (place <= DASH) size = Math.min(size, limit);
      // What was cut ended somewhere in a line, and a part starts on a new one.
      if (place == DASH && size == limit) target[size - 1] = '\n';
      if (place == HEADERS && before == NAME) limit = size + HEADERS_KEPT;
      if (size < limit || place >= DASH && place <= NAME) target[size++] = next;
      if (place == CONTENT && before == HEADERS) {
        if (size == limit) target[size - 2] = target[size - 1] = '\n';
        limit = size + CONTENT_KEPT;
      }
      if (next == '\n') line = 0;
      else if (next != '\r') line++;
    }
    return size;
  }

  private int after(byte next) {
    switch (place) {
      case DASH: return next == '-' ? LINE : CONTENT;
      case LINE: return next == '\n' ? NAME : line < SHORT ? LINE : CONTENT;
      case NAME:
        if (line == 0 && next == '-') return DASH;
        if (line > 0 && next == ':') return HEADERS;
        return line < SHORT && isInName(next) ? NAME : CONTENT;
      case HEADERS: return line == 0 && next == '\n' ? CONTENT : HEADERS;
      default: return line == 0 && next == '-' ? DASH : CONTENT;
    }
  }

  private static boolean isInName(int c) {
    return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_';
  }
}
