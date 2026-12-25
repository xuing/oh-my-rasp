package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;

/** What the path of a web address hides from somebody who compares its text. */
final class WebPath {
  /** Endings of files that a login usually leaves open to everybody. */
  private static final List<String> OPEN = List.of(
      ".css", ".js", ".map", ".json", ".xml", ".txt", ".pdf", ".htm", ".html", ".jsp", ".swf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg",
      ".webp", ".woff", ".woff2", ".ttf", ".eot");

  private WebPath() {}

  /**
   * Whether a login may take {@code path} for one page while the server serves another. Every server has its own way to
   * decode a path and to drop segments of dots, control characters and what follows a semicolon. Whoever asks for a page
   * has no use for any of this: the standard for web addresses tells the client to resolve segments of dots itself.
   */
  static boolean isAmbiguous(String path) {
    if (endsInParameter(path)) return true;
    String text = path;
    for (int round = 0; round < 4; round++) {
      if (hasSegmentOfDots(text)) return true;
      String decoded = decode(text);
      if (decoded.equals(text)) return false;
      for (int i = 0; i < decoded.length(); i++) if (decoded.charAt(i) < ' ' || decoded.charAt(i) == 127) return true;
      text = decoded;
    }
    return true;
  }

  /** Whether a parameter behind a semicolon makes the path end like a file that is open to everybody, as in {@code /admin;.js}. */
  static boolean endsInParameter(String path) {
    int parameter = path.indexOf(';', path.lastIndexOf('/') + 1);
    if (parameter < 0) return false;
    String end = path.substring(parameter).toLowerCase(Locale.ROOT);
    for (String suffix : OPEN) if (end.endsWith(suffix)) return true;
    return false;
  }

  private static boolean hasSegmentOfDots(String path) {
    int from = 0;
    for (int at = 0; at <= path.length(); at++) {
      if (at < path.length() && path.charAt(at) != '/' && path.charAt(at) != '\\') continue;
      int end = path.indexOf(';', from);
      if (end < 0 || end > at) end = at;
      if (end - from == 1 && path.charAt(from) == '.' || end - from == 2 && path.startsWith("..", from)) return true;
      from = at + 1;
    }
    return false;
  }

  /** Decodes once, as the most forgiving of all servers would: {@code %2e}, {@code %u002e} and {@code %c0%ae} are all a dot. */
  static String decode(String path) {
    if (path.indexOf('%') < 0) return path;
    var decoded = new StringBuilder(path.length());
    for (int at = 0; at < path.length(); ) {
      int wide = path.startsWith("%u", at) || path.startsWith("%U", at) ? hex(path, at + 2, 4) : -1;
      int value = path.charAt(at) == '%' ? hex(path, at + 1, 2) : -1;
      if (wide >= 0) {
        decoded.append((char) wide);
        at += 6;
      } else if ((value == 0xC0 || value == 0xC1) && path.startsWith("%", at + 3) && hex(path, at + 4, 2) >= 0x80) {
        // A character that fits in one byte, written in two. That is not allowed, and some servers decode it.
        decoded.append((char) ((value & 0x1F) << 6 | hex(path, at + 4, 2) & 0x3F));
        at += 6;
      } else if (value >= 0) {
        decoded.append((char) value);
        at += 3;
      } else if (path.charAt(at) == '%' && at + 2 < path.length() && ("./\\;".indexOf(careless(path, at + 1)) >= 0)) {
        decoded.append((char) careless(path, at + 1));
        at += 3;
      } else {
        decoded.append(path.charAt(at++));
      }
    }
    return decoded.toString();
  }

  /** What two characters stand for when nobody checks that they are digits. Jetty took {@code %2>} for a dot for years. */
  private static int careless(String text, int from) {
    int high = text.charAt(from);
    int low = text.charAt(from + 1);
    return ((high & 31) + (high >> 6) * 25 - 16) * 16 + (low & 31) + (low >> 6) * 25 - 16 & 255;
  }

  private static int hex(String text, int from, int digits) {
    if (from + digits > text.length()) return -1;
    int value = 0;
    for (int at = from; at < from + digits; at++) {
      int digit = Character.digit(text.charAt(at), 16);
      if (digit < 0) return -1;
      value = value << 4 | digit;
    }
    return value;
  }
}
