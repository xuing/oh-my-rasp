package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;

/** What the path of a web address hides from somebody who compares its text. */
final class WebPath {
  /** Endings of files that a login usually leaves open to everybody. */
  private static final List<String> OPEN = List.of(
      ".css", ".js", ".map", ".json", ".xml", ".txt", ".pdf", ".htm", ".html", ".jsp", ".swf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg",
      ".webp", ".woff", ".woff2", ".ttf", ".eot", ".wadl");

  private WebPath() {}

  /**
   * Whether a login may take {@code path} for one page while the server serves another. Every server has its own way to
   * decode a path and to drop segments of dots, control characters and what follows a semicolon. Whoever asks for a page
   * has no use for any of this: the standard for web addresses tells the client to resolve segments of dots itself.
   */
  static boolean isAmbiguous(String path) {
    if (endsInParameter(path)) return true;
    // Nobody writes a letter that way, unless somebody who looks for a word is not to find it.
    for (int at = path.indexOf('%'); at >= 0; at = path.indexOf('%', at + 1)) {
      int letter = path.regionMatches(true, at, "%u", 0, 2) ? Decoded.hex(path, at + 2, 4) : Decoded.hex(path, at + 1, 2);
      if (letter < 128 && Character.isLetterOrDigit(letter)) return true;
    }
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
    // A parameter has a name.
    return end.startsWith(";.");
  }

  /** Whether there is a step up or down, or one that some take for the name behind two dots and others do not. */
  private static boolean hasSegmentOfDots(String path) {
    int from = 0;
    int parameter = path.indexOf(';');
    for (int at = 0; at <= path.length(); at++) {
      if (at < path.length() && path.charAt(at) != '/' && path.charAt(at) != '\\') continue;
      if (parameter >= 0 && parameter < from) parameter = path.indexOf(';', from);
      int end = parameter < 0 || parameter > at ? at : parameter;
      if (end - from == 1 && path.charAt(from) == '.' || path.startsWith("..", from) && (end - from == 2 || path.charAt(from + 2) != '.')) return true;
      from = at + 1;
    }
    return false;
  }

  /** Decodes once, as the most forgiving of all servers would: {@code %2e}, {@code %u002e} and {@code %c0%ae} are all a dot. */
  static String decode(String path) {
    if (path.indexOf('%') < 0) return path;
    var decoded = new StringBuilder(path.length());
    for (int at = 0; at < path.length(); ) {
      int wide = path.regionMatches(true, at, "%u", 0, 2) ? Decoded.hex(path, at + 2, 4) : -1;
      int octet = Decoded.octet(path, at);
      // To somebody who does not look whether they are digits, any two characters mean something.
      if (Decoded.hex(path, at + 1, 2) < 0 && "./\\;".indexOf(octet) < 0) octet = -1;
      // A character that fits in one byte, written in two. That is not allowed, and some servers decode it.
      int second = octet == 0xC0 || octet == 0xC1 ? Decoded.octet(path, at + 3) : -1;
      if (second >= 0x80) wide = (octet & 0x1F) << 6 | second & 0x3F;
      decoded.append(wide >= 0 ? (char) wide : octet >= 0 ? (char) octet : path.charAt(at));
      at += wide >= 0 ? 6 : octet >= 0 ? 3 : 1;
    }
    return decoded.toString();
  }
}
