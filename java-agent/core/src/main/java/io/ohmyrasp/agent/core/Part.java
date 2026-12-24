package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;

/**
 * A stretch of an operation's text with one author.
 *
 * @param known the author's text that this stretch was found in, or null when the author is unknown
 * @param place where that text came from, or null
 */
public record Part(Author author, int from, int to, String known, String place) {

  /** Shorter common stretches happen by chance. */
  private static final int COMMON = 6;

  /**
   * Splits {@code text} by author. Every character belongs to the longest known text that covers it, because a long
   * match is a better explanation than a short one. When the program and someone else explain a character equally well,
   * the program wrote it: a request that says {@code sh} did not write the {@code sh} in the program's own code.
   *
   * @param stretches whether a stretch counts that is only part of what the author sent. It costs more, so it is for
   *     operations that are rare.
   */
  static List<Part> split(String text, Observation seen, Iterable<String> literals, boolean stretches) {
    var known = new Part[text.length()];
    if (seen.request() instanceof Request request) {
      for (Request.Input input : request.inputs()) cover(known, text, input.text(), Author.OUTSIDE, input.place(), stretches);
    }
    if (seen.content() instanceof Content content && content.text() != null) {
      cover(known, text, content.text(), Author.CONTENT, null, stretches);
    }
    for (String literal : literals) cover(known, text, literal, Author.PROGRAM, null, false);

    // Bytes that rebuild objects cannot be searched for the text. What nobody else wrote came out of them.
    Author rest = seen.content() instanceof Content content && content.kind() == Content.Kind.OBJECTS && content.text() == null
        ? Author.CONTENT : Author.UNKNOWN;
    var parts = new ArrayList<Part>();
    for (int from = 0, to; from < text.length(); from = to) {
      to = from + 1;
      while (to < text.length() && known[to] == known[from]) to++;
      Part whole = known[from];
      parts.add(whole == null
          ? new Part(rest, from, to, null, null)
          : new Part(whole.author, from, to, whole.known, whole.place));
    }
    return parts;
  }

  private static void cover(Part[] known, String text, String source, Author author, String place, boolean stretches) {
    int size = source.length();
    if (size < 2) return;
    if (size >= text.length()) {
      if (text.length() > 1 && standsIn(source, text)) {
        mark(known, new Part(author, 0, text.length(), source, place));
        return;
      }
    } else {
      boolean word = isWord(source);
      for (int at = text.indexOf(source); at >= 0; at = text.indexOf(source, at + 1)) {
        if (!word || edge(text, at - 1) && edge(text, at + size)) mark(known, new Part(author, at, at + size, source, place));
      }
    }
    if (stretches) coverStretches(known, text, source, author, place);
  }

  /** Finds what survives when the program cut, joined or decoded only part of what it was sent. */
  private static void coverStretches(Part[] known, String text, String source, Author author, String place) {
    for (int from = 0; from + COMMON <= text.length(); from++) {
      int to = from + COMMON;
      if (source.indexOf(text.substring(from, to)) < 0) continue;
      while (to < text.length() && source.indexOf(text.substring(from, to + 1)) >= 0) to++;
      mark(known, new Part(author, from, to, source, place));
      from = to - 1;
    }
  }

  private static void mark(Part[] known, Part part) {
    for (int i = part.from; i < part.to; i++) {
      Part before = known[i];
      if (before == null || part.size() > before.size() || part.size() == before.size() && part.author == Author.PROGRAM) {
        known[i] = part;
      }
    }
  }

  private int size() {
    return to - from;
  }

  boolean touches(int from, int to) {
    return from < this.to && this.from < to;
  }

  boolean covers(int from, int to) {
    return this.from <= from && to <= this.to;
  }

  /** Whether {@code text} occurs in {@code source} as something of its own, not as a piece of a longer word or path. */
  private static boolean standsIn(String source, String text) {
    for (int at = source.indexOf(text); at >= 0; at = source.indexOf(text, at + 1)) {
      int end = at + text.length();
      if ((!isWordCharacter(text.charAt(0)) || separate(source, at - 1))
          && (!isWordCharacter(text.charAt(text.length() - 1)) || separate(source, end))) return true;
    }
    return false;
  }

  private static boolean separate(String source, int at) {
    return edge(source, at) && (at < 0 || at >= source.length() || "/.-".indexOf(source.charAt(at)) < 0);
  }

  private static boolean edge(String text, int at) {
    return at < 0 || at >= text.length() || !isWordCharacter(text.charAt(at));
  }

  private static boolean isWord(String text) {
    for (int i = 0; i < text.length(); i++) if (!isWordCharacter(text.charAt(i))) return false;
    return true;
  }

  static boolean isWordCharacter(char c) {
    return c == '_' || Character.isLetterOrDigit(c);
  }
}
