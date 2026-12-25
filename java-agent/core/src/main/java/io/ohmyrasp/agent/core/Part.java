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
   * Splits {@code text}, which is text number {@code index} of the operation, by author. Every character belongs to the longest known text that covers it, because a long
   * match is a better explanation than a short one. When the program and someone else explain a character equally well,
   * the program wrote it: a request that says {@code sh} did not write the {@code sh} in the program's own code.
   */
  static List<Part> split(String text, int index, Observation seen, Iterable<String> literals) {
    Operation operation = seen.operation();
    boolean stretches = operation.isRare() && text.length() >= COMMON;
    var known = new Part[text.length()];
    var pairs = new Pairs(text);
    if (seen.request() instanceof Request request) {
      for (Request.Input input : request.inputs()) cover(known, text, pairs, input.text(), Author.OUTSIDE, input.place(), stretches);
    }
    Author rest = Author.UNKNOWN;
    if (seen.content() instanceof Content content) {
      if (content.text() != null) cover(known, text, pairs, content.text(), content.author(), null, stretches);
      // Content that cannot be shown cannot be searched either. What nobody else wrote came out of it.
      else rest = content.author();
    }
    for (String literal : literals) if (operation.mayComeFrom(index, literal)) cover(known, text, pairs, literal, Author.PROGRAM, null, false);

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

  private static void cover(Part[] known, String text, Pairs pairs, String source, Author author, String place, boolean stretches) {
    int size = source.length();
    if (size < 2) return;
    if (size >= text.length()) {
      if (text.length() > 1 && standsIn(source, text)) {
        mark(known, new Part(author, 0, text.length(), source, place));
        return;
      }
    } else if (pairs.mayHold(source)) {
      boolean word = isWord(source);
      for (int at = text.indexOf(source); at >= 0; at = text.indexOf(source, at + 1)) {
        if (!word || edge(text, at - 1) && edge(text, at + size)) mark(known, new Part(author, at, at + size, source, place));
      }
    }
    if (stretches && pairs.mayShare(source)) coverStretches(known, text, source, author, place);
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

  /** Return addresses explain only what nothing else does. Otherwise a client could hide its choice behind one. */
  private static void mark(Part[] known, Part part) {
    boolean weak = part.isReturnAddress();
    Part last = null;
    boolean better = false;
    for (int i = part.from; i < part.to; i++) {
      Part before = known[i];
      if (before == null) {
        known[i] = part;
        continue;
      }
      if (before != last) {
        last = before;
        boolean longer = part.size() > before.size() || part.size() == before.size() && part.author == Author.PROGRAM;
        better = weak == before.isReturnAddress() ? longer : !weak;
      }
      if (better) known[i] = part;
    }
  }

  /** Which pairs of characters stand side by side in a text. Almost everything that is not in the text fails this, and it takes no time. */
  private static final class Pairs {
    private final long[] bits = new long[64];

    Pairs(String text) {
      for (int i = 1; i < text.length(); i++) {
        int pair = pair(text, i);
        bits[pair >> 6] |= 1L << pair;
      }
    }

    boolean mayHold(String text) {
      return holds(text, 1) && holds(text, text.length() - 1) && holds(text, (text.length() + 1) / 2);
    }

    /** Whether a stretch of the other text may be in this one that is long enough to count. */
    boolean mayShare(String text) {
      // It looks at the end of a stretch first. When a pair is not here, no stretch across it is, and most of the text is skipped.
      int pairs = COMMON - 1;
      for (int last = pairs; last < text.length(); ) {
        int at = last;
        while (at > last - pairs && holds(text, at)) at--;
        if (at == last - pairs) return true;
        last = at + pairs;
      }
      return false;
    }

    private boolean holds(String text, int at) {
      int pair = pair(text, at);
      return (bits[pair >> 6] & 1L << pair) != 0;
    }

    private static int pair(String text, int at) {
      return (text.charAt(at - 1) * 67 + text.charAt(at)) & 4095;
    }
  }

  private int size() {
    return to - from;
  }

  /**
   * Whether this is a single word of {@code text}. Programs and requests share their words, so one that turns up in both
   * says nothing about who wrote what stands around it.
   */
  boolean isWordOf(String text) {
    if (known == null || text.charAt(from) == '-') return false;
    for (int i = from; i < to; i++) if (!isWordCharacter(text.charAt(i)) && text.charAt(i) != '-') return false;
    return true;
  }

  /**
   * Whether the author wrote a longer path that only begins like the one in {@code text}. Two files on one disk share
   * their first directories.
   */
  boolean isOfAnotherPath(String text) {
    if (known == null) return false;
    String piece = text.substring(from, to);
    for (int at = known.indexOf(piece); at >= 0; at = known.indexOf(piece, at + 1)) {
      if (separate(known, at + piece.length())) return false;
    }
    return true;
  }

  /** Whether every request says this somewhere, so that the client chose nothing by it. */
  boolean isReturnAddress() {
    return Request.Input.isReturnAddress(place);
  }

  boolean touches(int from, int to) {
    return from < this.to && this.from < to;
  }

  boolean covers(int from, int to) {
    return this.from <= from && to <= this.to;
  }

  /** Whether {@code text} occurs in {@code source} as something of its own, not as a piece of a longer word or path. */
  private static boolean standsIn(String source, String text) {
    // A server takes a.jsp/ for a.jsp, so a suffix may stand before a slash.
    boolean suffix = text.charAt(0) == '.';
    for (int at = source.indexOf(text); at >= 0; at = source.indexOf(text, at + 1)) {
      int end = at + text.length();
      if ((!isWordCharacter(text.charAt(0)) || separate(source, at - 1))
          && (!isWordCharacter(text.charAt(text.length() - 1)) || separate(source, end) || suffix && source.charAt(end) == '/')) return true;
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
