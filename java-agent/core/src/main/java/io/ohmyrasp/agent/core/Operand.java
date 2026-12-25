package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;

/** A text of an operation, ready to be compared with many others. */
final class Operand {
  /** Shorter stretches are in two texts by chance. */
  static final int STRETCH = 6;

  /** What occurs where in the text of an operation. */
  interface Found {
    void at(Input source, int from, int to);
  }

  private final String text;
  /** At which places a stretch begins that may be in the others, or null when any may. */
  private final boolean[] known;
  /** Which pairs of characters stand side by side. Almost everything that is not in the text fails this, and it takes no time. */
  private final long[] pairs = new long[64];
  /** Where each stretch begins for the first time, plus one, where its hash puts it or in the next place that is free. */
  private int[] places;
  /** How far the longest stretch goes that was found at a place. */
  private int[] ends;

  Operand(String text) {
    this(text, null);
  }

  Operand(String text, boolean[] known) {
    this.text = text;
    this.known = known;
    for (int i = 0; i + 1 < text.length(); i++) {
      int pair = pair(text, i);
      pairs[pair >> 6] |= 1L << pair;
    }
  }

  /**
   * Finds one source in the text, or the text in the source.
   *
   * @param shared whether to look for stretches that both have in common, too
   */
  void find(Input source, boolean shared, Found found) {
    String other = source.text();
    if (other.length() < 2) return;
    if (other.length() >= text.length()) {
      if (text.length() > 1 && standsAt(other, text) >= 0) {
        found.at(source, 0, text.length());
        return;
      }
    } else if (mayHold(other)) {
      for (int at = text.indexOf(other); at >= 0; at = text.indexOf(other, at + 1)) {
        if (isWhole(text, at, other.length())) found.at(source, at, at + other.length());
      }
    }
    if (shared) findShared(source, found);
  }

  /**
   * Finds what survives when the program cut, joined or decoded only part of what it was sent. It goes through the source
   * once, however long the text is.
   */
  void findShared(Input source, Found found) {
    String other = source.text();
    if (!mayShare(other)) return;
    if (places == null) rememberPlaces();
    long hash = 0;
    int begin = 0; // of what was found last
    int next = 0; // the first stretch that is not in there
    for (int i = 0; i < other.length(); i++) {
      hash = Hash.nextStretch(hash, other, i);
      int at = i - STRETCH + 1;
      if (at < next) continue;
      int from = place(other, at, hash);
      if (from < 0) continue;
      int size = STRETCH;
      while (from + size < text.length() && at + size < other.length() && text.charAt(from + size) == other.charAt(at + size)) size++;
      next = at + size - STRETCH + 1;
      while (from > 0 && at > begin && text.charAt(from - 1) == other.charAt(at - 1)) {
        from--;
        at--;
        size++;
      }
      begin = at;
      if (ends[from] >= from + size) continue;
      ends[from] = from + size;
      String stretch = text.substring(from, from + size);
      for (int again = from; again >= 0; again = text.indexOf(stretch, again + size)) found.at(source, again, again + size);
    }
  }

  private void rememberPlaces() {
    ends = new int[text.length()];
    places = new int[Integer.highestOneBit(text.length()) << 2];
    long hash = 0;
    for (int i = 0; i < text.length(); i++) {
      hash = Hash.nextStretch(hash, text, i);
      int from = i - STRETCH + 1;
      if (from < 0 || known != null && !known[from] || place(text, from, hash) >= 0) continue;
      int at = Hash.spread(hash, places.length);
      while (places[at] != 0) at = at + 1 & places.length - 1;
      places[at] = from + 1;
    }
  }

  /** Where the stretch that stands in {@code other} at {@code at} begins in the text, or -1. */
  private int place(String other, int at, long hash) {
    for (int i = Hash.spread(hash, places.length); places[i] != 0; i = i + 1 & places.length - 1) {
      if (text.regionMatches(places[i] - 1, other, at, STRETCH)) return places[i] - 1;
    }
    return -1;
  }

  // Pairs of characters.

  static int pair(String text, int at) {
    return text.charAt(at) * 67 + text.charAt(at + 1) & 4095;
  }

  private boolean holdsPair(String other, int at) {
    int pair = pair(other, at);
    return (pairs[pair >> 6] & 1L << pair) != 0;
  }

  private boolean mayHold(String other) {
    return holdsPair(other, 0) && holdsPair(other, other.length() - 2) && holdsPair(other, (other.length() - 1) / 2);
  }

  /** Whether a stretch of the other text may be in this one that is long enough to count. */
  private boolean mayShare(String other) {
    // It looks at the end of a stretch first. When a pair is not here, no stretch across it is, and most of the text is skipped.
    int pairs = STRETCH - 1;
    for (int last = pairs - 1; last + 1 < other.length(); ) {
      int at = last;
      while (at > last - pairs && holdsPair(other, at)) at--;
      if (at == last - pairs) return true;
      last = at + pairs;
    }
    return false;
  }

  // Words.

  /** Whether the stretch of {@code length} characters at {@code from} is not a piece of a longer word. */
  static boolean isWhole(String text, int from, int length) {
    if (edge(text, from - 1) && edge(text, from + length)) return true;
    for (int i = from; i < from + length; i++) if (!Part.isWordCharacter(text.charAt(i))) return true;
    return false;
  }

  /** Where {@code text} occurs in {@code source} as something of its own, not as a piece of a longer word or path, or -1. */
  static int standsAt(String source, String text) {
    // A server takes a.jsp/ for a.jsp, so a suffix may stand before a slash.
    boolean suffix = text.charAt(0) == '.';
    for (int at = source.indexOf(text); at >= 0; at = source.indexOf(text, at + 1)) {
      int end = at + text.length();
      if ((!Part.isWordCharacter(text.charAt(0)) || separate(source, at - 1))
          && (!Part.isWordCharacter(text.charAt(text.length() - 1)) || separate(source, end) || suffix && source.charAt(end) == '/')) return at;
    }
    return -1;
  }

  static boolean separate(String source, int at) {
    return edge(source, at) && (at < 0 || at >= source.length() || "/.-".indexOf(source.charAt(at)) < 0);
  }

  private static boolean edge(String text, int at) {
    return at < 0 || at >= text.length() || !Part.isWordCharacter(text.charAt(at));
  }
}
