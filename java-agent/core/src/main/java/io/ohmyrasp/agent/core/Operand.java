package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A text of an operation, ready to be compared with many others. */
final class Operand {
  /** Shorter stretches are in two texts by chance, however short these are. */
  static final int STRETCH = 6;
  static final long AGAIN = 1 << 28;
  /** A program that takes something out of a longer text did not write it into a statement as a whole. */
  private static final int MOST_CLEANED = 1 << 12;
  /** What a program takes out at one place, such as a tag or a word, is no longer. */
  private static final int MOST_TAKEN = 1 << 5;
  /** So far it matters how well a text goes on behind that. */
  private static final int GOES_ON = 1 << 3;

  /** What occurs where in the text of an operation. */
  interface Found {
    void at(Input source, int from, int to);
  }

  /** What stands in both texts, and where. */
  interface Shared {
    void at(int here, int there, int size);
  }

  private final String text;
  /** How long a stretch has to be that others share with this text, so that chance does not explain it. */
  private final int least;
  /** At which places a stretch begins that may be in the others, or null when any may. */
  private final boolean[] known;
  /** Which pairs of characters stand side by side. Almost everything that is not in the text fails this, and it takes no time. */
  private final long[] pairs = new long[64];
  /** Where each stretch begins for the first time, plus one, where its window puts it or in the next place that is free. */
  private int[] places;
  private long[] windows;
  /** How far the longest stretch goes that was found at a place, and in which round. */
  private long[] ends;
  /** Counted in the upper half. */
  private long round;
  /** How many steps {@link #findCleaned} has taken. */
  int steps;
  /** So many characters may still be looked through for stretches that stand in the text more than once. */
  private long left = AGAIN;

  Operand(String text) {
    this(text, null);
  }

  Operand(String text, boolean[] known) {
    this.text = text;
    this.known = known;
    // Every program says "echo '" and "message=" somewhere, and a text that is four times as long has two such words more in
    // common with others. How much somebody sent does not count here, or they could hide a short stretch behind a long text.
    this.least = STRETCH + 2 + Math.max(0, 26 - Integer.numberOfLeadingZeros(text.length())) / 2;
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
    if (other.length() < 2 && !other.equals(text)) return;
    if (other.length() >= text.length()) {
      // A single letter is in every text.
      if (text.length() > 1 ? standsIn(other, text) : other.equals(text)) {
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
    findShared(source.text(), least, (here, there, size) -> found.at(source, here, here + size));
  }

  /** @param least how long a stretch has to be */
  void findShared(String other, int least, Shared found) {
    if (!mayShare(other)) return;
    if (places == null) rememberPlaces();
    long window = 0;
    int begin = 0; // of what was found last
    int next = 0; // the first stretch that is not in there
    for (int i = 0; i < other.length(); i++) {
      window = Hash.window(window, other.charAt(i));
      int at = i - STRETCH + 1;
      if (at < next) continue;
      int from = place(other, at, window);
      if (from == -1) continue;
      int size = STRETCH;
      while (from + size < text.length() && at + size < other.length() && text.charAt(from + size) == other.charAt(at + size)) size++;
      next = at + size - STRETCH + 1;
      while (from > 0 && at > begin && text.charAt(from - 1) == other.charAt(at - 1)) {
        from--;
        at--;
        size++;
      }
      begin = at;
      if (size < least || ends[from] >= (round | from + size)) continue;
      ends[from] = round | from + size;
      found.at(from, at, size);
      if (left < 0) continue;
      left -= text.length() - from;
      String stretch = text.substring(from, from + size);
      for (int here = text.indexOf(stretch, from + size); here != -1; here = text.indexOf(stretch, here + size)) found.at(here, at, size);
    }
  }

  /**
   * The first letter of a text and the one behind it, or a blank when nobody knows what that will be: a sign, or a word that begins
   * inside of itself, as in {@code sselectelect}.
   */
  static int head(String text, int from, int to) {
    while (from < to && edge(text, from)) from++;
    if (from == to) return 0;
    boolean isOpen = edge(text, from + 1) || text.charAt(from + 1) == text.charAt(from);
    return text.charAt(from) << 16 | (isOpen ? ' ' : text.charAt(from + 1));
  }

  /** Where its words begin, by their heads. Each is also there for texts of which only the first letter is known. */
  Map<Integer, List<Integer>> heads() {
    var heads = new LinkedHashMap<Integer, List<Integer>>();
    for (int at = 0; at != text.length(); at++) {
      if (edge(text, at) || !edge(text, at - 1)) continue;
      int any = text.charAt(at) << 16 | ' ';
      int head = head(text, at, text.length());
      heads.computeIfAbsent(any, key -> new ArrayList<>()).add(at);
      if (head != any) heads.computeIfAbsent(head, key -> new ArrayList<>()).add(at);
    }
    return heads;
  }

  /**
   * Finds all of a value, out of which the program took something. A filter makes {@code union} of {@code un<b>ion}, and of
   * {@code ununionion} too, and may leave a blank for a sign. The more different things it would have to take out, the more has to
   * be left.
   *
   * @param first where in the text of {@code source} the value begins, and {@code last} where it ends
   * @param places where words begin here as the value does
   */
  void findCleaned(Input source, int first, int last, List<Integer> places, Found found) {
    String other = source.text();
    int begin = first;
    int end = last;
    while (edge(other, begin)) begin++;
    while (edge(other, end - 1)) end--;
    if (end - begin < STRETCH + 2 || end - begin > MOST_CLEANED) return;
    int to = 0;
    for (int from : places) {
      if (from < to) continue;
      int here = from;
      int least = STRETCH + 2;
      String taken = "";
      for (int there = begin; there < end; steps++) {
        boolean isBlanked = here < text.length() && text.charAt(here) == ' ' && edge(other, there);
        if (isBlanked || here < text.length() && text.charAt(here) == other.charAt(there)) {
          if (isBlanked && taken.isEmpty() && other.charAt(there) != ' ') taken = other.substring(there, there + 1);
          here++;
          there++;
          continue;
        }
        if (taken.isEmpty() || !other.startsWith(taken, there)) {
          int size = taken(other, there, end, here);
          steps += MOST_TAKEN;
          taken = other.substring(there, there + size);
          boolean isWord = has(taken, 0, size, true) && !isHidden(taken, here);
          if (size == 0 || isWord && !splitsWord(taken, here)) {
            least = Integer.MAX_VALUE;
            break;
          }
          if (isWord) least += STRETCH - 2;
        }
        there += taken.length();
      }
      if (least == Integer.MAX_VALUE) continue;
      to = here;
      if (taken.isEmpty() || here - from < least || !edge(text, here)) continue;
      // The signs before and behind are his as well, as far as they are still there.
      int start = from;
      for (int before = begin; start > 0 && --before >= first; ) if (text.charAt(start - 1) == other.charAt(before)) start--;
      for (int behind = end; to < text.length() && behind < last; behind++) if (text.charAt(to) == other.charAt(behind)) to++;
      found.at(new Input(source.place(), text.substring(start, to)), start, to);
    }
  }

  /** Whether nobody writes this by chance: a tag, or a word inside the same word. */
  private boolean isHidden(String taken, int here) {
    return taken.startsWith("<") && taken.endsWith(">")
        || text.substring(Math.max(0, here - taken.length() + 1), Math.min(text.length(), here + taken.length() - 1)).contains(taken);
  }

  /** Whether this stood in a word. Two texts may well differ in a whole word, and that may begin like the next one. */
  private boolean splitsWord(String taken, int here) {
    int at = here;
    for (int last = taken.length() - 1; last >= 0 && at > 0 && text.charAt(at - 1) == taken.charAt(last); last--) at--;
    return !edge(text, at - 1) && !edge(text, at) && !edge(text, here - 1) && !edge(text, here);
  }

  /** How much the program took out of the other text at {@code there}, so that it goes on like this one at {@code here}, or 0. */
  private int taken(String other, int there, int end, int here) {
    int best = 0;
    // A single sign may stand between any two letters.
    int most = 2;
    for (int size = 1; size <= MOST_TAKEN && there + size != end; size++) {
      int same = 0;
      while (same < GOES_ON && there + size + same < end && here + same < text.length() && other.charAt(there + size + same) == text.charAt(here + same)) same++;
      if (there + size + same == end && !edge(other, there)) same = Math.max(same, STRETCH / 2);
      if (same <= most) continue;
      most = same;
      best = size;
    }
    return best == 0 && edge(other, there) ? 1 : best;
  }

  /** Lets the next source say again what others have said. */
  void forget() {
    round += 1L << 32;
  }

  private void rememberPlaces() {
    ends = new long[text.length()];
    places = new int[Integer.highestOneBit(text.length()) << 2];
    windows = new long[places.length];
    long window = 0;
    for (int i = 0; i < text.length(); i++) {
      window = Hash.window(window, text.charAt(i));
      int from = i - STRETCH + 1;
      if (from < 0 || known != null && !known[from] || place(text, from, window) >= 0) continue;
      int at = Hash.spread(window, places.length);
      while (places[at] != 0) at = at + 1 & places.length - 1;
      places[at] = from + 1;
      windows[at] = window;
    }
  }

  /** Where the stretch that stands in {@code other} at {@code at} begins in the text, or -1. */
  private int place(String other, int at, long window) {
    for (int i = Hash.spread(window, places.length); places[i] != 0; i = i + 1 & places.length - 1) {
      if (windows[i] == window && text.regionMatches(places[i] - 1, other, at, STRETCH)) return places[i] - 1;
    }
    return -1;
  }

  // Pairs of characters.

  static int pair(String text, int at) {
    return pair(text.charAt(at), text.charAt(at + 1));
  }

  private static int pair(char first, char second) {
    return first * 67 + second & 4095;
  }

  private boolean holdsPair(String other, int at) {
    return holds(other.charAt(at), other.charAt(at + 1));
  }

  private boolean holds(char first, char second) {
    int pair = pair(first, second);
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

  /** The same when nobody counts the blanks of the other text, and this one has none. */
  boolean mayShareWords(String other) {
    int pairs = 0;
    char last = ' ';
    for (int i = 0; i < other.length() && pairs < STRETCH - 1; i++) {
      char c = other.charAt(i);
      if (c <= ' ') continue;
      pairs = holds(last, c) ? pairs + 1 : 0;
      last = c;
    }
    return pairs == STRETCH - 1;
  }

  // Words.

  /** Whether the stretch of {@code length} characters at {@code from} is not a piece of a longer word. */
  static boolean isWhole(String text, int from, int length) {
    return edge(text, from - 1) && edge(text, from + length) || has(text, from, length, false);
  }

  /** Whether no word goes on beyond the stretch, at either end. Of a few signs without a word nobody can tell. */
  static boolean isApart(String text, int from, int length) {
    return (edge(text, from - 1) || edge(text, from)) && (edge(text, from + length) || edge(text, from + length - 1))
        && (length >= STRETCH || has(text, from, length, true));
  }

  private static boolean has(String text, int from, int length, boolean ofWord) {
    for (int i = from; i < from + length; i++) if (Part.isWordCharacter(text.charAt(i)) == ofWord) return true;
    return false;
  }

  static boolean standsIn(String source, String text) {
    return standsIn(source, text, 0);
  }

  /** Whether {@code text} occurs in {@code source} from {@code from} on as something of its own, not as a piece of a longer word or path. */
  static boolean standsIn(String source, String text, int from) {
    if (text.isEmpty()) return true;
    // A server takes a.jsp/ for a.jsp, so a suffix may stand before a slash.
    boolean suffix = text.charAt(0) == '.';
    for (int at = source.indexOf(text, from); at >= 0; at = source.indexOf(text, at + 1)) {
      int end = at + text.length();
      if ((!Part.isWordCharacter(text.charAt(0)) || separate(source, at - 1))
          && (!Part.isWordCharacter(text.charAt(text.length() - 1)) || separate(source, end) || suffix && source.charAt(end) == '/')) return true;
    }
    return false;
  }

  static boolean separate(String source, int at) {
    return edge(source, at) && (at < 0 || at >= source.length() || "/.-".indexOf(source.charAt(at)) < 0);
  }

  private static boolean edge(String text, int at) {
    return at < 0 || at >= text.length() || !Part.isWordCharacter(text.charAt(at));
  }
}
