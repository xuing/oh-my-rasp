package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.List;
import java.util.Random;

/**
 * Finds what a client sent in the texts of operations. A program may do a thousand things for one request, and a request may
 * hold a million characters. So the request is prepared once, and what a look costs then depends on the operation alone.
 */
public final class Index {
  /** Shorter stretches are in two texts by chance. */
  static final int STRETCH = 6;
  /** A text of this length is found by its beginning and then compared. A shorter one is found by all that it says. */
  private static final int LONG = 63;
  /** Nobody can know it, so nobody can send texts that all land in one place. */
  private static final long BASE = new Random().nextLong() | 1;
  private static final long[] POWERS = powers();

  /** What occurs where in the text of an operation. */
  interface Found {
    void at(Input source, int from, int to);
  }

  private final List<Input> inputs;
  /** The inputs, each where the hash of its beginning puts it, or in the next free place. */
  private final Input[] places;
  /** The lengths of the inputs that begin with the same two characters, one bit for each. */
  private final long[] lengths;
  /** One bit for every stretch that is in one of the inputs. */
  private final long[] stretches;
  private final boolean climbs;
  private final boolean namesFiles;

  /** @param inputs the most telling one first */
  public Index(List<Input> inputs) {
    this.inputs = inputs;
    long characters = 0;
    for (Input input : inputs) characters += input.text().length();
    places = new Input[powerOfTwo(2L * inputs.size())];
    lengths = new long[Math.min(places.length, 1 << 12)];
    stretches = new long[powerOfTwo(characters / 16)];
    boolean climbs = false;
    boolean namesFiles = false;
    for (Input input : inputs) {
      if (input.text().length() > 1) add(input);
      climbs |= Places.climbs(input.text());
      // Every page has a path, and it does not mean this disk.
      namesFiles |= !"path".equals(input.place()) && Places.holdsPath(input.text());
    }
    this.climbs = climbs;
    this.namesFiles = namesFiles;
  }

  public List<Input> inputs() {
    return inputs;
  }

  /** Whether a path among the inputs climbs out of its directory. */
  boolean climbs() {
    return climbs;
  }

  /** Whether one of the inputs may be the whole path of a file. */
  public boolean namesFiles() {
    return namesFiles;
  }

  /** Whether one of the inputs holds {@code text}. */
  public boolean holds(String text) {
    if (countStretches(hashes(text)) < text.length() - STRETCH + 1) return false;
    for (Input input : inputs) if (input.text().contains(text)) return true;
    return false;
  }

  private void add(Input input) {
    String text = input.text();
    long begins = 0;
    long hash = 0;
    for (int i = 0; i < text.length(); i++) {
      if (i < LONG) begins = begins * BASE + text.charAt(i);
      hash = hash * BASE + text.charAt(i);
      if (i >= STRETCH) hash -= text.charAt(i - STRETCH) * POWERS[STRETCH];
      if (i >= STRETCH - 1) {
        int bit = spread(hash, stretches.length * 64);
        stretches[bit >> 6] |= 1L << bit;
      }
    }
    lengths[pair(text, 0) & lengths.length - 1] |= 1L << Math.min(text.length(), LONG);
    int at = spread(begins, places.length);
    while (places[at] != null && !places[at].text().equals(text)) at = at + 1 & places.length - 1;
    // Of two equal texts the first one tells more, unless every request says it.
    if (places[at] == null || places[at].isReturnAddress() && !input.isReturnAddress()) places[at] = input;
  }

  /**
   * Finds the inputs in {@code text}, or {@code text} in one of them.
   *
   * @param shared whether to look for stretches that both have in common, too
   */
  void find(String text, boolean shared, Found found) {
    if (text.length() < 2) return;
    long[] hashes = hashes(text);
    int common = countStretches(hashes);
    if (common == text.length() - STRETCH + 1 || text.length() < STRETCH) {
      Input whole = whole(text);
      if (whole != null) found.at(whole, 0, text.length());
      // No other explanation can be better.
      if (whole != null && !whole.isReturnAddress()) return;
    }
    for (int from = 0; from + 1 < text.length(); from++) {
      long open = lengths[pair(text, from) & lengths.length - 1];
      // The longest one explains all that the others do.
      for (Input input = null; open != 0 && (input == null || input.isReturnAddress()); ) {
        int length = 63 - Long.numberOfLeadingZeros(open);
        open ^= 1L << length;
        if (from + length > text.length()) continue;
        input = longest(text, from, length, hashes[from + length] - hashes[from] * POWERS[length]);
        if (input != null) found.at(input, from, from + input.text().length());
      }
    }
    if (!shared || common <= 0) return;
    var pairs = new Pairs(text);
    for (Input input : inputs) if (pairs.mayShare(input.text())) findShared(text, input, found);
  }

  /** An input that holds {@code text} as something of its own, or null. */
  private Input whole(String text) {
    Input weak = null;
    for (Input input : inputs) {
      if (input.text().length() < text.length() || weak != null && input.isReturnAddress() || !standsIn(input.text(), text)) continue;
      if (!input.isReturnAddress()) return input;
      weak = input;
    }
    return weak;
  }

  /** The longest input that stands in {@code text} at {@code from}, of all that begin with the {@code length} characters of this hash. */
  private Input longest(String text, int from, int length, long hash) {
    Input longest = null;
    for (int at = spread(hash, places.length); places[at] != null; at = at + 1 & places.length - 1) {
      String source = places[at].text();
      if (Math.min(source.length(), LONG) != length || longest != null && source.length() <= longest.text().length()) continue;
      if (text.startsWith(source, from) && isWhole(text, from, source)) longest = places[at];
    }
    return longest;
  }

  /** Finds one source in {@code text}, or {@code text} in the source. */
  static void find(String text, Pairs pairs, Input source, boolean shared, Found found) {
    String known = source.text();
    if (known.length() < 2) return;
    if (known.length() >= text.length()) {
      if (text.length() > 1 && standsIn(known, text)) {
        found.at(source, 0, text.length());
        return;
      }
    } else if (pairs.mayHold(known)) {
      for (int at = text.indexOf(known); at >= 0; at = text.indexOf(known, at + 1)) {
        if (isWhole(text, at, known)) found.at(source, at, at + known.length());
      }
    }
    if (shared && pairs.mayShare(known)) findShared(text, source, found);
  }

  /** Finds what survives when the program cut, joined or decoded only part of what it was sent. */
  private static void findShared(String text, Input source, Found found) {
    for (int from = 0; from + STRETCH <= text.length(); from++) {
      int to = from + STRETCH;
      if (source.text().indexOf(text.substring(from, to)) < 0) continue;
      while (to < text.length() && source.text().indexOf(text.substring(from, to + 1)) >= 0) to++;
      found.at(source, from, to);
      from = to - 1;
    }
  }

  // Words.

  /** Whether {@code word}, which is in {@code text} at {@code from}, is not a piece of a longer word there. */
  private static boolean isWhole(String text, int from, String word) {
    if (edge(text, from - 1) && edge(text, from + word.length())) return true;
    for (int i = 0; i < word.length(); i++) if (!Part.isWordCharacter(word.charAt(i))) return true;
    return false;
  }

  /** Whether {@code text} occurs in {@code source} as something of its own, not as a piece of a longer word or path. */
  private static boolean standsIn(String source, String text) {
    // A server takes a.jsp/ for a.jsp, so a suffix may stand before a slash.
    boolean suffix = text.charAt(0) == '.';
    for (int at = source.indexOf(text); at >= 0; at = source.indexOf(text, at + 1)) {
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

  // Hashes. The one of a stretch is the difference between those of two beginnings.

  /** The hash of every beginning of {@code text}. */
  private static long[] hashes(String text) {
    long[] hashes = new long[text.length() + 1];
    for (int i = 0; i < text.length(); i++) hashes[i + 1] = hashes[i] * BASE + text.charAt(i);
    return hashes;
  }

  /** How many stretches of a text are in the inputs. Now and then it counts one too many, and never one too few. */
  private int countStretches(long[] hashes) {
    int count = 0;
    for (int to = STRETCH; to < hashes.length; to++) {
      int bit = spread(hashes[to] - hashes[to - STRETCH] * POWERS[STRETCH], stretches.length * 64);
      if ((stretches[bit >> 6] & 1L << bit) != 0) count++;
    }
    return count;
  }

  private static int spread(long hash, int size) {
    return (int) (hash * 0x9E3779B97F4A7C15L >>> 1 + Long.numberOfLeadingZeros(size));
  }

  private static long[] powers() {
    long[] powers = new long[LONG + 1];
    powers[0] = 1;
    for (int i = 1; i < powers.length; i++) powers[i] = powers[i - 1] * BASE;
    return powers;
  }

  private static int powerOfTwo(long size) {
    return Integer.highestOneBit((int) Math.min(Math.max(size, 8), 1 << 20)) << 1;
  }

  private static int pair(String text, int at) {
    return text.charAt(at) * 67 + text.charAt(at + 1) & 4095;
  }

  /** Which pairs of characters stand side by side in a text. Almost everything that is not in the text fails this, and it takes no time. */
  static final class Pairs {
    private final long[] bits = new long[64];

    Pairs(String text) {
      for (int i = 0; i + 1 < text.length(); i++) {
        int pair = pair(text, i);
        bits[pair >> 6] |= 1L << pair;
      }
    }

    boolean mayHold(String text) {
      return holds(text, 0) && holds(text, text.length() - 2) && holds(text, (text.length() - 1) / 2);
    }

    /** Whether a stretch of the other text may be in this one that is long enough to count. */
    boolean mayShare(String text) {
      // It looks at the end of a stretch first. When a pair is not here, no stretch across it is, and most of the text is skipped.
      int pairs = STRETCH - 1;
      for (int last = pairs - 1; last + 1 < text.length(); ) {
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
  }
}
