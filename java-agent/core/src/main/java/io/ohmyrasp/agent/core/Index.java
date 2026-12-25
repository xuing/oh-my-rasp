package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Operand.STRETCH;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Finds what was sent in the texts of operations. A program may do a thousand things for one request, and a request may
 * hold millions of characters. So everything in it is looked at once, and what a search costs then depends on the
 * operation alone.
 *
 * <p>It holds texts, and values that are pieces of them. A value is only the place where it stands, so there may be as many
 * as somebody cares to send. Texts are compared in one case, because programs change it and many languages do not mind.
 */
public final class Index {
  /** What of an operation's text stands in here. */
  interface Found {
    /** @param isBeside whether nothing longer speaks for this part, because it was sent somewhere else, or says more than that does */
    void at(Part part, boolean isBeside);
  }

  /** From this length on a value is looked for by its beginning first. Few are that long, and of many lengths. */
  private static final int LONG = 63;
  /** The number of texts and the characters in one of them for which there is room in the place of a value. */
  private static final int MOST = 1 << 20;
  private static final int LONGEST = (1 << 22) - 1;
  /** What was sent, letter by letter. */
  private final List<Input> sent = new ArrayList<>();
  /** The texts in one case. */
  private final List<Input> texts = new ArrayList<>();
  /** The place in another text from which each text was made, or 0 when it was sent like that. */
  private long[] origins = new long[8];
  /** The place of each value: the number of its text, where it begins, and its length. */
  private long[] values = new long[32];
  /** The place where the client sent the value as one of its own, or 0 when we only cut it out of longer ones. */
  private long[] own = new long[32];
  private int[] marks = new int[32];
  private int count;
  /** The numbers of the values, each plus one and where its mark puts it, or in the next place that is free. */
  private int[] table = new int[64];
  /** The lengths of the values that begin with the same two characters, one bit for each. */
  private long[] lengths = new long[64];
  /** How the long values begin, and the lengths that they have, each with its power of the base. */
  private final Set<Long> beginnings = new HashSet<>();
  private final TreeMap<Integer, Long> longer = new TreeMap<>();
  /** One bit for every stretch that is in one of the texts, as far as they were read. */
  private long[] stretches = new long[16];
  private int read;
  private long characters;
  private boolean climbs;
  private boolean namesFiles;

  public Index() {}

  /** @param inputs the most telling one first */
  public Index(List<Input> inputs) {
    for (Input input : inputs) add(input.place(), input.text());
    ready();
  }

  // What was sent.

  /**
   * Adds a text as it was sent.
   *
   * @return its number, or -1 when it tells nothing new
   */
  int add(String place, String text) {
    int number = add(place, text, 0, true);
    if (number >= 0) sent.add(new Input(place, text));
    return number;
  }

  /** Adds a form of what stands in text {@code number} between {@code from} and {@code to}, as a program may make it. */
  int add(int number, int from, int to, String form, boolean isOwn) {
    return add(texts.get(number).place(), form, place(number, from, to - from), isOwn);
  }

  private int add(String place, String text, long origin, boolean isOwn) {
    int number = texts.size();
    if (number == MOST) return -1;
    String folded = fold(text.length() > LONGEST ? text.substring(0, LONGEST) : text);
    texts.add(new Input(place, folded));
    if (number == origins.length) origins = Arrays.copyOf(origins, 2 * number);
    origins[number] = origin;
    if (add(number, 0, folded.length(), isOwn)) {
      characters += folded.length();
      return number;
    }
    texts.remove(number);
    return -1;
  }

  /**
   * Adds what stands in text {@code number} between {@code from} and {@code to} as something that a program may take up by
   * itself.
   *
   * @param isOwn whether the client sent it as a value of its own, and we did not cut it out of a longer one
   * @return whether that tells anything new
   */
  boolean add(int number, int from, int to, boolean isOwn) {
    Input source = texts.get(number);
    int length = to - from;
    if (length < 2) return false;
    long hash = 0;
    long begins = 0;
    for (int i = from; i < to; i++) {
      hash = Hash.next(hash, source.text().charAt(i));
      if (i - from == LONG - 1) begins = hash;
    }
    long place = place(number, from, length);
    int known = valueIn(source.text(), from, length, hash);
    if (known >= 0) {
      if (isOwn && (own[known] == 0 || source.weight() > sourceOf(own[known]).weight())) own[known] = place;
      if (source.weight() <= sourceOf(values[known]).weight()) return false;
      values[known] = place;
      return true;
    }
    if (count == values.length) grow();
    values[count] = place;
    own[count] = isOwn ? place : 0;
    marks[count] = Hash.mark(hash);
    enter(count++);
    if (length >= LONG) {
      beginnings.add(begins);
      if (!longer.containsKey(length)) longer.put(length, Hash.power(length));
    }
    return true;
  }

  private void grow() {
    values = Arrays.copyOf(values, 2 * count);
    own = Arrays.copyOf(own, 2 * count);
    marks = Arrays.copyOf(marks, 2 * count);
    table = new int[4 * count];
    lengths = new long[Math.min(table.length, 1 << 12)];
    for (int value = 0; value < count; value++) enter(value);
  }

  private void enter(int value) {
    int at = marks[value] >>> 1 + Integer.numberOfLeadingZeros(table.length);
    while (table[at] != 0) at = at + 1 & table.length - 1;
    table[at] = value + 1;
    long place = values[value];
    lengths[Operand.pair(sourceOf(place).text(), begin(place)) & lengths.length - 1] |= 1L << Math.min(length(place), LONG);
  }

  /** What was added can be found from now on. While somebody searches, nothing may be added. */
  public Index ready() {
    if (characters / 16 > stretches.length) {
      stretches = new long[powerOfTwo(characters / 16)];
      read = 0;
    }
    for (; read < texts.size(); read++) {
      Input input = texts.get(read);
      String text = input.text();
      long hash = 0;
      for (int i = 0; i < text.length(); i++) {
        hash = Hash.nextStretch(hash, text, i);
        if (i < STRETCH - 1) continue;
        int bit = Hash.spread(hash, stretches.length * 64);
        stretches[bit >> 6] |= 1L << bit;
      }
      climbs |= Places.holdsClimb(text);
      // Every page has a path, and it does not mean this disk.
      namesFiles |= !"path".equals(input.place()) && Places.holdsPath(text);
    }
    return this;
  }

  // Places.

  private static long place(int number, int from, int length) {
    return (long) number << 44 | (long) from << 22 | length;
  }

  private Input sourceOf(long place) {
    return texts.get((int) (place >>> 44));
  }

  private static int begin(long place) {
    return (int) (place >>> 22) & LONGEST;
  }

  private static int length(long place) {
    return (int) place & LONGEST;
  }

  /** Whether the two were sent in different texts, or beside each other in one. */
  private boolean areApart(long one, long two) {
    while (one >>> 44 != two >>> 44) {
      // What was made of a text has the higher number.
      long origin = origins[(int) (Math.max(one >>> 44, two >>> 44))];
      if (origin == 0) return true;
      if (one >>> 44 > two >>> 44) one = origin;
      else two = origin;
    }
    return begin(one) + length(one) <= begin(two) || begin(two) + length(two) <= begin(one);
  }

  /** What was sent, letter by letter, so that all of this can be made again. */
  public List<Input> sent() {
    return sent;
  }

  /** Every value, the texts themselves among them. */
  public List<Input> inputs() {
    var inputs = new ArrayList<Input>(count);
    for (int value = 0; value < count; value++) {
      Input source = sourceOf(values[value]);
      int from = begin(values[value]);
      inputs.add(new Input(source.place(), source.text().substring(from, from + length(values[value]))));
    }
    return inputs;
  }

  // Questions.

  /** Whether there may be a path in it that climbs out of its directory. */
  boolean climbs() {
    return climbs;
  }

  /** Whether one of the texts may hold the whole path of a file. */
  public boolean namesFiles() {
    return namesFiles;
  }

  /**
   * Whether {@code text} stands in one of the texts.
   *
   * @param chosen whether it counts only outside of what every request says
   */
  public boolean holds(String text, boolean chosen) {
    String folded = fold(text);
    if (countStretches(Hash.of(folded), null) < folded.length() - STRETCH + 1) return false;
    for (Input input : texts) if ((!chosen || !input.isReturnAddress()) && input.text().contains(folded)) return true;
    return false;
  }

  /** Whether one of the texts that have at least {@code size} characters stands in {@code text}. */
  public boolean isIn(String text, int size) {
    String folded = fold(text);
    for (Input input : texts) if (input.text().length() >= size && folded.contains(input.text())) return true;
    return false;
  }

  /**
   * Finds the values in {@code text}, or {@code text} in one of them. When the client sent all of it, that speaks for every
   * piece of it. Only what it sent once more as a value of its own is looked for then, because nobody can tell which of the
   * two the program used.
   *
   * @param shared whether to look for stretches that both have in common, too
   */
  void find(String text, boolean shared, Found found) {
    if (text.length() < 2 || count == 0) return;
    String folded = fold(text);
    long[] hashes = Hash.of(folded);
    var known = new boolean[shared ? folded.length() : 0];
    int common = countStretches(hashes, known);
    long whole = common == folded.length() - STRETCH + 1 || folded.length() < STRETCH ? findWhole(folded, found) : 0;
    for (int from = 0; from + 1 < folded.length(); from++) {
      long open = lengths[Operand.pair(folded, from) & lengths.length - 1];
      // The longest one explains all that the others do.
      if (open < 0 && findLonger(folded, hashes, from, whole, found)) continue;
      for (open &= Long.MAX_VALUE; open != 0; ) {
        int length = 63 - Long.numberOfLeadingZeros(open);
        open ^= 1L << length;
        if (from + length <= folded.length() && explains(folded, from, length, Hash.between(hashes, from, length), whole, found)) break;
      }
    }
    if (!shared || common <= 0 || whole != 0) return;
    var operand = new Operand(folded, known);
    for (int weight = Input.HEAVIEST; weight >= 0; weight--) {
      for (Input input : texts) {
        if (input.weight() == weight) operand.findShared(input, (source, from, to) -> found.at(new Part(Author.OUTSIDE, from, to, source.text(), source.place()), false));
      }
    }
  }

  /** Finds the longest of the long values that stand in {@code text} at {@code from}. */
  private boolean findLonger(String text, long[] hashes, int from, long whole, Found found) {
    if (from + LONG > text.length() || !beginnings.contains(Hash.between(hashes, from, LONG))) return false;
    for (Map.Entry<Integer, Long> each : longer.headMap(text.length() - from, true).descendingMap().entrySet()) {
      int length = each.getKey();
      if (explains(text, from, length, hashes[from + length] - hashes[from] * each.getValue(), whole, found)) return true;
    }
    return false;
  }

  /** @return whether a value stands there and explains all that a shorter one could */
  private boolean explains(String text, int from, int length, long hash, long whole, Found found) {
    int value = valueIn(text, from, length, hash);
    if (value < 0 || !Operand.isWhole(text, from, length) || whole != 0 && !isElsewhere(own[value], whole, text, from)) return false;
    long place = whole == 0 ? values[value] : own[value];
    Input source = sourceOf(place);
    int begin = climbs ? beginOfClimb(source.text(), begin(place)) : begin(place);
    boolean isBeside = whole != 0 || begin < begin(place);
    found.at(new Part(Author.OUTSIDE, from, from + length, source.text().substring(begin, begin(place) + length), source.place()), isBeside);
    return source.weight() == Input.HEAVIEST && !climbs;
  }

  /** Whoever writes {@code ../../conf/x.xml} says more than {@code conf/x.xml}. {@code a/../b.pdf} says no more than {@code b.pdf}. */
  private static int beginOfClimb(String text, int at) {
    if (!text.startsWith("../", at - 3)) return at;
    int begin = at;
    while (begin > 0 && UseFile.inPath(text.charAt(begin - 1))) begin--;
    return Places.climbs(text.substring(begin, at)) ? begin : at;
  }

  /** Whether the value that stands in {@code text} at {@code from} was sent at {@code place}, and not as a piece of all that. */
  private boolean isElsewhere(long place, long whole, String text, int from) {
    if (place == 0 || !areApart(place, whole)) return false;
    return begin(place) < from || !sourceOf(place).text().startsWith(text, begin(place) - from);
  }

  /** The value that the {@code length} characters of {@code text} at {@code from} are, or -1. */
  private int valueIn(String text, int from, int length, long hash) {
    int mark = Hash.mark(hash);
    for (int at = mark >>> 1 + Integer.numberOfLeadingZeros(table.length); table[at] != 0; at = at + 1 & table.length - 1) {
      int value = table[at] - 1;
      long place = values[value];
      if (marks[value] == mark && length(place) == length && text.regionMatches(from, sourceOf(place).text(), begin(place), length)) return value;
    }
    return -1;
  }

  /**
   * Finds a text that holds all of {@code text} as something of its own.
   *
   * @return where it stands there, or 0 when no client chose it
   */
  private long findWhole(String text, Found found) {
    int best = -1;
    for (int number = 0; number < texts.size() && (best < 0 || texts.get(best).weight() < Input.HEAVIEST); number++) {
      Input input = texts.get(number);
      if (input.text().length() >= text.length() && (best < 0 || input.weight() > texts.get(best).weight()) && Operand.standsAt(input.text(), text) >= 0) best = number;
    }
    if (best < 0) return 0;
    Input source = texts.get(best);
    found.at(new Part(Author.OUTSIDE, 0, text.length(), source.text(), source.place()), false);
    return source.weight() < Input.HEAVIEST ? 0 : place(best, Operand.standsAt(source.text(), text), text.length());
  }

  /** {@code text} in one case, and with one kind of slash, because Windows takes both. Every character stays where it is. */
  static String fold(String text) {
    int same = 0;
    while (same < text.length() && fold(text.charAt(same)) == text.charAt(same)) same++;
    if (same == text.length()) return text;
    char[] folded = text.toCharArray();
    for (int i = same; i < folded.length; i++) folded[i] = fold(folded[i]);
    return new String(folded);
  }

  private static char fold(char c) {
    if (c < 128) return c >= 'A' && c <= 'Z' ? (char) (c + 32) : c == '\\' ? '/' : c;
    // There are letters that only become the same when they are large.
    return Character.toLowerCase(Character.toUpperCase(c));
  }

  /**
   * How many stretches of a text were sent. Now and then it counts one too many, and never one too few.
   *
   * @param known gets where they begin, unless it is null or empty
   */
  private int countStretches(long[] hashes, boolean[] known) {
    int count = 0;
    for (int to = STRETCH; to < hashes.length; to++) {
      int bit = Hash.spread(Hash.between(hashes, to - STRETCH, STRETCH), stretches.length * 64);
      if ((stretches[bit >> 6] & 1L << bit) == 0) continue;
      count++;
      if (known != null && known.length > 0) known[to - STRETCH] = true;
    }
    return count;
  }

  private static int powerOfTwo(long size) {
    return Integer.highestOneBit((int) Math.min(size, 1 << 20)) << 1;
  }
}
