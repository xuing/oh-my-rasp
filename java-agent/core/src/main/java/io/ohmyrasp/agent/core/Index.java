package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Operand.STRETCH;

import io.ohmyrasp.agent.core.Operand.Found;
import io.ohmyrasp.agent.core.Operation.Look;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds what was sent in the texts of operations. A program may do a thousand things for one request, and a request may
 * hold millions of characters. So everything in it is looked at once, and what a search costs then depends on the
 * operation alone.
 *
 * <p>It holds texts, and values that are pieces of them. A value is only the place where it stands, so there may be as many
 * as somebody cares to send. Texts are compared in one case, because programs change it and many languages do not mind.
 */
public final class Index {
  /** Whether the program may have picked what stands in {@code text}, which is in one case, from here to there out of {@code source}. */
  interface Picks {
    boolean test(String text, Input source, int from, int to);
  }

  /** A value that stands in the text of an operation. */
  private interface Hit {
    /** @return whether the shorter ones that begin at the same place do not matter */
    boolean at(int value, int from, int length);
  }

  /** From this length on a value is looked for by its beginning first. Few are that long, and of many lengths. */
  private static final int LONG = 63;
  /** The number of texts and the characters in one of them for which there is room in the place of a value. */
  private static final int MOST = 1 << 20;
  private static final int LONGEST = (1 << 22) - 1;
  /** So many statements are looked at, and so many texts with a piece in them. */
  private static final int STATEMENTS = 1 << 10;
  private static final int AROUND = 1 << 5;
  /** Whoever sends a script with more lines answers for all of it. */
  private static final int LINES = 1 << 10;
  /** How {@code (uid=*)} ends. A filter alone needs no parentheses. */
  private static final Pattern EVERYBODY = Pattern.compile("=\\*(?:\\)|$)");
  /** Without one of these a text only says something, wherever in a page it ends up. */
  private static final Pattern RUNS = Pattern.compile("[<\"'`(;]|[apst]\\s*:|/\\s*/|(?:\\bon|[.\\]])\\w*\\s*=|(?:[\\s,:?{}>/\\[=\\x7f-\\uffff][\\w$]*\\s*|[-+*/%|^?>&])=\\s*[^\\s=&]");
  /** Each character in the one case in which everything is compared. */
  private static final char[] FOLDED = new char[128];

  static {
    for (char c = 0; c < FOLDED.length; c++) FOLDED[c] = c >= 'A' && c <= 'Z' ? (char) (c + 32) : c == '\\' ? '/' : c;
  }

  /** What was sent, letter by letter. */
  private final List<Input> sent = new ArrayList<>();
  /** The texts in one case. */
  private final List<Input> texts = new ArrayList<>();
  /** The place of each value: the number of its text, where it begins, and its length. */
  private long[] values = new long[32];
  /** The values that the client sent as such. We only cut the others out of longer ones. */
  private final BitSet own = new BitSet();
  /** Those that it sent as such if we read a message right. We do not know the language of a message. */
  private final BitSet guessed = new BitSet();
  /** What was sent as a single letter. Some programs have no longer name, and a star in a directory is everybody. */
  private final Map<Character, Input> letters = new HashMap<>();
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
  /** The values that the client sent as such and that begin like a statement. */
  private final List<Draft> statements = new ArrayList<>();
  private boolean climbs;
  private boolean namesFiles;

  // What was sent.

  /**
   * Adds a text as it was sent.
   *
   * @return its number, or -1 when it tells nothing new
   */
  int add(String place, String text) {
    int number = add(place, text, true);
    if (number >= 0) sent.add(new Input(place, text));
    return number;
  }

  /** Adds a form that a program may give to something in text {@code number}. */
  int add(int number, String form, boolean isOwn) {
    return add(texts.get(number).place(), form, isOwn);
  }

  private int add(String place, String text, boolean isOwn) {
    int number = texts.size();
    if (number == MOST) return -1;
    texts.add(new Input(place, fold(text.length() > LONGEST ? text.substring(0, LONGEST) : text)));
    if (add(number, 0, texts.get(number).text().length(), isOwn)) {
      characters += texts.get(number).text().length();
      return number;
    }
    texts.remove(number);
    return -1;
  }

  /**
   * Adds what stands in text {@code number} between {@code from} and {@code to} as something that a program may take up by
   * itself.
   *
   * @param isOwn whether the client sent it as such, and we did not cut it out of a longer one
   * @return whether that tells anything new
   */
  boolean add(int number, int from, int to, boolean isOwn) {
    Input source = texts.get(number);
    int length = to - from;
    if (length == 1 && isOwn && (Part.isWordCharacter(source.text().charAt(from)) || source.text().charAt(from) == '*' && source.isFilledIn())) letters.putIfAbsent(source.text().charAt(from), new Input(source.place(), source.text().substring(from, to)));
    if (length < 2) return false;
    long hash = Hash.of(source.text(), from, to);
    long place = (long) number << 44 | (long) from << 22 | length;
    int known = valueIn(source.text(), from, length, hash);
    if (known >= 0) {
      boolean isNews = isOwn && setOwn(known, source);
      if (source.weight() <= sourceOf(known).weight()) return isNews;
      values[known] = place;
      return true;
    }
    if (count == values.length) grow();
    values[count] = place;
    if (isOwn) setOwn(count, source);
    marks[count] = Hash.mark(hash);
    enter(count++);
    if (length >= LONG) {
      beginnings.add(Hash.of(source.text(), from, from + LONG));
      if (!longer.containsKey(length)) longer.put(length, Hash.power(length));
    }
    return true;
  }

  /** @return whether we did not know that yet */
  private boolean setOwn(int value, Input source) {
    BitSet sure = source.isMessage() ? guessed : own;
    boolean isNews = !sure.get(value) && !own.get(value);
    sure.set(value);
    if (isNews && sure == own && statements.size() < STATEMENTS && Query.isStatement(sourceOf(value).text(), begin(value), begin(value) + length(value))) {
      statements.add(new Draft(input(value, begin(value))));
    }
    return isNews;
  }

  private void grow() {
    values = Arrays.copyOf(values, 2 * count);
    marks = Arrays.copyOf(marks, 2 * count);
    table = new int[4 * count];
    lengths = new long[Math.min(table.length, 1 << 12)];
    for (int value = 0; value < count; value++) enter(value);
  }

  private void enter(int value) {
    int at = marks[value] >>> 1 + Integer.numberOfLeadingZeros(table.length);
    while (table[at] != 0) at = at + 1 & table.length - 1;
    table[at] = value + 1;
    lengths[Operand.pair(sourceOf(value).text(), begin(value)) & lengths.length - 1] |= 1L << Math.min(length(value), LONG);
  }

  /** What was added can be found from now on. While somebody searches, nothing may be added. */
  public Index ready() {
    if (characters / 16 > stretches.length) {
      stretches = new long[Integer.highestOneBit((int) Math.min(characters / 16, 1 << 20)) << 1];
      read = 0;
    }
    for (; read < texts.size(); read++) {
      Input input = texts.get(read);
      String text = input.text();
      long window = 0;
      for (int i = 0; i < text.length(); i++) {
        window = Hash.window(window, text.charAt(i));
        if (i < STRETCH - 1) continue;
        int bit = Hash.spread(window, stretches.length * 64);
        stretches[bit >> 6] |= 1L << bit;
      }
      climbs |= Places.holdsClimb(text);
      // Every page has a path, and it does not mean this disk.
      namesFiles |= !"path".equals(input.place()) && Places.holdsPath(text);
    }
    return this;
  }

  private Input sourceOf(int value) {
    return texts.get((int) (values[value] >>> 44));
  }

  private int begin(int value) {
    return (int) (values[value] >>> 22) & LONGEST;
  }

  private int length(int value) {
    return (int) values[value] & LONGEST;
  }

  /** The value, and what stands before it from {@code begin} on. */
  private Input input(int value, int begin) {
    Input source = sourceOf(value);
    return new Input(source.place(), source.text().substring(begin, begin(value) + length(value)));
  }

  /** What was sent, letter by letter, so that all of this can be made again. */
  public List<Input> sent() {
    return sent;
  }

  /** Every value, the texts themselves among them. */
  public List<Input> inputs() {
    var inputs = new ArrayList<Input>(count);
    for (int value = 0; value < count; value++) inputs.add(input(value, begin(value)));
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
   * Whether a link or a form may have brought something that a browser runs. If not, nobody has to look at the page. The names
   * and values of a form have equals signs between them, and those run nothing.
   */
  public boolean mayRun() {
    return texts.stream().anyMatch(input -> Input.isFromLink(input.place()) && RUNS.matcher(input.text()).find());
  }

  /** Whether {@code text} may have a stretch in common with something that was sent. */
  public boolean mayShare(String text) {
    return countStretches(fold(text), null) > 0;
  }

  /**
   * Whether {@code text} stands in one of the texts.
   *
   * @param chosen whether it counts only outside of what every request says
   */
  public boolean holds(String text, boolean chosen) {
    String folded = fold(text);
    if (countStretches(folded, null) < folded.length() - STRETCH + 1) return false;
    for (Input input : texts) if ((!chosen || !input.isReturnAddress()) && input.text().contains(folded)) return true;
    return false;
  }

  /**
   * Whether somebody who wrote this said that stretch of the script {@code text} as well, and more: for each line of it he wrote
   * another word beside it, too, or all of the line. Whoever filled in a place in his script did not write what is around it.
   */
  public boolean explains(String text, int from, int to) {
    String folded = fold(text);
    int lines = 0;
    for (int line = from, end; line < to; line = end + 1) {
      end = Math.min(to, endOfLine(folded, line));
      String piece = folded.substring(line, end).trim();
      if (!piece.isEmpty() && (++lines > LINES || !explains(folded, folded.indexOf(piece, line), piece))) return false;
    }
    return true;
  }

  private boolean explains(String text, int from, String piece) {
    int to = from + piece.length();
    for (Input input : texts) {
      String said = input.text();
      for (int at = said.indexOf(piece), left = AROUND; at >= 0 && left > 0; at = said.indexOf(piece, at + 1), left--) {
        int begin = from - countSame(text, from - 1, said, at - 1, -1);
        int end = to + countSame(text, to, said, at + piece.length(), 1);
        if (Written.countWords(text, begin, from) + Written.countWords(text, to, end) > 0 || new Part(null, begin, end, null, null).isLinesOf(text)) return true;
      }
    }
    return false;
  }

  /** How many characters are the same in both texts from there on, forwards or backwards to the end of the line. */
  private static int countSame(String text, int at, String other, int there, int step) {
    int count = 0;
    while (at >= 0 && at < text.length() && there >= 0 && there < other.length() && text.charAt(at) == other.charAt(there) && text.charAt(at) != '\n') {
      at += step;
      there += step;
      count++;
    }
    return count;
  }

  /** Whether one of the texts that have at least {@code size} characters stands in {@code text}. */
  public boolean isIn(String text, int size) {
    String folded = fold(text);
    for (Input input : texts) if (input.text().length() >= size && folded.contains(input.text())) return true;
    return false;
  }

  /**
   * Finds what was sent in {@code text}, or {@code text} in something that was sent.
   *
   * @param mayPick whether the program may have picked what it uses out of something longer
   */
  void find(String text, Look look, Picks mayPick, Found found) {
    if (text.length() == 1 && letters.get(fold(text.charAt(0))) instanceof Input letter) found.at(letter, 0, 1);
    findStars(text, found);
    if (text.length() < 2 || count == 0) return;
    boolean shared = look != Look.PIECES;
    String folded = fold(text);
    var known = new boolean[shared ? folded.length() : 0];
    int common = countStretches(folded, known);
    if (common == folded.length() - STRETCH + 1 || folded.length() < STRETCH) {
      Input whole = whole(folded, mayPick);
      if (whole != null) found.at(whole, 0, folded.length());
      // No other explanation can be better.
      if (whole != null && whole.weight() == Input.HEAVIEST) return;
    }
    // The longest one explains all that the others do.
    search(folded, (value, from, length) -> {
      if (!isSent(value) && (look == Look.VALUES || !mayPick.test(folded, sourceOf(value), from, from + length)) || look == Look.WHOLE && isPiece(value)) return false;
      found.at(input(value, begin(value)), from, from + length);
      return sourceOf(value).weight() == Input.HEAVIEST;
    });
    if (!shared || common == 0) return;
    var operand = new Operand(folded, known);
    Found picked = picked(folded, mayPick, found);
    for (int weight = Input.HEAVIEST; weight >= 0; weight--) {
      for (Input input : texts) {
        if (input.weight() != weight) continue;
        if (look != Look.VALUES) operand.findShared(input, picked);
        else findMost(operand, input, folded, picked);
      }
    }
  }

  /** Leaves out what says nothing by itself. */
  private static Found picked(String text, Picks mayPick, Found found) {
    return (source, from, to) -> {
      if (mayPick.test(text, source, from, to)) found.at(source, from, to);
    };
  }

  /** Finds where a directory is asked for everybody, when somebody sent a star. */
  private void findStars(String text, Found found) {
    if (!(letters.get('*') instanceof Input star)) return;
    for (Matcher each = EVERYBODY.matcher(text); each.find(); ) found.at(star, each.start() + 1, each.start() + 2);
  }

  /**
   * Finds the stretches that are almost all of {@code input}, and everything from the first to the last when they are most of
   * {@code text}. At both ends there may be lines of the program into which it wrote a value of his. Those are found alone.
   */
  private static void findMost(Operand operand, Input input, String text, Found found) {
    var common = new BitSet();
    operand.forget();
    operand.findShared(input, (source, from, to) -> {
      common.set(from, to);
      if (4 * (to - from) > 3 * source.text().length()) found.at(source, from, to);
    });
    if (2 * common.cardinality() <= text.length() || !standTogether(input.text(), text, common)) return;
    int from = common.nextSetBit(0);
    int to = common.length();
    for (int end = endOfLine(text, from); end < to && !common.get(end) && !text.substring(text.lastIndexOf('\n', from) + 1, from).isBlank(); end = endOfLine(text, from)) {
      found.at(input, from, common.nextClearBit(from));
      from = common.nextSetBit(end);
    }
    for (int before = text.lastIndexOf('\n', to - 1); before > from && !common.get(before) && !text.substring(to, endOfLine(text, to)).isBlank(); before = text.lastIndexOf('\n', to - 1)) {
      found.at(input, common.previousClearBit(to - 1) + 1, to);
      to = common.previousSetBit(before) + 1;
    }
    found.at(input, from, to);
  }

  /**
   * Whether the first and the last of the common stretches are about as near to each other in what was sent as in {@code text}. A
   * message names many things, and a short script soon holds two of them.
   */
  private static boolean standTogether(String sent, String text, BitSet common) {
    int from = common.nextSetBit(0);
    int to = common.length();
    String first = text.substring(from, common.nextClearBit(from));
    String last = text.substring(common.previousClearBit(to - 1) + 1, to);
    for (int at = sent.indexOf(first), end = -1; at >= 0; at = sent.indexOf(first, at + 1)) {
      if (end < at) end = sent.indexOf(last, at);
      if (end < 0) return false;
      if (end + last.length() - at <= 2 * (to - from)) return true;
    }
    return false;
  }

  private static int endOfLine(String text, int at) {
    int end = text.indexOf('\n', at);
    return end < 0 ? text.length() : end;
  }

  /**
   * Finds what says something by itself, although a longer text explains it as well: every text that holds all of
   * {@code text}, the values that the client sent as such, and the paths that it climbed to. When {@code text} is a document
   * that it sent, the values in there are only what they look like.
   *
   * <p>Several values may be the same bytes of a message, each read in another way. The longest one that is here was read
   * right. The others begin with it, or behind a letter or two that belong to its length.
   *
   * @param look whether to look for the stretches that each text has in common with this one, too
   */
  void findEach(String text, Look look, Picks mayPick, Found found) {
    findStars(text, found);
    if (text.length() < 2 || count == 0) return;
    boolean shared = look == Look.STRETCHES || look == Look.WHOLE;
    String folded = fold(text);
    var known = new boolean[shared ? folded.length() : 0];
    int common = countStretches(folded, known);
    if (common >= folded.length() - STRETCH + 1) {
      for (Input input : texts) if (Operand.standsIn(input.text(), folded) && mayPick.test(folded, input, 0, folded.length())) found.at(input, 0, folded.length());
    }
    if (shared && common > 0) {
      var operand = new Operand(folded, known);
      Found picked = picked(folded, mayPick, found);
      for (Input input : texts) {
        operand.findShared(input, picked);
        operand.forget();
      }
    }
    Index inside = Written.isDocument(folded) ? new Written(folded).all() : null;
    var ends = new int[folded.length()]; // of the longest value that begins there
    search(folded, (value, from, length) -> {
      int end = from + length;
      int begin = climbs ? beginOfClimb(sourceOf(value).text(), begin(value)) : begin(value);
      boolean isOwn = look == Look.WHOLE ? !isPiece(value) : own.get(value) || guessed.get(value) && !isReadBetter(ends, from, end);
      if (isOwn || guessed.get(value)) ends[from] = Math.max(ends[from], end);
      Input source = input(value, begin);
      int steps = begin(value) - begin;
      // While the steps up stand in front of it, nobody has worked out where they lead, and more of the text is there. Whoever
      // mentions ../etc in a sentence has not named /etc/gitconfig.
      boolean isClimb = !folded.regionMatches(from - steps, source.text(), 0, steps)
          && (!Places.isDirectory(folded, end) || source.text().equals(sourceOf(value).text()) || isSent(source.text()));
      if (isClimb || isOwn && length < folded.length() && (inside == null || !inside.knows(folded.substring(from, end)))) found.at(source, from, end);
      return false;
    });
  }

  /** Whether the client sent the value as such. */
  private boolean isSent(int value) {
    return own.get(value) || guessed.get(value);
  }

  private boolean isSent(String folded) {
    int value = valueIn(folded, 0, folded.length(), Hash.of(folded, 0, folded.length()));
    return value >= 0 && isSent(value);
  }

  /** Whether the value is only a part of what was sent. */
  private boolean isPiece(int value) {
    return 4 * length(value) <= 3 * sourceOf(value).text().length();
  }

  private static boolean isReadBetter(int[] ends, int from, int end) {
    for (int at = Math.max(0, from - 2); at < from; at++) if (ends[at] >= end) return true;
    return ends[from] > end;
  }

  List<Draft> statements() {
    return statements;
  }

  /** What the client sent as such with {@code piece} in it. Nobody has to look at more than a few. */
  List<Input> around(String piece) {
    var around = new ArrayList<Input>();
    for (int value = own.nextSetBit(0); value >= 0 && around.size() < AROUND; value = own.nextSetBit(value + 1)) {
      Input input = input(value, begin(value));
      if (Hash.isIn(input.text(), piece)) around.add(input);
    }
    return around;
  }

  /** Whether {@code text} is one of the values. */
  public boolean knows(String text) {
    String folded = fold(text);
    return valueIn(folded, 0, folded.length(), Hash.of(folded, 0, folded.length())) >= 0;
  }

  /** Goes through the values that stand in {@code text}, and at each place through the longest first. */
  private void search(String text, Hit hit) {
    long[] hashes = Hash.of(text);
    for (int from = 0; from + 1 < text.length(); from++) {
      long open = lengths[Operand.pair(text, from) & lengths.length - 1];
      if (open < 0 && searchLonger(text, hashes, from, hit)) continue;
      for (open &= Long.MAX_VALUE; open != 0; ) {
        int length = 63 - Long.numberOfLeadingZeros(open);
        open ^= 1L << length;
        if (from + length <= text.length() && isHit(text, from, length, Hash.between(hashes, from, length), hit)) break;
      }
    }
  }

  private boolean searchLonger(String text, long[] hashes, int from, Hit hit) {
    if (from + LONG > text.length() || !beginnings.contains(Hash.between(hashes, from, LONG))) return false;
    for (Map.Entry<Integer, Long> each : longer.headMap(text.length() - from, true).descendingMap().entrySet()) {
      int length = each.getKey();
      if (isHit(text, from, length, hashes[from + length] - hashes[from] * each.getValue(), hit)) return true;
    }
    return false;
  }

  private boolean isHit(String text, int from, int length, long hash, Hit hit) {
    int value = valueIn(text, from, length, hash);
    if (value < 0) return false;
    // Where a text in a message ends is a guess. When a word goes on there, it was a wrong one.
    boolean isGuess = !own.get(value) && sourceOf(value).isMessage();
    return (isGuess ? Operand.isApart(text, from, length) : Operand.isWhole(text, from, length)) && hit.at(value, from, length);
  }

  /** Whoever writes {@code ../../conf/x.xml} says more than {@code conf/x.xml}. {@code a/../b.pdf} says no more than {@code b.pdf}. */
  private static int beginOfClimb(String text, int at) {
    if (!text.startsWith("../", at - 3)) return at;
    int begin = at;
    while (begin > 0 && UseFile.inPath(text.charAt(begin - 1))) begin--;
    return Places.climbs(text.substring(begin, at)) ? begin : at;
  }

  /** The value that the {@code length} characters of {@code text} at {@code from} are, or -1. */
  private int valueIn(String text, int from, int length, long hash) {
    int mark = Hash.mark(hash);
    for (int at = mark >>> 1 + Integer.numberOfLeadingZeros(table.length); table[at] != 0; at = at + 1 & table.length - 1) {
      int value = table[at] - 1;
      if (marks[value] == mark && length(value) == length && text.regionMatches(from, sourceOf(value).text(), begin(value), length)) return value;
    }
    return -1;
  }

  /** A text that holds {@code text} as something of its own, or null. */
  private Input whole(String text, Picks mayPick) {
    Input best = null;
    for (Input input : texts) {
      if (best != null && input.weight() <= best.weight() || !Operand.standsIn(input.text(), text) || !mayPick.test(text, input, 0, text.length())) continue;
      best = input;
      if (best.weight() == Input.HEAVIEST) return best;
    }
    return best;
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

  static char fold(char c) {
    // There are letters that only become the same when they are large.
    return c < 128 ? FOLDED[c] : Character.toLowerCase(Character.toUpperCase(c));
  }

  /**
   * How many stretches of a text were sent. Now and then it counts one too many, and never one too few.
   *
   * @param known gets where they begin, unless it is null or empty
   */
  private int countStretches(String text, boolean[] known) {
    int count = 0;
    long window = 0;
    for (int i = 0; i < text.length(); i++) {
      window = Hash.window(window, text.charAt(i));
      if (i < STRETCH - 1) continue;
      int bit = Hash.spread(window, stretches.length * 64);
      if ((stretches[bit >> 6] & 1L << bit) == 0) continue;
      count++;
      if (known != null && known.length > 0) known[i - STRETCH + 1] = true;
    }
    return count;
  }
}
