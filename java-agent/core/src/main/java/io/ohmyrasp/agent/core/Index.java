package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Operand.STRETCH;

import io.ohmyrasp.agent.core.Operand.Found;
import io.ohmyrasp.agent.core.Operation.Look;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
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

  /**
   * A path that goes up.
   *
   * @param end its last step up and what stands behind it
   * @param isSent whether the client sent the path as such, and did not only mention it
   * @param isCut whether the ending of the file is not in there, which a program may take off
   */
  private record Climb(Input end, boolean isSent, boolean isCut) {}

  /**
   * A text in which a value may overlap itself again and again, as two quotes do in a thousand quotes. It would take much too
   * long to look at each place, and the first few and the last few tell all there is to tell.
   */
  private static final class Rows {
    private static final int FEW = 4;

    private final String text;
    private final long[] hashes;
    /** For each value, by its hash, where it stood last, and where it counted last. */
    private final Map<Long, int[]> rows = new HashMap<>();

    private Rows(String text) {
      this.text = text;
      hashes = Hash.of(text);
    }

    private long hash(int from, int length, long power) {
      return hashes[from + length] - hashes[from] * power;
    }

    /** Whether the value stands in the middle of such a row, and the next one begins before the last one that counted ends. */
    private boolean isInside(int from, int length, long power) {
      int[] row = rows.computeIfAbsent(hash(from, length, power), first -> new int[] {from - length, from - length});
      int step = from - row[0];
      row[0] = from;
      boolean isInside = from + step <= row[1] + length && repeats(from - FEW * step, step, length + (2 * FEW - 1) * step);
      if (!isInside) row[1] = from;
      return isInside;
    }

    /** Whether the {@code length} characters from there on are the same again one step further. */
    private boolean repeats(int from, int step, int length) {
      long power = Hash.power(length);
      return from >= 0 && from + step + length <= text.length() && hash(from, length, power) == hash(from + step, length, power);
    }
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
  /** So many statements are looked at, so many texts with a piece in them, and so many places where a line stands in one. */
  private static final int STATEMENTS = 1 << 10;
  private static final int AROUND = 1 << 5;
  private static final int PLACES = 1 << 5;
  /** Whoever sends a script with more lines answers for all of it. */
  private static final int LINES = 1 << 10;
  /** To read so much again takes longer than to keep what was read. */
  private static final int MUCH = 1 << 12;
  /** Two dots may also stand in a name, or at the end of a sentence. */
  private static final Pattern STEP_UP = Pattern.compile("(?<![\\w.])\\.\\.(?![\\w.])");
  /** Without one of these a text only says something, wherever in a page it ends up. */
  private static final Pattern RUNS = Pattern.compile("[<\"'`(;]|[apst]\\s*:|/\\s*/|(?:\\bon|[.\\]])\\w*+\\s*+=|(?:[\\s,:?{}>/\\[=\\x7f-\\uffff](?:[\\w$]++\\s*+)?|[-+*/%|^?>&])=\\s*+[^\\s=&]");
  /** Each character in the one case in which everything is compared. */
  private static final char[] FOLDED = new char[128];

  static {
    for (char c = 0; c < FOLDED.length; c++) FOLDED[c] = c >= 'A' && c <= 'Z' ? (char) (c + 32) : c == '\\' ? '/' : c;
  }

  /** What was sent, letter by letter, by the number of the text. */
  private final Map<Integer, Input> sent = new LinkedHashMap<>();
  /** The texts in one case. */
  private final List<Input> texts = new ArrayList<>();
  /** Of what each of them is another form: the number of that text, and where in it. Null for those that were sent like this. */
  private final List<int[]> origins = new ArrayList<>();
  /** What the client wrote, for each way to look at it that somebody asked for: first what tells most about him, and last the return addresses. */
  private final Map<Look, List<List<Input>>> sources = new ConcurrentHashMap<>();
  /** The values that he sent as such, for whoever asks what a program left of them, or null while nobody did. */
  private volatile Cleaned cleaned;
  /** The same at a glance, once somebody wanted to know. */
  private final Glance[] glances = new Glance[Glance.For.values().length];
  /** The values that are new since this was ready, or of which more was learnt since then. */
  private final BitSet fresh = new BitSet();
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
  private int longest;
  /** The values that the client sent as such and that begin like a statement. */
  private final List<Draft> statements = new ArrayList<>();
  /** For each value that stands behind the steps of a path that goes up, that path. */
  private final Map<Integer, Climb> climbs = new HashMap<>();
  /** The values that are documents, and the texts in which they stand. */
  private final BitSet documents = new BitSet();
  private final BitSet holders = new BitSet();
  private boolean goesUp;
  private boolean namesFiles;
  /** What {@link #readAgain} has read, by where that stands. */
  private final Map<List<Integer>, Index> readAgain = new ConcurrentHashMap<>();

  // What was sent.

  /**
   * Adds a text as it was sent.
   *
   * @return its number, or -1 when it tells nothing new
   */
  int add(String place, String text) {
    int number = add(place, text, true, null);
    if (number >= 0) sent.put(number, new Input(place, text));
    return number;
  }

  /** Adds a form that a program may give to what stands in text {@code number} from {@code from} to {@code to}. */
  int add(int number, int from, int to, String form, boolean isOwn) {
    return add(texts.get(number).place(), form, isOwn, new int[] {number, from, to});
  }

  /** As much of a text as there is room for. */
  static String kept(String text) {
    return text.substring(0, Math.min(text.length(), LONGEST));
  }

  private int add(String place, String text, boolean isOwn, int[] origin) {
    int number = texts.size();
    if (number == MOST) return -1;
    var input = new Input(place, fold(kept(text)));
    texts.add(input);
    origins.add(origin);
    if (add(number, 0, input.text().length(), isOwn)) {
      characters += input.text().length();
      longest = Math.max(longest, input.text().length());
      return number;
    }
    texts.remove(number);
    origins.remove(number);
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
      fresh.set(known);
      return true;
    }
    if (count == values.length) grow();
    values[count] = place;
    if (isOwn) setOwn(count, source);
    marks[count] = Hash.mark(hash);
    fresh.set(count);
    enter(count++);
    if (length >= LONG) {
      beginnings.add(Hash.of(source.text(), from, from + LONG));
      if (!longer.containsKey(length)) longer.put(length, Hash.power(length));
    }
    return true;
  }

  /**
   * Adds what stands from {@code from} on, behind the last step up of the path that begins at {@code path}. Whoever writes
   * {@code ../../conf/x.xml} says more than {@code conf/x.xml}. {@code a/../b.pdf} says no more than {@code b.pdf}. A program that
   * keeps pictures in another format takes the ending off, so {@code ../../conf/x.xml.png} leads there as well.
   */
  void addClimb(int number, int path, int from, int to, boolean isSent) {
    addClimb(number, path, from, to, isSent, false);
    String text = texts.get(number).text();
    int ending = text.lastIndexOf('.', to - 1);
    if (text.lastIndexOf('/', to - 1) < ending) addClimb(number, path, from, ending, isSent, true);
  }

  private void addClimb(int number, int path, int from, int to, boolean isSent, boolean isCut) {
    add(number, from, to, false);
    Input source = texts.get(number);
    int value = valueIn(source.text(), from, to - from, Hash.of(source.text(), from, to));
    if (value < 0 || !Places.climbs(source.text().substring(path, from))) return;
    var climb = new Climb(new Input(source.place(), source.text().substring(from - 3, to)), isSent, isCut);
    climbs.merge(value, climb, (old, now) -> new Climb(now.end.weight() > old.end.weight() ? now.end : old.end, old.isSent || now.isSent, old.isCut && now.isCut));
  }

  /** What stands there is a document. What a client wrote are the values in it, and its own quotes are nobody's word. */
  void setDocument(int number, int from, int to) {
    String text = texts.get(number).text();
    int value = valueIn(text, from, to - from, Hash.of(text, from, to));
    if (value < 0) return;
    documents.set(value);
    holders.set(number);
  }

  /** @return whether we did not know that yet */
  private boolean setOwn(int value, Input source) {
    BitSet sure = source.isMessage() ? guessed : own;
    boolean isNews = !sure.get(value) && !own.get(value);
    sure.set(value);
    if (isNews) fresh.set(value);
    if (isNews && sure == own && statements.size() < STATEMENTS && Query.isStatement(sourceOf(value).text(), begin(value), begin(value) + length(value))) {
      statements.add(new Draft(input(value)));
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
    for (int value = fresh.nextSetBit(0); value >= 0; value = fresh.nextSetBit(value + 1)) {
      if (cleaned != null && isSent(value)) addTo(cleaned, value);
      for (Map.Entry<Look, List<List<Input>>> each : sources.entrySet()) addTo(each.getValue(), each.getKey(), value);
    }
    if (!fresh.isEmpty()) Arrays.fill(glances, null);
    fresh.clear();
    int wanted = Integer.highestOneBit((int) Math.min(characters / 16, 1 << 20)) << 1;
    if (wanted > stretches.length) {
      stretches = new long[wanted];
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
      goesUp = goesUp || text.contains("..") && STEP_UP.matcher(text).find();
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

  private Input input(int value) {
    Input source = sourceOf(value);
    return new Input(source.place(), source.text().substring(begin(value), begin(value) + length(value)));
  }

  synchronized Glance glance(Glance.For sought) {
    Glance known = glances[sought.ordinal()];
    if (known != null) return known;
    known = new Glance(sought);
    for (Input input : sent.values()) known.add(input.place(), input.text());
    return glances[sought.ordinal()] = known;
  }

  /** What was sent, letter by letter, so that all of this can be made again. */
  public Collection<Input> sent() {
    return sent.values();
  }

  /** Every value, the texts themselves among them, and the letters. */
  public List<Input> inputs() {
    var inputs = new ArrayList<Input>(letters.values());
    for (int value = 0; value < count; value++) inputs.add(input(value));
    return inputs;
  }

  // Questions.

  /** Whether one of the texts may hold a path that goes up. */
  boolean goesUp() {
    return goesUp;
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
    return texts.stream().anyMatch(input -> Input.isFromLink(input.place()) && runs(input.text()));
  }

  static boolean runs(String text) {
    return RUNS.matcher(text).find();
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
      end = folded.indexOf('\n', line);
      end = end == -1 ? to : Math.min(to, end);
      String piece = folded.substring(line, end).trim();
      if (!piece.isEmpty() && (++lines > LINES || !explains(folded, folded.indexOf(piece, line), piece))) return false;
    }
    return true;
  }

  private boolean explains(String text, int from, String piece) {
    int to = from + piece.length();
    for (Input input : texts) {
      String said = input.text();
      for (int at = said.indexOf(piece), i = 0; at != -1 && i < PLACES; at = said.indexOf(piece, at + 1), i++) {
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
      found.at(input(value), from, from + length);
      return sourceOf(value).weight() == Input.HEAVIEST;
    });
    if (!shared || common == 0) return;
    Found picked = picked(folded, mayPick, found);
    // A command of one line has values in it, and one of more lines may be a script of his.
    Copy copy = look == Look.VALUES || look == Look.STRETCHES && folded.contains("\n") ? new Copy(folded) : null;
    if (copy == null && !mayShare(folded, known)) return;
    var operand = new Operand(folded, known);
    for (List<Input> some : sources(look)) {
      for (Input input : some) {
        if (copy != null) copy.find(input, mayPick, found);
        if (look != Look.VALUES) operand.findShared(input, picked);
      }
    }
  }

  private List<List<Input>> sources(Look look) {
    List<List<Input>> all = sources.get(look);
    if (all == null) {
      all = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
      for (int value = 0; value < count; value++) addTo(all, look, value);
      sources.put(look, all);
    }
    return all;
  }

  /**
   * Adds the value if it is something to look through: every text, and of a document the values in it. A page may show the document
   * itself, and a program may look like one.
   */
  private void addTo(List<List<Input>> all, Look look, int value) {
    Input text = sourceOf(value);
    boolean isWhole = length(value) == text.text().length();
    boolean isInDocument = length(value) >= STRETCH && own.get(value) && holders.get((int) (values[value] >>> 44));
    boolean isSource = (isWhole || isInDocument && look != Look.WHOLE) && (look == Look.WHOLE || look == Look.VALUES || !documents.get(value));
    if (isSource) all.get(Input.HEAVIEST - text.weight()).add(input(value));
  }

  /** Whether a stretch that somebody sent may be in the text, as long as it has to be. */
  private static boolean mayShare(String text, boolean[] known) {
    int least = Operand.least(text) - STRETCH + 1;
    int row = 0;
    for (int at = 0; at < known.length && row < least; at++) row = known[at] ? row + 1 : 0;
    return row >= least;
  }

  /** Finds what the client sent as such in {@code text}, which is in one case, after the program took something out of it. */
  void findCleaned(String text, Query query, Found found) {
    Cleaned all = cleaned;
    if (all == null) {
      all = new Cleaned(this);
      for (int value = 0; value < count; value++) if (isSent(value)) addTo(all, value);
      cleaned = all;
    }
    all.find(text, query, found);
  }

  private void addTo(Cleaned all, int value) {
    all.add(sourceOf(value), begin(value), begin(value) + length(value), documents.get(value), own.get(value), (int) (values[value] >>> 44));
  }

  /** From where in what was sent it comes in the end: the number of a text, and where in it. */
  List<Integer> root(int[] origin) {
    int[] root = origin;
    while (origins.get(root[0]) instanceof int[] made) root = made;
    return List.of(root[0], root[1], root[2]);
  }

  /** What a program finds that reads by itself what was sent at {@code root}. Much is read once, because many operations may ask for the same. */
  Index readAgain(List<Integer> root) {
    return root.get(2) - root.get(1) < MUCH ? alone(root) : readAgain.computeIfAbsent(root, this::alone);
  }

  private Index alone(List<Integer> root) {
    Input source = sent.get(root.get(0));
    var written = new Written();
    written.add(source.place(), source.text().substring(root.get(1), root.get(2)));
    return written.all();
  }

  /** How long the longest text is. */
  int longest() {
    return longest;
  }

  /** How far something reaches in {@code text} that was sent as such and begins at each place or before it. */
  int[] reach(String text) {
    var reach = new int[text.length()];
    // At each place the longest one comes first.
    search(text, (value, from, length) -> {
      if (isSent(value)) reach[from] = from + length;
      return isSent(value);
    });
    for (int i = 1; i < reach.length; i++) reach[i] = Math.max(reach[i], reach[i - 1]);
    return reach;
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
    // This is how (uid=*) ends. A filter alone needs no parentheses.
    for (int at = text.indexOf("=*"); at != -1; at = text.indexOf("=*", at + 2)) if (at + 2 == text.length() || text.charAt(at + 2) == ')') found.at(star, at + 1, at + 2);
  }

  /**
   * Finds what says something by itself, although a longer text explains it as well: every text that holds all of
   * {@code text}, the values that the client sent as such, and the paths that it climbed to. When {@code text} is a document
   * that it sent, the values in there are only what they look like.
   *
   * <p>Several values may be the same bytes of a message, each read in another way. The longest one that is here was read
   * right. The others begin with it, or behind a letter or two that belong to its length.
   *
   * @param text in one case
   * @param look whether to look for the stretches that each text has in common with this one, too
   */
  void findEach(String text, Look look, Picks mayPick, Found found) {
    findStars(text, found);
    if (text.length() < 2 || count == 0) return;
    boolean shared = look == Look.STRETCHES || look == Look.WHOLE;
    var known = new boolean[shared ? text.length() : 0];
    int common = countStretches(text, known);
    if (common >= text.length() - STRETCH + 1) {
      for (Input input : texts) if (Operand.standsIn(input.text(), text) && mayPick.test(text, input, 0, text.length())) found.at(input, 0, text.length());
    }
    if (shared && common != 0 && mayShare(text, known)) {
      var operand = new Operand(text, known);
      Found picked = picked(text, mayPick, found);
      for (List<Input> some : sources(look)) {
        for (Input input : some) {
          operand.findShared(input, picked);
          operand.forget();
        }
      }
    }
    Index inside = Written.isDocument(text) ? new Written(text).all() : null;
    var ends = new int[text.length()]; // of the longest value that begins there
    search(text, (value, from, length) -> {
      int end = from + length;
      Climb climb = climbs.get(value);
      boolean isOwn = look == Look.WHOLE ? !isPiece(value) : own.get(value) || guessed.get(value) && !isReadBetter(ends, from, end);
      if (isOwn || guessed.get(value)) ends[from] = Math.max(ends[from], end);
      // While a step up stands in front of it, nobody has worked out where that leads, and more of the text is there, unless its
      // end is gone. Whoever mentions ../etc in a sentence has not named /etc/gitconfig.
      boolean isClimb = climb != null && (climb.isSent || !Places.isDirectory(text, end)) && Places.isName(text, from, end)
          && (climb.isCut ? end == text.length() : !text.startsWith("../", from - 3));
      if (isClimb) found.at(climb.end, from, end);
      else if (isOwn && length < text.length() && (inside == null || !inside.knows(text.substring(from, end).trim()))) found.at(input(value), from, end);
      return false;
    });
  }

  /** Whether the client sent the value as such. */
  private boolean isSent(int value) {
    return own.get(value) || guessed.get(value);
  }

  /** Whether the value is only a part of what was sent. */
  private boolean isPiece(int value) {
    return !Operand.isNearlyAll(length(value), sourceOf(value).text().length());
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
      Input input = input(value);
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
    var rows = new Rows(text);
    for (int from = 0; from + 1 < text.length(); from++) {
      long open = lengths[Operand.pair(text, from) & lengths.length - 1];
      if (open < 0 && searchLonger(rows, from, hit)) continue;
      for (open &= Long.MAX_VALUE; open != 0; ) {
        int length = 63 - Long.numberOfLeadingZeros(open);
        open ^= 1L << length;
        if (from + length <= text.length() && isHit(rows, from, length, Hash.power(length), hit)) break;
      }
    }
  }

  private boolean searchLonger(Rows rows, int from, Hit hit) {
    if (from + LONG > rows.text.length() || !beginnings.contains(rows.hash(from, LONG, Hash.power(LONG)))) return false;
    for (Map.Entry<Integer, Long> each : longer.headMap(rows.text.length() - from, true).descendingMap().entrySet()) {
      if (isHit(rows, from, each.getKey(), each.getValue(), hit)) return true;
    }
    return false;
  }

  private boolean isHit(Rows rows, int from, int length, long power, Hit hit) {
    String text = rows.text;
    long hash = rows.hash(from, length, power);
    // To compare a long one takes longer than to ask for its row, and to keep a row for what is no value takes room.
    boolean mayBeOne = next(slot(Hash.mark(hash)), Hash.mark(hash), length) >= 0 && !rows.isInside(from, length, power);
    int value = mayBeOne ? valueIn(text, from, length, hash) : -1;
    if (value < 0) return false;
    // Where a text in a message ends is a guess. When a word goes on there, it was a wrong one.
    boolean isGuess = !own.get(value) && sourceOf(value).isMessage();
    return (isGuess ? Operand.isApart(text, from, length) : Operand.isWhole(text, from, length)) && hit.at(value, from, length);
  }

  /** The value that the {@code length} characters of {@code text} at {@code from} are, or -1. */
  private int valueIn(String text, int from, int length, long hash) {
    int mark = Hash.mark(hash);
    for (int at = next(slot(mark), mark, length); at >= 0; at = next(at + 1 & table.length - 1, mark, length)) {
      int value = table[at] - 1;
      if (text.regionMatches(from, sourceOf(value).text(), begin(value), length)) return value;
    }
    return -1;
  }

  private int slot(int mark) {
    return mark >>> 1 + Integer.numberOfLeadingZeros(table.length);
  }

  /** Where the table holds the next value of this length with this mark, from {@code at} on, or -1. */
  private int next(int at, int mark, int length) {
    while (table[at] != 0 && (marks[table[at] - 1] != mark || length(table[at] - 1) != length)) at = at + 1 & table.length - 1;
    return table[at] == 0 ? -1 : at;
  }

  /** A text that holds {@code text} as something of its own, or null. */
  private Input whole(String text, Picks mayPick) {
    for (List<Input> some : sources(Look.WHOLE)) {
      for (Input input : some) if (Operand.standsIn(input.text(), text) && mayPick.test(text, input, 0, text.length())) return input;
    }
    return null;
  }

  /** {@code text} in one case, and with one kind of slash, because Windows takes both. Every character stays where it is. */
  static String fold(String text) {
    // The first loop has no branch: see Skim.
    char[] folded = text.toCharArray();
    int others = 0;
    int changed = 0;
    for (int i = 0; i < folded.length; i++) {
      int c = folded[i];
      int other = FOLDED.length - 1 - c >> 31;
      int letter = FOLDED[c & ~other] | c & other;
      others |= other;
      changed |= letter ^ c;
      folded[i] = (char) letter;
    }
    for (int i = 0; others != 0 && i < folded.length; i++) {
      char letter = fold(folded[i]);
      changed |= letter ^ folded[i];
      folded[i] = letter;
    }
    return changed == 0 ? text : new String(folded);
  }

  static char fold(char c) {
    if (c < 128) return FOLDED[c];
    // The scripts of East Asia know only one case. Of the others there are letters that only become the same when they are large.
    return c >= '\u2E80' && c < '\uA640' || c >= '\uAC00' && c < '\uD800' ? c : Character.toLowerCase(Character.toUpperCase(c));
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
