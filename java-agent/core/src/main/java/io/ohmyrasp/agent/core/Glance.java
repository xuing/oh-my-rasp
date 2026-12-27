package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.text.Normalizer;
import java.util.List;
import java.util.regex.Pattern;

/**
 * What somebody sent, looked at in passing. To take it apart takes much longer, and mostly that only shows that the program does what
 * it always does.
 *
 * <p>Whatever {@link Written} finds is here, in whatever way it was written. The other way round it may well be wrong.
 */
public final class Glance implements Taker {
  /** What somebody wants to know. Few ask for more than the words, so each takes a look of its own. */
  public enum For {
    WORDS,
    /** Those that go up, or from the root of a disk through a directory. */
    PATHS,
    /** What a browser runs, in a link or in a form. */
    SCRIPTS
  }

  /** How often a text is decoded. */
  private static final int DECODED = 3;
  /** All that is looked at may be this many times as long as what was sent, and this much longer. */
  private static final int FORMS = 16;
  private static final int ROOM = 1 << 16;
  /** So many words are kept of one request, and of all that came in lately. They take some megabytes. */
  private static final int MOST_OF_ONE = 1 << 17;
  private static final int MOST_OF_ALL = 1 << 19;
  /** So many words may hang together, as they do in the name of a machine or of a page, and so long is the longest name. */
  private static final int MOST_WORDS = 1 << 6;
  private static final int LONGEST = 1 << 8;
  /** With this one part of a text ends that is taken as it is, and the next one begins. */
  private static final String NEXT_PART = "]]><![CDATA[";

  private static final Pattern STEPS = Pattern.compile("[/;]");
  /** For the words by which a request says to whom it was sent and from where it came. */
  private static final long RETURN = 0x5555555555555555L;

  /** What is in a header with this hash. Many hold secrets, so the text itself is not kept. */
  private record Header(long hash, Glance words) {}

  /** A browser sends most of its headers again with every request, and there may be two who look at each. */
  private static final Header[] HEADERS = new Header[1 << 10];
  private static final int LONGEST_HEADER = 1 << 10;

  private final For sought;
  private final int most;
  /** The words by their hashes, each in its place or in the next one that is free. */
  private long[] words;
  private int count;
  private long room = ROOM;
  /** Tells the words that are looked at now from the same ones elsewhere. */
  private long mark;
  /** Whether something in there was too much for this. Then only taking it apart tells what it says. */
  private boolean isHidden;
  private boolean goesUp;
  private boolean namesFiles;
  private boolean mayRun;
  /** Whether an address may be written there in groups, which stands for one in numbers. */
  private boolean hasGroups;

  public Glance(For sought) {
    this(sought, sought == For.WORDS ? 1 << 9 : 2, MOST_OF_ONE);
  }

  private Glance(For sought, int size, int most) {
    this.sought = sought;
    this.most = most;
    words = new long[size];
  }

  /** The words of many who sent something. */
  public static Glance ofAll() {
    return new Glance(For.WORDS, 1 << 9, MOST_OF_ALL);
  }

  /** The words of what was taken apart, for when that had to be. */
  public static Glance of(Index index) {
    var glance = new Glance(For.WORDS);
    for (Input input : index.inputs()) {
      glance.mark = input.isReturnAddress() ? RETURN : 0;
      glance.look(input.text());
    }
    return glance;
  }

  @Override
  public void add(String place, String text) {
    if (text == null || text.isEmpty() || sought == For.SCRIPTS && (mayRun || !Input.isFromLink(place))) return;
    room += (long) FORMS * text.length();
    mark = Input.isReturnAddress(place) ? RETURN : 0;
    take(place, text, 0);
    // Where a letter is written by its number, nobody can tell whether a semicolon belongs to that or ends a step of the path.
    if (place.equals("path") && text.contains("&#")) for (String step : STEPS.split(text)) take(place, step, 0);
  }

  @Override
  public boolean looksInside() {
    return true;
  }

  /** Cookies need not be told apart. What a client shows to log in stands behind a word that says how. */
  @Override
  public void addHeader(String name, String value) {
    if (value == null || sought == For.SCRIPTS) return;
    if (sought == For.WORDS && value.length() < LONGEST_HEADER) add(wordsOf(value), Input.isOfReturn(name) ? RETURN : 0);
    else add("header " + name, value);
    if (name.equalsIgnoreCase("authorization")) add("header", value.substring(value.indexOf(' ') + 1));
  }

  private static Glance wordsOf(String value) {
    long hash = Hash.of(value, 0, value.length());
    int place = Hash.mark(hash) & HEADERS.length - 1;
    Header known = HEADERS[place];
    if (known != null && known.hash == hash) return known.words;
    var words = new Glance(For.WORDS, 1 << 5, MOST_OF_ONE);
    words.add("header", value);
    HEADERS[place] = new Header(hash, words);
    return words;
  }

  /** Takes over what the other one has seen. */
  public void add(Glance other) {
    add(other, 0);
  }

  private void add(Glance other, long mark) {
    for (long word : other.words) if (word != 0) add(word ^ mark);
    isHidden |= other.isHidden;
    goesUp |= other.goesUp;
    namesFiles |= other.namesFiles;
    mayRun |= other.mayRun;
    hasGroups |= other.hasGroups;
  }

  /** Nobody can tell from here what else was sent. */
  public void hide() {
    isHidden = true;
    words = new long[2];
    count = 0;
  }

  public boolean isHidden() {
    return isHidden;
  }

  // Questions.

  /** Whether the machine {@code host}, or any other word, may be named there. */
  public boolean mayName(String host) {
    return mayChoose(host) || isNamed(host, RETURN);
  }

  /** The same other than as the server to which the request was sent, or the page from which it came. */
  public boolean mayChoose(String host) {
    return isNamed(host, 0);
  }

  private boolean isNamed(String host, long mark) {
    String name = Index.fold(host);
    boolean isSeen = !name.isEmpty() && name.length() < LONGEST && isInWord(name.charAt(0)) && isInWord(name.charAt(name.length() - 1));
    for (int i = 0; isSeen && i < name.length(); i++) isSeen = isInName(name.charAt(i));
    if (isHidden || !isSeen || sought != For.WORDS || has(name, mark)) return true;
    String address = Address.inNumbers(name);
    return address != null && (hasGroups || has(address, mark));
  }

  /** Whether {@code text} may stand there. What it begins and ends with may be a piece of a longer word. */
  public boolean mayHold(String text) {
    String folded = Index.fold(text);
    int from = 0;
    while (from < folded.length() && isInWord(folded.charAt(from))) from++;
    for (int to; !isHidden && from < folded.length(); from = to) {
      while (from < folded.length() && !isInWord(folded.charAt(from))) from++;
      for (to = from; to < folded.length() && isInWord(folded.charAt(to)); to++) {}
      if (from != to && to < folded.length() && !mayName(folded.substring(from, to))) return false;
    }
    return true;
  }

  /** Whether a path may go up there. */
  boolean mayGoUp() {
    return isHidden || goesUp || sought != For.PATHS;
  }

  /** Whether a path may go from the root of a disk through a directory there. */
  public boolean mayNameFiles() {
    return isHidden || namesFiles || sought != For.PATHS;
  }

  /** Whether a link or a form may have brought something that a browser runs. */
  public boolean mayRun() {
    return isHidden || mayRun || sought != For.SCRIPTS;
  }

  // What was sent, in every way in which a program may read it.

  private void take(String place, String text, int decoded) {
    if ((room -= text.length()) < 0) hide();
    if (isHidden) return;
    int kinds = look(text);
    if (sought == For.WORDS && place.equals(Input.MESSAGE)) {
      // The first letter or two of a text in a message may be a part of its length.
      String word = text.trim();
      for (int from = 1; from <= 2 && from < word.length(); from++) look(word.substring(from));
    }
    if (sought == For.PATHS && !namesFiles && (kinds & Sign.SLASH) != 0 && !place.equals("path")) namesFiles = Places.holdsPath(Index.fold(text));
    if (sought == For.SCRIPTS && !mayRun && (kinds & Sign.RUNS) != 0) mayRun = Index.runs(Index.fold(text));
    if ((kinds & Sign.PERCENT) != 0) decode(place, text, Decoded.percent(text), decoded);
    // Only what a browser runs has blanks between its signs.
    if ((kinds & Sign.PLUS) != 0 && sought == For.SCRIPTS) decode(place, text, Decoded.percent(text.replace('+', ' ')), decoded);
    if ((kinds & Sign.BACKSLASH) != 0) {
      decode(place, text, Decoded.unicode(text), decoded);
      decode(place, text, Written.unquoted(text, 0, text.length(), '\uFFFF'), decoded);
    }
    if ((kinds & Sign.AMPERSAND) != 0) decode(place, text, Decoded.entities(text), decoded);
    if ((kinds & Sign.JOINS) != 0) decode(place, text, text.replace("'", "").replace("\"", ""), decoded);
    if ((kinds & Sign.MARKUP) != 0 && text.contains(NEXT_PART)) decode(place, text, text.replace(NEXT_PART, ""), decoded);
    if ((kinds & Sign.FOREIGN) != 0) decode(place, text, Normalizer.normalize(text, Normalizer.Form.NFKC).replace('\u3002', '.'), decoded);
    unpack(place, text, decoded);
  }

  private void decode(String place, String text, String plain, int decoded) {
    if (plain.equals(text)) return;
    if (decoded == DECODED) hide();
    else take(place, plain, decoded + 1);
  }

  /** Looks for texts in Base64. One may begin wherever a value does. */
  private void unpack(String place, String text, int decoded) {
    boolean isInside = false;
    for (int at = 0; at < text.length() && !isHidden; at++) {
      char c = text.charAt(at);
      if (c <= ' ') continue;
      boolean begins = !isInside && InBase64.isLetter(c);
      isInside = InBase64.isLetter(c);
      if (!begins) continue;
      var packed = new InBase64(text, at);
      int read = packed.look();
      if ((room -= Math.abs(read)) < 0) hide();
      if (read < 0 || isHidden) continue;
      List<String> texts = packed.texts();
      if (texts == null) hide();
      else for (String plain : texts) decode(place, text, plain, decoded);
    }
  }

  /** Looks at each letter once. @return the kinds of signs among them */
  private int look(String text) {
    int kinds = 0;
    int from = -1; // where the name begins that goes on here
    boolean isWord = true; // whether that is a single word so far
    long hash = 0;
    char before = ' ';
    for (int at = 0; at < text.length(); at++) {
      char c = text.charAt(at);
      int kind = c < 128 ? Sign.OF[c] : Sign.FOREIGN | Sign.of(c);
      if ((kind & Sign.NAME) != 0) {
        kinds |= kind & Sign.FOREIGN;
        if (from < 0) {
          from = at;
          isWord = true;
          hash = 0;
        }
        hash = next(hash, c);
        isWord &= (kind & Sign.WORD) != 0;
        if (c == '.' && before == '.') goesUp = true;
      } else {
        if (from >= 0) addName(text, from, at, isWord, hash);
        from = -1;
        kinds |= kind;
        if (c == ':' && (before == ':' || at >= 4 && text.regionMatches(true, at - 4, "ffff", 0, 4))) hasGroups = true;
        if ((kind & Sign.QUOTE) != 0 && joins(text, at, before)) kinds |= Sign.JOINS;
      }
      before = c;
    }
    if (from >= 0) addName(text, from, text.length(), isWord, hash);
    return kinds;
  }

  private void addName(String text, int from, int to, boolean isWord, long hash) {
    if (sought != For.WORDS) return;
    if (!isWord) addNames(text, from, to);
    else {
      add(hash ^ mark);
      if (mayBeAddress(text.charAt(from), true, to - from)) addAddress(text, from, to);
    }
  }

  private void addAddress(String text, int from, int to) {
    if (to - from < LONGEST && Address.inNumbers(Index.fold(text.substring(from, to))) instanceof String address) add(hash(address) ^ mark);
  }

  /** Whether two words become one when nobody writes the quote at {@code at} and those behind it. */
  private static boolean joins(String text, int at, char before) {
    if (!isInName(before)) return false;
    int end = at + 1;
    while (end < text.length() && (text.charAt(end) == '"' || text.charAt(end) == '\'')) end++;
    return end < text.length() && (text.charAt(end) >= 128 || isInName(text.charAt(end)));
  }

  /**
   * Adds the first word from each one on, and the names that go on from there to the end or to a dash. A machine is named by all
   * that stands behind one of the words, and one address may stand in front of a dash and another one behind it.
   */
  private void addNames(String text, int from, int to) {
    int begun = 0;
    for (int at = from; at < to; at++) {
      if (!isInWord(text.charAt(at)) || at > from && isInWord(text.charAt(at - 1))) continue;
      if (++begun > MOST_WORDS) {
        hide();
        return;
      }
      long hash = 0;
      boolean isFirst = true;
      for (int i = at; i < Math.min(to, at + LONGEST); i++) {
        hash = next(hash, text.charAt(i));
        if (i + 1 < to && isInWord(text.charAt(i + 1)) || !isInWord(text.charAt(i))) continue;
        boolean goesOn = i + 2 < to && text.charAt(i + 1) == '.' && isInWord(text.charAt(i + 2));
        if (isFirst || !goesOn) add(hash ^ mark);
        if (!goesOn && mayBeAddress(text.charAt(at), isFirst, i + 1 - at)) addAddress(text, at, i + 1);
        isFirst = false;
      }
    }
  }

  /** A small number by itself leads nowhere, but nothing at all is this machine. */
  private static boolean mayBeAddress(char first, boolean isWord, int length) {
    return first >= '0' && first <= '9' && (first == '0' || !isWord || length > 7);
  }

  private static boolean isInWord(char c) {
    return (Sign.of(c) & Sign.WORD) != 0;
  }

  /** Whether the name of a machine may have it. */
  private static boolean isInName(char c) {
    return (Sign.of(c) & Sign.NAME) != 0;
  }

  /** What a character is good for. Behind some signs there is more than one way to read a text. */
  private static final class Sign {
    static final int PERCENT = 1;
    static final int PLUS = 1 << 1;
    static final int BACKSLASH = 1 << 2;
    static final int AMPERSAND = 1 << 3;
    static final int QUOTE = 1 << 4;
    static final int MARKUP = 1 << 5;
    static final int FOREIGN = 1 << 6;
    static final int SLASH = 1 << 7;
    static final int JOINS = 1 << 8;
    static final int WORD = 1 << 9;
    static final int NAME = 1 << 10;
    /** Without one of these a browser runs nothing. */
    static final int RUNS = 1 << 11;
    private static final int[] OF = new int[128];

    static {
      for (char c = 0; c < OF.length; c++) if (InBase64.isLetter(c)) OF[c] = WORD | NAME;
      for (char c : new char[] {'.', '-', '_'}) OF[c] = NAME;
      OF['%'] = PERCENT;
      OF['+'] = PLUS;
      OF['\\'] = BACKSLASH | SLASH;
      OF['&'] = AMPERSAND;
      OF['"'] = OF['\''] = QUOTE;
      OF['<'] = MARKUP;
      OF['/'] = SLASH;
      for (char c : new char[] {'<', '"', '\'', '`', '(', ';', ':', '/', '\\', '='}) OF[c] |= RUNS;
    }

    static int of(char c) {
      char folded = c < 128 ? c : Index.fold(c);
      return folded < 128 ? OF[folded] : 0;
    }
  }

  // The words.

  private static long hash(String text) {
    long hash = 0;
    for (int i = 0; i < text.length(); i++) hash = next(hash, text.charAt(i));
    return hash;
  }

  /** The hash of a name that goes on with {@code c}, in one case. */
  private static long next(long hash, char c) {
    return Hash.next(hash, c < 128 ? (char) (c | 0x20) : Index.fold(c));
  }

  private boolean has(String word, long mark) {
    return words[place(hash(word) ^ mark)] != 0;
  }

  private void add(long word) {
    if (isHidden) return;
    int at = place(word);
    if (words[at] != 0) return;
    words[at] = word;
    if (2 * ++count < words.length) return;
    if (count >= most) hide();
    if (isHidden) return;
    long[] before = words;
    words = new long[2 * before.length];
    for (long each : before) if (each != 0) words[place(each)] = each;
  }

  /** Where the word is, or where it belongs. */
  private int place(long word) {
    int at = Hash.mark(word) & words.length - 1;
    while (words[at] != 0 && words[at] != word) at = at + 1 & words.length - 1;
    return at;
  }
}
