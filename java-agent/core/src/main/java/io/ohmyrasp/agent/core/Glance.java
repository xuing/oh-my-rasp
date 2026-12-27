package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.text.Normalizer;
import java.util.ArrayList;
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

  /** What is in a header with this number. Many hold secrets, so the text itself is not kept. */
  record Header(long hash, Glance words) {}

  /** A browser sends most of its headers again with every request, and there may be two who look at each. */
  static final Header[] HEADERS = new Header[1 << 10];
  private static final int LONGEST_HEADER = 1 << 10;

  /** What stands in a header, and by what its words are told from those elsewhere. */
  private record Others(Glance glance, long mark) {}

  /** A text of which nobody has needed the words yet. */
  record Unread(String place, String text, long mark) {}

  /** The first and the last letter of the alphabets of which none stands for a letter of ours, whatever else it is. */
  private static final String ALPHABETS = "\u00C0\u00FF\u0386\u1CFF\u3041\u318F\u3400\u9FFF\uAC00\uD7A3";
  /** So many questions, two for each name, are answered by a quick look. It takes half as long as to read the texts. */
  private static final int FEW = 1 << 2;

  private final For sought;
  private final int most;
  /** The words by their hashes, each in its place or in the next one that is free. */
  private long[] words;
  private int count;
  /** The same headers come again and again, so their words stay where they are. */
  private final List<Others> others = new ArrayList<>();
  final List<Unread> unread = new ArrayList<>();
  private int asked;
  private final Budget room = new Budget(ROOM);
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
  public synchronized void add(String place, String text) {
    if (text == null || text.isEmpty() || isHidden || mayRun || !takes(place)) return;
    room.add((long) FORMS * text.length());
    unread.add(new Unread(place, text, Input.isReturnAddress(place) ? RETURN : 0));
    if (sought != For.WORDS) readAll();
  }

  private void readAll() {
    while (!unread.isEmpty()) read(unread.remove(unread.size() - 1));
  }

  private void read(Unread one) {
    mark = one.mark;
    take(one.place, one.text, 0);
    // Where a letter is written by its number, nobody can tell whether a semicolon belongs to that or ends a step of the path.
    if (one.place.equals("path") && one.text.contains("&#")) for (String step : STEPS.split(one.text)) take(one.place, step, 0);
  }

  @Override
  public boolean looksInside() {
    return true;
  }

  @Override
  public boolean takes(String place) {
    return sought != For.SCRIPTS || Input.isFromLink(place);
  }

  /** Cookies need not be told apart. What a client shows to log in stands behind a word that says how. */
  @Override
  public synchronized void addHeader(String name, String value) {
    if (value == null || sought == For.SCRIPTS) return;
    if (sought == For.WORDS && value.length() < LONGEST_HEADER && wordsOf(value) instanceof Glance known) {
      others.add(new Others(known, Input.isOfReturn(name) ? RETURN : 0));
      isHidden |= known.isHidden;
      hasGroups |= known.hasGroups;
    } else add("header " + name, value);
    if (name.equalsIgnoreCase("authorization")) add("header", value.substring(value.indexOf(' ') + 1));
  }

  /** The words of a header that comes again, or null when it is new. Many headers come only once. */
  private static Glance wordsOf(String value) {
    long hash = Hash.certain(value);
    int place = Hash.mark(hash) & HEADERS.length - 1;
    Header known = HEADERS[place];
    boolean isNew = known == null || known.hash != hash;
    if (!isNew && known.words != null) return known.words;
    var words = isNew ? null : new Glance(For.WORDS, 1 << 5, MOST_OF_ONE);
    if (words != null) words.read(new Unread("header", value, 0));
    HEADERS[place] = new Header(hash, words);
    return words;
  }

  /** Takes over the words of the other one. */
  public synchronized void add(Glance other) {
    if (other.isHidden()) hide();
    else add(other, 0);
  }

  private void add(Glance other, long mark) {
    for (long word : other.words) if (word != 0) add(word ^ mark);
    for (Others each : other.others) add(each.glance, each.mark ^ mark);
    hasGroups |= other.hasGroups;
  }

  /** Nobody can tell from here what else was sent. */
  public synchronized void hide() {
    isHidden = true;
    words = new long[2];
    count = 0;
    unread.clear();
  }

  public synchronized boolean isHidden() {
    readAll();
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

  private synchronized boolean isNamed(String host, long mark) {
    String name = Index.fold(host);
    boolean isSeen = !name.isEmpty() && name.length() < LONGEST && isInWord(name.charAt(0)) && isInWord(name.charAt(name.length() - 1));
    for (int i = 0; isSeen && i < name.length(); i++) isSeen = isInName(name.charAt(i));
    if (!isSeen || sought != For.WORDS) return true;
    String address = Address.inNumbers(name);
    // An address in numbers may be written in other ways.
    boolean isQuick = address == null && ++asked <= FEW;
    for (int i = unread.size() - 1; i >= 0 && !isHidden; i--) {
      if (!isQuick || unread.get(i).mark == mark && mayHave(unread.get(i).text, name, new Budget(FORMS / 2L * unread.get(i).text.length()))) read(unread.remove(i));
    }
    return isHidden || has(hash(name) ^ mark) || address != null && (hasGroups || has(hash(address) ^ mark));
  }

  /**
   * Whether the text may have the name in it. A quick look says so as well where a letter may be written in another way, or when it
   * would take too long: very many texts may be packed in one.
   */
  static boolean mayHave(String text, String name, Budget steps) {
    if (!steps.spend(text.length())) return true;
    int kinds = 0;
    for (int at = 0, end = 0; at < text.length(); at++) {
      char c = text.charAt(at);
      int kind = c < 128 ? Sign.OF[c] : Sign.FOREIGN;
      kinds |= kind;
      if (kind == Sign.FOREIGN && mayBeLetter(c)) return true;
      if ((kind & (Sign.AMPERSAND | Sign.BACKSLASH)) != 0 && isWritten(text, at) || (kind & Sign.MARKUP) != 0 && text.startsWith("<![CDATA[", at)) return true;
      if (Index.fold(c) == name.charAt(0) && begins(text, at, name)) return true;
      if (at < end || !InBase64.isLetter(c)) continue;
      end = InBase64.end(text, at);
      if (mayUnpack(text, at, end, name, steps)) return true;
    }
    String decoded = (kinds & Sign.PERCENT) != 0 ? Decoded.percent(text) : text;
    String unquoted = (kinds & Sign.BACKSLASH) != 0 ? Written.unquoted(text, 0, text.length(), '\uFFFF') : text;
    return !decoded.equals(text) && mayHave(decoded, name, steps) || !unquoted.equals(text) && mayHave(unquoted, name, steps);
  }

  /** Whether some other letter than itself may be meant by it. */
  static boolean mayBeLetter(char c) {
    for (int i = 0; i < ALPHABETS.length(); i += 2) if (c >= ALPHABETS.charAt(i) && c <= ALPHABETS.charAt(i + 1)) return false;
    return true;
  }

  /** Whether a letter or a sign may be written there by the ampersand or the backslash at {@code at}, as in {@code &#97;} but not in {@code \n}. */
  private static boolean isWritten(String text, int at) {
    int end = at + 1;
    while (end < text.length() && isInWord(text.charAt(end))) end++;
    if (text.charAt(at) == '&') return end < text.length() && (text.charAt(end) == ';' || text.charAt(end) == '#');
    return end > at + 1 && "nrtbf".indexOf(text.charAt(at + 1)) < 0;
  }

  /** Whether the name stands there, when nobody writes the quotes in it. */
  private static boolean begins(String text, int from, String name) {
    int at = from;
    for (int i = 0; i < name.length(); i++, at++) {
      while (at < text.length() && (text.charAt(at) == '"' || text.charAt(at) == '\'')) at++;
      if (at == text.length() || Index.fold(text.charAt(at)) != name.charAt(i)) return false;
    }
    return true;
  }

  /** Whether the letters from one of them on may say so in Base64, or it takes too long to tell. */
  private static boolean mayUnpack(String text, int from, int end, String name, Budget steps) {
    for (int at = from; !InBase64.isTooShort(text, at, end); at++) {
      if (!InBase64.begins(text, at)) continue;
      var packed = new InBase64(text, at, end);
      List<String> texts = packed.mayBeText() ? packed.texts() : List.of();
      if (!steps.spend(packed.size()) || texts == null) return true;
      for (String plain : texts) if (mayHave(plain, name, steps)) return true;
    }
    return false;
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
    if (!room.spend(text.length())) hide();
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
    if ((kinds & Sign.JOINS) != 0) join(place, text, decoded);
    if ((kinds & Sign.MARKUP) != 0 && text.contains(NEXT_PART)) decode(place, text, text.replace(NEXT_PART, ""), decoded);
    if ((kinds & Sign.FOREIGN) != 0) decode(place, text, Normalizer.normalize(text, Normalizer.Form.NFKC).replace('\u3002', '.'), decoded);
    unpack(place, text, decoded);
  }

  private void decode(String place, String text, String plain, int decoded) {
    if (plain.equals(text)) return;
    if (decoded == DECODED) hide();
    else take(place, plain, decoded + 1);
  }

  /** Takes what stands around each quote that joins two words, without the quotes. All the rest says the same with them. */
  private void join(String place, String text, int decoded) {
    for (int at = 1, end = 0; at < text.length(); at++) {
      if ((Sign.of(text.charAt(at)) & Sign.QUOTE) == 0 || !joins(text, at, text.charAt(at - 1))) continue;
      int from = at;
      while (from > end && (Sign.of(text.charAt(from - 1)) & Sign.ENDS) == 0) from--;
      for (end = at; end < text.length() && (Sign.of(text.charAt(end)) & Sign.ENDS) == 0; ) end++;
      String part = text.substring(from, end);
      decode(place, part, part.replace("'", "").replace("\"", ""), decoded);
      at = end;
    }
  }

  /** Looks for texts in Base64. One may begin wherever a value does. */
  private void unpack(String place, String text, int decoded) {
    for (int from = 0, end; from < text.length() && !isHidden; from = end + 1) {
      end = InBase64.end(text, from);
      for (int at = from; !isHidden && !InBase64.isTooShort(text, at, end); at++) {
        if (!InBase64.begins(text, at)) continue;
        var packed = new InBase64(text, at, end);
        List<String> texts = packed.mayBeText() ? packed.texts() : List.of();
        if (!room.spend(packed.size()) || texts == null) hide();
        else for (String plain : texts) decode(place, text, plain, decoded);
      }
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
        if (c == ':' && (before == ':' || text.regionMatches(true, at - 4, "ffff", 0, 4))) hasGroups = true;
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
    if (Address.inNumbers(Index.fold(text.substring(from, to))) instanceof String address) add(hash(address) ^ mark);
  }

  /** Whether two words become one when nobody writes the quote at {@code at} and those behind it. */
  private static boolean joins(String text, int at, char before) {
    if (!isInName(before)) return false;
    int end = at + 1;
    while (end < text.length() && (text.charAt(end) == '"' || text.charAt(end) == '\'')) end++;
    return end < text.length() && isInName(text.charAt(end));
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
    /** No word goes on behind one of these, nor does any way to write one. */
    static final int ENDS = 1 << 12;
    private static final int[] OF = new int[128];

    static {
      for (char c = 0; c < OF.length; c++) OF[c] = InBase64.isLetter(c) ? WORD | NAME : 0;
      for (char c : new char[] {'.', '-', '_'}) OF[c] = NAME;
      OF['%'] = PERCENT;
      OF['+'] = PLUS;
      OF['\\'] = BACKSLASH | SLASH;
      OF['&'] = AMPERSAND;
      OF['"'] = OF['\''] = QUOTE;
      OF['<'] = MARKUP;
      OF['/'] = SLASH;
      for (char c : new char[] {'<', '"', '\'', '`', '(', ';', ':', '/', '\\', '='}) OF[c] |= RUNS;
      for (char c : new char[] {',', '(', ')', '{', '}', '<', '>', '|', '!', '?', '$', '*', '^', '~', '`', '@'}) OF[c] |= ENDS;
    }

    static int of(char c) {
      if (c < 128) return OF[c];
      char folded = Index.fold(c);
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
    return Hash.next(hash, Index.fold(c));
  }

  private boolean has(long word) {
    if (words[place(word)] != 0) return true;
    for (Others each : others) if (each.glance.has(word ^ each.mark)) return true;
    return false;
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
