package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Operand.STRETCH;
import static io.ohmyrasp.agent.core.Operand.edge;

import io.ohmyrasp.agent.core.Operand.Found;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The values of a client out of which a program may have taken something before it used them. A filter makes {@code union} of
 * {@code un<b>ion}, and of {@code ununionion} too, and may leave a blank for a sign. Others cut an end off, as in {@code tea.json}. Whoever
 * knows the program writes his text so that the rest says what he wants.
 */
final class Cleaned {
  /** What a program takes out at one place, such as a tag or a word, or cuts off at an end is no longer. */
  private static final int MOST_TAKEN = 1 << 5;
  /** So far it matters how well a text goes on behind that. */
  private static final int GOES_ON = 1 << 3;
  /** To take up a value costs as much as so many steps through its letters, and to ask what a letter of it says as well. */
  private static final long VALUE = 1 << 4;
  /** To read something again costs no more than that, because much is read only once for all operations. */
  private static final long READ_AGAIN = 1 << 16;
  /** So many steps it may take for one text, which is some tenths of a second. */
  private static final long MOST_STEPS = 1 << 25;
  /** What many programs take out when they want no markup in a text. One that does not end is the last, so nobody looks twice. */
  private static final Pattern TAG = Pattern.compile("<[^>]*>?");

  /**
   * Where a program may divide a value and take what stands behind it, as in {@code tea-5} and {@code name_(select 1)}. A dot mostly stands
   * in the name of a column, and a list is divided anyway.
   */
  private static final Pattern DIVIDES = Pattern.compile("(?:[-:/=@#~?&]|_(?=\\())(\\(*+)(?=\\w)");

  /** A field of an address: in front of the first one stands the address up to the question mark, and in front of the others an ampersand. */
  private static final Pattern FIELD = Pattern.compile("(?:^[^\\s?]*+\\?|&)[^\\s=&?]++=([^&]*+)");

  /**
   * A value from its first word to its last, and the signs around them from {@code first} to {@code last}.
   *
   * @param origin where it was taken from: the number of a text, and where in it
   * @param tail from where on a program may cut the value off at any sign, as it does with the end of a file's name
   * @param second its second letter, or a blank when nobody knows which one is left there: a sign stands there, or a word begins inside of
   *     itself, as in {@code sselectelect}
   * @param isCut whether a program divides the text in front of it, at the sign before {@code first}
   * @param isSure whether it is a text for certain. Otherwise it counts only when it hides something, which nothing does by chance
   * @param blank what stands between its words. An address and a form have no blanks as they are sent, and a plus sign for each
   * @param asks for each language whether the whole of it asks for anything, once somebody wanted to know: one bit for that and one for
   *     the answer. Several threads may write there, and then the worst that happens is that it is worked out twice
   */
  private record Value(Input source, int[] origin, int first, int from, int tail, int to, int last, char second, boolean isCut, boolean isSure, char blank, long[] asks) {}

  /** Where the rest of a value ends in the text of the operation, and where it did in the value. */
  private record End(int here, int there) {}

  private final Index sent;
  /** The values by their first two letters. */
  private final Map<Integer, List<Value>> values = new HashMap<>();
  /** One bit for each of these letters. Most words begin with another one, and that has to take no time. */
  private long letters;

  Cleaned(Index sent) {
    this.sent = sent;
  }

  /**
   * Adds what stands in the text of {@code source} from {@code first} to {@code last}, as it is and without tags.
   *
   * @param isDocument whether what is in there also stands there by itself, so that nobody has to cut it
   * @param isSure whether somebody wrote it. Among the bytes of a picture or a table stand many words
   * @param number the number of the text
   */
  void add(Input source, int first, int last, boolean isDocument, boolean isSure, int number) {
    var origin = new int[] {number, first, last};
    addFields(source, origin, first, last, isDocument, isSure);
    String text = source.text().substring(first, last);
    // What begins behind the last end of one is no tag.
    int end = text.lastIndexOf('>') + 1;
    if (end == 0) return;
    // Some leave a blank there, and any sign may be gone as well.
    String rest = TAG.matcher(text.substring(0, end)).replaceAll(" ") + text.substring(end);
    addFields(new Input(source.place(), rest), origin, 0, rest.length(), isDocument, true);
  }

  /** Whoever reads an address takes the values out of it first. */
  private void addFields(Input source, int[] origin, int first, int last, boolean isDocument, boolean isSure) {
    Matcher field = FIELD.matcher(source.text()).region(first, last);
    if (!field.lookingAt()) addWords(source, origin, first, last, isDocument, isSure);
    else do addWords(source, origin, field.start(1), field.end(1), isDocument, isSure); while (field.find());
  }

  private void addWords(Input source, int[] origin, int first, int last, boolean isDocument, boolean isSure) {
    String text = source.text();
    int from = first;
    int to = last;
    while (from != to && edge(text, from)) from++;
    while (from != to && edge(text, to - 1)) to--;
    // One word by itself decides nothing.
    if (to - from < STRETCH || !Operand.has(text, from, to - from, false)) return;
    String words = text.substring(from, to);
    char blank = words.contains(" ") ? ' ' : '+';
    int least = Math.max(from, to - MOST_TAKEN);
    int tail = to;
    while (tail != least && text.charAt(tail - 1) != blank) tail--;
    add(new Value(source, origin, first, from, tail, to, last, second(text, from), false, isSure, blank, new long[1]));
    if (isDocument || Written.countWords(words.replace(blank, ' '), 0, to - from) < 2) return;
    Matcher sign = DIVIDES.matcher(text).region(from, from + Math.min((words + blank).indexOf(blank), MOST_TAKEN));
    while (sign.find()) add(new Value(source, origin, sign.start(1), sign.end(), tail, to, last, second(text, sign.end()), true, isSure, blank, new long[1]));
  }

  private void add(Value value) {
    char letter = value.source.text().charAt(value.from);
    letters |= 1L << letter;
    values.computeIfAbsent(letter << 16 | value.second, key -> new ArrayList<>()).add(value);
  }

  private static char second(String text, int from) {
    return edge(text, from + 1) || text.charAt(from + 1) == text.charAt(from) ? ' ' : text.charAt(from + 1);
  }

  /**
   * Finds what is left of a value in {@code text}, which is in one case.
   *
   * @param query what the text is, or null. Of a command no value is cut, and all that is left of one counts
   */
  void find(String text, Query query, Found found) {
    var search = new Search(text, query, found);
    for (int from = 0; from + STRETCH <= text.length(); from++) {
      if ((letters & 1L << text.charAt(from)) == 0 || !edge(text, from - 1)) continue;
      char second = text.charAt(from + 1);
      search.at(from, values.getOrDefault(text.charAt(from) << 16 | second, List.of()));
      if (second != ' ') search.at(from, values.getOrDefault(text.charAt(from) << 16 | ' ', List.of()));
    }
  }

  /** One search for what is left of the values in {@code text}. Several threads may search at the same time. */
  private final class Search {
    private final String text;
    private final Query query;
    private final Found found;
    private final Budget steps = new Budget(MOST_STEPS);
    /** What was sent, read again by itself, by where it was sent. */
    private final Map<List<Integer>, Index> readAgain = new HashMap<>();
    /** How far that reaches in all of the text. */
    private final Map<Index, int[]> reach = new HashMap<>();

    Search(String text, Query query, Found found) {
      this.text = text;
      this.query = query;
      this.found = found;
    }

    void at(int from, List<Value> values) {
      for (Value value : values) {
        if (!steps.spend(VALUE)) return;
        if (query != null && !asks(value)) continue;
        // The signs around it are his as well, as far as they are still there.
        String sent = value.source.text();
        int begin = from;
        for (int before = value.from; begin > 0 && --before >= value.first; steps.spend(1)) if (text.charAt(begin - 1) == sent.charAt(before)) begin--;
        if (value.isCut && isWhole(text, begin, value)) continue;
        End end = end(from, value);
        if (end == null || query != null && !asks(value, end.there)) continue;
        int to = end.here;
        for (int behind = value.to; to < text.length() && behind < value.last; behind++) if (text.charAt(to) == sent.charAt(behind)) to++;
        steps.spend(to - begin);
        if (!isUnchanged(begin, to, value.origin)) found.at(new Input(value.source.place(), text.substring(begin, to)), begin, to);
      }
    }

    /**
     * Whether what stands there is a piece of something that stands there as it was sent. Then the program made no other form of it. The
     * {@code 20} in {@code like '%20%'} is no blank.
     */
    private boolean isUnchanged(int begin, int end, int[] origin) {
      Index alone = readAgain.computeIfAbsent(sent.root(origin), root -> {
        steps.spend(Math.min(VALUE * (root.get(2) - root.get(1)), READ_AGAIN));
        return sent.readAgain(root);
      });
      // Blanks at the ends are nobody's.
      String rest = text.substring(begin, end).trim();
      int from = text.indexOf(rest, begin);
      int to = from + rest.length();
      // What covers it is no longer than the longest text there, and the letters beside that tell whether it ends there. So nobody goes
      // through a long statement for each short value in it.
      int first = Math.max(0, to - alone.longest() - 1);
      int last = Math.min(text.length(), from + alone.longest() + 1);
      if (Operand.isMost(last - first, text.length())) return reach.computeIfAbsent(alone, each -> reach(each, text))[from] >= to;
      return reach(alone, text.substring(first, last))[from - first] >= to - first;
    }

    private int[] reach(Index alone, String text) {
      steps.spend(VALUE * text.length());
      return alone.reach(text);
    }

    /**
     * Whether a rest of the value that ends at {@code there} asks for anything. What is left of a text that asks for nothing does not
     * either, and that text may be a rest itself, as {@code where 1=1} is of {@code tea?where 1=1&more}.
     */
    private boolean asks(Value value, int there) {
      boolean asks = true;
      for (int end = there; asks && end <= value.to; end++) {
        if (!edge(value.source.text(), end)) continue;
        steps.spend(VALUE * (end - value.first));
        asks = query.asks(rest(value, end));
      }
      return asks;
    }

    /** The same for all of the value. Most texts ask for nothing, and many statements are compared with each. */
    private boolean asks(Value value) {
      long known = value.asks[0] >> 2 * query.language().ordinal();
      if ((known & 1) != 0) return (known & 2) != 0;
      // It is found out once for each value. What that takes does not count, or the next search would find more than this one.
      boolean asks = query.asks(rest(value, value.last));
      value.asks[0] |= (asks ? 3L : 1L) << 2 * query.language().ordinal();
      return asks;
    }

    /** Such a rest as the program reads it, which decodes what stands in an address. */
    private String rest(Value value, int end) {
      return Decoded.percent(value.source.text().substring(value.first, end).replace(value.blank, ' '));
    }

    /** Where the rest of the value ends that begins at {@code from}, or null. */
    private End end(int from, Value value) {
      String sent = value.source.text();
      boolean isHis = value.isSure;
      int here = from;
      End cut = null;
      for (int there = value.from; there < value.to; steps.spend(1)) {
        boolean isSame = here != text.length() && text.charAt(here) == sent.charAt(there);
        if (!isSame && isHis && query != null && there >= value.tail && edge(sent, there) && isRest(text, from, here)) cut = new End(here, there);
        if (here == text.length()) return cut;
        if (isSame || text.charAt(here) == ' ' && edge(sent, there)) {
          here++;
          there++;
          continue;
        }
        String taken = taken(text, here, value, there);
        steps.spend(MOST_TAKEN);
        if (taken.isEmpty()) return cut;
        boolean isHidden = isHidden(text, here, taken);
        isHis |= isHidden;
        if (!isHidden && Operand.has(taken, 0, taken.length(), true) && !splitsWord(text, here, taken)) return cut;
        there += taken.length();
      }
      return isHis && isRest(text, from, here) ? new End(here, value.to) : cut;
    }
  }

  /**
   * Whether nothing is taken off in front of the value that begins at {@code begin}: the sign is still there, or behind the same word a
   * blank for it, as {@code order by} for {@code order-by}.
   */
  private static boolean isWhole(String text, int begin, Value value) {
    String sent = value.source.text();
    int sign = value.first - 1;
    int word = sign;
    while (!edge(sent, word - 1)) word--;
    boolean isBlank = word != sign && text.startsWith(sent.substring(word, sign) + ' ', begin - value.first + word);
    // The letter in front of the sign tells as well, where there is one.
    int before = Math.max(0, sign - 1);
    return isBlank || text.startsWith(sent.substring(before, value.first), begin - value.first + before);
  }

  /** Whether that is long enough, and no word goes on behind it. */
  private static boolean isRest(String text, int from, int to) {
    return to - from >= STRETCH && edge(text, to);
  }

  /** What the program took out of the value at {@code there}, so that it goes on like the text at {@code here}, or nothing. */
  private static String taken(String text, int here, Value value, int there) {
    String sent = value.source.text();
    char next = text.charAt(here);
    // A single sign may stand between any two letters.
    int best = edge(sent, there) ? 1 : 0;
    int most = 2;
    int last = Math.min(MOST_TAKEN, value.to - there - 1);
    // No program looks for several words at once.
    for (int size = 1; size <= last && sent.charAt(there + size - 1) != value.blank; size++) {
      if (sent.charAt(there + size) != next) continue;
      int same = 1;
      while (same < GOES_ON && there + size + same < value.to && here + same < text.length() && sent.charAt(there + size + same) == text.charAt(here + same)) same++;
      // Behind his last letter nothing goes on.
      if (there + size + same == value.to && !edge(sent, there)) same = Math.max(same, 3);
      if (same <= most) continue;
      most = same;
      best = size;
    }
    return sent.substring(there, there + best);
  }

  /** Whether nobody writes this by chance: a tag, or a word inside the same word. */
  private static boolean isHidden(String text, int here, String taken) {
    return taken.startsWith("<") && taken.endsWith(">")
        || text.substring(Math.max(0, here - taken.length() + 1), Math.min(text.length(), here + taken.length() - 1)).contains(taken);
  }

  /** Whether this stood in a word. Two texts may well differ in a whole word, and that may begin like the next one. */
  private static boolean splitsWord(String text, int here, String taken) {
    int least = Math.max(0, here - MOST_TAKEN);
    int begin = here;
    while (begin != least && !edge(text, begin - 1)) begin--;
    return !edge(text, here) && !taken.endsWith(text.substring(begin, here));
  }
}
