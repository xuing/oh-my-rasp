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
  /** What a program takes out at one place, such as a tag or a word, or cuts off at the end is no longer. */
  private static final int MOST_TAKEN = 1 << 5;
  /** In front it may be an address up to the name of a field. */
  private static final int MOST_IN_FRONT = 1 << 6;
  /** So far it matters how well a text goes on behind that. */
  private static final int GOES_ON = 1 << 3;
  /** To take up a value costs as much as so many steps through its letters, and to ask what a letter of it says as well. */
  private static final int VALUE = 1 << 4;
  /** What many programs take out when they want no markup in a text. One that does not end is the last, so nobody looks twice. */
  private static final Pattern TAG = Pattern.compile("<[^>]*>?");

  /**
   * Where a program may divide a value and take what stands behind it, as in {@code tea-5} and {@code name_(select 1)}. A dot mostly stands
   * in the name of a column, and a list is divided anyway.
   */
  private static final Pattern DIVIDES = Pattern.compile("\\G[^ ]*?(?:[-:/=@#~?&]|_(?=\\())(\\(*+)(?=\\w)");

  /**
   * A value from its first word to its last. The signs in front of it from {@code first} on and all behind it are the client's too.
   *
   * @param first where it begins, behind the sign at which a program divides the text of {@code source}, or 0
   * @param tail from where on a program may cut the value off at any sign, as it does with the end of a file's name
   * @param second its second letter, or a blank when nobody knows which one is left there: a sign stands there, or a word begins inside of
   *     itself, as in {@code sselectelect}
   */
  private record Value(Input source, int first, int from, int tail, int to, char second) {}

  /** Where the rest of a value ends in the text of the operation, and where it did in the value. */
  private record End(int here, int there) {}

  /** The values by their first letter. */
  private final Map<Character, List<Value>> values = new HashMap<>();
  /** One bit for each of these letters. Most words begin with another one, and that has to take no time. */
  private long letters;
  /** So many steps it may take for all statements of a request, which is some tenths of a second. */
  private long left = 1 << 25;

  /**
   * Adds what stands in the text of {@code source} from {@code first} to {@code last}, as it is and without tags.
   *
   * @param isDocument whether what is in there also stands there by itself, so that nobody has to cut it
   */
  void add(Input source, int first, int last, boolean isDocument) {
    String text = source.text().substring(first, last);
    // As it was sent an address has no blanks, and whoever takes a field out of one decodes it.
    if (text.indexOf(' ') < 0) text = Index.fold(Decoded.percent(text.replace('+', ' ')));
    addWords(new Input(source.place(), text), isDocument);
    // What begins behind the last end of one is no tag.
    int end = text.lastIndexOf('>') + 1;
    // Some leave a blank there, and any sign may be gone as well.
    if (end > 0) addWords(new Input(source.place(), TAG.matcher(text.substring(0, end)).replaceAll(" ") + text.substring(end)), isDocument);
  }

  private void addWords(Input source, boolean isDocument) {
    String text = source.text();
    int from = 0;
    int to = text.length();
    while (from != to && edge(text, from)) from++;
    while (from != to && edge(text, to - 1)) to--;
    // One word by itself decides nothing.
    if (to - from < STRETCH || !Operand.has(text, from, to - from, false)) return;
    int tail = to;
    while (tail != from && to - tail < MOST_TAKEN && text.charAt(tail - 1) != ' ') tail--;
    add(new Value(source, 0, from, tail, to, second(text, from)));
    if (isDocument || Written.countWords(text, from, to) < 2) return;
    for (Matcher sign = DIVIDES.matcher(text).region(from, Math.min(to, from + MOST_IN_FRONT)); sign.find(); ) {
      add(new Value(source, sign.start(1), sign.end(), tail, to, second(text, sign.end())));
    }
  }

  private void add(Value value) {
    char letter = value.source.text().charAt(value.from);
    letters |= 1L << letter;
    values.computeIfAbsent(letter, key -> new ArrayList<>()).add(value);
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
    for (int from = 0; from + STRETCH <= text.length(); from++) {
      if ((letters & 1L << text.charAt(from)) == 0 || !edge(text, from - 1)) continue;
      for (Value value : values.getOrDefault(text.charAt(from), List.of())) {
        if ((left -= VALUE) < 0) return;
        if (value.second != ' ' && value.second != text.charAt(from + 1)) continue;
        // The signs around it are his as well, as far as they are still there.
        String sent = value.source.text();
        int begin = from;
        for (int before = value.from; begin > 0 && --before >= value.first; left--) if (text.charAt(begin - 1) == sent.charAt(before)) begin--;
        if (value.first > 0 && isWhole(text, begin, value)) continue;
        End end = end(text, from, value, query != null);
        if (end == null || query != null && !asks(query, value, end.there)) continue;
        int to = end.here;
        for (int behind = value.to; to < text.length() && behind < sent.length(); behind++) if (text.charAt(to) == sent.charAt(behind)) to++;
        found.at(new Input(value.source.place(), text.substring(begin, to)), begin, to);
      }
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
    return isBlank || text.startsWith(sent.substring(sign - 1, value.first), begin - 2);
  }

  /**
   * Whether a rest of the value that ends at {@code there} asks for anything. What is left of a text that asks for nothing does not
   * either, and that text may be a rest itself, as {@code where 1=1} is of {@code tea?where 1=1&more}.
   */
  private boolean asks(Query query, Value value, int there) {
    String sent = value.source.text();
    for (int end = sent.length(), next = there; ; end = next++) {
      left -= VALUE * (end - value.first);
      if (!query.asks(sent.substring(value.first, end))) return false;
      while (next < sent.length() && !edge(sent, next) && !edge(sent, next - 1)) next++;
      if (next >= Math.min(sent.length(), there + MOST_TAKEN) || left < 0) return true;
    }
  }

  /** Where the rest of the value ends that begins at {@code from}, or null. */
  private End end(String text, int from, Value value, boolean mayBeCut) {
    String sent = value.source.text();
    int here = from;
    End cut = null;
    for (int there = value.from; there < value.to; left--) {
      boolean isSame = here != text.length() && text.charAt(here) == sent.charAt(there);
      if (!isSame && mayBeCut && there >= value.tail && edge(sent, there) && isRest(text, from, here)) cut = new End(here, there);
      if (here == text.length()) return cut;
      if (isSame || text.charAt(here) == ' ' && edge(sent, there)) {
        here++;
        there++;
        continue;
      }
      String taken = taken(text, here, value, there);
      left -= MOST_TAKEN;
      boolean isWord = Operand.has(taken, 0, taken.length(), true) && !isHidden(text, here, taken);
      if (taken.isEmpty() || isWord && !splitsWord(text, here, taken)) return cut;
      there += taken.length();
    }
    return isRest(text, from, here) ? new End(here, value.to) : cut;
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
    // No program looks for several words at once.
    for (int size = 1; size <= MOST_TAKEN && there + size != value.to && sent.charAt(there + size - 1) > ' '; size++) {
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
    int begin = here;
    while (here - begin < MOST_TAKEN && !edge(text, begin - 1)) begin--;
    return !edge(text, here) && !taken.endsWith(text.substring(begin, here));
  }
}
