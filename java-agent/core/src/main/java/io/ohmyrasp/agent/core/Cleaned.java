package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Operand.STRETCH;
import static io.ohmyrasp.agent.core.Operand.edge;

import io.ohmyrasp.agent.core.Operand.Found;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The values of a client out of which a program may have taken something before it used them. A filter makes {@code union} of
 * {@code un<b>ion}, and of {@code ununionion} too, and may leave a blank for a sign. Whoever knows the filter writes his text so that
 * the rest says what he wants.
 */
final class Cleaned {
  /** What a program takes out at one place, such as a tag or a word, is no longer. */
  private static final int MOST_TAKEN = 1 << 5;
  /** So far it matters how well a text goes on behind that. */
  private static final int GOES_ON = 1 << 3;
  /** To take up a value costs as much as so many steps through its letters. */
  private static final int VALUE = 1 << 4;
  /** What many programs take out when they want no markup in a text. One that does not end is the last, so nobody looks twice. */
  private static final Pattern TAG = Pattern.compile("<[^>]*>?");

  /**
   * A value from its first word to its last, and the signs around them from {@code first} to {@code last}.
   *
   * @param second its second letter, or a blank when nobody knows which one is left there: a sign stands there, or a word begins inside of
   *     itself, as in {@code sselectelect}
   */
  private record Value(Input source, int first, int from, int to, int last, char second) {}

  /** The values by their first letter. */
  private final Map<Character, List<Value>> values = new HashMap<>();
  /** One bit for each of these letters. Most words begin with another one, and that has to take no time. */
  private long letters;
  /** So many steps it may take for all statements of a request, which is some tenths of a second. */
  private long left = 1 << 25;

  /** Adds what stands in the text of {@code source} from {@code first} to {@code last}, as it is and without tags. */
  void add(Input source, int first, int last) {
    addWords(source, first, last);
    String text = source.text().substring(first, last);
    // What begins behind the last end of one is no tag.
    int end = text.lastIndexOf('>') + 1;
    if (end == 0) return;
    // Some leave a blank there, and any sign may be gone as well.
    String rest = TAG.matcher(text.substring(0, end)).replaceAll(" ") + text.substring(end);
    addWords(new Input(source.place(), rest), 0, rest.length());
  }

  private void addWords(Input source, int first, int last) {
    String text = source.text();
    int from = first;
    int to = last;
    while (from != to && edge(text, from)) from++;
    while (from != to && edge(text, to - 1)) to--;
    // One word by itself decides nothing.
    if (to - from < STRETCH || !Operand.has(text, from, to - from, false)) return;
    char letter = text.charAt(from);
    char second = edge(text, from + 1) || text.charAt(from + 1) == letter ? ' ' : text.charAt(from + 1);
    letters |= 1L << letter;
    values.computeIfAbsent(letter, key -> new ArrayList<>()).add(new Value(source, first, from, to, last, second));
  }

  /**
   * Finds what is left of a value in {@code text}, which is in one case.
   *
   * @param counts whether anything that is left of a value may matter
   */
  void find(String text, Predicate<String> counts, Found found) {
    for (int from = 0; from + STRETCH <= text.length(); from++) {
      if ((letters & 1L << text.charAt(from)) == 0 || !edge(text, from - 1)) continue;
      for (Value value : values.getOrDefault(text.charAt(from), List.of())) {
        if ((left -= VALUE) < 0) return;
        if (value.second != ' ' && value.second != text.charAt(from + 1)) continue;
        int to = end(text, from, value);
        if (to == -1 || !counts.test(value.source.text().substring(value.first, value.last))) continue;
        // The signs around it are his as well, as far as they are still there.
        String sent = value.source.text();
        int begin = from;
        for (int before = value.from; begin > 0 && --before >= value.first; ) if (text.charAt(begin - 1) == sent.charAt(before)) begin--;
        for (int behind = value.to; to < text.length() && behind < value.last; behind++) if (text.charAt(to) == sent.charAt(behind)) to++;
        found.at(new Input(value.source.place(), text.substring(begin, to)), begin, to);
      }
    }
  }

  /** Where the rest of the value ends that begins at {@code from}, or -1. */
  private int end(String text, int from, Value value) {
    String sent = value.source.text();
    int here = from;
    for (int there = value.from; there < value.to; left--) {
      if (here == text.length()) return -1;
      if (text.charAt(here) == sent.charAt(there) || text.charAt(here) == ' ' && edge(sent, there)) {
        here++;
        there++;
        continue;
      }
      String taken = taken(text, here, value, there);
      left -= MOST_TAKEN;
      boolean isWord = Operand.has(taken, 0, taken.length(), true) && !isHidden(text, here, taken);
      if (taken.isEmpty() || isWord && !splitsWord(text, here, taken)) return -1;
      there += taken.length();
    }
    return here - from >= STRETCH && edge(text, here) ? here : -1;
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
