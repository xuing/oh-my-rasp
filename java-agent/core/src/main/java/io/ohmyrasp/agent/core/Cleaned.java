package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Operand.edge;

import io.ohmyrasp.agent.core.Operand.Found;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The values of a client out of which a program may have taken something before it used them. A filter makes {@code union} of
 * {@code un<b>ion}, and of {@code ununionion} too, and may leave a blank for a sign. Whoever knows the filter writes his text so that
 * the rest says what he wants.
 */
final class Cleaned {
  /** So much has to be left of a value. The more different things the program would have to take out, the more. */
  private static final int LEAST = Operand.STRETCH + 2;
  private static final int MORE = Operand.STRETCH - 2;
  /** A program that takes something out of a longer text did not write it into a statement as a whole. */
  private static final int LONGEST = 1 << 12;
  /** What a program takes out at one place, such as a tag or a word, is no longer. */
  private static final int MOST_TAKEN = 1 << 5;
  /** So far it matters how well a text goes on behind that. */
  private static final int GOES_ON = 1 << 3;
  /** Without one of these a value is a name, a number or an address, and hides nothing. */
  private static final Pattern HIDES = Pattern.compile("[^\\w.@:/-]");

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
  /** So many steps it may take for all statements of a request. */
  private long left = Operand.AGAIN;

  /** Adds what stands in the text of {@code source} from {@code first} to {@code last}. */
  void add(Input source, int first, int last) {
    String text = source.text();
    int from = first;
    int to = last;
    while (from < last && edge(text, from)) from++;
    while (to > from && edge(text, to - 1)) to--;
    if (to - from < LEAST || to - from > LONGEST || !HIDES.matcher(text).region(first, last).find()) return;
    char letter = text.charAt(from);
    char second = edge(text, from + 1) || text.charAt(from + 1) == letter ? ' ' : text.charAt(from + 1);
    letters |= 1L << letter;
    values.computeIfAbsent(letter, key -> new ArrayList<>()).add(new Value(source, first, from, to, last, second));
  }

  /** Finds what is left of a value in {@code text}, which is in one case. */
  void find(String text, Found found) {
    // Where the values end that stand here. A piece of one may begin like all of it.
    var ends = new HashMap<Value, Integer>();
    for (int from = 0; from + LEAST <= text.length(); from++) {
      if ((letters & 1L << text.charAt(from)) == 0 || !edge(text, from - 1)) continue;
      for (Value value : values.getOrDefault(text.charAt(from), List.of())) {
        if (left-- <= 0 || value.second != ' ' && value.second != text.charAt(from + 1) || ends.getOrDefault(value, 0) > from) continue;
        int to = end(text, from, value);
        if (to != -1) ends.put(value, Math.max(to, ~to));
        if (to < 0) continue;
        // The signs around it are his as well, as far as they are still there.
        String sent = value.source.text();
        int begin = from;
        for (int before = value.from; begin > 0 && --before >= value.first; ) if (text.charAt(begin - 1) == sent.charAt(before)) begin--;
        for (int behind = value.to; to < text.length() && behind < value.last; behind++) if (text.charAt(to) == sent.charAt(behind)) to++;
        found.at(new Input(value.source.place(), text.substring(begin, to)), begin, to);
      }
    }
  }

  /** Where the rest of the value ends that begins at {@code from}, or -1. When nothing was taken out of it, that is less than 0, too: {@code ~end}. */
  private int end(String text, int from, Value value) {
    String sent = value.source.text();
    int here = from;
    int least = LEAST;
    String taken = "";
    for (int there = value.from; there < value.to; left--) {
      boolean isBlanked = here < text.length() && text.charAt(here) == ' ' && edge(sent, there);
      if (isBlanked || here < text.length() && text.charAt(here) == sent.charAt(there)) {
        if (isBlanked && taken.isEmpty() && sent.charAt(there) != ' ') taken = sent.substring(there, there + 1);
        here++;
        there++;
        continue;
      }
      if (taken.isEmpty() || !sent.startsWith(taken, there)) {
        taken = taken(text, here, value, there);
        left -= MOST_TAKEN;
        boolean isWord = Operand.has(taken, 0, taken.length(), true) && !isHidden(text, here, taken);
        if (taken.isEmpty() || isWord && !splitsWord(text, here, taken)) return -1;
        if (isWord) least += MORE;
      }
      there += taken.length();
    }
    return taken.isEmpty() ? ~here : here - from >= least && edge(text, here) ? here : -1;
  }

  /** What the program took out of the value at {@code there}, so that it goes on like the text at {@code here}, or nothing. */
  private static String taken(String text, int here, Value value, int there) {
    String sent = value.source.text();
    int best = edge(sent, there) ? 1 : 0;
    char next = here < text.length() ? text.charAt(here) : 0;
    // A single sign may stand between any two letters.
    int most = 2;
    for (int size = 1; size <= MOST_TAKEN && there + size != value.to; size++) {
      if (next != 0 && sent.charAt(there + size) != next) continue;
      int same = 0;
      while (same < GOES_ON && there + size + same < value.to && here + same < text.length() && sent.charAt(there + size + same) == text.charAt(here + same)) same++;
      if (there + size + same == value.to && !edge(sent, there)) same = Math.max(same, LEAST / 2);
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
    int at = here;
    for (int last = taken.length() - 1; last >= 0 && at > 0 && text.charAt(at - 1) == taken.charAt(last); last--) at--;
    return !edge(text, at - 1) && !edge(text, at) && !edge(text, here - 1) && !edge(text, here);
  }
}
