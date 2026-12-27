package io.ohmyrasp.agent.core;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The words of a command that somebody only mentions in what he sent, as people do in a sentence, between two others, or as a script
 * does that says in its first line who shall read it. A command of his may also begin like that one. Whoever hands over a list of
 * words hands over the one behind them too, with which the command goes on then, there or in its next argument, and a program that
 * takes one out of the list takes the first.
 */
final class Mentions {
  /** Words, paths and options without a value. */
  private static final Pattern WORDS = Pattern.compile("[\\w./+:-]++(?: [\\w./+:-]++)*+");
  /** What stands at the beginning of a script in front of the program that shall read it. */
  private static final Pattern READ_BY = Pattern.compile("#! ?(?:/[\\w./-]*/env (?:-s )?)?$");

  private final String next;
  /** How far a command goes on like his text, for his words and that text. Each of the two may have them thousands of times. */
  private final Map<List<String>, Integer> reach = new HashMap<>();

  /** @param next the next argument of the command, or nothing */
  Mentions(String next) {
    this.next = Index.fold(next);
  }

  /** Whether the author of the part only mentions what it is in {@code command}, which is in one case. */
  boolean hold(String command, Part part) {
    String words = command.substring(part.from(), part.to()).trim();
    return WORDS.matcher(words).matches() && reach.computeIfAbsent(List.of(command, words, part.known()), each -> reach(command, words, part)) < part.to();
  }

  /** The last place in the command of a word that he wrote behind one of these, or its end when these stand by themselves somewhere. */
  private int reach(String command, String words, Part part) {
    String known = part.known();
    char blank = part.blank();
    int last = -1;
    var behind = new HashSet<String>();
    for (int at = known.indexOf(words); at >= 0; at = known.indexOf(words, at + 1)) {
      if (!Operand.isApart(known, at, words.length()) || READ_BY.matcher(known).region(Math.max(0, at - 64), at).find()) continue;
      int end = at + words.length();
      boolean isBehindAWord = at > 1 && Part.isWordCharacter(known.charAt(at - 2)) && known.charAt(at - 1) == blank;
      if (!isBehindAWord && (at > 0 || !words.contains(" ")) || end + 1 >= known.length() || known.charAt(end) != blank) return command.length();
      int to = end + 1;
      while (to < known.length() && known.charAt(to) > ' ' && known.charAt(to) != blank && "\"<&".indexOf(known.charAt(to)) < 0) to++;
      String word = known.substring(end + 1, to);
      if (!behind.add(word)) continue;
      if (Operand.standsIn(next, word)) return command.length();
      for (int place; (place = Operand.placeOf(command, word, last + 1)) != -1; ) last = place;
    }
    return last;
  }
}
