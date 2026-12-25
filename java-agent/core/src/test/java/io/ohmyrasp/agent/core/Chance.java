package io.ohmyrasp.agent.core;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Looks for an operation that an ordinary request would be blamed for only because both happen to contain the same word.
 * The operation is judged once for each word, name and path in its texts, as if a stranger's request had brought just that.
 */
final class Chance {
  private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{N}_]{2,}");
  private static final Pattern NAME = Pattern.compile("[\\p{L}\\p{N}_][\\p{L}\\p{N}_.@-]+[\\p{L}\\p{N}_]");
  private static final Pattern PATH = Pattern.compile("(?:/[\\p{L}\\p{N}_.-]+){1,}");
  /** How many different texts of one operation are tried. Its first texts say what it does; a long file says the same again. */
  private static final int MOST = 60;

  private Chance() {}

  /**
   * An operation that is blocked for a text of its own.
   *
   * @param sent what the request held
   * @param shape whether that is a word, a name or a path
   */
  record Blame(Verdict verdict, String sent, String shape) {}

  /** What blocks the operation when a request holds one of its own words, or null. */
  static Blame blames(Observation.Known seen) {
    for (String text : ordinary(seen.operation())) {
      var request = new Request.Known(List.of(new Request.Input("parameter q", text)), Request.Caller.STRANGER, Request.From.FAR);
      Verdict verdict = Judge.judge(new Observation.Known(seen.operation(), seen.stack(), seen.silent(), request, null, seen.literals(), seen.runningLiterals()));
      if (verdict.action() != Action.BLOCK || verdict.author() != Author.OUTSIDE) continue;
      return new Blame(verdict, text, WORD.matcher(text).matches() ? "word" : PATH.matcher(text).matches() ? "path" : "name");
    }
    return null;
  }

  /** What people send to a program that also uses these words: single words, names and paths. */
  private static Set<String> ordinary(Operation operation) {
    var found = new LinkedHashSet<String>();
    for (String text : operation.texts()) {
      String start = text.substring(0, Math.min(text.length(), 2000));
      for (Pattern shape : List.of(WORD, NAME, PATH)) shape.matcher(start).results().forEach(each -> { if (found.size() < MOST) found.add(each.group()); });
    }
    return found;
  }
}
