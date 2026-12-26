package io.ohmyrasp.agent.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Looks for an operation that an ordinary request would be blamed for only because both happen to contain the same word.
 * The operation is judged once for each word and name in its texts, as if a stranger's request had brought just that,
 * once for a request with the remarks, questions and pieces of code that people send, from src/test/resources/remarks.txt,
 * and once as if another thread did it while somebody looks for the phrases of src/test/resources/phrases.txt.
 * Whoever sends the whole path of a file does not do it by chance.
 */
final class Chance {
  private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{N}_]{2,}");
  private static final Pattern NAME = Pattern.compile("[\\p{L}\\p{N}_][\\p{L}\\p{N}_.@-]+[\\p{L}\\p{N}_]");
  /** How many different texts of one operation are tried. Its first texts say what it does; a long file says the same again. */
  private static final int MOST = 60;
  private static final Index REMARKS = Typed.form(lines("remarks.txt").stream().map(line -> line.replace("\\n", "\n").replace("\\t", "\t")).toList());
  private static final Index PHRASES = Typed.search(lines("phrases.txt").toArray(String[]::new));

  private Chance() {}

  /** An operation that is blocked for a text of its own, when a request holds just that: {@code sent}. */
  record Blame(Verdict verdict, String sent) {}

  /** What blocks the operation when a request holds one of its own words, or null. */
  static Blame blames(Observation.Known seen) {
    for (String text : ordinary(seen.operation())) {
      Verdict verdict = judge(seen, Typed.search(text));
      if (blames(verdict)) return new Blame(verdict, text);
    }
    Verdict verdict = judge(seen, REMARKS);
    if (blames(verdict)) return new Blame(verdict, verdict.place());
    // PhrasesTest asks for each phrase and query. The others only have to be asked once, because nobody is refused less for saying more.
    boolean isAsked = !(seen.operation() instanceof Query) && Judge.asked(new Typed.Search(PHRASES, Request.Caller.STRANGER), seen.operation(), false).action() == Action.BLOCK;
    verdict = isAsked ? judge(seen, PHRASES) : verdict;
    return blames(verdict) ? new Blame(verdict, verdict.part()) : null;
  }

  private static boolean blames(Verdict verdict) {
    return verdict.action() == Action.BLOCK && verdict.author() == Author.OUTSIDE;
  }

  private static Verdict judge(Observation.Known seen, Index sent) {
    var request = new Request.Known(sent, Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    return Judge.judge(new Observation.Known(seen.operation(), seen.stack(), seen.silent(), request, null, seen.literals(), seen.runningLiterals(), false));
  }

  /** What people send to a program that also uses these words. */
  private static Set<String> ordinary(Operation operation) {
    var found = new LinkedHashSet<String>();
    for (String text : operation.texts()) {
      String start = text.substring(0, Math.min(text.length(), 2000));
      for (Pattern shape : List.of(WORD, NAME)) shape.matcher(start).results().forEach(each -> { if (found.size() < MOST) found.add(each.group()); });
    }
    return found;
  }

  private static List<String> lines(String resource) {
    try {
      return PhrasesTest.lines(resource);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }
}
