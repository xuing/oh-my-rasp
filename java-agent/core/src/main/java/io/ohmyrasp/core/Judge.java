package io.ohmyrasp.core;

import java.util.List;

/**
 * The detection algorithm. Every operation is cut into parts by who wrote them; each part decided something; the table
 * in {@link Choice} says whether that author may decide it.
 */
public final class Judge {
  private Judge() {}

  public static Verdict judge(Observation seen) {
    // The strings in the program's code are expensive to collect. They can only take decisions away from the others,
    // so they are not needed when nobody else decided anything.
    Verdict verdict = look(seen, List.of());
    if (verdict.action() != Action.ALLOW) verdict = look(seen, seen.literals());
    if (verdict.action() == Action.BLOCK) return verdict;

    // Nobody's text was found. The operation itself may still have been chosen by data.
    Choice whole = Splitter.whole(seen.operation());
    if (whole.when(Author.CONTENT) == Action.BLOCK && nobodyNames(seen.stack())) {
      String text = String.join(" ", Splitter.texts(seen.operation()));
      return stronger(verdict, whole, new Part(Author.CONTENT, 0, text.length(), null, null), text, seen);
    }
    return verdict;
  }

  private static Verdict look(Observation seen, Iterable<String> literals) {
    Verdict strongest = Verdict.NOTHING;
    Operation operation = seen.operation();
    List<String> texts = Splitter.texts(operation);
    for (int i = 0; i < texts.size(); i++) {
      String text = texts.get(i);
      for (Part part : Part.split(text, seen, literals, !(operation instanceof Operation.Query))) {
        for (Choice choice : Splitter.choices(operation, i, part)) strongest = stronger(strongest, choice, part, text, seen);
      }
    }
    return strongest;
  }

  private static Verdict stronger(Verdict before, Choice choice, Part part, String text, Observation seen) {
    Action action = choice.when(part.author());
    // Without a request there is nobody outside to suspect behind a text we cannot place.
    if (part.author() == Author.UNKNOWN && seen.request() == null) action = Action.ALLOW;
    if (action == Action.BLOCK && isScriptFeature(seen)) action = Action.RECORD;
    return action.compareTo(before.action()) <= 0 ? before
        : new Verdict(action, choice, part.author(), text, part.from(), part.to(), part.place());
  }

  /**
   * Running code is what a script engine is for. A product that offers one to the people it let in, or runs scripts on
   * its own schedule, does what it was built to do.
   */
  private static boolean isScriptFeature(Observation seen) {
    return seen.content() instanceof Content content && content.kind() == Content.Kind.SCRIPT
        && (seen.request() == null || seen.request().user() != null);
  }

  /**
   * Whether no code names the platform method that is about to run. Code that calls a method holds the method's name.
   * When the nearest code does not, the name came from data: from an expression, a script or an object stream. This
   * needs no list of engines, and it holds for one that nobody has heard of.
   */
  static boolean nobodyNames(List<Frame> stack) {
    boolean missing = false;
    for (Frame frame : stack) {
      if (frame.kind() == Frame.Kind.GENERATED) return true;
      if (!frame.names()) missing = true;
      else if (missing || frame.kind() == Frame.Kind.PROGRAM) return false;
    }
    return missing;
  }
}
