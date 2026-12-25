package io.ohmyrasp.agent.core;

/**
 * The strongest thing found in an operation, with its reason. It may be nothing out of the ordinary, and allowed.
 *
 * @param choice what was decided, or null when nothing was found
 * @param text the text the decision is in
 * @param from where the deciding part starts in {@code text}
 * @param to where it ends
 * @param place where the author's text came from, such as {@code query id}, or null
 */
public record Verdict(Action action, Choice choice, Author author, String text, int from, int to, String place) {

  public static final Verdict NOTHING = new Verdict(Action.ALLOW, null, null, "", 0, 0, null);

  /** More than 0 when this says more than {@code other}: that more has to be done, or as much and who made it so. */
  int weighs(Verdict other) {
    int more = action.compareTo(other.action);
    return more != 0 ? more : Boolean.compare(other.author == Author.UNKNOWN, author == Author.UNKNOWN);
  }

  /** The part of the operation that made the decision. */
  public String part() {
    return text.substring(from, to);
  }

  /** One sentence that says who decided what, with what text. What becomes of it, the mode and the policy decide later. */
  public String explain() {
    if (choice == null) return "Nothing in this operation was decided by anyone but the program.";
    String who = switch (author) {
      case PROGRAM -> "The program";
      case OUTSIDE -> place == null ? "The request" : "The request (" + place + ")";
      case CONTENT -> "Content being interpreted";
      case UNKNOWN -> "Someone we cannot name";
    };
    return who + " decided " + choice.meaning + ", with \"" + part() + "\" in \"" + text + "\".";
  }
}
