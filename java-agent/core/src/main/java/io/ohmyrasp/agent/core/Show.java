package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Sends a page to a browser. This is one place in the page where the browser runs something. A client may fill in what the
 * page says, and may not write what runs.
 *
 * @param text a script as the browser reads it with the sign that ends it, or a tag that makes the browser run something
 * @param from in a tag, where the name of the tag begins or the sign stands behind which that begins
 * @param to behind the first character of what is run, or 0 when the text is the script itself
 */
public record Show(String text, int from, int to) implements Operation {
  private static final Pattern SIGNS = Pattern.compile("[^\\p{L}\\p{N}_]+");

  @Override
  public List<String> texts() {
    return List.of(text);
  }

  @Override
  public Look look(int index) {
    return Look.WHOLE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (!Input.isFromLink(part.place())) return null;
    boolean runs = to > 0 ? part.covers(from, to) && !isAnother(part) : isPutIn(part) && new Evaluate(text, Language.PAGE).decidedBy(0, part) != null;
    return runs ? Choice.PAGE_GRAMMAR : null;
  }

  /**
   * Whether the program put the part into its script. Whoever asks about some script has stretches in common with others, too.
   * What was put in is almost all that somebody sent, or he begins with it and it ends the script, or it begins a text in quotes.
   */
  private boolean isPutIn(Part part) {
    boolean isMost = 4 * (part.to() - part.from()) > 3 * part.known().length();
    return isMost || part.to() == text.length() && part.inKnown(text.substring(part.from()), 0) == 0 
        || Tokens.of(text, Language.PAGE).list().stream().anyMatch(token -> token.kind() == Tokens.Kind.LITERAL && token.from() == part.from() - 1);
  }

  /**
   * Whether the author of the part wrote another text, which only begins like this one, as the scripts of many pages do. If he
   * wrote this one, it goes on with the same words, although the program may write their signs in another way or take one out.
   */
  private boolean isAnother(Part part) {
    String here = words(text, part.to());
    return !part.isAnywhere(text, end -> {
      String written = words(part.known(), end);
      boolean isOver = here.isEmpty() && part.to() < text.length() && end < part.known().length() && Part.isWordCharacter(part.known().charAt(end));
      return !isOver && (goesOn(here, written) || goesOn(written, here));
    });
  }

  private static boolean goesOn(String text, String next) {
    return text.startsWith(next) || next.length() > 3 && text.contains(next.substring(0, 4));
  }

  /** The next letters of {@code text} behind {@code from}, without the signs in between. */
  private static String words(String text, int from) {
    String next = Decoded.entities(text.substring(from, Math.min(from + 99, text.length())));
    String words = SIGNS.matcher(Index.fold(next)).replaceAll("");
    return words.substring(0, Math.min(14, words.length()));
  }
}
