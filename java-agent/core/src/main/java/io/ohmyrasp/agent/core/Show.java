package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Sends a page to a browser. This is one place in the page where the browser runs something. A client may fill in what the
 * page says, and may not write what runs.
 *
 * @param text a script as the browser reads it with the sign that ends it, or a tag that makes the browser run something, or
 *     the address of a script
 * @param from in a tag, where the name of the tag begins or the sign stands behind which that begins
 * @param to behind the first character of what is run, or behind the whole address, or 0 when the text is the script itself
 */
public record Show(String text, int from, int to) implements Operation {
  /** Everything but words. The letters of other languages may look different here, because we may not know how the page is encoded. */
  private static final Pattern SIGNS = Pattern.compile("[^a-z0-9]+");

  @Override
  public List<String> texts() {
    return List.of(text);
  }

  @Override
  public Look look(int index) {
    return Look.WHOLE;
  }

  /** What a browser makes of a piece is up to the scripts around it. */
  @Override
  public boolean mayBePicked(int index, String text, Part part) {
    return true;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    boolean runs = Input.isFromLink(part.place()) && (to == 0 ? isPutIn(part) && PageScript.runs(text, part)
        : part.covers(from, to) && (to < text.length() ? !isAnother(part) : isPutIn(part)));
    return runs ? Choice.PAGE_GRAMMAR : null;
  }

  /**
   * Whether the program put the part where it is. Whoever asks about some script has stretches in common with others, too.
   * What was put in is almost all that somebody sent, or a whole value in a query, or he begins with it and it ends the script,
   * or it begins a text in quotes.
   */
  private boolean isPutIn(Part part) {
    return 4 * (part.to() - part.from()) > 3 * part.known().length() || part.to() == text.length() && part.inKnown(text.substring(part.from()), 0) == 0
        || beginsText(Tokens.of(text, Language.PAGE), part.from())
        || part.isAnywhere(text, end -> (end == part.known().length() || part.known().charAt(end) == '&')
            && (end == part.to() - part.from() || "=&".indexOf(part.known().charAt(end - part.to() + part.from() - 1)) >= 0));
  }

  /** Whether a text in quotes says what stands at {@code from} first. */
  private static boolean beginsText(Tokens tokens, int from) {
    int at = tokens.at(from - 1);
    return at < tokens.list().size() && tokens.list().get(at).kind() == Tokens.Kind.LITERAL && tokens.list().get(at).from() == from - 1;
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
    String words = SIGNS.matcher(Index.fold(Decoded.entities(text.substring(from, Math.min(from + 99, text.length()))))).replaceAll("");
    return words.substring(0, Math.min(14, words.length()));
  }
}
