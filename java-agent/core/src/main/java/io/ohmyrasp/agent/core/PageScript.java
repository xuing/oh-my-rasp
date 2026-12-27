package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;

/**
 * Says whether somebody wrote something into a script of a page that a browser runs. A browser calls more than words, and it
 * runs nothing of a script that is broken. People who look for a line of a script send code, too: they look for
 * {@code window.print();} and {@code var self = this;}, and the page may say that itself.
 */
record PageScript(Tokens tokens, Part part) {
  private static final List<String> DECLARATIONS = List.of("var", "let", "const");

  /** Whether {@code part} makes a browser do something that reads {@code text} as a script. */
  static boolean runs(String text, Part part) {
    return new PageScript(Tokens.of(text, Language.PAGE), part).runs();
  }

  private boolean runs() {
    if (isBroken(tokens.at(part.from() - 1))) return false;
    // A slash divides or begins a pattern, and it takes a browser to tell. What looks like a text or a comment behind one may
    // be code. So whoever writes a slash, or a comment, answers for every sign of code behind it.
    String text = tokens.text();
    int last = part.to() - 1;
    while (last >= part.from() && "`(=".indexOf(text.charAt(last)) < 0) last--;
    for (int i : tokens.in(part)) {
      int from = token(i).from();
      boolean hides = text.charAt(from) == '/' || text.startsWith("<!--", from) || text.startsWith("-->", from);
      if (hides && from >= part.from() && from < last || runs(i)) return true;
    }
    return false;
  }

  /**
   * Whether token number {@code i} is a text, and the script goes on with a word or a number in the same line, as it does when
   * somebody writes O'Neill into a text of the program. A browser runs nothing of such a script.
   */
  private boolean isBroken(int i) {
    if (i + 1 >= tokens.list().size() || token(i).kind() != Kind.LITERAL) return false;
    if (token(i + 1).kind() != Kind.WORD && token(i + 1).kind() != Kind.NUMBER || tokens.isOneOf(i + 1, List.of("in", "instanceof"))) return false;
    return tokens.text().substring(token(i).to(), token(i + 1).from()).chars().noneMatch(c -> Language.PAGE.endsLine((char) c));
  }

  /** Whether the part wrote token number {@code i} together with what it goes with, and that does something. */
  private boolean runs(int i) {
    Token token = token(i);
    Token before = i == 0 ? token : token(i - 1);
    Token after = i + 1 == tokens.list().size() ? token : token(i + 1);
    // Whoever ends a text of the page does not only look for something.
    int first = tokens.at(part.from());
    boolean isSearch = token(first).from() == part.from();
    if (isSearch && isBehindName(first)) first += 2;
    char sign = sign(token);
    // As in f(1), (f)(1), [f][0](1) and f?.(1), and f`1` is a call as well.
    boolean isCall = (sign == '(' || sign == '`') && part.covers(before.from(), token.from() + 1)
        && (before.kind() == Kind.WORD || ")]}.".indexOf(sign(before)) >= 0) && !(isSearch && sign == '(' && sign(after) == ')');
    if (token.kind() == Kind.WORD) return (tokens.is(token, "new") && !isSearch || tokens.isOneOf(i, List.of("import", "export"))) && part.covers(token.from(), after.to());
    // There may be code in a text between backquotes.
    if (token.kind() != Kind.SYMBOL) return isCall || sign == '`' && hasCode(token, Math.max(token.from(), part.from()), Math.min(token.to(), part.to()));
    return switch (sign) {
      case '(' -> isCall;
      case '@', '#', ';' -> part.covers(token.from(), after.to());
      case '=' -> i > 0 && !tokens.isComparison(token.from()) && part.covers(before.from(), token.to()) && (part.covers(0, tokens.text().length()) || !tokens.isName(i - 1)
          || part.covers(token.from(), after.from() + 1) && !(isSearch && isLookedFor(i, first, after)));
      default -> false;
    };
  }

  /** Whether code begins in that stretch of a text between backquotes. A backslash takes away what the sign behind it means. */
  private boolean hasCode(Token literal, int from, int to) {
    String text = tokens.text();
    for (int at = text.indexOf("${", from); at >= 0 && at + 1 < to; at = text.indexOf("${", at + 1)) {
      int before = at;
      while (before > literal.from() && text.charAt(before - 1) == '\\') before--;
      if ((at - before) % 2 == 0) return true;
    }
    return false;
  }

  /** In a query a name stands before the value. A page that is asked for with {@code sort=name} may say the same in its script. */
  private boolean isBehindName(int first) {
    return !part.place().startsWith("parameter ") && first + 1 < tokens.list().size() && tokens.is(first + 1, '=')
        && part.inKnown('=' + tokens.text().substring(part.from(), token(first + 1).to()), 0) < 0;
  }

  /** Whether the equals sign number {@code i} belongs to the name in a query, sets a number, or declares a variable as many scripts do. */
  private boolean isLookedFor(int i, int first, Token after) {
    return i < first || after.kind() == Kind.NUMBER || i > 1 && i - 2 <= first && tokens.isOneOf(i - 2, DECLARATIONS);
  }

  private Token token(int i) {
    return tokens.list().get(i);
  }

  private char sign(Token token) {
    return tokens.text().charAt(token.from());
  }
}
