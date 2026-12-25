package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;

/** Evaluates text as an expression, a template or a program. */
public record Evaluate(String text, Language language) implements Operation {
  /** What a path through a document can work out without a call to anybody. */
  private static final List<String> FUNCTIONS = List.of("last", "position", "count", "id", "local-name", "namespace-uri", "name", "string", "concat",
      "starts-with", "contains", "substring", "substring-before", "substring-after", "string-length", "normalize-space", "translate", "boolean", "not",
      "true", "false", "lang", "number", "sum", "floor", "ceiling", "round", "text", "node", "comment", "processing-instruction");

  /** What an engine reads that undoes {@code \}{@code u0027} before anything else, so that this ends a text in quotes. */
  public static String unescaped(String text) {
    return Decoded.unicode(text);
  }

  @Override
  public List<String> texts() {
    return List.of(text);
  }

  @Override
  public Choice whole() {
    return Choice.WRITE_CODE;
  }

  @Override
  public boolean isCode(int index) {
    return true;
  }

  @Override
  public Look look(int index) {
    return language == Language.EXPRESSION || language == Language.XPATH ? Look.STRETCHES : Look.VALUES;
  }

  /** Whether the part is lines of a program. A product puts imports before what somebody typed, or a call behind it. */
  @Override
  public boolean isAll(String text, Part part) {
    return part.covers(0, text.length())
        || (language == Language.SCRIPT || language == Language.JAVA) && endsLine(text, part.from() - 1, -1) && endsLine(text, part.to(), 1) && Tokens.of(text, language).areClosed(part);
  }

  /** Whether nothing but space is left of a line from {@code at} on, in one direction. */
  private static boolean endsLine(String text, int at, int direction) {
    while (at >= 0 && at < text.length() && text.charAt(at) != '\n' && text.charAt(at) <= ' ') at += direction;
    return at < 0 || at >= text.length() || text.charAt(at) == '\n';
  }

  /**
   * Naming properties and comparing them is data: a path such as {@code user.address[0].city} reads a value. A call, an
   * assignment, a type or a new object is a program.
   */
  @Override
  public Choice decidedBy(int index, Part part) {
    Tokens tokens = Tokens.of(text, language);
    if (language == Language.PAGE ? isBroken(tokens, tokens.at(part.from() - 1), part) : tokens.insideOne(part.from(), part.to())) return null;
    boolean divides = false;
    for (int i = tokens.at(part.from()); i < tokens.list().size() && tokens.list().get(i).from() < part.to(); i++) {
      // Nobody divides by a text. The slash begins a pattern, and what looks like a text in there may hide code.
      divides |= language == Language.PAGE && tokens.is(i, '/');
      if (divides && tokens.list().get(i).kind() == Kind.LITERAL || makesCode(tokens, i, part)) return Choice.WRITE_CODE;
    }
    return null;
  }

  /**
   * Whether the part ends token number {@code i}, a text of the program, and goes on with a word or a number in the same line,
   * as O'Neill does. A browser runs nothing of such a script.
   */
  private boolean isBroken(Tokens tokens, int i, Part part) {
    return i + 1 < tokens.list().size() && tokens.list().get(i).kind() == Kind.LITERAL && tokens.list().get(i).from() < part.from()
        && (tokens.list().get(i + 1).kind() == Kind.WORD || tokens.list().get(i + 1).kind() == Kind.NUMBER) && !tokens.isOneOf(i + 1, List.of("in", "instanceof"))
        && text.substring(tokens.list().get(i).to(), tokens.list().get(i + 1).from()).chars().noneMatch(c -> language.endsLine((char) c));
  }

  /**
   * Whether token number {@code i} makes the text a program and the part wrote it, together with the word it goes with. A
   * browser that calls itself {@code (build 129390)} did not write the call {@code start(build)}.
   */
  private boolean makesCode(Tokens tokens, int i, Part part) {
    Token token = tokens.list().get(i);
    Token before = i == 0 ? token : tokens.list().get(i - 1);
    Token after = i + 1 == tokens.list().size() ? token : tokens.list().get(i + 1);
    char sign = text.charAt(token.from());
    boolean isPage = language == Language.PAGE;
    int first = tokens.at(part.from());
    // People look for window.print(); and the page may call that itself. Whoever ends a text of the page looks for nothing.
    boolean isSearch = isPage && tokens.list().get(first).from() == part.from();
    // In a query a name stands before the value, and a page that is asked for with sort=name may say the same in its script.
    if (isSearch && !part.place().startsWith("parameter ") && first + 2 < tokens.list().size() && tokens.is(first + 1, '=')
        && part.inKnown('=' + text.substring(part.from(), tokens.list().get(first + 1).to()), 0) < 0) first += 2;
    // A script calls more than words, as in (f)(1), [f][0](1) and f?.(1), and f`1` is a call, too.
    boolean isCall = (sign == '(' || isPage && sign == '`') && part.covers(before.from(), token.from() + 1)
        && (before.kind() == Kind.WORD || isPage && ")].".indexOf(text.charAt(before.from())) >= 0);
    if (isSearch && isCall && sign == '(' && text.charAt(after.from()) == ')') return false;
    // A path compares with one equals sign, and an at sign stands before an attribute.
    if (language == Language.XPATH) return isCall && !(tokens.isOneOf(i - 1, FUNCTIONS) && isPlain(tokens, i - 1));
    if (token.kind() == Kind.WORD) return tokens.is(token, "new") && !isSearch && part.covers(token.from(), after.to());
    // A browser finds code in a text in backquotes.
    if (token.kind() != Kind.SYMBOL) return isCall || isPage && sign == '`' && text.substring(Math.max(token.from(), part.from()), Math.min(token.to(), part.to())).contains("${");
    // They look for var self = this; too, and to set a number does nothing.
    boolean isSetting = sign == '=' && isSearch && (i < first || after.kind() == Kind.NUMBER || i > 1 && i - 2 <= first && tokens.isOneOf(i - 2, List.of("var", "let", "const")));
    return switch (sign) {
      case '(' -> isCall;
      case '@', '#', ';' -> part.covers(token.from(), after.to());
      case '=' -> !isComparison(token.from()) && part.covers(before.from(), token.to()) && (part.covers(0, text.length()) || !isPlain(tokens, i - 1)
          || isPage && part.covers(token.from(), after.from() + 1) && !isSetting);
      default -> false;
    };
  }

  /** Whether token number {@code i} is a word that stands alone, and not the last step of a path such as {@code user.admin}. */
  private boolean isPlain(Tokens tokens, int i) {
    return i < 1 || tokens.list().get(i).kind() == Kind.WORD && ".#@]".indexOf(text.charAt(tokens.list().get(i - 1).from())) < 0;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.isChartThatStartsAProgram(text);
  }

  private boolean isComparison(int equals) {
    return equals > 0 && "=!<>~".indexOf(text.charAt(equals - 1)) >= 0
        || equals + 1 < text.length() && "=~".indexOf(text.charAt(equals + 1)) >= 0;
  }
}
