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
   * Whether the part ends token number {@code i}, a text of the program, and goes on with a word as O'Neill does. A browser
   * runs nothing of such a script.
   */
  private static boolean isBroken(Tokens tokens, int i, Part part) {
    if (i + 1 >= tokens.list().size() || tokens.list().get(i).kind() != Kind.LITERAL || tokens.list().get(i).from() >= part.from()) return false;
    Token next = tokens.list().get(i + 1);
    return next.kind() == Kind.WORD && next.from() == tokens.list().get(i).to() && !tokens.isOneOf(i + 1, List.of("in", "instanceof"));
  }

  /**
   * Whether token number {@code i} makes the text a program and the part wrote it, together with the word it goes with. A
   * browser that calls itself {@code (build 129390)} did not write the call {@code start(build)}.
   */
  private boolean makesCode(Tokens tokens, int i, Part part) {
    Token token = tokens.list().get(i);
    Token before = i == 0 ? token : tokens.list().get(i - 1);
    Token after = i + 1 == tokens.list().size() ? token : tokens.list().get(i + 1);
    boolean isCall = token.kind() == Kind.SYMBOL && text.charAt(token.from()) == '(' && before.kind() == Kind.WORD && part.covers(before.from(), token.to());
    // People look for window.print(); and the page may call that itself. Whoever ends a text of the page looks for nothing.
    boolean isSearch = language == Language.PAGE && tokens.list().get(tokens.at(part.from())).from() == part.from();
    if (isSearch && isCall && text.charAt(after.from()) == ')') return false;
    // A path compares with one equals sign, and an at sign stands before an attribute.
    if (language == Language.XPATH) return isCall && !(tokens.isOneOf(i - 1, FUNCTIONS) && isPlain(tokens, i - 1));
    if (token.kind() == Kind.WORD) return tokens.is(token, "new") && part.covers(token.from(), after.to());
    // A browser finds code in a text in backquotes, and calls a word before it.
    if (language == Language.PAGE && text.charAt(token.from()) == '`') {
      return before.kind() == Kind.WORD && part.covers(before.from(), token.from() + 1)
          || text.substring(Math.max(token.from(), part.from()), Math.min(token.to(), part.to())).contains("${");
    }
    if (token.kind() != Kind.SYMBOL) return false;
    return switch (text.charAt(token.from())) {
      case '(' -> isCall;
      case '@', '#', ';' -> part.covers(token.from(), after.to());
      // A page that is asked for with size=20 did not write the size=20 of a script.
      case '=' -> !isComparison(token.from()) && part.covers(before.from(), token.to()) && (part.covers(0, text.length()) || !isPlain(tokens, i - 1));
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
