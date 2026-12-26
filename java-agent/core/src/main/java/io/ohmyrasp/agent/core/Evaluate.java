package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Language.Use;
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
    return language.use == Use.VALUES ? Look.STRETCHES : Look.VALUES;
  }

  /** People save a script or a template, and it runs when somebody else asks for a page. Small expressions come by the thousand. */
  @Override
  public boolean isKept() {
    return language.use != Use.VALUES;
  }

  /**
   * Whether the part is lines of a program. A product puts imports before what somebody typed, or a call behind it. What an
   * import names runs nothing, so it does not matter who wrote it.
   */
  @Override
  public boolean isAll(String text, Part part) {
    if (part.covers(0, text.length())) return true;
    int line = text.lastIndexOf('\n', part.from() - 1) + 1;
    boolean isImport = text.substring(line, part.from()).matches("import\\b[\\w.* ]*");
    if (language.use != Use.LINES || !(isImport ? new Part(part.author(), line, part.to(), null, null) : part).isLinesOf(text)) return false;
    for (Tokens tokens : Tokens.readings(text, language)) if (tokens.areClosed(part)) return true;
    return false;
  }

  /**
   * Naming properties and comparing them is data: a path such as {@code user.address[0].city} reads a value. A call, an
   * assignment, a type or a new object is a program.
   */
  @Override
  public Choice decidedBy(int index, Part part) {
    if (language.use == Use.COMMANDS) return isByChance(part) || Commands.decidedBy(text, language, part) == null ? null : Choice.WRITE_CODE;
    for (Tokens tokens : Tokens.readings(text, language)) if (makesCode(tokens, part)) return Choice.WRITE_CODE;
    return null;
  }

  /** Whether the text, which nobody runs now, only shares a word with a request. Whoever wrote it in a command sent what stands behind it, too. */
  private boolean isByChance(Part part) {
    Tokens tokens = Tokens.of(text, language);
    int next = tokens.at(part.to());
    return next < tokens.list().size() && part.isByChance(text, tokens.text(tokens.list().get(next)));
  }

  private boolean makesCode(Tokens tokens, Part part) {
    if (tokens.insideOne(part.from(), part.to())) return false;
    for (int i = tokens.at(part.from()); i < tokens.list().size() && tokens.list().get(i).from() < part.to(); i++) if (makesCode(tokens, i, part)) return true;
    return false;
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
    // A path compares with one equals sign, and an at sign stands before an attribute.
    if (language == Language.XPATH) return isCall && !(tokens.isOneOf(i - 1, FUNCTIONS) && isPlain(tokens, i - 1));
    if (token.kind() == Kind.WORD) return tokens.is(token, "new") && after.kind() == Kind.WORD && part.covers(token.from(), after.to());
    if (token.kind() == Kind.LITERAL) return language.isScript() && isCalledWith(tokens, i) && part.covers(before.kind() == Kind.WORD ? before.from() : before.to() - 1, token.from() + 1);
    if (token.kind() != Kind.SYMBOL) return false;
    return switch (text.charAt(token.from())) {
      case '(' -> isCall;
      case '@', '#', ';' -> part.covers(token.from(), after.to());
      // A page that is asked for with size=20 did not write the size=20 of a script.
      case '=' -> !tokens.isComparison(token.from()) && part.covers(before.from(), token.to()) && (part.covers(0, text.length()) || !isPlain(tokens, i - 1));
      default -> false;
    };
  }

  /** Whether a script calls something with the text that is token number {@code i}. A call needs no parentheses there, and Groovy takes a text for a name. */
  private boolean isCalledWith(Tokens tokens, int i) {
    if (i == 0 || language.quotes.indexOf(text.charAt(tokens.list().get(i).from())) < 0) return false;
    Token name = tokens.list().get(i - 1);
    if (name.kind() == Kind.LITERAL) return language.quotes.indexOf(text.charAt(name.to() - 1)) >= 0;
    if (name.kind() != Kind.WORD || i == 1) return name.kind() == Kind.WORD;
    // Behind another value the word is an operator, as in a and 'b'.
    Token before = tokens.list().get(i - 2);
    return text.substring(before.to(), name.from()).indexOf('\n') >= 0 || before.kind() == Kind.SYMBOL && ")]".indexOf(text.charAt(before.from())) < 0;
  }

  /** Whether token number {@code i} is a word like any other. A shop may well say {@code $name}, and people do not. */
  private boolean isPlain(Tokens tokens, int i) {
    return i < 0 || tokens.isName(i) && text.charAt(tokens.list().get(i).from()) != '$';
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.isChartThatStartsAProgram(text);
  }
}
