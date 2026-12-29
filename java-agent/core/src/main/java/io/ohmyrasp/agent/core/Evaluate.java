package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Language.Use;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;
import java.util.regex.Pattern;

/** Evaluates text as an expression, a template or a program. */
public record Evaluate(String text, Language language) implements Operation {
  /** What a path through a document can work out without a call to anybody. */
  private static final List<String> FUNCTIONS = List.of("last", "position", "count", "id", "local-name", "namespace-uri", "name", "string", "concat",
      "starts-with", "contains", "substring", "substring-before", "substring-after", "string-length", "normalize-space", "translate", "boolean", "not",
      "true", "false", "lang", "number", "sum", "floor", "ceiling", "round", "text", "node", "comment", "processing-instruction");

  private static final List<String> OPERATORS = List.of("and", "or", "div", "mod");
  private static final Pattern IMPORT = Pattern.compile("import\\b[\\w.* ]*+");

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

  /** Whoever sends it has to answer for it, whether the program runs the same by itself or not. */
  @Override
  public boolean mayBeRepeatedBy(Request request) {
    return request.glance(Glance.For.WORDS).mayHold(text);
  }

  /**
   * Whether the part is lines of a program. A product puts imports before what somebody typed, or a call behind it. What an
   * import names runs nothing, so it does not matter who wrote it, and neither does it when only brackets are left to close.
   */
  @Override
  public boolean isAll(String text, Part part) {
    if (part.isAllOf(text)) return true;
    int line = text.lastIndexOf('\n', part.from() - 1) + 1;
    boolean isImport = IMPORT.matcher(text).region(line, part.from()).matches();
    if (language.use != Use.LINES || !(isImport ? new Part(part.author(), line, part.to(), null, null) : part).isLinesOf(text)) return false;
    for (Tokens tokens : Tokens.readings(text, language)) if (tokens.areClosed(part, true)) return true;
    return false;
  }

  /**
   * Whether the part is all of a statement or an expression, where the program has a place for one: {@code run() {…}} or
   * {@code name = …;}. A product lets people type those, and puts them into a script of its own. It may go on with what comes out. In
   * an expression of the program people may only work something out.
   */
  boolean isPlaced(Part part) {
    for (Tokens tokens : Tokens.readings(text, language)) {
      if ((language.isScript() || onlyReads(tokens, part)) && tokens.areClosed(part) && (stands(part, "\n;}{", "\n;}") || stands(part, "\n;}=(,:[{?&|+-*/%<>!~^n", "\n;}),:].[?&|+-*/%<>=!^") && !tokens.isDivided(part))) return true;
    }
    return false;
  }

  /** Whether the part calls nobody and sets nothing, and only names variables of the program, as in {@code #price * #quantity}. */
  private boolean onlyReads(Tokens tokens, Part part) {
    for (int i : tokens.in(part)) if (!tokens.is(i, '#') && makesCode(tokens, i, part, true)) return false;
    return true;
  }

  /** Whether one of the signs stands in front of the part, and one of the others behind it. The text begins and ends with a line. */
  private boolean stands(Part part, String before, String behind) {
    int from = part.from() - 1;
    int to = part.to();
    while (from >= 0 && isBlank(from)) from--;
    while (to < text.length() && isBlank(to)) to++;
    char first = from < 0 ? '\n' : text.charAt(from);
    boolean isFree = before.indexOf(first) >= 0 && (first != 'n' || text.startsWith("return", from - 5));
    return isFree && (to == text.length() || behind.indexOf(text.charAt(to)) >= 0);
  }

  private boolean isBlank(int at) {
    return text.charAt(at) <= ' ' && text.charAt(at) != '\n';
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
    return next < tokens.list().size() && part.isByChance(text, text.substring(tokens.list().get(next).from(), tokens.list().get(next).to()));
  }

  private boolean makesCode(Tokens tokens, Part part) {
    if (tokens.insideOne(part.from(), part.to())) return false;
    boolean isAll = part.isAllOf(text);
    for (int i : tokens.in(part)) if (makesCode(tokens, i, part, isAll)) return true;
    return false;
  }

  /**
   * Whether token number {@code i} makes the text a program and the part wrote it, together with the word it goes with. A
   * browser that calls itself {@code (build 129390)} did not write the call {@code start(build)}.
   *
   * @param isAll whether the part is all of the text
   */
  private boolean makesCode(Tokens tokens, int i, Part part, boolean isAll) {
    Token token = tokens.list().get(i);
    Token before = i == 0 ? token : tokens.list().get(i - 1);
    Token after = i + 1 == tokens.list().size() ? token : tokens.list().get(i + 1);
    boolean isCall = token.kind() == Kind.SYMBOL && text.charAt(token.from()) == '(' && before.kind() == Kind.WORD && part.covers(before.from(), token.to());
    // A path compares with one equals sign, and an at sign stands before an attribute. Parentheses may also only hold a condition together.
    if (language == Language.XPATH) return isCall && !(tokens.isOneOf(i - 1, FUNCTIONS) && isPlain(tokens, i - 1)) && !tokens.isOneOf(i - 1, OPERATORS);
    if (token.kind() == Kind.WORD) return tokens.is(token, "new") && after.kind() == Kind.WORD && part.covers(token.from(), after.to());
    // In Perl, Ruby and gnuplot such quotes stand around a command.
    if (language == Language.SCRIPT_HASH && token.kind() == Kind.LITERAL && text.charAt(token.from()) == '`') return part.covers(token.from(), token.from() + 1);
    if (token.kind() == Kind.LITERAL) return language.isScript() && isCalledWith(tokens, i) && part.covers(before.kind() == Kind.WORD ? before.from() : before.to() - 1, token.from() + 1);
    if (token.kind() != Kind.SYMBOL) return false;
    return switch (text.charAt(token.from())) {
      case '(' -> isCall;
      // Between two braces these begin the number of a row, and a part that is there only sometimes.
      case '@', '#' -> language != Language.TEMPLATE_BRACES && part.covers(token.from(), after.to());
      // Many programs begin with the same imports, and these run nothing.
      case ';' -> part.covers(token.from(), after.to()) && !tokens.is(after, "import");
      // A page that is asked for with size=20 did not write the size=20 of a script.
      case '=' -> !tokens.isComparison(token.from()) && part.covers(before.from(), token.to()) && (isAll || !isPlain(tokens, i - 1));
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
}
