package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;

/** Sends text to something that parses it as a query: a database, a directory, a document. */
public record Query(String text, Language language) implements Operation {
  /** What makes a database run code, load it, or write a file with it. The words stand next to each other. */
  private static final List<List<String>> CODE = List.of(
      List.of("create", "alias"), List.of("create", "aggregate"), List.of("runscript"), List.of("script", "to"), List.of("link_schema"),
      List.of("file_write"), List.of("csvwrite"), List.of("external", "name"), List.of("language", "java"), List.of("install_jar"),
      List.of("replace_jar"), List.of("from", "program"), List.of("to", "program"), List.of("language", "c"), List.of("language", "plpythonu"),
      List.of("language", "plpython3u"), List.of("lo_export"), List.of("into", "outfile"), List.of("into", "dumpfile"), List.of("soname"),
      List.of("load_extension"), List.of("xp_cmdshell"), List.of("sp_oacreate"), List.of("sp_execute_external_script"),
      List.of("java", "source"), List.of("dbms_scheduler"), List.of("dbms_java"));

  private static final List<String> STATEMENTS = List.of("select", "with", "insert", "update", "delete", "merge", "replace", "create", "alter", "drop",
      "truncate", "show", "describe", "desc", "values", "call", "use", "set");
  private static final List<String> BEFORE_A_STATEMENT = List.of("explain", "analyze", "plan", "for", "as");
  private static final List<String> BEFORE_A_TABLE = List.of("from", "join", "as");

  @Override
  public List<String> texts() {
    return List.of(text);
  }

  @Override
  public Choice whole() {
    return Choice.QUERY_GRAMMAR;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    Tokens tokens = Tokens.of(text, language);
    if (tokens.fillsInValues(part)) return null;
    return runsCode(tokens, part) ? Choice.LOAD_CODE : Choice.QUERY_GRAMMAR;
  }

  @Override
  public boolean isCode(int index) {
    return true;
  }

  /**
   * Whether the part is a statement and stands where nothing else can. A console adds a limit to what somebody typed, asks
   * for the plan of it, or selects from it.
   */
  @Override
  public boolean isAll(String text, Part part) {
    if (part.covers(0, text.length())) return true;
    Tokens tokens = Tokens.of(text, language);
    int first = tokens.at(part.from());
    if (first == tokens.list().size() || !tokens.isOneOf(first, STATEMENTS)) return false;
    boolean isInside = first > 0 && tokens.is(first - 1, '(');
    int before = first - (isInside ? 2 : 1);
    return (before < 0 || tokens.is(before, ';') || tokens.isOneOf(before, isInside ? BEFORE_A_TABLE : BEFORE_A_STATEMENT)) && tokens.areClosed(part);
  }

  /** Whether {@code part} contains an instruction to the database to run code. */
  private static boolean runsCode(Tokens tokens, Part part) {
    List<Token> list = tokens.list();
    for (int i = tokens.at(part.from()); i < list.size() && list.get(i).from() < part.to(); i++) {
      if (!part.covers(list.get(i).from(), list.get(i).to())) continue;
      if (list.get(i).kind() == Kind.LITERAL && tokens.text(list.get(i)).regionMatches(true, 1, "derby.database.classpath", 0, 24)) return true;
      for (List<String> words : CODE) if (tokens.has(words, i)) return true;
    }
    return false;
  }

  /** A program asks the same questions about other values all day. */
  @Override
  public Object shape() {
    return Tokens.of(text, language).shape();
  }

  /** The database is told to run code from another machine, or code that starts a program. */
  @Override
  public boolean isKnownAttack() {
    if (text.indexOf("://") < 0 && text.indexOf(".exec") < 0) return false;
    Tokens tokens = Tokens.of(text, language);
    if (!runsCode(tokens, new Part(Author.UNKNOWN, 0, text.length(), null, null))) return false;
    if (text.replace(" ", "").contains("getRuntime().exec(")) return true;
    for (Token token : tokens.list()) {
      if (token.kind() == Kind.LITERAL && Address.isRemote(tokens.text(token).substring(1)) && !tokens.text(token).startsWith("jdbc:", 1)) return true;
    }
    return false;
  }

  @Override
  public Look look(int index) {
    return Look.PIECES;
  }
}
