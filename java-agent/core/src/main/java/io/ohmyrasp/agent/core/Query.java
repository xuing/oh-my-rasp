package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Sends text to something that parses it as a query: a database, a directory, a document. */
public record Query(String text, Language language) implements Operation {
  /**
   * What makes a database run code, load it, or write a file with it. The words stand next to each other. A quote stands for a text that
   * says what: without one, the word in front of it is the name of a table or a column.
   */
  private static final List<List<String>> CODE = List.of(
      List.of("create", "alias"), List.of("create", "aggregate"), List.of("runscript"), List.of("link_schema"), List.of("file_write"), List.of("csvwrite"),
      List.of("install_jar"), List.of("replace_jar"), List.of("lo_export"), List.of("into", "outfile"), List.of("into", "dumpfile"), List.of("soname", "'"),
      List.of("load_extension"), List.of("xp_cmdshell"), List.of("sp_oacreate"), List.of("sp_execute_external_script"), List.of("dbms_scheduler"),
      List.of("dbms_java"));
  /** The same in a statement that begins with the first word. In others a column may be called {@code script}. */
  private static final Map<String, List<List<String>>> CODE_OF = Map.of(
      "copy", List.of(List.of("from", "program", "'"), List.of("to", "program", "'")),
      "script", List.of(List.of("to")),
      "create", List.of(List.of("external", "name"), List.of("language", "java"), List.of("language", "c"), List.of("language", "plpythonu"),
          List.of("language", "plpython3u"), List.of("java", "source")),
      "do", List.of(List.of("language", "plpythonu"), List.of("language", "plpython3u")));

  private static final List<String> STATEMENTS = List.of("select", "with", "insert", "update", "delete", "merge", "replace", "create", "alter", "drop",
      "truncate", "show", "describe", "desc", "values", "call", "use", "set", "explain", "analyze", "vacuum", "optimize", "refresh", "grant", "revoke",
      "exec", "execute", "declare", "begin", "copy", "load", "pragma", "comment", "rename", "lock", "kill");
  /** How a statement begins, in one case. */
  private static final Pattern FIRST_WORD = Pattern.compile("(?>[\\s(]+|--[^\\n]*\\n|/\\*.*?\\*/)*+(\\w+)", Pattern.DOTALL);
  private static final Pattern STATEMENT = Pattern.compile("(?>\\s+|--[^\\n]*\\n|/\\*.*?\\*/)*+(?:" + String.join("|", STATEMENTS) + ")\\b", Pattern.DOTALL);
  /** Nobody fills in places in a longer one. People paste lists of many thousand numbers into theirs. */
  private static final int LONGEST = 1 << 18;
  /** Statements that give an answer, and those that make something of one, which stands behind {@code as} then. */
  private static final List<String> ASKS = List.of("select", "with", "values");
  private static final List<String> MAKES = List.of("create", "alter", "prepare", "cache", "export");
  private static final List<String> EXPLAIN = List.of("explain", "analyze");
  private static final Pattern END = Pattern.compile("\\s*+;\\s*+");
  private static final List<String> BEFORE_A_TABLE = List.of("from", "join", "as");
  private static final String NAME = "[\\p{L}_$][\\w\\p{L}\\p{M}\\p{N}$]*+(?: \\. [\\p{L}_$][\\w\\p{L}\\p{M}\\p{N}$]*+)*+";
  private static final String COUNT = "(?:count|sum|min|max|avg) \\( (?:\\*|\\?|" + NAME + ") \\)";
  /**
   * Words that only say how a statement is built. As long as no name and no value stands beside them, they ask for nothing, and
   * programs put them together themselves, as in {@code for update skip locked}. Words of logic such as {@code or} and
   * {@code true} are not among them, nor are those that stand for a value, such as {@code current_user}.
   */
  private static final List<String> BUILDS = List.of("select", "distinct", "all", "from", "where", "having", "order", "group", "partition", "by",
      "limit", "offset", "fetch", "first", "next", "row", "rows", "only", "top", "for", "update", "share", "of", "nowait", "skip", "locked", "insert",
      "ignore", "into", "value", "values", "duplicate", "conflict", "do", "nothing", "delete", "truncate", "set", "create", "alter", "drop", "add",
      "modify", "rename", "column", "columns", "table", "tables", "view", "index", "unique", "primary", "foreign", "key", "references", "constraint",
      "check", "on", "cascade", "restrict", "no", "action", "if", "exists", "as", "asc", "desc", "nulls", "last", "join", "left", "right", "full",
      "inner", "outer", "cross", "natural", "using", "union", "intersect", "except", "minus", "with", "recursive", "begin", "start", "commit",
      "rollback", "transaction", "isolation", "level", "read", "write", "committed", "uncommitted", "repeatable", "serializable", "temporary", "temp",
      "database", "schema", "sequence", "returning", "window", "over", "case", "when", "then", "else", "end");
  private static final String FRAME = "(?:(?:(?:limit|offset|top|first|next) \\?|not (?:exists|null)|" + COUNT + "|" + String.join("|", BUILDS) + ")(?: |$))++";
  private static final List<String> TYPES = List.of("char", "varchar", "varchar2", "nchar", "nvarchar", "nvarchar2", "character", "character varying",
      "text", "tinytext", "mediumtext", "longtext", "blob", "tinyblob", "mediumblob", "longblob", "int", "integer", "tinyint", "smallint",
      "mediumint", "bigint", "serial", "smallserial", "bigserial", "numeric", "decimal", "number", "float", "real", "double", "double precision",
      "bool", "boolean", "bit", "date", "time", "timetz", "timestamp", "timestamptz", "datetime", "clob", "nclob", "bytea", "binary", "varbinary",
      "json", "jsonb", "uuid");
  private static final String TYPE = "(?:" + String.join("|", TYPES) + ")(?: \\( \\?(?: \\)| ,$))?(?: |$)";
  /** What a statement that makes a table says of a column. */
  private static final String COLUMN = "(?:(?:not null|default (?:null|\\?|now \\( \\)|current_timestamp)|primary key|unique|unsigned|auto_increment|identity)(?: |$))*+";
  private static final String SORT = "(?:" + NAME + "|\\?)(?: (?:asc|desc))?(?: nulls (?:first|last))?";
  /**
   * These ask for nothing wherever they stand: the database only has to repeat a value, to count, to sort or to say the time. That
   * is how programs find out whether it is still there and how long a list is, and people who write about databases use them too. A
   * page for searching lets them choose how to compare.
   */
  private static final Pattern HARMLESS = Pattern.compile("(?i)(?:" + FRAME + "|(?:order|group) by " + SORT + "(?: , " + SORT + ")*+(?: " + FRAME + ")?|(?:(?:" + NAME + " )?" + TYPE + ")?" + COLUMN
      + "|(?:primary|foreign|unique) key \\( " + NAME + "(?: , " + NAME + ")*+ \\)|as " + NAME + "|where \\? = \\?|(?:/\\*\\*/ )*+(?:select|values) \\?(?: from(?: " + NAME + ")?)?(?: ;)?"
      + "|" + COUNT + "|now \\( \\)|(?:(?:[<>=!~]|not|is|in|between|regexp|[ir]?like)(?: |$))++(?:null)?)");
  private static final String PLACES = "\\?(?: , \\?)*+(?: and \\?)?|\\( \\?(?: , \\?)*+(?: ,)?(?: \\)|$)";
  /**
   * Comparisons with places that the program fills in later. Whoever adds one himself changes how many values the statement needs,
   * and then nobody runs it. So he did not, as long as he takes none away with a comment.
   */
  private static final Pattern PREPARED = Pattern.compile("(?i)(?:(?:(?:where|having|and|on|set|when|,) )?(?:(?:" + NAME + " )?(?:(?:[<>=!]|not|in|between|[ir]?like) )++)?(?:" + PLACES + ")(?: |$))++"
      + "|values (?:\\( \\?(?: , \\?)*+ \\)(?: , |$))++");
  /** Whoever writes no more leaves it to the program to say from where. */
  private static final Pattern FIRST_COLUMN = Pattern.compile("(?i)select " + NAME);
  private static final Pattern END_COLUMN = Pattern.compile("(?i)(?:" + NAME + " )?" + TYPE + "\\)");
  private static final Pattern BOUND_ROW = Pattern.compile("(?i)" + NAME + " \\) values \\( \\?(?: , \\?)*+");
  private static final Pattern REMAINING_BINDS = Pattern.compile("\\s*+(?:,\\s*+\\?\\s*+)*+\\)\\s*+;?\\s*+");
  /** Takes away what stands behind it. */
  private static final Pattern BEGINS_A_COMMENT = Pattern.compile("[^-#/*](?:#|--|/\\*)");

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
    if (tokens.fillsInValues(part) || isEnd(part.from()) || asksNothing(tokens, part) || isFirstColumn(tokens, part)) return null;
    return runsCode(tokens, part) ? Choice.LOAD_CODE : Choice.QUERY_GRAMMAR;
  }

  private static boolean asksNothing(Tokens tokens, Part part) {
    return HARMLESS.matcher(tokens.shape(part)).matches() || PREPARED.matcher(tokens.words(part)).matches();
  }

  private static boolean isFirstColumn(Tokens tokens, Part part) {
    int next = tokens.at(part.to());
    return next < tokens.list().size() && (tokens.is(next, ',') || tokens.isOneOf(next, BEFORE_A_TABLE)) && FIRST_COLUMN.matcher(tokens.shape(part)).matches();
  }

  /** Whether somebody's text asks for anything. When it does not, neither does what is left of it, as {@code where id} of {@code where id = ?}. */
  boolean asks(String sent) {
    Tokens tokens = Tokens.of(sent, language);
    return !asksNothing(tokens, tokens.all());
  }

  /** Whether the part only ends the text, where nothing stands behind it that it could cut off. People type that sign, and a tool may write the rest anew. */
  private boolean isEnd(int from) {
    return END.matcher(text).region(from, text.length()).matches();
  }

  /** Whatever reads the filters of a directory has a star in its own code. Only a text with a word in it says that the program asks for everybody. */
  @Override
  public boolean mayComeFrom(int index, String literal) {
    return language != Language.LDAP || literal.chars().anyMatch(Character::isLetterOrDigit);
  }

  @Override
  public boolean mayBePicked(int index, String text, Part part) {
    if (sharesListEnd(text, part)) return false;
    return Operation.super.mayBePicked(index, text, part) || BEGINS_A_COMMENT.matcher(text).region(part.from(), part.to()).find();
  }

  /**
   * Splitting a pasted statement at commas leaves a column type with the outer closing bracket, or the
   * last column and the start of the bind list. The same punctuation belongs to unrelated statements.
   * Check the entire remaining clause. Whole fields and the statement itself still have their own say.
   */
  private boolean sharesListEnd(String sql, Part part) {
    if (!language.isSql() || part.known() == null || part.size() == 0) return false;
    boolean schema = part.known().startsWith("create table ") && sql.charAt(part.to() - 1) == ')';
    if (!schema && !(part.known().startsWith("insert into ") && sql.charAt(part.to() - 1) == '?')) return false;
    Tokens tokens = Tokens.of(text, language);
    int first = tokens.at(part.from());
    while (first > 0 && !tokens.is(first - 1, ';')) first--;
    if (!tokens.has(schema ? List.of("create", "table") : List.of("insert", "into"), first)) return false;
    return schema ? END_COLUMN.matcher(tokens.shape(part)).matches() && (part.to() == sql.length() || isEnd(part.to()))
        : BOUND_ROW.matcher(tokens.words(part)).matches() && REMAINING_BINDS.matcher(sql).region(part.to(), sql.length()).matches();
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
    if (part.isAllOf(text)) return true;
    Tokens tokens = Tokens.of(text, language);
    if (!tokens.areClosed(part)) return false;
    // Whoever may write a filter between parentheses of the program leaves out his own.
    if (language == Language.LDAP && text.startsWith("(", part.from() - 1) && text.startsWith(")", part.to())) return true;
    Tokens words = tokens.withoutComments();
    int first = words.at(part.from());
    return first < words.list().size() && mayBegin(words, first);
  }

  /** The words that a text about databases shares with a statement do not make it another one. A star asks a directory for everybody. */
  @Override
  public boolean isAsked(Part part) {
    return language == Language.LDAP || isAll(text, part);
  }

  /** Whether the part only leaves open how a name in a directory goes on, as {@code jo*} does. That is how people look for each other. */
  boolean isPattern(Part part) {
    Tokens tokens = Tokens.of(text, language);
    for (int i : tokens.in(part)) {
      if (language != Language.LDAP || tokens.list().get(i).kind() == Kind.SYMBOL && !tokens.is(i, '*')) return false;
    }
    return true;
  }

  /** Whether somebody who sent this may have meant it as a statement of his own. */
  static boolean isStatement(String text, int from, int to) {
    return to - from <= LONGEST && STATEMENT.matcher(text).region(from, to).lookingAt();
  }

  /** What stands in the text and is a whole statement of somebody, with the places filled in that he left open. */
  List<Part> statements(List<Draft> sent) {
    var found = new ArrayList<Part>();
    if (sent.isEmpty()) return found;
    Tokens tokens = Tokens.of(text, language).withoutComments();
    var query = new Draft.Comparison(tokens);
    for (int first = 0; first < tokens.list().size(); first++) {
      if (mayBegin(tokens, first)) for (Draft draft : sent) if (query.statement(draft, first) instanceof Part statement) found.add(statement);
    }
    return found;
  }

  /** Whether token number {@code first} is the beginning of a whole query, or of one in another, and can be nothing else. */
  static boolean mayBegin(Tokens tokens, int first) {
    // In a value of a filter nobody may write one.
    if (tokens.language() == Language.LDAP) return tokens.is(first, '(');
    if (!tokens.isOneOf(first, STATEMENTS)) return false;
    int before = first - 1;
    boolean isInside = before >= 0 && tokens.is(before, '(');
    if (isInside) before--;
    return before < 0 || tokens.is(before, ';') || (isInside ? tokens.isOneOf(before, BEFORE_A_TABLE) : isMade(tokens, first) || isExplained(tokens, before));
  }

  /** Whether something is made of the answer to what begins there, as in {@code create view v as select}. Elsewhere a name stands behind {@code as}, and any word can be one. */
  private static boolean isMade(Tokens tokens, int first) {
    if (!tokens.isOneOf(first, ASKS) || !tokens.is(tokens.list().get(first - 1), "as")) return false;
    int begin = first - 1;
    while (begin > 0 && !tokens.is(begin - 1, ';') && !tokens.isOneOf(begin, ASKS)) begin--;
    return tokens.isOneOf(begin, MAKES);
  }

  /** Whether the database shall say how it does what follows. Each has options of its own for that, as in {@code explain (analyze, format json) select}. */
  private static boolean isExplained(Tokens tokens, int at) {
    while (at != -1 && !tokens.isOneOf(at, STATEMENTS) && !tokens.is(at, ';')) at--;
    return at != -1 && tokens.isOneOf(at, EXPLAIN);
  }

  /** Whether {@code part} contains an instruction to the database to run code. */
  private static boolean runsCode(Tokens read, Part part) {
    // A comment may stand between two words.
    Tokens tokens = read.withoutComments();
    int first = 0;
    for (int i = 0; i < tokens.list().size(); i++) {
      if (i > 0 && tokens.is(i - 1, ';')) first = i;
      Token token = tokens.list().get(i);
      if (!part.covers(token.from(), token.to())) continue;
      if (token.kind() == Kind.LITERAL && tokens.text(token).startsWith("derby.database.classpath", 1)) return true;
      for (List<String> words : CODE) if (tokens.has(words, i)) return true;
      for (List<String> words : CODE_OF.getOrDefault(Index.fold(tokens.text(tokens.list().get(first))), List.of())) if (tokens.has(words, i)) return true;
    }
    return false;
  }

  /** Whoever sends a whole statement sends its first word. */
  @Override
  public boolean mayBeRepeatedBy(Request request) {
    Matcher first = FIRST_WORD.matcher(text);
    return !first.lookingAt() || request.glance(Glance.For.WORDS).mayName(first.group(1));
  }

  /** Whether the database runs code for it, or writes a file. Then the values in it matter as well. */
  public boolean runsCode() {
    Tokens tokens = Tokens.of(text, language);
    return runsCode(tokens, tokens.all());
  }

  /** A program asks the same questions about other values all day. */
  @Override
  public Object shape() {
    Tokens tokens = Tokens.of(text, language);
    return tokens.shape(tokens.all());
  }

  /** The database is told to run code from another machine, or code that starts a program. */
  @Override
  public boolean isKnownAttack() {
    if (!text.contains("://") && !text.contains(".exec")) return false;
    Tokens tokens = Tokens.of(text, language);
    if (!runsCode(tokens, tokens.all())) return false;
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
