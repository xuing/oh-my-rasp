package io.ohmyrasp.agent.sql;

import java.util.BitSet;
import java.util.HashMap;
import java.util.Map;
import java.util.function.BiPredicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Lexical context for signatures applied to a complete JDBC statement. */
public final class SqlStatement {
  private static final String BOOLEAN_OPERANDS = "(?:\\d+\\s*=\\s*\\d+|'[^']{0,32}'\\s*=\\s*'[^']{0,32}')";
  private static final Pattern REQUEST_STRUCTURE = Pattern.compile(
      "(?i)\\b(?:union\\s+(?:all\\s+)?select\\b|information_schema\\s*\\.|(and|or)\\s+" + BOOLEAN_OPERANDS + ")|;\\s*(?:select|insert|update|delete|drop|alter)\\b");
  private static final Pattern STRUCTURE_KEYWORD =
      Pattern.compile("(?i)\\b(?:union|information_schema)\\b|\\b(?:and|or)\\s+(?:\\d+\\s*=|')");
  // A fixed AND predicate cannot widen the result set. For an untainted OR,
  // check true constant comparisons (including parenthesized inequalities such as
  // OR (2 > 1) and single-quoted literal equalities) without matching double-quoted
  // SQL column identifiers ("label" = "label") or arithmetic prefixes.
  private static final Pattern OR_KEYWORD = Pattern.compile("(?i)\\bor\\b");
  private static final Pattern DISJUNCTION_BOUNDARY = Pattern.compile(
      "(?i)(?:and|or|order|group|limit|offset|fetch|having|union)\\b");
  private static final Pattern QUERY_START = Pattern.compile("(?i)^\\s*(select|with)\\b");
  private static final Pattern SELECT_TOKEN = Pattern.compile("(?i)\\bselect\\b");
  private static final Pattern MUTATION_TOKEN = Pattern.compile("(?i)\\b(?:insert|delete|update|merge|call)\\b");
  private static final Pattern SINK_POLICY = Pattern.compile(
      "(?i)(?:\\binto\\s+(?:out|dump)file\\b|/\\*!|\\b(?:load_file|sleep)\\s*\\(|(\\bbenchmark\\s*\\())");

  private enum Dialect { UNSPECIFIED, WRAPPER, H2_1, H2_CURRENT, POSTGRESQL, DERBY, MYSQL, SQLITE, SQL_SERVER, OTHER }

  private static final Pattern SOURCE_CLAUSE = Pattern.compile("(?i)\\b(?:as|for|call)\\b");
  private final String original;
  private final Dialect dialect;
  private final CharSequence text;
  private final BitSet comments = new BitSet();
  private final SqlStatement mysqlView;
  private boolean truncatedLiteral;
  private boolean incompleteBracket;
  private final boolean bracketIdentifiers;
  private final BitSet quoted = new BitSet();
  private BitSet sqliteNameRanges;

  public SqlStatement(String sql) {
    this(sql, null);
  }

  public SqlStatement(String sql, String jdbcClass) {
    this(sql, false, dialectOf(sql, jdbcClass, null));
  }

  public static SqlStatement fromJdbc(String sql, Object receiver) {
    if (receiver == null) return new SqlStatement(sql);
    Class<?> type = receiver.getClass();
    String name = type.getName();
    String version = null;
    if (name.startsWith("org.h2.jdbc.") && sql.contains("/*") && type.getPackage() != null) {
      version = type.getPackage().getImplementationVersion();
    }
    return new SqlStatement(sql, false, dialectOf(sql, name, version));
  }

  public String source() { return original; }

  private SqlStatement(String sql, boolean mysql, Dialect dialect) {
    original = sql;
    this.dialect = dialect;
    bracketIdentifiers = dialect == Dialect.SQLITE || dialect == Dialect.SQL_SERVER;
    boolean ambiguous = false;
    boolean uncertainDialect = dialect == Dialect.WRAPPER || dialect == Dialect.UNSPECIFIED;
    boolean mysqlLineRules = dialect == Dialect.MYSQL || mysql;
    boolean ambiguousLineComment = false;
    boolean possibleSqliteName = false;
    boolean namedDollarQuotes = dialect == Dialect.POSTGRESQL || dialect == Dialect.WRAPPER;
    StringBuilder commentsRemoved = null;
    int i = 0;
    while (i < sql.length()) {
      char ch = sql.charAt(i);
      boolean parameterPrefix = ch == '$' || ch == '@' || ch == ':' || ch == '#';
      if (dialect == Dialect.SQLITE) {
        if (parameterPrefix) {
          i = scanSqliteParameter(sql, i);
          continue;
        }
        if (ch != '\uFEFF' && sqliteNameChar(ch) && !(ch >= '0' && ch <= '9')) {
          int start = i++;
          boolean extended = ch >= 128;
          while (i < sql.length() && sqliteNameChar(sql.charAt(i))) {
            char next = sql.charAt(i++);
            extended |= next == '$' || next >= 128;
          }
          if (extended) markSqliteName(start, i);
          continue;
        }
      } else if (uncertainDialect && (parameterPrefix || ch >= 128)) {
        possibleSqliteName = true;
      }
      if (ch == '[' && bracketIdentifiers) {
        int start = i;
        int end = bracketEnd(sql, i + 1, dialect == Dialect.SQL_SERVER);
        incompleteBracket = end < 0;
        i = incompleteBracket ? sql.length() : end;
        quoted.set(start, i);
      } else if (ch == '\'' || ch == '"' || ch == '`') {
        boolean escapeString = ch == '\'' && (dialect == Dialect.POSTGRESQL || dialect == Dialect.WRAPPER) && i >= 1
            && (sql.charAt(i - 1) == 'E' || sql.charAt(i - 1) == 'e')
            && (i == 1 || !Character.isJavaIdentifierPart(sql.charAt(i - 2)));
        int start = i++;
        // Leave the closing delimiter visible to signatures anchored at the end of a literal.
        int end = sql.length();
        while (i < sql.length()) {
          char current = sql.charAt(i++);
          if (current == '\\' && i < sql.length()) {
            ambiguous = true;
            if (mysql || escapeString) {
              i++;
              continue;
            }
          }
          if (current == ch) {
            if (i == sql.length() || sql.charAt(i) != ch) {
              end = i - 1;
              break;
            }
            i++;
          }
        }
        quoted.set(start, end);
      } else if (ch == '$' && (dialect == Dialect.H2_1 || dialect == Dialect.H2_CURRENT
          || dialect == Dialect.POSTGRESQL || dialect == Dialect.WRAPPER)
          && (i == 0 || !Character.isJavaIdentifierPart(sql.charAt(i - 1)))) {
        int delimiterEnd = dollarDelimiterEnd(sql, i, namedDollarQuotes);
        if (delimiterEnd < 0) {
          i++;
          continue;
        }
        String delimiter = sql.substring(i, delimiterEnd);
        int end = sql.indexOf(delimiter, delimiterEnd);
        if (end < 0) {
          if (dialect != Dialect.WRAPPER) {
            quoted.set(i, sql.length());
            break;
          }
          // This cannot be a valid PostgreSQL statement under the tagged interpretation.
          // Fall back once instead of searching the entire tail for each unmatched tag.
          namedDollarQuotes = false;
          i = delimiterEnd;
        } else {
          quoted.set(i, end + delimiter.length());
          i = end + delimiter.length();
        }
      } else if ((ch == '#' && mysqlLineRules) || sql.startsWith("--", i) || sql.startsWith("/*", i)
          || ((dialect == Dialect.H2_1 || dialect == Dialect.H2_CURRENT || dialect == Dialect.WRAPPER)
              && sql.startsWith("//", i))) {
        boolean line = !sql.startsWith("/*", i);
        if (ch == '-' && i + 2 < sql.length() && sql.charAt(i + 2) > ' ' && sql.charAt(i + 2) != 0x7f) {
          if (mysqlLineRules) {
            i++; // Subtraction; the next dash can still begin a comment.
            continue;
          }
          // Keep the original two interpretations when the source-only caller has no driver.
          ambiguous = true;
        }
        comments.set(i);
        boolean executableComments = dialect == Dialect.UNSPECIFIED || dialect == Dialect.MYSQL;
        if (!line && executableComments && (sql.startsWith("/*!", i) || sql.startsWith("/*M!", i))) {
          // Versioned MySQL/MariaDB comments can execute SQL.
          i += 2;
          continue;
        }
        int start = i;
        int width = ch == '#' ? 1 : 2;
        i += width;
        if (line) {
          boolean lfOnly = dialect == Dialect.SQLITE || (mysqlLineRules && ch != '/');
          while (i < sql.length() && sql.charAt(i) != '\n' && (lfOnly || sql.charAt(i) != '\r')) i++;
          if (uncertainDialect && ch == '-' && i < sql.length() && sql.charAt(i) == '\r')
            ambiguousLineComment = true;
        } else {
          i = blockCommentEnd(sql, i, dialect == Dialect.POSTGRESQL
              || dialect == Dialect.H2_CURRENT || dialect == Dialect.DERBY || dialect == Dialect.SQL_SERVER || dialect == Dialect.WRAPPER);
        }
        if (commentsRemoved == null) {
          commentsRemoved = new StringBuilder(sql);
        }
        if (line && ch != '#' && !truncatedLiteral) {
          int before = start - 1;
          while (before >= 0 && Character.isWhitespace(sql.charAt(before))) {
            before--;
          }
          int after = start + width;
          while (after < i && Character.isWhitespace(sql.charAt(after))) {
            after++;
          }
          truncatedLiteral = before >= 0 && after < i && sql.charAt(before) == sql.charAt(after)
              && (sql.charAt(before) == '\'' || sql.charAt(before) == '"');
        }
        for (int k = start; k < i; k++) {
          commentsRemoved.setCharAt(k, ' ');
        }
      } else {
        if (ch == '#' && uncertainDialect) ambiguousLineComment = true;
        i++;
      }
    }
    boolean tryMysql = uncertainDialect || dialect == Dialect.MYSQL;
    SqlStatement alternate = (ambiguous || ambiguousLineComment) && !mysql && tryMysql ? new SqlStatement(sql, true, dialect) : null;
    if ((dialect == Dialect.WRAPPER || (ambiguousLineComment && !ambiguous)) && alternate != null) {
      // Pools defer dialect-dependent evidence. For a source-only call, a hash or CR alone
      // also warrants deferral, while existing escape or arithmetic ambiguities retain both views.
      commentsRemoved = commonCode(commentsRemoved, alternate);
      alternate = null;
    }
    if (uncertainDialect) {
      boolean brackets = sql.indexOf('[') >= 0 && sql.indexOf(']') >= 0;
      // SQLite keeps CR inside a line comment, including when no space follows the dashes.
      boolean sqliteComment = sql.indexOf('\r') >= 0 && sql.contains("--");
      if (brackets || sqliteComment || possibleSqliteName) {
        SqlStatement sqlite = new SqlStatement(sql, false, Dialect.SQLITE);
        if (brackets || sqliteComment) {
          commentsRemoved = commonCode(commentsRemoved, sqlite);
        } else if (sqlite.sqliteNameRanges != null) {
          quoted.or(sqlite.sqliteNameRanges);
          comments.andNot(sqlite.sqliteNameRanges);
        }
      }
      if (brackets && (sql.contains("]]") || sql.contains("/*")))
        commentsRemoved = commonCode(commentsRemoved, new SqlStatement(sql, false, Dialect.SQL_SERVER));
    }
    text = commentsRemoved == null ? sql : commentsRemoved;
    mysqlView = alternate;
  }

  private static boolean sqliteNameChar(char c) {
    return c >= 128 || c == '_' || c == '$' || (c >= 'a' && c <= 'z')
        || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
  }

  private int scanSqliteParameter(String sql, int start) {
    int i = start + 1;
    boolean named = false;
    while (i < sql.length()) {
      char c = sql.charAt(i);
      if (sqliteNameChar(c)) {
        named = true;
        i++;
      } else if (sql.startsWith("::", i)) {
        i += 2;
      } else {
        break;
      }
    }
    if (!named) return i;
    if (i < sql.length() && sql.charAt(i) == '(') {
      for (i++; i < sql.length(); i++) {
        char c = sql.charAt(i);
        if (c == ')') break;
        if (c == 0 || c == ' ' || (c >= '\t' && c <= '\r')) return i;
      }
      if (i == sql.length()) return i;
      i++;
    }
    markSqliteName(start, i);
    return i;
  }

  private void markSqliteName(int start, int end) {
    if (sqliteNameRanges == null) sqliteNameRanges = new BitSet();
    sqliteNameRanges.set(start, end);
    quoted.set(start, end);
  }

  private static int bracketEnd(String sql, int i, boolean doubledClosingBracket) {
    while ((i = sql.indexOf(']', i)) >= 0) {
      i++;
      if (!doubledClosingBracket || i == sql.length() || sql.charAt(i) != ']') return i;
      i++;
    }
    return -1;
  }

  private StringBuilder commonCode(StringBuilder masked, SqlStatement other) {
    // An unclosed delimiter cannot establish this alternative dialect for a valid statement.
    if (other.incompleteBracket) return masked;
    quoted.or(other.quoted);
    comments.and(other.comments);
    truncatedLiteral &= other.truncatedLiteral;
    if (other.text == original) return masked;
    for (int k = 0; k < original.length(); k++) {
      if (other.text.charAt(k) == ' ' && original.charAt(k) != ' ') {
        if (masked == null) masked = new StringBuilder(original);
        masked.setCharAt(k, ' ');
      }
    }
    return masked;
  }

  private static int blockCommentEnd(String sql, int i, boolean nested) {
    if (!nested) {
      int end = sql.indexOf("*/", i);
      return end < 0 ? sql.length() : end + 2;
    }
    int depth = 1;
    while (i < sql.length()) {
      if (sql.startsWith("*/", i)) {
        i += 2;
        if (--depth == 0) break;
      } else if (sql.startsWith("/*", i)) {
        depth++;
        i += 2;
      } else {
        i++;
      }
    }
    return i;
  }

  private static Dialect dialectOf(String sql, String jdbcClass, String version) {
    if (jdbcClass == null) {
      if (sql.indexOf('$') < 0 && sql.indexOf('[') < 0 && sql.indexOf('#') < 0 && !sql.contains("/*") && !sql.contains("//")
          && !sql.contains("--") && sql.indexOf('\\') < 0) return Dialect.UNSPECIFIED;
      jdbcClass = driverAtJdbcEntry();
    }
    if (jdbcClass.startsWith("org.sqlite.")) return Dialect.SQLITE;
    if (jdbcClass.startsWith("com.microsoft.sqlserver.jdbc.")) return Dialect.SQL_SERVER;
    if (jdbcClass.startsWith("org.postgresql.jdbc.")) return Dialect.POSTGRESQL;
    if (jdbcClass.startsWith("org.h2.jdbc.")) {
      return version != null && version.startsWith("1.") ? Dialect.H2_1 : Dialect.H2_CURRENT;
    }
    if (jdbcClass.startsWith("org.apache.derby.impl.jdbc.")) return Dialect.DERBY;
    if (jdbcClass.startsWith("com.mysql.") || jdbcClass.startsWith("org.mariadb.jdbc.")) return Dialect.MYSQL;
    if (jdbcClass.isEmpty()) return Dialect.UNSPECIFIED;
    // A wrapper has no SQL grammar of its own. Defer ambiguous text inside
    // matched dollar quotes or nested comments to the concrete driver.
    return JdbcSqlMethod.driverPackage(jdbcClass.replace('.', '/')) ? Dialect.OTHER : Dialect.WRAPPER;
  }

  private static int dollarDelimiterEnd(String sql, int start, boolean namedDollarQuotes) {
    int i = start + 1;
    if (i < sql.length() && sql.charAt(i) == '$') return i + 1;
    if (!namedDollarQuotes || i == sql.length()) return -1;
    int cp = sql.codePointAt(i);
    if (cp != '_' && !Character.isLetter(cp)) return -1;
    do {
      i += Character.charCount(cp);
      if (i == sql.length()) return -1;
      cp = sql.codePointAt(i);
    } while (cp == '_' || Character.isLetterOrDigit(cp));
    return cp == '$' ? i + 1 : -1;
  }

  private static String driverAtJdbcEntry() {
    StackTraceElement[] stack = Thread.currentThread().getStackTrace();
    for (int i = 0; i + 1 < stack.length; i++) {
      if (isSqlHook(stack[i])) {
        String caller = stack[i + 1].getClassName();
        if (JdbcSqlMethod.driverPackage(caller.replace('.', '/'))) return caller;
      }
    }
    return "";
  }

  public boolean hasConstantDisjunction() {
    Matcher matcher = OR_KEYWORD.matcher(text);
    while (matcher.find()) {
      if (!quoted.get(matcher.start()) && isConstantDisjunctionAt(matcher.end())) {
        return true;
      }
    }
    return mysqlView != null && mysqlView.hasConstantDisjunction();
  }

  private boolean isConstantDisjunctionAt(int pos) {
    int len = text.length();
    int i = skipWs(pos, len);
    int openParens = 0;
    while (i < len && text.charAt(i) == '(' && openParens < 8) {
      openParens++;
      i = skipWs(i + 1, len);
    }
    if (i >= len) {
      return false;
    }
    char first = text.charAt(i);
    if (first == '\'') {
      int close1 = i + 1;
      while (close1 < len && text.charAt(close1) != '\'' && close1 - (i + 1) <= 32) {
        close1++;
      }
      int leftLen = close1 - (i + 1);
      if (close1 >= len || text.charAt(close1) != '\'' || leftLen == 0 || leftLen > 32) {
        return false;
      }
      int leftStart = i + 1;
      i = skipWs(close1 + 1, len);
      if (i >= len || text.charAt(i) != '=') {
        return false;
      }
      if (i + 1 < len && (text.charAt(i + 1) == '=' || text.charAt(i + 1) == '>')) {
        return false;
      }
      i = skipWs(i + 1, len);
      if (i >= len || text.charAt(i) != '\'') {
        return false;
      }
      int close2 = i + 1;
      while (close2 < len && text.charAt(close2) != '\'' && close2 - (i + 1) <= 32) {
        close2++;
      }
      if (close2 >= len || text.charAt(close2) != '\'' || close2 - (i + 1) != leftLen) {
        return false;
      }
      for (int k = 0; k < leftLen; k++) {
        if (text.charAt(leftStart + k) != text.charAt(i + 1 + k)) {
          return false;
        }
      }
      i = close2 + 1;
    } else if (isAsciiDigit(first)) {
      int n1Start = i;
      while (i < len && isAsciiDigit(text.charAt(i))) {
        i++;
      }
      int n1Len = i - n1Start;
      if (n1Len == 0 || n1Len > 18) {
        return false;
      }
      if (i < len && (text.charAt(i) == '.' || isWordChar(text.charAt(i)))) {
        return false;
      }
      long lhs = parseUnsignedLong(text, n1Start, i);
      i = skipWs(i, len);
      if (i >= len) {
        return false;
      }
      int op;
      char c = text.charAt(i);
      if (c == '=') {
        if (i + 1 < len && (text.charAt(i + 1) == '=' || text.charAt(i + 1) == '>')) {
          return false;
        }
        op = 1;
        i++;
      } else if (c == '>') {
        if (i + 1 < len && text.charAt(i + 1) == '=') {
          op = 4;
          i += 2;
        } else {
          op = 2;
          i++;
        }
      } else if (c == '<') {
        if (i + 1 < len && text.charAt(i + 1) == '=') {
          op = 5;
          i += 2;
        } else if (i + 1 < len && text.charAt(i + 1) == '>') {
          op = 6;
          i += 2;
        } else {
          op = 3;
          i++;
        }
      } else if (c == '!' && i + 1 < len && text.charAt(i + 1) == '=') {
        op = 6;
        i += 2;
      } else {
        return false;
      }
      i = skipWs(i, len);
      int n2Start = i;
      while (i < len && isAsciiDigit(text.charAt(i))) {
        i++;
      }
      int n2Len = i - n2Start;
      if (n2Len == 0 || n2Len > 18) {
        return false;
      }
      if (i < len && (text.charAt(i) == '.' || isWordChar(text.charAt(i)))) {
        return false;
      }
      long rhs = parseUnsignedLong(text, n2Start, i);
      boolean tautology;
      if (op == 1) tautology = lhs == rhs;
      else if (op == 2) tautology = lhs > rhs;
      else if (op == 3) tautology = lhs < rhs;
      else if (op == 4) tautology = lhs >= rhs;
      else if (op == 5) tautology = lhs <= rhs;
      else tautology = lhs != rhs;
      if (!tautology) {
        return false;
      }
    } else {
      return false;
    }
    for (int p = 0; p < openParens; p++) {
      i = skipWs(i, len);
      if (i >= len || text.charAt(i) != ')') {
        return false;
      }
      i++;
    }
    i = skipWs(i, len);
    if (i >= len) {
      return true;
    }
    char next = text.charAt(i);
    if (next == ')' || next == ';' || next == '\'' || next == '"') {
      return true;
    }
    return DISJUNCTION_BOUNDARY.matcher(text).region(i, len).lookingAt();
  }

  private int skipWs(int i, int len) {
    while (i < len && Character.isWhitespace(text.charAt(i))) {
      i++;
    }
    return i;
  }

  private static boolean isAsciiDigit(char ch) {
    return ch >= '0' && ch <= '9';
  }

  private static boolean isWordChar(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_';
  }

  private static long parseUnsignedLong(CharSequence seq, int start, int end) {
    long value = 0L;
    for (int i = start; i < end; i++) {
      value = value * 10L + (seq.charAt(i) - '0');
    }
    return value;
  }

  public static boolean mayControlStructure(String input) {
    return input != null && (input.indexOf(';') >= 0 || STRUCTURE_KEYWORD.matcher(input).find());
  }

  public boolean matchesSinkPolicy() {
    Matcher matcher = SINK_POLICY.matcher(text);
    while (matcher.find()) {
      int start = matcher.start();
      if (quoted.get(start)) {
        continue;
      }
      if (matcher.group(1) != null && isBenignBenchmarkCall(start)) {
        continue;
      }
      return true;
    }
    return mysqlView != null && mysqlView.matchesSinkPolicy();
  }

  private boolean isBenignBenchmarkCall(int start) {
    if (dialect == Dialect.POSTGRESQL || dialect == Dialect.WRAPPER) {
      return true;
    }
    int i = start - 1;
    while (i >= 0 && Character.isWhitespace(text.charAt(i))) {
      i--;
    }
    return i >= 0 && text.charAt(i) == '.';
  }

  public boolean matchesStructureFrom(String input) {
    if (!mayControlStructure(input)) {
      return false;
    }
    input = input.trim();
    int offset = original.indexOf(input);
    while (offset >= 0) {
      int end = offset + input.length();
      // The query builder may supply the closing quote of the right operand.
      int limit = end < original.length() && original.charAt(end) == '\'' ? end + 1 : end;
      Matcher match = REQUEST_STRUCTURE.matcher(text).region(offset, limit)
          .useTransparentBounds(true);
      while (match.find()) {
        // A bare SQL keyword phrase can coincide with a search term. Require the
        // copied fragment to supply more of the clause than its operator alone.
        boolean bareOperator = match.group(1) == null && match.start() == offset && match.end() == end;
        boolean supportedContext = match.group(1) == null || followsClosingQuote(match.start());
        if (supportedContext && !bareOperator && !quoted.get(match.start())) {
          return !isSubmittedConsoleSelect(input);
        }
      }
      offset = original.indexOf(input, offset + 1);
    }
    return mysqlView != null && mysqlView.matchesStructureFrom(input);
  }

  private boolean followsClosingQuote(int offset) {
    int i = offset - 1;
    while (i >= 0 && Character.isWhitespace(text.charAt(i))) {
      i--;
    }
    return i >= 0 && (text.charAt(i) == '\'' || text.charAt(i) == '"') && !quoted.get(i);
  }

  // H2 Console is a SQL editor. Copying the entire submitted SELECT into Statement.execute
  // is expected there. Only discount this one source signal; sink signatures still run.
  public boolean isSubmittedConsoleSelect(String input) {
    if (input == null) {
      return false;
    }
    String sql = original.trim();
    Matcher start = QUERY_START.matcher(text);
    if (!start.find() || ("with".equalsIgnoreCase(start.group(1))
        && (!matches(SELECT_TOKEN) || matches(MUTATION_TOKEN)))) {
      return false;
    }
    String submitted = input.trim();
    if (!sql.equals(submitted)
        && !(submitted.endsWith(";") && sql.equals(submitted.substring(0, submitted.length() - 1).trim()))) {
      return false;
    }
    return directH2ConsoleCaller(Thread.currentThread().getStackTrace());
  }

  private static boolean isSqlHook(StackTraceElement frame) {
    return frame.getClassName().startsWith("io.ohmyrasp.agent.")
        && frame.getClassName().endsWith("RaspHooks")
        && ("beforeSql".equals(frame.getMethodName()) || "beforeSqlStatement".equals(frame.getMethodName()));
  }

  static boolean directH2ConsoleCaller(StackTraceElement[] stack) {
    for (int i = 0; i + 1 < stack.length; i++) {
      if (!isSqlHook(stack[i])) {
        continue;
      }
      // Inspect the innermost SQL hook only. A routine called by the editor
      // can issue another statement whose real caller is application code.
      int caller = i + 1;
      if (frameAt(stack, caller, "org.h2.jdbc.JdbcConnection", "prepareCommand")) {
        if (!frameAt(stack, caller + 1, "org.h2.jdbc.JdbcStatement", "executeInternal")
            || !frameAt(stack, caller + 2, "org.h2.jdbc.JdbcStatement", "execute")) {
          return false;
        }
        caller += 3;
      } else if (frameAt(stack, caller, "org.h2.jdbc.JdbcStatement", "execute")) {
        caller++;
      }
      return frameAt(stack, caller, "org.h2.server.web.WebApp", "getResult");
    }
    return false;
  }

  private static boolean frameAt(StackTraceElement[] stack, int index, String owner, String method) {
    return index < stack.length && owner.equals(stack[index].getClassName())
        && method.equals(stack[index].getMethodName());
  }

  public boolean hasTruncatedLiteral() {
    return truncatedLiteral || (mysqlView != null && mysqlView.truncatedLiteral);
  }

  public boolean hasCommentFrom(String input) {
    if (input == null || (input.indexOf("--") < 0 && input.indexOf("/*") < 0)) {
      return false;
    }
    if (mysqlView != null && mysqlView.hasCommentFrom(input)) {
      return true;
    }
    int offset = original.indexOf(input);
    while (offset >= 0) {
      int marker = comments.nextSetBit(offset);
      if (marker < 0) {
        return false;
      }
      for (; marker >= 0 && marker + 2 <= offset + input.length(); marker = comments.nextSetBit(marker + 1)) {
        // Hash is also ordinary report/tag text. Require a witnessed mapper slot to use it as source evidence.
        if (original.charAt(marker) != '#') return !isSubmittedConsoleSelect(input);
      }
      offset = original.indexOf(input, offset + 1);
    }
    return false;
  }


  private static final Pattern MAPPER_TOKENS = Pattern.compile(
      "(?i)(\\border\\s+by\\b)|(\\b(?:limit|offset|fetch|for|union|except|intersect)\\b)"
          + "|(;\\s*(?:select|insert|update|delete|alter|drop)\\b)"
          + "|(\\b(?:sleep|benchmark|load_file)\\s*\\()|(\\b(?:select|and|or)\\b)|[();]");

  /** Check syntax contributed by an observed raw substitution, at its actual JDBC offsets. */
  String mapperControl(BitSet supplied) {
    if (mysqlView == null) return scanMapperControl(supplied, null);
    // Anonymous classes, not lambdas: backport hooks run this, and a lambda links at run time.
    final Map<Integer, String> alternate = new HashMap<Integer, String>();
    mysqlView.scanMapperControl(supplied, new BiPredicate<Integer, String>() {
      public boolean test(Integer offset, String reason) {
        alternate.put(offset, reason);
        return false;
      }
    });
    return scanMapperControl(supplied, new BiPredicate<Integer, String>() {
      public boolean test(Integer offset, String reason) {
        return reason.equals(alternate.get(offset));
      }
    });
  }

  private String scanMapperControl(BitSet supplied, BiPredicate<Integer, String> confirmed) {
    for (int marker = comments.nextSetBit(0); marker >= 0; marker = comments.nextSetBit(marker + 1)) {
      if (supplied.get(marker) && (original.charAt(marker) == '#' || supplied.get(marker + 1))
          && escapesMapperQuote(supplied, marker)
          && text.charAt(supplied.nextClearBit(marker)) == ' '
          && confirmedAt(confirmed, marker, "quoted-slot-comment")) {
        return "quoted-slot-comment";
      }
    }
    int fixedPrefix = firstFixedToken(supplied);
    Matcher token = MAPPER_TOKENS.matcher(text);
    BitSet sortLevels = new BitSet();
    int depth = 0;
    while (token.find()) {
      int start = token.start();
      if (quoted.get(start)) continue;
      boolean fromMapperInput = supplied.get(start) && supplied.nextClearBit(start) >= token.end();
      if (token.group(1) != null) {
        int suppliedAt = supplied.nextSetBit(start);
        if (suppliedAt < 0 || suppliedAt >= token.end()) sortLevels.set(depth);
      } else if (token.group(3) != null) {
        if (fromMapperInput && fixedPrefix < start && confirmedAt(confirmed, start, "additional-statement")) {
          return "additional-statement";
        }
        sortLevels.clear();
        depth = 0;
      } else if (token.group(4) != null) {
        if (fromMapperInput && !sortLevels.isEmpty() && confirmedAt(confirmed, start, "sort-policy-operation")) {
          return "sort-policy-operation";
        }
        depth++; // the token includes its opening parenthesis
      } else if (token.group(2) != null || token.group(5) != null) {
        if (fromMapperInput && escapesMapperQuote(supplied, start) && confirmedAt(confirmed, start, "quoted-slot-control")) {
          return "quoted-slot-control";
        }
        if (token.group(2) != null) sortLevels.clear(depth);
      } else if (text.charAt(start) == '(') {
        depth++;
      } else if (text.charAt(start) == ')') {
        sortLevels.clear(depth);
        if (depth > 0) depth--;
      } else {
        sortLevels.clear();
        depth = 0;
      }
    }
    return null;
  }

  private int firstFixedToken(BitSet supplied) {
    for (int i = supplied.nextClearBit(0); i < text.length(); i = supplied.nextClearBit(i + 1)) {
      if (!Character.isWhitespace(text.charAt(i)) && text.charAt(i) != ';') return i;
    }
    return text.length();
  }

  private boolean escapesMapperQuote(BitSet supplied, int token) {
    int opening = supplied.previousClearBit(token);
    int closing = supplied.nextClearBit(token);
    if (opening < 0 || closing >= original.length() || !quoted.get(opening)
        || (opening > 0 && quoted.get(opening - 1))) return false;
    char quote = original.charAt(opening);
    if (quote == '[') return bracketIdentifiers && original.charAt(closing) == ']';
    return (quote == '\'' || quote == '"' || quote == '`') && original.charAt(closing) == quote;
  }

  private static boolean confirmedAt(BiPredicate<Integer, String> confirmed, int offset, String reason) {
    return confirmed == null || confirmed.test(offset, reason);
  }

  /** A definition's source operand, in the same SQL command as its declaration. */
  public boolean definesSourceMatching(Pattern declaration, Pattern primitive) {
    Matcher ddl = declaration.matcher(text);
    while (ddl.find()) {
      if (!atCommandStart(ddl.start())) continue;
      Matcher clause = SOURCE_CLAUSE.matcher(text).region(ddl.end(), commandEnd(ddl.end()));
      while (clause.find()) {
        if (quoted.get(clause.start())) continue;
        int start = clause.end();
        while (start < text.length() && Character.isWhitespace(text.charAt(start))) start++;
        int end = sourceLiteralEnd(start);
        if (end > start && primitive.matcher(original).region(start, end).find()) return true;
      }
    }
    return false;
  }

  private int sourceLiteralEnd(int start) {
    if (original.startsWith("$$", start)) {
      int closing = original.indexOf("$$", start + 2);
      return closing < 0 ? -1 : closing;
    }
    if (start == original.length()) return -1;
    char delimiter = original.charAt(start);
    if ((delimiter != '\'' && delimiter != '"') || !quoted.get(start)) return -1;
    int end = quoted.nextClearBit(start);
    return end < original.length() && original.charAt(end) == delimiter ? end : -1;
  }

  public boolean hasCommand(Pattern operation) {
    Matcher match = operation.matcher(text);
    while (match.find()) {
      if (atCommandStart(match.start())) return true;
    }
    return false;
  }

  public boolean hasClausesInOneCommand(Pattern first, Pattern second) {
    Matcher firstMatch = first.matcher(text);
    while (firstMatch.find()) {
      if (quoted.get(firstMatch.start())) continue;
      int end = commandEnd(firstMatch.end());
      Matcher secondMatch = second.matcher(text).region(firstMatch.end(), end);
      while (secondMatch.find()) {
        if (!quoted.get(secondMatch.start())) return true;
      }
      if (end == text.length()) break;
      firstMatch.region(end + 1, text.length());
    }
    return false;
  }

  private boolean atCommandStart(int start) {
    if (quoted.get(start)) return false;
    int i = start - 1;
    while (i >= 0 && Character.isWhitespace(text.charAt(i))) i--;
    return i < 0 || (text.charAt(i) == ';' && !quoted.get(i));
  }

  private int commandEnd(int start) {
    for (int i = start; i < text.length(); i++) {
      if (text.charAt(i) == ';' && !quoted.get(i)) return i;
    }
    return text.length();
  }

  public boolean matches(Pattern signature) {
    Matcher matcher = signature.matcher(text);
    while (matcher.find()) {
      if (!quoted.get(matcher.start())) {
        return true;
      }
    }
    return mysqlView != null && mysqlView.matches(signature);
  }
}
