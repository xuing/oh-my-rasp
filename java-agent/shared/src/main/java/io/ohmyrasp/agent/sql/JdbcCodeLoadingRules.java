package io.ohmyrasp.agent.sql;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Shared JDBC URL and SQL code-execution / code-loading rules for Derby and H2, used by both the
 * primary and backport Java agents. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class JdbcCodeLoadingRules {
  private static final Pattern H2_CODE_CONTAINER =
      Pattern.compile("(?is)\\bcreate\\s+(?:alias|trigger)\\b");

  private static final Pattern H2_CODE_PRIMITIVE =
      Pattern.compile(
          "(?is)(?:java\\.lang\\.runtime|runtime\\s*\\.\\s*getruntime\\s*\\(|processbuilder|scriptenginemanager|javax\\.naming\\.initialcontext|urlclassloader|//\\s*javascript)");

  private static final Pattern H2_REMOTE_RUNSCRIPT =
      Pattern.compile("(?is)\\brunscript\\s+from\\s+['\"]?\\s*(?:https?|ftp|jar|ldap|rmi)://");

  public static final Pattern H2_INIT_SETTING =
      Pattern.compile("(?is)(?:^|;)\\s*init\\s*=");

  private static final Pattern DERBY_JAR_OPERATION =
      Pattern.compile(
          "(?is)(?:\\bsqlj\\s*\\.\\s*(?:install|replace)_jar\\s*\\(|"
              + "\\bsyscs_util\\s*\\.\\s*syscs_set_database_property\\s*\\(\\s*['\"]derby\\.database\\.classpath['\"])");

  private static final Pattern DERBY_ROUTINE_LANGUAGE =
      Pattern.compile("(?i)\\b(?:language\\s+java|parameter\\s+style\\s+java)\\b");

  private static final Pattern DERBY_EXTERNAL_NAME =
      Pattern.compile("(?i)\\bexternal\\s+name\\b");

  private JdbcCodeLoadingRules() {}

  /** Whether {@code statement} executes H2 remote RUNSCRIPT or an executable Java alias/trigger. */
  public static boolean isDangerousH2Sql(SqlStatement statement) {
    if (statement == null) {
      return false;
    }
    return statement.hasCommand(H2_REMOTE_RUNSCRIPT)
        || statement.definesSourceMatching(H2_CODE_CONTAINER, H2_CODE_PRIMITIVE);
  }

  /** Whether raw SQL / INIT text matches H2 remote RUNSCRIPT or executable Java alias/trigger. */
  public static boolean isDangerousH2SqlText(String value) {
    if (value == null || value.trim().isEmpty()) {
      return false;
    }
    return H2_REMOTE_RUNSCRIPT.matcher(value).find()
        || (H2_CODE_CONTAINER.matcher(value).find() && H2_CODE_PRIMITIVE.matcher(value).find());
  }

  /** Whether {@code statement} calls Derby SQLJ jar installation/replacement or sets derby.database.classpath. */
  public static boolean isDerbyJarSqlOperation(SqlStatement statement) {
    return statement != null && statement.matches(DERBY_JAR_OPERATION);
  }

  /** Whether {@code statement} defines a Derby external Java routine within one command. */
  public static boolean isDerbyJavaRoutineSql(SqlStatement statement) {
    return statement != null
        && statement.hasClausesInOneCommand(DERBY_ROUTINE_LANGUAGE, DERBY_EXTERNAL_NAME);
  }

  /** Whether {@code url} is a Derby JDBC URL enabling Java code loading or classpath mutation. */
  public static boolean isDangerousDerbyJdbcUrl(String url) {
    if (url == null) {
      return false;
    }
    String trimmed = url.trim();
    if (trimmed.isEmpty()) {
      return false;
    }
    String relaxed = relaxJdbcSyntax(trimmed.toLowerCase(Locale.ROOT));
    return relaxed.startsWith("jdbc:derby:") && isDangerousDerbyJdbcUrlRelaxed(relaxed);
  }

  /** Matches relaxed lowercase Derby JDBC options. */
  public static boolean isDangerousDerbyJdbcUrlRelaxed(String lowerRelaxed) {
    if (lowerRelaxed == null) {
      return false;
    }
    return lowerRelaxed.indexOf("sqlj.install_jar") >= 0
        || lowerRelaxed.indexOf("sqlj.replace_jar") >= 0
        || lowerRelaxed.indexOf("derby.database.classpath") >= 0
        || lowerRelaxed.indexOf("external name") >= 0
        || lowerRelaxed.indexOf("parameter style java") >= 0
        || lowerRelaxed.indexOf("language java") >= 0;
  }

  /** Decodes common URL-escaped delimiters inside a JDBC URL for option inspection. */
  public static String relaxJdbcSyntax(String value) {
    return value
        .replace('+', ' ')
        .replace("%20", " ")
        .replace("%09", " ")
        .replace("%0a", " ")
        .replace("%0d", " ")
        .replace("%22", "\"")
        .replace("%27", "'")
        .replace("%26", "&")
        .replace("%28", "(")
        .replace("%29", ")")
        .replace("%2b", "+")
        .replace("%2c", ",")
        .replace("%2f", "/")
        .replace("%3b", ";")
        .replace("%3d", "=");
  }
}
