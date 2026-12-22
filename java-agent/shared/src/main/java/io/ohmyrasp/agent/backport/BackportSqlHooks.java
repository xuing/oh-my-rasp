package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.sql.JdbcCodeLoadingRules;
import io.ohmyrasp.agent.sql.SqlStatement;
import io.ohmyrasp.agent.sql.MyBatisSqlTrace;
import io.ohmyrasp.agent.sql.MysqlDeserializationUrl;
import java.net.URL;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import io.ohmyrasp.agent.backport.BackportHooks.Finding;
import static io.ohmyrasp.agent.backport.BackportHooks.LAST_LOGGED_AT;
import static io.ohmyrasp.agent.backport.BackportHooks.REMOTE_JNDI_LOOKUP;
import static io.ohmyrasp.agent.backport.BackportEventWriter.*;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.*;
import static io.ohmyrasp.agent.backport.BackportRequestClassifier.*;
import static io.ohmyrasp.agent.backport.BackportFileHooks.*;
import static io.ohmyrasp.agent.backport.BackportProcessNetworkHooks.*;
import static io.ohmyrasp.agent.backport.BackportDeserExpressionHooks.*;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestSnapshot;

/** JDBC URL, SQL identifier, MyBatis, and SQL statement hooks and classifiers for the backport lines. */
final class BackportSqlHooks {
  private static final int ORD_SQL_STATEMENT = RuleIds.ordinalOf("sql_statement_injection");
  private static final int ORD_SQL_IDENTIFIER = RuleIds.ordinalOf("sql_identifier_injection");
  private static final int ORD_JDBC_H2_INIT = RuleIds.ordinalOf("jdbc_h2_init");
  private static final int ORD_JDBC_DERBY_CODE_LOADING =
      RuleIds.ordinalOf("jdbc_derby_code_loading");
  private static final int ORD_JDBC_MYSQL_DESERIALIZATION =
      RuleIds.ordinalOf("jdbc_mysql_deserialization");

  private BackportSqlHooks() {}

  static final Pattern SAFE_SQL_IDENTIFIER =
      Pattern.compile("(?i)^[a-z0-9_.$-]{1,256}$");

  static final Pattern SQL_IDENTIFIER_KEYWORD_CONTROL =
      Pattern.compile(
          "(?is)(?:^|\\s)(?:where|join|union|select|insert|update|delete|drop|alter|create|merge|call|case|when|then|else|sleep|benchmark|order|group|having|limit|and|or)\\b");

  static void beforeJdbcConnection(String url) {
    if (inactive()) return;
    inspectJdbcConnection(url, "DriverManager.getConnection");
  }

  static void beforeH2JdbcConnection(String url) {
    if (inactive()) return;
    inspectJdbcConnection(url, "org.h2.jdbc.JdbcConnection.<init>");
  }

  static void beforeSqlIdentifier(String value) {
    if (inactive()) return;
    beforeSqlIdentifier(value, "SkyWalking.H2LogQueryDAO.queryLogs", "metricName");
  }

  static void beforeSqlIdentifier(String value, String source, String parameter) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifySqlIdentifier(value, source, parameter);
    if (finding == null) {
      recordRuleTiming(ORD_SQL_IDENTIFIER, false, started);
      return;
    }
    inspectSqlIdentifierFinding(finding, "SQL.identifier", started);
  }

  /** Binary compatibility with previously transformed BoundSql constructors. */
  static void beforeMyBatisBoundSql(String sql, Object ignored) {
    if (inactive()) return;
    MyBatisSqlTrace.compiled(null, sql);
  }

  static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (inactive()) return;
    if (!RaspRuntime.detectionOff()) MyBatisSqlTrace.substitution(builder, value, handler, expression);
  }

  static void beforeSqlStatement(String sql) {
    if (inactive()) return;
    beforeSqlStatement(null, sql, "Statement.execute");
  }

  static void beforeSqlStatement(Object receiver, String sql, String hook) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifySqlStatement(receiver, sql);
    if (finding == null) {
      recordRuleTiming(ORD_SQL_STATEMENT, false, started);
      BackportSemanticHooks.probeSql(hook, sql);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    if ("mapper_substitution_at_jdbc".equals(finding.decisionBasis)) {
      if (!block && MyBatisSqlTrace.repeatedObservation(sql, finding.algorithm)) return;
    } else if (!block && io.ohmyrasp.agent.sql.JdbcObservation.repeated(receiver, sql)) {
      return;
    }
    appendEvent(finding, hook, action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious SQL statement");
    }
  }

  static Finding classifySqlStatement(Object receiver, String sql) {
    if (sql == null || sql.trim().length() == 0) {
      return null;
    }
    SqlStatement statement = SqlStatement.fromJdbc(sql, receiver);
    String mapperControl = MyBatisSqlTrace.controlAtJdbc(statement);
    if (mapperControl != null) {
      return new Finding(rule("sql_identifier_injection"), 95,
          "A raw mapper substitution introduced SQL control at JDBC",
          "identifier", "source=MyBatis reason=" + mapperControl, "mapper_substitution_at_jdbc");
    }
    RequestSnapshot snapshot = currentRequest();
    if (JdbcCodeLoadingRules.isDangerousH2Sql(statement)) {
      return new Finding(
          rule("sql_h2_code_execution"),
          95,
          "H2 SQL attempts to load script or executable Java code",
          "query",
          abbreviate(EventRedactor.redactSqlCredentials(sql), 1200));
    }
    if (JdbcCodeLoadingRules.isDerbyJarSqlOperation(statement)
        || (snapshot != null && JdbcCodeLoadingRules.isDerbyJavaRoutineSql(statement))) {
      return new Finding(
          rule("sql_derby_code_execution"),
          95,
          "Derby SQL attempts to load Java code or mutate the database classpath",
          "query",
          abbreviate(EventRedactor.redactSqlCredentials(sql), 1200));
    }
    boolean structural = statement.hasTruncatedLiteral()
        || (statement.hasConstantDisjunction()
            // The H2 console's exemption reads the request parameters it submits through, not body fields.
            && (snapshot == null || !anySubmittedConsoleSelect(statement, snapshot.sqlInputs)));
    if (!structural && !statement.matchesSinkPolicy()
        && (snapshot == null || !anyStructureFrom(statement, snapshot.sqlInputs()))) {
      return null;
    }
    return new Finding(
        rule("sql_statement_injection"),
        structural ? 90 : 85,
        "Suspicious SQL injection pattern reached a " + line().displayName + " JDBC Statement sink",
        "query",
        abbreviate(EventRedactor.redactSqlCredentials(sql), 1200));
  }

  // Loops, not streams of method references: a hook must not link an invokedynamic call site.
  static boolean anySubmittedConsoleSelect(SqlStatement statement, List<String> inputs) {
    for (String input : inputs) {
      if (statement.isSubmittedConsoleSelect(input)) {
        return true;
      }
    }
    return false;
  }

  static boolean anyStructureFrom(SqlStatement statement, List<String> inputs) {
    for (String input : inputs) {
      if (statement.matchesStructureFrom(input)) {
        return true;
      }
    }
    return false;
  }

  static void inspectSqlIdentifierFinding(Finding finding, String hook, long started) {
    if (finding == null) {
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_SQL_IDENTIFIER.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_SQL_IDENTIFIER.set(finding.detailValue);
    appendEvent(finding, hook, action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious SQL identifier");
    }
  }

  static void inspectJdbcConnection(String url, String hook) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyJdbcUrl(url);
    if (finding == null) {
      int fallback = jdbcFallbackOrdinal(url);
      if (fallback >= 0) {
        recordRuleTiming(fallback, false, started);
      }
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_JDBC.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_JDBC.set(finding.detailValue);
    appendEvent(finding, hook, action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious JDBC URL");
    }
  }

  private static int jdbcFallbackOrdinal(String url) {
    if (url == null) {
      return -1;
    }
    String lower = RuleIds.asciiLowerTrim(url);
    if (lower.startsWith("jdbc:h2:")) {
      return ORD_JDBC_H2_INIT;
    }
    if (lower.startsWith("jdbc:derby:")) {
      return ORD_JDBC_DERBY_CODE_LOADING;
    }
    if (MysqlDeserializationUrl.driver(url) != null) {
      return ORD_JDBC_MYSQL_DESERIALIZATION;
    }
    return -1;
  }

  static Finding classifyJdbcUrl(String url) {
    if (url == null) {
      return null;
    }
    String normalized = url.trim();
    if (normalized.length() == 0) {
      return null;
    }
    String lower = normalized.toLowerCase(Locale.ROOT);
    String relaxed = relaxJdbcSyntax(lower);
    if (relaxed.startsWith("jdbc:h2:") && isDangerousH2JdbcUrl(relaxed)) {
      return new Finding(
          rule("jdbc_h2_code_execution"),
          h2JdbcConfidence(relaxed),
          "H2 JDBC URL code execution primitive reached a " + line().displayName + " JDBC sink",
          "jdbc_url",
          normalized);
    }
    if (relaxed.startsWith("jdbc:derby:") && isDangerousDerbyJdbcUrl(relaxed)) {
      return new Finding(
          rule("jdbc_derby_code_loading"),
          90,
          "Derby JDBC URL Java code loading primitive reached a " + line().displayName + " JDBC sink",
          "jdbc_url",
          normalized);
    }
    if (io.ohmyrasp.agent.sql.MysqlDeserializationUrl.trigger(normalized) != null) {
      // The primary's rule too; the event names the driver, host and options, never the URL (it can hold a password).
      return new Finding(
          rule("jdbc_mysql_deserialization"),
          92,
          "MySQL JDBC deserialization primitive reached a " + line().displayName + " JDBC sink",
          "jdbc_options",
          io.ohmyrasp.agent.sql.MysqlDeserializationUrl.evidence(normalized));
    }
    return null;
  }

  static Finding classifySqlIdentifier(String value, String source, String parameter) {
    if (value == null) {
      return null;
    }
    String trimmed = value.trim();
    if (trimmed.length() == 0 || SAFE_SQL_IDENTIFIER.matcher(trimmed).matches()) {
      return null;
    }
    String reason = sqlIdentifierControlReason(trimmed);
    if (reason.length() == 0) {
      return null;
    }
    // The hooked method's name for its argument, often the name the request has it under.
    Map<?, ?> fields = requestFields();
    return new Finding(
        rule("sql_identifier_injection"),
        90,
        "SQL identifier argument contains control syntax before a " + line().displayName + " SQL sink",
        "identifier",
        abbreviate(
            "source="
                + source
                + " parameter="
                + parameter
                + " reason="
                + reason
                + " valueLength="
                + String.valueOf(trimmed.length()),
            1200)).on(fields != null && parameter != null && fields.containsKey(parameter) ? parameter : null);
  }

  static String sqlIdentifierControlReason(String value) {
    String lower = lower(value);
    if (lower.indexOf("--") >= 0 || lower.indexOf("/*") >= 0 || lower.indexOf("*/") >= 0) {
      return "sql-comment";
    }
    if (lower.indexOf(';') >= 0) {
      return "statement-separator";
    }
    if (lower.indexOf('\'') >= 0 || lower.indexOf('"') >= 0 || lower.indexOf('`') >= 0) {
      return "quoted-identifier-control";
    }
    if (lower.indexOf('(') >= 0 || lower.indexOf(')') >= 0) {
      return "call-or-expression";
    }
    if (lower.indexOf('=') >= 0 || lower.indexOf('<') >= 0 || lower.indexOf('>') >= 0) {
      return "boolean-or-comparison";
    }
    if (lower.indexOf('/') >= 0 || lower.indexOf('\\') >= 0 || lower.indexOf('|') >= 0) {
      return "operator-or-separator";
    }
    if (SQL_IDENTIFIER_KEYWORD_CONTROL.matcher(value).find()) {
      return "sql-keyword-control";
    }
    return "";
  }

  static boolean isDangerousH2JdbcUrl(String lower) {
    if (!containsJdbcOption(lower, "init")) {
      return false;
    }
    return lower.indexOf("runscript") >= 0
        || lower.indexOf("create alias") >= 0
        || lower.indexOf("create trigger") >= 0
        || lower.indexOf("scriptengine") >= 0
        || lower.indexOf("runtime.getruntime") >= 0
        || lower.indexOf("java.lang.runtime") >= 0
        || lower.indexOf("processbuilder") >= 0
        || lower.indexOf("javax.naming.initialcontext") >= 0
        || lower.indexOf("urlclassloader") >= 0;
  }

  static int h2JdbcConfidence(String lower) {
    if (lower.indexOf("runtime.getruntime") >= 0
        || lower.indexOf("processbuilder") >= 0
        || lower.indexOf("javax.naming.initialcontext") >= 0) {
      return 96;
    }
    if (lower.indexOf("create alias") >= 0 || lower.indexOf("runscript") >= 0) {
      return 94;
    }
    return 90;
  }

  static boolean isDangerousDerbyJdbcUrl(String lower) {
    return JdbcCodeLoadingRules.isDangerousDerbyJdbcUrlRelaxed(lower);
  }

  static boolean containsJdbcOption(String lower, String option) {
    return lower.indexOf(";" + option + "=") >= 0
        || lower.indexOf("&" + option + "=") >= 0
        || lower.indexOf("?" + option + "=") >= 0;
  }

  static boolean isJdbcOptionEnabled(String lower, String option) {
    return lower.indexOf(option + "=true") >= 0
        || lower.indexOf(option + "=1") >= 0
        || lower.indexOf(option + "=yes") >= 0;
  }

  static String relaxJdbcSyntax(String value) {
    return JdbcCodeLoadingRules.relaxJdbcSyntax(value);
  }
}
