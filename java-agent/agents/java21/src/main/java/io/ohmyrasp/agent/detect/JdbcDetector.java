package io.ohmyrasp.agent.detect;

import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.RequestJson.jsonConfigBody;
import static io.ohmyrasp.agent.detect.RequestJson.jsonStringFields;
import io.ohmyrasp.agent.detect.RequestJson.JsonStringField;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.sql.JdbcCodeLoadingRules;
import io.ohmyrasp.agent.sql.MysqlDeserializationUrl;
import io.ohmyrasp.agent.sql.SqlStatement;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Classify JDBC statements, connection options and database error signals. */
public final class JdbcDetector {
  private JdbcDetector() {}

  public static Optional<Detection> detectSql(String query, RequestContext request) {
    return detectSql(query, request, null);
  }

  static Optional<Detection> detectSql(String query, RequestContext request, String jdbcClass) {
    if (query == null || query.isBlank()) {
      return Optional.empty();
    }
    return classifySql(new SqlStatement(query, jdbcClass), request);
  }

  public static Optional<Detection> detectSql(String query, RequestContext request, Object jdbcReceiver) {
    if (query == null || query.isBlank()) return Optional.empty();
    return classifySql(SqlStatement.fromJdbc(query, jdbcReceiver), request);
  }

  private static String abbreviateSql(String query) {
    return abbreviate(EventRedactor.redactSqlCredentials(query));
  }

  private static Optional<Detection> classifySql(SqlStatement statement, RequestContext request) {
    String query = statement.source();
    if (parametersControlSql(statement, request) || requestBodyControlsSql(statement, request)) {
      return Optional.of(
          Detection.log(
              "sql",
              "sql_userinput",
              95,
              "SQL query structure appears altered by request input",
              request,
              Map.of("query", abbreviateSql(query))));
    }
    if (JdbcCodeLoadingRules.isDangerousH2Sql(statement)) {
      return Optional.of(
          Detection.log(
              "sql",
              "sql_h2_code_execution",
              95,
              "H2 SQL attempts to load script or executable Java code",
              request,
              Map.of("query", abbreviateSql(query))));
    }
    if (JdbcCodeLoadingRules.isDerbyJarSqlOperation(statement)
        || (request.active() && JdbcCodeLoadingRules.isDerbyJavaRoutineSql(statement))) {
      boolean requestControlled = request.active() && request.hasParameterIn(query);
      return Optional.of(
          Detection.log(
              "sql",
              "sql_derby_code_execution",
              requestControlled ? 95 : 90,
              "Derby SQL attempts to load Java code or mutate the database classpath",
              request,
              Map.of(
                  "query", abbreviateSql(query),
                  "requestControlled", String.valueOf(requestControlled))));
    }
    boolean structuralSqlInjection = statement.hasTruncatedLiteral()
        || (statement.hasConstantDisjunction() && !submittedConsoleSelect(statement, request));
    if (structuralSqlInjection || statement.matchesSinkPolicy()) {
      return Optional.of(
          Detection.log(
              "sql",
              "sql_policy",
              structuralSqlInjection ? 90 : 85,
              "SQL query matched injection policy features",
              request,
              Map.of("query", abbreviateSql(query))));
    }
    return Optional.empty();
  }

  /**
   * The inputs the H2 console's exemption compares a SELECT with: the request's parameters, through which the
   * console submits its editor's text. Never a field of a body the application read.
   */
  private static boolean parametersControlSql(SqlStatement statement, RequestContext request) {
    for (var values : request.inputParameters().values()) {
      for (String value : values) {
        if (statement.hasCommentFrom(value) || statement.matchesStructureFrom(value)) return true;
      }
    }
    return false;
  }

  private static boolean submittedConsoleSelect(SqlStatement statement, RequestContext request) {
    for (String value : consoleInputs(request)) if (statement.isSubmittedConsoleSelect(value)) return true;
    return false;
  }

  static List<String> consoleInputs(RequestContext request) {
    List<String> inputs = new java.util.ArrayList<>();
    for (List<String> values : request.parameters().values()) inputs.addAll(values);
    return inputs;
  }

  private static boolean requestBodyControlsSql(SqlStatement statement, RequestContext request) {
    String body = request.body();
    if (body.isEmpty() || !SqlStatement.mayControlStructure(body)) {
      return false;
    }
    if (!jsonConfigBody(request)) {
      return statement.matchesStructureFrom(body);
    }
    for (JsonStringField field : jsonStringFields(body)) {
      if (statement.matchesStructureFrom(field.value())) {
        return true;
      }
    }
    return false;
  }

  public static Optional<Detection> detectJdbcUrl(String url, RequestContext request) {
    if (url == null || url.isBlank()) {
      return Optional.empty();
    }
    String normalized = lower(url);
    if (normalized.startsWith("jdbc:h2:")
        && JdbcCodeLoadingRules.H2_INIT_SETTING.matcher(url).find()
        && JdbcCodeLoadingRules.isDangerousH2SqlText(url)) {
      return Optional.of(
          Detection.log(
              "jdbc",
              "jdbc_h2_init",
              95,
              "H2 JDBC URL uses INIT to load script or executable Java code",
              request,
              Map.of("url", abbreviate(url))));
    }
    if (JdbcCodeLoadingRules.isDangerousDerbyJdbcUrl(url)) {
      return Optional.of(
          Detection.log(
              "jdbc",
              "jdbc_derby_code_loading",
              90,
              "Derby JDBC URL enables Java code loading",
              request,
              Map.of("url", abbreviate(url))));
    }
    String trigger = MysqlDeserializationUrl.trigger(url);
    if (trigger != null) {
      // Decided whoever chose the URL, with the backports' rule (MysqlDeserializationUrl); a request that carries it
      // raises the confidence. The event names the driver, the host and the options, never the URL: a pool's URL can
      // hold the database password.
      boolean requestControlled = request.active() && request.hasParameterIn(url);
      return Optional.of(
          Detection.log(
              "jdbc",
              "jdbc_mysql_deserialization",
              requestControlled ? 95 : 92,
              requestControlled
                  ? "Request-controlled MySQL JDBC URL enables connector deserialization behavior"
                  : "MySQL JDBC URL enables connector deserialization behavior",
              request,
              Map.of("driver", MysqlDeserializationUrl.driver(url), "host", MysqlDeserializationUrl.host(url),
                  "options", trigger)));
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectSqlException(
      String server,
      String errorCode,
      String errorState,
      String errorMessage,
      String query,
      RequestContext request) {
    String normalizedServer = lower(server);
    String normalizedCode = errorCode == null ? "" : errorCode.trim();
    String normalizedState = errorState == null ? "" : errorState.trim().toUpperCase(Locale.ROOT);
    String normalizedMessage = lower(errorMessage);
    String normalizedQuery = query == null ? "" : query;
    if (!isSqlExceptionSignal(
        normalizedServer, normalizedCode, normalizedState, normalizedMessage, normalizedQuery)) {
      return Optional.empty();
    }
    return Optional.of(
        Detection.log(
            "sql_exception",
            "sql_exception",
            70,
            "Database error signal detected: " + normalizedServer + " " + normalizedCode,
            request,
        Map.of(
                "server", normalizedServer,
                "errorCode", normalizedCode,
                "errorState", normalizedState,
                "message", abbreviate(EventRedactor.redactMessage(errorMessage)),
                "query", abbreviateSql(query))));
  }

  public static Optional<Detection> detectSqlExceptionFromHook(
      String server,
      String errorCode,
      String errorState,
      String errorMessage,
      String query,
      RequestContext request) {
    if (request == null || !request.active()) {
      return Optional.empty();
    }
    if (query != null && !query.isBlank() && !request.hasParameterIn(query)) {
      return Optional.empty();
    }
    String normalizedServer = lower(server);
    String normalizedCode = errorCode == null ? "" : errorCode.trim();
    String normalizedState = errorState == null ? "" : errorState.trim().toUpperCase(Locale.ROOT);
    String normalizedMessage = lower(errorMessage);
    String normalizedQuery = query == null ? "" : query;
    if (!isSqlExceptionSignal(
        normalizedServer, normalizedCode, normalizedState, normalizedMessage, normalizedQuery)) {
      return Optional.empty();
    }
    return Optional.of(
        Detection.log(
            "sql_exception",
            "sql_exception",
            70,
            "Database error signal detected: " + normalizedServer + " " + normalizedCode,
            request,
            Map.of(
                "server", normalizedServer,
                "errorCode", normalizedCode,
                "errorState", normalizedState,
                "message", abbreviate(EventRedactor.redactMessage(errorMessage)),
                "query", abbreviateSql(query),
                "decision_basis", "sql_error_signal")));
  }

  public static Optional<Detection> detectSqlRegex(
      String query, java.util.List<Pattern> policyPatterns, RequestContext request) {
    if (query == null || query.isBlank() || policyPatterns == null || policyPatterns.isEmpty()) {
      return Optional.empty();
    }
    for (Pattern pattern : policyPatterns) {
      if (pattern != null && pattern.matcher(query).find()) {
        return Optional.of(
            Detection.log(
                "sql",
                "sql_regex",
                65,
                "SQL query matched configured regex policy",
                request,
                Map.of(
                    "query", abbreviateSql(query),
                    "regex", pattern.pattern(),
                    "decision_basis", "policy_regex")));
      }
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectSqlRegex(
      String query, String regex, RequestContext request) {
    if (query == null || query.isBlank() || regex == null || regex.isBlank()) {
      return Optional.empty();
    }
    if (Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(query).find()) {
      return Optional.of(
          Detection.log(
              "sql",
              "sql_regex",
              60,
              "SQL query matched configured regex",
              request,
              Map.of("query", abbreviateSql(query), "regex", regex)));
    }
    return Optional.empty();
  }

  private static final Pattern MYSQL_RAND = Pattern.compile("(?i)rand");
  private static final Pattern MYSQL_SYNTAX = Pattern.compile("(?i)syntax");
  private static final Pattern MYSQL_EMPTY_IN = Pattern.compile("(?i)in\\s*(\\(\\s*\\)|[^\\(\\w])");

  private static boolean isSqlExceptionSignal(
      String server, String code, String state, String message, String query) {
    return switch (server) {
      case "mysql" -> {
        if (code.equals("1062")) {
          yield query != null && MYSQL_RAND.matcher(query).find();
        }
        if (code.equals("1064")) {
          yield MYSQL_SYNTAX.matcher(message).find()
              && !MYSQL_EMPTY_IN.matcher(query).find();
        }
        yield Set.of("1060", "1105", "1367").contains(code);
      }
      case "pgsql" -> Set.of("42601", "22P02").contains(code) || Set.of("42601", "22P02").contains(state);
      case "sqlite" -> code.equals("1")
          && (message.contains("syntax") || message.contains("malformed match"));
      case "oracle" -> Set.of("933", "29257", "20000", "904", "19202", "1756", "1740", "920", "907", "911")
          .contains(code);
      case "hsql" -> Set.of("-5583", "-5584", "-5590").contains(code)
          || Set.of("42583", "42584", "42590").contains(state);
      case "mssql" -> Set.of("102", "105", "245").contains(code);
      case "db2" -> state.equals("42603");
      case "h2" -> (state.equals("42000") || state.equals("42001")) && message.contains("syntax");
      default -> Set.of("42601", "22P02").contains(state)
          || ((state.equals("42000") || state.equals("42001")) && message.contains("syntax"));
    };
  }

  static boolean h2JdbcInitConfig(String value) {
    if (value == null || value.isBlank()) {
      return false;
    }
    return lower(value).contains("jdbc:h2:")
        && JdbcCodeLoadingRules.H2_INIT_SETTING.matcher(value).find()
        && JdbcCodeLoadingRules.isDangerousH2SqlText(value);
  }
}
