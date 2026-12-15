package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.Base64DecodeDetector;
import io.ohmyrasp.agent.detect.JdbcDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.sql.MyBatisSqlTrace;
import io.ohmyrasp.agent.sql.MysqlDeserializationUrl;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * SQL, JDBC, MyBatis, and Base64 hook internals delegated from {@link OhMyRaspHooks}.
 */
final class SqlHooks {
  private static final int ORD_SQL_IDENTIFIER = RuleIds.ordinalOf("sql_identifier_injection");
  private static final int ORD_SQL_USERINPUT = RuleIds.ordinalOf("sql_userinput");
  private static final int ORD_BASE64 = RuleIds.ordinalOf("base64_avx512_tail_underflow");
  private static final int ORD_JDBC_H2_INIT = RuleIds.ordinalOf("jdbc_h2_init");
  private static final int ORD_JDBC_MYSQL_DESERIALIZATION =
      RuleIds.ordinalOf("jdbc_mysql_deserialization");
  private static final ThreadLocal<String> LAST_SQL = new ThreadLocal<>();
  private static final ThreadLocal<String> LAST_DB_SERVER = new ThreadLocal<>();
  private static final ThreadLocal<Boolean> IN_SQL_EXCEPTION = new ThreadLocal<>();

  private record SqlObservation(String query) implements java.util.function.Predicate<String> {
    public boolean test(String algorithm) { return MyBatisSqlTrace.repeatedObservation(query, algorithm); }
  }

  private SqlHooks() {}

  static void clearRequestSql() {
    LAST_SQL.remove();
    LAST_DB_SERVER.remove();
  }

  static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (!HookEmission.detectionDisabled()) MyBatisSqlTrace.substitution(builder, value, handler, expression);
  }

  static void beforeSqlWithReceiver(Object jdbcReceiver, String query) {
    if (jdbcReceiver != null) {
      beforeSql(jdbcReceiver, query);
    }
  }

  static void beforeSql(Object jdbcReceiver, String query) {
    inspectSql(jdbcReceiver, query);
  }

  private static void inspectSql(Object jdbcReceiver, String query) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      var policy = HookEmission.policy();
      if (policy.sqlExceptionSelected() && query != null && !query.isBlank()) {
        LAST_SQL.set(query);
        if (jdbcReceiver != null) {
          String server = inferServerFromClassName(jdbcReceiver.getClass().getName());
          if (!server.isEmpty()) {
            LAST_DB_SERVER.set(server);
          }
        }
      }
      RequestContext request = OhMyRaspHooks.currentRequest();
      String reason = MyBatisSqlTrace.controlAtJdbc(query, jdbcReceiver);
      if (reason != null && AgentRuntime.get().isAlgorithmEnabled("sql_identifier_injection")) {
        var redacted = new RequestContext(request.method(), request.uri(), "", Map.of(), Map.of());
        var finding = Detection.log("sql", "sql_identifier_injection", 95,
            "A raw mapper substitution introduced SQL control at JDBC", redacted,
            Map.of("source", "MyBatis", "reason", reason, "decision_basis", "mapper_substitution_at_jdbc"));
        HookEmission.emitTimed(Optional.of(finding), new SqlObservation(query),
            ORD_SQL_IDENTIFIER, started);
        // A managed policy may independently select the existing JDBC classifier.
        if (!policy.loaded()) return;
      }
      var sqlFinding = JdbcDetector.detectSql(query, request, jdbcReceiver);
      if (sqlFinding.isEmpty() && policy.sqlRegexSelected()) {
        sqlFinding = JdbcDetector.detectSqlRegex(query, policy.compiledPatternsFor("sql_regex"), request);
      }
      HookEmission.emitTimed(sqlFinding,
          new SqlObservation(query), ORD_SQL_USERINPUT, started);
      if (sqlFinding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeSql("Jdbc.execute", query, request);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSql", throwable);
    }
  }

  static void beforeBase64Decode(byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    // Pure arithmetic fast path first so benign Base64 decoding never triggers
    // class initialization or allocates on the hot path.
    if (!Base64DecodeDetector.isBase64TailUnderflowCandidate(src, sp, sl, isURL, isMIME)) {
      return;
    }
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(Base64DecodeDetector.detectBase64Decode(
          src, sp, sl, isURL, isMIME, OhMyRaspHooks.currentRequest()), ORD_BASE64, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeBase64Decode", throwable);
    }
  }

  static void beforeJdbcConnect(String url) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(JdbcDetector.detectJdbcUrl(url, OhMyRaspHooks.currentRequest()),
          jdbcFallbackOrdinal(url), started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeJdbcConnect", throwable);
    }
  }

  static void beforeSyntheticJdbcConnect(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body,
      String url) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers, body);
      HookEmission.emitTimed(
          JdbcDetector.detectJdbcUrl(url, context), jdbcFallbackOrdinal(url), started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticJdbcConnect", throwable);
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
    if (MysqlDeserializationUrl.driver(url) != null) {
      return ORD_JDBC_MYSQL_DESERIALIZATION;
    }
    return -1;
  }

  static void afterSqlException(Object exception) {
    if (HookEmission.detectionDisabled()
        || !HookEmission.policy().sqlExceptionSelected()
        || !RequestHooks.dispatch().inRequest()
        || !(exception instanceof java.sql.SQLException sqlEx)) {
      return;
    }
    if (Boolean.TRUE.equals(IN_SQL_EXCEPTION.get())) {
      return;
    }
    IN_SQL_EXCEPTION.set(Boolean.TRUE);
    long started = System.nanoTime();
    try {
      String server = inferServerFromClassName(sqlEx.getClass().getName());
      if (server.isEmpty()) {
        String lastServer = LAST_DB_SERVER.get();
        server = lastServer == null ? "" : lastServer;
      }
      HookEmission.emitTimed(
          JdbcDetector.detectSqlExceptionFromHook(
              server,
              Integer.toString(sqlEx.getErrorCode()),
              sqlEx.getSQLState(),
              sqlEx.getMessage(),
              LAST_SQL.get(),
              OhMyRaspHooks.currentRequest()),
          ORD_SQL_USERINPUT,
          started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("afterSqlException", throwable);
    } finally {
      IN_SQL_EXCEPTION.remove();
    }
  }

  private static String inferServerFromClassName(String className) {
    if (className == null || className.isEmpty()) return "";
    String lower = RuleIds.asciiLowerTrim(className);
    if (lower.contains("mysql") || lower.contains("mariadb")) return "mysql";
    if (lower.contains("postgresql") || lower.contains("pgjdbc") || lower.contains(".pg.")) return "pgsql";
    if (lower.contains("sqlite")) return "sqlite";
    if (lower.contains("oracle")) return "oracle";
    if (lower.contains("hsqldb")) return "hsql";
    if (lower.contains("sqlserver") || lower.contains("jtds")) return "mssql";
    if (lower.contains("db2")) return "db2";
    if (lower.contains("org.h2.")) return "h2";
    return "";
  }

  static void beforeSqlException(
      String server, String errorCode, String errorState, String errorMessage, String query) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(JdbcDetector.detectSqlException(
          server, errorCode, errorState, errorMessage, query, OhMyRaspHooks.currentRequest()),
          ORD_SQL_USERINPUT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSqlException", throwable);
    }
  }

  static void beforeSqlRegex(String query, String regex) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(JdbcDetector.detectSqlRegex(query, regex, OhMyRaspHooks.currentRequest()),
          ORD_SQL_USERINPUT, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSqlRegex", throwable);
    }
  }
}
