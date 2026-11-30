package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.Base64DecodeDetector;
import io.ohmyrasp.agent.detect.JdbcDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.sql.MyBatisSqlTrace;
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

  private SqlHooks() {}

  static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (!HookEmission.detectionDisabled()) MyBatisSqlTrace.substitution(builder, value, handler, expression);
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
      RequestContext request = OhMyRaspHooks.currentRequest();
      String reason = MyBatisSqlTrace.controlAtJdbc(query, jdbcReceiver);
      var policy = HookEmission.policy();
      boolean policySelectsGeneralSql =
          policy.loaded() && (policy.selectsAlgorithm("sql_userinput") || policy.selectsAlgorithm("sql_policy"));
      boolean deferToGeneralSqlPolicy =
          policySelectsGeneralSql && !policy.selectsAlgorithm("sql_identifier_injection");
      if (!deferToGeneralSqlPolicy && reason != null && AgentRuntime.get().isAlgorithmEnabled("sql_identifier_injection")) {
        var redacted = new RequestContext(request.method(), request.uri(), "", Map.of(), Map.of());
        var finding = Detection.log("sql", "sql_identifier_injection", 95,
            "A raw mapper substitution introduced SQL control at JDBC", redacted,
            Map.of("source", "MyBatis", "reason", reason, "decision_basis", "mapper_substitution_at_jdbc"));
        HookEmission.emitTimed(Optional.of(finding), algorithm -> MyBatisSqlTrace.repeatedObservation(query, algorithm),
            ORD_SQL_IDENTIFIER, started);
        // A managed policy may independently select the existing JDBC classifier.
        if (!policySelectsGeneralSql) return;
      }
      HookEmission.emitTimed(JdbcDetector.detectSql(query, request, jdbcReceiver),
          algorithm -> MyBatisSqlTrace.repeatedObservation(query, algorithm), ORD_SQL_USERINPUT, started);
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
    if (lower.startsWith("jdbc:mysql:")
        || lower.startsWith("jdbc:mariadb:")
        || lower.startsWith("jdbc:aws-wrapper:mysql:")) {
      return ORD_JDBC_MYSQL_DESERIALIZATION;
    }
    return -1;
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
