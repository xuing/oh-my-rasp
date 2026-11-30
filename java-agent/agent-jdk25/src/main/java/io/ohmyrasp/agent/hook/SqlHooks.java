package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.Base64DecodeDetector;
import io.ohmyrasp.agent.detect.JdbcDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.sql.MyBatisSqlTrace;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * SQL, JDBC, MyBatis, and Base64 hook internals delegated from {@link OhMyRaspHooks}.
 */
final class SqlHooks {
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
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      String reason = MyBatisSqlTrace.controlAtJdbc(query, jdbcReceiver);
      if (reason != null && AgentRuntime.get().isAlgorithmEnabled("sql_identifier_injection")) {
        var redacted = new RequestContext(request.method(), request.uri(), "", Map.of(), Map.of());
        var finding = Detection.log("sql", "sql_identifier_injection", 95,
            "A raw mapper substitution introduced SQL control at JDBC", redacted,
            Map.of("source", "MyBatis", "reason", reason, "decision_basis", "mapper_substitution_at_jdbc"));
        HookEmission.emit(Optional.of(finding), algorithm -> MyBatisSqlTrace.repeatedObservation(query, algorithm));
        // A managed policy may independently select the existing JDBC classifier.
        if (!HookEmission.policy().loaded()) return;
      }
      HookEmission.emit(JdbcDetector.detectSql(query, request, jdbcReceiver),
          algorithm -> MyBatisSqlTrace.repeatedObservation(query, algorithm));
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
    try {
      HookEmission.emit(Base64DecodeDetector.detectBase64Decode(
          src, sp, sl, isURL, isMIME, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(JdbcDetector.detectJdbcUrl(url, OhMyRaspHooks.currentRequest()));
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
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers, body);
      HookEmission.emit(JdbcDetector.detectJdbcUrl(url, context));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticJdbcConnect", throwable);
    }
  }

  static void beforeSqlException(
      String server, String errorCode, String errorState, String errorMessage, String query) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(JdbcDetector.detectSqlException(
          server, errorCode, errorState, errorMessage, query, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(JdbcDetector.detectSqlRegex(query, regex, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSqlRegex", throwable);
    }
  }
}
