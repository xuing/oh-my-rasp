package io.ohmyrasp.agent.model;

import java.time.Instant;
import java.util.Map;
import java.util.Set;

public record Detection(
    Instant timestamp,
    String hook,
    String algorithm,
    String action,
    int confidence,
    String message,
    RequestContext request,
    Map<String, String> details) {
  private static final Set<String> EXPLICIT = Set.of("request_scanner", "xss_userinput", "response_dataLeak", "sql_regex", "eval_regex");

  public static Detection log(
      String hook,
      String algorithm,
      int confidence,
      String message,
      RequestContext request,
      Map<String, String> details) {
    return new Detection(
        Instant.now(),
        hook,
        algorithm,
        "log",
        confidence,
        message,
        request,
        details == null ? Map.of() : Map.copyOf(details));
  }

  /** Whether this only interests somebody whose policy names the rule. */
  public boolean requiresExplicitRule() {
    return EXPLICIT.contains(algorithm);
  }

  public Detection withAction(String action) {
    return new Detection(timestamp, hook, algorithm, action, confidence, message, request, details);
  }
}
