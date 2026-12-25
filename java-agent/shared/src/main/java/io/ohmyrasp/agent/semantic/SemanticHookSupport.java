package io.ohmyrasp.agent.semantic;

import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.request.HttpRequestView;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What the semantic hooks need besides the model: which hook family a rule belongs to, what the model
 * is told of a request, and how its answer reads in a finding.
 *
 * <p>Resolves every deterministic rule or alias through the generated {@link RuleIds} catalogue and
 * applies a single explicit mapping from registry hook names to the 11 semantic hook families. Plain
 * Java 8 with zero {@code invokedynamic}.
 */
public final class SemanticHookSupport {
  private SemanticHookSupport() {}

  /**
   * Maps a deterministic rule identifier (canonical ID or alias) to its canonical semantic hook
   * index using {@link RuleIds#hookOf(int)}.
   *
   * <p>Returns {@code -1} for non-semantic families such as {@code base64} or unknown rules.
   */
  public static int hookIndexForAlgorithm(String algorithm) {
    int ordinal = RuleIds.ordinalOf(algorithm);
    return ordinal < 0
        ? -1
        : registryHookToSemanticFamily(RuleIds.nameOf(ordinal), RuleIds.hookOf(ordinal));
  }

  /**
   * Maps a canonical registry rule ID and its {@code rules/registry.json} hook name to one of the
   * 11 semantic hook families (or {@code -1} for {@code base64} / unsupported hooks).
   */
  public static int registryHookToSemanticFamily(String canonicalId, String registryHook) {
    if (registryHook == null || registryHook.isEmpty()) {
      return -1;
    }
    String h = RuleIds.asciiLowerTrim(registryHook);
    if ("base64".equals(h)) {
      return -1;
    }
    if ("command".equals(h)) {
      return SemanticConfig.HOOK_COMMAND;
    }
    if ("deserialization".equals(h)) {
      return SemanticConfig.HOOK_DESERIALIZATION;
    }
    if ("expression".equals(h)
        || "ognl".equals(h)
        || "jexl".equals(h)
        || "el".equals(h)
        || "spel".equals(h)
        || "script".equals(h)
        || "javascript".equals(h)
        || "template".equals(h)
        || "jiffle".equals(h)
        || "xpath".equals(h)
        || "java_compile".equals(h)) {
      return SemanticConfig.HOOK_EXPRESSION;
    }
    if ("fileupload".equals(h) || "archive".equals(h)) {
      return SemanticConfig.HOOK_FILEUPLOAD;
    }
    if ("jndi".equals(h)) {
      return SemanticConfig.HOOK_JNDI;
    }
    if ("readfile".equals(h) || "directory".equals(h)) {
      return SemanticConfig.HOOK_READFILE;
    }
    if ("request".equals(h)) {
      return SemanticConfig.HOOK_REQUEST;
    }
    if ("sql".equals(h) || "jdbc".equals(h)) {
      return SemanticConfig.HOOK_SQL;
    }
    if ("ssrf".equals(h) || "dns".equals(h) || "classloader".equals(h) || "spring".equals(h)) {
      return SemanticConfig.HOOK_SSRF;
    }
    if ("writefile".equals(h) || "deletefile".equals(h)) {
      return SemanticConfig.HOOK_WRITEFILE;
    }
    if ("jmx".equals(h)) {
      if (canonicalId != null && canonicalId.indexOf("write") >= 0) {
        return SemanticConfig.HOOK_WRITEFILE;
      }
      return SemanticConfig.HOOK_SSRF;
    }
    if ("xxe".equals(h)) {
      return SemanticConfig.HOOK_XXE;
    }
    return -1;
  }

  /** Builds the redacted request-line sink payload of the request hooks. */
  public static String buildRequestPayload(String method, String uri, String query) {
    String cleanUri = EventRedactor.redactRequestUri(uri);
    String cleanQuery = EventRedactor.redactQuery(query);
    String m = method == null ? "" : method;
    return m
        + " "
        + (cleanUri == null ? "" : cleanUri)
        + (cleanQuery == null || cleanQuery.isEmpty() ? "" : "?" + cleanQuery);
  }

  /**
   * What the decision model is told of a request: its line, its headers and every value of its parameters. A request
   * with a body ({@code bodied}) goes without its parameters, which may be the body's.
   */
  public static SemanticContext.RequestInfo requestInfo(HttpRequestView request, boolean bodied) {
    Map<String, String> parameters = new LinkedHashMap<String, String>();
    if (!bodied) {
      for (Map.Entry<String, List<String>> field : request.parameters().entrySet()) {
        List<String> values = field.getValue();
        if (field.getKey() != null && values != null && !values.isEmpty()) {
          parameters.put(field.getKey(), String.join(",", values));
        }
      }
    }
    return new SemanticContext.RequestInfo(
        request.method(),
        request.uri(),
        request.query(),
        request.headerValue("content-type"),
        request.headers(),
        parameters);
  }

  /** Maps a calibrated probability in [0, 1] to an integer finding confidence in [50, 100]. */
  public static int confidenceOf(SemanticDecisionEngine.Outcome outcome) {
    int pct = (int) Math.round(outcome.probability * 100.0d);
    if (pct < 50) {
      return 50;
    }
    return pct > 100 ? 100 : pct;
  }

  /** Formats a uniform human-readable semantic decision finding message. */
  public static String messageOf(String hookName, SemanticDecisionEngine.Outcome outcome) {
    if (outcome.degraded) {
      return "Semantic decision model fail-closed on " + hookName + " (" + outcome.reason + ")";
    }
    return "Semantic decision model scored "
        + hookName
        + " at p="
        + outcome.formattedProbability()
        + (outcome.provider.isEmpty() ? "" : " via " + outcome.provider);
  }

  public static String verdictLabel(int verdict) {
    if (verdict == SemanticDecisionEngine.VERDICT_BLOCK) {
      return "block";
    }
    if (verdict == SemanticDecisionEngine.VERDICT_LOG) {
      return "log";
    }
    if (verdict == SemanticDecisionEngine.VERDICT_ALLOW) {
      return "allow";
    }
    return "skipped";
  }
}
