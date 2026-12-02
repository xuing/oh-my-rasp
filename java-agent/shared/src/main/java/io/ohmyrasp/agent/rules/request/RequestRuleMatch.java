package io.ohmyrasp.agent.rules.request;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Shared request-rule finding emitted by {@link SharedRequestEvaluator} (plain Java 8, zero
 * {@code invokedynamic}).
 */
public final class RequestRuleMatch {
  public final Map<String, String> evidence;
  public final String family;
  public final int confidence;
  public final String message;
  public final String detailKey;
  public final String detailValue;

  public RequestRuleMatch(
      String family, int confidence, String message, String detailKey, String detailValue, String... fields) {
    if (fields.length == 0) {
      evidence = Collections.emptyMap();
    } else {
      Map<String, String> details = new LinkedHashMap<String, String>();
      for (int i = 0; i < fields.length; i += 2) details.put(fields[i], fields[i + 1]);
      evidence = Collections.unmodifiableMap(details);
    }
    this.family = family;
    this.confidence = confidence;
    this.message = message;
    this.detailKey = detailKey;
    this.detailValue = detailValue == null ? "" : detailValue;
  }
}
