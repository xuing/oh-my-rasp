package io.ohmyrasp.agent.rules.request;

/**
 * Shared request-rule finding emitted by {@link SharedRequestEvaluator} (plain Java 8, zero
 * {@code invokedynamic}).
 */
public final class RequestRuleMatch {
  public final String family;
  public final int confidence;
  public final String message;
  public final String detailKey;
  public final String detailValue;

  public RequestRuleMatch(
      String family, int confidence, String message, String detailKey, String detailValue) {
    this.family = family;
    this.confidence = confidence;
    this.message = message;
    this.detailKey = detailKey;
    this.detailValue = detailValue == null ? "" : detailValue;
  }
}
