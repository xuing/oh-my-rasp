package io.ohmyrasp.agent.backport;

final class Finding {
  final String algorithm;
  final int confidence;
  final String message;
  final String detailKey;
  final String detailValue;
  final String decisionBasis;
  final String policyDigest;
  /** More detail pairs, name then value, or null. */
  final String[] extra;
  /** The one request field the rule decided on, or null. */
  final String parameter;

  Finding(String algorithm, int confidence, String message, String detailKey, String detailValue) {
    this(algorithm, confidence, message, detailKey, detailValue, null);
  }

  Finding(
      String algorithm,
      int confidence,
      String message,
      String detailKey,
      String detailValue,
      String decisionBasis) {
    this(algorithm, confidence, message, detailKey, detailValue, decisionBasis, null, null, null);
  }

  Finding(
      String algorithm,
      int confidence,
      String message,
      String detailKey,
      String detailValue,
      String decisionBasis,
      String policyDigest,
      String[] extra,
      String parameter) {
    this.algorithm = algorithm;
    this.confidence = confidence;
    this.message = message;
    this.detailKey = detailKey;
    this.detailValue = detailValue;
    this.decisionBasis = decisionBasis;
    this.policyDigest = policyDigest;
    this.extra = extra;
    this.parameter = parameter;
  }

  /** This finding of a rule that decided on the request field {@code name}. */
  Finding on(String name) {
    return new Finding(
        algorithm, confidence, message, detailKey, detailValue, decisionBasis, policyDigest, extra, name);
  }
}
