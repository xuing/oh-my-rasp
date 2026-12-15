package io.ohmyrasp.agent.backport;

final class Finding {
  final String algorithm;
  final int confidence;
  final String message;
  final String detailKey;
  final String detailValue;
  final String decisionBasis;
  final String policyDigest;
  final String[] extra;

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
    this(algorithm, confidence, message, detailKey, detailValue, decisionBasis, null);
  }

  Finding(
      String algorithm,
      int confidence,
      String message,
      String detailKey,
      String detailValue,
      String decisionBasis,
      String policyDigest) {
    this(algorithm, confidence, message, detailKey, detailValue, decisionBasis, policyDigest, null);
  }

  /** {@code extra}: more detail pairs, name then value, set only on a public finding (see publicFinding). */
  Finding(
      String algorithm,
      int confidence,
      String message,
      String detailKey,
      String detailValue,
      String decisionBasis,
      String policyDigest,
      String[] extra) {
    this.extra = extra;
    this.policyDigest = policyDigest;
    this.decisionBasis = decisionBasis;
    this.algorithm = algorithm;
    this.confidence = confidence;
    this.message = message;
    this.detailKey = detailKey;
    this.detailValue = detailValue;
  }
}
