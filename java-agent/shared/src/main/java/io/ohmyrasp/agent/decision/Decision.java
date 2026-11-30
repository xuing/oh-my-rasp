package io.ohmyrasp.agent.decision;

/**
 * Immutable enforcement decision produced by {@link DecisionCore}.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}.
 */
public final class Decision {
  public enum Outcome {
    /** Finding is suppressed: neither emitted nor enforced. */
    SUPPRESS,
    /** Finding is emitted with action {@code log}; operation proceeds. */
    LOG,
    /** Finding is emitted with action {@code monitor}; operation proceeds. */
    MONITOR,
    /** Finding is emitted with action {@code block}; operation is blocked. */
    BLOCK
  }

  public final Outcome outcome;
  public final String action;
  public final String canonicalAlgorithm;
  public final int scope;

  private Decision(Outcome outcome, String action, String canonicalAlgorithm, int scope) {
    this.outcome = outcome;
    this.action = action;
    this.canonicalAlgorithm = canonicalAlgorithm;
    this.scope = scope;
  }

  public static Decision suppress(String canonicalAlgorithm, int scope) {
    return new Decision(Outcome.SUPPRESS, "", canonicalAlgorithm, scope);
  }

  public static Decision log(String canonicalAlgorithm, int scope) {
    return new Decision(Outcome.LOG, "log", canonicalAlgorithm, scope);
  }

  public static Decision monitor(String canonicalAlgorithm, int scope) {
    return new Decision(Outcome.MONITOR, "monitor", canonicalAlgorithm, scope);
  }

  public static Decision block(String canonicalAlgorithm, int scope) {
    return new Decision(Outcome.BLOCK, "block", canonicalAlgorithm, scope);
  }

  public boolean suppressed() {
    return outcome == Outcome.SUPPRESS;
  }

  public boolean blocks() {
    return outcome == Outcome.BLOCK;
  }
}
