package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import java.util.Collections;
import java.util.Map;

/**
 * Immutable control state snapshot published atomically through a {@code volatile} reference so
 * every hook reads a consistent view of {@code mode}, {@code outside_request}, per-algorithm
 * switches, and policy configuration in one read.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}.
 */
public final class ControlSnapshot {
  public final StartupSettings.Mode mode;
  /** Whether both the host's setting and the policy let a context-dependent finding block outside a request. */
  public final boolean outsideRequestBlocks;
  public final Map<String, Boolean> algorithms;
  public final String rawPolicyJson;
  public final SemanticConfig decisionModel;
  /** Hot-updatable declarative rules compiled from {@code custom_rules} and cloud {@code policy}. */
  public final DeclarativeRuleEngine declarativeRules;
  /** Monotonic state generation embedded atomically in every published snapshot. */
  public final long generation;

  public ControlSnapshot(
      StartupSettings.Mode mode,
      boolean outsideRequestBlocks,
      Map<String, Boolean> algorithms,
      String rawPolicyJson,
      SemanticConfig decisionModel,
      DeclarativeRuleEngine declarativeRules,
      long generation) {
    this.mode = mode;
    this.outsideRequestBlocks = outsideRequestBlocks;
    this.algorithms = algorithms == null ? Collections.<String, Boolean>emptyMap() : algorithms;
    this.rawPolicyJson = rawPolicyJson;
    this.decisionModel = decisionModel == null ? SemanticConfig.DISABLED : decisionModel;
    this.declarativeRules =
        declarativeRules == null ? DeclarativeRuleEngine.EMPTY : declarativeRules;
    this.generation = generation;
  }

  /** The state before a control file applies: every rule on, no policy, no custom rule, no decision model. */
  public static ControlSnapshot startup(StartupSettings.Mode mode, boolean outsideRequestBlocks) {
    return new ControlSnapshot(mode, outsideRequestBlocks, null, null, null, null, 1L);
  }

  public static ControlSnapshot startup(StartupSettings.Mode mode) {
    return startup(mode, OutsideRequest.DEFAULT_BLOCKS);
  }

  /** False only when detection is explicitly turned OFF. */
  public boolean detectionEnabled() {
    return mode != StartupSettings.Mode.OFF;
  }

  /** Only the built-in detectors decide. A caller must also check any separately loaded policy. */
  public boolean usesDefaultRules() {
    return detectionEnabled() && rawPolicyJson == null && algorithms.isEmpty()
        && !decisionModel.enabled && !declarativeRules.isActive();
  }

  /**
   * Whether {@code algorithm} (a canonical ID, an alias of one, or either in another letter case) is
   * enabled. An algorithm is enabled unless explicitly mapped to {@code false}.
   */
  public boolean isAlgorithmEnabled(String algorithm) {
    if (algorithm == null || algorithm.isEmpty() || algorithms.isEmpty()) {
      return true;
    }
    String canonical = RuleIds.canonical(algorithm);
    Boolean enabled = algorithms.get(canonical);
    return enabled == null || enabled.booleanValue();
  }
}
