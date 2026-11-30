package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.rules.RuleIds;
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
  public final boolean standalone;
  public final boolean hostOutsideRequestBlocks;
  public final boolean policyPermitsOutsideBlock;
  public final boolean outsideRequestBlocks;
  public final Map<String, Boolean> algorithms;
  public final long revision;
  public final String rawPolicyJson;
  public final String agentId;

  public ControlSnapshot(
      StartupSettings.Mode mode,
      boolean standalone,
      boolean hostOutsideRequestBlocks,
      boolean policyPermitsOutsideBlock,
      Map<String, Boolean> algorithms,
      long revision,
      String rawPolicyJson,
      String agentId) {
    this.mode = mode;
    this.standalone = standalone;
    this.hostOutsideRequestBlocks = hostOutsideRequestBlocks;
    this.policyPermitsOutsideBlock = policyPermitsOutsideBlock;
    this.outsideRequestBlocks = hostOutsideRequestBlocks && policyPermitsOutsideBlock;
    this.algorithms = algorithms == null ? Collections.<String, Boolean>emptyMap() : algorithms;
    this.revision = revision;
    this.rawPolicyJson = rawPolicyJson;
    this.agentId = agentId;
  }

  public static ControlSnapshot startup(
      StartupSettings.Mode mode, boolean standalone, boolean hostOutsideRequestBlocks) {
    return new ControlSnapshot(
        mode,
        standalone,
        hostOutsideRequestBlocks,
        true,
        Collections.<String, Boolean>emptyMap(),
        0L,
        null,
        null);
  }

  public static ControlSnapshot startup(StartupSettings.Mode mode) {
    return startup(mode, false, OutsideRequest.DEFAULT_BLOCKS);
  }

  /** False only when detection is explicitly turned OFF. */
  public boolean detectionEnabled() {
    return mode != StartupSettings.Mode.OFF;
  }

  /**
   * Whether blocking is permitted under backport/unified mode semantics: BLOCK permits it,
   * MONITOR/OFF forbid it, and unset falls back to {@code standalone || legacyBlockFlag}.
   */
  public boolean blockingAllowed(boolean legacyBlockFlag) {
    if (mode == StartupSettings.Mode.BLOCK) {
      return true;
    }
    if (mode == StartupSettings.Mode.MONITOR || mode == StartupSettings.Mode.OFF) {
      return false;
    }
    return standalone || legacyBlockFlag;
  }

  /**
   * Whether {@code algorithm} (canonical ID, backport alias, or case variant) is enabled.
   * An algorithm is enabled unless explicitly mapped to {@code false}.
   */
  public boolean isAlgorithmEnabled(String algorithm) {
    if (algorithm == null || algorithm.isEmpty() || algorithms.isEmpty()) {
      return true;
    }
    String canonical = RuleIds.canonical(algorithm);
    Boolean enabled = algorithms.get(canonical);
    return enabled == null || enabled.booleanValue();
  }

  /**
   * Produces the next immutable snapshot by applying a strictly parsed {@link ControlDocument.Parsed}
   * onto this snapshot, using {@code startup} for fields whose absence reverts to startup defaults.
   */
  public ControlSnapshot apply(ControlDocument.Parsed parsed, ControlSnapshot startup) {
    StartupSettings.Mode nextMode = parsed.mode != null ? parsed.mode : this.mode;

    boolean nextHostOutside;
    if (parsed.outsideRequestState == ControlDocument.OUTSIDE_ABSENT) {
      nextHostOutside = startup.hostOutsideRequestBlocks;
    } else if (parsed.outsideRequestState == ControlDocument.OUTSIDE_BLOCK) {
      nextHostOutside = true;
    } else if (parsed.outsideRequestState == ControlDocument.OUTSIDE_LOG) {
      nextHostOutside = false;
    } else {
      nextHostOutside = this.hostOutsideRequestBlocks;
    }

    Map<String, Boolean> nextAlgorithms = parsed.hasAlgorithms ? parsed.algorithms : this.algorithms;
    long nextRevision = parsed.revision != null ? parsed.revision.longValue() : this.revision;

    String nextPolicyJson;
    boolean nextPolicyPermitsOutside;
    if (parsed.policyState == ControlDocument.POLICY_ABSENT) {
      nextPolicyJson = null;
      nextPolicyPermitsOutside = true;
    } else if (parsed.policyState == ControlDocument.POLICY_PRESENT) {
      nextPolicyJson = parsed.rawPolicyJson;
      nextPolicyPermitsOutside = parsed.policyPermitsOutsideBlock;
    } else {
      nextPolicyJson = this.rawPolicyJson;
      nextPolicyPermitsOutside = this.policyPermitsOutsideBlock;
    }

    String nextAgentId = parsed.agentId != null ? parsed.agentId : this.agentId;
    return new ControlSnapshot(
        nextMode,
        this.standalone,
        nextHostOutside,
        nextPolicyPermitsOutside,
        nextAlgorithms,
        nextRevision,
        nextPolicyJson,
        nextAgentId);
  }
}
