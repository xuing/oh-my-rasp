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
  public final boolean standalone;
  public final boolean hostOutsideRequestBlocks;
  public final boolean policyPermitsOutsideBlock;
  public final boolean outsideRequestBlocks;
  public final Map<String, Boolean> algorithms;
  public final long revision;
  public final String rawPolicyJson;
  public final String agentId;
  public final SemanticConfig decisionModel;
  /** Hot-updatable declarative rules compiled from {@code custom_rules} and cloud {@code policy}. */
  public final DeclarativeRuleEngine declarativeRules;
  /** Monotonic state generation embedded atomically in every published snapshot. */
  public final long generation;

  public ControlSnapshot(
      StartupSettings.Mode mode,
      boolean standalone,
      boolean hostOutsideRequestBlocks,
      boolean policyPermitsOutsideBlock,
      Map<String, Boolean> algorithms,
      long revision,
      String rawPolicyJson,
      String agentId) {
    this(
        mode,
        standalone,
        hostOutsideRequestBlocks,
        policyPermitsOutsideBlock,
        algorithms,
        revision,
        rawPolicyJson,
        agentId,
        SemanticConfig.DISABLED,
        1L);
  }

  public ControlSnapshot(
      StartupSettings.Mode mode,
      boolean standalone,
      boolean hostOutsideRequestBlocks,
      boolean policyPermitsOutsideBlock,
      Map<String, Boolean> algorithms,
      long revision,
      String rawPolicyJson,
      String agentId,
      SemanticConfig decisionModel) {
    this(
        mode,
        standalone,
        hostOutsideRequestBlocks,
        policyPermitsOutsideBlock,
        algorithms,
        revision,
        rawPolicyJson,
        agentId,
        decisionModel,
        1L);
  }

  public ControlSnapshot(
      StartupSettings.Mode mode,
      boolean standalone,
      boolean hostOutsideRequestBlocks,
      boolean policyPermitsOutsideBlock,
      Map<String, Boolean> algorithms,
      long revision,
      String rawPolicyJson,
      String agentId,
      SemanticConfig decisionModel,
      long generation) {
    this(
        mode,
        standalone,
        hostOutsideRequestBlocks,
        policyPermitsOutsideBlock,
        algorithms,
        revision,
        rawPolicyJson,
        agentId,
        decisionModel,
        DeclarativeRuleEngine.EMPTY,
        generation);
  }

  public ControlSnapshot(
      StartupSettings.Mode mode,
      boolean standalone,
      boolean hostOutsideRequestBlocks,
      boolean policyPermitsOutsideBlock,
      Map<String, Boolean> algorithms,
      long revision,
      String rawPolicyJson,
      String agentId,
      SemanticConfig decisionModel,
      DeclarativeRuleEngine declarativeRules,
      long generation) {
    this.mode = mode;
    this.standalone = standalone;
    this.hostOutsideRequestBlocks = hostOutsideRequestBlocks;
    this.policyPermitsOutsideBlock = policyPermitsOutsideBlock;
    this.outsideRequestBlocks = hostOutsideRequestBlocks && policyPermitsOutsideBlock;
    this.algorithms = algorithms == null ? Collections.<String, Boolean>emptyMap() : algorithms;
    this.revision = revision;
    this.rawPolicyJson = rawPolicyJson;
    this.agentId = agentId;
    this.decisionModel = decisionModel == null ? SemanticConfig.DISABLED : decisionModel;
    this.declarativeRules =
        declarativeRules == null ? DeclarativeRuleEngine.EMPTY : declarativeRules;
    this.generation = generation;
  }

  public static ControlSnapshot startup(
      StartupSettings.Mode mode, boolean standalone, boolean hostOutsideRequestBlocks) {
    return startup(mode, standalone, hostOutsideRequestBlocks, SemanticConfig.DISABLED);
  }

  public static ControlSnapshot startup(
      StartupSettings.Mode mode,
      boolean standalone,
      boolean hostOutsideRequestBlocks,
      SemanticConfig decisionModel) {
    return new ControlSnapshot(
        mode,
        standalone,
        hostOutsideRequestBlocks,
        true,
        Collections.<String, Boolean>emptyMap(),
        0L,
        null,
        null,
        decisionModel);
  }

  public static ControlSnapshot startup(StartupSettings.Mode mode) {
    return startup(mode, false, OutsideRequest.DEFAULT_BLOCKS);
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
    return apply(parsed, startup, true);
  }

  /**
   * Produces the next immutable snapshot by applying a strictly parsed {@link ControlDocument.Parsed}
   * onto this snapshot, using {@code startup} for fields whose absence reverts to startup defaults.
   * When {@code trustedControlFile} is {@code false}, the entire untrusted update is rejected and
   * this snapshot is returned unchanged.
   */
  public ControlSnapshot apply(
      ControlDocument.Parsed parsed, ControlSnapshot startup, boolean trustedControlFile) {
    SemanticConfig.BootstrapInfo fallback =
        (startup != null
                && (startup.decisionModel.endpoint != null || startup.decisionModel.unixSocket != null)
                && startup.decisionModel.token != null)
            ? new SemanticConfig.BootstrapInfo(
                startup.decisionModel.endpoint,
                startup.decisionModel.unixSocket,
                startup.decisionModel.token)
            : null;
    return apply(parsed, startup, trustedControlFile, fallback);
  }

  /**
   * Produces the next immutable snapshot with an atomically bumped {@link #generation} whenever
   * mode, outside-request policy, per-algorithm switches, cloud policy, or semantic config changes.
   * Rejects the entire update when {@code !trustedControlFile}.
   */
  public ControlSnapshot apply(
      ControlDocument.Parsed parsed,
      ControlSnapshot startup,
      boolean trustedControlFile,
      SemanticConfig.BootstrapInfo liveBootstrap) {
    if (!trustedControlFile || parsed == null) {
      return this;
    }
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
    SemanticConfig nextDecision =
        SemanticConfig.resolveManaged(
            parsed.decisionModel, startup.decisionModel, true, liveBootstrap);
    DeclarativeRuleEngine nextDeclarative =
        DeclarativeRuleEngine.fromControlAndPolicy(parsed.customRules, nextPolicyJson);
    boolean changed =
        nextMode != this.mode
            || nextHostOutside != this.hostOutsideRequestBlocks
            || nextPolicyPermitsOutside != this.policyPermitsOutsideBlock
            || !nextAlgorithms.equals(this.algorithms)
            || (nextPolicyJson == null ? this.rawPolicyJson != null : !nextPolicyJson.equals(this.rawPolicyJson))
            || !this.decisionModel.samePolicy(nextDecision)
            || !this.declarativeRules.sameRules(nextDeclarative);
    long nextGen = changed ? this.generation + 1L : this.generation;
    return new ControlSnapshot(
        nextMode,
        this.standalone,
        nextHostOutside,
        nextPolicyPermitsOutside,
        nextAlgorithms,
        nextRevision,
        nextPolicyJson,
        nextAgentId,
        nextDecision,
        nextDeclarative,
        nextGen);
  }

  /** Returns a copy with updated {@link #decisionModel} and atomically bumped {@link #generation}. */
  public ControlSnapshot withDecisionModel(SemanticConfig nextDecision) {
    SemanticConfig resolved = nextDecision == null ? SemanticConfig.DISABLED : nextDecision;
    boolean changed = !this.decisionModel.samePolicy(resolved);
    return new ControlSnapshot(
        this.mode,
        this.standalone,
        this.hostOutsideRequestBlocks,
        this.policyPermitsOutsideBlock,
        this.algorithms,
        this.revision,
        this.rawPolicyJson,
        this.agentId,
        resolved,
        this.declarativeRules,
        changed ? this.generation + 1L : this.generation);
  }

  /** Returns a copy carrying an explicit monotonic {@link #generation}. */
  public ControlSnapshot withGeneration(long nextGeneration) {
    return new ControlSnapshot(
        this.mode,
        this.standalone,
        this.hostOutsideRequestBlocks,
        this.policyPermitsOutsideBlock,
        this.algorithms,
        this.revision,
        this.rawPolicyJson,
        this.agentId,
        this.decisionModel,
        this.declarativeRules,
        nextGeneration);
  }
}
