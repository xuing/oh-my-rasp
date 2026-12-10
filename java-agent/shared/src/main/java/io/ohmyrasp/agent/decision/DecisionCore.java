package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.rules.RuleIds;

/**
 * Unified Java 8 enforcement decision core shared across the primary (JDK 21/25) and backport
 * (JDK 8/11/17) Java agents.
 *
 * <p>Precedence:
 * <ol>
 *   <li>Agent own I/O or {@code mode=off}: {@link Decision.Outcome#SUPPRESS}.
 *   <li>Per-algorithm switch ({@code algorithms} in {@code control.json}, matched by canonical ID
 *       or alias via {@link RuleIds#canonical(String)}): disabled -> {@link Decision.Outcome#SUPPRESS}
 *       before any policy or enforcement step.
 *   <li>Policy evaluation ({@link PolicyAction#IGNORE} or explicit-rule requirement without policy):
 *       {@link Decision.Outcome#SUPPRESS}.
 *   <li>Block scope ({@link OutsideRequest#scopeHere}): inside a request always may block; outside
 *       a request, {@link OutsideRequest#INTRINSIC} attack signatures always block in block mode,
 *       {@link OutsideRequest#REQUEST_ONLY} never blocks, and {@link OutsideRequest#CONTEXT}
 *       follows {@link ControlSnapshot#outsideRequestBlocks}.
 *   <li>Mode &amp; action resolution ({@code BLOCK} vs {@code MONITOR} vs {@code LOG}).
 * </ol>
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}.
 */
public final class DecisionCore {
  private DecisionCore() {}

  /** Outcome of explicit policy evaluation (if any) prior to enforcement. */
  public enum PolicyAction {
    /** No active policy controlled this finding; built-in mode and defaults decide. */
    UNCONTROLLED,
    /** Policy explicitly ignored or withheld this finding. */
    IGNORE,
    /** Policy matched this finding with action {@code log}. */
    LOG,
    /** Policy matched this finding with action {@code block}. */
    BLOCK
  }

  /** Normalized finding evidence supplied to {@link #decide}. */
  public static final class Finding {
    public final String algorithm;
    public final String decisionBasis;
    public final boolean requiresExplicitRule;
    public final PolicyAction policyAction;
    /** Whether the detector itself produced a {@code block} action prior to policy evaluation. */
    public final boolean detectorBlocks;

    public Finding(
        String algorithm,
        String decisionBasis,
        boolean requiresExplicitRule,
        PolicyAction policyAction) {
      this(algorithm, decisionBasis, requiresExplicitRule, policyAction, false);
    }

    public Finding(
        String algorithm,
        String decisionBasis,
        boolean requiresExplicitRule,
        PolicyAction policyAction,
        boolean detectorBlocks) {
      this.algorithm = algorithm == null ? "" : algorithm;
      this.decisionBasis = decisionBasis;
      this.requiresExplicitRule = requiresExplicitRule;
      this.policyAction = policyAction == null ? PolicyAction.UNCONTROLLED : policyAction;
      this.detectorBlocks = detectorBlocks;
    }

    public static Finding uncontrolled(String algorithm, String decisionBasis) {
      return new Finding(algorithm, decisionBasis, false, PolicyAction.UNCONTROLLED, false);
    }
  }

  /** Request and runtime context for one enforcement decision. */
  public static final class RequestEvidence {
    public final boolean inRequest;
    public final boolean ownIo;
    public final boolean legacyBlockFlag;
    public final boolean forceBlockFlag;
    /**
     * When true (primary line), an uncontrolled finding with {@code mode == null} and
     * {@code !legacyBlockFlag} stays {@code log}, while a policy {@code block} still blocks and a
     * downgraded block in {@code MONITOR} mode emits {@code monitor}. When false (backport lines),
     * {@code mode == null} blocks iff {@code standalone || legacyBlockFlag}, and non-blocking
     * findings emit {@code log}.
     */
    public final boolean primarySemantics;

    public RequestEvidence(
        boolean inRequest,
        boolean ownIo,
        boolean legacyBlockFlag,
        boolean forceBlockFlag,
        boolean primarySemantics) {
      this.inRequest = inRequest;
      this.ownIo = ownIo;
      this.legacyBlockFlag = legacyBlockFlag;
      this.forceBlockFlag = forceBlockFlag;
      this.primarySemantics = primarySemantics;
    }

    public static RequestEvidence forPrimary(
        boolean inRequest, boolean ownIo, boolean legacyBlockFlag, boolean forceBlockFlag) {
      return new RequestEvidence(inRequest, ownIo, legacyBlockFlag, forceBlockFlag, true);
    }

    public static RequestEvidence forBackport(
        boolean inRequest, boolean ownIo, boolean legacyBlockFlag) {
      return new RequestEvidence(inRequest, ownIo, legacyBlockFlag, false, false);
    }
  }

  /**
   * Resolves a basis-specific canonical primary rule ID for multi-category backport umbrella rules
   * (currently {@code command_execution_exploit_primitive}), or {@code null} when the algorithm ID
   * itself is already 1-to-1. This keeps disabling {@code command_common=false} from suppressing
   * unrelated Spring remote init, Solr listener, expression, or deserialization findings.
   */
  public static String basisSpecificAlgorithm(String algorithm, String decisionBasis) {
    if (algorithm == null || decisionBasis == null) {
      return null;
    }
    String family = OutsideRequest.family(algorithm);
    if (!"command_execution_exploit_primitive".equals(family)) {
      return null;
    }
    if ("command_arguments".equals(decisionBasis)) {
      return "command_common";
    }
    if ("remote_bean_init_dispatch".equals(decisionBasis)) {
      return "command_spring_remote_init";
    }
    if ("configured_listener".equals(decisionBasis)) {
      return "command_config_listener";
    }
    if ("expression_evaluation".equals(decisionBasis)) {
      return "expression_runtime";
    }
    if ("script_evaluation".equals(decisionBasis) || "search_script_evaluation".equals(decisionBasis)) {
      return "expression_groovy";
    }
    if ("object_deserialization".equals(decisionBasis)) {
      return "deserialization_blacklist";
    }
    if ("xml_deserialization".equals(decisionBasis)) {
      return "deserialization_polymorphic_type";
    }
    if ("database_stack".equals(decisionBasis)) {
      return "sql_h2_code_execution";
    }
    return null;
  }

  /**
   * Whether {@code (algorithm, decisionBasis)} is enabled under {@code control}: checks the
   * emitted rule's own switch and, for multi-category umbrella rules, its basis-specific primary
   * rule switch.
   */
  public static boolean isAlgorithmEnabled(
      ControlSnapshot control, String algorithm, String decisionBasis) {
    if (control == null) {
      return true;
    }
    if (!control.isAlgorithmEnabled(algorithm)) {
      return false;
    }
    String specific = basisSpecificAlgorithm(algorithm, decisionBasis);
    return specific == null || control.isAlgorithmEnabled(specific);
  }

  /** Computes the enforcement decision for {@code finding} under {@code control} and {@code evidence}. */
  public static Decision decide(Finding finding, ControlSnapshot control, RequestEvidence evidence) {
    if (finding == null || control == null || evidence == null || evidence.ownIo) {
      return Decision.suppress("", OutsideRequest.CONTEXT);
    }
    String specific = basisSpecificAlgorithm(finding.algorithm, finding.decisionBasis);
    String canonical = RuleIds.canonical(specific != null ? specific : finding.algorithm);
    if (!control.detectionEnabled()) {
      return Decision.suppress(canonical, OutsideRequest.CONTEXT);
    }
    if (!isAlgorithmEnabled(control, finding.algorithm, finding.decisionBasis)) {
      return Decision.suppress(canonical, OutsideRequest.CONTEXT);
    }
    if (finding.policyAction == PolicyAction.IGNORE) {
      return Decision.suppress(canonical, OutsideRequest.CONTEXT);
    }

    String family = OutsideRequest.family(finding.algorithm);
    int scope = OutsideRequest.scopeHere(family, finding.decisionBasis, evidence.inRequest);
    boolean blockScope = OutsideRequest.mayBlock(scope, evidence.inRequest, control.outsideRequestBlocks);

    if (evidence.primarySemantics) {
      if (scope == OutsideRequest.ALERT_ONLY && finding.policyAction == PolicyAction.BLOCK) {
        blockScope = true;
      }
      boolean wantsBlock;
      if (finding.policyAction == PolicyAction.BLOCK) {
        wantsBlock = true;
      } else if (finding.policyAction == PolicyAction.LOG) {
        wantsBlock = false;
      } else {
        wantsBlock =
            finding.detectorBlocks
                || ((evidence.legacyBlockFlag || control.mode == StartupSettings.Mode.BLOCK)
                    && blockScope);
      }
      if (evidence.forceBlockFlag && blockScope && !finding.requiresExplicitRule) {
        wantsBlock = true;
      }
      boolean blockingAllowed =
          control.mode == null || control.mode == StartupSettings.Mode.BLOCK;
      if (blockingAllowed && wantsBlock && blockScope) {
        return Decision.block(canonical, scope);
      }
      if (wantsBlock && control.mode == StartupSettings.Mode.MONITOR) {
        return Decision.monitor(canonical, scope);
      }
      return Decision.log(canonical, scope);
    }

    boolean blockingAllowed = control.blockingAllowed(evidence.legacyBlockFlag);
    if (blockingAllowed && blockScope) {
      return Decision.block(canonical, scope);
    }
    return Decision.log(canonical, scope);
  }
}
