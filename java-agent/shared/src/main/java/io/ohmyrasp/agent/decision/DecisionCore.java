package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.rules.RuleIds;

/**
 * Decides what happens to one finding: it is suppressed, logged, reported as {@code monitor}, or blocked.
 *
 * <p>Precedence:
 * <ol>
 *   <li>Agent own I/O or {@code mode=off}: {@link Decision.Outcome#SUPPRESS}.
 *   <li>Per-algorithm switch ({@code algorithms} in {@code control.json}, matched by canonical ID
 *       or alias via {@link RuleIds#canonical(String)}): disabled -> {@link Decision.Outcome#SUPPRESS}
 *       before any policy or enforcement step.
 *   <li>Policy evaluation: {@link PolicyAction#IGNORE}, which a finding that needs an explicit policy rule also
 *       carries when none selects it: {@link Decision.Outcome#SUPPRESS}.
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

    private RequestEvidence(
        boolean inRequest, boolean ownIo, boolean legacyBlockFlag, boolean forceBlockFlag) {
      this.inRequest = inRequest;
      this.ownIo = ownIo;
      this.legacyBlockFlag = legacyBlockFlag;
      this.forceBlockFlag = forceBlockFlag;
    }

    public static RequestEvidence forPrimary(
        boolean inRequest, boolean ownIo, boolean legacyBlockFlag, boolean forceBlockFlag) {
      return new RequestEvidence(inRequest, ownIo, legacyBlockFlag, forceBlockFlag);
    }
  }

  /**
   * Computes the enforcement decision for {@code finding} under {@code control} and {@code evidence}.
   *
   * <p>With no mode set, a finding that no policy controls blocks only when its detector asked for it or a block flag
   * is on, and a policy {@code block} blocks. In {@code MONITOR} mode a block asked for by the policy, the detector or
   * a flag is reported as {@code monitor}; any other finding is logged.
   */
  public static Decision decide(Finding finding, ControlSnapshot control, RequestEvidence evidence) {
    if (finding == null || control == null || evidence == null || evidence.ownIo
        || !control.detectionEnabled()
        || !control.isAlgorithmEnabled(finding.algorithm)
        || finding.policyAction == PolicyAction.IGNORE) {
      return Decision.suppress(OutsideRequest.CONTEXT);
    }

    String family = OutsideRequest.family(finding.algorithm);
    int scope = OutsideRequest.scopeHere(family, finding.decisionBasis, evidence.inRequest);
    boolean blockScope = OutsideRequest.mayBlock(scope, evidence.inRequest, control.outsideRequestBlocks);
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
    boolean blockingAllowed = control.mode == null || control.mode == StartupSettings.Mode.BLOCK;
    if (blockingAllowed && wantsBlock && blockScope) {
      return Decision.block(scope);
    }
    if (wantsBlock && control.mode == StartupSettings.Mode.MONITOR) {
      return Decision.monitor(scope);
    }
    return Decision.log(scope);
  }
}
