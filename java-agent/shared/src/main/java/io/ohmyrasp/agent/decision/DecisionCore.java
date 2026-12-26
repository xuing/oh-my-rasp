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
 *   <li>Block scope ({@link OutsideRequest#scope}): with a request a finding may always block, without one the setting
 *       {@code outside_request} decides for all but {@link OutsideRequest#INTRINSIC} findings.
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
    public final boolean requiresExplicitRule;
    public final PolicyAction policyAction;
    /** Whether the detector itself produced a {@code block} action prior to policy evaluation. */
    public final boolean detectorBlocks;

    public Finding(String algorithm, boolean requiresExplicitRule, PolicyAction policyAction, boolean detectorBlocks) {
      this.algorithm = algorithm == null ? "" : algorithm;
      this.requiresExplicitRule = requiresExplicitRule;
      this.policyAction = policyAction == null ? PolicyAction.UNCONTROLLED : policyAction;
      this.detectorBlocks = detectorBlocks;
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
   * is on, and a policy {@code block} blocks. {@code MONITOR} says {@code monitor} of exactly what {@code BLOCK} would
   * have stopped, so that somebody can see what will happen before he changes the mode.
   */
  public static Decision decide(Finding finding, ControlSnapshot control, RequestEvidence evidence) {
    if (finding == null || control == null || evidence == null || evidence.ownIo
        || !control.detectionEnabled()
        || !control.isAlgorithmEnabled(finding.algorithm)
        || finding.policyAction == PolicyAction.IGNORE) {
      return Decision.suppress(OutsideRequest.CONTEXT);
    }

    int scope = OutsideRequest.scope(finding.algorithm);
    boolean blockScope = OutsideRequest.mayBlock(scope, evidence.inRequest, control.outsideRequestBlocks);
    if (scope == OutsideRequest.ALERT_ONLY && finding.policyAction == PolicyAction.BLOCK) {
      blockScope = true;
    }

    boolean enforces = control.mode == StartupSettings.Mode.BLOCK || control.mode == StartupSettings.Mode.MONITOR;
    boolean wantsBlock;
    if (finding.policyAction == PolicyAction.BLOCK) {
      wantsBlock = true;
    } else if (finding.policyAction == PolicyAction.LOG) {
      wantsBlock = false;
    } else {
      wantsBlock = finding.detectorBlocks || evidence.legacyBlockFlag || enforces;
    }
    if (evidence.forceBlockFlag && !finding.requiresExplicitRule) {
      wantsBlock = true;
    }
    if (!wantsBlock || !blockScope) {
      return Decision.log(scope);
    }
    return control.mode == StartupSettings.Mode.MONITOR ? Decision.monitor(scope) : Decision.block(scope);
  }
}
