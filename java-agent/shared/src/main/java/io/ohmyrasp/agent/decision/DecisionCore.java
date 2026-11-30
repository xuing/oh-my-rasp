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

    public Finding(
        String algorithm,
        String decisionBasis,
        boolean requiresExplicitRule,
        PolicyAction policyAction) {
      this.algorithm = algorithm == null ? "" : algorithm;
      this.decisionBasis = decisionBasis;
      this.requiresExplicitRule = requiresExplicitRule;
      this.policyAction = policyAction == null ? PolicyAction.UNCONTROLLED : policyAction;
    }

    public static Finding uncontrolled(String algorithm, String decisionBasis) {
      return new Finding(algorithm, decisionBasis, false, PolicyAction.UNCONTROLLED);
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

  /** Computes the enforcement decision for {@code finding} under {@code control} and {@code evidence}. */
  public static Decision decide(Finding finding, ControlSnapshot control, RequestEvidence evidence) {
    if (finding == null || control == null || evidence == null || evidence.ownIo) {
      return Decision.suppress("", OutsideRequest.CONTEXT);
    }
    String canonical = RuleIds.canonical(finding.algorithm);
    if (!control.detectionEnabled()) {
      return Decision.suppress(canonical, OutsideRequest.CONTEXT);
    }
    if (!control.isAlgorithmEnabled(finding.algorithm)) {
      return Decision.suppress(canonical, OutsideRequest.CONTEXT);
    }
    if (finding.policyAction == PolicyAction.IGNORE) {
      return Decision.suppress(canonical, OutsideRequest.CONTEXT);
    }

    String family = OutsideRequest.family(finding.algorithm);
    int scope = OutsideRequest.scopeHere(family, finding.decisionBasis, evidence.inRequest);
    boolean blockScope = OutsideRequest.mayBlock(scope, evidence.inRequest, control.outsideRequestBlocks);

    if (evidence.primarySemantics) {
      boolean wantsBlock;
      if (finding.policyAction == PolicyAction.BLOCK) {
        wantsBlock = true;
      } else if (finding.policyAction == PolicyAction.LOG) {
        wantsBlock = false;
      } else {
        wantsBlock =
            (evidence.legacyBlockFlag || control.mode == StartupSettings.Mode.BLOCK) && blockScope;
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
