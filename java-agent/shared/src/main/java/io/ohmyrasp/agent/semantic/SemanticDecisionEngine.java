package io.ohmyrasp.agent.semantic;

import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Shared semantic decision-model evaluation engine used by both the primary (JDK 21/25) and
 * backport (JDK 8/11/17) Java agents.
 *
 * <p>When {@link SemanticConfig#enabled} is {@code false} (the default), every hook returns {@link
 * Outcome#SKIPPED} after a single boolean check with zero allocations. Plain Java 8 with zero
 * {@code invokedynamic}.
 */
public final class SemanticDecisionEngine {
  public static final int VERDICT_SKIPPED = 0;
  public static final int VERDICT_ALLOW = 1;
  public static final int VERDICT_LOG = 2;
  public static final int VERDICT_BLOCK = 3;

  public static final String PHASE_SUSPICIOUS_MISS = "suspicious_miss";
  public static final String PHASE_ADJUDICATE_FINDING = "adjudicate_finding";

  private static final SemanticBrokerClient SHARED_CLIENT = new SemanticBrokerClient();

  /** Result of a semantic decision-model probe. */
  public static final class Outcome {
    public static final Outcome SKIPPED =
        new Outcome(VERDICT_SKIPPED, 0.0d, "", "", false, false, "skipped", Collections.<String>emptyList());

    public final int verdict;
    public final double probability;
    public final String provider;
    public final String model;
    public final boolean cached;
    public final boolean degraded;
    public final String reason;
    public final List<String> suspiciousSignals;

    public Outcome(
        int verdict,
        double probability,
        String provider,
        String model,
        boolean cached,
        boolean degraded,
        String reason,
        List<String> suspiciousSignals) {
      this.verdict = verdict;
      this.probability = probability;
      this.provider = provider == null ? "" : provider;
      this.model = model == null ? "" : model;
      this.cached = cached;
      this.degraded = degraded;
      this.reason = reason == null ? "" : reason;
      this.suspiciousSignals =
          suspiciousSignals == null ? Collections.<String>emptyList() : suspiciousSignals;
    }

    public boolean shouldEmit() {
      return verdict == VERDICT_LOG || verdict == VERDICT_BLOCK;
    }

    public boolean shouldBlock() {
      return verdict == VERDICT_BLOCK;
    }

    public String formattedProbability() {
      return String.format(Locale.ROOT, "%.3f", Double.valueOf(probability));
    }
  }

  private SemanticDecisionEngine() {}

  public static SemanticBrokerClient sharedClient() {
    return SHARED_CLIENT;
  }

  /** Evaluates a suspicious-miss hook call using the shared broker client. */
  public static Outcome evaluateSuspiciousMiss(
      SemanticConfig config,
      int hookIndex,
      String operation,
      String sinkPayload,
      SemanticContext.RequestInfo request,
      SemanticBrokerClient.OwnIoGuard ownIoGuard) {
    return evaluate(
        SHARED_CLIENT,
        config,
        hookIndex,
        operation,
        PHASE_SUSPICIOUS_MISS,
        sinkPayload,
        request,
        null,
        ownIoGuard);
  }

  /** Evaluates a second-opinion adjudication call for an already-matched deterministic finding. */
  public static Outcome adjudicateFinding(
      SemanticConfig config,
      int hookIndex,
      String operation,
      String sinkPayload,
      SemanticContext.RequestInfo request,
      SemanticContext.FindingInfo deterministicFinding,
      SemanticBrokerClient.OwnIoGuard ownIoGuard) {
    return evaluate(
        SHARED_CLIENT,
        config,
        hookIndex,
        operation,
        PHASE_ADJUDICATE_FINDING,
        sinkPayload,
        request,
        deterministicFinding,
        ownIoGuard);
  }

  /** Full evaluation pipeline with injectable {@link SemanticBrokerClient} for unit tests. */
  public static Outcome evaluate(
      SemanticBrokerClient client,
      SemanticConfig config,
      int hookIndex,
      String operation,
      String phase,
      String sinkPayload,
      SemanticContext.RequestInfo request,
      SemanticContext.FindingInfo deterministicFinding,
      SemanticBrokerClient.OwnIoGuard ownIoGuard) {
    // Fast path #1: single volatile-read check when disabled or hook not in whitelist.
    if (config == null || !config.enabled || !config.isHookEnabled(hookIndex)) {
      return Outcome.SKIPPED;
    }
    if (SemanticBrokerClient.inEvaluation()) {
      return Outcome.SKIPPED;
    }
    boolean isAdjudicate = PHASE_ADJUDICATE_FINDING.equals(phase);
    if (isAdjudicate) {
      if (!config.runsOnAdjudicateFindings()) {
        return Outcome.SKIPPED;
      }
    } else if (!config.runsOnSuspiciousMiss()) {
      return Outcome.SKIPPED;
    }

    String uri = request == null ? null : request.uri;
    if (!config.uriPermitted(uri)) {
      return Outcome.SKIPPED;
    }

    List<String> signals = null;
    if (!isAdjudicate) {
      String query = request == null ? null : request.query;
      signals =
          SuspiciousPrefilter.detect(
              hookIndex, sinkPayload, uri, query, request == null ? null : request.parameters);
      if (config.requireSuspicious && (signals == null || signals.isEmpty())) {
        return Outcome.SKIPPED;
      }
    }

    // Start the monotonic deadline at semantic admission BEFORE redaction, stack capture, and
    // JSON serialization so the entire business-thread budget is strictly bounded by timeoutMs.
    long started = System.nanoTime();
    long deadlineNanos = started + ((long) config.timeoutMs) * 1_000_000L;
    String json =
        SemanticContext.toJson(
            hookIndex,
            operation,
            isAdjudicate ? PHASE_ADJUDICATE_FINDING : PHASE_SUSPICIOUS_MISS,
            sinkPayload,
            signals,
            request,
            deterministicFinding);

    SemanticBrokerClient.BrokerResponse resp =
        client.evaluate(config, json, ownIoGuard, deadlineNanos);
    long elapsed = Math.max(0L, System.nanoTime() - started);

    Outcome outcome = classify(config, resp, signals);
    RuleTimer.record(
        SemanticConfig.ruleIdForHook(hookIndex), outcome.verdict == VERDICT_BLOCK, elapsed);
    return outcome;
  }

  private static Outcome classify(
      SemanticConfig config,
      SemanticBrokerClient.BrokerResponse resp,
      List<String> signals) {
    if (resp.ok
        && !resp.degraded
        && ("skipped".equals(resp.decision)
            || "disabled".equals(resp.reason)
            || "hook_not_enabled".equals(resp.reason))) {
      return Outcome.SKIPPED;
    }
    if (!resp.ok || resp.degraded) {
      if (config.failClosed) {
        return new Outcome(
            VERDICT_BLOCK,
            1.0d,
            resp.provider,
            resp.model,
            false,
            true,
            resp.reason.isEmpty() ? "fail_closed" : resp.reason,
            signals);
      }
      return new Outcome(
          VERDICT_ALLOW,
          0.0d,
          resp.provider,
          resp.model,
          false,
          true,
          resp.reason.isEmpty() ? "fail_open" : resp.reason,
          signals);
    }

    double p = resp.probability;
    int verdict;
    if (p >= config.blockThreshold) {
      verdict = VERDICT_BLOCK;
    } else if (p >= config.logThreshold) {
      verdict = VERDICT_LOG;
    } else {
      verdict = VERDICT_ALLOW;
    }
    return new Outcome(
        verdict, p, resp.provider, resp.model, resp.cached, false, resp.reason, signals);
  }
}
