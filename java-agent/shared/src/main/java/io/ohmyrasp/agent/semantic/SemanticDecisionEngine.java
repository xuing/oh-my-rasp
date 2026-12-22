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
  /** Daemon accepted non-blocking async observation (`202`) and owns event publication. */
  public static final int VERDICT_OBSERVED = 4;

  public static final String PHASE_SUSPICIOUS_MISS = "suspicious_miss";
  public static final String PHASE_ADJUDICATE_FINDING = "adjudicate_finding";

  private static final SemanticBrokerClient SHARED_CLIENT = new SemanticBrokerClient();

  /** Result of a semantic decision-model probe. */
  public static final class Outcome {
    public static final Outcome SKIPPED =
        new Outcome(VERDICT_SKIPPED, 0.0d, "", "", false, false, "skipped", Collections.<String>emptyList());
    public static final Outcome OBSERVED =
        new Outcome(VERDICT_OBSERVED, 0.0d, "", "", false, false, "observed_async", Collections.<String>emptyList());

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
        null,
        ownIoGuard,
        true,
        null,
        0L);
  }

  /**
   * Evaluates a suspicious-miss hook call with per-request breadcrumbs/budget and automatic
   * non-blocking {@code POST /api/decision/observe} routing when {@code !canBlock}.
   */
  public static Outcome evaluateSuspiciousMiss(
      SemanticConfig config,
      int hookIndex,
      String operation,
      String sinkPayload,
      SemanticContext.RequestInfo request,
      String remoteAddr,
      SemanticBrokerClient.OwnIoGuard ownIoGuard,
      boolean canBlock,
      SemanticRequestTrace trace,
      long stateGeneration) {
    return evaluate(
        SHARED_CLIENT,
        config,
        hookIndex,
        operation,
        PHASE_SUSPICIOUS_MISS,
        sinkPayload,
        request,
        remoteAddr,
        null,
        ownIoGuard,
        canBlock,
        trace,
        stateGeneration);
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
        null,
        deterministicFinding,
        ownIoGuard,
        true,
        null,
        0L);
  }

  /** Evaluates adjudication with per-request breadcrumbs/budget and async observe when non-blocking. */
  public static Outcome adjudicateFinding(
      SemanticConfig config,
      int hookIndex,
      String operation,
      String sinkPayload,
      SemanticContext.RequestInfo request,
      String remoteAddr,
      SemanticContext.FindingInfo deterministicFinding,
      SemanticBrokerClient.OwnIoGuard ownIoGuard,
      boolean canBlock,
      SemanticRequestTrace trace,
      long stateGeneration) {
    return evaluate(
        SHARED_CLIENT,
        config,
        hookIndex,
        operation,
        PHASE_ADJUDICATE_FINDING,
        sinkPayload,
        request,
        remoteAddr,
        deterministicFinding,
        ownIoGuard,
        canBlock,
        trace,
        stateGeneration);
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
    return evaluate(
        client,
        config,
        hookIndex,
        operation,
        phase,
        sinkPayload,
        request,
        null,
        deterministicFinding,
        ownIoGuard,
        true,
        null,
        0L);
  }

  /**
   * Full evaluation pipeline supporting per-request breadcrumbs, per-request sink-reserved call
   * budget + observation dedup, and non-blocking {@code POST /api/decision/observe} routing when
   * the caller has established that the hook cannot block ({@code !canBlock}). Only an observation carries
   * {@code remoteAddr}, the peer of the request, for the event the daemon writes.
   */
  public static Outcome evaluate(
      SemanticBrokerClient client,
      SemanticConfig config,
      int hookIndex,
      String operation,
      String phase,
      String sinkPayload,
      SemanticContext.RequestInfo request,
      String remoteAddr,
      SemanticContext.FindingInfo deterministicFinding,
      SemanticBrokerClient.OwnIoGuard ownIoGuard,
      boolean canBlock,
      SemanticRequestTrace trace,
      long stateGeneration) {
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

    // Charge per-request budget, replay prior semantic blocks, and check accepted observation
    // deduplication BEFORE expensive serialization/redaction.
    long blockFp = 0L;
    long observeFp = 0L;
    if (trace != null) {
      blockFp = trace.blockFingerprint(hookIndex, operation, sinkPayload);
      observeFp =
          canBlock
              ? 0L
              : trace.observeFingerprint(stateGeneration, hookIndex, operation, sinkPayload);
      int admit = trace.checkAndAdmit(stateGeneration, hookIndex, blockFp, observeFp, canBlock);
      if (admit == SemanticRequestTrace.ADMIT_PRIOR_BLOCK) {
        trace.recordBreadcrumb(
            stateGeneration, hookIndex, operation, SemanticRequestTrace.VERDICT_BLOCK, signals);
        return new Outcome(
            VERDICT_BLOCK, 1.0d, "", "", true, false, "prior_request_block", signals);
      }
      if (admit == SemanticRequestTrace.ADMIT_DEDUP_OBSERVE) {
        return Outcome.SKIPPED;
      }
      if (admit == SemanticRequestTrace.ADMIT_BUDGET_EXHAUSTED) {
        trace.recordBreadcrumb(
            stateGeneration, hookIndex, operation, SemanticRequestTrace.VERDICT_MISS, signals);
        // Never silently weaken enforcement under fail_mode=closed when a blocking suspicious-miss
        // hits the per-request semantic evaluation budget. Adjudication safely returns SKIPPED
        // so the deterministic finding retains its original block decision.
        if (canBlock && !isAdjudicate && config.failClosed) {
          return new Outcome(
              VERDICT_BLOCK,
              1.0d,
              "",
              "",
              false,
              true,
              "request_budget_exhausted",
              signals);
        }
        return Outcome.SKIPPED;
      }
    }

    // Capture preceding breadcrumbs BEFORE invoking the broker.
    SemanticRequestTrace.Breadcrumb[] chain =
        trace != null ? trace.snapshot(stateGeneration) : null;

    // Start ONE monotonic deadline BEFORE guarded preparation (ID generation, timestamp, stack
    // capture, redaction, JSON serialization, and network I/O) and hold IN_EVAL + ownIoGuard
    // across the entire critical section so first-use provider initialization never re-enters hooks.
    long started = System.nanoTime();
    long effectiveCapMs =
        canBlock
            ? (long) config.timeoutMs
            : Math.min((long) config.timeoutMs, (long) SemanticBrokerClient.OBSERVE_ADMISSION_MAX_MS);
    long deadlineNanos = started + effectiveCapMs * 1_000_000L;

    boolean enteredEval = SemanticBrokerClient.enterEvaluation();
    if (!enteredEval) {
      return Outcome.SKIPPED;
    }
    boolean enteredOwnIo = ownIoGuard != null && ownIoGuard.enter();
    try {
      if (!canBlock) {
        String obsId = SemanticBrokerClient.nextObservationId();
        String observedAt = formatUtcIso(System.currentTimeMillis());
        int reqSeq = trace != null ? trace.nextRequestSeq(stateGeneration) : 0;
        String json =
            SemanticContext.toJson(
                hookIndex,
                operation,
                isAdjudicate ? PHASE_ADJUDICATE_FINDING : PHASE_SUSPICIOUS_MISS,
                sinkPayload,
                signals,
                request,
                deterministicFinding,
                chain,
                obsId,
                observedAt,
                reqSeq,
                remoteAddr);
        int obsStatus = client.observeGuarded(config, json, obsId, deadlineNanos);
        long elapsed = Math.max(0L, System.nanoTime() - started);
        RuleTimer.record(SemanticConfig.ruleIdForHook(hookIndex), false, elapsed);
        if (obsStatus == SemanticBrokerClient.OBSERVE_ACCEPTED) {
          if (trace != null) {
            trace.recordBreadcrumb(
                stateGeneration,
                hookIndex,
                operation,
                SemanticRequestTrace.VERDICT_OBSERVE,
                signals,
                reqSeq);
            // Commit the post-breadcrumb chain fingerprint so immediate identical repeats
            // deduplicate cleanly while any intervening distinct sink evolution still observes.
            long postObserveFp =
                trace.observeFingerprint(stateGeneration, hookIndex, operation, sinkPayload);
            trace.commitObservedFingerprint(stateGeneration, postObserveFp);
          }
          return Outcome.OBSERVED;
        }
        return Outcome.SKIPPED;
      }

      String json =
          SemanticContext.toJson(
              hookIndex,
              operation,
              isAdjudicate ? PHASE_ADJUDICATE_FINDING : PHASE_SUSPICIOUS_MISS,
              sinkPayload,
              signals,
              request,
              deterministicFinding,
              chain,
              null,
              null,
              0,
              null);

      SemanticBrokerClient.BrokerResponse resp =
          client.evaluateGuarded(config, json, deadlineNanos);
      long elapsed = Math.max(0L, System.nanoTime() - started);

      Outcome outcome = classify(config, resp, signals);
      if (trace != null) {
        if (outcome.verdict == VERDICT_BLOCK) {
          trace.recordBlockedFingerprint(stateGeneration, blockFp);
        }
        byte crumbVerdict =
            outcome.verdict == VERDICT_BLOCK
                ? SemanticRequestTrace.VERDICT_BLOCK
                : (outcome.verdict == VERDICT_LOG
                    ? SemanticRequestTrace.VERDICT_LOG
                    : SemanticRequestTrace.VERDICT_MISS);
        trace.recordBreadcrumb(stateGeneration, hookIndex, operation, crumbVerdict, signals);
      }
      RuleTimer.record(
          SemanticConfig.ruleIdForHook(hookIndex), outcome.verdict == VERDICT_BLOCK, elapsed);
      return outcome;
    } finally {
      if (ownIoGuard != null) {
        ownIoGuard.exit(enteredOwnIo);
      }
      SemanticBrokerClient.exitEvaluation(enteredEval);
    }
  }

  /**
   * Pure zero-I/O UTC RFC-3339 formatter ({@code yyyy-MM-dd'T'HH:mm:ss.SSS'Z'}) using Hinnant's
   * Gregorian civil-from-days integer arithmetic. Avoids {@code TimeZone}/{@code SimpleDateFormat}
   * filesystem reads and locale initialization inside RASP hooks.
   */
  static String formatUtcIso(long epochMillis) {
    long totalSeconds = epochMillis / 1000L;
    int millis = (int) (epochMillis % 1000L);
    if (millis < 0) {
      millis += 1000;
      totalSeconds--;
    }
    long days = totalSeconds / 86400L;
    int secOfDay = (int) (totalSeconds % 86400L);
    if (secOfDay < 0) {
      secOfDay += 86400;
      days--;
    }
    long z = days + 719468L;
    long era = (z >= 0L ? z : z - 146096L) / 146097L;
    long doe = z - era * 146097L;
    long yoe = (doe - doe / 1460L + doe / 36524L - doe / 146096L) / 365L;
    long year = yoe + era * 400L;
    long doy = doe - (365L * yoe + yoe / 4L - yoe / 100L);
    long mp = (5L * doy + 2L) / 153L;
    int day = (int) (doy - (153L * mp + 2L) / 5L + 1L);
    int month = (int) (mp < 10L ? mp + 3L : mp - 9L);
    if (month <= 2) {
      year++;
    }
    int hour = secOfDay / 3600;
    int rem = secOfDay % 3600;
    int minute = rem / 60;
    int second = rem % 60;
    int y = (int) (year < 0L ? 0L : (year > 9999L ? 9999L : year));
    char[] out = new char[24];
    out[0] = (char) ('0' + (y / 1000) % 10);
    out[1] = (char) ('0' + (y / 100) % 10);
    out[2] = (char) ('0' + (y / 10) % 10);
    out[3] = (char) ('0' + y % 10);
    out[4] = '-';
    out[5] = (char) ('0' + (month / 10) % 10);
    out[6] = (char) ('0' + month % 10);
    out[7] = '-';
    out[8] = (char) ('0' + (day / 10) % 10);
    out[9] = (char) ('0' + day % 10);
    out[10] = 'T';
    out[11] = (char) ('0' + (hour / 10) % 10);
    out[12] = (char) ('0' + hour % 10);
    out[13] = ':';
    out[14] = (char) ('0' + (minute / 10) % 10);
    out[15] = (char) ('0' + minute % 10);
    out[16] = ':';
    out[17] = (char) ('0' + (second / 10) % 10);
    out[18] = (char) ('0' + second % 10);
    out[19] = '.';
    out[20] = (char) ('0' + (millis / 100) % 10);
    out[21] = (char) ('0' + (millis / 10) % 10);
    out[22] = (char) ('0' + millis % 10);
    out[23] = 'Z';
    return new String(out);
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
