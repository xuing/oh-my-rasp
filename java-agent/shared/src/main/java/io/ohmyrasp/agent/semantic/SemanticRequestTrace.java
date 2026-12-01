package io.ohmyrasp.agent.semantic;

import java.util.List;

/**
 * Lazily allocated, bounded per-request semantic breadcrumb ring buffer and evaluation budget
 * anchored on {@link io.ohmyrasp.agent.http.ServletDispatchScope}.
 *
 * <p>Design invariants:
 *
 * <ul>
 *   <li>Allocated ONLY when semantic probing is enabled inside an active servlet dispatch, and
 *       cleaned up automatically when the outermost dispatch exits (zero ThreadLocal leaks on
 *       pooled threads and exact nested-dispatch isolation, including same-object redispatches).
 *   <li>Stores ONLY bounded structural metadata (hook ordinal, operation label, verdict code,
 *       signal tag summary, repeat count, and request-local sequence) — NEVER raw filenames,
 *       commands, parameter maps, stack traces, or servlet objects.
 *   <li>Coalesces consecutive identical {@code (hook, operation, verdict)} observations so noisy
 *       loops never evict earlier distinct attack-chain stages (e.g. {@code fileupload -> readfile
 *       -> command}).
 *   <li>Enforces a per-request semantic call budget ({@value #MAX_EVALS_PER_REQUEST} total,
 *       {@value #MAX_EVALS_PER_HOOK} per hook family) while retaining prior semantic {@code BLOCK}
 *       fingerprints so enforceable retries never bypass enforcement even after budget exhaustion.
 *   <li>Deduplicates identical non-blocking observations ONLY after authenticated {@code 202}
 *       acceptance and includes the current chain digest in the dedup key so chain evolution is
 *       never suppressed.
 *   <li>Resets automatically whenever the agent's atomic policy generation changes mid-request so
 *       stale observations from an earlier policy never cross into a new policy.
 * </ul>
 *
 * <p>Plain Java 8, primitive arrays, zero {@code invokedynamic}, preload-safe {@code <clinit>}.
 */
public final class SemanticRequestTrace {
  public static final int CAPACITY = 8;
  public static final int MAX_EVALS_PER_REQUEST = 4;
  public static final int MAX_EVALS_PER_HOOK = 2;
  private static final int MAX_REPEAT_COUNT = 999;
  private static final int MAX_OBSERVED_FINGERPRINTS = 8;
  private static final int MAX_BLOCKED_FINGERPRINTS = MAX_EVALS_PER_REQUEST;

  public static final int ADMIT_OK = 0;
  public static final int ADMIT_PRIOR_BLOCK = 1;
  public static final int ADMIT_DEDUP_OBSERVE = 2;
  public static final int ADMIT_BUDGET_EXHAUSTED = 3;

  public static final byte VERDICT_MISS = 0;
  public static final byte VERDICT_LOG = 1;
  public static final byte VERDICT_BLOCK = 2;
  public static final byte VERDICT_OBSERVE = 3;

  /** Immutable preceding-sink summary serialized as one element of {@code request_chain}. */
  public static final class Breadcrumb {
    public final int seq;
    public final int hookIndex;
    public final String operation;
    public final byte verdict;
    public final int repeatCount;
    public final String signalCsv;

    Breadcrumb(
        int seq, int hookIndex, String operation, byte verdict, int repeatCount, String signalCsv) {
      this.seq = seq;
      this.hookIndex = hookIndex;
      this.operation = operation;
      this.verdict = verdict;
      this.repeatCount = repeatCount;
      this.signalCsv = signalCsv;
    }

    public String verdictName() {
      if (verdict == VERDICT_BLOCK) {
        return "block";
      }
      if (verdict == VERDICT_LOG) {
        return "log";
      }
      if (verdict == VERDICT_OBSERVE) {
        return "observe";
      }
      return "miss";
    }
  }

  private static final Breadcrumb[] EMPTY_BREADCRUMBS = new Breadcrumb[0];

  private long policyGeneration;
  private final int[] hooks = new int[CAPACITY];
  private final String[] operations = new String[CAPACITY];
  private final byte[] verdicts = new byte[CAPACITY];
  private final int[] repeatCounts = new int[CAPACITY];
  private final int[] seqs = new int[CAPACITY];
  private final String[] signalCsvs = new String[CAPACITY];
  private int head;
  private int count;
  private int nextSeq;

  private int totalEvals;
  private final byte[] evalsByHook = new byte[SemanticConfig.HOOK_COUNT];
  private final long[] observedFingerprints = new long[MAX_OBSERVED_FINGERPRINTS];
  private int observedCount;
  private final long[] blockedFingerprints = new long[MAX_BLOCKED_FINGERPRINTS];
  private int blockedCount;

  public SemanticRequestTrace(long policyGeneration) {
    this.policyGeneration = policyGeneration;
  }

  /** Clears retained history and counters if the runtime policy generation changed mid-request. */
  public void ensureGeneration(long currentGeneration) {
    if (this.policyGeneration == currentGeneration) {
      return;
    }
    this.policyGeneration = currentGeneration;
    this.head = 0;
    this.count = 0;
    this.nextSeq = 0;
    this.totalEvals = 0;
    this.observedCount = 0;
    this.blockedCount = 0;
    for (int i = 0; i < CAPACITY; i++) {
      hooks[i] = 0;
      operations[i] = null;
      verdicts[i] = 0;
      repeatCounts[i] = 0;
      seqs[i] = 0;
      signalCsvs[i] = null;
    }
    for (int i = 0; i < evalsByHook.length; i++) {
      evalsByHook[i] = 0;
    }
  }

  /** Computes the payload fingerprint bound to the current chain state for observation dedup. */
  public long observeFingerprint(
      long currentGeneration, int hookIndex, String operation, String sinkPayload) {
    ensureGeneration(currentGeneration);
    long base = fingerprint(hookIndex, operation, sinkPayload);
    return mixLong(base, chainDigest());
  }

  /** Computes the payload fingerprint used to retain prior semantic {@code BLOCK} verdicts. */
  public long blockFingerprint(int hookIndex, String operation, String sinkPayload) {
    return fingerprint(hookIndex, operation, sinkPayload);
  }

  /**
   * Checks prior-block replay, observation deduplication (over accepted observations + current
   * chain state), and per-request call budget BEFORE expensive payload serialization.
   *
   * <p>Does NOT commit the observation dedup fingerprint until {@link #commitObservedFingerprint}
   * is invoked after authenticated {@code 202} acceptance.
   */
  public int checkAndAdmit(
      long currentGeneration,
      int hookIndex,
      long blockFp,
      long observeFp,
      boolean canBlock) {
    ensureGeneration(currentGeneration);
    if (hookIndex < 0 || hookIndex >= SemanticConfig.HOOK_COUNT) {
      return ADMIT_BUDGET_EXHAUSTED;
    }
    if (canBlock) {
      for (int i = 0; i < blockedCount; i++) {
        if (blockedFingerprints[i] == blockFp) {
          return ADMIT_PRIOR_BLOCK;
        }
      }
    } else {
      for (int i = 0; i < observedCount; i++) {
        if (observedFingerprints[i] == observeFp) {
          return ADMIT_DEDUP_OBSERVE;
        }
      }
    }
    if (totalEvals >= MAX_EVALS_PER_REQUEST) {
      return ADMIT_BUDGET_EXHAUSTED;
    }
    if ((evalsByHook[hookIndex] & 0xFF) >= MAX_EVALS_PER_HOOK) {
      return ADMIT_BUDGET_EXHAUSTED;
    }
    totalEvals++;
    evalsByHook[hookIndex] = (byte) ((evalsByHook[hookIndex] & 0xFF) + 1);
    return ADMIT_OK;
  }

  /** Commits an observation fingerprint ONLY after authenticated {@code 202} broker acceptance. */
  public void commitObservedFingerprint(long currentGeneration, long observeFp) {
    ensureGeneration(currentGeneration);
    for (int i = 0; i < observedCount; i++) {
      if (observedFingerprints[i] == observeFp) {
        return;
      }
    }
    if (observedCount < MAX_OBSERVED_FINGERPRINTS) {
      observedFingerprints[observedCount++] = observeFp;
    }
  }

  /** Records a semantic {@code BLOCK} fingerprint so retries cannot bypass enforcement. */
  public void recordBlockedFingerprint(long currentGeneration, long blockFp) {
    ensureGeneration(currentGeneration);
    for (int i = 0; i < blockedCount; i++) {
      if (blockedFingerprints[i] == blockFp) {
        return;
      }
    }
    if (blockedCount < MAX_BLOCKED_FINGERPRINTS) {
      blockedFingerprints[blockedCount++] = blockFp;
    }
  }

  /** Returns the next monotonic request-local sequence number for correlation envelopes. */
  public int nextRequestSeq(long currentGeneration) {
    ensureGeneration(currentGeneration);
    return ++nextSeq;
  }

  /**
   * Records a lightweight structural breadcrumb in the fixed ring buffer, coalescing adjacent
   * identical {@code (hookIndex, operation, verdict)} observations.
   */
  public void recordBreadcrumb(
      long currentGeneration,
      int hookIndex,
      String operation,
      byte verdict,
      List<String> signals) {
    recordBreadcrumb(currentGeneration, hookIndex, operation, verdict, signals, 0);
  }

  /**
   * Records a breadcrumb using {@code explicitSeq} when positive (aligning observe envelope and
   * breadcrumb sequence numbers), or allocating a fresh sequence number when {@code <= 0}.
   */
  public void recordBreadcrumb(
      long currentGeneration,
      int hookIndex,
      String operation,
      byte verdict,
      List<String> signals,
      int explicitSeq) {
    ensureGeneration(currentGeneration);
    if (hookIndex < 0 || hookIndex >= SemanticConfig.HOOK_COUNT) {
      return;
    }
    String cleanOp = boundLabel(operation, 64);
    String sigCsv = joinSignals(signals);
    if (count > 0) {
      int lastIdx = (head + count - 1) % CAPACITY;
      if (hooks[lastIdx] == hookIndex
          && verdicts[lastIdx] == verdict
          && cleanOp.equals(operations[lastIdx])) {
        if (repeatCounts[lastIdx] < MAX_REPEAT_COUNT) {
          repeatCounts[lastIdx]++;
        }
        if (signalCsvs[lastIdx] == null || signalCsvs[lastIdx].isEmpty()) {
          signalCsvs[lastIdx] = sigCsv;
        }
        return;
      }
    }
    int slot;
    if (count < CAPACITY) {
      slot = (head + count) % CAPACITY;
      count++;
    } else {
      slot = head;
      head = (head + 1) % CAPACITY;
    }
    hooks[slot] = hookIndex;
    operations[slot] = cleanOp;
    verdicts[slot] = verdict;
    repeatCounts[slot] = 1;
    seqs[slot] = explicitSeq > 0 ? explicitSeq : ++nextSeq;
    signalCsvs[slot] = sigCsv;
  }

  /** Returns an immutable chronological snapshot of preceding observations on this request. */
  public Breadcrumb[] snapshot(long currentGeneration) {
    ensureGeneration(currentGeneration);
    if (count == 0) {
      return EMPTY_BREADCRUMBS;
    }
    Breadcrumb[] out = new Breadcrumb[count];
    for (int i = 0; i < count; i++) {
      int idx = (head + i) % CAPACITY;
      out[i] =
          new Breadcrumb(
              seqs[idx],
              hooks[idx],
              operations[idx],
              verdicts[idx],
              repeatCounts[idx],
              signalCsvs[idx]);
    }
    return out;
  }

  public int totalEvaluationsUsed() {
    return totalEvals;
  }

  public int breadcrumbCount() {
    return count;
  }

  /** Allocation-free 64-bit digest of the current breadcrumb sequence (for dedup sensitivity). */
  long chainDigest() {
    long h = 0xcbf29ce484222325L;
    h = mixLong(h, count);
    for (int i = 0; i < count; i++) {
      int idx = (head + i) % CAPACITY;
      h = (h ^ (hooks[idx] & 0xFFL)) * 0x100000001b3L;
      h = (h ^ (verdicts[idx] & 0xFFL)) * 0x100000001b3L;
      h = mixString(h, operations[idx], 64);
    }
    return h;
  }

  /** Fast allocation-free 64-bit FNV-1a fingerprint over {@code (hookIndex, operation, sink)}. */
  static long fingerprint(int hookIndex, String operation, String sinkPayload) {
    long h = 0xcbf29ce484222325L;
    h = (h ^ (hookIndex & 0xFFL)) * 0x100000001b3L;
    h = mixString(h, operation, 128);
    h = (h ^ 0x1fL) * 0x100000001b3L;
    h = mixString(h, sinkPayload, 2048);
    return h;
  }

  private static long mixLong(long h, long value) {
    for (int shift = 0; shift < 64; shift += 8) {
      h = (h ^ ((value >>> shift) & 0xFFL)) * 0x100000001b3L;
    }
    return h;
  }

  private static long mixString(long h, String s, int maxChars) {
    if (s == null) {
      return h;
    }
    int len = Math.min(s.length(), maxChars);
    for (int i = 0; i < len; i++) {
      char c = s.charAt(i);
      h = (h ^ (c & 0xFFL)) * 0x100000001b3L;
      if (c > 0xFF) {
        h = (h ^ ((c >>> 8) & 0xFFL)) * 0x100000001b3L;
      }
    }
    return h;
  }

  private static String boundLabel(String raw, int maxChars) {
    if (raw == null || raw.isEmpty()) {
      return "";
    }
    return raw.length() <= maxChars ? raw : raw.substring(0, maxChars);
  }

  private static String joinSignals(List<String> signals) {
    if (signals == null || signals.isEmpty()) {
      return "";
    }
    StringBuilder sb = new StringBuilder(48);
    int limit = Math.min(signals.size(), 4);
    for (int i = 0; i < limit; i++) {
      String s = signals.get(i);
      if (s == null || s.isEmpty()) {
        continue;
      }
      if (sb.length() > 0) {
        sb.append(',');
      }
      sb.append(s.length() <= 40 ? s : s.substring(0, 40));
    }
    return sb.toString();
  }
}
