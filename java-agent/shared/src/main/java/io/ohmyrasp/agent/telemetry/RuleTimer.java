package io.ohmyrasp.agent.telemetry;

import io.ohmyrasp.agent.rules.RuleIds;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Low-overhead nanosecond rule-timing telemetry aggregator (5.1 telemetry emitter).
 *
 * <p>Uses one pre-allocated per-ordinal {@link Bucket} holding {@code executions}, {@code blocked},
 * {@code total_ns}, and {@code max_ns}. Synchronizing on the individual rule bucket guarantees
 * zero heap allocations in {@link #recordOrdinal}, zero contention across distinct rules, saturating
 * signed 64-bit arithmetic, and strictly linearizable 4-field snapshots during concurrent drains.
 * Draining formats chunked NDJSON spool lines capped at {@value #DEFAULT_MAX_RULES_PER_LINE} rules
 * per line.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic} call sites and a preload-safe static initializer.
 */
public final class RuleTimer {
  /** Default telemetry aggregation window in milliseconds (30 seconds). */
  public static final long DEFAULT_WINDOW_MS = 30000L;

  /** Hard per-line rule cap matching the daemon NDJSON spool contract. */
  public static final int DEFAULT_MAX_RULES_PER_LINE = 32;

  private static final class Bucket {
    long executions;
    long blocked;
    long totalNs;
    long maxNs;
  }

  private static final RuleTimer SHARED = new RuleTimer();

  private final Bucket[] buckets;

  public RuleTimer() {
    Bucket[] allocated = new Bucket[RuleIds.COUNT + 1];
    for (int i = 0; i < allocated.length; i++) {
      allocated[i] = new Bucket();
    }
    this.buckets = allocated;
  }

  /** Shared JVM-wide timer instance flushed by the active file spool writer. */
  public static RuleTimer shared() {
    return SHARED;
  }

  /**
   * Records one rule evaluation into the shared timer by canonical rule ID or alias. Unknown or
   * blank rule IDs are ignored.
   */
  public static void record(String algorithm, boolean blocked, long elapsedNs) {
    SHARED.recordSample(algorithm, blocked, elapsedNs);
  }

  /**
   * Records one rule evaluation into the shared timer by precomputed {@link RuleIds} ordinal.
   * Out-of-range ordinals are ignored.
   */
  public static void record(int ordinal, boolean blocked, long elapsedNs) {
    SHARED.recordOrdinal(ordinal, blocked, elapsedNs);
  }

  /**
   * Atomically drains all non-zero counters from the shared timer and formats chunked JSON spool
   * lines with at most {@value #DEFAULT_MAX_RULES_PER_LINE} rules per line.
   */
  public static List<String> drainAndFormatLines(
      long windowMs, String timestampJson, int maxRulesPerLine) {
    return SHARED.drainLines(windowMs, timestampJson, maxRulesPerLine);
  }

  /** Atomically drains the shared timer using the default 32-rule chunk limit. */
  public static List<String> drainAndFormatLines(long windowMs, String timestampJson) {
    return SHARED.drainLines(windowMs, timestampJson, DEFAULT_MAX_RULES_PER_LINE);
  }

  /** Catalogue rules retain their ordinal. All custom IDs share one bounded timing bucket. */
  public static void recordDeclarative(String ruleId, boolean blocked, long elapsedNs) {
    int ordinal = RuleIds.ordinalOf(ruleId);
    SHARED.add(ordinal < 0 ? RuleIds.COUNT : ordinal, blocked, elapsedNs);
  }

  /** Resets all counters in the shared timer (for test isolation). */
  public static void resetShared() {
    SHARED.reset();
  }

  /** Records one rule evaluation into this timer by canonical rule ID or alias. */
  public void recordSample(String algorithm, boolean blocked, long elapsedNs) {
    int ordinal = RuleIds.ordinalOf(algorithm);
    if (ordinal >= 0) {
      recordOrdinal(ordinal, blocked, elapsedNs);
    }
  }

  /** Records one rule evaluation into this timer by precomputed {@link RuleIds} ordinal. */
  public void recordOrdinal(int ordinal, boolean blocked, long elapsedNs) {
    if (ordinal < 0 || ordinal >= RuleIds.COUNT) {
      return;
    }
    add(ordinal, blocked, elapsedNs);
  }

  private void add(int ordinal, boolean blocked, long elapsedNs) {
    long ns = elapsedNs < 0L ? 0L : elapsedNs;
    Bucket bucket = buckets[ordinal];
    synchronized (bucket) {
      bucket.executions = saturatingAdd(bucket.executions, 1L);
      if (blocked) {
        bucket.blocked = saturatingAdd(bucket.blocked, 1L);
      }
      if (ns > 0L) {
        bucket.totalNs = saturatingAdd(bucket.totalNs, ns);
        if (ns > bucket.maxNs) {
          bucket.maxNs = ns;
        }
      }
    }
  }

  /**
   * Atomically drains all non-zero rule buckets from this timer and formats them as chunked
   * {@code kind: "telemetry", telemetry: "rule_timing"} NDJSON lines.
   *
   * <p>Returns an empty list without allocating when no rule has executed since the last drain.
   */
  public List<String> drainLines(long windowMs, String timestampJson, int maxRulesPerLine) {
    int limit =
        maxRulesPerLine <= 0
            ? DEFAULT_MAX_RULES_PER_LINE
            : Math.min(maxRulesPerLine, DEFAULT_MAX_RULES_PER_LINE);
    long effectiveWindowMs = windowMs < 0L ? 0L : windowMs;
    String tsLiteral = null;
    List<String> lines = null;
    StringBuilder line = null;
    int inLine = 0;

    for (int ordinal = 0; ordinal < buckets.length; ordinal++) {
      Bucket bucket = buckets[ordinal];
      long executions;
      long blocked;
      long totalNs;
      long maxNs;
      synchronized (bucket) {
        executions = bucket.executions;
        if (executions <= 0L) {
          continue;
        }
        blocked = bucket.blocked;
        totalNs = bucket.totalNs;
        maxNs = bucket.maxNs;
        bucket.executions = 0L;
        bucket.blocked = 0L;
        bucket.totalNs = 0L;
        bucket.maxNs = 0L;
      }

      if (line == null) {
        if (tsLiteral == null) {
          tsLiteral = formatTimestampLiteral(timestampJson);
        }
        line = new StringBuilder(256);
        line.append("{\"timestamp\":")
            .append(tsLiteral)
            .append(",\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\",\"window_ms\":")
            .append(effectiveWindowMs)
            .append(",\"rules\":[");
      } else {
        line.append(',');
      }

      line.append("{\"hook\":\"");
      appendJsonEscaped(line, ordinal == RuleIds.COUNT ? "custom" : RuleIds.hookOf(ordinal));
      line.append("\",\"algorithm\":\"");
      appendJsonEscaped(line, ordinal == RuleIds.COUNT ? "declarative_rule" : RuleIds.nameOf(ordinal));
      line.append("\",\"executions\":")
          .append(executions)
          .append(",\"blocked\":")
          .append(blocked)
          .append(",\"total_ns\":")
          .append(totalNs)
          .append(",\"max_ns\":")
          .append(maxNs)
          .append('}');

      inLine++;
      if (inLine >= limit) {
        line.append("]}");
        if (lines == null) {
          lines = new ArrayList<String>(2);
        }
        lines.add(line.toString());
        line = null;
        inLine = 0;
      }
    }

    if (line != null) {
      line.append("]}");
      if (lines == null) {
        lines = new ArrayList<String>(1);
      }
      lines.add(line.toString());
    }
    return lines == null ? Collections.<String>emptyList() : lines;
  }

  /** Atomically drains this timer using the default 32-rule chunk limit. */
  public List<String> drainLines(long windowMs, String timestampJson) {
    return drainLines(windowMs, timestampJson, DEFAULT_MAX_RULES_PER_LINE);
  }

  /** Returns true if any rule currently has non-zero recorded executions. */
  public boolean hasPending() {
    for (int ordinal = 0; ordinal < buckets.length; ordinal++) {
      Bucket bucket = buckets[ordinal];
      synchronized (bucket) {
        if (bucket.executions > 0L) {
          return true;
        }
      }
    }
    return false;
  }

  /** Resets all counters in this timer to zero. */
  public void reset() {
    for (int ordinal = 0; ordinal < buckets.length; ordinal++) {
      Bucket bucket = buckets[ordinal];
      synchronized (bucket) {
        bucket.executions = 0L;
        bucket.blocked = 0L;
        bucket.totalNs = 0L;
        bucket.maxNs = 0L;
      }
    }
  }

  private static long saturatingAdd(long current, long delta) {
    if (delta <= 0L) {
      return current;
    }
    long limit = Long.MAX_VALUE - delta;
    return current >= limit ? Long.MAX_VALUE : current + delta;
  }

  private static String formatTimestampLiteral(String timestampJson) {
    if (timestampJson == null) {
      return Long.toString(System.currentTimeMillis());
    }
    int start = 0;
    int end = timestampJson.length();
    while (start < end && timestampJson.charAt(start) <= ' ') {
      start++;
    }
    while (end > start && timestampJson.charAt(end - 1) <= ' ') {
      end--;
    }
    if (start == end) {
      return Long.toString(System.currentTimeMillis());
    }
    String trimmed =
        (start == 0 && end == timestampJson.length())
            ? timestampJson
            : timestampJson.substring(start, end);
    if (isAsciiUnsignedInteger(trimmed)) {
      return trimmed;
    }
    if (trimmed.length() >= 2
        && trimmed.charAt(0) == '"'
        && trimmed.charAt(trimmed.length() - 1) == '"') {
      return trimmed;
    }
    StringBuilder quoted = new StringBuilder(trimmed.length() + 4);
    quoted.append('"');
    appendJsonEscaped(quoted, trimmed);
    quoted.append('"');
    return quoted.toString();
  }

  private static boolean isAsciiUnsignedInteger(String value) {
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch < '0' || ch > '9') {
        return false;
      }
    }
    return value.length() > 0;
  }

  private static void appendJsonEscaped(StringBuilder out, String value) {
    if (value == null) {
      return;
    }
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      switch (ch) {
        case '"':
          out.append("\\\"");
          break;
        case '\\':
          out.append("\\\\");
          break;
        case '\b':
          out.append("\\b");
          break;
        case '\f':
          out.append("\\f");
          break;
        case '\n':
          out.append("\\n");
          break;
        case '\r':
          out.append("\\r");
          break;
        case '\t':
          out.append("\\t");
          break;
        default:
          if (ch < 0x20) {
            out.append("\\u00");
            out.append(hexDigit((ch >> 4) & 0xF));
            out.append(hexDigit(ch & 0xF));
          } else {
            out.append(ch);
          }
          break;
      }
    }
  }

  private static char hexDigit(int nibble) {
    return (char) (nibble < 10 ? ('0' + nibble) : ('a' + (nibble - 10)));
  }
}
