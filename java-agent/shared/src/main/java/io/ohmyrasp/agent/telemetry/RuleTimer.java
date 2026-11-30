package io.ohmyrasp.agent.telemetry;

import io.ohmyrasp.agent.rules.RuleIds;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * Lock-free nanosecond rule-timing telemetry aggregator (5.1 telemetry emitter).
 *
 * <p>Uses a single fixed-size {@link AtomicLongArray} with 4 slots per canonical rule ordinal
 * ({@code executions}, {@code blocked}, {@code total_ns}, {@code max_ns}). Recording is O(1) with
 * zero heap allocations on clean canonical/alias IDs (or zero map lookup when using a precomputed
 * {@link RuleIds} ordinal), and draining formats chunked NDJSON spool lines capped at
 * {@value #DEFAULT_MAX_RULES_PER_LINE} rules per line.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic} call sites and a preload-safe static initializer.
 */
public final class RuleTimer {
  /** Default telemetry aggregation window in milliseconds (30 seconds). */
  public static final long DEFAULT_WINDOW_MS = 30000L;

  /** Hard per-line rule cap matching the daemon NDJSON spool contract. */
  public static final int DEFAULT_MAX_RULES_PER_LINE = 32;

  private static final int STRIDE = 4;
  private static final int SLOT_EXECUTIONS = 0;
  private static final int SLOT_BLOCKED = 1;
  private static final int SLOT_TOTAL_NS = 2;
  private static final int SLOT_MAX_NS = 3;

  private static final RuleTimer SHARED = new RuleTimer();

  private final AtomicLongArray slots = new AtomicLongArray(RuleIds.COUNT * STRIDE);

  public RuleTimer() {}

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
    long ns = elapsedNs < 0L ? 0L : elapsedNs;
    int base = ordinal * STRIDE;
    // Write duration and block count before incrementing executions so a concurrent drain that
    // observes executions > 0 sees the associated nanoseconds and block count.
    if (ns > 0L) {
      slots.addAndGet(base + SLOT_TOTAL_NS, ns);
      updateMax(base + SLOT_MAX_NS, ns);
    }
    if (blocked) {
      slots.incrementAndGet(base + SLOT_BLOCKED);
    }
    slots.incrementAndGet(base + SLOT_EXECUTIONS);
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

    for (int ordinal = 0; ordinal < RuleIds.COUNT; ordinal++) {
      int base = ordinal * STRIDE;
      if (slots.get(base + SLOT_EXECUTIONS) == 0L) {
        continue;
      }
      long executions = slots.getAndSet(base + SLOT_EXECUTIONS, 0L);
      if (executions <= 0L) {
        continue;
      }
      long blocked = slots.getAndSet(base + SLOT_BLOCKED, 0L);
      long totalNs = slots.getAndSet(base + SLOT_TOTAL_NS, 0L);
      long maxNs = slots.getAndSet(base + SLOT_MAX_NS, 0L);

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
      appendJsonEscaped(line, RuleIds.hookOf(ordinal));
      line.append("\",\"algorithm\":\"");
      appendJsonEscaped(line, RuleIds.nameOf(ordinal));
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
    for (int ordinal = 0; ordinal < RuleIds.COUNT; ordinal++) {
      if (slots.get(ordinal * STRIDE + SLOT_EXECUTIONS) > 0L) {
        return true;
      }
    }
    return false;
  }

  /** Resets all counters in this timer to zero. */
  public void reset() {
    int length = slots.length();
    for (int i = 0; i < length; i++) {
      slots.set(i, 0L);
    }
  }

  private void updateMax(int index, long candidate) {
    while (true) {
      long current = slots.get(index);
      if (candidate <= current) {
        return;
      }
      if (slots.compareAndSet(index, current, candidate)) {
        return;
      }
    }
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
