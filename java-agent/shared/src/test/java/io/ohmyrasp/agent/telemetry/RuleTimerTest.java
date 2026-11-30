package io.ohmyrasp.agent.telemetry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.rules.RuleIds;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

final class RuleTimerTest {
  private static final Pattern RULE_ENTRY =
      Pattern.compile(
          "\\{\"hook\":\"([^\"]+)\",\"algorithm\":\"([^\"]+)\",\"executions\":(\\d+),\"blocked\":(\\d+),\"total_ns\":(\\d+),\"max_ns\":(\\d+)\\}");

  @Test
  void emptyDrainReturnsEmptyListAndPendingReflectsState() {
    RuleTimer timer = new RuleTimer();
    assertFalse(timer.hasPending());
    assertTrue(timer.drainLines(30000L, "\"2026-01-01T00:00:00Z\"").isEmpty());

    // Unknown, null, and blank rule IDs are ignored without throwing or allocating buckets.
    timer.recordSample(null, false, 100L);
    timer.recordSample("   ", true, 200L);
    timer.recordSample("unknown_rule_does_not_exist", true, 300L);
    timer.recordOrdinal(-1, false, 100L);
    timer.recordOrdinal(RuleIds.COUNT, false, 100L);
    assertFalse(timer.hasPending());
    assertTrue(timer.drainLines(30000L, "1767225600000").isEmpty());
  }

  @Test
  void formatsLockedJsonContractForIsoAndEpochTimestampsAndResetsOnDrain() {
    RuleTimer timer = new RuleTimer();
    timer.recordSample("sql_userinput", false, 1200L);
    timer.recordSample("sql_userinput", true, 4800L);
    timer.recordSample("sql_userinput", false, -50L); // negative elapsed clamps to 0

    assertTrue(timer.hasPending());
    List<String> lines = timer.drainLines(30000L, "2026-01-01T00:00:00Z", 32);
    assertEquals(1, lines.size());
    assertEquals(
        "{\"timestamp\":\"2026-01-01T00:00:00Z\",\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\","
            + "\"window_ms\":30000,\"rules\":[{\"hook\":\"sql\",\"algorithm\":\"sql_userinput\","
            + "\"executions\":3,\"blocked\":1,\"total_ns\":6000,\"max_ns\":4800}]}",
        lines.get(0));

    // Draining atomically resets counters so a second drain emits nothing.
    assertFalse(timer.hasPending());
    assertTrue(timer.drainLines(30000L, "2026-01-01T00:00:00Z").isEmpty());

    // Epoch millisecond timestamp is emitted as an unquoted JSON number.
    timer.recordSample("archive_traversal", true, 900L);
    List<String> epochLines = timer.drainLines(15000L, "1767225600000");
    assertEquals(1, epochLines.size());
    assertEquals(
        "{\"timestamp\":1767225600000,\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\","
            + "\"window_ms\":15000,\"rules\":[{\"hook\":\"archive\",\"algorithm\":\"archive_traversal\","
            + "\"executions\":1,\"blocked\":1,\"total_ns\":900,\"max_ns\":900}]}",
        epochLines.get(0));
  }

  @Test
  void aliasesMergeIntoCanonicalRuleWhileDerbyJdbcAndDerbySqlStayDistinct() {
    RuleTimer timer = new RuleTimer();
    timer.recordSample("jdbc_h2_init", false, 1000L);
    timer.recordSample("java8_jdbc_h2_code_execution", true, 5000L);
    timer.recordSample("JAVA11_JDBC_H2_CODE_EXECUTION", false, 2000L);
    timer.recordSample("java8_jdbc_derby_code_loading", true, 700L);
    timer.recordSample("sql_derby_code_execution", false, 300L);

    List<String> lines = timer.drainLines(30000L, "\"2026-01-01T00:00:00Z\"");
    assertEquals(1, lines.size());
    String line = lines.get(0);
    assertTrue(
        line.contains(
            "{\"hook\":\"jdbc\",\"algorithm\":\"jdbc_h2_init\",\"executions\":3,\"blocked\":1,\"total_ns\":8000,\"max_ns\":5000}"),
        line);
    assertTrue(
        line.contains(
            "{\"hook\":\"jdbc\",\"algorithm\":\"jdbc_derby_code_loading\",\"executions\":1,\"blocked\":1,\"total_ns\":700,\"max_ns\":700}"),
        line);
    assertTrue(
        line.contains(
            "{\"hook\":\"sql\",\"algorithm\":\"sql_derby_code_execution\",\"executions\":1,\"blocked\":0,\"total_ns\":300,\"max_ns\":300}"),
        line);
  }

  @Test
  void chunksOutputAtMost32RulesPerLineAndClampsLargerLimits() {
    RuleTimer timer = new RuleTimer();
    int totalRules = Math.min(70, RuleIds.COUNT);
    for (int i = 0; i < totalRules; i++) {
      timer.recordOrdinal(i, (i & 1) == 0, 100L + i);
    }

    // Even when a caller requests >32 rules/line, the hard 32-rule contract cap applies.
    List<String> lines = timer.drainLines(30000L, "1767225600000", 100);
    assertEquals(3, lines.size(), "70 rules must split into 32 + 32 + 6 lines");

    int[] counts = new int[lines.size()];
    int seen = 0;
    for (int i = 0; i < lines.size(); i++) {
      Matcher matcher = RULE_ENTRY.matcher(lines.get(i));
      int count = 0;
      while (matcher.find()) {
        count++;
      }
      counts[i] = count;
      assertTrue(count >= 1 && count <= 32, "line " + i + " exceeded 32 rules: " + count);
      seen += count;
    }
    assertEquals(32, counts[0]);
    assertEquals(32, counts[1]);
    assertEquals(totalRules - 64, counts[2]);
    assertEquals(totalRules, seen);

    // Smaller explicit chunk sizes are respected too.
    for (int i = 0; i < 25; i++) {
      timer.recordOrdinal(i, false, 50L);
    }
    List<String> smallChunks = timer.drainLines(30000L, "1767225600000", 10);
    assertEquals(3, smallChunks.size());
  }

  @Test
  void concurrentUpdatesPreserveExactTotalsAndCasMaxNs() throws Exception {
    final RuleTimer timer = new RuleTimer();
    final int threads = 8;
    final int perThread = 500;
    final int ordinal = RuleIds.ordinalOf("command_common");
    final CountDownLatch ready = new CountDownLatch(threads);
    final CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      List<Future<Void>> futures = new ArrayList<Future<Void>>(threads);
      long expectedTotalNs = 0L;
      long expectedBlocked = 0L;
      long expectedMaxNs = 0L;
      for (int t = 0; t < threads; t++) {
        final int tid = t;
        for (int i = 1; i <= perThread; i++) {
          long ns = (long) (tid + 1) * 1000L + i;
          boolean blocked = (i % 5) == 0;
          expectedTotalNs += ns;
          if (blocked) {
            expectedBlocked++;
          }
          if (ns > expectedMaxNs) {
            expectedMaxNs = ns;
          }
        }
        futures.add(
            pool.submit(
                new Callable<Void>() {
                  @Override
                  public Void call() throws Exception {
                    ready.countDown();
                    start.await();
                    for (int i = 1; i <= perThread; i++) {
                      long ns = (long) (tid + 1) * 1000L + i;
                      boolean blocked = (i % 5) == 0;
                      timer.recordOrdinal(ordinal, blocked, ns);
                    }
                    return null;
                  }
                }));
      }
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      start.countDown();
      for (Future<Void> future : futures) {
        future.get(15, TimeUnit.SECONDS);
      }

      List<String> lines = timer.drainLines(30000L, "\"2026-01-01T00:00:00Z\"");
      assertEquals(1, lines.size());
      Matcher matcher = RULE_ENTRY.matcher(lines.get(0));
      assertTrue(matcher.find(), lines.get(0));
      assertEquals("command", matcher.group(1));
      assertEquals("command_common", matcher.group(2));
      assertEquals((long) threads * perThread, Long.parseLong(matcher.group(3)));
      assertEquals(expectedBlocked, Long.parseLong(matcher.group(4)));
      assertEquals(expectedTotalNs, Long.parseLong(matcher.group(5)));
      assertEquals(expectedMaxNs, Long.parseLong(matcher.group(6)));
      assertFalse(matcher.find(), "only one rule bucket expected");
    } finally {
      pool.shutdownNow();
    }
  }
}
