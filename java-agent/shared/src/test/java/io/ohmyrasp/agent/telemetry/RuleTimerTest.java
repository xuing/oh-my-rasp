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
  void customRuleLatencySharesOneBucketAcrossIds() {
    RuleTimer.resetShared();
    RuleTimer.recordDeclarative("custom_first", false, 30);
    RuleTimer.recordDeclarative("custom_second", true, 80);
    String line = RuleTimer.drainAndFormatLines(1000, "0").get(0);
    assertTrue(line.contains("\"algorithm\":\"declarative_rule\",\"executions\":2,\"blocked\":1,\"total_ns\":110"), line);
    assertFalse(RuleTimer.shared().hasPending());
  }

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
    timer.recordSample("query_grammar", false, 1200L);
    timer.recordSample("query_grammar", true, 4800L);
    timer.recordSample("query_grammar", false, -50L); // negative elapsed clamps to 0

    assertTrue(timer.hasPending());
    List<String> lines = timer.drainLines(30000L, "2026-01-01T00:00:00Z", 32);
    assertEquals(1, lines.size());
    assertEquals(
        "{\"timestamp\":\"2026-01-01T00:00:00Z\",\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\","
            + "\"window_ms\":30000,\"rules\":[{\"hook\":\"sql\",\"algorithm\":\"query_grammar\","
            + "\"executions\":3,\"blocked\":1,\"total_ns\":6000,\"max_ns\":4800}]}",
        lines.get(0));

    // Draining atomically resets counters so a second drain emits nothing.
    assertFalse(timer.hasPending());
    assertTrue(timer.drainLines(30000L, "2026-01-01T00:00:00Z").isEmpty());

    // Epoch millisecond timestamp is emitted as an unquoted JSON number.
    timer.recordSample("write_elsewhere", true, 900L);
    List<String> epochLines = timer.drainLines(15000L, "1767225600000");
    assertEquals(1, epochLines.size());
    assertEquals(
        "{\"timestamp\":1767225600000,\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\","
            + "\"window_ms\":15000,\"rules\":[{\"hook\":\"writefile\",\"algorithm\":\"write_elsewhere\","
            + "\"executions\":1,\"blocked\":1,\"total_ns\":900,\"max_ns\":900}]}",
        epochLines.get(0));
  }

  @Test
  void anOldNameCountsForTheRuleThatCoversItNow() {
    RuleTimer timer = new RuleTimer();
    timer.recordSample("load_code", false, 1000L);
    timer.recordSample("java8_jdbc_h2_code_execution", true, 5000L);
    timer.recordSample("JAVA11_JNDI_REMOTE_LOOKUP", false, 2000L);
    timer.recordSample("start_program", true, 700L);
    String line = timer.drainLines(30000L, "\"2026-01-01T00:00:00Z\"").get(0);
    assertTrue(line.contains("\"algorithm\":\"load_code\",\"executions\":3,\"blocked\":1,\"total_ns\":8000,\"max_ns\":5000}"), line);
    assertTrue(line.contains("\"algorithm\":\"start_program\",\"executions\":1,\"blocked\":1,\"total_ns\":700,\"max_ns\":700}"), line);
  }

  /** The reader takes no more than 32 rules in one line. */
  @Test
  void manyRulesAreSplitOverSeveralLines() {
    for (int limit : new int[] {100, 10}) {
      RuleTimer timer = new RuleTimer();
      for (int i = 0; i < RuleIds.COUNT; i++) timer.recordOrdinal(i, false, 100L);
      int most = Math.min(limit, 32);
      int all = 0;
      List<String> lines = timer.drainLines(30000L, "1767225600000", limit);
      for (String line : lines) {
        int rules = line.split("\\{\"hook\"", -1).length - 1;
        assertTrue(rules >= 1 && rules <= most, line);
        all += rules;
      }
      assertEquals(RuleIds.COUNT, all);
      assertEquals((RuleIds.COUNT + most - 1) / most, lines.size());
    }
  }

  @Test
  void concurrentUpdatesPreserveExactTotalsAndCasMaxNs() throws Exception {
    final RuleTimer timer = new RuleTimer();
    final int threads = 8;
    final int perThread = 500;
    final int ordinal = RuleIds.ordinalOf("start_program");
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
      assertEquals("start_program", matcher.group(2));
      assertEquals((long) threads * perThread, Long.parseLong(matcher.group(3)));
      assertEquals(expectedBlocked, Long.parseLong(matcher.group(4)));
      assertEquals(expectedTotalNs, Long.parseLong(matcher.group(5)));
      assertEquals(expectedMaxNs, Long.parseLong(matcher.group(6)));
      assertFalse(matcher.find(), "only one rule bucket expected");
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void concurrentDrainWhileRecordingMaintainsPerWindowAndGrandTotalInvariants() throws Exception {
    final RuleTimer timer = new RuleTimer();
    final int producerCount = 6;
    final int perThread = 2000;
    final int ordinal = RuleIds.ordinalOf("query_grammar");
    final CountDownLatch ready = new CountDownLatch(producerCount);
    final CountDownLatch start = new CountDownLatch(1);
    final java.util.concurrent.atomic.AtomicBoolean producersDone =
        new java.util.concurrent.atomic.AtomicBoolean(false);
    ExecutorService pool = Executors.newFixedThreadPool(producerCount + 1);
    try {
      List<Future<Void>> producers = new ArrayList<Future<Void>>(producerCount);
      long expectedTotalNs = 0L;
      long expectedBlocked = 0L;
      long expectedMaxNs = 0L;
      for (int t = 0; t < producerCount; t++) {
        final int tid = t;
        for (int i = 1; i <= perThread; i++) {
          long ns = (long) (tid + 1) * 500L + i;
          boolean blocked = (i % 3) == 0;
          expectedTotalNs += ns;
          if (blocked) expectedBlocked++;
          if (ns > expectedMaxNs) expectedMaxNs = ns;
        }
        producers.add(
            pool.submit(
                new Callable<Void>() {
                  @Override
                  public Void call() throws Exception {
                    ready.countDown();
                    start.await();
                    for (int i = 1; i <= perThread; i++) {
                      long ns = (long) (tid + 1) * 500L + i;
                      timer.recordOrdinal(ordinal, (i % 3) == 0, ns);
                    }
                    return null;
                  }
                }));
      }

      Future<long[]> drainer =
          pool.submit(
              new Callable<long[]>() {
                @Override
                public long[] call() throws Exception {
                  start.await();
                  long sumExec = 0L;
                  long sumBlocked = 0L;
                  long sumTotalNs = 0L;
                  long maxSeenNs = 0L;
                  while (!producersDone.get() || timer.hasPending()) {
                    List<String> lines = timer.drainLines(1000L, "\"2026-01-01T00:00:00Z\"");
                    for (int idx = 0; idx < lines.size(); idx++) {
                      Matcher m = RULE_ENTRY.matcher(lines.get(idx));
                      while (m.find()) {
                        long exec = Long.parseLong(m.group(3));
                        long blk = Long.parseLong(m.group(4));
                        long tot = Long.parseLong(m.group(5));
                        long mx = Long.parseLong(m.group(6));
                        assertTrue(exec > 0L, "drained execution must be positive");
                        assertTrue(blk <= exec, "blocked (" + blk + ") exceeded executions (" + exec + ")");
                        assertTrue(tot >= mx, "total_ns (" + tot + ") < max_ns (" + mx + ")");
                        assertTrue(tot > 0L, "every producer sample had positive ns");
                        sumExec += exec;
                        sumBlocked += blk;
                        sumTotalNs += tot;
                        if (mx > maxSeenNs) maxSeenNs = mx;
                      }
                    }
                    Thread.yield();
                  }
                  return new long[] {sumExec, sumBlocked, sumTotalNs, maxSeenNs};
                }
              });

      assertTrue(ready.await(10, TimeUnit.SECONDS));
      start.countDown();
      for (Future<Void> p : producers) {
        p.get(15, TimeUnit.SECONDS);
      }
      producersDone.set(true);
      long[] totals = drainer.get(15, TimeUnit.SECONDS);

      assertEquals((long) producerCount * perThread, totals[0]);
      assertEquals(expectedBlocked, totals[1]);
      assertEquals(expectedTotalNs, totals[2]);
      assertEquals(expectedMaxNs, totals[3]);
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void saturatesTotalNsAtLongMaxValueWithoutWrappingNegative() {
    RuleTimer timer = new RuleTimer();
    int ordinal = RuleIds.ordinalOf("query_grammar");
    timer.recordOrdinal(ordinal, true, Long.MAX_VALUE);
    timer.recordOrdinal(ordinal, false, 1L);

    List<String> lines = timer.drainLines(30000L, "\"2026-01-01T00:00:00Z\"");
    assertEquals(1, lines.size());
    Matcher m = RULE_ENTRY.matcher(lines.get(0));
    assertTrue(m.find(), lines.get(0));
    assertEquals(2L, Long.parseLong(m.group(3)));
    assertEquals(1L, Long.parseLong(m.group(4)));
    assertEquals(Long.MAX_VALUE, Long.parseLong(m.group(5)));
    assertEquals(Long.MAX_VALUE, Long.parseLong(m.group(6)));
  }
}
