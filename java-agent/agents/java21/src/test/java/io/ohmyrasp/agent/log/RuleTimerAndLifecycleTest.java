package io.ohmyrasp.agent.log;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.OhMyRaspBlockException;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.Warmup;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.ShirudoDefaults;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class RuleTimerAndLifecycleTest {
  @BeforeEach
  void resetBefore() {
    RuleTimer.resetShared();
  }

  @AfterEach
  void resetAfter() throws Exception {
    RuleTimer.resetShared();
    setReporter(null);
    System.clearProperty("ohmyrasp.block");
    restoreRuntimeState();
  }

  @Test
  void hooksRecordBenignAndBlockedEvaluationsAndSkipModeOffAndWarmup(@TempDir Path dir)
      throws Exception {
    JsonEventLogger sink =
        JsonEventLogger.newForTesting(null, dir.resolve("sync.jsonl").toString(), 0, true, quiet(), quiet());
    setReporter(sink);
    applyControl("{\"mode\":\"block\"}");
    System.setProperty("ohmyrasp.block", "true");

    // Benign process launch records execution with blocked=0.
    OhMyRaspHooks.beforeProcessBuilderStart(new ProcessBuilder("echo", "hello"));
    List<String> benignLines = RuleTimer.drainAndFormatLines(30000L, "\"2026-01-01T00:00:00Z\"");
    assertEquals(1, benignLines.size());
    assertTrue(benignLines.get(0).contains("\"algorithm\":\"command_common\",\"executions\":1,\"blocked\":0"),
        benignLines.get(0));

    // Blocked attack records execution with blocked=1.
    java.net.URL metadata = java.net.URI.create("http://169.254.169.254/latest/meta-data/").toURL();
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeUrlOpen(metadata));
    List<String> blockedLines = RuleTimer.drainAndFormatLines(30000L, "\"2026-01-01T00:00:00Z\"");
    assertEquals(1, blockedLines.size());
    assertTrue(
        blockedLines.get(0).contains("\"algorithm\":\"ssrf_aws\",\"executions\":1,\"blocked\":1"),
        blockedLines.get(0));

    // Mode OFF records zero evaluations.
    applyControl("{\"mode\":\"off\"}");
    OhMyRaspHooks.beforeUrlOpen(metadata);
    assertFalse(RuleTimer.shared().hasPending(), "mode=off must not record rule timing");

    // Warmup runs on Warmup.Worker and never pollutes RuleTimer.
    applyControl("{\"mode\":\"block\"}");
    assertTrue(Warmup.run() > 0, "Warmup.run() should execute steps");
    assertFalse(RuleTimer.shared().hasPending(), "Warmup must not pollute RuleTimer");
  }

  @Test
  void periodicAndShutdownFlushWriteOnlyToFileSpoolAndCancelWritesNothing(@TempDir Path dir)
      throws Exception {
    Path log = dir.resolve("events.jsonl");
    ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
    RuleTimer timer = new RuleTimer();
    JsonEventLogger logger =
        JsonEventLogger.newForTestingWithRuleTimer(
            log.toString(),
            false,
            timer,
            80L,
            new PrintStream(stdoutBuf, true, StandardCharsets.UTF_8),
            new PrintStream(stderrBuf, true, StandardCharsets.UTF_8));

    timer.recordSample("sql_userinput", false, 2500L);
    long deadline = System.nanoTime() + 5_000_000_000L;
    while ((!Files.exists(log) || Files.size(log) == 0L) && System.nanoTime() < deadline) {
      Thread.sleep(25);
    }
    assertTrue(Files.exists(log), "periodic flush should write rule_timing line to file spool");
    String firstFlush = Files.readString(log, StandardCharsets.UTF_8);
    assertTrue(firstFlush.contains("\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\""), firstFlush);
    assertTrue(firstFlush.contains("\"algorithm\":\"sql_userinput\""), firstFlush);

    // Record another rule and verify clean shutdown drains it.
    timer.recordSample("archive_traversal", true, 900L);
    logger.shutdown(5000L);

    List<String> allLines = Files.readAllLines(log, StandardCharsets.UTF_8);
    assertTrue(allLines.size() >= 2, "expected periodic + shutdown flush lines: " + allLines);
    assertTrue(
        allLines.stream().anyMatch(line -> line.contains("\"algorithm\":\"archive_traversal\"") && line.contains("\"blocked\":1")),
        allLines.toString());
    assertEquals("", stdoutBuf.toString(StandardCharsets.UTF_8), "rule_timing must stay off stdout");
    assertEquals("", stderrBuf.toString(StandardCharsets.UTF_8), "rule_timing must stay off stderr");

    // Cancelled logger writes nothing on cancel even when timer has pending data.
    Path cancelledLog = dir.resolve("cancelled.jsonl");
    RuleTimer cancelTimer = new RuleTimer();
    JsonEventLogger cancelledLogger =
        JsonEventLogger.newForTestingWithRuleTimer(
            cancelledLog.toString(), false, cancelTimer, 60_000L, quiet(), quiet());
    cancelTimer.recordSample("ssrf_aws", true, 500L);
    cancelledLogger.cancel();
    assertFalse(Files.exists(cancelledLog), "cancelled logger must not write rule_timing lines");
  }

  @Test
  void lifecycleStartLineWritesToFileSpoolOnlyAndShirudoStandaloneHasZeroThreads(@TempDir Path dir)
      throws Exception {
    // 1. File logger emits additive kind=lifecycle line to file spool only, never console.
    Path log = dir.resolve("lifecycle.jsonl");
    ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
    JsonEventLogger fileLogger =
        JsonEventLogger.newForTesting(
            null,
            log.toString(),
            0,
            true,
            new PrintStream(stdoutBuf, true, StandardCharsets.UTF_8),
            new PrintStream(stderrBuf, true, StandardCharsets.UTF_8));
    try {
      fileLogger.recordLifecycleStart("java21", "block", "log");
    } finally {
      fileLogger.shutdown(2000L);
    }

    List<String> lines = Files.readAllLines(log, StandardCharsets.UTF_8);
    assertEquals(1, lines.size(), lines.toString());
    String line = lines.get(0);
    assertTrue(line.contains("\"kind\":\"lifecycle\""), line);
    assertTrue(line.contains("\"event\":\"ohmyrasp-java21-agent-start\""), line);
    assertTrue(line.contains("\"agent_line\":\"java21\""), line);
    assertTrue(line.contains("\"java_version\":\""), line);
    assertTrue(line.contains("\"java_vendor\":\""), line);
    assertTrue(line.contains("\"startup_mode\":\"block\""), line);
    assertTrue(line.contains("\"startup_outside_request\":\"log\""), line);
    assertEquals("", stdoutBuf.toString(StandardCharsets.UTF_8));
    assertEquals("", stderrBuf.toString(StandardCharsets.UTF_8));

    // 2. Shirudo standalone (standalone=true, control=none, log=stderr) starts ZERO writer threads
    // and keeps stderr silent for lifecycle / rule_timing lines.
    Properties props = new Properties();
    props.setProperty("standalone", "true");
    props.setProperty("mode", "block");
    props.setProperty("control", "none");
    props.setProperty("log", "stderr");
    props.setProperty("latency_sample", "0");
    ShirudoDefaults standaloneDefaults = shirudoDefaultsFrom(props);

    ByteArrayOutputStream shirudoOut = new ByteArrayOutputStream();
    ByteArrayOutputStream shirudoErr = new ByteArrayOutputStream();
    JsonEventLogger shirudoLogger =
        JsonEventLogger.newForTesting(
            standaloneDefaults,
            null,
            null,
            false,
            new PrintStream(shirudoOut, true, StandardCharsets.UTF_8),
            new PrintStream(shirudoErr, true, StandardCharsets.UTF_8));
    assertEquals("stderr", shirudoLogger.logTarget());
    assertNull(shirudoLogger.writerThread(), "Shirudo standalone stderr logger must start zero writer threads");
    shirudoLogger.recordLifecycleStart("java21", "block", "block");
    assertEquals("", shirudoOut.toString(StandardCharsets.UTF_8));
    assertEquals("", shirudoErr.toString(StandardCharsets.UTF_8));
  }

  private static PrintStream quiet() {
    return new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
  }

  private static void setReporter(JsonEventLogger logger) throws Exception {
    Method reportTo = OhMyRaspHooks.class.getDeclaredMethod("reportTo", JsonEventLogger.class);
    reportTo.setAccessible(true);
    reportTo.invoke(null, logger);
  }

  private static ShirudoDefaults shirudoDefaultsFrom(Properties props) throws Exception {
    Method fromProperties = ShirudoDefaults.class.getDeclaredMethod("fromProperties", Properties.class);
    fromProperties.setAccessible(true);
    return (ShirudoDefaults) fromProperties.invoke(null, props);
  }

  private static void applyControl(String json) throws Exception {
    Method apply = AgentRuntime.class.getDeclaredMethod("apply", String.class);
    apply.setAccessible(true);
    apply.invoke(AgentRuntime.get(), json);
  }

  private static void restoreRuntimeState() throws Exception {
    Method restore = AgentRuntime.class.getDeclaredMethod("restoreStartUpSettings");
    restore.setAccessible(true);
    restore.invoke(AgentRuntime.get());
  }
}
