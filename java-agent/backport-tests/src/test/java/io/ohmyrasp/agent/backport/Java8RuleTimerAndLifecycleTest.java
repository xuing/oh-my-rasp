package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.java8.Java8RaspBlockException;
import io.ohmyrasp.agent.java8.Java8RaspHooks;
import io.ohmyrasp.agent.java8.OhMyRaspJava8Agent;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class Java8RuleTimerAndLifecycleTest {
  @TempDir Path dir;

  @BeforeEach
  void resetBefore() {
    RuleTimer.resetShared();
  }

  @AfterEach
  void resetAfter() {
    RuleTimer.resetShared();
    System.clearProperty("ohmyrasp.java8.log");
    System.clearProperty("ohmyrasp.java8.block");
    // Restore default control state by polling a non-existent path.
    RaspRuntime.pollControl(dir.resolve("missing-control.json"));
  }

  @Test
  void hooksRecordBenignAndBlockedEvaluationsAndSkipModeOff() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    System.setProperty("ohmyrasp.java8.block", "true");

    // Benign command records an execution with blocked=0.
    Java8RaspHooks.beforeProcessBuilderStart(new ProcessBuilder("echo", "hello"));
    List<String> benignLines = RuleTimer.drainAndFormatLines(30000L, "1767225600000");
    assertEquals(1, benignLines.size());
    assertTrue(
        benignLines.get(0).contains("\"algorithm\":\"command_execution_exploit_primitive\",\"executions\":1,\"blocked\":0"),
        benignLines.get(0));

    // Blocked attack records execution with blocked=1.
    assertThrows(
        Java8RaspBlockException.class,
        new org.junit.jupiter.api.function.Executable() {
          @Override
          public void execute() {
            Java8RaspHooks.beforeProcessBuilderStart(new ProcessBuilder("sh", "-c", "cat /etc/shadow"));
          }
        });
    List<String> blockedLines = RuleTimer.drainAndFormatLines(30000L, "1767225600000");
    assertEquals(1, blockedLines.size());
    assertTrue(
        blockedLines.get(0).contains("\"algorithm\":\"command_execution_exploit_primitive\",\"executions\":1,\"blocked\":1"),
        blockedLines.get(0));

    // Mode OFF skips RuleTimer recording completely.
    Path control = dir.resolve("control-off.json");
    Files.write(control, "{\"mode\":\"off\",\"revision\":1}".getBytes(StandardCharsets.UTF_8));
    RaspRuntime.pollControl(control);
    Java8RaspHooks.beforeProcessBuilderStart(new ProcessBuilder("sh", "-c", "cat /etc/shadow"));
    assertFalse(RuleTimer.shared().hasPending(), "mode=off must not record rule timing");
  }

  @Test
  void eventSpoolFlushesRuleTimerPeriodicallyAndOnCleanShutdownAndNeverOnCancel() throws Exception {
    final List<String> written = new CopyOnWriteArrayList<String>();
    RaspRuntime.Sink sink =
        new RaspRuntime.Sink() {
          @Override
          public void append(String target, List<String> lines) {
            written.addAll(lines);
          }
        };
    RuleTimer timer = new RuleTimer();
    RaspRuntime.EventSpool spool = new RaspRuntime.EventSpool(sink, timer, "/tmp/test.jsonl", 80L);
    spool.start("ohmyrasp-java8-rule-timer-test");

    timer.recordSample("java8_jdbc_h2_code_execution", true, 4000L);
    long deadline = System.nanoTime() + 5_000_000_000L;
    while (written.isEmpty() && System.nanoTime() < deadline) {
      Thread.sleep(25);
    }
    assertFalse(written.isEmpty(), "periodic flush should emit rule_timing line");
    assertTrue(written.get(0).contains("\"kind\":\"telemetry\",\"telemetry\":\"rule_timing\""), written.get(0));
    assertTrue(written.get(0).contains("\"algorithm\":\"jdbc_h2_init\",\"executions\":1,\"blocked\":1"), written.get(0));

    // Record another rule and ensure clean shutdown flushes it.
    timer.recordSample("java8_file_sensitive_read", false, 1500L);
    assertTrue(spool.shutdown(5000L));
    boolean sawShutdownFlush = false;
    for (String line : written) {
      if (line.contains("\"algorithm\":\"file_sensitive_read\"") && line.contains("\"executions\":1,\"blocked\":0")) {
        sawShutdownFlush = true;
        break;
      }
    }
    assertTrue(sawShutdownFlush, "clean shutdown must drain remaining rule timing: " + written);

    // Cancelled spool must write nothing.
    final List<String> cancelWritten = new CopyOnWriteArrayList<String>();
    RuleTimer cancelTimer = new RuleTimer();
    RaspRuntime.EventSpool cancelSpool =
        new RaspRuntime.EventSpool(
            new RaspRuntime.Sink() {
              @Override
              public void append(String target, List<String> lines) {
                cancelWritten.addAll(lines);
              }
            },
            cancelTimer,
            "/tmp/cancel.jsonl",
            60000L);
    Thread cancelWriter = cancelSpool.start("ohmyrasp-java8-rule-timer-cancel-test");
    cancelTimer.recordSample("java8_xxe_external_entity_protocol", true, 500L);
    cancelSpool.cancel();
    cancelWriter.interrupt();
    cancelWriter.join(2000L);
    assertTrue(cancelWritten.isEmpty(), "cancelled spool must not flush rule timing: " + cancelWritten);
  }

  @Test
  void startupLineCarriesStartupModeAndOutsideRequestAndScrubsAgentArgs() throws Exception {
    Path log = dir.resolve("start.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());

    OhMyRaspJava8Agent.premain("token=super-secret-value", null);

    String content = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
    assertTrue(content.contains("\"event\":\"ohmyrasp-java8-agent-start\""), content);
    assertTrue(content.contains("\"agent_args\":\"\""), "agent_args must remain scrubbed: " + content);
    assertFalse(content.contains("super-secret-value"), "raw agentArgs must not leak: " + content);
    assertTrue(
        content.contains("\"startup_mode\":\"" + RaspRuntime.startupMode() + "\""),
        "missing startup_mode: " + content);
    assertTrue(
        content.contains("\"startup_outside_request\":\"" + RaspRuntime.startupOutsideRequest() + "\""),
        "missing startup_outside_request: " + content);
  }
}
