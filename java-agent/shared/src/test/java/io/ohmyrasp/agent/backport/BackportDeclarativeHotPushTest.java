package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class BackportDeclarativeHotPushTest {

  private static final class TestBlockException extends RuntimeException {
    TestBlockException(String message) {
      super(message);
    }
  }

  private static final BackportLine TEST_LINE =
      new BackportLine("8") {
        @Override
        public RuntimeException block(String message) {
          return new TestBlockException(message);
        }

        @Override
        public boolean isBlock(Throwable thrown) {
          return thrown instanceof TestBlockException;
        }
      };

  @AfterEach
  void cleanup() {
    RaspRuntime.stop();
    System.clearProperty("ohmyrasp.mode");
    System.clearProperty("ohmyrasp.control");
    System.clearProperty("ohmyrasp.log");
    System.clearProperty("ohmyrasp.java8.log");
    System.clearProperty("ohmyrasp.outside_request");
  }

  @Test
  void backportHotPushesDeclarativeRulesViaControlFileWithoutRestart(@TempDir Path dir)
      throws Exception {
    BackportLine.install(TEST_LINE);
    Path controlFile = dir.resolve("control.json");
    Path logFile = dir.resolve("events.jsonl");
    Files.write(controlFile, "{\"mode\":\"block\",\"revision\":1}".getBytes(StandardCharsets.UTF_8));

    System.setProperty("ohmyrasp.mode", "block");
    System.setProperty("ohmyrasp.control", controlFile.toString());
    System.setProperty("ohmyrasp.log", logFile.toString());
    System.setProperty("ohmyrasp.outside_request", "block");

    assertTrue(RaspRuntime.start());

    // 1. Inactive before rule push.
    assertFalse(RaspRuntime.controlSnapshot().declarativeRules.isActive());
    assertDoesNotThrow(() -> BackportSemanticHooks.probeCommand("ProcessImpl.start", "echo acme-zero-day"));

    // 2. Push log-only rule via control.json (default action=log).
    Files.write(
        controlFile,
        ("{"
                + "\"mode\":\"block\","
                + "\"outside_request\":\"block\","
                + "\"revision\":2,"
                + "\"custom_rules\":[{"
                + "  \"id\":\"bp_zero_day_cmd\","
                + "  \"hook\":\"command\","
                + "  \"arg_contains\":\"acme-zero-day\","
                + "  \"outside_request\":true"
                + "}]"
                + "}")
            .getBytes(StandardCharsets.UTF_8));
    RaspRuntime.pollControl(controlFile);
    assertTrue(RaspRuntime.controlSnapshot().declarativeRules.isActive());
    assertDoesNotThrow(
        () -> BackportSemanticHooks.probeCommand("ProcessImpl.start", "echo acme-zero-day"));

    // 3. Upgrade rule to action="block" -> immediately throws backport block exception.
    Files.write(
        controlFile,
        ("{"
                + "\"mode\":\"block\","
                + "\"outside_request\":\"block\","
                + "\"revision\":3,"
                + "\"custom_rules\":[{"
                + "  \"id\":\"bp_zero_day_cmd\","
                + "  \"hook\":\"command\","
                + "  \"action\":\"block\","
                + "  \"arg_contains\":\"acme-zero-day\","
                + "  \"outside_request\":true"
                + "}]"
                + "}")
            .getBytes(StandardCharsets.UTF_8));
    RaspRuntime.pollControl(controlFile);
    assertThrows(
        TestBlockException.class,
        () -> BackportSemanticHooks.probeCommand("ProcessImpl.start", "echo acme-zero-day"));

    // 4. Outside-request=log downgrades blocking outside a request to log-only.
    Files.write(
        controlFile,
        ("{"
                + "\"mode\":\"block\","
                + "\"outside_request\":\"log\","
                + "\"revision\":4,"
                + "\"custom_rules\":[{"
                + "  \"id\":\"bp_zero_day_cmd\","
                + "  \"hook\":\"command\","
                + "  \"action\":\"block\","
                + "  \"arg_contains\":\"acme-zero-day\","
                + "  \"outside_request\":true"
                + "}]"
                + "}")
            .getBytes(StandardCharsets.UTF_8));
    RaspRuntime.pollControl(controlFile);
    assertDoesNotThrow(
        () -> BackportSemanticHooks.probeCommand("ProcessImpl.start", "echo acme-zero-day"));
  }
}
