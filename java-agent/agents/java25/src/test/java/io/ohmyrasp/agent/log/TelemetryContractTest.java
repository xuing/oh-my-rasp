package io.ohmyrasp.agent.log;


import io.ohmyrasp.agent.contract.ContractFiles;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The telemetry and lifecycle lines of the primary agent, written by the real {@link JsonEventLogger}
 * and {@link RuleTimer}, against {@code contracts/agent-daemon/events/primary/}.
 */
final class TelemetryContractTest {
  @Test
  void aSampledHookLatencyIsATelemetryLine(@TempDir Path dir) throws Exception {
    Path log = dir.resolve("events.jsonl");
    PrintStream console = new PrintStream(new ByteArrayOutputStream());
    // Asynchronous with a sample rate of 1: the production telemetry path. Shutdown writes the queue.
    JsonEventLogger logger = JsonEventLogger.newForTesting(null, log.toString(), 1, false, console, console);

    logger.sampleHookLatency("http_request", 321);
    logger.shutdown(5000);

    ContractFiles.assertGolden("events/primary/telemetry.json", ContractFiles.normalizeEvent(ContractFiles.onlyLine(log)));
  }

  @Test
  void ruleTimingTelemetryMatchesGoldenContract() {
    RuleTimer timer = new RuleTimer();
    timer.recordSample("sql_userinput", true, 10000L);
    timer.recordSample("sql_userinput", false, 5000L);
    List<String> lines = timer.drainLines(30000L, ContractFiles.FIXED_TIMESTAMP);
    ContractFiles.assertGolden("events/primary/telemetry-rule-timing.json", lines.get(0));
  }

  @Test
  void primaryLifecycleStartMatchesGoldenContract() {
    String raw =
        JsonEventLogger.lifecycleStartJson(
            "java25", "25.0.0", "Example Vendor", "block", "block");
    ContractFiles.assertGolden(
        "events/primary/lifecycle-start.json", ContractFiles.normalizeEvent(raw));
  }
}
