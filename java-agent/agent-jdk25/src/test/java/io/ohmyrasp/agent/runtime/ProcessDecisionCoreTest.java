package io.ohmyrasp.agent.runtime;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.OhMyRaspBlockException;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * End-to-end verification of primary process-launch hooks migrated onto {@link
 * io.ohmyrasp.agent.decision.DecisionCore}: OFF, monitor, block, per-algorithm disable (by
 * canonical ID and backport alias), {@code outside_request=log}, and always-block exploit
 * signatures.
 */
final class ProcessDecisionCoreTest {

  @AfterEach
  void restoreRuntime() {
    OhMyRaspHooks.exitHttpRequest();
    AgentRuntime.get().reloadIfChanged(Path.of("/nonexistent/ohmyrasp-process-decision-test.json"));
  }

  @Test
  void processLaunchHonorsOffMonitorBlockAndOutsideRequestLog() {
    ProcessBuilder exploit = new ProcessBuilder("cat", "/etc/passwd");

    // OFF suppresses completely.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"off\"}"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));

    // MONITOR detects without blocking.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"monitor\"}"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));

    // BLOCK blocks exploit signature.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\"}"));
    OhMyRaspBlockException blocked =
        assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));
    assertEquals("command_common", blocked.detection().algorithm());

    // outside_request=log: intrinsic exploit signature STILL blocks outside a request.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\",\"outside_request\":\"log\"}"));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));

    // outside_request=log: context-dependent Solr listener outside a request logs instead of blocking.
    ProcessBuilder benignCmd = new ProcessBuilder("echo", "ok");
    List<String> solrStack = List.of("org.apache.solr.core.RunExecutableListener");
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessBuilderStart(benignCmd, solrStack));

    // Inside a request (or with outside_request=block), Solr listener blocks.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\",\"outside_request\":\"block\"}"));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(benignCmd, solrStack));
  }

  @Test
  void processLaunchHonorsAlgorithmSwitchesByCanonicalIdAndBackportAlias() {
    ProcessBuilder exploit = new ProcessBuilder("cat", "/etc/passwd");

    // Disable by canonical ID suppresses before blocking.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\",\"algorithms\":{\"command_common\":false}}"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeRuntimeExecString("cat /etc/passwd"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeRuntimeExecArray(new String[] {"cat", "/etc/passwd"}));

    // Disable by backport alias ALSO suppresses primary command_common before blocking.
    assertTrue(
        AgentRuntime.get()
            .apply("{\"mode\":\"block\",\"algorithms\":{\"java8_command_execution_exploit_primitive\":false}}"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));

    // Clearing switches restores blocking.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\",\"algorithms\":{}}"));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));
  }
}
