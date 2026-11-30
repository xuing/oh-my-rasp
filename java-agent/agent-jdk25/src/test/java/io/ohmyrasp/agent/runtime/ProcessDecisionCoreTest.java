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
  void processLaunchHonorsAlgorithmSwitchesByCanonicalIdAndExactBackportAlias() {
    ProcessBuilder exploit = new ProcessBuilder("cat", "/etc/passwd");
    ProcessBuilder benignCmd = new ProcessBuilder("echo", "ok");
    List<String> solrStack = List.of("org.apache.solr.core.RunExecutableListener");

    // Disable by canonical ID suppresses command_common before blocking, without suppressing command_config_listener.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\",\"algorithms\":{\"command_common\":false}}"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeRuntimeExecString("cat /etc/passwd"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeRuntimeExecArray(new String[] {"cat", "/etc/passwd"}));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(benignCmd, solrStack));

    // Disabling the umbrella backport rule id does not alias-disable primary command_common.
    assertTrue(
        AgentRuntime.get()
            .apply("{\"mode\":\"block\",\"algorithms\":{\"java8_command_execution_exploit_primitive\":false}}"));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));

    // Disabling a 1:1 backport alias (java8_command_execution_shell_meta -> command_userinput) suppresses command_userinput.
    assertTrue(
        AgentRuntime.get()
            .apply("{\"mode\":\"block\",\"algorithms\":{\"java8_command_execution_shell_meta\":false}}"));
    assertTrue(!AgentRuntime.get().isAlgorithmEnabled("command_userinput"));
    assertTrue(AgentRuntime.get().isAlgorithmEnabled("command_common"));

    // Clearing switches restores blocking.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"block\",\"algorithms\":{}}"));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeProcessBuilderStart(exploit));
  }

  @Test
  void detectorBlockActionIsPreservedWithoutModePolicyOrLegacyBlockFlag() {
    String resource = "https://example.invalid/report.class";
    System.clearProperty("ohmyrasp.block");
    OhMyRaspHooks.installPolicy(io.ohmyrasp.agent.policy.AgentPolicy.absent(), "");
    AgentRuntime.get().reloadIfChanged(Path.of("/nonexistent/ohmyrasp-detector-action-test.json"));
    assertEquals(null, AgentRuntime.get().mode());
    OhMyRaspHooks.enterHttpRequest(new MinimalRequest(), new Object());
    assertTrue(OhMyRaspHooks.currentRequest().active());
    // DeserializationDetector emits action="block" inside an active request; DecisionCore preserves it.
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeFastjsonClassResource(resource));
    // Explicit monitor mode downgrades detector block to monitor/log.
    assertTrue(AgentRuntime.get().apply("{\"mode\":\"monitor\"}"));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFastjsonClassResource(resource));
  }

  public static final class MinimalRequest {
    public String getMethod() {
      return "POST";
    }

    public String getRequestURI() {
      return "/api/parse";
    }

    public String getQueryString() {
      return "";
    }

    public java.util.Map<String, List<String>> getParameterMap() {
      return java.util.Map.of();
    }

    public java.util.Enumeration<String> getHeaderNames() {
      return java.util.Collections.emptyEnumeration();
    }

    public String getHeader(String name) {
      return null;
    }
  }
}
