package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.java8.Java8RaspBlockException;
import io.ohmyrasp.agent.java8.Java8RaspHooks;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end equivalence verification of backport process-launch hooks and per-algorithm switches
 * on {@link io.ohmyrasp.agent.decision.DecisionCore}: OFF, monitor, block, per-algorithm disable
 * (by canonical ID and by backport alias), {@code outside_request=log}, and always-block exploit
 * signatures.
 */
final class Java8ProcessDecisionCoreTest {
  @TempDir Path tempDir;

  @AfterEach
  void cleanup() {
    Java8RaspHooks.afterHttpRequest();
    System.clearProperty("ohmyrasp.java8.log");
    System.clearProperty("ohmyrasp.java8.block");
    ControlAccess.poll(tempDir.resolve("absent-control.json"));
  }

  @Test
  void processLaunchHonorsOffMonitorBlockAndAlwaysBlockExploitSignatures() throws Exception {
    Path control = tempDir.resolve("control.json");
    Path events = tempDir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", events.toString());
    ProcessBuilder exploit = new ProcessBuilder("cat", "/etc/passwd");

    // OFF suppresses without blocking or writing an event.
    write(control, "{\"mode\":\"off\"}");
    ControlAccess.poll(control);
    assertDoesNotThrow(() -> Java8RaspHooks.beforeProcessBuilderStart(exploit));
    assertFalse(Files.exists(events));

    // MONITOR logs without blocking.
    write(control, "{\"mode\":\"monitor\"}");
    ControlAccess.poll(control);
    assertDoesNotThrow(() -> Java8RaspHooks.beforeProcessBuilderStart(exploit));
    String logged = new String(Files.readAllBytes(events), StandardCharsets.UTF_8);
    assertTrue(logged.contains("command_execution_exploit_primitive"), logged);
    assertTrue(logged.contains("\"action\":\"log\""), logged);

    // BLOCK blocks the exploit.
    write(control, "{\"mode\":\"block\"}");
    ControlAccess.poll(control);
    assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeProcessBuilderStart(exploit));

    // outside_request=log: intrinsic exploit signature STILL blocks outside a request.
    write(control, "{\"mode\":\"block\",\"outside_request\":\"log\"}");
    ControlAccess.poll(control);
    assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeProcessBuilderStart(exploit));
    assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeRuntimeExecString("bash -i"));
  }

  @Test
  void perAlgorithmSwitchSuppressesBeforeEnforcementByCanonicalIdOrBackportAlias() throws Exception {
    Path control = tempDir.resolve("control.json");
    Path events = tempDir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", events.toString());
    ProcessBuilder exploit = new ProcessBuilder("cat", "/etc/passwd");

    // Disabling command_common suppresses command_arguments process-launch findings without
    // over-broadly disabling unrelated command_execution_exploit_primitive bases (e.g. remote_bean_init_dispatch).
    write(control, "{\"mode\":\"block\",\"algorithms\":{\"command_common\":false}}");
    ControlAccess.poll(control);
    assertFalse(RaspRuntime.isAlgorithmEnabled("command_common"));
    assertTrue(RaspRuntime.isAlgorithmEnabled("java8_command_execution_exploit_primitive"));
    assertDoesNotThrow(() -> Java8RaspHooks.beforeProcessBuilderStart(exploit));
    assertDoesNotThrow(() -> Java8RaspHooks.beforeRuntimeExecArray(new String[] {"cat", "/etc/passwd"}));
    assertFalse(Files.exists(events), "disabled command_common must not emit command_arguments events");

    BackportHooks.Finding springRemoteInit =
        new BackportHooks.Finding(
            "java8_command_execution_exploit_primitive",
            95,
            "Spring remote bean init process launch",
            "command",
            "id",
            "remote_bean_init_dispatch");
    assertTrue(
        BackportEventWriter.decide(springRemoteInit, false).blocks(),
        "command_common=false must not suppress remote_bean_init_dispatch");

    // Disabling command_spring_remote_init suppresses remote_bean_init_dispatch without suppressing command_common.
    write(control, "{\"mode\":\"block\",\"algorithms\":{\"command_spring_remote_init\":false}}");
    ControlAccess.poll(control);
    assertTrue(
        BackportEventWriter.decide(springRemoteInit, false).suppressed(),
        "command_spring_remote_init=false must suppress remote_bean_init_dispatch");
    assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeProcessBuilderStart(exploit));

    // Disabling by backport ID ("java8_command_execution_exploit_primitive") suppresses before enforcement.
    Path umbrellaEvents = tempDir.resolve("umbrella-events.jsonl");
    System.setProperty("ohmyrasp.java8.log", umbrellaEvents.toString());
    write(control, "{\"mode\":\"block\",\"algorithms\":{\"java8_command_execution_exploit_primitive\":false}}");
    ControlAccess.poll(control);
    assertDoesNotThrow(() -> Java8RaspHooks.beforeProcessBuilderStart(exploit));
    assertTrue(BackportEventWriter.decide(springRemoteInit, false).suppressed());
    assertFalse(Files.exists(umbrellaEvents), "disabled backport umbrella id must not emit events");

    // Disabling another family (e.g. sql_userinput) does not affect command_common.
    write(control, "{\"mode\":\"block\",\"algorithms\":{\"sql_userinput\":false}}");
    ControlAccess.poll(control);
    assertTrue(RaspRuntime.isAlgorithmEnabled("command_common"));
    assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeProcessBuilderStart(exploit));

    // Disabling file_sensitive_read via its canonical/alias key also suppresses non-process backport hooks.
    Path fileEvents = tempDir.resolve("file-events.jsonl");
    System.setProperty("ohmyrasp.java8.log", fileEvents.toString());
    write(control, "{\"mode\":\"block\",\"algorithms\":{\"file_sensitive_read\":false}}");
    ControlAccess.poll(control);
    assertDoesNotThrow(() -> Java8RaspHooks.beforeFileRead("/etc/passwd"));
    assertFalse(Files.exists(fileEvents), "disabled file_sensitive_read must neither block nor log");

    // Re-enabling via empty algorithms map restores blocking.
    write(control, "{\"mode\":\"block\",\"algorithms\":{}}");
    ControlAccess.poll(control);
    assertEquals(RaspRuntime.Mode.BLOCK, RaspRuntime.mode());
    assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeFileRead("/etc/passwd"));
  }

  private static void write(Path path, String content) throws Exception {
    Files.write(path, content.getBytes(StandardCharsets.UTF_8));
  }
}
