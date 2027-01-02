package io.ohmyrasp.agent.runtime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.contract.ContractFiles;
import io.ohmyrasp.agent.log.JsonEventLogger;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** An agent that does not do what its control file says tells so: the application's log, and the daemon. */
final class ControlRefusalTest {
  private final PrintStream before = System.err;
  private final ByteArrayOutputStream said = new ByteArrayOutputStream();
  @TempDir Path dir;
  private Path file;
  private Path log;
  private AgentRuntime runtime;

  @BeforeEach
  void anAgentThatFollowsItsFile() throws Exception {
    System.setErr(new PrintStream(said, true, StandardCharsets.UTF_8));
    // The directory of the test itself is one that only its owner can write.
    Path control = Files.createDirectory(dir.resolve("control"));
    file = control.resolve("control.json");
    log = dir.resolve("events.jsonl");
  }

  @AfterEach
  void restore() {
    System.setErr(before);
  }

  private void start() {
    runtime = AgentRuntimeTest.startPolling(file);
    PrintStream nowhere = new PrintStream(new ByteArrayOutputStream());
    runtime.reportTo(JsonEventLogger.newForTesting(null, log.toString(), 0, true, nowhere, nowhere));
  }

  private void everybodyMayWriteTheDirectory(boolean may) throws Exception {
    Files.setPosixFilePermissions(file.getParent(), PosixFilePermissions.fromString(may ? "rwxrwxrwx" : "rwxr-xr-x"));
  }

  private List<String> lines() {
    return said.toString(StandardCharsets.UTF_8).lines().toList();
  }

  @Test
  void aDirectoryThatEverybodyCanWrite() throws Exception {
    Files.writeString(file, "{\"mode\":\"block\"}");
    everybodyMayWriteTheDirectory(true);
    start(); // reads the file once

    runtime.reloadIfChanged();
    runtime.reloadIfChanged();
    runtime.reloadIfChanged();

    assertEquals(List.of("[OHMYRASP] The control file " + file + " is not followed: directory " + file.getParent()
        + " can be written by every user. The agent keeps mode=monitor, so it blocks nothing."), lines(), "said once");
    String event = ContractFiles.normalizeEvent(ContractFiles.onlyLine(log)).replace(file.getParent().toString(), "/opt/app/shared");
    ContractFiles.assertGolden("events/primary/diagnostic-control-refused.json", event);

    everybodyMayWriteTheDirectory(false);
    runtime.reloadIfChanged();
    assertEquals(DetectionMode.BLOCK, runtime.mode());
    assertEquals("[OHMYRASP] The control file " + file + " is followed again.", lines().get(1));
  }

  @Test
  void aFileThatStopsBeingOne() throws Exception {
    Files.writeString(file, "{\"mode\":\"block\"}");
    start();

    Files.writeString(file, "{\"mode\":\"off\"");
    runtime.reloadIfChanged();
    assertEquals(List.of(), lines(), "the daemon may just be writing it");
    runtime.reloadIfChanged();

    assertEquals(1, lines().size());
    assertTrue(lines().get(0).endsWith("is not followed: it is not a well-formed control document. The agent keeps mode=block."), lines().get(0));
  }

  @Test
  void noFileIsNoRefusalAndTheProgramCannotSilenceOne() throws Exception {
    start();
    runtime.reloadIfChanged();
    runtime.reloadIfChanged();
    assertEquals(List.of(), lines());

    runtime.reportTo(null);
    Files.writeString(file, "[]");
    runtime.reloadIfChanged();
    runtime.reloadIfChanged();
    assertEquals(1, lines().size());
  }
}
