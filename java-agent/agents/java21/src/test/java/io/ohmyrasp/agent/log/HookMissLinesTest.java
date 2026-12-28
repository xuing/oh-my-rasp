package io.ohmyrasp.agent.log;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hookmiss.HookMisses;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class HookMissLinesTest {
  @AfterEach
  void stop() {
    HookMisses.stop();
  }

  /** The worker also says to the host that the agent runs, and writes where the agent failed itself. */
  @Test
  void aTableThatCannotBeReadLeavesTheWorkerRunning(@TempDir Path directory) {
    HookMissLines.start(directory.resolve("missing.jar").toFile());
    HookMisses.release();
    assertTrue(Thread.getAllStackTraces().keySet().stream().anyMatch(thread -> thread.getName().equals(HookMisses.RUNNING)));
  }
}
