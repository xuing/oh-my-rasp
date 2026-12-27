package io.ohmyrasp.agent.log;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hookmiss.HookMisses;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

final class HookMissLinesTest {
  @AfterEach
  void stop() {
    HookMisses.stop();
  }

  /** The worker also says to the host that the agent runs, and writes where the agent failed itself. */
  @Test
  void aTableThatCannotBeReadLeavesTheWorkerRunning() {
    HookMissLines.start("missing");
    HookMisses.release();
    assertTrue(Thread.getAllStackTraces().keySet().stream().anyMatch(thread -> thread.getName().equals(HookMisses.RUNNING)));
  }
}
