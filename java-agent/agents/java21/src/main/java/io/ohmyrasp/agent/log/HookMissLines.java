package io.ohmyrasp.agent.log;

import io.ohmyrasp.agent.hookmiss.HookExpectations;
import io.ohmyrasp.agent.hookmiss.HookMissSink;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.util.ThreadMark;

/**
 * The agent's hook-miss writer: each diagnostic is one {@code "kind":"diagnostic"} line through
 * {@link JsonEventLogger#recordDiagnostic}, a path of its own that never uses the detections' queue or batches,
 * and which the daemon classifies by its {@code kind} and never uploads as an attack.
 */
public final class HookMissLines implements HookMissSink {
  private final JsonEventLogger logger;

  public HookMissLines(JsonEventLogger logger) {
    this.logger = logger;
  }

  /**
   * Turns the report on with the shipped table, before the transformer is added, held: what a class loaded during
   * the start reports is queued and written only after {@link HookMisses#release}, which the start calls once it
   * has committed ({@link HookMisses#stop} drops it when the start fails). Without a table that can be read no miss
   * is found, and the rest goes on: the agent protects, its own failures are written, and the host sees that it runs.
   */
  public static void start() {
    start("primary");
  }

  static void start(String family) {
    HookExpectations expected;
    try {
      expected = HookExpectations.load(family);
    } catch (Throwable unavailable) {
      // One status line, whatever the debug flag.
      System.err.println("[OHMYRASP] hook-miss report unavailable (protection is not affected): " + unavailable);
      expected = HookExpectations.parse("");
    }
    HookMisses.startHeld(expected, new HookMissLines(JsonEventLogger.get()));
  }

  @Override
  public void write(String diagnostic, String fields) {
    logger.recordDiagnostic(diagnostic, fields);
  }

  @Override
  public ThreadMark enterOwnIo() {
    return AgentOwnIo.enter();
  }

  @Override
  public void exitOwnIo(ThreadMark entered) {
    AgentOwnIo.exit(entered);
  }
}
