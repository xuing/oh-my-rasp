package io.ohmyrasp.agent.hookmiss;

import io.ohmyrasp.agent.util.ThreadMark;

/**
 * Where the hook-miss report writes its diagnostics: the agent's event writer. Called on the report's worker
 * thread, never on a class-loading thread.
 */
public interface HookMissSink {
  /**
   * Writes one diagnostic line. {@code diagnostic} is {@code hook_miss}, {@code hook_miss_suppressed} or
   * {@code hook_failure}; {@code fields} are the members that follow the ones the writer itself puts first, as JSON text without braces.
   */
  void write(String diagnostic, String fields);

  /** Marks this thread as doing the agent's own I/O, as the event writer does; null when it already was. */
  ThreadMark enterOwnIo();

  /** Clears what {@link #enterOwnIo} returned. */
  void exitOwnIo(ThreadMark entered);
}
