package io.ohmyrasp.agent.runtime;

import io.ohmyrasp.agent.util.ThreadMark;

/**
 * Marks the agent's own event and control-file I/O on the current thread. While it is marked the
 * hooks neither report nor block, so a log or control path that matches a file rule cannot
 * re-enter them.
 */
public final class AgentOwnIo {
  private static final ThreadLocal<ThreadMark> ACTIVE = new ThreadLocal<>();

  private AgentOwnIo() {}

  public static boolean active() {
    return ThreadMark.of(ACTIVE).isSet;
  }

  /** Marks this thread. @return what {@link #exit} needs, or null when it was marked already: only the outermost caller clears it */
  public static ThreadMark enter() {
    return ThreadMark.of(ACTIVE).set();
  }

  public static void exit(ThreadMark entered) {
    if (entered != null) entered.isSet = false;
  }
}
