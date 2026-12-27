package io.ohmyrasp.agent.runtime;

import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.util.ThreadMark;

/**
 * Marks the agent's own event and control-file I/O on the current thread. While it is marked the
 * hooks neither report nor block, so a log or control path that matches a file rule cannot
 * re-enter them.
 */
public final class AgentOwnIo {
  private static final ThreadLocal<ThreadMark> ACTIVE = new ThreadLocal<>();
  private static final String SELF = AgentOwnIo.class.getName();

  private AgentOwnIo() {}

  public static boolean active() {
    return ThreadMark.of(ACTIVE).isSet;
  }

  /**
   * Marks this thread. The agent looks away from what a marked thread does, so only a class of ours can do that. Whoever gets
   * the program to call one method, as an expression can, does not.
   *
   * @return what {@link #exit} needs, or null when it was marked already: only the outermost caller clears it
   */
  public static ThreadMark enter() {
    boolean[] isOurs = {false};
    Platform.get().callers((type, caller, call) -> {
      if (caller.equals(SELF)) return true;
      isOurs[0] = caller.startsWith("io.ohmyrasp.agent.");
      return false;
    });
    return isOurs[0] ? ThreadMark.of(ACTIVE).set() : null;
  }

  public static void exit(ThreadMark entered) {
    if (entered != null) entered.isSet = false;
  }
}
