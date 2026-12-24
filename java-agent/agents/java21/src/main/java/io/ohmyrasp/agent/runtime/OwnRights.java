package io.ohmyrasp.agent.runtime;

import java.security.AccessController;
import java.security.PrivilegedAction;

/**
 * Runs our own work with our own permissions. We work in the middle of a call of the program, so a security manager would
 * ask every class of the program that is waiting whether it may do what we do. That refuses our work, and where the
 * platform is just about to find out what such a class may do, it asks the same question again and the program fails.
 * A thread started here keeps our permissions as well.
 */
public final class OwnRights {
  private OwnRights() {}

  @SuppressWarnings("removal")
  public static <T> T run(PrivilegedAction<T> work) {
    // Where Java has no security manager any more, this only calls the work.
    return AccessController.doPrivileged(work);
  }
}
