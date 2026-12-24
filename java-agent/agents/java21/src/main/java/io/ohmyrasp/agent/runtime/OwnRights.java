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
  // Later versions of Java have no security manager.
  private static final boolean POSSIBLE = Runtime.version().feature() < 24;

  private OwnRights() {}

  @SuppressWarnings("removal")
  public static <T> T run(PrivilegedAction<T> work) {
    return POSSIBLE && System.getSecurityManager() != null ? AccessController.doPrivileged(work) : work.run();
  }
}
