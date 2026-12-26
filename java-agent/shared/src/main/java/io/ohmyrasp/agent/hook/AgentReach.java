package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.util.ThreadMark;

/**
 * Whether a class loader can resolve the agent's own hook classes.
 *
 * <p>Transformers call {@link #reaches} before returning rewritten bytecode. The probe does not cache loaders:
 * application-defined equality and hashing must not run during transformation. The rest is called by every
 * {@code loadClass} of the program, also while the hooks are off, because rewritten code has to link.
 */
public final class AgentReach {
  private static final ThreadLocal<ThreadMark> PROBING = new ThreadLocal<ThreadMark>();

  private AgentReach() {}

  public static boolean isAgents(String className) {
    return className != null && className.startsWith("io.ohmyrasp.agent.");
  }

  /** Whether {@code type} is one of the agent itself: a program cannot add a JAR to the loader of the platform, where ours are. */
  public static boolean isOurs(Class<?> type) {
    return type != null && type.getClassLoader() == AgentReach.class.getClassLoader() && isAgents(type.getName());
  }

  /** Finds a class of the agent for a loader that would not. */
  public static Class<?> load(String className) throws ClassNotFoundException {
    return Class.forName(className, false, AgentReach.class.getClassLoader());
  }

  /**
   * Whether {@code loader} resolves both {@link HookActivation} and the hooks facade the injected code
   * calls ({@code facadeClass}, binary name) to the agent's own Class objects. A loader that resolves one but not
   * the other would run half-wired injected code, so it does not reach the agent.
   */
  public static boolean reaches(ClassLoader loader, String facadeClass) {
    if (loader == null) {
      return true;
    }
    ThreadMark probing = ThreadMark.of(PROBING);
    if (probing.isSet) {
      return true;
    }
    probing.isSet = true;
    try {
      if (Class.forName("io.ohmyrasp.agent.hook.HookActivation", false, loader) != HookActivation.class) {
        return false;
      }
      return Class.forName(facadeClass, false, loader)
          == Class.forName(facadeClass, false, AgentReach.class.getClassLoader());
    } catch (Throwable notVisible) {
      return false;
    } finally {
      probing.isSet = false;
    }
  }
}
