package io.ohmyrasp.agent.hook;

/**
 * Whether a class loader can resolve the agent's own hook classes.
 *
 * <p>Transformers call this before returning rewritten bytecode. It is never called from injected code. The probe does
 * not cache loaders: application-defined equality and hashing must not run during transformation.
 */
public final class AgentReach {
  private static final ThreadLocal<Boolean> PROBING = new ThreadLocal<Boolean>();

  private AgentReach() {}

  /**
   * Whether {@code loader} resolves both {@link HookActivation} and the hooks facade the line's injected code
   * calls ({@code facadeClass}, binary name) to the agent's own Class objects. A loader that resolves one but not
   * the other would run half-wired injected code, so it does not reach the agent.
   */
  public static boolean reaches(ClassLoader loader, String facadeClass) {
    if (loader == null) {
      return true;
    }
    if (PROBING.get() != null) {
      return true;
    }
    PROBING.set(Boolean.TRUE);
    try {
      if (Class.forName("io.ohmyrasp.agent.hook.HookActivation", false, loader) != HookActivation.class) {
        return false;
      }
      return Class.forName(facadeClass, false, loader)
          == Class.forName(facadeClass, false, AgentReach.class.getClassLoader());
    } catch (Throwable notVisible) {
      return false;
    } finally {
      PROBING.remove();
    }
  }
}
