package io.ohmyrasp.agent.hook;

/**
 * Whether the code the agent injects into application and JDK classes acts. Removing the transformer does not
 * remove what it already injected, and a class rewritten during a start that then fails keeps the calls; so every
 * method the injected code calls ({@code OhMyRaspHooks}, {@code DeserializationGuard}, and the helpers in
 * {@code :shared} that a visitor calls directly) first asks
 * {@link #inactive} and, when it is, returns at once with what the uninstrumented code would have had: no
 * detection, no event, no block, no request or scope state; a helper that stands in for an application call makes
 * that call. A scope exit is the exception: it takes the token its entry returned (null when the entry opened
 * nothing, as it does while the hooks are off) and undoes exactly that, whatever the flag says by then.
 * {@code FacadeTest} calls them all while the flag is off.
 *
 * <p>The hooks are off until {@code BootstrapAgent} commits the start, its last step. They stay on until somebody hands in
 * the object that they were turned on with ({@link #deactivate}). Only the one who made the start has it, and no method
 * gives it out: whatever code calls the methods it finds in this JVM does not turn them off. It is one static
 * volatile field of a class on the bootstrap search, so the injected calls of every loader see the same value: one
 * volatile read per hook entry once the agent runs. The warm-up calls the hooks before they are on, on its own thread only
 * ({@link #warmingUp}); no other thread sees them act before the commit.
 */
public final class HookActivation {
  private static final Object LOCK = new Object();
  /** What the hooks were turned on with first. Nothing else ever turns them on or off. */
  private static Object key;
  private static volatile boolean on;
  /** How often they were turned off. */
  private static volatile int endings;
  // The thread running the agent's Warmup, while it runs: the hooks act for it alone before the start commits.
  private static volatile Thread warmingUp;

  private HookActivation() {}

  /** True when a hook entry must do nothing: no start has committed, or it was ended. */
  public static boolean inactive() {
    return !on && warmingUp != Thread.currentThread();
  }

  /** Whether a start committed that nobody has ended. */
  public static boolean active() {
    return on;
  }

  /** How often the hooks were turned off. When that differs from before, they missed something in between. */
  public static int endings() {
    return endings;
  }

  /**
   * Turns the hooks on. Only the start calls it, as its last step.
   *
   * @param own turns them off again. Whoever brings another object than the first one gets nowhere, also while they are off
   * @return whether that turned them on
   */
  public static boolean activate(Object own) {
    synchronized (LOCK) {
      if (own == null || on || key != null && key != own) return false;
      key = own;
      on = true;
      return true;
    }
  }

  /** Turns the hooks off for whoever has the object that they were turned on with, and does nothing for others. */
  public static void deactivate(Object own) {
    synchronized (LOCK) {
      if (!on || key != own) return;
      endings++;
      on = false;
    }
  }

  /** Lets the hooks act on the current thread only, until {@link #endWarmUp}; the warm-up runs between the two. */
  static void beginWarmUp() {
    warmingUp = Thread.currentThread();
  }

  static void endWarmUp() {
    warmingUp = null;
  }
}
