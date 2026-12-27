package io.ohmyrasp.agent.observe;

import java.lang.ref.WeakReference;

/** What the agent learnt about the program of one test says nothing about that of the next. */
public final class Forgotten {
  private Forgotten() {}

  public static void applications() {
    WebRoots.SEEN.clear();
    WebRoots.APPLICATIONS.clear();
    Habits.KNOWN.clear();
    Settings.ENVIRONMENTS.clear();
    Settings.READ.clear();
    Settings.last = null;
  }

  static void logins() {
    for (Login.Keeper each : Login.KEEPERS) each.loaders.clear();
  }

  /** As after a start, when nobody has come in yet. */
  public static void whoCameIn() {
    for (Login.Keeper each : Login.KEEPERS) for (WeakReference<ClassLoader> loader : each.loaders) if (loader.get() != null) Login.USED.remove(loader.get());
  }
}
