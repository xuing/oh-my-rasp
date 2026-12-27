package io.ohmyrasp.agent.observe;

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
}
