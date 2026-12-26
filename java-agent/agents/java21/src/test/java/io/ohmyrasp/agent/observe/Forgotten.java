package io.ohmyrasp.agent.observe;

/** What the agent learnt about the program of one test says nothing about that of the next. */
public final class Forgotten {
  private Forgotten() {}

  public static void applications() {
    WebRoots.SEEN.clear();
    Habits.KNOWN.clear();
    Settings.ENVIRONMENTS.clear();
    Settings.last = null;
  }
}
