package io.ohmyrasp.agent.log;

/** The agent's own writer of diagnostics, for tests of other packages. Only the agent can make one. */
public final class OwnLines {
  private OwnLines() {}

  public static HookMissLines to(JsonEventLogger logger) {
    return new HookMissLines(logger);
  }
}
