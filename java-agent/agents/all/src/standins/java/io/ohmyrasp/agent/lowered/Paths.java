package io.ohmyrasp.agent.lowered;

import java.nio.file.Path;

/** What {@link Path} has got since Java 8, as far as the agent uses it. */
public final class Paths {
  private Paths() {}

  public static Path of(String first, String... more) {
    return java.nio.file.Paths.get(first, more);
  }
}
