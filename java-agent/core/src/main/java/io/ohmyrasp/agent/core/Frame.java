package io.ohmyrasp.agent.core;

/** One call on the stack. */
public record Frame(String type, String method, Kind kind) {
  public enum Kind {
    /** The Java platform itself, and for a script the library of its language. */
    PLATFORM,
    /** A class that some file of the program holds. */
    PROGRAM,
    /** A class that no file holds: it was made while the program ran. */
    GENERATED
  }

  @Override
  public String toString() {
    return type + '.' + method;
  }
}
