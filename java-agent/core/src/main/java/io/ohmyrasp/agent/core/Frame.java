package io.ohmyrasp.agent.core;

import java.util.function.Supplier;

/**
 * One call on the stack.
 *
 * @param name asks for the name of its method, which takes longer than all the rest
 */
public record Frame(String type, Supplier<String> name, Kind kind) {
  public enum Kind {
    /** The Java platform itself, and for a script the library of its language. */
    PLATFORM,
    /** A class that some file of the program holds. */
    PROGRAM,
    /** A class that no file holds: it was made while the program ran. */
    GENERATED
  }

  public Frame(String type, String method, Kind kind) {
    this(type, () -> method, kind);
  }

  public String method() {
    return name.get();
  }

  @Override
  public String toString() {
    return type + '.' + method();
  }
}
