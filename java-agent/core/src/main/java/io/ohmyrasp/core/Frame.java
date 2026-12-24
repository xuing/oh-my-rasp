package io.ohmyrasp.core;

/**
 * One call on the stack, innermost first.
 *
 * @param names whether this class's own file names the method it reached below it. Code that calls a method always does.
 *     Code that was told by data which method to call does not. Always true for the platform's direct calls.
 */
public record Frame(String type, String method, Kind kind, boolean names) {
  public enum Kind {
    /** The Java platform itself. */
    PLATFORM,
    /** A class that some file of the program holds. */
    PROGRAM,
    /** A class that no file holds: it was made while the program ran. */
    GENERATED
  }
}
