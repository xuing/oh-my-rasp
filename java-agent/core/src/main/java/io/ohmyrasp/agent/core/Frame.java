package io.ohmyrasp.agent.core;

/**
 * One call on the stack, innermost first.
 *
 * @param names whether this class's own code names the platform method that was reached through it. Code that calls a
 *     method always does. Code that was told by data which method to call does not. What the platform does inside itself
 *     counts as named, except where the platform itself runs what data says, as it does for an object stream.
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
