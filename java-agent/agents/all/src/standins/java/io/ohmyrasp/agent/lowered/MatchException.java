package io.ohmyrasp.agent.lowered;

/** What a switch throws that has no case for a value. */
public final class MatchException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  public MatchException(String message, Throwable cause) {
    super(message, cause);
  }
}
