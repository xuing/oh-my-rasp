package com.usthe.sureness.util;

/** Stands for the class of Sureness with this name. The agent finds it by its name. */
public final class SurenessContextHolder {
  /** Whom this thread knows, or null. */
  public static Subject subject;

  private SurenessContextHolder() {}

  public static Subject getBindSubject() {
    return subject;
  }

  /** @param getTargetResource the page he asked for, and how, such as {@code /monitors===get} */
  public record Subject(String getTargetResource) {}
}
