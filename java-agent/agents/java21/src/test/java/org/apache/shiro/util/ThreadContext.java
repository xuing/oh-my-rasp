package org.apache.shiro.util;

/** Stands for the class of Shiro with this name. The agent finds it by its name. */
public final class ThreadContext {
  /** Who is there, or null when the program does not use Shiro. */
  public static Object subject;

  private ThreadContext() {}

  public static Object getSubject() {
    return subject;
  }

  /** @param isRemembered whether he only brings a cookie from an earlier visit */
  public record Subject(boolean isAuthenticated, boolean isRemembered) {}
}
