package io.dataease.utils;

/** Stands for the class of DataEase that keeps what the client's token says. */
public final class AuthUtils {
  public static Object user;

  private AuthUtils() {}

  public static Object getUser() {
    return user;
  }
}
