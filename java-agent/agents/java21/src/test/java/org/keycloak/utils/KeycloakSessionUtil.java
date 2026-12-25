package org.keycloak.utils;

/** Stands for the class of Keycloak with this name. The agent finds it by its name. */
public final class KeycloakSessionUtil {
  /** Whom this thread works for, or null. */
  public static String user;

  private KeycloakSessionUtil() {}

  /** There is one for each request, even when nobody logged in. */
  public static Session getKeycloakSession() {
    return new Session(new Context(user));
  }

  public record Session(Context getContext) {}

  public record Context(String getUserSession) {}
}
