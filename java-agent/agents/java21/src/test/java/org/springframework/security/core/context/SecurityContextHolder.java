package org.springframework.security.core.context;

/** Stands for the class of Spring Security with this name. The agent finds it by its name. */
public final class SecurityContextHolder {
  /** The login of this request, or null when the program does not use Spring Security. */
  public static Object login;

  private SecurityContextHolder() {}

  public static Context getContext() {
    return new Context(login);
  }

  public record Context(Object getAuthentication) {}

  /** @param isAuthenticated whether the password was right */
  public record UsernamePasswordAuthenticationToken(boolean isAuthenticated) {}

  /** Whoever has not logged in. Spring says that he is authenticated. */
  public record AnonymousAuthenticationToken(boolean isAuthenticated) {}
}
