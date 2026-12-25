package org.springframework.security.core.context;

/** What Spring Security says about a client that did not log in. The agent asks it by these names. */
public final class SecurityContextHolder {
  public static SecurityContextHolder getContext() { return new SecurityContextHolder(); }
  public Object getAuthentication() { return new AnonymousAuthenticationToken(); }

  public static final class AnonymousAuthenticationToken {
    public boolean isAuthenticated() { return true; }
  }
}
