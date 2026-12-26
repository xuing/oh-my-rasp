package io.micronaut.security.filters;

import io.micronaut.security.authentication.Authentication;

/** Stands for the filter of Micronaut Security. It asks everything that can tell who sent a request, and then its rules whether he may have that. */
public final class SecurityFilter {
  public void doFilter(Object request, String user) {
    checkRules(request, "the next filter", user == null ? null : new Authentication(user));
  }

  private void checkRules(Object request, Object chain, Authentication authentication) {}
}
