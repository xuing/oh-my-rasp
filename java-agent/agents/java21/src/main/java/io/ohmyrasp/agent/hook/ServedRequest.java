package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.RequestContext;

/** The request that this thread serves, for the rest of the agent. Injected code never calls this. */
public final class ServedRequest {
  private ServedRequest() {}

  /** Whether that is {@code request}. Other threads may be working for it, too. */
  public static boolean is(RequestContext request) {
    RequestScope scope = RequestScope.current();
    return scope != null && scope.context == request;
  }

  /** The servlet request as the program sees it, or null. */
  public static Object object() {
    RequestScope scope = RequestScope.current();
    return scope == null ? null : scope.asTheProgramSeesIt();
  }
}
