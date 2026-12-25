package io.ohmyrasp.agent.hook;

/** The request that this thread serves, for the rest of the agent. Injected code never calls this. */
public final class ServedRequest {
  private ServedRequest() {}

  /** The servlet request as the program sees it, or null. */
  public static Object object() {
    RequestScope scope = RequestScope.current();
    return scope == null ? null : scope.asTheProgramSeesIt();
  }
}
