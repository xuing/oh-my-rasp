package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.RequestContext;
import java.util.List;

/** The request that this thread serves, for the rest of the agent. Injected code never calls this. */
public final class ServedRequest {
  private ServedRequest() {}

  /** The servlet request as the program sees it, or null. */
  public static Object object() {
    return RequestHooks.dispatch().servletRequest();
  }

  /**
   * What was known of the request in every dispatch of {@code context}, from its own out to the one the request came in
   * with. A program may have handed the request on to other pages of its own.
   */
  public static List<RequestContext> dispatchesOf(RequestContext context) {
    return RequestHooks.dispatchesOf(context);
  }
}
