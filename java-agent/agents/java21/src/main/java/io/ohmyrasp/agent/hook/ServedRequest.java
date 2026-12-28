package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.RequestContext;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/** The request that this thread serves, for the rest of the agent. Injected code never calls this. */
public final class ServedRequest {
  /** What each thread serves now. */
  static final Map<Thread, RequestScope> SCOPES = new ConcurrentHashMap<>();

  private ServedRequest() {}

  /** The agent was taken out. The server may use the object of a request that it answers later for another one meanwhile. */
  public static void forgetAll() {
    if (!HookActivation.active()) RequestScope.LATER.clear();
  }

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

  /** The thread that serves a request for {@code page} from {@code port}, or null. Before it is done, its login has to say who that is. */
  public static Thread awaited(int port, Predicate<String> page) {
    for (Map.Entry<Thread, RequestScope> each : SCOPES.entrySet()) {
      RequestScope scope = each.getValue();
      if (scope.context.remotePort() != port || !page.test(scope.context.uri())) continue;
      scope.isAwaited = true;
      return each.getKey();
    }
    return null;
  }
}
