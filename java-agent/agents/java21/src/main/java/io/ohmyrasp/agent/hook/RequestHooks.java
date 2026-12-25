package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Ask;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.runtime.OwnRights;
import java.security.PrivilegedAction;
import java.util.List;
import java.util.Map;

/** What a request goes through: it comes in, the program reads its parameters and its body, and it is answered. */
final class RequestHooks {
  /** Stands for a request that never reached the program, because it was answered with the page for refused ones. */
  static final Object REFUSED = new Object();

  private RequestHooks() {}

  /**
   * The server hands a request to the program, or the program hands it on to its next filter or another page.
   *
   * @return what {@link #exit} needs, or null when this is not where the request came in
   */
  static Object enter(Object request, Object response) {
    RequestScope outer = RequestScope.current();
    if (outer != null) {
      outer.handOn(request);
      return null;
    }
    if (request == null || HookEmission.detectionDisabled()) return null;
    long started = System.nanoTime();
    RequestScope scope = null;
    try {
      scope = OwnRights.run((PrivilegedAction<RequestScope>) () -> RequestScope.begin(request, response));
      RequestBodyCapture.begin(request);
      inspectArrival(scope);
    } catch (OhMyRaspBlockException refused) {
      exit(scope);
      if (refused.redirected()) return REFUSED;
      throw refused;
    } catch (Throwable failure) {
      HookEmission.quiet("enterRequest", failure);
    }
    HookEmission.events().sampleHookLatency("http_request", HookEmission.elapsedMicros(started));
    return scope;
  }

  static void exit(Object entered) {
    if (!(entered instanceof RequestScope scope)) return;
    try {
      ResponseHooks.inspect();
    } finally {
      scope.end();
      RequestBodyCapture.end();
      Operations.leave();
    }
  }

  private static void inspectArrival(RequestScope scope) {
    RequestContext context = scope.context;
    String type = context.dispatcherType();
    if (type == null || type.equals("REQUEST")) Operations.enter(context, includedPage(scope.request));
    inspect(context);
    SemanticHooks.probeRequest("HttpServlet.service", context, true);
  }

  /** The page of which the request says that this server is including it. Only the server itself may say that. */
  private static String includedPage(Object request) {
    for (String api : List.of("javax", "jakarta")) {
      String page = attribute(request, api + ".servlet.include.servlet_path") + attribute(request, api + ".servlet.include.path_info");
      if (page.isEmpty()) page = attribute(request, api + ".servlet.include.request_uri");
      if (!page.isEmpty()) return page;
    }
    return null;
  }

  private static String attribute(Object request, String name) {
    return Ask.with(request, "getAttribute", name) instanceof String value ? value : "";
  }

  /** Looks at everything that is known of the request. It is asked again whenever the program has read more. */
  private static void inspect(RequestContext context) {
    Operations.request(context);
    NamedRules.inspect(context);
  }

  /** The request that is served here, with all that the program has read of it by now. */
  static RequestContext current() {
    RequestScope scope = RequestScope.current();
    if (scope == null) return WebFluxRequestScope.currentOr(RequestContext.empty());
    takeOverBody(scope);
    return scope.context;
  }

  /** The program asked {@code receiver} for the parameter {@code name}, or for all when it is null, and got {@code result}. */
  static void parametersRead(Object result, Object receiver, String name) {
    RequestScope scope = RequestScope.current();
    if (scope == null) return;
    scope.refuseAgain();
    if (HookEmission.detectionDisabled()) return;
    try {
      if (!OwnRights.run((PrivilegedAction<Boolean>) () -> scope.learn(receiver, name, result))) return;
      inspect(scope.context);
      SemanticHooks.probeRequest("HttpServlet.service", scope.context, false);
    } catch (OhMyRaspBlockException refused) {
      throw refuse(scope, refused);
    } catch (Throwable failure) {
      HookEmission.quiet("parametersRead", failure);
    }
  }

  /** The program asked an uploaded file for the name that the client gave it. */
  static void uploadNamed(String name) {
    RequestScope scope = RequestScope.current();
    if (scope == null) return;
    scope.refuseAgain();
    if (name != null) scope.context.learn(Map.of("filename", List.of(name)));
  }

  static void forwarded(String page) {
    RequestScope scope = RequestScope.current();
    if (scope != null && page != null) scope.addParametersOf(page);
    Operations.forward(page);
  }

  private static OhMyRaspBlockException refuse(RequestScope scope, OhMyRaspBlockException refused) {
    scope.refuse(refused);
    RequestBodyCapture.deny(refused);
    return refused;
  }

  /** The program has read the body to its end, or as far as we keep it. */
  static void bodyRead() {
    RequestScope scope = RequestScope.current();
    if (scope == null) return;
    long started = System.nanoTime();
    takeOverBody(scope);
    HookEmission.events().sampleHookLatency("http_request_body", HookEmission.elapsedMicros(started));
  }

  private static void takeOverBody(RequestScope scope) {
    RequestBody body = RequestBodyCapture.current();
    if (body == null || body.version() == 0 || HookEmission.detectionDisabled()) return;
    RequestBodySnapshot read = body.snapshot();
    if (read == null || read == scope.context.bodySnapshot()) return;
    scope.context.observeBody(read);
    if (!body.evaluate()) return;
    try {
      inspect(scope.context);
      SemanticHooks.probeRequest("HttpServlet.service", scope.context, false);
      if (read.isText()) SemanticHooks.probeRequestBody(scope.context, read.text());
    } catch (OhMyRaspBlockException refused) {
      throw refuse(scope, refused);
    } catch (Throwable failure) {
      HookEmission.quietBody(failure);
    }
  }
}
