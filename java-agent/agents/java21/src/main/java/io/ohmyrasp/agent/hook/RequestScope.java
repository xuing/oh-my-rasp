package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Ask;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.semantic.SemanticRequestTrace;
import io.ohmyrasp.agent.util.WeakOwners;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The request that this thread serves, from where the server hands it to the program until it is answered. */
final class RequestScope {
  private static final ThreadLocal<RequestScope> CURRENT = new ThreadLocal<>();
  /** What is known of requests that the program answers later, in another thread. */
  static final WeakOwners<RequestContext> LATER = new WeakOwners<>();
  /** No program wraps a request as often as this. */
  private static final int DEEPEST = 32;

  /** The request and the answer as the server made them. */
  final Object request;
  final Object response;
  final RequestContext context;
  private final int endings = HookActivation.endings();
  /** The answer as far as it is written, or null while the program has written nothing. */
  ResponseHooks.Answer answer;
  /** What a model was told about this request, or null. */
  SemanticRequestTrace trace;

  /** The request as the program handed it on last. A login may have put one of its own around it. */
  private Object handedOn;
  /** Every object that turned out to stand for this request. */
  private final Set<Object> same = Collections.newSetFromMap(new IdentityHashMap<>());
  /** Parameters that the program wrote into the address of another page of its own. */
  private final Map<String, List<String>> added = new HashMap<>();
  /** The parameters all together as the program got them last, and how many there were. */
  private Object lastMap;
  private String page;
  private int lastSize;
  private OhMyRaspBlockException refusal;
  private boolean answered;
  /** Whether another thread that works for this request waits to hear who sent it. */
  volatile boolean isAwaited;

  private RequestScope(Object request, Object response, RequestContext context) {
    this.request = request;
    this.response = response;
    this.context = context;
    handedOn = request;
    same.add(request);
  }

  /** Whether the agent saw all of it. It may have been taken out and put in again meanwhile, and missed a piece of the body or of the answer. */
  boolean isWhole() {
    return endings == HookActivation.endings();
  }

  /** The request that this thread serves, or null. */
  static RequestScope current() {
    return CURRENT.get();
  }

  static RequestScope begin(Object request, Object response) {
    var scope = new RequestScope(request, response, contextOf(request));
    CURRENT.set(scope);
    ServedRequest.SCOPES.put(Thread.currentThread(), scope);
    return scope;
  }

  void end() {
    CURRENT.remove();
    ServedRequest.SCOPES.remove(Thread.currentThread());
    if (isWhole() && Boolean.TRUE.equals(Ask.of(request, "isAsyncStarted"))) LATER.put(request, context);
  }

  private static RequestContext contextOf(Object request) {
    Object type = Ask.of(request, "getDispatcherType");
    // The same request once more, and we know what the program has read of it already. Or it is another request, and the
    // server uses an old object for it.
    RequestContext known = LATER.remove(request);
    if (known != null && type != null && !type.toString().equals("REQUEST")) return known.withDispatcherType(type.toString());
    String query = Ask.text(request, "getQueryString");
    return new RequestContext(Ask.text(request, "getMethod"), Ask.text(request, "getRequestURI"), query, ServletQueryParameters.parse(query), headersOf(request))
        .sentFrom(Ask.text(request, "getRemoteAddr"), port(request, "getRemotePort"), port(request, "getLocalPort"))
        .withDispatcherType(type == null ? null : type.toString());
  }

  /** The page as the server found it for the program: decoded, without the name of the application. */
  String page() {
    if (page == null) page = Ask.text(request, "getServletPath") + Ask.text(request, "getPathInfo");
    return page.isEmpty() ? context.uri() : page;
  }

  private static int port(Object request, String call) {
    return Ask.of(request, call) instanceof Integer port ? port : 0;
  }

  /** A header that came more than once is one list, as the standard says. */
  private static Map<String, String> headersOf(Object request) {
    var headers = new LinkedHashMap<String, String>();
    if (!(Ask.of(request, "getHeaderNames") instanceof Enumeration<?> names)) return headers;
    while (names.hasMoreElements()) {
      String name = String.valueOf(names.nextElement());
      String between = name.equalsIgnoreCase("cookie") ? "; " : ", ";
      if (!(Ask.with(request, "getHeaders", name) instanceof Enumeration<?> values)) continue;
      while (values.hasMoreElements()) headers.merge(name, String.valueOf(values.nextElement()), (first, next) -> first + between + next);
    }
    return headers;
  }

  /** The program goes on with {@code request}, which may be its own object around the one that came in. */
  void handOn(Object request) {
    handedOn = request;
  }

  /** The request as the program sees it now. */
  Object asTheProgramSeesIt() {
    return isMine(handedOn) ? handedOn : request;
  }

  /** Whether {@code other} is this request, or something that the server or the program put around it. */
  boolean isMine(Object other) {
    if (same.contains(other)) return true;
    boolean mine = innermost(other) == innermost(request);
    if (mine) same.add(other);
    return mine;
  }

  private static Object innermost(Object request) {
    Object at = request;
    for (int depth = 0; depth < DEEPEST && Ask.of(at, "getRequest") instanceof Object inside; depth++) at = inside;
    return at;
  }

  /** The program is about to hand the request on to {@code page}, and may have written parameters into its address. */
  void addParametersOf(String page) {
    int question = page.indexOf('?');
    if (question >= 0) added.putAll(ServletQueryParameters.parse(page.substring(question + 1)));
  }

  /**
   * The program asked {@code receiver} for the parameter {@code name}, or for all of them, and got {@code result}. What it
   * got is what the client sent, read as the program reads it.
   *
   * @return the names of what it got, or none when we knew all of it
   */
  Set<String> learn(Object receiver, String name, Object result) {
    if (result == null || !isMine(receiver)) return Set.of();
    var got = new LinkedHashMap<String, List<String>>();
    if (name != null) {
      put(name, result, got);
      return context.learn(got) ? got.keySet() : Set.of();
    }
    if (!(result instanceof Map<?, ?> all) || all == lastMap && all.size() == lastSize) return Set.of();
    for (Map.Entry<?, ?> each : all.entrySet()) if (each.getKey() instanceof String key) put(key, each.getValue(), got);
    boolean isNews = context.learn(got);
    lastMap = all;
    lastSize = all.size();
    return isNews ? got.keySet() : Set.of();
  }

  private void put(String name, Object value, Map<String, List<String>> got) {
    var values = new ArrayList<String>();
    if (value instanceof String text) values.add(text);
    if (value instanceof String[] texts) Collections.addAll(values, texts);
    values.removeAll(added.getOrDefault(name, List.of()));
    if (!values.isEmpty()) got.put(name, values);
  }

  /** One of the program's methods is done with the request. Whoever got it last is the first of them. */
  void answered() {
    if (!answered) Operations.answered(isAwaited);
    answered = true;
  }

  /** From now on the program gets nothing from this request but {@code refusal}. */
  void refuse(OhMyRaspBlockException refusal) {
    this.refusal = refusal;
  }

  void refuseAgain() {
    if (refusal != null) throw refusal;
  }
}
