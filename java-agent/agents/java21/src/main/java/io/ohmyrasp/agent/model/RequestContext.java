package io.ohmyrasp.agent.model;

import io.ohmyrasp.agent.http.BodyValues;
import io.ohmyrasp.agent.http.InputCorrelation;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

public final class RequestContext implements io.ohmyrasp.agent.rules.request.HttpRequestView {
  /** The body cap, the same on every agent line: see {@link RequestBody#MAX_UNITS}. */
  private static final int MAX_BODY_CHARS = RequestBody.MAX_UNITS;
  private static final java.util.concurrent.atomic.AtomicReferenceFieldUpdater<RequestContext, Recorded> RECORDED =
      java.util.concurrent.atomic.AtomicReferenceFieldUpdater.newUpdater(RequestContext.class, Recorded.class, "recorded");
  private final String method;
  // The peer the container names (getRemoteAddr), or "" when it is not known.
  private final String remoteAddr;
  private final String uri;
  // The URI as the container has it and as the application's wrapper shows it, or null when only one is known. Shared
  // by every copy of this dispatch's request; it holds strings and the capture generation only.
  private final ServletUris servletUris;

  private static final class ServletUris {
    final String container;
    final long generation;
    volatile String wrapper;
    ServletUris(String container, String wrapper, long generation) {
      this.container = container;
      this.wrapper = wrapper;
      this.generation = generation;
    }
  }

  /** This request, which its container names {@code container} (null: not known) and its wrapper {@code wrapper} (null: not read). */
  public RequestContext withServletUris(String container, String wrapper, long generation) {
    return new RequestContext(method, remoteAddr, bodied, new ServletUris(container, wrapper, generation),
        dispatcherType, outermostDispatch, parameterSource, uri, query, parameters, headers, body);
  }

  public String containerUri() { return servletUris == null ? null : servletUris.container; }
  public String observedWrapperUri() { return servletUris == null ? uri : servletUris.wrapper; }
  public long uriCaptureGeneration() { return servletUris == null ? -1 : servletUris.generation; }
  public boolean sharesServletUris(RequestContext other) {
    return other != null && servletUris != null && servletUris == other.servletUris;
  }
  public void rememberWrapperUri(String wrapper) {
    if (servletUris != null) servletUris.wrapper = wrapper;
  }

  private final String query;
  private final Map<String, List<String>> parameters;
  private final Map<String, String> headers;
  private final String body;
  // Whether the request has a body that this context may tell of: it was built with one, the container parsed
  // parameters from it, or the application read some of it. Never cleared, and every copy has it, so that an event
  // made after forgetBody, or from a copy a rule redacted, still reports as on a request with a body (BodyEvidence).
  private volatile boolean bodied;
  // The live request to ask for the parameters of a form or multipart body once the application has asked for them
  // itself, or null when there is nothing left to ask. Only the context of the current dispatch has it, never a copy.
  // Until then the application may hold a value of the body that the agent has not seen: see bodyDerived.
  private final Object parameterSource;
  private final String dispatcherType;
  private final boolean outermostDispatch;
  // What the application has read of the body so far, set by the request-body hooks, with the inputs derived from
  // it: one object, replaced whole, so that a cache made from a state that forgetBody dropped is never published.
  private volatile Recorded recorded;
  // The body this context was built with, as a snapshot with its inputs, made on first use.
  private volatile Recorded given;
  // The version of the recorded body state the request rules were last decided on for this context (one context
  // per servlet dispatch: a state decided under an include is decided again for the route it returns to).
  private int bodyDecided;

  public RequestContext(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers) {
    this(method, uri, query, parameters, headers, "");
  }

  public RequestContext(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body) {
    this(method == null ? "" : method, "", false, null, "REQUEST", true, null, uri == null ? "" : uri,
        query == null ? "" : query, immutableCopy(parameters), inOrder(headers), boundedBody(body));
  }

  /** Sets every field: the only place that does. Nothing but what a comment says is null, and the maps are immutable. */
  private RequestContext(String method, String remoteAddr, boolean bodied, ServletUris servletUris,
      String dispatcherType, boolean outermostDispatch, Object parameterSource, String uri, String query,
      Map<String, List<String>> parameters, Map<String, String> headers, String body) {
    this.method = method;
    this.remoteAddr = remoteAddr;
    this.bodied = bodied || !body.isEmpty();
    this.servletUris = servletUris;
    this.dispatcherType = dispatcherType;
    this.outermostDispatch = outermostDispatch;
    this.parameterSource = parameterSource;
    this.uri = uri;
    this.query = query;
    this.parameters = parameters;
    this.headers = headers;
    this.body = body;
  }

  /** This request, received from {@code remoteAddr}. */
  public RequestContext withRemoteAddr(String remoteAddr) {
    return new RequestContext(method, remoteAddr == null ? "" : remoteAddr, bodied, servletUris, dispatcherType,
        outermostDispatch, parameterSource, uri, query, parameters, headers, body);
  }

  /** This request, dispatched as {@code dispatcherType} (null: the request object cannot say, as before Servlet 3.0). */
  public RequestContext withDispatch(String dispatcherType, boolean outermostDispatch) {
    return new RequestContext(method, remoteAddr, bodied, servletUris, dispatcherType, outermostDispatch,
        parameterSource, uri, query, parameters, headers, body);
  }

  /** This request, marked as one whose parameters the container parsed (in part) from its body. */
  public RequestContext withFormBody() {
    return new RequestContext(method, remoteAddr, true, servletUris, dispatcherType, outermostDispatch,
        parameterSource, uri, query, parameters, headers, body);
  }

  /**
   * This request, whose form or multipart body the agent has not read the parameters of: {@code source} is asked for
   * them after the application has asked itself, so that the agent never makes the container read a body.
   */
  public RequestContext withBodyParametersPending(Object source) {
    return new RequestContext(method, remoteAddr, bodied, servletUris, dispatcherType, outermostDispatch, source,
        uri, query, parameters, headers, body);
  }

  /**
   * This request showing other content, with no recorded body state: how every redacted or reduced copy is made.
   * What is true of the request whatever a copy shows, its method, its peer, its dispatch and that it has a body, is
   * not the caller's to give.
   */
  private RequestContext copy(
      String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers, String body) {
    return new RequestContext(method, remoteAddr, bodyDerived(), servletUris, dispatcherType, outermostDispatch, null,
        uri, query, parameters, headers, body);
  }

  /** This request with its URI as a rule redacted it, and without the body's text. */
  public RequestContext withUri(String uri) {
    return copy(uri == null ? "" : uri, query, parameters, headers, "");
  }

  /** This request with its query, parameters and headers as a rule redacted them, and without the body's text. */
  public RequestContext rewritten(String query, Map<String, List<String>> parameters, Map<String, String> headers) {
    return copy(uri, query == null ? "" : query, immutableCopy(parameters), inOrder(headers), "");
  }

  /** Whether the application has not asked yet for the parameters of this request's form or multipart body. */
  public boolean bodyParametersPending() {
    return parameterSource != null;
  }

  /** The servlet dispatcher type of this dispatch, or null when the request object cannot say (Servlet 2.5). */
  public String dispatcherType() {
    return dispatcherType;
  }

  /** Whether this dispatch is the outermost servlet dispatch of its thread. */
  public boolean outermostDispatch() {
    return outermostDispatch;
  }

  public Object parameterSource() {
    return parameterSource;
  }

  /**
   * This request with the container's parsed parameters after the application itself asked for them. Any body the
   * application already read stays observed; the live request reference does not survive.
   */
  public RequestContext withParameters(Map<String, List<String>> newParameters, boolean parsedFromBody) {
    var next = new RequestContext(method, remoteAddr, bodied || parsedFromBody, servletUris, dispatcherType,
        outermostDispatch, null, uri, query, immutableCopy(newParameters), headers, "");
    RequestBodySnapshot seen = bodySnapshot();
    if (seen != null) next.observeBody(seen);
    next.bodyDecided(bodyDecided);
    return next;
  }

  public static RequestContext empty() {
    return new RequestContext("", "", "", Map.of(), Map.of());
  }

  public String method() {
    return method;
  }

  public String uri() {
    return uri;
  }

  public String query() {
    return query;
  }

  public Map<String, List<String>> parameters() {
    return parameters;
  }

  public Map<String, String> headers() {
    return headers;
  }

  /**
   * The address of the peer as the container names it, or "". It is never read from {@code X-Forwarded-For}, which
   * is the client's own claim; a container behind a proxy resolves that itself.
   */
  public String remoteAddr() {
    return remoteAddr;
  }

  /** The request body: what the application has read of it so far, or the body this context was built with. */
  public String body() {
    Recorded seen = recorded;
    return seen != null ? seen.snapshot.text() : body;
  }

  /** Records the state of the body the application has read; the request-body hooks call it. */
  public void observeBody(RequestBodySnapshot snapshot) {
    if (snapshot == null) return;
    bodied = true;
    Recorded seen = recorded;
    if (seen == null || seen.snapshot != snapshot) recorded = new Recorded(snapshot, null);
  }

  /** Drops the recorded body state: the dispatch this context belongs to has ended. */
  public void forgetBody() {
    recorded = null;
    bodyDecided = 0;
  }

  /**
   * Whether an event on this request is built from structured evidence only (see BodyEvidence), because the request
   * has a body that this context, or the one it is a copy of, may tell of. A form nobody has asked for counts as one.
   */
  public boolean bodyDerived() {
    return bodied || parameterSource != null;
  }

  /** The body state version the request rules were last decided on for this context (0: none). */
  public int bodyDecided() {
    return bodyDecided;
  }

  /** Body state {@code version} has been decided for this context. Called by the thread that serves the request. */
  public void bodyDecided(int version) {
    bodyDecided = version;
  }

  /**
   * This request without any body state, as a new object always: the method, URI, query, parameters, headers and peer.
   * An event carries this, so that a queued event keeps neither body text nor the live context.
   */
  public RequestContext withoutBody() {
    return copy(uri, query, parameters, headers, "");
  }

  /**
   * What an event on a request with a body shows of the request: the method, the URI, the query as the rule left
   * it, the headers, the peer, and no parameters (they may hold a parsed form body).
   */
  public RequestContext publicEnvelope() {
    return copy(uri, query, Map.of(), headers, "");
  }

  /** The body state this context carries, or null when it has none. */
  public RequestBodySnapshot bodySnapshot() {
    Recorded seen = state();
    return seen == null ? null : seen.snapshot;
  }

  private Recorded state() {
    Recorded seen = recorded;
    if (seen != null) return seen;
    if (body.isEmpty()) return null;
    Recorded made = given;
    if (made == null) {
      made = new Recorded(RequestBodySnapshot.of(body, headers.get("content-type")), null);
      given = made;
    }
    return made;
  }

  /**
   * The request input a sink argument is matched against: the parameters, and the names and values extracted
   * from the body (see {@link BodyValues}) as more parameters, under the name each was found under. The merged
   * map is cached with the body state it was made from, and only while that state is still the context's.
   */
  public Map<String, List<String>> inputParameters() {
    Recorded state = state();
    if (state == null) return parameters;
    return inputsOf(state);
  }

  /** The merged inputs of {@code state}, made and published as {@link #inputParameters} says. */
  Map<String, List<String>> inputsOf(Recorded state) {
    if (state.inputs != null) return state.inputs;
    RequestBodySnapshot snapshot = state.snapshot;
    BodyValues values = snapshot.values();
    Map<String, List<String>> merged;
    if (values.isEmpty()) {
      merged = parameters;
    } else {
      var copy = new LinkedHashMap<String, List<String>>(parameters);
      // A loop, not a lambda: this runs on the first body a request reads, where a call site would link.
      for (Map.Entry<String, List<String>> field : values.parameters().entrySet()) {
        List<String> before = copy.get(field.getKey());
        if (before == null) {
          copy.put(field.getKey(), field.getValue());
        } else {
          var joined = new ArrayList<String>(before);
          joined.addAll(field.getValue());
          copy.put(field.getKey(), Collections.unmodifiableList(joined));
        }
      }
      merged = Collections.unmodifiableMap(copy);
    }
    Recorded withInputs = new Recorded(snapshot, merged);
    // Published only if the state is still the one it was made from: a forgetBody (or a newer state) in
    // between wins, and the merged map stays with this caller.
    if (state == given) given = withInputs;
    else RECORDED.compareAndSet(this, state, withInputs);
    return merged;
  }

  /**
   * This request as the request rules see its body: the body's names and values added to the parameters (see
   * {@link #inputParameters}), and the body text. Only for deciding: an event names the request itself, whose
   * parameters hold no body value.
   */
  public RequestContext withBodyParameters() {
    RequestBodySnapshot snapshot = bodySnapshot();
    var view = rewritten(query, inputParameters(), headers);
    if (snapshot != null) view.observeBody(snapshot);
    return view;
  }

  /** This request with the body's names and values as its only parameters: see {@link #withBodyParameters}. */
  public RequestContext withOnlyBodyParameters() {
    RequestBodySnapshot snapshot = bodySnapshot();
    Map<String, List<String>> fields = snapshot == null ? Map.of() : snapshot.values().parameters();
    var view = rewritten(query, fields, headers);
    if (snapshot != null) view.observeBody(snapshot);
    return view;
  }

  /** The body state this context holds now, for a test that interleaves a worker with {@link #forgetBody}. */
  Recorded recordedState() {
    return recorded;
  }

  /** One body state and, once made, the request inputs merged with its values. */
  static final class Recorded {
    final RequestBodySnapshot snapshot;
    final Map<String, List<String>> inputs;

    Recorded(RequestBodySnapshot snapshot, Map<String, List<String>> inputs) {
      this.snapshot = snapshot;
      this.inputs = inputs;
    }
  }

  public boolean active() {
    return !method.isBlank() || !uri.isBlank();
  }

  public String headerValue(String name) { return header(name).orElse(""); }

  public Optional<String> header(String name) {
    if (name == null) {
      return Optional.empty();
    }
    return Optional.ofNullable(headers.get(name.toLowerCase(Locale.ROOT)));
  }

  public List<String> allParameterValues() {
    var values = new ArrayList<String>();
    for (var field : parameters.entrySet()) {
      var name = field.getKey();
      var items = field.getValue();
      if (name != null && !name.isBlank()) {
        values.add(name);
      }
      values.addAll(items);
    }
    return values;
  }

  public boolean hasParameterIn(String value) {
    return InputCorrelation.matchesAny(value, inputParameters(), body());
  }

  /** The headers in the order the request has them: the decision model reads the first of them. */
  private static Map<String, String> inOrder(Map<String, String> headers) {
    return headers == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(headers));
  }

  private static Map<String, List<String>> immutableCopy(Map<String, List<String>> source) {
    if (source == null || source.isEmpty()) {
      return Map.of();
    }
    var copy = new LinkedHashMap<String, List<String>>();
    for (var field : source.entrySet()) {
      copy.put(field.getKey(), Collections.unmodifiableList(new ArrayList<>(field.getValue())));
    }
    return Collections.unmodifiableMap(copy);
  }

  private static String boundedBody(String body) {
    if (body == null || body.isEmpty()) {
      return "";
    }
    return body.length() <= MAX_BODY_CHARS ? body : body.substring(0, MAX_BODY_CHARS);
  }
}
