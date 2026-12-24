package io.ohmyrasp.agent.http;

/** Suspends request-bound hook state while another servlet dispatch runs on the same thread. */
public final class ServletDispatchScope<R, C> {
  private final ThreadLocal<R> request;
  private final ThreadLocal<C> companion;
  private final ThreadLocal<?> archiveEntry;
  private final ThreadLocal<Saved<R, C>> active = new ThreadLocal<Saved<R, C>>();
  private final AnsweredRequests answered = new AnsweredRequests();

  public ServletDispatchScope(ThreadLocal<R> request, ThreadLocal<C> companion, ThreadLocal<?> archiveEntry) {
    this.request = request;
    this.companion = companion;
    this.archiveEntry = archiveEntry;
  }

  public void enteredApplication() {
    active.get().inspecting = false;
  }

  public boolean inspectingRequest() {
    Saved<R, C> frame = active.get();
    return frame != null && frame.inspecting;
  }

  public Object servletRequest() {
    Saved<R, C> scope = active.get();
    return scope == null ? null : scope.servletRequest;
  }

  /** A single outer accessor call and the container or wrapper calls it made. No map is inspected
   * until the outer call finishes. Only the exact entry request can supply the parameter view. */
  public static final class ParameterAccess {
    public final java.util.List<Object> receivers = AccessorReceivers.newList();
    public final Object owner;
    private int depth;
    private boolean observedMap;
    private java.util.Map<?, ?> result;

    private ParameterAccess(Object owner) {
      this.owner = owner;
    }

    public java.util.Map<?, ?> returnedFor(Object source) {
      return source == owner ? result : null;
    }
  }

  /**
   * Whether to leave this request's form unread until the application asks for it: asking first would make the
   * container consume a body that the application may want to read itself. Not when the container has parsed it
   * already, for a filter or an outer dispatch, and not when the agent could not see the application ask.
   */
  public boolean formUnread(Object request) {
    Object container = MultipartFilename.rootRequest(request);
    return container != null && ServletParameterVisitor.advised(container) && !answered.contains(container);
  }

  /** A parameter accessor, or a part lookup, of {@code receiver} returned normally to the application. */
  public void parametersAnswered(Object receiver) {
    if (receiver != null) answered.add(receiver);
  }

  /** A nested dispatch gets its own frame even when the parent's getter is still active. Outside a dispatch the
   * receiver is still the token of its call, whose return says that the form is parsed. */
  public Object beginParameterAccess(Object receiver) {
    Saved<R, C> frame = active.get();
    if (receiver == null || frame != null && frame.adopting) return null;
    if (frame == null) return receiver;
    if (frame.access == null) frame.access = new ParameterAccess(frame.servletRequest);
    AccessorReceivers.record(frame.access.receivers, receiver);
    frame.access.depth++;
    return receiver;
  }

  /** mapReceiver is null for other accessors. A wrapper may return null after the entry request
   * supplied a valid map. Keep that observation, but never use a wrapper's own map in its place. */
  public ParameterAccess endParameterAccess(boolean normal, Object mapReceiver, Object result) {
    Saved<R, C> frame = active.get();
    if (frame == null || frame.access == null) return null;
    ParameterAccess access = frame.access;
    if (normal && mapReceiver != null && mapReceiver == access.owner) {
      access.observedMap = true;
      if (result instanceof java.util.Map<?, ?>) access.result = (java.util.Map<?, ?>) result;
    }
    if (--access.depth != 0) return null;
    frame.access = null;
    if (!normal || (access.observedMap && access.result == null)) return null;
    return access;
  }

  public boolean adoptingParameters() {
    Saved<R, C> frame = active.get();
    return frame != null && frame.adopting;
  }

  public void adoptingParameters(boolean value) {
    Saved<R, C> frame = active.get();
    if (frame != null) frame.adopting = value;
  }

  /** The URI observed on this exact servlet request during this dispatch. Null means unread. */
  public String observedUri(Object receiver) {
    Saved<R, C> frame = active.get();
    return receiver != null && frame != null && frame.servletRequest == receiver ? frame.uri : null;
  }

  public String rememberUri(Object receiver, String uri) {
    Saved<R, C> frame = active.get();
    if (receiver != null && frame != null && frame.servletRequest == receiver) {
      frame.uri = uri;
      if (!frame.genericService && frame.parent != null && frame.parent.genericService
          && frame.parent.servletRequest == receiver) frame.parent.uri = uri;
    }
    return uri;
  }

  /** Track a lookup result without asking the request or a collection for its contents again. */
  public void multipartResult(Object lookup, Object result, int kind, boolean bulk) {
    Saved<R, C> frame = active.get();
    if (frame == null || frame.inspecting || result == null || !MultipartFilename.source(frame.servletRequest, lookup, kind)) return;
    int partKind = kind == MultipartFilename.SERVLET_REQUEST ? MultipartFilename.PART : MultipartFilename.SPRING;
    if (bulk && result instanceof java.util.Collection<?>) frame.remember(result, partKind << 2);
    else if (!bulk) frame.remember(result, MultipartFilename.partKinds(result) & partKind);
  }

  public void multipartAccess(Object source, Object result, boolean iterator) {
    Saved<R, C> frame = active.get();
    if (frame == null || frame.inspecting || frame.parts == null || result == null) return;
    int partKinds = frame.flags(source) >>> 2;
    if (partKinds == 0) return;
    if (iterator && result instanceof java.util.Iterator<?>) frame.remember(result, partKinds << 2);
    else if (!iterator) frame.remember(result, MultipartFilename.partKinds(result) & partKinds);
  }

  public boolean deliveredPart(Object part) {
    Saved<R, C> frame = active.get();
    int contract = MultipartFilename.kind() & (MultipartFilename.PART | MultipartFilename.SPRING);
    return contract != 0 && frame != null && frame.parts != null && (frame.flags(part) & contract) != 0;
  }

  void rememberParameterDenial(RuntimeException block) {
    Saved<R, C> frame = active.get();
    if (frame == null || frame.servletRequest == null) return;
    // Freeze the owner before a ServletRequestWrapper can be rebound to another request.
    Object root = MultipartFilename.rootRequest(frame.servletRequest);
    Saved<R, C> owner = frame;
    for (Saved<R, C> parent = frame.parent; parent != null; parent = parent.parent) {
      if (MultipartFilename.rootRequest(parent.servletRequest) == root) owner = parent;
    }
    if (owner.denials == null) owner.denials = new java.util.IdentityHashMap<Object, RuntimeException>();
    if (!owner.denials.containsKey(root)) owner.denials.put(root, block);
  }

  RuntimeException currentParameterDenial() {
    Saved<R, C> frame = active.get();
    return frame == null ? null : parameterDenial(frame.servletRequest);
  }

  RuntimeException parameterDenial(Object receiver) {
    if (receiver == null) return null;
    Object root = MultipartFilename.rootRequest(receiver);
    for (Saved<R, C> frame = active.get(); frame != null; frame = frame.parent) {
      RuntimeException denial = frame.denials == null ? null : frame.denials.get(root);
      if (denial != null) return denial;
    }
    return null;
  }

  /** A repeated entry on the same request can observe the same policy decision in both service overloads. */
  public boolean consumeRepeatedAdmission(Object observation) {
    Saved<R, C> frame = active.get();
    if (frame == null || !frame.inspecting || frame.genericService || frame.servletRequest == null) return false;
    Saved<R, C> parent = frame.parent;
    return parent != null && parent.servletRequest == frame.servletRequest && parent.observations != null
        && parent.observations.remove(observation);
  }

  public void recordAdmission(Object observation) {
    Saved<R, C> frame = active.get();
    if (frame == null || !frame.inspecting || !frame.genericService || frame.servletRequest == null) return;
    if (frame.observations == null) frame.observations = new java.util.ArrayList<Object>();
    frame.observations.add(observation);
  }

  /** The two service overloads and the body reader may all decide the same request rule. */
  public boolean firstRequestRule(long generation, String id, Object servletRequest) {
    Saved<R, C> frame = active.get();
    if (frame == null || servletRequest == null) return true;
    frame.ruleRequest = servletRequest;
    while (frame.parent != null && (frame.parent.ruleRequest == servletRequest
        || frame.parent.servletRequest == servletRequest)) frame = frame.parent;
    if (frame.reportedRules == null || frame.ruleGeneration != generation) {
      frame.reportedRules = new java.util.HashSet<String>();
      frame.ruleGeneration = generation;
    }
    return frame.reportedRules.add(id);
  }

  /** Returns the lazily-attached semantic request trace for this servlet dispatch, or {@code null}. */
  public Object semanticTrace() {
    Saved<R, C> frame = active.get();
    return frame == null ? null : frame.semanticTrace;
  }

  /**
   * Attaches a lazily-allocated semantic request trace to the current servlet dispatch frame (and
   * shares it with the immediate enclosing generic {@code Servlet.service} frame when both belong
   * to the same servlet request's generic/typed overload pair — never across nested dispatches).
   */
  public void setSemanticTrace(Object trace) {
    Saved<R, C> frame = active.get();
    if (frame == null) {
      return;
    }
    frame.semanticTrace = trace;
    Saved<R, C> parent = frame.parent;
    if (!frame.genericService
        && parent != null
        && parent.genericService
        && parent.servletRequest != null
        && parent.servletRequest == frame.servletRequest) {
      parent.semanticTrace = trace;
    }
  }

  /** What was known of the request in each dispatch, from the present one out to the one that the request came in with. */
  public java.util.List<R> requests() {
    java.util.List<R> known = new java.util.ArrayList<R>();
    known.add(request.get());
    for (Saved<R, C> frame = active.get(); frame != null && frame.parent != null; frame = frame.parent) known.add(frame.request);
    return known;
  }

  /** Whether this thread is inside a servlet dispatch: false before the outermost entry and after its exit. */
  public boolean inRequest() {
    return active.get() != null;
  }

  /** Whether the current frame is the outermost servlet dispatch of the thread, the generic service overload
   * pair of one dispatch counting as one frame pair. */
  public boolean outermost() {
    Saved<R, C> frame = active.get();
    if (frame == null) return false;
    while (frame.parent != null
        && frame.parent.genericService
        && frame.parent.servletRequest != null
        && frame.parent.servletRequest == frame.servletRequest) {
      frame = frame.parent;
    }
    return frame.parent == null;
  }

  public void enter(Object servletRequest) {
    enter(servletRequest, false);
  }

  public void enter(Object servletRequest, boolean genericService) {
    io.ohmyrasp.agent.file.ModuleCache.take();
    Saved<R, C> parent = active.get();
    Saved<R, C> next =
        parent == null
            ? new Saved<R, C>(servletRequest, null, null, null, null)
            : new Saved<R, C>(
                servletRequest,
                parent,
                request.get(),
                companion.get(),
                restoreLater(archiveEntry));
    next.genericService = genericService;
    // Share the lazily-attached semantic trace ONLY across the generic Servlet.service -> typed
    // HttpServlet.service overload pair; a nested RequestDispatcher.forward/include re-enters
    // genericService=true (or a non-generic parent) and always gets an isolated fresh trace.
    if (!genericService
        && parent != null
        && parent.genericService
        && servletRequest != null
        && parent.servletRequest == servletRequest) {
      next.semanticTrace = parent.semanticTrace;
      next.uri = parent.uri;
    }
    active.set(next);
    request.remove();
    companion.remove();
    archiveEntry.remove();
  }

  public void exit() {
    io.ohmyrasp.agent.file.ModuleCache.take();
    Saved<R, C> saved = active.get();
    if (saved == null || saved.parent == null) {
      active.remove();
      request.remove();
      companion.remove();
      archiveEntry.remove();
      answered.clear();
      return;
    }
    active.set(saved.parent);
    request.set(saved.request);
    companion.set(saved.companion);
    saved.restoreArchive.run();
  }

  // Anonymous classes, not lambdas: this runs inside hooks, and a lambda links the first time it runs.
  private static <T> Runnable restoreLater(final ThreadLocal<T> slot) {
    final T previous = slot.get();
    if (previous == null) {
      return new Runnable() {
        public void run() {
          slot.remove();
        }
      };
    }
    return new Runnable() {
      public void run() {
        slot.set(previous);
      }
    };
  }

  private static final class Saved<R, C> {
    // The low bits identify directly delivered parts; the next two carry the element
    // contracts of a returned collection or iterator. One object can serve both APIs.
    io.ohmyrasp.agent.util.WeakOwners<Integer> parts;
    int flags(Object value) {
      Integer bits = parts.get(value);
      return bits == null ? 0 : bits;
    }
    void remember(Object value, int bits) {
      if (bits == 0) return;
      if (parts == null) parts = new io.ohmyrasp.agent.util.WeakOwners<Integer>();
      parts.put(value, flags(value) | bits);
    }
    ParameterAccess access;
    boolean adopting;
    java.util.IdentityHashMap<Object, RuntimeException> denials;
    java.util.List<Object> observations;
    Object semanticTrace;
    String uri;
    Object ruleRequest;
    long ruleGeneration;
    java.util.Set<String> reportedRules;
    boolean genericService;
    boolean inspecting = true;
    final Object servletRequest;
    final Saved<R, C> parent;
    final R request;
    final C companion;
    final Runnable restoreArchive;

    Saved(Object servletRequest, Saved<R, C> parent, R request, C companion, Runnable restoreArchive) {
      this.servletRequest = servletRequest;
      this.parent = parent;
      this.request = request;
      this.companion = companion;
      this.restoreArchive = restoreArchive;
    }
  }
}
