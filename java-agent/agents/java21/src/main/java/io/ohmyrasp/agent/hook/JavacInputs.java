package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.lang.ref.WeakReference;

/** Keeps a platform compiler's original unit traversal and the entry check for other providers. */
public final class JavacInputs {
  private static final JavacUnitTraversal.Observer JAVAC_UNIT = new JavacUnitTraversal.Observer() {
    @Override public void inspect(Object unit) { ExpressionHooks.beforeJavaCompilationSource("javac", unit); }
  };

  private static final JavacSourceReads READS = new JavacSourceReads(JAVAC_UNIT);

  private static final JavacSourceReads.Observer OUTSIDE =
      text -> ExpressionHooks.observeJavac(text, RequestContext.empty(), false);

  private static final class RequestRead extends WeakReference<RequestContext> implements JavacSourceReads.Observer {
    private final RequestContext atSubmission;
    RequestRead(RequestContext owner) {
      super(owner);
      atSubmission = new RequestContext(owner.method(), owner.uri(), owner.query(), owner.parameters(), owner.headers(),
          "", false, false, null, owner.dispatcherType(), owner.outermostDispatch());
    }

    @Override public void read(CharSequence text) {
      RequestContext owner = get();
      boolean current = owner != null && owner == RequestHooks.currentRequestRaw();
      ExpressionHooks.observeJavac(text, atSubmission, current);
    }
  }

  // The detached policy input must preserve matching without extending the lifetime of private request material.
  private static boolean canCarry(RequestContext request) {
    var body = RequestBodyCapture.current();
    if (request.bodyDerived() || request.bodyParametersPending() || (body != null && body.version() > 0)) return false;
    if (!request.query().equals(EventRedactor.redactQuery(request.query()))
        || !request.uri().equals(EventRedactor.redactRequestUri(request.uri()))) return false;
    for (var field : request.headers().entrySet()) {
      if (!field.getValue().equals(EventRedactor.redactHeaderValue(field.getKey(), field.getValue()))) return false;
    }
    for (var field : request.parameters().entrySet()) {
      for (String value : field.getValue()) {
        if (!java.util.Objects.equals(value, EventRedactor.redactParameterValue(field.getKey(), value))) return false;
      }
    }
    return true;
  }

  private JavacInputs() {}

  public static Iterable<?> forCompilerCall(Object compiler, Iterable<?> units) {
    if (HookActivation.inactive()) return units;
    if (compiler == null || units == null || HookEmission.detectionDisabled()
        || !AgentRuntime.get().isAlgorithmEnabled("java_compile_runtime")) return units;
    Class<?> type = compiler.getClass();
    // Only the platform JavacTool consumes our adapter. Other providers receive the original input.
    if ("com.sun.tools.javac.api.JavacTool".equals(type.getName()) && "jdk.compiler".equals(type.getModule().getName())
        && type.getModule().getLayer() == ModuleLayer.boot()) return JavacUnitTraversal.checking(units, JAVAC_UNIT);
    ExpressionHooks.beforeJavaCompilationUnits("javac", units);
    return units;
  }

  public static Iterable<?> forWrapper(Object receiver, Iterable<?> units, Class<?> standardWrapper) {
    if (HookActivation.inactive()) return units;
    if (units == null || HookEmission.detectionDisabled() || !AgentRuntime.get().isAlgorithmEnabled("java_compile_runtime")) return units;
    if (receiver != null && receiver.getClass() == standardWrapper) {
      RequestContext request = RequestHooks.currentRequestRaw();
      if (!request.active()) return READS.collect(units, standardWrapper, OUTSIDE);
      if (!canCarry(request)) return JavacUnitTraversal.checking(units, JAVAC_UNIT);
      return READS.collect(units, standardWrapper, new RequestRead(request));
    }
    ExpressionHooks.beforeJavaCompilationUnits("javac", units);
    return units;
  }

  public static void finishedWrapper(Iterable<?> handoff, Iterable<?> wrapped) {
    if (HookActivation.inactive()) return;
    READS.finish(handoff, wrapped);
  }

  public static void observedSource(CharSequence text, Object wrapper, Object original) {
    if (HookActivation.inactive()) return;
    READS.observed(text, wrapper, original);
  }
}
