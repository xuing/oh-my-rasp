package io.ohmyrasp.agent.backport;

import java.lang.ref.WeakReference;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.JavacSourceReads;
import io.ohmyrasp.agent.hook.JavacUnitTraversal;

/** Observe original compilation units during the JDK adapter's own traversal. */
public final class JavacInputs {
  private static final JavacUnitTraversal.Observer SOURCE = new JavacUnitTraversal.Observer() {
    @Override public void inspect(Object unit) {
      BackportDeserExpressionHooks.beforeJavaCompilationSource("javac", unit);
    }
  };

  private static final JavacSourceReads READS = new JavacSourceReads(SOURCE);

  private static final JavacSourceReads.Observer OUTSIDE = new JavacSourceReads.Observer() {
    @Override public void read(CharSequence text) { BackportDeserExpressionHooks.observeJavac(text, false, false); }
  };

  static final class RequestRead extends WeakReference<BackportRequestHooks.RequestSnapshot>
      implements JavacSourceReads.Observer {
    RequestRead() { super(BackportRequestHooks.CURRENT_REQUEST.get()); }
    @Override public void read(CharSequence text) {
      BackportRequestHooks.RequestSnapshot owner = get();
      boolean current = owner != null && owner == BackportRequestHooks.CURRENT_REQUEST.get();
      BackportDeserExpressionHooks.observeJavac(text, true, current);
    }
  }

  private JavacInputs() {}

  public static Iterable<?> forWrapper(Object wrapper, final Iterable<?> units, Class<?> standardWrapper) {
    if (HookActivation.inactive()) return units;
    if (units == null || RaspRuntime.detectionOff() || !RaspRuntime.isAlgorithmEnabled("java_compile_runtime")) return units;
    if (wrapper == null || wrapper.getClass() != standardWrapper) {
      // A caller-provided wrapper can retain or examine the Iterable itself. Pass it its original operand.
      BackportDeserExpressionHooks.beforeJavaCompilationUnits("javac", units);
      return units;
    }
    return READS.collect(units, standardWrapper, BackportRequestHooks.DISPATCH.inRequest() ? new RequestRead() : OUTSIDE);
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
