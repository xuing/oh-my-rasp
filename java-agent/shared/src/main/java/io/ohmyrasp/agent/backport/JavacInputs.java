package io.ohmyrasp.agent.backport;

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

  private JavacInputs() {}

  public static Iterable<?> forWrapper(Object wrapper, final Iterable<?> units, Class<?> standardWrapper) {
    if (HookActivation.inactive()) return units;
    if (units == null || RaspRuntime.detectionOff() || !RaspRuntime.isAlgorithmEnabled("java_compile_runtime")) return units;
    if (wrapper == null || wrapper.getClass() != standardWrapper) {
      // A caller-provided wrapper can retain or examine the Iterable itself. Pass it its original operand.
      BackportDeserExpressionHooks.beforeJavaCompilationUnits("javac", units);
      return units;
    }
    if (BackportRequestHooks.DISPATCH.inRequest()) return JavacUnitTraversal.checking(units, SOURCE);
    return READS.collect(units, standardWrapper);
  }

  public static void finishedWrapper(Iterable<?> handoff, Iterable<?> wrapped) {
    if (HookActivation.inactive()) return;
    READS.finish(handoff, wrapped);
  }

  public static void observedSource(CharSequence text, Object wrapper, Object original) {
    if (HookActivation.inactive()) return;
    if (READS.owns(wrapper, original)) BackportDeserExpressionHooks.observeOutsideJavac(text);
  }
}
