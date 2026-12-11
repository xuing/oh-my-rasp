package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.runtime.AgentRuntime;

/** Keeps a platform compiler's original unit traversal and the entry check for other providers. */
public final class JavacInputs {
  private static final JavacUnitTraversal.Observer JAVAC_UNIT = new JavacUnitTraversal.Observer() {
    @Override public void inspect(Object unit) { ExpressionHooks.beforeJavaCompilationSource("javac", unit); }
  };

  private static final JavacSourceReads READS = new JavacSourceReads(JAVAC_UNIT);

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
      if (RequestHooks.currentRequestRaw().active()) return JavacUnitTraversal.checking(units, JAVAC_UNIT);
      return READS.collect(units, standardWrapper);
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
    if (READS.owns(wrapper, original)) ExpressionHooks.observeOutsideJavac(text);
  }
}
