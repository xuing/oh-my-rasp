package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.JavacUnitTraversal;

/** Observe original compilation units during the JDK adapter's own traversal. */
public final class JavacInputs {
  private static final JavacUnitTraversal.Observer SOURCE = new JavacUnitTraversal.Observer() {
    @Override public void inspect(Object unit) {
      BackportDeserExpressionHooks.beforeJavaCompilationSource("javac", unit);
    }
  };

  private JavacInputs() {}

  public static Iterable<?> forWrapper(Object wrapper, final Iterable<?> units, Class<?> standardWrapper) {
    if (HookActivation.inactive()) return units;
    if (units == null || RaspRuntime.detectionOff() || !RaspRuntime.isAlgorithmEnabled("java_compile_runtime")) return units;
    if (wrapper == null || wrapper.getClass() != standardWrapper) {
      // A caller-provided wrapper can retain or examine the Iterable itself. Pass it its original operand.
      BackportDeserExpressionHooks.beforeJavaCompilationUnits("javac", units);
      return units;
    }
    return JavacUnitTraversal.checking(units, SOURCE);
  }
}
