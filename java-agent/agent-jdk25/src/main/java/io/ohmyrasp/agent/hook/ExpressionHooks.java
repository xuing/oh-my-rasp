package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.CodeExecutionDetector;
import io.ohmyrasp.agent.rules.RuleIds;

/**
 * Expression-language, Java-compilation, script-eval, and native-library hook internals delegated
 * from {@link OhMyRaspHooks}.
 */
final class ExpressionHooks {
  private static final int ORD_OGNL_BLACKLIST = RuleIds.ordinalOf("ognl_blacklist");
  private static final int ORD_SCRIPT_RUNTIME = RuleIds.ordinalOf("script_runtime");
  private static final int ORD_JAVA_COMPILE_RUNTIME = RuleIds.ordinalOf("java_compile_runtime");

  private ExpressionHooks() {}

  static void beforeOgnl(String expression) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      var finding = CodeExecutionDetector.detectOgnl(expression, OhMyRaspHooks.currentRequest());
      HookEmission.emitTimed(finding, ORD_OGNL_BLACKLIST, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeExpression("OGNL.evaluate", expression, OhMyRaspHooks.currentRequest());
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeOgnl", throwable);
    }
  }

  static void beforeExpressionEvaluation(String engine, Object expression) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      String text = HookSupport.expressionText(expression);
      var finding = CodeExecutionDetector.detectExpression(engine, text, OhMyRaspHooks.currentRequest());
      HookEmission.emitTimed(finding, ORD_SCRIPT_RUNTIME, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeExpression("Expression." + engine, text, OhMyRaspHooks.currentRequest());
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeExpressionEvaluation", throwable);
    }
  }

  static void beforeJavaCompilationSource(String compiler, Object source) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(CodeExecutionDetector.detectJavaCompilation(
          compiler, HookSupport.javaSourceText(source), OhMyRaspHooks.currentRequest()),
          ORD_JAVA_COMPILE_RUNTIME, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeJavaCompilationSource", throwable);
    }
  }

  static void beforeJavaCompilationUnits(String compiler, Object units) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      for (String source : HookSupport.javaSourceTexts(units)) {
        HookEmission.emitTimed(CodeExecutionDetector.detectJavaCompilation(
            compiler, source, OhMyRaspHooks.currentRequest()), ORD_JAVA_COMPILE_RUNTIME, started);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeJavaCompilationUnits", throwable);
    }
  }

  static void beforeEval(String function, String code) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      var finding = CodeExecutionDetector.detectEval(function, code, OhMyRaspHooks.currentRequest());
      HookEmission.emitTimed(finding, ORD_SCRIPT_RUNTIME, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeExpression("Script." + function, code, OhMyRaspHooks.currentRequest());
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeEval", throwable);
    }
  }

  static void beforeLoadLibrary(String function, String path, boolean windows) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(CodeExecutionDetector.detectLoadLibrary(
          function, path, windows, OhMyRaspHooks.currentRequest()), ORD_SCRIPT_RUNTIME, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeLoadLibrary", throwable);
    }
  }

  static void beforeWebshellEval(String function, String code) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(CodeExecutionDetector.detectWebshellEval(function, code, OhMyRaspHooks.currentRequest()),
          ORD_SCRIPT_RUNTIME, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellEval", throwable);
    }
  }

  static void beforeWebshellCallable(String function) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(CodeExecutionDetector.detectWebshellCallable(function, OhMyRaspHooks.currentRequest()),
          ORD_SCRIPT_RUNTIME, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellCallable", throwable);
    }
  }
}
