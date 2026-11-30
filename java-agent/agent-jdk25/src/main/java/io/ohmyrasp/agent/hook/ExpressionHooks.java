package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.CodeExecutionDetector;

/**
 * Expression-language, Java-compilation, script-eval, and native-library hook internals delegated
 * from {@link OhMyRaspHooks}.
 */
final class ExpressionHooks {
  private ExpressionHooks() {}

  static void beforeOgnl(String expression) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(CodeExecutionDetector.detectOgnl(expression, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(CodeExecutionDetector.detectExpression(
          engine, HookSupport.expressionText(expression), OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(CodeExecutionDetector.detectJavaCompilation(
          compiler, HookSupport.javaSourceText(source), OhMyRaspHooks.currentRequest()));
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
    try {
      for (String source : HookSupport.javaSourceTexts(units)) {
        HookEmission.emit(CodeExecutionDetector.detectJavaCompilation(
            compiler, source, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(CodeExecutionDetector.detectEval(function, code, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(CodeExecutionDetector.detectLoadLibrary(
          function, path, windows, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(CodeExecutionDetector.detectWebshellEval(function, code, OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(CodeExecutionDetector.detectWebshellCallable(function, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellCallable", throwable);
    }
  }
}
