package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.CodeExecutionDetector;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.runtime.AgentRuntime;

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
      var request = OhMyRaspHooks.currentRequest();
      var finding = CodeExecutionDetector.detectExpression(engine, text, request);
      var policy = HookEmission.policy();
      if (finding.isEmpty() && policy.evalRegexSelected()) {
        finding = CodeExecutionDetector.detectEval(engine, text, policy.compiledPatternsFor("eval_regex"), request);
      }
      if (finding.isEmpty() && request.active()) {
        boolean callableCandidate = CodeExecutionDetector.hasReflectiveCallableParameter(request);
        boolean evalCandidate = text != null && text.trim().length() >= 6 && request.hasParameterIn(text);
        if (callableCandidate || evalCandidate) {
          var stack = HookSupport.stackTraceClassNames();
          if (callableCandidate) {
            finding = CodeExecutionDetector.detectWebshellCallableDispatch(
                "expression", stack, request, policy.selectsAlgorithm("webshell_callable"));
          }
          if (finding.isEmpty() && evalCandidate) {
            finding = CodeExecutionDetector.detectWebshellEvalFromHook(
                engine, text, stack, request, policy.selectsAlgorithm("webshell_eval"));
          }
        }
      }
      HookEmission.emitTimed(finding, ORD_SCRIPT_RUNTIME, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeExpression("Expression." + engine, text, request);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeExpressionEvaluation", throwable);
    }
  }

  static void beforeJavaCompilationSource(String compiler, Object source) {
    if (HookEmission.detectionDisabled() || !AgentRuntime.get().isAlgorithmEnabled("java_compile_runtime")) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      var finding = CodeExecutionDetector.detectJavaCompilation(compiler, HookSupport.javaSourceText(source), request);
      if (finding.isPresent() && "javac".equals(compiler) && HookEmission.defaultBackground(request)
          && JavacSourceReads.mavenSource(source)) {
        HookEmission.recordRuleTiming(ORD_JAVA_COMPILE_RUNTIME, false, started);
        return;
      }
      HookEmission.emitTimed(finding, ORD_JAVA_COMPILE_RUNTIME, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeJavaCompilationSource", throwable);
    }
  }

  static void observeJavac(CharSequence text, RequestContext origin, boolean currentOwner) {
    if (text == null || HookEmission.detectionDisabled() || !AgentRuntime.get().isAlgorithmEnabled("java_compile_runtime")) return;
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(CodeExecutionDetector.detectJavaCompilation("javac", text.toString(), origin),
          null, currentOwner, ORD_JAVA_COMPILE_RUNTIME, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("observedSource", failure);
    }
  }

  static void beforeJavaCompilationUnits(String compiler, Object units) {
    if (HookEmission.detectionDisabled() || !AgentRuntime.get().isAlgorithmEnabled("java_compile_runtime")) {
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

  static void beforeRuntimeLoad(String path) {
    beforeLoadLibrary("Runtime.load", path, java.io.File.separatorChar == '\\');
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
