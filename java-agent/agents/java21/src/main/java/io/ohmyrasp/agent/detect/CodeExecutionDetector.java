package io.ohmyrasp.agent.detect;

import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.containsRuntimeExpressionPrimitive;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Dynamic code: expression engines, OGNL, Java compilation, eval, callable selection and native library loads. */
public final class CodeExecutionDetector {
  private CodeExecutionDetector() {}

  private static final Set<String> OGNL_BLACKLIST =
      Set.of(
          "ognl.OgnlContext",
          "ognl.TypeConverter",
          "ognl.MemberAccess",
          "_memberAccess",
          "ognl.ClassResolver",
          "java.lang.Runtime",
          "java.lang.Class",
          "java.lang.ClassLoader",
          "java.lang.System",
          "java.lang.ProcessBuilder",
          "java.lang.Object",
          "java.lang.Shutdown",
          "java.io.File",
          "javax.script.ScriptEngineManager",
          "excludedClasses",
          "excludedPackageNamePatterns",
          "excludedPackageNames",
          "com.opensymphony.xwork2.ActionContext");

  private static final Set<String> EXPRESSION_ENGINES =
      Set.of(
          "spel",
          "ognl",
          "mvel",
          "xpath",
          "template",
          "javascript",
          "jiffle",
          "groovy",
          "script",
          "jexl",
          "el",
          "expression");

  private static final Set<String> WEBSHELL_CALLABLES =
      Set.of("system", "exec", "passthru", "proc_open", "shell_exec", "popen", "pcntl_exec", "assert");

  private static final Set<String> REFLECTIVE_SINK_CALLABLES =
      Set.of(
          "system",
          "exec",
          "passthru",
          "proc_open",
          "shell_exec",
          "popen",
          "pcntl_exec",
          "assert",
          "start",
          "eval",
          "defineclass",
          "getruntime",
          "newinstance");

  private static final Pattern DEFAULT_EVAL_REGEX =
      Pattern.compile(
          "(?is)base64_decode|gzuncompress|create_function"
              + "|(?:base64\\.get(?:url|mime)?decoder\\s*\\(\\s*\\)\\s*\\.\\s*decode|sun\\.misc\\.base64decoder)"
              + ".*(?:defineclass|urlclassloader|inflater|gzipinputstream)"
              + "|(?:defineclass|inflaterinputstream|gzipinputstream)"
              + ".*(?:base64\\.get(?:url|mime)?decoder|sun\\.misc\\.base64decoder)");

  public static Optional<Detection> detectOgnl(String expression, RequestContext request) {
    if (expression == null || expression.isBlank()) {
      return Optional.empty();
    }
    for (String item : OGNL_BLACKLIST) {
      if (expression.contains(item)) {
        return Optional.of(
            Detection.log(
                "ognl",
                "ognl_blacklist",
                100,
                "OGNL expression contains a dangerous class or object reference",
                request,
                Map.of("match", item, "expression", abbreviate(expression))));
      }
    }
    if (expression.length() > 400) {
      return Optional.of(
          Detection.log(
              "ognl",
              "ognl_length_limit",
              100,
              "OGNL expression length is unusual: " + expression.length(),
              request,
              Map.of("length", String.valueOf(expression.length()))));
    }
    if (containsRuntimeExpressionPrimitive("ognl", expression)) {
      return Optional.of(
          Detection.log(
              "ognl",
              "ognl_runtime",
              95,
              "OGNL expression evaluates a runtime execution capability",
              request,
              Map.of(
                  "engine", "ognl",
                  "expression", abbreviate(expression),
                  "requestControlled", String.valueOf(request.hasParameterIn(expression)))));
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectExpression(
      String engine, String expression, RequestContext request) {
    if (expression == null || expression.isBlank()) {
      return Optional.empty();
    }
    String normalizedEngine = lower(engine);
    if ("ognl".equals(normalizedEngine)) {
      return detectOgnl(expression, request);
    }
    if (!containsRuntimeExpressionPrimitive(normalizedEngine, expression)) {
      return Optional.empty();
    }
    String hook = EXPRESSION_ENGINES.contains(normalizedEngine) ? normalizedEngine : "expression";
    String algorithm =
        switch (hook) {
          case "spel" -> "spel_runtime";
          case "template" -> "template_runtime";
          case "javascript" -> "javascript_runtime";
          case "xpath" -> "xpath_runtime";
          case "jiffle" -> "jiffle_runtime";
          case "jexl" -> "jexl_runtime";
          case "el" -> "el_runtime";
          case "mvel", "groovy", "script" -> "script_runtime";
          default -> "expression_runtime";
        };
    int confidence = request.hasParameterIn(expression) ? 100 : 85;
    Map<String, String> details =
        "jiffle".equals(hook)
            ? Map.of(
                "engine", hook,
                "expressionLength", String.valueOf(expression.length()),
                "requestControlled", String.valueOf(request.hasParameterIn(expression)))
            : Map.of(
                "engine", hook,
                "expression", abbreviate(expression),
                "requestControlled", String.valueOf(request.hasParameterIn(expression)));
    return Optional.of(
        Detection.log(
            hook,
            algorithm,
            confidence,
            "Dynamic expression evaluates a runtime execution capability",
            request,
            details));
  }

  public static Optional<Detection> detectJavaCompilation(
      String compiler, String source, RequestContext request) {
    if (source == null || source.isBlank()) {
      return Optional.empty();
    }
    // Decided inside and outside a request, as on the backport lines.
    boolean requestControlled = request.hasParameterIn(source);
    String normalized = lower(source);
    String compact = normalized.replaceAll("\\s+", "");
    boolean runtimeExec =
        compact.contains("runtime.getruntime().exec")
            || (compact.contains("java.lang.runtime")
                && compact.contains("getruntime")
                && compact.contains(".exec"));
    boolean processBuilderStart =
        compact.contains("processbuilder")
            && (compact.contains(".start(")
                || compact.contains("getmethod(\"start\"")
                || compact.contains("getmethod('start'"));
    boolean scriptEngineEval =
        compact.contains("scriptenginemanager") && compact.contains(".eval(");
    if (!runtimeExec && !processBuilderStart && !scriptEngineEval) {
      return Optional.empty();
    }
    return Optional.of(
        Detection.log(
            "java_compile",
            "java_compile_runtime",
            requestControlled ? 100 : 85,
            "Java source compilation includes a runtime execution primitive",
            request,
            Map.of(
                "compiler", compiler == null || compiler.isBlank() ? "java" : compiler,
                "source", abbreviate(source),
                "requestControlled", String.valueOf(requestControlled))));
  }

  public static Optional<Detection> detectEval(String function, String code, RequestContext request) {
    if (code == null || code.isBlank()) {
      return Optional.empty();
    }
    if (DEFAULT_EVAL_REGEX.matcher(code).find()) {
      return Optional.of(
          Detection.log(
              "eval",
              "eval_regex",
              60,
              "Dynamic code matched eval regex policy",
              request,
              Map.of("function", String.valueOf(function), "code", abbreviate(code))));
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectEval(
      String function, String code, java.util.List<Pattern> policyPatterns, RequestContext request) {
    if (code == null || code.isBlank()) {
      return Optional.empty();
    }
    if (policyPatterns != null) {
      for (Pattern pattern : policyPatterns) {
        if (pattern != null && pattern.matcher(code).find()) {
          return Optional.of(
              Detection.log(
                  "eval",
                  "eval_regex",
                  70,
                  "Dynamic code matched configured eval regex policy",
                  request,
                  Map.of(
                      "function", String.valueOf(function),
                      "code", abbreviate(code),
                      "regex", pattern.pattern(),
                      "decision_basis", "policy_regex")));
        }
      }
    }
    if (DEFAULT_EVAL_REGEX.matcher(code).find()) {
      return Optional.of(
          Detection.log(
              "eval",
              "eval_regex",
              65,
              "Dynamic code matched built-in obfuscated eval pattern",
              request,
              Map.of(
                  "function", String.valueOf(function),
                  "code", abbreviate(code),
                  "decision_basis", "policy_regex")));
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectLoadLibrary(
      String function, String path, boolean windows, RequestContext request) {
    if (!windows || path == null || path.isBlank()) {
      return Optional.empty();
    }
    String trimmed = path.trim();
    if (isWindowsUncLibraryPath(trimmed)) {
      return Optional.of(
          Detection.log(
              "loadLibrary",
              "loadLibrary_unc",
              60,
              "Native library load used a UNC path",
              request,
              Map.of("function", String.valueOf(function), "path", abbreviate(trimmed))));
    }
    return Optional.empty();
  }

  private static boolean isWindowsUncLibraryPath(String path) {
    String normalized = path.replace('/', '\\');
    if (!normalized.startsWith("\\\\")) {
      return false;
    }
    String lower = normalized.toLowerCase(java.util.Locale.ROOT);
    // Exclude local Windows device namespaces (\\.\..., \\?\C:\..., \\?\Volume{...}) while keeping \\?\UNC\server\share.
    if (lower.startsWith("\\\\.\\")) {
      return false;
    }
    if (lower.startsWith("\\\\?\\")) {
      return lower.startsWith("\\\\?\\unc\\") && normalized.length() > 8;
    }
    return normalized.length() > 2 && normalized.charAt(2) != '\\';
  }

  public static Optional<Detection> detectWebshellEval(
      String function, String code, RequestContext request) {
    String normalizedFunction = lower(function);
    if ((normalizedFunction.equals("eval") || normalizedFunction.equals("assert"))
        && request.hasParameterIn(code)) {
      return Optional.of(
          Detection.log(
              "webshell",
              "webshell_eval",
              95,
              "Dynamic code execution is controlled by request input",
              request,
              Map.of("function", String.valueOf(function), "code", abbreviate(code))));
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectWebshellEvalFromHook(
      String engine,
      String code,
      java.util.List<String> stackClassNames,
      RequestContext request,
      boolean explicitPolicy) {
    if (request == null || !request.active() || code == null || code.trim().length() < 6) {
      return Optional.empty();
    }
    if (!request.hasParameterIn(code)) {
      return Optional.empty();
    }
    boolean fromJsp = DetectorStrings.isCompiledJspStack(stackClassNames);
    if (!fromJsp && !explicitPolicy) {
      return Optional.empty();
    }
    String basis = fromJsp ? "jsp_request_eval" : "request_eval_only";
    return Optional.of(
        Detection.log(
            "webshell",
            "webshell_eval",
            fromJsp ? 95 : 80,
            "Dynamic expression evaluation is controlled by request input",
            request,
            Map.of(
                "function", engine == null || engine.isBlank() ? "eval" : engine,
                "code", abbreviate(code),
                "decision_basis", basis)));
  }

  public static Optional<Detection> detectWebshellCallable(String function, RequestContext request) {
    String normalized = lower(function);
    if (WEBSHELL_CALLABLES.contains(normalized)) {
      return Optional.of(
          Detection.log(
              "webshell",
              "webshell_callable",
              90,
              "Dangerous callable function selected",
              request,
              Map.of("function", normalized)));
    }
    return Optional.empty();
  }

  public static Optional<Detection> detectWebshellCallableDispatch(
      String sink,
      java.util.List<String> stackClassNames,
      RequestContext request,
      boolean explicitPolicy) {
    if (request == null || !request.active() || !hasDirectReflectiveCaller(sink, stackClassNames)) {
      return Optional.empty();
    }
    String selected = matchedReflectiveCallable(request);
    if (selected == null) {
      return Optional.empty();
    }
    boolean fromJsp = DetectorStrings.isCompiledJspStack(stackClassNames);
    if (!fromJsp && !explicitPolicy) {
      return Optional.empty();
    }
    String basis = fromJsp ? "jsp_reflective_callable" : "reflective_callable_only";
    return Optional.of(
        Detection.log(
            "webshell",
            "webshell_callable",
            fromJsp ? 95 : 85,
            "Request input selected a dangerous reflective callable at a runtime sink",
            request,
            Map.of(
                "function", selected,
                "sink", sink == null ? "" : sink,
                "decision_basis", basis)));
  }

  public static boolean hasReflectiveCallableParameter(RequestContext request) {
    return request != null && request.active() && matchedReflectiveCallable(request) != null;
  }

  private static String matchedReflectiveCallable(RequestContext request) {
    for (java.util.List<String> values : request.inputParameters().values()) {
      for (String value : values) {
        if (value == null) {
          continue;
        }
        String candidate = lower(value.trim());
        if (REFLECTIVE_SINK_CALLABLES.contains(candidate)) {
          return candidate;
        }
      }
    }
    return null;
  }

  private static boolean hasDirectReflectiveCaller(String sink, java.util.List<String> stack) {
    if (stack == null || stack.isEmpty()) {
      return false;
    }
    if ("process".equals(sink)) {
      int caller = 0;
      for (int i = 0; i < stack.size(); i++) {
        String frame = stack.get(i);
        if ("java.lang.ProcessImpl".equals(frame)
            || "java.lang.ProcessBuilder".equals(frame)
            || "java.lang.Runtime".equals(frame)) {
          caller = i + 1;
          while (caller < stack.size()
              && ("java.lang.ProcessBuilder".equals(stack.get(caller))
                  || "java.lang.Runtime".equals(stack.get(caller)))) {
            caller++;
          }
          break;
        }
      }
      return caller < stack.size() && DetectorStrings.isReflectiveFrame(stack.get(caller));
    }
    int caller = 0;
    while (caller < stack.size() && isAgentOrExpressionFrame(stack.get(caller))) {
      caller++;
    }
    return caller < stack.size() && DetectorStrings.isReflectiveFrame(stack.get(caller));
  }

  private static boolean isAgentOrExpressionFrame(String frame) {
    if (frame == null) {
      return true;
    }
    return frame.startsWith("io.ohmyrasp.")
        || frame.startsWith("java.lang.Thread")
        || frame.startsWith("javax.script.")
        || frame.startsWith("groovy.")
        || frame.startsWith("org.codehaus.groovy.")
        || frame.startsWith("org.apache.groovy.")
        || frame.startsWith("org.springframework.expression.")
        || frame.startsWith("org.apache.commons.jexl")
        || frame.startsWith("javax.el.")
        || frame.startsWith("jakarta.el.")
        || frame.startsWith("org.apache.el.")
        || frame.startsWith("ognl.")
        || frame.startsWith("org.mvel")
        || frame.startsWith("bsh.")
        || frame.startsWith("com.googlecode.aviator.")
        || frame.startsWith("com.ql.util.express.");
  }
}
