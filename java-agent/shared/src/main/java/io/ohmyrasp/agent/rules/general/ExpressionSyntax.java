package io.ohmyrasp.agent.rules.general;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Runtime execution indicators shared by expression, XPath, script, and template configuration
 * detectors across all agent lines. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class ExpressionSyntax {
  private static final Pattern SCRIPT_LITERAL_EXECUTE =
      Pattern.compile("(?is)['\"][^'\"]{1,120}['\"]\\s*\\.\\s*execute\\s*\\(");

  private static final Pattern SCRIPT_COMMAND_VARIABLE_EXECUTE =
      Pattern.compile(
          "(?is)\\b(?:cmd|command)\\s*=\\s*['\"][^'\"]{1,120}['\"].{0,240}\\b(?:cmd|command)\\s*\\.\\s*execute\\s*\\(");

  private ExpressionSyntax() {}

  private static String lower(String value) {
    return value == null ? "" : value.toLowerCase(Locale.ROOT);
  }

  private static boolean isScriptEngine(String engine) {
    return "mvel".equals(engine)
        || "groovy".equals(engine)
        || "javascript".equals(engine)
        || "script".equals(engine);
  }

  public static boolean looksLikeScriptCommandExecution(String expression) {
    return expression != null
        && (SCRIPT_LITERAL_EXECUTE.matcher(expression).find()
            || SCRIPT_COMMAND_VARIABLE_EXECUTE.matcher(expression).find());
  }

  public static boolean containsRuntimeExpressionPrimitive(String engine, String expression) {
    if (expression == null || expression.trim().isEmpty()) {
      return false;
    }
    String compactExpression = lower(expression).replaceAll("\\s+", "");
    boolean runtimeExec =
        compactExpression.indexOf("runtime") >= 0
            && compactExpression.indexOf("getruntime") >= 0
            && compactExpression.indexOf("exec") >= 0;
    boolean reflectiveRuntimeExec =
        compactExpression.indexOf("java.lang.runtime") >= 0
            && (compactExpression.indexOf("getmethods") >= 0
                || compactExpression.indexOf("getmethod") >= 0)
            && compactExpression.indexOf("invoke") >= 0
            && compactExpression.indexOf("exec") >= 0;
    boolean processBuilderStart =
        compactExpression.indexOf("processbuilder") >= 0
            && (compactExpression.indexOf(".start") >= 0
                || compactExpression.indexOf("newprocessbuilder") >= 0
                || compactExpression.indexOf("newjava.lang.processbuilder") >= 0);
    boolean reflectiveProcessBuilderStart =
        compactExpression.indexOf("processbuilder") >= 0
            && (compactExpression.indexOf("getmethod(\"start\"") >= 0
                || compactExpression.indexOf("getmethod('start'") >= 0)
            && compactExpression.indexOf("invoke") >= 0;
    boolean scriptEngineEval =
        compactExpression.indexOf("scriptenginemanager") >= 0
            && compactExpression.indexOf(".eval") >= 0;
    boolean scriptCommandExecute =
        isScriptEngine(lower(engine)) && looksLikeScriptCommandExecution(expression);
    boolean freemarkerExecute =
        compactExpression.indexOf("freemarker.template.utility.execute") >= 0
            && compactExpression.indexOf(".exec(") >= 0;
    return runtimeExec
        || reflectiveRuntimeExec
        || processBuilderStart
        || reflectiveProcessBuilderStart
        || scriptEngineEval
        || freemarkerExecute
        || scriptCommandExecute;
  }
}
