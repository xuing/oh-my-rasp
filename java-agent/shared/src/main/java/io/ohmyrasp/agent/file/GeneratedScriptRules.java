package io.ohmyrasp.agent.file;

import java.util.regex.Pattern;

/** What makes a generated script file suspicious: its extension, and a call that runs a program. */
public final class GeneratedScriptRules {
  public static final Pattern GENERATED_SCRIPT_EXTENSION =
      Pattern.compile("(?is).+\\.(?:gnuplot|gp|plt|plot|cmd|sh|bash|ps1)$");

  public static final Pattern GENERATED_SCRIPT_EXEC_PRIMITIVE =
      Pattern.compile(
          "(?is)(?:^|[^\\w])(system\\s*(?:\\(|[\"'])|exec\\s*\\(|shell\\s*\\(|`[^`]{1,240}`)");

  private GeneratedScriptRules() {}

  public static boolean hasExecutionPrimitive(String content) {
    return content != null && GENERATED_SCRIPT_EXEC_PRIMITIVE.matcher(content).find();
  }
}
