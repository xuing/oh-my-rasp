package io.ohmyrasp.agent.file;

import io.ohmyrasp.agent.http.InputCorrelation;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Shared generated-script file-write indicators (plot scripts, shell/batch/PowerShell scripts
 * written under temporary/cache directories with interpreter execution primitives). Used by both
 * primary and backport agents. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class GeneratedScriptRules {
  public static final Pattern GENERATED_SCRIPT_EXTENSION =
      Pattern.compile("(?is).+\\.(?:gnuplot|gp|plt|plot|cmd|sh|bash|ps1)$");

  public static final Pattern GENERATED_SCRIPT_EXEC_PRIMITIVE =
      Pattern.compile(
          "(?is)(?:^|[^\\w])(system\\s*(?:\\(|[\"'])|exec\\s*\\(|shell\\s*\\(|`[^`]{1,240}`)");

  private GeneratedScriptRules() {}

  public static boolean isGeneratedScriptExtension(String normalizedPath) {
    return normalizedPath != null && GENERATED_SCRIPT_EXTENSION.matcher(normalizedPath).matches();
  }

  public static boolean hasExecutionPrimitive(String content) {
    return content != null && GENERATED_SCRIPT_EXEC_PRIMITIVE.matcher(content).find();
  }

  public static boolean isGeneratedScriptPath(String normalizedPath) {
    if (normalizedPath == null || normalizedPath.trim().isEmpty()) {
      return false;
    }
    String normalized = normalizedPath.replace('\\', '/');
    return normalized.startsWith("/tmp/")
        || normalized.startsWith("/var/tmp/")
        || normalized.startsWith("/dev/shm/")
        || normalized.indexOf("/cache/") >= 0
        || GENERATED_SCRIPT_EXTENSION.matcher(normalized).matches();
  }

  /**
   * Whether a file write to {@code normalizedPath} with {@code content} inside an active request
   * matches a request-controlled generated script carrying an execution primitive.
   */
  public static boolean matchesRequestGeneratedScript(
      String normalizedPath, String content, List<String> requestValues) {
    if (normalizedPath == null
        || normalizedPath.trim().isEmpty()
        || content == null
        || content.trim().isEmpty()
        || requestValues == null
        || requestValues.isEmpty()) {
      return false;
    }
    if (!isGeneratedScriptPath(normalizedPath)) {
      return false;
    }
    if (!isGeneratedScriptExtension(normalizedPath) && !content.startsWith("#!")) {
      return false;
    }
    if (!hasExecutionPrimitive(content)) {
      return false;
    }
    return InputCorrelation.matchesValues(content, requestValues)
        || InputCorrelation.matchesValues(normalizedPath, requestValues);
  }
}
