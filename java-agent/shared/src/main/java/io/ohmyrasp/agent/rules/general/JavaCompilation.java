package io.ohmyrasp.agent.rules.general;

import java.util.Locale;

/** Runtime operations in Java compiler input, shared by all engine lines. */
public enum JavaCompilation {
  NONE,
  PROCESS,
  SCRIPT;

  public static JavaCompilation classify(String source) {
    if (source == null || source.isEmpty()) {
      return NONE;
    }
    String text = compact(source, true);
    if (text == null) {
      return match(source.toLowerCase(Locale.ROOT).replaceAll("\\s+", ""));
    }
    JavaCompilation potential = match(text);
    // The reflective method lookup is a separate text signature, including when
    // its method name is quoted in embedded source.
    if (potential == NONE || reflectiveStart(text) || (text.indexOf('"') < 0 && text.indexOf('\'') < 0)) {
      return potential;
    }
    String code = compact(source, false);
    // Names in strings can be operands of reflection, or code consumed by another evaluator.
    if (code.contains("getmethod(") || code.contains("getdeclaredmethod(")
        || code.contains(".forname(") || code.contains(".invoke(") || code.contains(".eval(")
        || code.contains(".compile(") || code.contains(".gettask(")) {
      return potential;
    }
    return match(code);
  }

  private static boolean reflectiveStart(String code) {
    return code.contains("processbuilder")
        && (code.contains("getmethod(\"start\"") || code.contains("getmethod('start'"));
  }

  private static JavaCompilation match(String code) {
    if (code.contains("runtime.getruntime().exec")
        || (code.contains("java.lang.runtime") && code.contains("getruntime") && code.contains(".exec"))
        || (code.contains("processbuilder") && code.contains(".start("))
        || reflectiveStart(code)) {
      return PROCESS;
    }
    return code.contains("scriptenginemanager") && code.contains(".eval(") ? SCRIPT : NONE;
  }

  // A compiler hook cannot invoke javac recursively. Skip comments and quoted data
  // in a single scan, leaving a separator where a literal occurred. Keep the original
  // check when preprocessing or incomplete input makes the token boundaries uncertain.
  private static String compact(String source, boolean keepLiterals) {
    if (source.contains("\\u") || source.contains("\\{")) {
      return null;
    }
    int length = source.length();
    StringBuilder code = new StringBuilder(length);
    for (int i = 0; i < length; ) {
      char c = source.charAt(i++);
      if (c == '/' && i < length && source.charAt(i) == '/') {
        while (i < length && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
          i++;
        }
      } else if (c == '/' && i < length && source.charAt(i) == '*') {
        int end = source.indexOf("*/", i + 1);
        if (end < 0) {
          return null;
        }
        i = end + 2;
      } else if (c == '"' || c == '\'') {
        int start = i - 1;
        boolean block = c == '"' && source.startsWith("\"\"", i);
        i = afterLiteral(source, block ? i + 2 : i, c, block);
        if (i < 0) {
          return null;
        }
        if (keepLiterals) {
          for (int j = start; j < i; j++) {
            if (!Character.isWhitespace(source.charAt(j))) {
              code.append(source.charAt(j));
            }
          }
        } else {
          code.append(c);
        }
      } else if (!Character.isWhitespace(c)) {
        code.append(c);
      }
    }
    return code.toString().toLowerCase(Locale.ROOT);
  }

  private static int afterLiteral(String source, int start, char quote, boolean block) {
    for (int i = start; i < source.length(); i++) {
      char c = source.charAt(i);
      if (c == '\\') {
        i++;
      } else if (!block && (c == '\n' || c == '\r')) {
        return -1;
      } else if (c == quote && (!block || source.startsWith("\"\"", i + 1))) {
        return block ? i + 3 : i + 1;
      }
    }
    return -1;
  }
}
