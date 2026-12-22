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
    String translated = unicode(source);
    String text = translated == null ? null : compact(translated, null);
    if (text == null) {
      return match(source.toLowerCase(Locale.ROOT).replaceAll("\\s+", ""));
    }
    JavaCompilation potential = match(text);
    // The reflective method lookup is a separate text signature, including when
    // its method name is quoted in embedded source.
    if (potential == NONE || reflectiveStart(text) || (text.indexOf('"') < 0 && text.indexOf('\'') < 0)) {
      return potential;
    }
    StringBuilder data = new StringBuilder();
    String code = compact(translated, data);
    // Reflection uses names in strings to select classes and methods in the surrounding code.
    if (code.contains("getmethod(") || code.contains("getdeclaredmethod(")
        || code.contains(".forname(") || code.contains(".invoke(")) {
      return potential;
    }
    JavaCompilation direct = match(code);
    // An evaluator can consume embedded source. Keep its operations separate from
    // those of the outer program, including unrelated starts of connections or threads.
    if (code.contains(".eval(") || code.contains(".compile(") || code.contains(".gettask(")) {
      JavaCompilation nested = match(data.toString().toLowerCase(Locale.ROOT));
      if (nested == PROCESS || direct == NONE) {
        return nested;
      }
    }
    return direct;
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

  // JLS 3.3. Unicode escapes are processed once, before comments and quoted text.
  // A raw backslash is eligible after an escape or an even run of backslashes.
  static String unicode(String source) {
    if (!source.contains("\\u")) {
      return source;
    }
    StringBuilder result = new StringBuilder(source.length());
    int slashes = 0;
    boolean previousEscape = false;
    for (int i = 0; i < source.length(); ) {
      char c = source.charAt(i++);
      boolean escape = c == '\\' && (previousEscape || (slashes & 1) == 0)
          && i < source.length() && source.charAt(i) == 'u';
      if (escape) {
        while (i < source.length() && source.charAt(i) == 'u') {
          i++;
        }
        if (source.length() - i < 4) {
          return null;
        }
        int value = 0;
        for (int n = 0; n < 4; n++) {
          char hex = source.charAt(i++);
          int digit = Character.digit(hex, 16);
          if (hex > 127 || digit < 0) {
            return null;
          }
          value = value * 16 + digit;
        }
        c = (char) value;
      }
      result.append(c);
      slashes = c == '\\' ? slashes + 1 : 0;
      previousEscape = escape;
    }
    return result.toString();
  }

  // A compiler hook cannot invoke javac recursively. Strip comments on the first
  // pass. Only possible matches need a second pass separating code and literal data.
  private static String compact(String source, StringBuilder data) {
    if (source.contains("\\{")) {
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
        StringBuilder target = data == null ? code : data;
        for (int j = start; j < i; j++) {
          if (!Character.isWhitespace(source.charAt(j))) {
            target.append(source.charAt(j));
          }
        }
        if (data != null) {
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
