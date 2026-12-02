package io.ohmyrasp.agent.rules.general;

import java.util.Locale;

/**
 * Shared session-identifier validation rules (e.g. Tomcat file-backed session deserialization via
 * filesystem-shaped {@code JSESSIONID} cookies). Plain Java 8 with zero {@code invokedynamic}.
 */
public final class SessionIdRules {
  private SessionIdRules() {}

  /**
   * Returns a non-empty reason token when a {@code JSESSIONID} value is filesystem-shaped
   * (leading dot, path separator, {@code ..}, or percent-encoded path separator), else {@code ""}.
   */
  public static String sessionFileSessionIdReason(String value) {
    if (value == null) {
      return "";
    }
    String trimmed = value.trim();
    if (trimmed.isEmpty()) {
      return "";
    }
    String lower = trimmed.toLowerCase(Locale.ROOT);
    if (trimmed.startsWith(".")) {
      return "hidden-file-session-id";
    }
    if (trimmed.indexOf('/') >= 0 || trimmed.indexOf('\\') >= 0) {
      return "path-separator-session-id";
    }
    if (trimmed.indexOf("..") >= 0) {
      return "dotdot-session-id";
    }
    if (lower.indexOf("%2f") >= 0
        || lower.indexOf("%5c") >= 0
        || lower.indexOf("%252f") >= 0
        || lower.indexOf("%255c") >= 0) {
      return "encoded-separator-session-id";
    }
    return "";
  }
}
