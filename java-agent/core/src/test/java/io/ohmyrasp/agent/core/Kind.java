package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What two recorded operations have in common when one can stand for the other: what is done, for whom, and by which code.
 * The texts are left out, so a port or a temporary name does not make a new kind. This one definition decides what the
 * corpus keeps, which test classes are chosen, and when a complete run shows something new.
 */
final class Kind {
  private Kind() {}

  /**
   * @param verdict what the judgement says of the operation, as a line holds it
   * @return the operation and its detail, who asked, what is being interpreted, the verdict without its text, and the two
   *     nearest callers that are not the platform. Code of the running test class is written as {@code test}.
   */
  static String of(Recording.Line line, String verdict) {
    Map<String, Object> json = line.json();
    var kind = new StringBuilder((String) json.get("operation")).append(' ').append(detail(json));
    if (json.get("request") instanceof Map<?, ?> request) {
      kind.append(" for ").append(request.get("caller")).append(' ').append(request.containsKey("from") ? request.get("from") : request.get("distant"));
    }
    if (json.get("content") instanceof Map<?, ?> content) {
      kind.append(" in ").append(content.get("kind")).append(Boolean.TRUE.equals(content.get("outside")) ? " from outside" : "");
    }
    String[] words = verdict.split(" ", 4);
    kind.append(" | ").append(String.join(" ", List.of(words).subList(0, Math.min(3, words.length)))).append(" |");
    int callers = 0;
    for (Object each : (List<?>) json.get("stack")) {
      String frame = (String) each;
      if (frame.startsWith("jdk ") || frame.startsWith("!jdk ")) continue;
      String code = frame.substring(frame.indexOf(' ') + 1).replaceAll("0x[0-9a-f]+|\\$\\d+|\\d{3,}", "");
      kind.append(' ').append(line.test() != null && code.startsWith(line.test()) ? "test" : code);
      if (++callers == 2) break;
    }
    return kind.toString();
  }

  /** What an operation has besides its texts, without what changes from run to run. */
  private static String detail(Map<String, Object> json) {
    String detail = (String) json.get("detail");
    List<?> texts = (List<?>) json.get("texts");
    String text = texts.isEmpty() ? "" : (String) texts.get(0);
    return switch ((String) json.get("operation")) {
      // The address is a number that changes. The protocol says what kind of place it is.
      case "Connect" -> (detail != null && detail.startsWith("REDIRECTED ") ? "REDIRECTED " : "") + before(text, ':');
      // How many arguments there were says little. Which program it is says most.
      case "Start" -> Places.name(text).toLowerCase(Locale.ROOT) + (detail.endsWith(" SCRIPT") ? " SCRIPT" : "");
      case "Include" -> detail.startsWith("DEFINITION ") ? "DEFINITION" : "";
      default -> detail == null ? "" : detail;
    };
  }

  private static String before(String text, char end) {
    int at = text.indexOf(end);
    return at < 0 || at > 12 ? "" : text.substring(0, at).toLowerCase(Locale.ROOT);
  }
}
