package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.util.Redaction;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * What an event shows of a finding made on a request whose body the agent recorded, or whose parameters the
 * container parsed from a body, or of an operation carried from such a request: built from an allow-list, never
 * by taking body text out of what a rule wrote. Both engines build it the same way:
 * <ul>
 * <li>the rule id, category, action and hook as the rule set them, and a fixed message made from the rule id
 *     ({@link #fixedMessage});</li>
 * <li>the detail values of {@link #SHOWN}, which are a rule's own vocabulary and the request's path;</li>
 * <li>for a finding that names the input it decided on (a request rule's {@code parameter}) or whose operand
 *     contains an input value (a sink rule that correlates request input), the name of that one input field cut
 *     to {@link #MAX_NAME_CHARS} characters ({@link #INPUT_FIELD}) and, when an operand contains it, its value cut
 *     to {@link #MAX_VALUE_CHARS} ({@link #INPUT_VALUE}): the attacker's payload, which the attacker supplied. A
 *     rule whose details withhold the value has it withheld here. Two things in them are not
 *     shown: the value of a field whose name holds a credential's name ({@code password}, {@code user[token]}:
 *     {@link Redaction#namesCredential}), which is the marker alone, and the credentials of a URL in the name or
 *     the value ({@link Redaction#redactedUrls}), removed before the cut;</li>
 * <li>every other detail (the command, SQL, path or URL as executed, a class name, a count) only as the hook's
 *     kind and the length of the longest one ({@link #OPERAND}, {@code "command, 37 chars"}).</li>
 * </ul>
 * No other field's name or value, no operand, no exception message and no part of the body's text is shown.
 */
public final class BodyEvidence {
  public static final int MAX_NAME_CHARS = 64;
  public static final int MAX_VALUE_CHARS = 256;
  public static final String INPUT_FIELD = "input_field";
  public static final String INPUT_VALUE = "input_value";
  public static final String OPERAND = "operand";
  /** The detail a request rule names the one input it decided on with: a parameter, a header, a member of the body. */
  public static final String PARAMETER = "parameter";

  /**
   * Detail keys whose values hold nothing of a body, shown as they are: a rule's own constants, and the paths of the
   * request a configured rule matched, which an event shows of any request.
   */
  public static final Set<String> SHOWN = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
      "decision_basis", "policy_basis", "process_operation", "argument_count", "multipart_source",
      "archive_policy_sha256", "kind", "uri_source", "container_uri", "request_uri")));

  private BodyEvidence() {}

  /** The message of a finding on such a request: the rule id and nothing a request can change. */
  public static String fixedMessage(String rule) {
    return "Rule " + (rule == null ? "" : rule) + " matched a request that has a body; its operands are withheld";
  }

  /**
   * The one input field a finding matched, as {name, value} cut, or null. {@code fields} are the request's
   * inputs (name to values: a String, a String[] or a collection of them); {@code parameter} the field a request
   * rule named, or null; {@code operands} the finding's other detail values. A named field is that field, with
   * the first of its values an operand contains (else no value). Otherwise the field whose value of two
   * or more characters an operand contains, ignoring case, the longest such value first; else the first field
   * whose name of eight or more characters, with a character other than a letter, digit, '_' or '-', an operand
   * contains (the request input matching of the primary's {@code hasParameterIn}). Null when none.
   */
  public static String[] matched(Map<?, ?> fields, String parameter, Collection<String> operands) {
    String[] lowered = lowered(operands);
    if (parameter != null) {
      String chosen = null;
      if (fields != null) {
        for (String value : values(fields.get(parameter))) {
          // The marker is a value the rule withheld in the request it reports on.
          if (value != null && value.length() >= 2 && !Redaction.MARKER.equals(value) && within(value, lowered)) {
            chosen = value;
            break;
          }
        }
      }
      return new String[] {shownName(parameter), shown(parameter, chosen)};
    }
    if (fields == null || lowered.length == 0) return null;
    String bestName = null;
    String bestValue = null;
    for (Map.Entry<?, ?> field : fields.entrySet()) {
      for (String value : values(field.getValue())) {
        if (value == null || value.length() < 2 || (bestValue != null && value.length() <= bestValue.length())) continue;
        if (within(value, lowered)) {
          bestName = String.valueOf(field.getKey());
          bestValue = value;
        }
      }
    }
    if (bestValue != null) return new String[] {shownName(bestName), shown(bestName, bestValue)};
    for (Map.Entry<?, ?> field : fields.entrySet()) {
      String name = String.valueOf(field.getKey());
      if (InputCorrelation.isSignificantParameterName(name) && within(name, lowered)) {
        List<String> values = values(field.getValue());
        String first = values.isEmpty() ? null : values.get(0);
        return new String[] {shownName(name), shown(name, first)};
      }
    }
    return null;
  }

  /** The operands as an event shows them: the hook's kind and the length of the longest, or null for none. */
  public static String operand(String kind, Collection<String> operands) {
    if (operands == null || operands.isEmpty()) return null;
    int longest = 0;
    for (String operand : operands) {
      if (operand != null) longest = Math.max(longest, operand.length());
    }
    return (kind == null || kind.isEmpty() ? "operand" : kind) + ", " + longest + " chars";
  }

  public static String cutName(String name) {
    return cut(name == null ? "" : name, MAX_NAME_CHARS);
  }

  public static String cutValue(String value) {
    return cut(value == null ? "" : value, MAX_VALUE_CHARS);
  }

  /** The name of an input as an event shows it: without the credentials of a URL in it, cut. */
  private static String shownName(String name) {
    return cutName(withoutUrlCredentials(name == null ? "" : name));
  }

  /**
   * The value of the input {@code name} as an event shows it, or null for none: the marker alone when the name
   * holds a credential's name, else the value without the credentials of a URL in it, cut. The URL is read before
   * the cut, so a credential the cut would have split is removed whole.
   */
  private static String shown(String name, String value) {
    if (value == null) return null;
    if (Redaction.namesCredential(name)) return Redaction.MARKER;
    String safe = withoutUrlCredentials(value);
    if (safe.equals(value)) {
      // Showing an encoded URL would disclose the same credentials to anyone decoding the event.
      for (String variant : InputCorrelation.representations(value)) {
        if (!withoutUrlCredentials(variant).equals(variant)) return Redaction.MARKER;
      }
    }
    return cutValue(safe);
  }

  /**
   * {@code text} without the credentials of the URLs in it. A text as long as {@link BodyValues#MAX_VALUE_CHARS}
   * may be one the body's extraction cut: when its last URL's authority is still open at the end (no {@code /},
   * {@code ?}, {@code #}, {@code @} or end of URL after {@code ://}), the {@code @} that would have marked user
   * information may be in the part that was cut off, so that authority is replaced by the marker.
   */
  private static String withoutUrlCredentials(String text) {
    String redacted = Redaction.redactedUrls(text);
    if (text.length() < BodyValues.MAX_VALUE_CHARS) return redacted;
    int authority = redacted.lastIndexOf("://");
    if (authority < 0) return redacted;
    for (int i = authority + 3; i < redacted.length(); i++) {
      char ch = redacted.charAt(i);
      if (ch == '/' || ch == '?' || ch == '#' || ch == '@' || ch <= ' ' || ch == '"' || ch == '\'' || ch == '<'
          || ch == '>' || ch == '`') {
        return redacted;
      }
    }
    return redacted.substring(0, authority + 3) + Redaction.MARKER;
  }

  private static String cut(String text, int most) {
    if (text.length() <= most) return text;
    int end = most;
    if (Character.isHighSurrogate(text.charAt(end - 1))) end--;
    return text.substring(0, end);
  }

  private static String[] lowered(Collection<String> operands) {
    if (operands == null) return new String[0];
    String[] lowered = new String[operands.size()];
    int i = 0;
    for (String operand : operands) lowered[i++] = operand == null ? "" : operand.toLowerCase(Locale.ROOT);
    return lowered;
  }

  private static boolean within(String text, String[] lowered) {
    for (String operand : lowered) {
      if (InputCorrelation.matchesToken(operand, text)) return true;
    }
    return false;
  }

  /** The values of one input field, whatever the map holds for it. */
  @SuppressWarnings("unchecked")
  private static List<String> values(Object held) {
    if (held == null) return Collections.<String>emptyList();
    if (held instanceof String) return Collections.singletonList((String) held);
    if (held instanceof String[]) return Arrays.asList((String[]) held);
    if (held instanceof List<?>) {
      for (Object item : (List<?>) held) {
        if (item != null && !(item instanceof String)) return Collections.<String>emptyList();
      }
      return (List<String>) held;
    }
    return Collections.singletonList(String.valueOf(held));
  }
}
