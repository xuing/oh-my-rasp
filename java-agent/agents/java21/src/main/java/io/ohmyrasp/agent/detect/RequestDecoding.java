package io.ohmyrasp.agent.detect;

import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;

import io.ohmyrasp.agent.rules.request.RequestPaths;
import io.ohmyrasp.agent.rules.request.RequestTextUtil;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/** Decoding and resource-path recognition shared by request rules. */
final class RequestDecoding {
  static final Pattern PROTECTED_WEBAPP_RESOURCE =
      Pattern.compile("(?i)(?:^|[/?&=])((?:web-inf|meta-inf))(?:[/\\\\?&#=]|$)");

  private RequestDecoding() {}

  static String decodeJavaUnicodeEscapes(String value) {
    return RequestTextUtil.decodeJavaUnicodeEscapes(value);
  }

  /**
   * The value, its percent-decoding and that decoding's, each once: a decoding that changes nothing is not
   * repeated (every caller stops at the first variant that matches, so a repeat only redid the same scan).
   */
  static List<String> decodedVariants(String value) {
    if (value == null || value.isBlank()) {
      return List.of();
    }
    String decoded = percentDecode(value);
    if (decoded.equals(value)) {
      return List.of(value);
    }
    String twice = percentDecode(decoded);
    return twice.equals(decoded) ? List.of(value, decoded) : List.of(value, decoded, twice);
  }

  static String stripWrappingQuotes(String value) {
    if (value.length() >= 2) {
      char first = value.charAt(0);
      char last = value.charAt(value.length() - 1);
      if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
        return value.substring(1, value.length() - 1).trim();
      }
    }
    return value;
  }

  static String decodeXmlCharacterReferences(String value) {
    return RequestTextUtil.decodeXmlCharacterReferences(RequestTextUtil.decodeXmlCharacterReferences(value));
  }

  static Optional<String> protectedWebappResource(String value) {
    var matcher = PROTECTED_WEBAPP_RESOURCE.matcher(value);
    if (!matcher.find()) {
      return Optional.empty();
    }
    return Optional.of(matcher.group(1).toUpperCase(Locale.ROOT));
  }

  static List<String> pathVariants(String path) {
    return RequestPaths.pathVariants(path);
  }

  static List<String> decodedPathVariants(String path) {
    return RequestPaths.decodedPathVariants(path);
  }

  static void addLowByteVariants(List<String> variants, String path) {
    RequestPaths.addLowByteVariants(variants, path);
  }

  static void addVariant(List<String> variants, String value) {
    RequestPaths.addVariant(variants, value);
  }

  static String decodeUnicodeEscapes(String value) {
    return RequestPaths.decodeUnicodeEscapes(value);
  }

  static String stripServletPathParameters(String path) {
    String[] segments = path.split("/", -1);
    StringBuilder builder = new StringBuilder(path.length());
    for (int i = 0; i < segments.length; i++) {
      if (i > 0) {
        builder.append('/');
      }
      String segment = segments[i];
      int semicolon = segment.indexOf(';');
      builder.append(semicolon >= 0 ? segment.substring(0, semicolon) : segment);
    }
    return builder.toString();
  }

  static String collapsePathDotSegments(String path) {
    boolean absolute = path.startsWith("/");
    var segments = new ArrayList<String>();
    for (String segment : path.split("/+", -1)) {
      if (segment.isBlank() || segment.equals(".")) {
        continue;
      }
      if (segment.equals("..")) {
        if (!segments.isEmpty()) {
          segments.remove(segments.size() - 1);
        }
        continue;
      }
      segments.add(segment);
    }
    String collapsed = String.join("/", segments);
    if (absolute) {
      collapsed = "/" + collapsed;
    }
    return collapsed.isBlank() ? "/" : collapsed;
  }

  static boolean hasConfusingDotSegment(String path) {
    for (String rawSegment : path.split("/+")) {
      if (rawSegment.isBlank()) {
        continue;
      }
      String segment = rawSegment;
      int semicolon = segment.indexOf(';');
      if (semicolon >= 0) {
        segment = segment.substring(0, semicolon);
      }
      if (segment.equals("..")) {
        return true;
      }
    }
    return false;
  }
}
