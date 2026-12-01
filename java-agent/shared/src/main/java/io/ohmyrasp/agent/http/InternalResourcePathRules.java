package io.ohmyrasp.agent.http;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Single-source-of-truth classification for protected webapp internal resource confusion
 * (Jetty CVE-2021-28164 / CVE-2021-28169 / CVE-2021-34429 and equivalent encoded/ambiguous
 * WEB-INF / META-INF access paths). Shared verbatim by the primary JDK 25 engine and all
 * Java 8/11/17 backport lines to eliminate primary/backport rule drift.
 */
public final class InternalResourcePathRules {
  public static final Pattern PROTECTED_WEBAPP_RESOURCE =
      Pattern.compile("(?i)(?:^|[/?&=])((?:web-inf|meta-inf))(?:[/\\\\?&#=]|$)");

  private InternalResourcePathRules() {}

  /** Expands a single raw path/query candidate into its decoded/lenient/overlong variants. */
  public interface VariantExpander {
    List<String> expand(String value);
  }

  public static final class Match {
    public final String component;
    public final String resource;
    public final String variant;
    public final String matchedNormalized;

    Match(String component, String resource, String variant, String matchedNormalized) {
      this.component = component;
      this.resource = resource;
      this.variant = variant;
      this.matchedNormalized = matchedNormalized;
    }
  }

  public static Match findMatch(String uri, String query, VariantExpander expander) {
    List<String> components = new ArrayList<String>(4);
    List<String> values = new ArrayList<String>(4);
    addCandidate(components, values, "uri", uri);
    if (looksLikeQueryResourceSpec(query)) {
      addCandidate(components, values, "query", query);
      String[] segments = query.split("&");
      if (segments.length > 1) {
        for (int i = 0; i < segments.length; i++) {
          addCandidate(components, values, "query", segments[i]);
        }
      }
      if (uri != null && uri.trim().length() > 0) {
        addCandidate(components, values, "target", uri + "?" + query);
      }
    }
    for (int i = 0; i < values.size(); i++) {
      String component = components.get(i);
      String value = values.get(i);
      String raw = normalizeRequestTarget(value);
      if (raw.trim().length() == 0) {
        continue;
      }
      Matcher rawMatcher = PROTECTED_WEBAPP_RESOURCE.matcher(raw);
      if (rawMatcher.find()) {
        String prefix = raw.substring(0, rawMatcher.start(1));
        if (ambiguousProtectedResourcePrefix(prefix)) {
          return new Match(
              component,
              rawMatcher.group(1).toUpperCase(Locale.ROOT),
              protectedResourceAmbiguityVariant(value, prefix),
              raw);
        }
        continue;
      }
      List<String> variants = expander.expand(value);
      for (int j = 0; j < variants.size(); j++) {
        String variant = variants.get(j);
        String normalized = normalizeRequestTarget(variant);
        if (normalized.equals(raw)) {
          continue;
        }
        Matcher decodedMatcher = PROTECTED_WEBAPP_RESOURCE.matcher(normalized);
        if (decodedMatcher.find()) {
          return new Match(
              component,
              decodedMatcher.group(1).toUpperCase(Locale.ROOT),
              decodingVariant(value, variant),
              normalized);
        }
      }
    }
    return null;
  }

  public static boolean looksLikeQueryResourceSpec(String query) {
    if (query == null || query.trim().length() == 0 || query.indexOf('=') >= 0) {
      return false;
    }
    String trimmed = query.trim();
    return trimmed.startsWith("/") || PercentEncodedText.decode(trimmed, false).startsWith("/");
  }

  public static boolean ambiguousProtectedResourcePrefix(String prefix) {
    String normalized = lower(prefix);
    if (normalized.contains("%2e") || normalized.contains("%252e") || normalized.contains("%u002e")) {
      return true;
    }
    String decoded = PercentEncodedText.decode(normalized, false);
    return (normalized.contains("%00") || decoded.indexOf('\0') >= 0)
        && (normalized.contains(".") || decoded.contains("."));
  }

  private static String protectedResourceAmbiguityVariant(String value, String prefix) {
    String normalized = lower(prefix);
    if (normalized.contains("%u002e")) {
      return "unicode-decoded";
    }
    if (normalized.contains("%252e")) {
      return "double-decoded";
    }
    if (normalized.contains("%2e")) {
      return "decoded";
    }
    if (normalized.contains("%00") || PercentEncodedText.decode(value, false).indexOf('\0') >= 0) {
      return "nul-segment";
    }
    return "ambiguous-path";
  }

  private static String decodingVariant(String raw, String variant) {
    String once = PercentEncodedText.decode(raw, false);
    String normalizedVariant = normalizeRequestTarget(variant);
    if (normalizedVariant.equals(normalizeRequestTarget(once))) {
      return "decoded";
    }
    String twice = PercentEncodedText.decode(once, false);
    if (normalizedVariant.equals(normalizeRequestTarget(twice))) {
      return "double-decoded";
    }
    String unicode = decodeUnicodeEscapes(once);
    if (normalizedVariant.equals(normalizeRequestTarget(unicode))) {
      return "unicode-decoded";
    }
    return "decoded";
  }

  private static String decodeUnicodeEscapes(String value) {
    if (value == null || lower(value).indexOf("%u") < 0) {
      return value == null ? "" : value;
    }
    StringBuilder decoded = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch == '%'
          && i + 5 < value.length()
          && (value.charAt(i + 1) == 'u' || value.charAt(i + 1) == 'U')) {
        String hex = value.substring(i + 2, i + 6);
        try {
          decoded.append((char) Integer.parseInt(hex, 16));
          i += 5;
          continue;
        } catch (NumberFormatException ignored) {
          // Keep original characters on malformed %u sequence.
        }
      }
      decoded.append(ch);
    }
    return decoded.toString();
  }

  private static void addCandidate(
      List<String> components, List<String> values, String component, String value) {
    if (value != null && value.trim().length() > 0) {
      components.add(component);
      values.add(value);
    }
  }

  private static String normalizeRequestTarget(String value) {
    return value == null ? "" : value.replace('\\', '/').toLowerCase(Locale.ROOT);
  }

  private static String lower(String value) {
    return value == null ? "" : value.toLowerCase(Locale.ROOT);
  }
}
