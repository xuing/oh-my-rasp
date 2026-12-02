package io.ohmyrasp.agent.http;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Shared token-boundary-aware, multi-representation request-to-sink input correlation.
 *
 * <p>Used by both primary ({@code agents/java21}) and backport ({@code agents/java8/11/17})
 * engines to determine whether an HTTP request parameter or body contributed to a sink operand:
 * <ul>
 *   <li>Short alphanumeric tokens ({@code 2..3} chars of {@code [A-Za-z0-9_]}) require non-word
 *       boundaries on both sides so parameters like {@code id}, {@code or}, {@code in}, {@code en},
 *       or {@code 10} never spuriously match inside unrelated words ({@code grid}, {@code order},
 *       {@code encode}, {@code 1024}), while still matching standalone tokens ({@code sh -c id},
 *       {@code WHERE id = 1}, {@code /tmp/id.sh}).</li>
 *   <li>Bounded multi-representation decoding (URL-decode up to 2 passes, JSON Unicode escapes,
 *       HTML entities, and strict printable-ASCII Base64) preserves correlation when an application
 *       decodes an obfuscated request parameter before passing it to a sink.</li>
 * </ul>
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}.
 */
public final class InputCorrelation {
  private static final int MAX_PARAMETERS = 64;
  private static final int MAX_VALUES_PER_PARAM = 32;
  private static final int MAX_DECODE_LEN = 4096;
  private static final int MAX_BODY_DECODE_LEN = 8192;
  private static final int MAX_VARIANTS = 8;

  private InputCorrelation() {}

  /**
   * Whether {@code sinkValue} correlates with any parameter name/value or the raw request body.
   */
  public static boolean matchesAny(
      String sinkValue, Map<String, List<String>> parameters, String rawBody) {
    if (sinkValue == null || sinkValue.trim().isEmpty()) {
      return false;
    }
    String normalizedSink = sinkValue.toLowerCase(Locale.ROOT);
    if (parameters != null && !parameters.isEmpty()) {
      int paramCount = 0;
      for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
        if (paramCount++ >= MAX_PARAMETERS) {
          break;
        }
        String name = entry.getKey();
        if (isSignificantParameterName(name) && matchesToken(normalizedSink, name)) {
          return true;
        }
        List<String> values = entry.getValue();
        if (values == null || values.isEmpty()) {
          continue;
        }
        int limit = Math.min(values.size(), MAX_VALUES_PER_PARAM);
        for (int i = 0; i < limit; i++) {
          if (matchesToken(normalizedSink, values.get(i))) {
            return true;
          }
        }
      }
    }
    if (sinkValue.length() >= 8 && rawBody != null && !rawBody.trim().isEmpty()) {
      if (rawBody.toLowerCase(Locale.ROOT).indexOf(normalizedSink) >= 0) {
        return true;
      }
      String boundedBody =
          rawBody.length() <= MAX_BODY_DECODE_LEN
              ? rawBody
              : rawBody.substring(0, MAX_BODY_DECODE_LEN);
      if (boundedBody.indexOf('%') >= 0) {
        String decoded = PercentEncodedText.decode(boundedBody, true);
        if (!decoded.equals(boundedBody)
            && decoded.toLowerCase(Locale.ROOT).indexOf(normalizedSink) >= 0) {
          return true;
        }
      }
      if (boundedBody.indexOf("\\u") >= 0 || boundedBody.indexOf("\\U") >= 0) {
        String unescaped = unescapeUnicode(boundedBody);
        if (!unescaped.equals(boundedBody)
            && unescaped.toLowerCase(Locale.ROOT).indexOf(normalizedSink) >= 0) {
          return true;
        }
      }
    }
    return false;
  }

  /** Whether {@code sinkValue} correlates with any value in {@code values}. */
  public static boolean matchesValues(String sinkValue, List<String> values) {
    if (sinkValue == null || sinkValue.trim().isEmpty() || values == null || values.isEmpty()) {
      return false;
    }
    String normalizedSink = sinkValue.toLowerCase(Locale.ROOT);
    int limit = Math.min(values.size(), MAX_PARAMETERS * 2);
    for (int i = 0; i < limit; i++) {
      if (matchesToken(normalizedSink, values.get(i))) {
        return true;
      }
    }
    return false;
  }

  /**
   * Whether any bounded representation of {@code rawNeedle} matches inside {@code
   * normalizedHaystack} (which must already be lowercased with {@link Locale#ROOT}).
   */
  public static boolean matchesToken(String normalizedHaystack, String rawNeedle) {
    if (normalizedHaystack == null
        || normalizedHaystack.isEmpty()
        || rawNeedle == null
        || rawNeedle.length() < 2) {
      return false;
    }
    if (matchesNormalized(normalizedHaystack, rawNeedle.toLowerCase(Locale.ROOT))) {
      return true;
    }
    if (!hasTransformHint(rawNeedle)) {
      return false;
    }
    List<String> variants = representations(rawNeedle);
    // Index 0 is rawNeedle itself, already checked above.
    for (int i = 1; i < variants.size(); i++) {
      String candidate = variants.get(i);
      if (candidate != null
          && candidate.length() >= 2
          && matchesNormalized(normalizedHaystack, candidate.toLowerCase(Locale.ROOT))) {
        return true;
      }
    }
    return false;
  }

  /**
   * Whether a parameter name is long and syntax-bearing enough to carry a payload on its own
   * (e.g. an OGNL or expression key in a query string without {@code =value}).
   */
  public static boolean isSignificantParameterName(String name) {
    if (name == null || name.length() < 8) {
      return false;
    }
    for (int i = 0; i < name.length(); i++) {
      char ch = name.charAt(i);
      if (!Character.isLetterOrDigit(ch) && ch != '_' && ch != '-') {
        return true;
      }
    }
    return false;
  }

  /**
   * Bounded list of candidate textual representations for {@code rawValue} (index 0 is always
   * {@code rawValue}). Allocates only a singleton list when no escape or Base64 markers exist.
   */
  public static List<String> representations(String rawValue) {
    if (rawValue == null || rawValue.isEmpty()) {
      return Collections.emptyList();
    }
    if (!hasTransformHint(rawValue)) {
      return Collections.singletonList(rawValue);
    }
    List<String> out = new ArrayList<String>(4);
    out.add(rawValue);
    String bounded =
        rawValue.length() <= MAX_DECODE_LEN ? rawValue : rawValue.substring(0, MAX_DECODE_LEN);

    // 1. Percent-decoding (up to 2 passes for double-encoded payloads).
    if (bounded.indexOf('%') >= 0) {
      String pass1 = PercentEncodedText.decode(bounded, true);
      if (addUnique(out, pass1) && pass1.indexOf('%') >= 0) {
        String pass2 = PercentEncodedText.decode(pass1, true);
        addUnique(out, pass2);
      }
    }

    // 2. JSON Unicode-escape unescaping.
    if (bounded.indexOf("\\u") >= 0 || bounded.indexOf("\\U") >= 0) {
      addUnique(out, unescapeUnicode(bounded));
    }

    // 3. Common HTML character entity decoding.
    if (bounded.indexOf('&') >= 0 && bounded.indexOf(';') >= 0) {
      addUnique(out, unescapeHtmlEntities(bounded));
    }

    // 4. Strict printable-ASCII Base64 decoding (on raw and first URL-decoded form).
    int snapshotSize = out.size();
    for (int i = 0; i < snapshotSize && out.size() < MAX_VARIANTS; i++) {
      String decodedB64 = tryDecodePrintableBase64(out.get(i));
      if (decodedB64 != null && addUnique(out, decodedB64)) {
        if (decodedB64.indexOf('%') >= 0) {
          addUnique(out, PercentEncodedText.decode(decodedB64, true));
        }
        if (decodedB64.indexOf("\\u") >= 0 || decodedB64.indexOf("\\U") >= 0) {
          addUnique(out, unescapeUnicode(decodedB64));
        }
      }
    }

    // Also run unicode/HTML unescape on percent-decoded variants when present.
    int midSize = out.size();
    for (int i = 1; i < midSize && out.size() < MAX_VARIANTS; i++) {
      String variant = out.get(i);
      if (variant.indexOf("\\u") >= 0 || variant.indexOf("\\U") >= 0) {
        addUnique(out, unescapeUnicode(variant));
      }
      if (variant.indexOf('&') >= 0 && variant.indexOf(';') >= 0) {
        addUnique(out, unescapeHtmlEntities(variant));
      }
    }
    return out;
  }

  private static boolean addUnique(List<String> out, String value) {
    if (value == null || value.length() < 2 || out.size() >= MAX_VARIANTS) {
      return false;
    }
    for (int i = 0; i < out.size(); i++) {
      if (value.equals(out.get(i))) {
        return false;
      }
    }
    out.add(value);
    return true;
  }

  private static boolean hasTransformHint(String value) {
    int len = value.length();
    if (len < 2) {
      return false;
    }
    if (value.indexOf('%') >= 0
        || value.indexOf("\\u") >= 0
        || value.indexOf("\\U") >= 0
        || (value.indexOf('&') >= 0 && value.indexOf(';') >= 0)) {
      return true;
    }
    return looksLikeBase64Candidate(value);
  }

  private static boolean matchesNormalized(String haystack, String needle) {
    int len = needle.length();
    if (len < 2 || len > haystack.length()) {
      return false;
    }
    if (len <= 3 && isAllWordChars(needle)) {
      int from = 0;
      while (from <= haystack.length() - len) {
        int idx = haystack.indexOf(needle, from);
        if (idx < 0) {
          return false;
        }
        boolean leftOk = idx == 0 || !isWordChar(haystack.charAt(idx - 1));
        int end = idx + len;
        boolean rightOk = end == haystack.length() || !isWordChar(haystack.charAt(end));
        if (leftOk && rightOk) {
          return true;
        }
        from = idx + 1;
      }
      return false;
    }
    return haystack.indexOf(needle) >= 0;
  }

  private static boolean isAllWordChars(String s) {
    for (int i = 0; i < s.length(); i++) {
      if (!isWordChar(s.charAt(i))) {
        return false;
      }
    }
    return true;
  }

  private static boolean isWordChar(char ch) {
    return (ch >= 'a' && ch <= 'z')
        || (ch >= 'A' && ch <= 'Z')
        || (ch >= '0' && ch <= '9')
        || ch == '_';
  }

  private static boolean looksLikeBase64Candidate(String value) {
    int len = value.length();
    if (len < 4 || len > MAX_DECODE_LEN) {
      return false;
    }
    int nonWs = 0;
    boolean hasPadding = false;
    for (int i = 0; i < len; i++) {
      char ch = value.charAt(i);
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
        continue;
      }
      if (ch == '=') {
        hasPadding = true;
        nonWs++;
        continue;
      }
      if (hasPadding) {
        return false;
      }
      if (!isBase64DataChar(ch)) {
        return false;
      }
      nonWs++;
    }
    if ((nonWs & 3) != 0) {
      return false;
    }
    return nonWs >= 8 || (nonWs == 4 && hasPadding);
  }

  private static boolean isBase64DataChar(char ch) {
    return (ch >= 'A' && ch <= 'Z')
        || (ch >= 'a' && ch <= 'z')
        || (ch >= '0' && ch <= '9')
        || ch == '+'
        || ch == '/'
        || ch == '-'
        || ch == '_';
  }

  private static String tryDecodePrintableBase64(String value) {
    if (value == null || !looksLikeBase64Candidate(value)) {
      return null;
    }
    StringBuilder compact = new StringBuilder(value.length());
    boolean urlSafe = false;
    boolean hasPadding = false;
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
        continue;
      }
      if (ch == '-' || ch == '_') {
        urlSafe = true;
      } else if (ch == '=') {
        hasPadding = true;
      }
      compact.append(ch);
    }
    int n = compact.length();
    if (n < 4 || (n & 3) != 0 || (n < 8 && !hasPadding)) {
      return null;
    }
    byte[] decoded;
    try {
      decoded =
          urlSafe
              ? Base64.getUrlDecoder().decode(compact.toString())
              : Base64.getDecoder().decode(compact.toString());
    } catch (IllegalArgumentException e) {
      return null;
    }
    int minDecoded = hasPadding ? 2 : 4;
    if (decoded.length < minDecoded) {
      return null;
    }
    for (int i = 0; i < decoded.length; i++) {
      int b = decoded[i] & 0xFF;
      if (b == '\t' || b == '\n' || b == '\r') {
        continue;
      }
      if (b < 0x20 || b > 0x7E) {
        return null;
      }
    }
    return new String(decoded, StandardCharsets.US_ASCII);
  }

  private static String unescapeUnicode(String value) {
    int len = value.length();
    StringBuilder out = null;
    int i = 0;
    while (i < len) {
      if (i + 5 < len
          && value.charAt(i) == '\\'
          && (value.charAt(i + 1) == 'u' || value.charAt(i + 1) == 'U')) {
        int cp = parseHex4(value, i + 2);
        if (cp > 0 && !(cp >= 0xD800 && cp <= 0xDFFF)) {
          if (out == null) {
            out = new StringBuilder(len);
            out.append(value, 0, i);
          }
          out.append((char) cp);
          i += 6;
          continue;
        }
      }
      if (out != null) {
        out.append(value.charAt(i));
      }
      i++;
    }
    return out == null ? value : out.toString();
  }

  private static int parseHex4(String s, int offset) {
    int acc = 0;
    for (int k = 0; k < 4; k++) {
      int d = Character.digit(s.charAt(offset + k), 16);
      if (d < 0) {
        return -1;
      }
      acc = (acc << 4) | d;
    }
    return acc;
  }

  private static String unescapeHtmlEntities(String value) {
    int len = value.length();
    StringBuilder out = null;
    int i = 0;
    while (i < len) {
      char ch = value.charAt(i);
      if (ch == '&') {
        int semi = value.indexOf(';', i + 1);
        if (semi > i + 1 && semi - i <= 10) {
          String entity = value.substring(i + 1, semi);
          int decoded = decodeHtmlEntity(entity);
          if (decoded > 0) {
            if (out == null) {
              out = new StringBuilder(len);
              out.append(value, 0, i);
            }
            out.appendCodePoint(decoded);
            i = semi + 1;
            continue;
          }
        }
      }
      if (out != null) {
        out.append(ch);
      }
      i++;
    }
    return out == null ? value : out.toString();
  }

  private static int decodeHtmlEntity(String entity) {
    if (entity.isEmpty()) {
      return -1;
    }
    if (entity.charAt(0) == '#') {
      if (entity.length() < 2) {
        return -1;
      }
      int radix = 10;
      int start = 1;
      char c1 = entity.charAt(1);
      if (c1 == 'x' || c1 == 'X') {
        radix = 16;
        start = 2;
      }
      if (start >= entity.length()) {
        return -1;
      }
      int cp = 0;
      for (int i = start; i < entity.length(); i++) {
        int d = Character.digit(entity.charAt(i), radix);
        if (d < 0) {
          return -1;
        }
        cp = cp * radix + d;
        if (cp > Character.MAX_CODE_POINT) {
          return -1;
        }
      }
      return (cp > 0 && !(cp >= 0xD800 && cp <= 0xDFFF)) ? cp : -1;
    }
    String lower = entity.toLowerCase(Locale.ROOT);
    if ("lt".equals(lower)) return '<';
    if ("gt".equals(lower)) return '>';
    if ("amp".equals(lower)) return '&';
    if ("quot".equals(lower)) return '"';
    if ("apos".equals(lower)) return '\'';
    if ("sol".equals(lower)) return '/';
    if ("bsol".equals(lower)) return '\\';
    if ("semi".equals(lower)) return ';';
    return -1;
  }
}
