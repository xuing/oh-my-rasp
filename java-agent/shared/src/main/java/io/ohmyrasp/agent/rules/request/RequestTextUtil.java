package io.ohmyrasp.agent.rules.request;

import io.ohmyrasp.agent.http.PercentEncodedText;
import io.ohmyrasp.agent.rules.product.c3p0.C3p0StreamTypes;
import io.ohmyrasp.agent.serialization.StreamTypeNames;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Plain Java 8 string, JSON, path, URL-decoding, and deserialization type helpers shared across
 * request-entry and request-body classifiers. Zero {@code invokedynamic}.
 */
public final class RequestTextUtil {
  private static final Pattern XML_DECIMAL_ENTITY = Pattern.compile("&#(\\d{1,7});");
  private static final Pattern XML_HEX_ENTITY = Pattern.compile("(?i)&#x([0-9a-f]{1,6});");
  private static final Pattern WINDOWS_ABSOLUTE_PATH = Pattern.compile("^[A-Za-z]:/.*");
  private static final Pattern SCRIPT_TARGET =
      Pattern.compile(
          "(?is).+\\.(?:aspx?|jspx?|php[345]?|phar|phtml|sh|py|pl|rb|so|dll|dylib|ashx|cer|asa)\\.?$");

  private static final Set<String> DESERIALIZATION_GADGET_PREFIXES =
      setOf(
          "bsh.",
          C3p0StreamTypes.PACKAGE_PREFIX,
          "com.rometools.rome.feed.impl.",
          "com.sun.syndication.feed.impl.");

  private static final Set<String> DESERIALIZATION_TYPE_PREFIXES =
      setOf(
          "com.sun.org.apache.xpath.internal.",
          "com.sun.org.apache.xml.internal.",
          "com.sun.jndi.",
          "com.sun.xml.internal.ws.",
          "sun.rmi.");

  private static final Set<String> POLYMORPHIC_CONSTRUCTION_BLACKLIST =
      setOf("org.h2.jdbc.JdbcConnection");

  private RequestTextUtil() {}

  public static Set<String> setOf(String... items) {
    Set<String> set = new HashSet<String>(items.length * 2);
    set.addAll(Arrays.asList(items));
    return Collections.unmodifiableSet(set);
  }

  public static boolean isBlank(String value) {
    return value == null || value.trim().length() == 0;
  }

  public static String lower(String value) {
    return value == null ? "" : value.toLowerCase(Locale.ROOT);
  }

  public static String abbreviate(String value, int maxLength) {
    if (value == null) {
      return "";
    }
    if (value.length() <= maxLength) {
      return value;
    }
    return value.substring(0, maxLength) + "...";
  }

  public static String percentDecode(String value) {
    if (value == null || value.length() == 0) {
      return "";
    }
    return PercentEncodedText.decode(value, true);
  }

  public static String normalizeParameterName(String name) {
    if (name == null) {
      return "";
    }
    String decoded = percentDecode(name).toLowerCase(Locale.ROOT);
    StringBuilder out = new StringBuilder(decoded.length());
    for (int i = 0; i < decoded.length(); i++) {
      char ch = decoded.charAt(i);
      if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.') {
        out.append(ch);
      }
    }
    return out.toString();
  }

  public static String normalizeHeaderName(String name) {
    if (name == null) {
      return "";
    }
    String lower = name.toLowerCase(Locale.ROOT);
    StringBuilder out = new StringBuilder(lower.length());
    for (int i = 0; i < lower.length(); i++) {
      char ch = lower.charAt(i);
      if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.') {
        out.append(ch);
      }
    }
    return out.toString();
  }

  public static String normalizeBindingPath(String parameterName) {
    String normalized =
        percentDecode(parameterName == null ? "" : parameterName)
            .toLowerCase(Locale.ROOT)
            .replace('[', '.')
            .replace(']', '.')
            .replace('/', '.')
            .replace('\\', '.');
    while (normalized.indexOf("..") >= 0) {
      normalized = normalized.replace("..", ".");
    }
    while (normalized.startsWith(".")) {
      normalized = normalized.substring(1);
    }
    while (normalized.endsWith(".")) {
      normalized = normalized.substring(0, normalized.length() - 1);
    }
    return normalized;
  }

  public static String normalizePath(String path) {
    if (path == null) {
      return "";
    }
    String normalized = path.trim().replace('\\', '/');
    while (normalized.indexOf("//") >= 0) {
      normalized = normalized.replace("//", "/");
    }
    return normalized;
  }

  public static String stripWrappingQuotes(String value) {
    if (value == null || value.length() < 2) {
      return value == null ? "" : value;
    }
    char first = value.charAt(0);
    char last = value.charAt(value.length() - 1);
    if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
      return value.substring(1, value.length() - 1);
    }
    return value;
  }

  public static String protocolOf(String value) {
    if (value == null) {
      return "";
    }
    int colon = value.indexOf(':');
    if (colon <= 0 || colon > 24) {
      return "";
    }
    String scheme = value.substring(0, colon).toLowerCase(Locale.ROOT);
    for (int i = 0; i < scheme.length(); i++) {
      char ch = scheme.charAt(i);
      if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.')) {
        return "";
      }
    }
    return scheme;
  }

  public static boolean containsParentSegment(String normalizedPath) {
    return "..".equals(normalizedPath)
        || normalizedPath.startsWith("../")
        || normalizedPath.indexOf("/../") >= 0
        || normalizedPath.endsWith("/..");
  }

  public static boolean isWindowsAbsolutePath(String normalizedPath) {
    return normalizedPath != null && WINDOWS_ABSOLUTE_PATH.matcher(normalizedPath).matches();
  }

  public static boolean isScriptTarget(String normalizedPath) {
    return normalizedPath != null && SCRIPT_TARGET.matcher(normalizedPath).matches();
  }

  public static List<String> decodedVariants(String value) {
    if (value == null) {
      return Collections.emptyList();
    }
    Set<String> variants = new LinkedHashSet<String>();
    String current = value;
    variants.add(current);
    for (int i = 0; i < 3; i++) {
      String decoded = percentDecode(current);
      if (decoded.equals(current)) {
        break;
      }
      variants.add(decoded);
      current = decoded;
    }
    return new ArrayList<String>(variants);
  }

  public static List<String> pathVariants(String rawPath) {
    Set<String> variants = new LinkedHashSet<String>();
    if (rawPath == null) {
      return Collections.emptyList();
    }
    String current = rawPath;
    variants.add(current);
    for (int i = 0; i < 3; i++) {
      String decoded = PercentEncodedText.decode(current, false);
      if (!decoded.equals(current)) {
        variants.add(decoded);
        current = decoded;
      } else {
        break;
      }
    }
    return new ArrayList<String>(variants);
  }

  public static String decodeJavaUnicodeEscapes(String value) {
    if (value == null || value.indexOf("\\u") < 0) {
      return value == null ? "" : value;
    }
    StringBuilder out = new StringBuilder(value.length());
    int i = 0;
    while (i < value.length()) {
      if (value.charAt(i) == '\\' && i + 5 < value.length() && value.charAt(i + 1) == 'u') {
        int cp = parseHex(value, i + 2, 4);
        if (cp >= 0) {
          out.append((char) cp);
          i += 6;
          continue;
        }
      }
      out.append(value.charAt(i));
      i++;
    }
    return out.toString();
  }

  public static String decodeUnicodeEscapes(String value) {
    if (value == null || value.indexOf("%u") < 0) {
      return value == null ? "" : value;
    }
    StringBuilder out = new StringBuilder(value.length());
    int i = 0;
    while (i < value.length()) {
      if (value.charAt(i) == '%' && i + 5 < value.length() && (value.charAt(i + 1) == 'u' || value.charAt(i + 1) == 'U')) {
        int cp = parseHex(value, i + 2, 4);
        if (cp >= 0) {
          out.append((char) cp);
          i += 6;
          continue;
        }
      }
      out.append(value.charAt(i));
      i++;
    }
    return out.toString();
  }

  public static String decodeXmlCharacterReferences(String value) {
    if (value == null || value.indexOf("&#") < 0) {
      return value == null ? "" : value;
    }
    StringBuffer sb = new StringBuffer();
    Matcher dec = XML_DECIMAL_ENTITY.matcher(value);
    while (dec.find()) {
      try {
        int cp = Integer.parseInt(dec.group(1));
        if (cp > 0 && cp <= 0x10FFFF) {
          dec.appendReplacement(sb, Matcher.quoteReplacement(new String(Character.toChars(cp))));
          continue;
        }
      } catch (IllegalArgumentException ignored) {
      }
      dec.appendReplacement(sb, Matcher.quoteReplacement(dec.group(0)));
    }
    dec.appendTail(sb);
    String pass1 = sb.toString();
    StringBuffer sb2 = new StringBuffer();
    Matcher hex = XML_HEX_ENTITY.matcher(pass1);
    while (hex.find()) {
      try {
        int cp = Integer.parseInt(hex.group(1), 16);
        if (cp > 0 && cp <= 0x10FFFF) {
          hex.appendReplacement(sb2, Matcher.quoteReplacement(new String(Character.toChars(cp))));
          continue;
        }
      } catch (IllegalArgumentException ignored) {
      }
      hex.appendReplacement(sb2, Matcher.quoteReplacement(hex.group(0)));
    }
    hex.appendTail(sb2);
    return sb2.toString();
  }

  private static int parseHex(String text, int start, int count) {
    int value = 0;
    for (int j = 0; j < count; j++) {
      int digit = Character.digit(text.charAt(start + j), 16);
      if (digit < 0) {
        return -1;
      }
      value = (value << 4) + digit;
    }
    return value;
  }

  public static final class JsonStringField {
    public final String name;
    public final String value;

    public JsonStringField(String name, String value) {
      this.name = name;
      this.value = value;
    }
  }

  public static final class JsonStringToken {
    public final String value;
    public final int nextIndex;

    public JsonStringToken(String value, int nextIndex) {
      this.value = value;
      this.nextIndex = nextIndex;
    }
  }

  public static boolean jsonConfigBody(HttpRequestInput request) {
    if (request == null || isBlank(request.body())) {
      return false;
    }
    String method = lower(request.method());
    if (!"post".equals(method) && !"put".equals(method) && !"patch".equals(method)) {
      return false;
    }
    String trimmed = request.body().trim();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
      return false;
    }
    String contentType = lower(request.header("content-type"));
    return isBlank(contentType) || contentType.indexOf("json") >= 0;
  }

  public static List<JsonStringField> jsonStringFields(String json) {
    if (isBlank(json)) {
      return Collections.emptyList();
    }
    List<JsonStringField> fields = new ArrayList<JsonStringField>();
    int index = 0;
    while (index < json.length()) {
      int quote = json.indexOf('"', index);
      if (quote < 0) {
        break;
      }
      JsonStringToken key = parseJsonString(json, quote);
      if (key == null) {
        index = quote + 1;
        continue;
      }
      index = skipWhitespace(json, key.nextIndex);
      if (index >= json.length() || json.charAt(index) != ':') {
        continue;
      }
      index = skipWhitespace(json, index + 1);
      if (index >= json.length()) {
        continue;
      }
      if (json.charAt(index) == '[') {
        int arrayValue = skipWhitespace(json, index + 1);
        if (arrayValue < json.length()
            && (json.charAt(arrayValue) == '"' || json.charAt(arrayValue) == ']')) {
          index = addJsonStringArrayFields(json, index, key.value, fields);
        } else {
          index = arrayValue;
        }
        continue;
      }
      if (json.charAt(index) != '"') {
        continue;
      }
      JsonStringToken value = parseJsonString(json, index);
      if (value != null) {
        fields.add(new JsonStringField(key.value, value.value));
        index = value.nextIndex;
      } else {
        index++;
      }
    }
    return fields;
  }

  private static int addJsonStringArrayFields(
      String json, int arrayIndex, String fieldName, List<JsonStringField> fields) {
    int current = skipWhitespace(json, arrayIndex + 1);
    while (current < json.length() && json.charAt(current) != ']') {
      if (json.charAt(current) != '"') {
        current++;
        continue;
      }
      JsonStringToken value = parseJsonString(json, current);
      if (value == null) {
        current++;
        continue;
      }
      fields.add(new JsonStringField(fieldName, value.value));
      current = skipWhitespace(json, value.nextIndex);
      if (current < json.length() && json.charAt(current) == ',') {
        current = skipWhitespace(json, current + 1);
      }
    }
    return current < json.length() ? current + 1 : current;
  }

  public static JsonStringToken parseJsonString(String json, int quoteIndex) {
    if (json == null
        || quoteIndex < 0
        || quoteIndex >= json.length()
        || json.charAt(quoteIndex) != '"') {
      return null;
    }
    StringBuilder value = new StringBuilder();
    for (int i = quoteIndex + 1; i < json.length(); i++) {
      char ch = json.charAt(i);
      if (ch == '"') {
        return new JsonStringToken(value.toString(), i + 1);
      }
      if (ch != '\\') {
        value.append(ch);
        continue;
      }
      if (++i >= json.length()) {
        return null;
      }
      char escaped = json.charAt(i);
      switch (escaped) {
        case '"':
        case '\\':
        case '/':
          value.append(escaped);
          break;
        case 'b':
          value.append('\b');
          break;
        case 'f':
          value.append('\f');
          break;
        case 'n':
          value.append('\n');
          break;
        case 'r':
          value.append('\r');
          break;
        case 't':
          value.append('\t');
          break;
        case 'u':
          if (i + 4 >= json.length()) {
            return null;
          }
          int codepoint = parseHex(json, i + 1, 4);
          if (codepoint < 0) {
            return null;
          }
          value.append((char) codepoint);
          i += 4;
          break;
        default:
          value.append(escaped);
          break;
      }
    }
    return null;
  }

  private static int skipWhitespace(String value, int index) {
    int current = index;
    while (current < value.length() && Character.isWhitespace(value.charAt(current))) {
      current++;
    }
    return current;
  }

  public static String[] firstNonBlankParameter(
      Map<String, List<String>> parameters, Set<String> candidateNames) {
    if (parameters == null || parameters.isEmpty()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
      if (!candidateNames.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        if (!isBlank(value)) {
          return new String[] {entry.getKey(), value};
        }
      }
    }
    return null;
  }

  public static String normalizeJavaTypeName(String className) {
    if (className == null) {
      return "";
    }
    String normalized = className.trim().replace('/', '.');
    while (normalized.startsWith("[")) {
      normalized = normalized.startsWith("[L") ? normalized.substring(2) : normalized.substring(1);
    }
    if (normalized.endsWith(";")) {
      while (normalized.startsWith("L") && normalized.length() > 1) {
        normalized = normalized.substring(1);
      }
      while (normalized.endsWith(";")) {
        normalized = normalized.substring(0, normalized.length() - 1);
      }
    }
    return normalized;
  }

  public static boolean dangerousPolymorphicType(String className) {
    if (isBlank(className)) {
      return false;
    }
    if (POLYMORPHIC_CONSTRUCTION_BLACKLIST.contains(className)) {
      return true;
    }
    if (className.startsWith("org.codehaus.groovy.runtime.")
        || className.startsWith("org.apache.commons.collections.functors.")
        || className.startsWith("org.apache.commons.collections4.functors.")) {
      return StreamTypeNames.listedForConstruction(className);
    }
    if (StreamTypeNames.explicitlyListed(className)
        || "io.ohmyrasp.playground.EvilSerialized".equals(className)) {
      return true;
    }
    if (deserializationGadgetType(className)) {
      return true;
    }
    for (String prefix : DESERIALIZATION_TYPE_PREFIXES) {
      if (className.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  public static boolean deserializationGadgetType(String className) {
    if ("org.apache.commons.beanutils.BeanComparator".equals(className)) {
      return true;
    }
    for (String prefix : DESERIALIZATION_GADGET_PREFIXES) {
      if (className.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  public static int xmlGadgetClassPriority(String className) {
    if (POLYMORPHIC_CONSTRUCTION_BLACKLIST.contains(className)
        || StreamTypeNames.explicitlyListed(className)
        || "io.ohmyrasp.playground.EvilSerialized".equals(className)) {
      return 0;
    }
    if (deserializationGadgetType(className)) {
      return 1;
    }
    return 2;
  }
}
