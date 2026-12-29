package io.ohmyrasp.agent.http;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The values a recorded request body offers for matching against a sink argument, by content type:
 * a JSON document gives every key (as a name) and every string leaf, unescaped; a form body
 * ({@code application/x-www-form-urlencoded}) gives its decoded names and values; a multipart body gives what the headers
 * of its parts say and their contents; any other text gives itself, trimmed, as one value. {@link #parameters()} pairs each value with the name it was found under
 * (a JSON leaf with the nearest member key, "" at the top level), so a body can stand where request
 * parameters are consulted; a value repeated under the same name is kept once. Bounded: at most {@link #MAX_ITEMS} names and values together, each cut to
 * {@link #MAX_VALUE_CHARS} characters, and JSON containers nested at most {@link #MAX_DEPTH} deep (the
 * scan stops at a deeper one and keeps what it found before).
 */
public final class BodyValues {
  public static final int MAX_ITEMS = 1 << 12;
  public static final int MAX_VALUE_CHARS = 1 << 16;
  public static final int MAX_DEPTH = 64;
  private static final Pattern LINES = Pattern.compile("\r?\n");

  public static final BodyValues EMPTY = new BodyValues(Collections.<String, List<String>>emptyMap(), false);

  private final Map<String, List<String>> parameters;
  private final boolean cut;

  private BodyValues(Map<String, List<String>> parameters, boolean cut) {
    this.parameters = parameters;
    this.cut = cut;
  }

  /** Each name with the values found under it, in the order found; a name with no string value has an empty list. */
  public Map<String, List<String>> parameters() { return parameters; }

  /** Whether a bound stopped the extraction or cut a value. */
  public boolean cut() { return cut; }

  public boolean isEmpty() { return parameters.isEmpty(); }

  /** The text itself, trimmed, as one value. */
  public static BodyValues text(String text) {
    String value = text == null ? "" : text.trim();
    if (value.isEmpty()) return EMPTY;
    Builder out = new Builder();
    out.value("", value);
    return out.build();
  }

  /** Decoded names and values of a form body; a field that does not decode is left out. */
  public static BodyValues form(String text) {
    if (text == null || text.isEmpty()) return EMPTY;
    Builder out = new Builder();
    for (Map.Entry<String, List<String>> field : ServletQueryParameters.parse(text.trim()).entrySet()) {
      if (!out.name(field.getKey())) break;
      for (String value : field.getValue()) {
        if (!out.value(field.getKey(), value)) break;
      }
      if (out.full()) break;
    }
    return out.build();
  }

  /**
   * The values of a multipart body: what the headers of each part say, such as the name of a file, and its content, each
   * under the name of the field. A part starts where {@link PartsFilter} says it does.
   */
  public static BodyValues multipart(String text) {
    if (text == null || text.isEmpty()) return EMPTY;
    Builder out = new Builder();
    for (int part = nextPart(text, 0); part >= 0 && !out.full(); ) {
      int headers = text.indexOf('\n', part) + 1;
      int content = headers;
      while (content < text.length() && !isLineEnd(text, content)) {
        int end = text.indexOf('\n', content);
        content = end < 0 ? text.length() : end + 1;
      }
      part = nextPart(text, content);
      List<String[]> said = headerValues(text.substring(headers, content));
      String field = "";
      for (String[] each : said) if (each[0].equals("name")) field = each[1];
      out.name(field);
      for (String[] each : said) if (!each[1].equals(field) && !each[1].equals("form-data")) out.value(field, each[1]);
      int from = text.indexOf('\n', content) + 1;
      if (from > 0) out.value(field, content(text.substring(from, part < 0 ? text.length() : part), part < 0));
    }
    return out.build();
  }

  /** Where the next line starts that begins with two dashes and is followed by a header, or -1. */
  private static int nextPart(String text, int from) {
    for (int line = from; line < text.length(); line = text.indexOf('\n', line) + 1) {
      if (text.startsWith("--", line)) {
        int header = text.indexOf('\n', line) + 1;
        int at = header;
        while (header > 0 && at < text.length() && (Character.isLetterOrDigit(text.charAt(at)) || text.charAt(at) == '-' || text.charAt(at) == '_')) at++;
        if (at > header && at < text.length() && text.charAt(at) == ':') return line;
      }
      if (text.indexOf('\n', line) < 0) return -1;
    }
    return -1;
  }

  /** The content of a part without the line break behind it, and without the line that ends the whole body. */
  private static String content(String text, boolean last) {
    int end = last ? text.lastIndexOf("\n--") + 1 : text.length();
    if (end == 0) end = text.length();
    if (end > 0 && text.charAt(end - 1) == '\n') end--;
    if (end > 0 && text.charAt(end - 1) == '\r') end--;
    return text.substring(0, end);
  }

  private static boolean isLineEnd(String text, int at) {
    return text.charAt(at) == '\n' || text.startsWith("\r\n", at);
  }

  /** The value of each header, and of each parameter in it with its name in lower case. */
  private static List<String[]> headerValues(String headers) {
    List<String[]> said = new ArrayList<String[]>();
    for (String line : LINES.split(headers)) {
      boolean more = !line.isEmpty() && line.charAt(0) <= ' ';
      String value = line.substring(more ? 0 : line.indexOf(':') + 1).trim();
      for (int from = 0, at = 0; at <= value.length(); at++) {
        char c = at < value.length() ? value.charAt(at) : ';';
        if (c == '"') {
          at++;
          while (at < value.length() && value.charAt(at) != '"') at += value.charAt(at) == '\\' ? 2 : 1;
          at = Math.min(at, value.length() - 1);
        } else if (c == ';') {
          String each = value.substring(from, at).trim();
          int equals = each.indexOf('=');
          String name = each.substring(0, Math.max(0, equals)).trim().toLowerCase(Locale.ROOT);
          String written = unquote(each.substring(equals + 1).trim());
          said.add(new String[] {name, written});
          String decoded = EncodedWord.decode(written);
          if (decoded != null) said.add(new String[] {name, decoded});
          from = at + 1;
        }
      }
    }
    return said;
  }

  private static String unquote(String value) {
    if (value.length() < 2 || value.charAt(0) != '"' || value.charAt(value.length() - 1) != '"') return value;
    return value.substring(1, value.length() - 1).replace("\\\"", "\"");
  }

  /**
   * Keys and string leaves of a JSON document. Lenient: it reads what it can of malformed or truncated JSON and
   * stops at the first string it cannot read. Iterative, with a fixed nesting limit.
   */
  public static BodyValues json(String text) {
    if (text == null || text.isEmpty()) return EMPTY;
    Builder out = new Builder();
    boolean[] object = new boolean[MAX_DEPTH];      // container kind per level: true for an object
    boolean[] expectKey = new boolean[MAX_DEPTH];   // an object level waiting for a key
    String[] member = new String[MAX_DEPTH];        // the last key read at an object level
    int depth = 0;
    int length = text.length();
    StringBuilder scratch = new StringBuilder();
    int escape = text.indexOf('\\'); // the first one that was not passed yet
    int i = 0;
    scan:
    while (i < length && !out.full()) {
      char ch = text.charAt(i);
      switch (ch) {
        case '{':
        case '[':
          if (depth == MAX_DEPTH) {
            out.cut = true;
            break scan;
          }
          object[depth] = ch == '{';
          expectKey[depth] = ch == '{';
          member[depth] = null;
          depth++;
          i++;
          break;
        case '}':
        case ']':
          if (depth > 0) depth--;
          i++;
          break;
        case ',':
          if (depth > 0 && object[depth - 1]) expectKey[depth - 1] = true;
          i++;
          break;
        case ':':
          if (depth > 0 && object[depth - 1]) expectKey[depth - 1] = false;
          i++;
          break;
        case '"': {
          // Nearly every string goes on to the next quote. The platform finds that, and not a loop of ours: see Skim in core.
          int quote = text.indexOf('"', i + 1);
          if (escape >= 0 && escape < i) escape = text.indexOf('\\', i);
          boolean isPlain = quote >= 0 && (escape < 0 || quote < escape);
          int end = isPlain ? quote + 1 : readString(text, i, scratch);
          if (end < 0) break scan;
          String value = isPlain ? text.substring(i + 1, Math.min(quote, i + 2 + MAX_VALUE_CHARS)) : scratch.toString();
          if (value.length() > MAX_VALUE_CHARS) {
            value = value.substring(0, MAX_VALUE_CHARS);
            out.cut = true;
          }
          if (depth > 0 && object[depth - 1] && expectKey[depth - 1]) {
            member[depth - 1] = value;
            expectKey[depth - 1] = false;
            out.name(value);
          } else {
            out.value(nearestMember(object, member, depth), value);
          }
          i = end;
          break;
        }
        default:
          i++;
      }
    }
    if (out.full() && i < length) out.cut = true;
    return out.build();
  }

  private static final int MALFORMED = -1;

  /**
   * Reads the JSON string whose opening quote is at {@code quote} into {@code out} (cleared first), unescaped,
   * and returns the index after its closing quote; {@link #MALFORMED} for a bad escape or an unterminated string.
   * Characters past {@link #MAX_VALUE_CHARS} + 1 are read but not kept.
   */
  private static int readString(String text, int quote, StringBuilder out) {
    out.setLength(0);
    int length = text.length();
    int from = quote + 1; // what is not kept yet begins here
    for (int i = from; i < length; i++) {
      char ch = text.charAt(i);
      if (ch != '"' && ch != '\\') continue;
      out.append(text, from, Math.min(i, from + MAX_VALUE_CHARS + 1 - out.length()));
      if (ch == '"') return i + 1;
      if (++i >= length) return MALFORMED;
      char escaped = text.charAt(i);
      char decoded;
      switch (escaped) {
        case 'b': decoded = '\b'; break;
        case 'f': decoded = '\f'; break;
        case 'n': decoded = '\n'; break;
        case 'r': decoded = '\r'; break;
        case 't': decoded = '\t'; break;
        case 'u': {
          if (i + 4 >= length) return MALFORMED;
          int point = 0;
          for (int j = 1; j <= 4; j++) {
            int digit = Character.digit(text.charAt(i + j), 16);
            if (digit < 0) return MALFORMED;
            point = (point << 4) | digit;
          }
          i += 4;
          decoded = (char) point; // a surrogate pair arrives as two escapes, appended in turn
          break;
        }
        default: decoded = escaped; // \" \\ \/ and, leniently, any other character
      }
      if (out.length() <= MAX_VALUE_CHARS) out.append(decoded);
      from = i + 1;
    }
    return MALFORMED;
  }

  private static String nearestMember(boolean[] object, String[] member, int depth) {
    for (int level = depth - 1; level >= 0; level--) {
      if (object[level]) return member[level] == null ? "" : member[level];
    }
    return "";
  }

  /** Collects names and values up to the bounds. */
  private static final class Builder {
    final Map<String, List<String>> parameters = new LinkedHashMap<String, List<String>>();
    // Each name and value pair kept, so that a repeated one costs a hash lookup and not a scan of its list.
    final Set<Pair> seen = new HashSet<Pair>();
    // Names read, a repeated one each time, and values kept.
    int items;
    boolean cut;

    boolean full() {
      return items >= MAX_ITEMS;
    }

    boolean name(String name) {
      if (full()) {
        cut = true;
        return false;
      }
      items++;
      if (!parameters.containsKey(name)) parameters.put(name, new ArrayList<String>(1));
      return true;
    }

    boolean value(String name, String value) {
      if (full()) {
        cut = true;
        return false;
      }
      if (value.length() > MAX_VALUE_CHARS) {
        value = value.substring(0, MAX_VALUE_CHARS);
        cut = true;
      }
      List<String> under = parameters.get(name);
      if (under == null) {
        under = new ArrayList<String>(1);
        parameters.put(name, under);
      }
      if (!seen.add(new Pair(name, value))) {
        return true; // the same value again under the same name adds nothing to match
      }
      items++;
      under.add(value);
      return true;
    }

    BodyValues build() {
      if (parameters.isEmpty()) return cut ? new BodyValues(Collections.<String, List<String>>emptyMap(), true) : EMPTY;
      Map<String, List<String>> frozen = new LinkedHashMap<String, List<String>>();
      for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
        frozen.put(entry.getKey(), Collections.unmodifiableList(entry.getValue()));
      }
      return new BodyValues(Collections.unmodifiableMap(frozen), cut);
    }
  }

  /** A name and a value, compared by both. */
  private static final class Pair {
    final String name;
    final String value;

    Pair(String name, String value) {
      this.name = name;
      this.value = value;
    }

    @Override public boolean equals(Object other) {
      if (!(other instanceof Pair)) return false;
      Pair pair = (Pair) other;
      return name.equals(pair.name) && value.equals(pair.value);
    }

    @Override public int hashCode() {
      return name.hashCode() * 31 + value.hashCode();
    }
  }
}
