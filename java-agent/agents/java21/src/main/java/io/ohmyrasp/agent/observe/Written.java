package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.http.BodyValues;
import io.ohmyrasp.agent.http.InputCorrelation;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * What the client wrote, each text in every form in which the program may take it up: as it is, decoded, changed as
 * programs change a value before they use it, and taken apart. A parameter may hold a document, the document an
 * expression, and the expression a value in quotes. The program sees only that value, so it has to be here by itself.
 */
final class Written {
  /** Texts that could change the meaning of something. Nobody can send so many that the last one is overlooked. */
  private static final int MOST = 1 << 16;
  /** Words, numbers and names, which rarely decide anything. */
  private static final int MOST_PLAIN = 1 << 12;
  /** A text of this length is always kept, the whole body among them. A request has no room for many. */
  private static final int LONG = 1 << 10;
  /** How often a text is taken apart: the document, the expression and the value. */
  private static final int DEEPEST = 3;
  /** A longer text is kept as it is and taken apart, but not changed. */
  private static final int CHANGED = 1 << 16;

  private final List<Input> found = new ArrayList<>();
  private final Set<Input> seen = new HashSet<>();

  List<Input> all() {
    return found;
  }

  void add(String place, String text) {
    add(place, text, 0);
  }

  /**
   * What a request says, the most telling place first.
   *
   * @param path the path and the query as the client wrote them, which may not be those that the request has by now
   */
  void addRequest(RequestContext request, String path, String query) {
    for (Map.Entry<String, List<String>> parameter : request.inputParameters().entrySet()) addParameter(parameter.getKey(), parameter.getValue());
    addHeader("cookie", request.headers().get("cookie"));
    addPath(path);
    add("query", query);
    for (Map.Entry<String, String> header : request.headers().entrySet()) if (!header.getKey().equals("cookie")) addHeader(header.getKey(), header.getValue());
    RequestBodySnapshot body = request.bodySnapshot();
    if (body != null && body.isText()) add("body", body.text());
  }

  private void add(String place, String text, int depth) {
    if (text == null || text.length() < 2) return;
    for (String form : InputCorrelation.representations(text)) {
      if (!keep(place, form)) continue;
      if (form.length() <= CHANGED) addChanged(place, form.trim());
      if (depth < DEEPEST && !isPlain(form)) for (String value : valuesIn(form)) add(place, value, depth + 1);
    }
  }

  private boolean keep(String place, String text) {
    if (text.length() < 2 || text.length() < LONG && found.size() >= (isPlain(text) ? MOST_PLAIN : MOST)) return false;
    var input = new Input(place, text);
    return seen.add(input) && found.add(input);
  }

  /** Whether the text is a word, a number or a name. */
  private static boolean isPlain(String text) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (!Character.isLetterOrDigit(c) && "_.@+:".indexOf(c) < 0 && (c != '-' || i > 0 && text.charAt(i - 1) == '-')) return false;
    }
    return true;
  }

  /** What programs do to a value before they use it: they trim it, take quotes out, change its case and split lists. */
  private void addChanged(String place, String text) {
    addCases(place, text);
    if (isPlain(text)) return;
    if (text.indexOf('\'') >= 0 || text.indexOf('"') >= 0) addCases(place, text.replace("'", "").replace("\"", ""));
    if (text.indexOf('\r') >= 0) keep(place, text.replace("\r\n", "\n"));
    keep(place, withPlainHost(text));
    addPieces(place, text, ",;|");
    addPieces(place, text, " \t\r\n");
  }

  private void addCases(String place, String text) {
    keep(place, text);
    keep(place, text.toLowerCase(Locale.ROOT));
    if (!isPlain(text)) keep(place, text.toUpperCase(Locale.ROOT));
  }

  private void addPieces(String place, String text, String separators) {
    int from = 0;
    for (int at = 0; at <= text.length(); at++) {
      if (at < text.length() && separators.indexOf(text.charAt(at)) < 0) continue;
      if (from > 0 || at < text.length()) {
        String piece = text.substring(from, at).trim();
        if (!isPlain(piece)) addCases(place, piece);
      }
      from = at + 1;
    }
  }

  /** Each step of a path may be a value of its own, as the number in {@code /user/7}. */
  void addPath(String path) {
    if (path == null) return;
    add("path", path);
    for (String form : InputCorrelation.representations(path)) for (String step : form.split("[/;]")) add("path", step);
  }

  void addParameter(String name, List<String> values) {
    // Text without a name is a body that is neither a form nor a document with names in it.
    String place = name.isEmpty() ? "body" : "parameter " + name;
    add("name", name);
    for (String value : values) add(place, value);
  }

  void addHeader(String name, String value) {
    if (value == null) return;
    if (name.equalsIgnoreCase("cookie")) {
      for (String cookie : value.split(";")) {
        int equals = cookie.indexOf('=');
        add("cookie " + cookie.substring(0, Math.max(0, equals)).trim(), cookie.substring(equals + 1).trim());
      }
      return;
    }
    if (name.equalsIgnoreCase("authorization")) {
      // A name and a password, or the pieces of a token.
      for (String piece : value.substring(value.indexOf(' ') + 1).split("\\.")) {
        String decoded = decoded(piece);
        if (decoded == null) continue;
        add("header " + name, decoded);
        for (String each : decoded.split(":", 2)) add("header " + name, each);
      }
    }
    add("header " + name, value);
  }

  private static String decoded(String piece) {
    try {
      return new String(Base64.getUrlDecoder().decode(piece.replace('+', '-').replace('/', '_')), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException somethingElse) {
      return null;
    }
  }

  /** The text with its host written the plain way, because some libraries turn one way of writing it into another. */
  private static String withPlainHost(String text) {
    if (text.indexOf("://") >= 0) return Address.withPlainHost(text);
    return text.length() <= 253 && Address.isNumeric(text) ? Address.plain(text) : text;
  }

  /** The values in a text that is itself written in some language. */
  static List<String> valuesIn(String text) {
    var values = new ArrayList<String>();
    int first = 0;
    while (first < text.length() && text.charAt(first) <= ' ') first++;
    if (first == text.length()) return values;
    char kind = text.charAt(first);
    if (kind == '{' || kind == '[') {
      for (Map.Entry<String, List<String>> member : BodyValues.json(text.substring(first)).parameters().entrySet()) {
        values.add(member.getKey());
        values.addAll(member.getValue());
      }
    }
    if (kind == '<') addMarkup(text, values);
    addSettings(text, values);
    addQuoted(text, values);
    return values;
  }

  /** What stands behind the names in lines such as {@code home = /srv}. */
  private static void addSettings(String text, List<String> values) {
    if (text.indexOf('=') < 0) return;
    for (String line : text.split("\\R")) {
      int equals = line.indexOf('=');
      if (equals < 1) continue;
      String name = line.substring(0, equals).trim();
      if (!name.isEmpty() && isPlain(name)) values.add(line.substring(equals + 1).trim());
    }
  }

  /** What stands between the tags of a document. The attributes are in quotes. */
  private static void addMarkup(String text, List<String> values) {
    int at = 0;
    while (at < text.length()) {
      int open = text.indexOf('<', at);
      if (open < 0) return;
      String between = text.substring(at, open).trim();
      if (!between.isEmpty()) values.add(between);
      boolean verbatim = text.startsWith("<![CDATA[", open);
      int close = verbatim ? text.indexOf("]]>", open) : text.indexOf('>', open);
      if (close < 0) return;
      if (verbatim) values.add(text.substring(open + 9, close));
      at = close + (verbatim ? 3 : 1);
    }
  }

  /**
   * What stands in quotes, as it is and as the languages read it that double a quote or put a backslash before it. That is
   * how {@code name = 'x'' or 1=1 --'} is one harmless value here, and an attack in the query that the program makes of it.
   */
  private static void addQuoted(String text, List<String> values) {
    for (int at = 0; at < text.length(); at++) {
      char quote = text.charAt(at);
      if (quote != '\'' && quote != '"') continue;
      var value = new StringBuilder();
      int end = at + 1;
      for (; end < text.length(); end++) {
        char c = text.charAt(end);
        boolean doubled = c == quote && end + 1 < text.length() && text.charAt(end + 1) == quote;
        if (c == quote && !doubled) break;
        if (doubled || c == '\\' && end + 1 < text.length()) end++;
        value.append(text.charAt(end));
      }
      // A quote that nobody closes is a letter like any other, as in "don't".
      if (end >= text.length()) continue;
      String written = text.substring(at + 1, end);
      values.add(written);
      if (value.length() < written.length()) values.add(value.toString());
      at = end;
    }
  }
}
