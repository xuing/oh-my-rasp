package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.http.InputCorrelation;
import io.ohmyrasp.agent.http.PercentEncodedText;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.List;
import java.util.Map;

/**
 * What the client wrote, each text in every form in which the program may take it up: as it is, decoded, changed as
 * programs change a value before they use it, and taken apart. A parameter may hold a document, the document an
 * expression, and the expression a value in quotes. The program sees only that value, so it has to be here by itself.
 *
 * <p>Everything is there as it was sent before anything is decoded, and everything is decoded once before anything is
 * decoded twice. So nobody can hide one text behind many others.
 */
final class Written {
  /** What was sent may be kept in other forms that take this many times the room. */
  private static final int FORMS = 8;
  private static final int ROOM = 1 << 16;
  /** How often a text is taken apart: the document, the expression and the value. */
  private static final int DEEPEST = 3;
  /** How often it is decoded. */
  private static final int DECODED = 3;
  /** A longer text is taken apart, but nobody changes it as a whole. */
  private static final int CHANGED = 1 << 16;

  private final Index index = new Index();
  private final Deque<Piece> waiting = new ArrayDeque<>();
  private long room = ROOM;

  /**
   * A stretch of a text that somebody has yet to look into.
   *
   * @param number the number of the text in the index
   * @param kinds what kinds of characters there are in it
   * @param depth how many texts it stood in
   * @param decoded how often it was decoded
   */
  private record Piece(String place, int number, String text, int from, int to, int kinds, int depth, int decoded) {

    boolean has(int kind) {
      return (kinds & kind) != 0;
    }

    String value() {
      return text.substring(from, to);
    }

    /** Where {@code c} stands next, or the end of the piece. */
    int next(char c, int at) {
      while (at < to && text.charAt(at) != c) at++;
      return at;
    }
  }

  /** Everything that was added so far, in all its forms. */
  Index all() {
    while (!waiting.isEmpty()) takeApart(waiting.remove());
    return index.ready();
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

  void add(String place, String text) {
    if (text == null) return;
    room += (long) FORMS * text.length();
    int number = index.add(place, text);
    if (number >= 0) lookInto(place, number, text, 0, text.length(), 0, 0);
  }

  private void lookInto(String place, int number, String text, int from, int to, int depth, int decoded) {
    int kinds = Kinds.in(text, from, to);
    if (!Kinds.isPlain(kinds) || Kinds.mayBeBase64(kinds)) waiting.add(new Piece(place, number, text, from, to, kinds, depth, decoded));
  }

  // Taking it apart.

  private void takeApart(Piece sent) {
    int from = sent.from;
    int to = sent.to;
    while (from < to && sent.text.charAt(from) <= ' ') from++;
    while (from < to && sent.text.charAt(to - 1) <= ' ') to--;
    boolean isTrimmed = to - from == sent.to - sent.from;
    if (from == to || !isTrimmed && !index.add(sent.number, from, to)) return;
    Piece piece = isTrimmed ? sent : new Piece(sent.place, sent.number, sent.text, from, to, sent.kinds, sent.depth, sent.decoded);

    if (piece.decoded < DECODED) decode(piece);
    if (Kinds.isPlain(piece.kinds)) return;
    if (to - from <= CHANGED) change(piece);
    if (piece.depth == DEEPEST) return;
    if (piece.text.charAt(from) == '<') addMarkup(piece);
    if (piece.has(Kinds.EQUALS)) addSettings(piece);
    if (piece.has(Kinds.QUOTE)) addQuoted(piece);
  }

  private void decode(Piece piece) {
    if (piece.has(Kinds.PERCENT)) addDecoded(piece, PercentEncodedText.decode(piece.value(), true));
    if (piece.has(Kinds.BACKSLASH)) addDecoded(piece, InputCorrelation.unescapeUnicode(piece.value()));
    if (piece.has(Kinds.AMPERSAND)) addDecoded(piece, InputCorrelation.unescapeHtmlEntities(piece.value()));
    if (Kinds.mayBeBase64(piece.kinds)) addDecoded(piece, InputCorrelation.decodeBase64(piece.value()));
  }

  private void addDecoded(Piece piece, String text) {
    if (text != null) addForm(piece, text, piece.depth, piece.decoded + 1);
  }

  /** Adds a form of {@code piece} that does not stand anywhere in what was sent, and that has to be looked into again. */
  private void addForm(Piece piece, String text, int depth, int decoded) {
    int number = addForm(piece, text);
    if (number >= 0) lookInto(piece.place, number, text, 0, text.length(), depth, decoded);
  }

  private int addForm(Piece piece, String text) {
    if (text.length() > room) return -1;
    int number = index.add(piece.place, text);
    if (number >= 0) room -= text.length();
    return number;
  }

  /** What programs do to a value before they use it: they take quotes out, write a host in another way, and split lists. */
  private void change(Piece piece) {
    String text = piece.value();
    if (piece.has(Kinds.QUOTE)) addForm(piece, text.replace("'", "").replace("\"", ""));
    if (piece.has(Kinds.RETURN)) addForm(piece, text.replace("\r\n", "\n"));
    addForm(piece, withPlainHost(text));
    if (piece.has(Kinds.LIST)) addPieces(piece, ",;|");
    if (piece.has(Kinds.SPACE)) addPieces(piece, " \t\r\n");
  }

  private void addPieces(Piece piece, String separators) {
    int from = piece.from;
    for (int at = from; at <= piece.to; at++) {
      if (at < piece.to && separators.indexOf(piece.text.charAt(at)) < 0) continue;
      int end = at;
      while (from < end && piece.text.charAt(from) <= ' ') from++;
      while (from < end && piece.text.charAt(end - 1) <= ' ') end--;
      if (!Kinds.isPlain(Kinds.in(piece.text, from, end))) index.add(piece.number, from, end);
      from = at + 1;
    }
  }

  /** The text with its host written the plain way, because some libraries turn one way of writing it into another. */
  private static String withPlainHost(String text) {
    if (text.indexOf("://") >= 0) return Address.withPlainHost(text);
    return text.length() <= 253 && Address.isNumeric(text) ? Address.plain(text) : text;
  }

  // The values in a text that is itself written in some language.

  private void addValue(Piece piece, int from, int to) {
    if (index.add(piece.number, from, to)) lookInto(piece.place, piece.number, piece.text, from, to, piece.depth + 1, piece.decoded);
  }

  private void addTrimmed(Piece piece, int from, int to) {
    while (from < to && piece.text.charAt(from) <= ' ') from++;
    while (from < to && piece.text.charAt(to - 1) <= ' ') to--;
    addValue(piece, from, to);
  }

  /** What stands behind the names in lines such as {@code home = /srv}. */
  private void addSettings(Piece piece) {
    int equals = -1;
    for (int line = piece.from; line < piece.to; ) {
      int end = line;
      while (end < piece.to && piece.text.charAt(end) != '\n' && piece.text.charAt(end) != '\r') end++;
      if (equals < line) equals = piece.next('=', line);
      int from = line;
      int to = equals;
      while (from < to && piece.text.charAt(from) <= ' ') from++;
      while (from < to && piece.text.charAt(to - 1) <= ' ') to--;
      if (equals < end && from < to && Kinds.isPlain(Kinds.in(piece.text, from, to))) addTrimmed(piece, equals + 1, end);
      line = end + 1;
    }
  }

  /** What stands between the tags of a document. The attributes are in quotes. */
  private void addMarkup(Piece piece) {
    for (int at = piece.from; at < piece.to; ) {
      int open = piece.next('<', at);
      if (open == piece.to) return;
      addTrimmed(piece, at, open);
      boolean isVerbatim = piece.text.startsWith("<![CDATA[", open);
      int close = piece.next('>', open);
      while (isVerbatim && close < piece.to && !piece.text.startsWith("]]", close - 2)) close = piece.next('>', close + 1);
      if (close == piece.to) return;
      if (isVerbatim) addValue(piece, open + 9, close - 2);
      at = close + 1;
    }
  }

  /**
   * What stands in quotes, as it is and as the languages read it that double a quote or put a backslash before it. That is
   * how {@code name = 'x'' or 1=1 --'} is one harmless value here, and an attack in the query that the program makes of it.
   */
  private void addQuoted(Piece piece) {
    String text = piece.text;
    // A quote that nobody closes is a letter like any other, as in "don't", and nobody closes the ones behind it either.
    boolean single = true;
    boolean twofold = true;
    for (int at = piece.from; at < piece.to; at++) {
      char quote = text.charAt(at);
      if (quote == '\'' ? !single : quote != '"' || !twofold) continue;
      boolean isPlain = true;
      int end = at + 1;
      for (; end < piece.to; end++) {
        char c = text.charAt(end);
        boolean doubled = c == quote && end + 1 < piece.to && text.charAt(end + 1) == quote;
        if (c == quote && !doubled) break;
        if (!doubled && c != '\\') continue;
        isPlain = false;
        end++;
      }
      if (end >= piece.to) {
        if (quote == '"') twofold = false;
        else single = false;
        continue;
      }
      addValue(piece, at + 1, end);
      if (!isPlain) addForm(piece, unquoted(text, at + 1, end, quote), piece.depth + 1, piece.decoded);
      at = end;
    }
  }

  /** What stands between two quotes, as most languages read it. */
  private static String unquoted(String text, int from, int to, char quote) {
    var value = new StringBuilder(to - from);
    for (int at = from; at < to; at++) {
      char c = text.charAt(at);
      if (c == quote) at++;
      if (c != '\\' || at + 1 == to) {
        value.append(c);
        continue;
      }
      char escaped = text.charAt(++at);
      int code = escaped == 'u' && at + 4 < to ? InputCorrelation.parseHex4(text, at + 1) : -1;
      if (code >= 0) at += 4;
      int letter = "bfnrt".indexOf(escaped);
      value.append(code >= 0 ? (char) code : letter >= 0 ? "\b\f\n\r\t".charAt(letter) : escaped);
    }
    return value.toString();
  }

  /** What kinds of characters stand in a stretch of text, one bit for each. */
  private static final class Kinds {
    static final int PERCENT = 1;
    static final int BACKSLASH = 1 << 1;
    static final int AMPERSAND = 1 << 2;
    static final int QUOTE = 1 << 3;
    static final int RETURN = 1 << 4;
    static final int LIST = 1 << 5;
    static final int SPACE = 1 << 6;
    static final int EQUALS = 1 << 7;
    /** Characters that a word, a number or a name does not have. */
    private static final int OTHER = 1 << 8;
    /** Characters that text in Base64 does not have. */
    private static final int NOT_BASE64 = 1 << 9;
    private static final int[] OF = new int[128];

    static {
      for (int c = 0; c < OF.length; c++) {
        boolean word = c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
        OF[c] = (word || "_.@+:-".indexOf(c) >= 0 ? 0 : OTHER) | (word || "+/=-_ \t\r\n".indexOf(c) >= 0 ? 0 : NOT_BASE64);
      }
      mark(PERCENT, "%");
      mark(BACKSLASH, "\\");
      mark(AMPERSAND, "&");
      mark(QUOTE, "'\"");
      mark(RETURN, "\r");
      mark(LIST, ",;|");
      mark(SPACE, " \t\r\n");
      mark(EQUALS, "=");
    }

    private Kinds() {}

    private static void mark(int kind, String characters) {
      for (int i = 0; i < characters.length(); i++) OF[characters.charAt(i)] |= kind;
    }

    static int in(String text, int from, int to) {
      int kinds = 0;
      for (int i = from; i < to; i++) {
        char c = text.charAt(i);
        kinds |= c < 128 ? OF[c] : Character.isLetterOrDigit(c) ? NOT_BASE64 : NOT_BASE64 | OTHER;
        // Two dashes begin a comment, or an option.
        if (c == '-' && i > from && text.charAt(i - 1) == '-') kinds |= OTHER;
      }
      return kinds;
    }

    /** Whether it is a word, a number or a name, which rarely decides anything. */
    static boolean isPlain(int kinds) {
      return (kinds & OTHER) == 0;
    }

    static boolean mayBeBase64(int kinds) {
      return (kinds & NOT_BASE64) == 0;
    }
  }
}
