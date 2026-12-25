package io.ohmyrasp.agent.core;

import java.lang.ref.SoftReference;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A text cut into the tokens of its language. White space separates tokens and is not one. */
record Tokens(String text, Language language, List<Token> list) {

  enum Kind {
    WORD, NUMBER, LITERAL, COMMENT, SYMBOL,
    /** What a template says to its reader. No engine runs it. */
    TEXT
  }

  /** @param closed whether a literal or comment ends inside the text */
  record Token(Kind kind, int from, int to, boolean closed) {}

  /** What a browser compares a text with. It stands behind a sign that wants a value, and nothing in it is a text of its own. */
  private static final Pattern PATTERN = Pattern.compile("(?<=[(,=:\\[!&|?{;*%~^<>]\\s{0,9})/(?:[^/\\\\\\[\n\r]|\\\\.|\\[(?:[^\\]\\\\\n\r]|\\\\.)*+\\])++/");
  /** What this thread cut last. Whoever looks at many parts of one text asks for it again and again. */
  private static final ThreadLocal<SoftReference<Tokens>> LAST = new ThreadLocal<>();

  static Tokens of(String text, Language language) {
    SoftReference<Tokens> last = LAST.get();
    Tokens known = last == null ? null : last.get();
    if (known != null && known.text == text && known.language == language) return known;
    known = cut(text, language);
    LAST.set(new SoftReference<>(known));
    return known;
  }

  private static Tokens cut(String text, Language language) {
    var list = new ArrayList<Token>();
    if (language == Language.TEMPLATE) {
      template(text, list);
      return new Tokens(text, language, list);
    }
    int at = 0;
    while (at < text.length()) {
      char c = text.charAt(at);
      if (Character.isWhitespace(c) && !(c == '\n' && language.isShell())) {
        at++;
        continue;
      }
      Token next = next(text, at, language);
      // Between the words of a script a comment is no more than a blank.
      if (next.kind != Kind.COMMENT || language != Language.PAGE) list.add(next);
      at = next.to;
    }
    return new Tokens(text, language, list);
  }

  /** Cuts a template. Its engine runs what follows a dollar or a hash sign; everything else is text for the reader. */
  private static void template(String text, List<Token> list) {
    int said = 0;
    for (int at = 0; at < text.length(); ) {
      int code = at + 1;
      boolean sign = "$#".indexOf(text.charAt(at)) >= 0;
      while (sign && code < text.length() && "!@".indexOf(text.charAt(code)) >= 0) code++;
      boolean braces = sign && code < text.length() && text.charAt(code) == '{';
      if (braces) code++;
      if (!sign || code >= text.length() || !braces && !Character.isLetter(text.charAt(code))) {
        at++;
        continue;
      }
      if (at > said) list.add(new Token(Kind.TEXT, said, at, true));
      at = said = code(text, code, braces, list);
    }
    if (said < text.length()) list.add(new Token(Kind.TEXT, said, text.length(), true));
  }

  /** Adds the tokens of the code that starts at {@code at} and returns where it ends: at its brace, or after a chain of names and calls. */
  private static int code(String text, int at, boolean braces, List<Token> list) {
    int depth = 0;
    for (boolean name = !braces; at < text.length(); ) {
      char c = text.charAt(at);
      if (depth == 0 && braces && c == '}') return at + 1;
      if (Character.isWhitespace(c)) {
        int next = at;
        while (next < text.length() && Character.isWhitespace(text.charAt(next))) next++;
        if (depth == 0 && !braces && (next == text.length() || text.charAt(next) != '(')) return at;
        at = next;
        continue;
      }
      if (depth == 0 && !braces && !name && ".([".indexOf(c) < 0) return at;
      Token token = next(text, at, Language.EXPRESSION);
      if ("([{".indexOf(c) >= 0) depth++;
      else if (")]}".indexOf(c) >= 0) depth--;
      name = c == '.';
      list.add(token);
      at = token.to;
    }
    return at;
  }

  private static Token next(String text, int from, Language language) {
    char c = text.charAt(from);
    for (String opening : language.lineComments) {
      if (text.startsWith(opening, from)) {
        int end = from;
        while (end < text.length() && !language.endsLine(text.charAt(end))) end++;
        return new Token(Kind.COMMENT, from, end, true);
      }
    }
    if (language.blockComments && text.startsWith("/*", from)) {
      int end = text.indexOf("*/", from + 2);
      return new Token(Kind.COMMENT, from, end < 0 ? text.length() : end + 2, end >= 0);
    }
    if (language == Language.PAGE && c == '/') {
      Matcher pattern = PATTERN.matcher(text).region(from, text.length()).useTransparentBounds(true);
      if (pattern.lookingAt()) return new Token(Kind.TEXT, from, pattern.end(), true);
    }
    if (language.quotes.indexOf(c) >= 0) return literal(text, from, language);
    boolean escapes = language.backslash && (language.isShell() || language == Language.PAGE);
    if (language.inWord(c) || escapes && c == '\\') {
      int to = from;
      while (to < text.length() && (language.inWord(text.charAt(to)) || escapes && text.charAt(to) == '\\')) {
        to += text.charAt(to) == '\\' && language.backslash ? 2 : 1;
      }
      return new Token(Character.isDigit(c) ? Kind.NUMBER : Kind.WORD, from, Math.min(to, text.length()), true);
    }
    return new Token(Kind.SYMBOL, from, from + 1, true);
  }

  private static Token literal(String text, int from, Language language) {
    char quote = text.charAt(from);
    // In a POSIX shell a backslash is an ordinary character between single quotes.
    boolean backslash = language.backslash && !(language == Language.SHELL && quote == '\'');
    boolean endsWithLine = language == Language.PAGE && quote != '`';
    for (int at = from + 1; at < text.length() && !(endsWithLine && "\n\r".indexOf(text.charAt(at)) >= 0); at++) {
      char c = text.charAt(at);
      if (c == '\\' && backslash) {
        at++;
      } else if (c == quote) {
        if (language.doubled && at + 1 < text.length() && text.charAt(at + 1) == quote) at++;
        else return new Token(Kind.LITERAL, from, at + 1, true);
      }
    }
    // In a page a text ends with its line. A quote without another one stands in a pattern.
    return language == Language.PAGE ? new Token(Kind.SYMBOL, from, from + 1, true) : new Token(Kind.LITERAL, from, text.length(), false);
  }

  /** The number of the first token that goes on behind {@code place}. */
  int at(int place) {
    int low = 0;
    int high = list.size();
    while (low < high) {
      int middle = (low + high) >>> 1;
      if (list.get(middle).to <= place) low = middle + 1;
      else high = middle;
    }
    return low;
  }

  /** Whether the characters from {@code from} to {@code to} are all inside the content of one word, number or literal. */
  boolean insideOne(int from, int to) {
    int at = at(from);
    if (at == list.size()) return false;
    Token token = list.get(at);
    return switch (token.kind) {
      case WORD, NUMBER, TEXT -> token.from <= from && to <= token.to;
      case LITERAL -> token.from < from && to < token.to + (token.closed ? 0 : 1);
      case COMMENT -> isInsideComment(token, from, to);
      case SYMBOL -> false;
    };
  }

  /** Whether the stretch only adds to what a comment says. MySQL runs a comment that starts with an exclamation mark. */
  private boolean isInsideComment(Token comment, int from, int to) {
    boolean block = text.startsWith("/*", comment.from);
    return from >= comment.from + 2 && !text.startsWith("/*!", comment.from) && to <= comment.to - (block && comment.closed ? 2 : 0);
  }

  /** Whether the part only fills in values: it stays inside one token, or lists whole values. */
  boolean fillsInValues(Part part) {
    if (insideOne(part.from(), part.to())) return true;
    int depth = 0;
    Token before = null;
    for (int i = at(part.from()); i < list.size() && list.get(i).from < part.to(); i++) {
      Token token = list.get(i);
      // A path such as /insert may begin where the program's comment ends.
      if (token.kind == Kind.COMMENT && token.closed && part.from() == token.to - 1) continue;
      // The program may go on with a name or a number that the part began.
      boolean value = token.kind == Kind.WORD || token.kind == Kind.NUMBER;
      if (!value && !part.covers(token.from, token.to)) return false;
      switch (token.kind) {
        case COMMENT -> {
          return false;
        }
        // Two values in a row are a clause, unless the second one only says how to sort.
        case WORD, NUMBER, LITERAL, TEXT -> {
          if (before != null && before.kind != Kind.SYMBOL && !isSortOrder(token)) return false;
        }
        case SYMBOL -> {
          char c = text.charAt(token.from);
          if (c == '(') {
            // A word before a parenthesis makes a call.
            if (before == null || before.kind == Kind.WORD) return false;
            depth++;
          } else if (c == ')') {
            if (--depth < 0) return false;
          } else if (",.+-*/%".indexOf(c) < 0) {
            return false;
          }
        }
      }
      before = token;
    }
    return depth == 0;
  }

  private boolean isSortOrder(Token word) {
    return is(word, "asc") || is(word, "desc") || is(word, "nulls") || is(word, "first") || is(word, "last");
  }

  /**
   * The text without its values. A list of values counts as one, and so does a list of rows. What changes the shape
   * changes the grammar, and what does not only fills in values.
   */
  String shape() {
    var words = new ArrayList<String>(list.size());
    for (Token token : list) {
      words.add(switch (token.kind) {
        case NUMBER -> "?";
        case LITERAL -> token.closed ? "?" : "'";
        case COMMENT -> text.startsWith("/*!", token.from) ? text(token) : "/**/";
        default -> text(token);
      });
      dropRepeated(words, ROW);
      dropRepeated(words, VALUE);
    }
    return String.join(" ", words);
  }

  private static final List<String> VALUE = List.of("?");
  private static final List<String> ROW = List.of("(", "?", ")");

  /** Takes the last item away, with its comma, when the one before is the same. */
  private static void dropRepeated(List<String> words, List<String> item) {
    int last = words.size() - item.size();
    int before = last - 1 - item.size();
    if (before >= 0 && words.get(last - 1).equals(",") && words.subList(last, words.size()).equals(item) && words.subList(before, last - 1).equals(item)) {
      words.subList(last - 1, words.size()).clear();
    }
  }

  String text(Token token) {
    return text.substring(token.from, token.to);
  }

  /** The text of the first token. */
  String first() {
    return text(list.get(0));
  }

  /** Whether {@code words} stand next to each other from token number {@code at} on. */
  boolean has(List<String> words, int at) {
    if (at + words.size() > list.size()) return false;
    for (int i = 0; i < words.size(); i++) {
      if (list.get(at + i).kind != Kind.WORD || !is(list.get(at + i), words.get(i))) return false;
    }
    return true;
  }

  /** Whether token number {@code at} is the character {@code symbol}. */
  boolean is(int at, char symbol) {
    return list.get(at).kind == Kind.SYMBOL && text.charAt(list.get(at).from) == symbol;
  }

  boolean isOneOf(int at, List<String> words) {
    for (String word : words) if (is(list.get(at), word)) return true;
    return false;
  }

  /** Whether everything that is opened in the part is closed there, and nothing else. */
  boolean areClosed(Part part) {
    int depth = 0;
    for (int i = at(part.from()); i < list.size() && list.get(i).from < part.to(); i++) {
      Token token = list.get(i);
      if (!token.closed || !part.covers(token.from, token.to)) return false;
      if (token.kind != Kind.SYMBOL) continue;
      if ("([{".indexOf(text.charAt(token.from)) >= 0) depth++;
      else if (")]}".indexOf(text.charAt(token.from)) >= 0 && --depth < 0) return false;
    }
    return depth == 0;
  }

  boolean is(Token token, String word) {
    return token.to - token.from == word.length() && text.regionMatches(true, token.from, word, 0, word.length());
  }

}
