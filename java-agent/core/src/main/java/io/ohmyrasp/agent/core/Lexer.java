package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Language.Use;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cuts a text into the tokens of its language, from the front. White space separates tokens and is not one. An end that is
 * missing is not looked for again and again, or whoever sends much could keep us busy.
 */
final class Lexer {
  /** What a template of the usual kind has in front of an expression, and most languages in the middle of a text. */
  private static final String[] HOLES = {"${", "#{"};
  /** What a browser compares a text with. It stands where a script wants a value, and nothing in it is a text of its own. */
  private static final Pattern PATTERN = Pattern.compile("(?<=(?:[(,=:\\[!&|?{;*%~^<>]|(?<!\\+)\\+|(?<!-)-|\\b(?:return|typeof|case|in|void))\\s{0,9})/(?:[^/\\\\\\[\n\r]|\\\\.|\\[(?:[^\\]\\\\\n\r]|\\\\.)*+\\])++/");
  /** So many characters a name has at most. */
  private static final int NAME = 128;
  /** Nobody writes texts so deep in the code of others, or so many pieces of code without their ends. */
  private static final int MOST = 8;

  private final String text;
  private final Language language;
  /** The quotes between which code may stand. */
  private final String expands;
  private final List<Token> list = new ArrayList<>();
  /** In so many texts stands the code that is being cut. */
  private int within;
  private int missesBrace;
  /** Whether the last sign was the one between a name and its value. */
  private boolean isValue;
  private boolean missesEnd;
  private boolean isLost;

  /** @param expands one of the ways in which engines for the language read a text in quotes */
  Lexer(String text, Language language, String expands) {
    this.text = text;
    this.language = language;
    this.expands = expands;
  }

  List<Token> cut() {
    if (language.use == Use.TEXT) {
      template();
      return list;
    }
    for (int at = 0; at < text.length(); ) {
      at = isBlank(text.charAt(at)) ? at + 1 : next(at);
    }
    return list;
  }

  /** A command ends with its line, and a browser takes a few more signs for a blank. */
  private boolean isBlank(char c) {
    return Character.isWhitespace(c) ? c != '\n' || language.use != Use.COMMANDS : language == Language.PAGE && (Character.isSpaceChar(c) || c == '\ufeff');
  }

  private int add(Kind kind, int from, int to, boolean closed) {
    list.add(new Token(kind, from, to, closed));
    return to;
  }

  // Templates.

  /** Cuts a template. Its engine runs what follows one of the signs; everything else is text for the reader. */
  private void template() {
    int said = 0;
    for (int at = 0; at < text.length(); ) {
      String sign = signAt(at, language.signs);
      if (sign == null) {
        at++;
        continue;
      }
      // There is always one of these between two expressions, or the end of one would seem to go on in the other.
      add(Kind.TEXT, said, at, true);
      int end = code(at + sign.length(), sign);
      at = said = end < 0 ? text.length() : end;
    }
    if (said < text.length()) add(Kind.TEXT, said, text.length(), true);
  }

  /** The longest of the {@code signs} that stands at {@code at} with something behind it that it may stand for, or null. */
  private String signAt(int at, String[] signs) {
    String longest = null;
    for (String sign : signs) {
      if (!text.startsWith(sign, at) || longest != null && sign.length() < longest.length()) continue;
      int behind = at + sign.length();
      boolean names = closing(sign) == 0;
      if (behind < text.length() && (!names || Character.isLetter(text.charAt(behind)) || text.charAt(behind) == '(' && sign.charAt(0) != '$')) longest = sign;
    }
    return longest;
  }

  /** What ends the code behind a sign, or 0 when that is a chain of names and calls. */
  private static char closing(String sign) {
    return sign.charAt(0) == '<' ? '>' : sign.endsWith("{") || sign.endsWith("%") ? '}' : 0;
  }

  /** Adds the tokens of the code that starts at {@code at} behind {@code sign}, and returns where it ends, or -1 when it does not. */
  private int code(int at, String sign) {
    char closing = closing(sign);
    int depth = 0;
    for (boolean isName = closing == 0; at < text.length(); ) {
      char c = text.charAt(at);
      if (depth == 0 && closing != 0 && c == closing && (c != '>' || text.charAt(at - 1) == '%')) return at + 1;
      if (Character.isWhitespace(c)) {
        int next = at;
        while (next < text.length() && Character.isWhitespace(text.charAt(next))) next++;
        if (depth == 0 && closing == 0) {
          if (sign.charAt(0) == '$' || next == text.length() || text.charAt(next) != '(') return at;
          // What stands in the parentheses of #set (...) is code, and #7a (red) calls nobody.
          add(Kind.TEXT, at, next, true);
        }
        at = next;
        continue;
      }
      if (depth == 0 && closing == 0 && !(isName ? language.inWord(c) || c == '(' : ".([".indexOf(c) >= 0)) return at;
      if ("([{".indexOf(c) >= 0) depth++;
      else if (")]}".indexOf(c) >= 0) depth--;
      isName = c == '.';
      at = next(at);
    }
    return closing == 0 ? at : -1;
  }

  // Everything else.

  /** Adds the token that begins at {@code from}, or the pieces of a text with code in it, and returns where that ends. */
  private int next(int from) {
    char c = text.charAt(from);
    for (String opening : language.lineComments) {
      if (!text.startsWith(opening, from) || language.use == Use.COMMANDS && !startsWord(from)) continue;
      int end = from;
      while (end < text.length() && !language.endsLine(text.charAt(end))) end++;
      return add(Kind.COMMENT, from, end, true);
    }
    if (language.blockComments && text.startsWith("/*", from)) {
      int end = text.indexOf("*/", from + 2);
      return add(Kind.COMMENT, from, end < 0 ? text.length() : end + 2, end >= 0);
    }
    if (c == '/' && language == Language.PAGE) {
      Matcher pattern = PATTERN.matcher(text).region(from, text.length()).useTransparentBounds(true);
      if (pattern.lookingAt()) return add(Kind.TEXT, from, pattern.end(), true);
    }
    if (language.quotes.indexOf(c) >= 0 || c == '/' && language.use == Use.LINES && isPattern(from)) return literal(from);
    int end = language == Language.SQL ? endInDialect(from) : -1;
    if (end > 0) return add(Kind.LITERAL, from, end, true);
    boolean escapes = language == Language.SHELL || language == Language.PAGE;
    int to = from;
    while (to < text.length() && (inWord(to) || escapes && text.charAt(to) == '\\')) to += escapes && text.charAt(to) == '\\' ? 2 : 1;
    if (to > from) return add(Character.isDigit(c) ? Kind.NUMBER : Kind.WORD, from, Math.min(to, text.length()), true);
    if ("()=".indexOf(c) >= 0) isValue = c == '=';
    return add(Kind.SYMBOL, from, from + 1, true);
  }

  /**
   * A value in the filter of a directory may be a whole name such as {@code cn=kim,dc=example}, or {@code DOMAIN\kim}. A
   * backslash only matters there when it takes away what one of the signs behind it means.
   */
  private boolean inWord(int at) {
    char c = text.charAt(at);
    if (language != Language.LDAP || !isValue || c != '=' && c != '\\') return language.inWord(c);
    while (at < text.length() && text.charAt(at) == '\\') at++;
    return at < text.length() && "()*".indexOf(text.charAt(at)) < 0;
  }

  /** Whether a word of a command begins at {@code at}, and not in the middle of another. */
  private boolean startsWord(int at) {
    return at == 0 || text.charAt(at - 1) <= ' ' || ";&|(".indexOf(text.charAt(at - 1)) >= 0;
  }

  private int literal(int from) {
    if (within == MOST) return rest(from);
    char quote = text.charAt(from);
    // In a POSIX shell a backslash is an ordinary character between single quotes. PostgreSQL knows it only behind an E.
    boolean backslash = language.backslash && !(language == Language.SHELL && quote == '\'') || language == Language.SQL && isMarked(from);
    boolean triple = language.use == Use.LINES && quote != '/' && text.startsWith(String.valueOf(new char[] {quote, quote, quote}), from);
    int size = triple ? 3 : 1;
    int said = from;
    boolean isLine = language == Language.PAGE && quote != '`';
    for (int at = from + size; at < text.length() && !(isLine && "\n\r".indexOf(text.charAt(at)) >= 0); at++) {
      char c = text.charAt(at);
      if (c == '\\' && backslash) {
        at += isLine && text.startsWith("\r\n", at + 1) ? 2 : 1;
      } else if (c == quote) {
        boolean twice = at + 1 < text.length() && text.charAt(at + 1) == quote;
        if (triple && !(twice && at + 2 < text.length() && text.charAt(at + 2) == quote)) continue;
        if (!language.doubled || !twice) return add(Kind.LITERAL, said, at + size, true);
        at++;
      } else if ((c == '$' || c == '#') && language.use != Use.COMMANDS && expands.indexOf(quote) >= 0) {
        int end = hole(said, at);
        if (end < 0) continue;
        said = end;
        at = end - 1;
      }
    }
    // A browser gives up on a text that does not end in its line. Mostly such a quote stands in a pattern.
    if (language == Language.PAGE) return add(Kind.SYMBOL, from, from + 1, true);
    return said < text.length() ? add(Kind.LITERAL, said, text.length(), false) : said;
  }

  /**
   * Adds the text from {@code said} on and the code in it that begins at {@code at}, as in {@code "Hello ${name}"}. Returns
   * where the text goes on, which is with the brace, or -1 when this is no code.
   */
  private int hole(int said, int at) {
    String sign = signAt(at, language == Language.TEMPLATE_DOUBLED ? language.signs : HOLES);
    if (sign == null) return -1;
    int size = list.size();
    add(Kind.LITERAL, said, at + sign.length(), true);
    within++;
    int end = code(at + sign.length(), sign);
    within--;
    if (isLost) return text.length();
    if (end >= 0) return closing(sign) == 0 ? end : end - 1;
    boolean isOneMore = missesBrace++ < MOST;
    list.subList(isOneMore ? size : size + 1, list.size()).clear();
    return isOneMore ? -1 : rest(at + sign.length());
  }

  /** Cuts all that is left as if there were no quotes, so that nothing hides between them, and returns the end of it. */
  private int rest(int from) {
    isLost = true;
    for (int at = from; at < text.length(); ) {
      int to = at;
      while (to < text.length() && language.inWord(text.charAt(to))) to++;
      if (to > at) add(Kind.WORD, at, to, true);
      else if (!Character.isWhitespace(text.charAt(to++))) add(Kind.SYMBOL, at, to, true);
      at = to;
    }
    return text.length();
  }

  /** Whether the text in quotes that begins at {@code from} is one of those of PostgreSQL that begin with an E. */
  private boolean isMarked(int from) {
    return from > 0 && (text.charAt(from - 1) | 32) == 'e' && (from == 1 || !Part.isWordCharacter(text.charAt(from - 2)));
  }

  /** Where a text or a name ends that begins at {@code from} as only some databases write it, or -1. */
  private int endInDialect(int from) {
    char c = text.charAt(from);
    int next = from + 1;
    if (c == '$') {
      while (next < text.length() && Part.isWordCharacter(text.charAt(next))) next++;
      return next < text.length() && text.charAt(next) == '$' ? behind(text.substring(from, next + 1), next + 1) : -1;
    }
    if ((c | 32) == 'q' && text.startsWith("'", next) && next + 1 < text.length()) {
      int opening = "[({<".indexOf(text.charAt(next + 1));
      return behind((opening < 0 ? text.charAt(next + 1) : "])}>".charAt(opening)) + "'", next + 2);
    }
    if (c != '[' || next == text.length() || !Character.isLetter(text.charAt(next))) return -1;
    // A name may have an apostrophe in it. Two of them are quotes, and then these are the brackets of a list.
    int quotes = 0;
    while (next < text.length() && next < from + NAME && text.charAt(next) != ']') if (text.charAt(next++) == '\'') quotes++;
    return next < text.length() && text.charAt(next) == ']' && quotes % 2 == 1 ? next + 1 : -1;
  }

  /** Where {@code end} ends that stands behind {@code from}, or -1. */
  private int behind(String end, int from) {
    int at = missesEnd ? -1 : text.indexOf(end, from);
    missesEnd |= at < 0;
    return at < 0 ? -1 : at + end.length();
  }

  /** Whether the slash at {@code from} begins a pattern such as {@code /'/}, and does not divide something. */
  private boolean isPattern(int from) {
    Token last = list.isEmpty() ? null : list.get(list.size() - 1);
    if (last != null && (last.kind() != Kind.SYMBOL || ")]}".indexOf(text.charAt(last.from())) >= 0)) return false;
    // A variable may have been counted up or down before it is divided.
    if (last != null && (text.startsWith("++", last.from() - 1) || text.startsWith("--", last.from() - 1))) return false;
    int at = from + 1;
    while (at < text.length() && text.charAt(at) != '/' && text.charAt(at) != '\n') at += text.charAt(at) == '\\' ? 2 : 1;
    return at < text.length() && text.charAt(at) == '/';
  }
}
