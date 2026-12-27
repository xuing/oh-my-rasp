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
  /**
   * What a script compares a text with. It stands where a value may stand, so that no slash of it divides something. The last
   * group is the beginning of one that does not end.
   */
  private static final Pattern PATTERN = Pattern.compile("(?<=^|[(,=:\\[!&|?{;~<>]|(?<!\\+)\\+|(?<!-)-|\\b(?:return|case))\\s*+(?:/(?:[^/\\\\\\[\n]|\\\\.|\\[(?:[^\\]\\\\]|\\\\.)*+\\])++/|(/))");
  /**
   * What only some databases take for a text or a name: {@code $$don't$$}, {@code q'[don't]'}, {@code E'don\'t'} and
   * {@code [don't]}. A bracket behind a word belongs to a list. The last group is the beginning of one that does not end.
   */
  private static final Pattern DIALECT = Pattern.compile("(?s)(\\$\\w*\\$).*?\\1|[qQ]'(?:\\(.*?\\)|\\[.*?\\]|\\{.*?\\}|<.*?>|(.).*?\\2)'|[eE]'(?:[^'\\\\]|''|\\\\.)*+'|(?<!\\w)\\[\\p{L}[^\\]']{0,126}'[^\\]']*\\]|(\\$\\w*\\$|[qQ]')");
  private static final Pattern OPEN_FILE = Pattern.compile("\\d++[<>]");
  /** Nobody writes texts so deep in the code of others, and nobody leaves so many texts and pieces of code without their ends. */
  private static final int DEEPEST = 8;
  private static final int MOST = 8;

  private final String text;
  private final Language language;
  /** The quotes between which code may stand. */
  private final String expands;
  private final Matcher pattern;
  private final Matcher dialect;
  private final List<Token> list = new ArrayList<>();
  /** In so many texts stands the code that is being cut. */
  private int within;
  private boolean isTooDeep;
  /** So many of them had no end. */
  private int misses;
  /** Whether the last sign was the one between a name and its value. */
  private boolean isValue;

  /** @param expands one of the ways in which engines for the language read a text in quotes */
  Lexer(String text, Language language, String expands) {
    this.text = text;
    this.language = language;
    this.expands = expands;
    pattern = PATTERN.matcher(text).useTransparentBounds(true);
    dialect = DIALECT.matcher(text).useTransparentBounds(true);
  }

  List<Token> cut() {
    if (language.use == Use.TEXT) {
      template();
    } else {
      for (int at = 0; at < text.length(); ) at = isBlank(text.charAt(at)) ? at + 1 : next(at);
    }
    if (isLost()) withoutTexts();
    return list;
  }

  /** Whether nobody can say any more where a text begins and ends. */
  private boolean isLost() {
    return isTooDeep || misses > MOST;
  }

  /** Cuts it all as if there were no quotes, so that nothing hides between them. */
  private void withoutTexts() {
    list.clear();
    for (int at = 0; at < text.length(); ) {
      int to = at;
      while (to < text.length() && language.inWord(text.charAt(to))) to++;
      if (to > at) add(Kind.WORD, at, to);
      else if (!Character.isWhitespace(text.charAt(to++))) add(Kind.SYMBOL, at, to);
      at = to;
    }
  }

  /** A command ends with its line, and a browser takes a few more signs for a blank. */
  private boolean isBlank(char c) {
    return Character.isWhitespace(c) ? c != '\n' || language.use != Use.COMMANDS : language == Language.PAGE && (Character.isSpaceChar(c) || c == '\ufeff');
  }

  private int add(Kind kind, int from, int to) {
    return add(kind, from, to, true);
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
      add(Kind.TEXT, said, at);
      int end = code(at + sign.length(), sign);
      at = said = end == -1 ? text.length() : end;
    }
    add(Kind.TEXT, said, text.length());
  }

  /** Which of the {@code signs} stands at {@code at} with something behind it that it may stand for, or null. */
  private String signAt(int at, String[] signs) {
    for (String sign : signs) {
      int behind = at + sign.length();
      if (!text.startsWith(sign, at) || behind == text.length()) continue;
      if (closing(sign) != 0 || Character.isLetter(text.charAt(behind)) || text.charAt(behind) == '(' && sign.charAt(0) != '$') return sign;
    }
    return null;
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
          add(Kind.TEXT, at, next);
        }
        at = next;
        continue;
      }
      if (depth == 0 && closing == 0 && !(isName ? language.inWord(c) || c == '(' : ".([".indexOf(c) >= 0)) return at;
      depth += Tokens.bracket(c);
      isName = c == '.';
      at = next(at);
    }
    return closing == 0 ? at : -1;
  }

  // Everything else.

  /** Adds the token that begins at {@code from}, or the pieces of a text with code in it, and returns where that ends. */
  private int next(int from) {
    if (isLost()) return text.length();
    char c = text.charAt(from);
    for (String opening : language.comments) {
      if (!text.startsWith(opening, from) || language.use == Use.COMMANDS && !startsWord(from)) continue;
      if (opening.equals("/*")) {
        int end = text.indexOf("*/", from + 2);
        return add(Kind.COMMENT, from, end == -1 ? text.length() : end + 2, end != -1);
      }
      int end = from;
      while (end < text.length() && !language.endsLine(text.charAt(end))) end++;
      return add(Kind.COMMENT, from, end);
    }
    if (language == Language.SQL && isWhole(dialect, from)) return add(Kind.LITERAL, from, dialect.end());
    boolean isPattern = c == '/' && (language == Language.PAGE || language.use == Use.LINES) && isWhole(pattern, list.isEmpty() ? 0 : list.get(list.size() - 1).to());
    if (isPattern && language == Language.PAGE) return add(Kind.TEXT, from, pattern.end());
    if (isPattern || language.quotes.indexOf(c) >= 0) return literal(from, isPattern ? pattern.end() - 1 : from);
    int to = from;
    boolean isCommand = language.use == Use.COMMANDS;
    while (to < text.length() && (inWord(to) || isCommand && text.charAt(to) == language.escape)) to += isCommand && text.charAt(to) == language.escape ? 2 : 1;
    // The number of an open file may stand in front of where a command writes to.
    if (isCommand && OPEN_FILE.matcher(text).region(from, text.length()).lookingAt()) return add(Kind.SYMBOL, from, to + 1);
    if (to > from) return add(Character.isDigit(c) ? Kind.NUMBER : Kind.WORD, from, Math.min(to, text.length()));
    isValue = c == '=' || isValue && c != ')';
    return add(Kind.SYMBOL, from, from + 1);
  }

  /** Whether {@code found} stands at {@code from} with its end. */
  private boolean isWhole(Matcher found, int from) {
    if (!found.region(from, text.length()).lookingAt()) return false;
    if (found.group(found.groupCount()) == null) return true;
    misses++;
    return false;
  }

  /**
   * A value in the filter of a directory may be a whole name such as {@code cn=kim,dc=example}, or {@code DOMAIN\kim}. A
   * backslash only matters there when it takes away what the bracket behind it means.
   */
  private boolean inWord(int at) {
    char c = text.charAt(at);
    // The sign of a currency is one like any other when no name follows.
    if (language == Language.SHELL && c == '$') return at + 1 == text.length() || !Part.isWordCharacter(text.charAt(at + 1)) && "{(@*#?$!-'\"".indexOf(text.charAt(at + 1)) < 0;
    if (language != Language.LDAP || !isValue || c != '=' && c != '\\') return language.inWord(c);
    while (at < text.length() && text.charAt(at) == '\\') at++;
    return at == text.length() || text.charAt(at) != ')';
  }

  /** Whether a word of a command begins at {@code at}, and not in the middle of another. */
  private boolean startsWord(int at) {
    return at == 0 || text.charAt(at - 1) <= ' ' || ";&|(".indexOf(text.charAt(at - 1)) >= 0;
  }

  /** @param least where it ends at the earliest. In a pattern a slash between brackets ends nothing. */
  private int literal(int from, int least) {
    char quote = text.charAt(from);
    String three = String.valueOf(new char[] {quote, quote, quote});
    int escape = language.escapeIn(quote);
    boolean triple = language.use == Use.LINES && text.startsWith(three, from);
    int size = triple ? 3 : 1;
    int said = from;
    boolean isLine = language == Language.PAGE && quote != '`';
    for (int at = from + size; at < text.length() && !(isLine && "\n\r".indexOf(text.charAt(at)) >= 0); at++) {
      char c = text.charAt(at);
      if (c == escape) {
        at += isLine && text.startsWith("\r\n", at + 1) ? 2 : 1;
      } else if (c == quote && at >= least) {
        if (triple && !text.startsWith(three, at)) continue;
        if (!language.doublesQuotes() || !text.startsWith(three.substring(1), at)) return add(Kind.LITERAL, said, at + size);
        at++;
      } else if ((c == '$' || c == '#') && language.use != Use.COMMANDS && expands.indexOf(quote) >= 0) {
        int end = hole(said, at);
        if (end == -1) continue;
        said = end;
        at = end - 1;
      }
    }
    // A browser gives up on a text that does not end in its line. Mostly such a quote stands in a pattern.
    return language == Language.PAGE ? add(Kind.SYMBOL, from, from + 1) : add(Kind.LITERAL, said, text.length(), false);
  }

  /**
   * Adds the text from {@code said} on and the code in it that begins at {@code at}, as in {@code "Hello ${name}"}. Returns
   * where the text goes on, which is with the last sign of the code, or -1 when this is no code.
   */
  private int hole(int said, int at) {
    String sign = signAt(at, language == Language.TEMPLATE_DOUBLED ? language.signs : HOLES);
    if (sign == null) return -1;
    int size = list.size();
    add(Kind.LITERAL, said, at + sign.length());
    isTooDeep |= ++within > DEEPEST;
    int end = code(at + sign.length(), sign);
    within--;
    if (end != -1) return end - 1;
    misses++;
    list.subList(size, list.size()).clear();
    return -1;
  }
}
