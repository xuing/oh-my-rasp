package io.ohmyrasp.core;

import java.util.ArrayList;
import java.util.List;

/** A text cut into the tokens of its language. White space separates tokens and is not one. */
record Tokens(String text, Language language, List<Token> list) {

  enum Kind { WORD, NUMBER, LITERAL, COMMENT, SYMBOL }

  /** @param closed whether a literal or comment ends inside the text */
  record Token(Kind kind, int from, int to, boolean closed) {}

  static Tokens of(String text, Language language) {
    var list = new ArrayList<Token>();
    int at = 0;
    while (at < text.length()) {
      char c = text.charAt(at);
      if (Character.isWhitespace(c) && !(c == '\n' && language.isShell())) {
        at++;
        continue;
      }
      Token next = next(text, at, language);
      list.add(next);
      at = next.to;
    }
    return new Tokens(text, language, list);
  }

  private static Token next(String text, int from, Language language) {
    char c = text.charAt(from);
    for (String opening : language.lineComments) {
      if (text.startsWith(opening, from)) {
        int end = text.indexOf('\n', from);
        return new Token(Kind.COMMENT, from, end < 0 ? text.length() : end, true);
      }
    }
    if (language.blockComments && text.startsWith("/*", from)) {
      int end = text.indexOf("*/", from + 2);
      return new Token(Kind.COMMENT, from, end < 0 ? text.length() : end + 2, end >= 0);
    }
    if (language.quotes.indexOf(c) >= 0) return literal(text, from, language);
    if (language.inWord(c) || language.backslash && language.isShell() && c == '\\') {
      int to = from;
      while (to < text.length() && (language.inWord(text.charAt(to)) || language.isShell() && language.backslash && text.charAt(to) == '\\')) {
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
    for (int at = from + 1; at < text.length(); at++) {
      char c = text.charAt(at);
      if (c == '\\' && backslash) {
        at++;
      } else if (c == quote) {
        if (language.doubled && at + 1 < text.length() && text.charAt(at + 1) == quote) at++;
        else return new Token(Kind.LITERAL, from, at + 1, true);
      }
    }
    return new Token(Kind.LITERAL, from, text.length(), false);
  }

  /** Whether the characters from {@code from} to {@code to} are all inside the content of one word, number or literal. */
  boolean insideOne(int from, int to) {
    for (Token token : list) {
      if (token.to <= from) continue;
      return switch (token.kind) {
        case WORD, NUMBER -> token.from <= from && to <= token.to;
        case LITERAL -> token.from < from && to < token.to + (token.closed ? 0 : 1);
        case COMMENT, SYMBOL -> false;
      };
    }
    return false;
  }

  boolean is(Token token, String word) {
    return token.to - token.from == word.length() && text.regionMatches(true, token.from, word, 0, word.length());
  }

  boolean isSymbol(Token token, char symbol) {
    return token.kind == Kind.SYMBOL && text.charAt(token.from) == symbol;
  }
}
