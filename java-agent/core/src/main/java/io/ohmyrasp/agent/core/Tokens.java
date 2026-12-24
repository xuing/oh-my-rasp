package io.ohmyrasp.agent.core;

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

  /** Whether the part only fills in values: it stays inside one token, or lists whole values. */
  boolean fillsInValues(Part part) {
    if (insideOne(part.from(), part.to())) return true;
    int depth = 0;
    Token before = null;
    for (Token token : list) {
      if (token.to <= part.from()) continue;
      if (token.from >= part.to()) break;
      if (!part.covers(token.from, token.to)) return false;
      switch (token.kind) {
        case COMMENT -> {
          return false;
        }
        case LITERAL, NUMBER -> {}
        case WORD -> {
          // Two words in a row are a clause, unless the second one only says how to sort.
          if (before != null && before.kind == Kind.WORD && !isSortOrder(token)) return false;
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

  String text(Token token) {
    return text.substring(token.from, token.to);
  }

  /** The text of the first token. */
  String first() {
    return text(list.getFirst());
  }

  /** Whether {@code words} stand next to each other from token number {@code at} on. */
  boolean has(List<String> words, int at) {
    if (at + words.size() > list.size()) return false;
    for (int i = 0; i < words.size(); i++) {
      if (list.get(at + i).kind != Kind.WORD || !is(list.get(at + i), words.get(i))) return false;
    }
    return true;
  }

  boolean is(Token token, String word) {
    return token.to - token.from == word.length() && text.regionMatches(true, token.from, word, 0, word.length());
  }

}
