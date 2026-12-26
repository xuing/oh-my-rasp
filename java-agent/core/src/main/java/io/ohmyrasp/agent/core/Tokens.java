package io.ohmyrasp.agent.core;

import java.lang.ref.SoftReference;
import java.util.ArrayList;
import java.util.List;

/** A text cut into the tokens of its language. White space separates tokens and is not one. */
record Tokens(String text, Language language, List<Token> list) {

  enum Kind {
    WORD, NUMBER, LITERAL, COMMENT, SYMBOL,
    /** What a template says to its reader. No engine runs it. */
    TEXT
  }

  /** @param closed whether a literal or comment ends inside the text */
  record Token(Kind kind, int from, int to, boolean closed) {}

  /** With these words one compares something with a value. */
  private static final List<String> COMPARES = List.of("not", "like", "ilike", "rlike", "regexp", "in", "between", "is");
  private static final List<String> SORTS = List.of("asc", "desc", "nulls", "first", "last");

  /** What this thread cut last. Whoever looks at many parts of one text asks for it again and again. */
  static final ThreadLocal<SoftReference<List<Tokens>>> LAST = new ThreadLocal<>();

  static Tokens of(String text, Language language) {
    return readings(text, language).get(0);
  }

  /** The same for a text that nobody asks for again. */
  static Tokens read(String text, Language language) {
    return new Tokens(text, language, new Lexer(text, language, language.expands.get(0)).cut());
  }

  /** The text in every way in which an engine for the language may read it. Without code in a text they are all the same. */
  static List<Tokens> readings(String text, Language language) {
    SoftReference<List<Tokens>> last = LAST.get();
    List<Tokens> known = last == null ? null : last.get();
    if (known != null && known.get(0).text == text && known.get(0).language == language) return known;
    known = new ArrayList<>(2);
    for (String expands : language.expands) {
      if (known.isEmpty() || text.indexOf("${") >= 0 || text.indexOf("#{") >= 0) known.add(new Tokens(text, language, new Lexer(text, language, expands).cut()));
    }
    LAST.set(new SoftReference<>(known));
    return known;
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
    int begin = comment.from + (text.charAt(comment.from) == '#' ? 1 : 2);
    return from >= begin && !text.startsWith("/*!", comment.from) && to <= comment.to - (block && comment.closed ? 2 : 0);
  }

  /** Whether the part only fills in values: it stays inside one token, or lists whole values. A page for searching lets people choose how to compare, too. */
  boolean fillsInValues(Part part) {
    if (insideOne(part.from(), part.to()) || onlySaysHow(part)) return true;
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
          if (before != null && before.kind != Kind.SYMBOL && !isOneOf(i, SORTS)) return false;
        }
        case SYMBOL -> {
          char c = text.charAt(token.from);
          if (c == '(') {
            // A word before a parenthesis makes a call. When the program wrote it, this is the list that it asks for.
            if (before != null && before.kind == Kind.WORD) return false;
            depth++;
          } else if (c == ')') {
            if (--depth < 0) return false;
          } else if (language == Language.LDAP || ",.+-*/%".indexOf(c) < 0) {
            return false;
          }
        }
      }
      before = token;
    }
    return depth == 0;
  }

  /** Whether the part only says how to compare, as {@code >=} and {@code is not null} do. Nobody can put that in the place of a value. */
  private boolean onlySaysHow(Part part) {
    int first = at(part.from());
    int behind = first;
    while (behind < list.size() && list.get(behind).to <= part.to() && isComparing(behind)) behind++;
    if (behind > first && behind < list.size() && list.get(behind).to <= part.to() && is(list.get(behind), "null")) behind++;
    return behind > first && list.get(first).from >= part.from() && at(part.to() - 1) == behind - 1;
  }

  /** Whether token number {@code at} says how to compare. */
  boolean isComparing(int at) {
    Token token = list.get(at);
    return token.kind == Kind.SYMBOL ? "<>=!~".indexOf(text.charAt(token.from)) >= 0 : token.kind == Kind.WORD && isOneOf(at, COMPARES);
  }

  /** The number of the first token from {@code at} on that is no comment. MySQL runs one that starts with an exclamation mark. */
  int behindComments(int at) {
    while (at < list.size() && isComment(at)) at++;
    return at;
  }

  /** The same without its comments. */
  Tokens withoutComments() {
    var rest = new ArrayList<Token>(list.size());
    for (int i = 0; i < list.size(); i++) if (!isComment(i)) rest.add(list.get(i));
    return new Tokens(text, language, rest);
  }

  boolean isComment(int at) {
    return list.get(at).kind == Kind.COMMENT && list.get(at).closed && !text.startsWith("/*!", list.get(at).from);
  }

  /** The number of the first token behind the values that stand from {@code at} on, which may be a list. */
  int behindValues(int at) {
    for (boolean isNext = true; at < list.size(); at++) {
      Token token = list.get(at);
      boolean isBetween = token.kind == Kind.SYMBOL && text.charAt(token.from) != '?';
      if (isBetween ? ",.+-*/%".indexOf(text.charAt(token.from)) < 0 : !isNext || token.kind == Kind.COMMENT) break;
      isNext = isBetween;
    }
    return at;
  }

  /**
   * What the part has a share in, without the values. A list of values counts as one, and so does a list of rows. What
   * changes the shape changes the grammar, and what does not only fills in values.
   */
  String shape(Part part) {
    var words = new ArrayList<String>();
    for (int i = at(part.from()); i < list.size() && list.get(i).from < part.to(); i++) {
      Token token = list.get(i);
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

  Part all() {
    return new Part(Author.UNKNOWN, 0, text.length(), null, null);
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

  /** Whether token number {@code at} is a word, and not the last step of a path such as {@code user.admin}. */
  boolean isName(int at) {
    return list.get(at).kind == Kind.WORD && (at == 0 || ".#".indexOf(text.charAt(list.get(at - 1).from)) < 0);
  }

  /** Whether the equals sign at {@code equals} compares, and does not set anything. */
  boolean isComparison(int equals) {
    if (equals > 0 && "=!<>~".indexOf(text.charAt(equals - 1)) >= 0) return true;
    char next = equals + 1 < text.length() ? text.charAt(equals + 1) : ' ';
    // JEXL asks like that whether a text begins or ends with another one. Elsewhere a name goes on behind a dollar sign.
    return "=~^".indexOf(next) >= 0 || next == '$' && (equals + 2 >= text.length() || " '\"".indexOf(text.charAt(equals + 2)) >= 0);
  }
}
