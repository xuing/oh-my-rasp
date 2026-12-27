package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/** A text cut into the tokens of its language. White space separates tokens and is not one. */
record Tokens(String text, Language language, List<Token> list) {

  enum Kind {
    WORD, NUMBER, LITERAL, COMMENT, SYMBOL,
    /** What a template says to its reader. No engine runs it. */
    TEXT
  }

  /** @param closed whether a literal or comment ends inside the text */
  record Token(Kind kind, int from, int to, boolean closed) {}

  private static final List<String> SORTS = List.of("asc", "desc", "nulls", "first", "last");
  /** A list of values, and one of rows with one value each. */
  private static final Pattern VALUES = Pattern.compile("\\?(?: , \\?)++");
  private static final Pattern ROWS = Pattern.compile("\\( \\? \\)(?: , \\( \\? \\))++");

  record Source(String text, Language language) {}

  static final Recent<Source, List<Tokens>> RECENT = new Recent<>(Tokens::readings);

  static Tokens of(String text, Language language) {
    return readings(text, language).get(0);
  }

  /** The same for a text that nobody asks for again. */
  static Tokens read(String text, Language language) {
    return new Tokens(text, language, new Lexer(text, language, language.expands.get(0)).cut());
  }

  /** The text in every way in which an engine for the language may read it. Without code in a text they are all the same. */
  static List<Tokens> readings(String text, Language language) {
    return RECENT.of(new Source(text, language));
  }

  private static List<Tokens> readings(Source source) {
    var readings = new ArrayList<Tokens>(2);
    String text = source.language.plain(source.text);
    boolean holdsCode = text.indexOf("${") >= 0 || text.indexOf("#{") >= 0;
    for (String expands : source.language.expands) {
      if (readings.isEmpty() || holdsCode) readings.add(new Tokens(text, source.language, new Lexer(text, source.language, expands).cut()));
    }
    return readings;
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

  /** The numbers of the tokens that the part has a share in. */
  int[] in(Part part) {
    int last = at(part.to());
    boolean isCut = last < list.size() && list.get(last).from < part.to();
    return IntStream.range(at(part.from()), isCut ? last + 1 : last).toArray();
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

  /** Whether the part only fills in values: it stays inside one token, or lists whole values. */
  boolean fillsInValues(Part part) {
    if (insideOne(part.from(), part.to())) return true;
    int depth = 0;
    Token before = null;
    for (int i : in(part)) {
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

  /** The same without its comments, in which programs write who asked. MySQL runs one that starts with an exclamation mark. */
  Tokens withoutComments() {
    var rest = new ArrayList<>(list);
    rest.removeIf(token -> token.kind == Kind.COMMENT && token.closed && !text.startsWith("/*!", token.from));
    return new Tokens(text, language, rest);
  }

  /**
   * What the part has a share in, without the values. A list of values counts as one, and so does a list of rows. What
   * changes the shape changes the grammar, and what does not only fills in values.
   */
  String shape(Part part) {
    var words = new ArrayList<String>();
    for (int i : in(part)) {
      Token token = list.get(i);
      words.add(switch (token.kind) {
        case NUMBER -> "?";
        case LITERAL -> token.closed ? "?" : "'";
        case COMMENT -> text.startsWith("/*!", token.from) ? text(token) : "/**/";
        default -> text(token);
      });
    }
    return ROWS.matcher(VALUES.matcher(String.join(" ", words)).replaceAll("?")).replaceAll("( ? )");
  }

  /** What the part has a share in, with one blank between each two. */
  String words(Part part) {
    return IntStream.of(in(part)).mapToObj(i -> text(list.get(i))).collect(Collectors.joining(" "));
  }

  String text(Token token) {
    return text.substring(token.from, token.to);
  }

  /** Whether {@code words} stand next to each other from token number {@code at} on. A quote among them stands for any text. */
  boolean has(List<String> words, int at) {
    if (at + words.size() > list.size()) return false;
    for (int i = 0; i < words.size(); i++) {
      Token token = list.get(at + i);
      if (words.get(i).equals("'") ? !isText(at + i) : token.kind != Kind.WORD || !is(token, words.get(i))) return false;
    }
    return true;
  }

  /** Whether a text begins with token number {@code at}. One that names letters by their numbers has a sign in front, as in {@code U&'\0441'}. */
  private boolean isText(int at) {
    boolean isByNumbers = at + 2 < list.size() && is(list.get(at), "u") && is(at + 1, '&');
    return list.get(isByNumbers ? at + 2 : at).kind == Kind.LITERAL;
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

  /** Whether the part closes what it opens, or only brackets behind it do. Those at its end may be the program's as well. */
  boolean areClosedAtLast(Part part) {
    int depth = 0;
    for (int i = at(part.from()); i < list.size() && (list.get(i).from < part.to() || depth > 0); i++) {
      Token token = list.get(i);
      // Behind him, and once he has closed more than he opened, there is only the end of what somebody began.
      boolean isEnd = depth < 0 || token.from >= part.to();
      if (isEnd ? bracket(token) != -1 && !is(i, ';') : !token.closed || !part.covers(token.from, token.to)) return false;
      depth += bracket(token);
    }
    return depth <= 0;
  }

  /** Whether everything that is opened in the part is closed there, and nothing else. */
  boolean areClosed(Part part) {
    int depth = 0;
    for (int i : in(part)) {
      Token token = list.get(i);
      if (!token.closed || !part.covers(token.from, token.to)) return false;
      depth += bracket(token);
      if (depth < 0) return false;
    }
    return depth == 0;
  }

  /** Whether a sign or a line in the part ends a statement or an argument, and not only one within brackets. */
  boolean isDivided(Part part) {
    int depth = 0;
    Token last = null;
    for (int i : in(part)) {
      Token token = list.get(i);
      if (token.kind == Kind.COMMENT) continue;
      // An operator at the end of a line or at the beginning of the next one goes on.
      boolean isNext = last != null && text.substring(last.to, token.from).contains("\n") && (last.kind != Kind.SYMBOL || bracket(last) == -1) && (token.kind != Kind.SYMBOL || bracket(token) == 1);
      if (depth == 0 && (is(i, ';') || is(i, ',') || isNext)) return true;
      depth += bracket(token);
      last = token;
    }
    return false;
  }

  private int bracket(Token token) {
    return token.kind == Kind.SYMBOL ? bracket(text.charAt(token.from)) : 0;
  }

  /** 1 for a sign that opens a bracket, -1 for one that closes it, and 0 for every other. */
  static int bracket(char c) {
    return "([{".indexOf(c) >= 0 ? 1 : ")]}".indexOf(c) >= 0 ? -1 : 0;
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
