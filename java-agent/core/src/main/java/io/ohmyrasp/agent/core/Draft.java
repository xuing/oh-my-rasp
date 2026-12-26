package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;

/**
 * Something that somebody sent, to be compared word by word with a query. The pieces that both have in common do not tell what
 * the program made of that. He may have left places open in a statement of his own, which the program filled in, as schedulers
 * do. Or he asked in another language, as people ask maps, and the program wrote the statement. Whoever breaks out of a value
 * does neither: his words mean something else in the query than they did in what he sent.
 */
final class Draft {
  /** One of these is in every place that is left open, such as {@code {{size}}}, {@code '%day%'} and {@code :name}. */
  private static final String PLACE = "${#%?:@[&";
  /** Fewer words than that are in a sentence as well, such as {@code Select ${item}}. */
  private static final int LEAST = 3;
  /** With these another part of a statement begins. What fills a place has none of them, unless parentheses are around it. */
  private static final List<String> CLAUSES = List.of("from", "where", "join", "group", "order", "having", "set", "values");
  /** So many words may fill a place. */
  private static final int FARTHEST = 1 << 10;
  /** So many words has a place at most, and so many of the words behind it tell where the statement goes on. Whoever sends more only wants to keep us busy. */
  private static final int MOST = 1 << 6;

  private final Tokens sent;
  /** How many words that has, without the sign that ends a statement. */
  private final int size;
  private final String place;

  /**
   * @param source all that he sent as one, in one case as the index has it
   * @param language of the queries
   */
  Draft(Input source, Language language) {
    // A backslash is no longer one there, and a hash sign begins a place more often than a comment.
    sent = Tokens.read(source.text(), language == Language.SQL_BACKSLASH ? Language.SQL : language).withoutComments();
    int words = sent.list().size();
    size = words > 0 && sent.is(words - 1, ';') ? words - 1 : words;
    place = source.place();
  }

  /** The statement in the query that begins there with word number {@code first} and is this one with its places filled in, or null. */
  Part statement(Tokens query, int first) {
    int behind = end(query, first);
    return behind == 0 ? null : part(Author.OUTSIDE, query, first, behind - 1);
  }

  /** What the program wrote when it put his question into the language of the query, with {@code part} in it. Otherwise null. */
  Part translation(Tokens query, Part part) {
    int from = query.at(part.from());
    int to = query.at(part.to() - 1);
    if (query.language() == Language.LDAP || !sent.areClosed(sent.all())) return null;
    int same = 0;
    for (int there = 0; there + to - from < sent.list().size() && same < MOST; there++) {
      int size = 0;
      while (from + size <= to && isSame(query, from + size, there + size)) size++;
      if (from + size <= to) continue;
      same++;
      while (isSame(query, from + size, there + size)) size++;
      int before = 0;
      while (isSame(query, from - before - 1, there - before - 1)) before++;
      if (isOperand(query, from - before - 1) && isOperand(sent, there - before - 1) && compares(query, from - before, from + size)) return part(Author.PROGRAM, query, from - before, from + size - 1);
    }
    return null;
  }

  private Part part(Author author, Tokens query, int from, int to) {
    return new Part(author, query.list().get(from).from(), query.list().get(to).to(), sent.text(), place);
  }

  /** Where the statement ends in the query that begins there with word number {@code here}, or 0 when the program changed more than the places in it. */
  private int end(Tokens query, int here) {
    int same = 0;
    for (int there = 0; there < size; ) {
      int run = run(query, here, there, size);
      same += run;
      here += run;
      there += run;
      if (there == size) break;
      int begin = there;
      for (int behind = behindPlace(there); behind > there; behind = behindPlace(there)) there = behind;
      here = there == begin ? 0 : behindFilling(query, here, begin, there);
      if (here == 0) return 0;
    }
    return same < LEAST ? 0 : here;
  }

  /** How many words are the same in both from here on, up to {@code most}. */
  private int run(Tokens query, int here, int there, int most) {
    int same = 0;
    while (same < most && there + same < size && isSame(query, here + same, there + same)) same++;
    return same;
  }

  /**
   * The number of the first word behind the place that begins with word number {@code at}, or {@code at} when none does. A
   * place ends with the bracket that closes it, or with the word that touches its sign.
   */
  private int behindPlace(int at) {
    if (at == size || !isMarked(sent.list().get(at))) return at;
    int depth = 0;
    for (int i = at; i - at < MOST; i++) {
      if (i == size) return depth == 0 ? size : at;
      Token token = sent.list().get(i);
      char c = sent.text().charAt(token.from());
      boolean isName = token.kind() == Kind.WORD || token.kind() == Kind.NUMBER || PLACE.indexOf(c) >= 0;
      if (depth == 0 && i > at && (!isName || token.from() > sent.list().get(i - 1).to())) return i;
      if ("([{".indexOf(c) >= 0) depth++;
      else if (")]}".indexOf(c) >= 0) depth--;
    }
    return at;
  }

  /**
   * Where the query goes on as the statement does behind its place from {@code begin} to {@code behind}, or 0 when it does not.
   * What the program filled in there begins with word number {@code here}.
   */
  private int behindFilling(Tokens query, int here, int begin, int behind) {
    // Nobody can say what belongs to a place at the end. So it is only a value.
    int end = behind < size ? 0 : query.behindValues(here);
    int next = behind;
    while (next < size && next - behind < MOST && behindPlace(next) == next) next++;
    int depth = 0;
    for (int i = Math.max(here, end); i < query.list().size() && i - here < FARTHEST; i++) {
      // All that he wrote up to his next place has to stand there.
      if (depth == 0 && next > behind && run(query, i, behind, next - behind) == next - behind) return i;
      if (query.is(i, ';') || query.is(i, ')') && --depth < 0) break;
      if (query.is(i, '(')) depth++;
      if (depth == 0 && query.isOneOf(i, CLAUSES) && !isWithin(query, i, begin, behind)) return 0;
    }
    return end;
  }

  private boolean isMarked(Token token) {
    for (int i = token.from(); i < token.to(); i++) if (PLACE.indexOf(sent.text().charAt(i)) >= 0) return true;
    return false;
  }

  private boolean isWithin(Tokens query, int here, int from, int to) {
    for (int there = from; there < to; there++) if (isSame(query, here, there)) return true;
    return false;
  }

  /** Whether the words from {@code from} on only compare what stands in front of them with values. Another column may follow, which the program has to name. */
  private static boolean compares(Tokens query, int from, int behind) {
    // A value in front would be a condition of its own, such as 1 = 1.
    if (isOperand(query, from) && !query.isComparing(from)) return false;
    boolean isRange = false;
    boolean isOver = false;
    for (int i = from; i < behind; i++) {
      Token token = query.list().get(i);
      boolean isJunction = query.is(token, "and") || query.is(token, "or");
      boolean isGroup = query.is(i, '(');
      if (isOver ? !isGroup && !query.is(token, "not") : isGroup && !(i > from && query.is(query.list().get(i - 1), "in"))) return false;
      if (isJunction && !isRange) isOver = true;
      else if (token.kind() == Kind.WORD && !isJunction && !query.isComparing(i) && !query.is(token, "null") && !query.is(token, "true") && !query.is(token, "false")) return false;
      else if (token.kind() == Kind.SYMBOL && !isGroup && !query.isComparing(i) && !query.is(i, ',') && !query.is(i, ')')) return false;
      isRange = query.is(token, "between") || isRange && !isJunction;
    }
    return true;
  }

  private static boolean isOperand(Tokens tokens, int at) {
    return at >= 0 && tokens.list().get(at).kind() != Kind.SYMBOL && tokens.list().get(at).kind() != Kind.COMMENT;
  }

  private boolean isSame(Tokens query, int here, int there) {
    if (here < 0 || there < 0 || here >= query.list().size() || there >= sent.list().size()) return false;
    Token one = query.list().get(here);
    Token other = sent.list().get(there);
    if (one.kind() != other.kind() || one.to() - one.from() != other.to() - other.from()) return false;
    for (int i = one.from(), k = other.from(); i < one.to(); i++, k++) if (Index.fold(query.text().charAt(i)) != sent.text().charAt(k)) return false;
    return true;
  }
}
