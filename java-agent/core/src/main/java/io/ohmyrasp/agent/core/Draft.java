package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;

/**
 * Something that somebody sent, to be compared word by word with a query. The pieces that both have in common do not tell what
 * the program made of that. He may have left places open in a statement of his own, which the program filled in, as schedulers
 * do. Or he asked in another language, as people ask maps, and the program wrote the statement. Whoever breaks out of a value
 * does neither: his words mean something else in the query than they did in what he sent.
 */
final class Draft {
  /** A place that is left open, such as {@code [[and size < {{size}}]]}, has no more words. */
  private static final int LONGEST_PLACE = 24;
  /** One of these is in every such place. */
  private static final String PLACE = "${#%?:@[&";
  /** Fewer words than that are in a sentence as well, such as {@code Select ${item}}. */
  private static final int LEAST = 3;
  /** So many words behind a place are looked at to find where the statement goes on, and so many places with the same words in all. */
  private static final int FARTHEST = 1 << 10;
  private static final int MOST = 1 << 6;

  private final Tokens sent;
  private final String place;

  /**
   * @param source all that he sent as one, in one case as the index has it
   * @param language of the queries
   */
  Draft(Input source, Language language) {
    // A backslash is no longer one there, and a hash sign begins a place more often than a comment.
    sent = Tokens.read(source.text(), language == Language.SQL_BACKSLASH ? Language.SQL : language);
    place = source.place();
  }

  /** The statement in the query that begins there with word number {@code first} and is this one with its places filled in, or null. */
  Part statement(Tokens query, int first) {
    int behind = end(query, first, sent.behindComments(0));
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
  private int end(Tokens query, int here, int there) {
    int size = sent.list().size();
    if (size > there && sent.is(size - 1, ';')) size--;
    int same = 0;
    while (there < size) {
      if (isSame(query, here, there)) {
        same++;
        here++;
        there = sent.behindComments(there + 1);
        if (there < size) here = query.behindComments(here);
        continue;
      }
      int next = behindPlace(query, here, there, size);
      if (next < 0) return 0;
      // Nobody can say what belongs to a place at the end. So it is only a value.
      if (next == size) return same < LEAST ? 0 : query.behindValues(here);
      there = next;
      while (!goesOn(query, here, there, size)) here++;
    }
    return same < LEAST ? 0 : here;
  }

  /** Where the statement goes on behind the place that begins at {@code there}, or -1 when there is none. */
  private int behindPlace(Tokens query, int here, int there, int size) {
    if (sent.text(sent.list().get(there)).chars().noneMatch(c -> PLACE.indexOf(c) >= 0)) return -1;
    for (int next = there + 1; next <= size && next - there <= LONGEST_PLACE; next++) {
      if (next == size) return next;
      for (int i = here; i < query.list().size() && i - here < FARTHEST; i++) if (goesOn(query, i, next, size)) return next;
    }
    return -1;
  }

  private boolean goesOn(Tokens query, int here, int there, int size) {
    return isSame(query, here, there) && (there + 1 == size || isSame(query, here + 1, there + 1));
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
    return one.kind() == other.kind() && one.to() - one.from() == other.to() - other.from() && Index.fold(query.text(one)).equals(sent.text(other));
  }
}
