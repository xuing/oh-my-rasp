package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;

/**
 * A query, compared word by word with something that somebody sent. The pieces that both have in common do not tell what the
 * program made of that. He may have left places open in a statement of his own, which the program filled in, as schedulers
 * do. Or he asked in another language, as people ask maps, and the program wrote the statement. Whoever breaks out of a value
 * does neither: his words mean something else in the query than they did in what he sent.
 */
final class Draft {
  /** A place that is left open, such as {@code [[and size < {{size}}]]}, has no more words. */
  private static final int LONGEST_PLACE = 24;
  /** One of these is in every such place. */
  private static final String PLACE = "${#%?:@[&";
  /** So many words behind a place are looked at to find where the statement goes on, and so many places with the same words in all. */
  private static final int FARTHEST = 1 << 10;
  private static final int MOST = 1 << 6;

  private final Tokens query;
  private final Tokens sent;
  private final String place;
  /** The first word of the query that is his statement with its places filled in, and the first behind that, or 0. */
  private int first;
  private int behind;

  /** @param source all that he sent as one, in one case as the index has it */
  Draft(Tokens query, Input source) {
    this.query = query;
    // A backslash is no longer one there, and a hash sign begins a place more often than a comment.
    this.sent = Tokens.read(source.text(), query.language() == Language.SQL_BACKSLASH ? Language.SQL : query.language());
    this.place = source.place();
    int begin = sent.behindComments(0);
    if (!Query.mayBegin(sent, begin)) return;
    for (int i = 0; i < query.list().size() && behind == 0; i++) if (isSame(i, begin) && Query.mayBegin(query, i)) behind = end(first = i, begin);
  }

  /** His statement in the query, with its places filled in, or null when he sent none. */
  Part statement() {
    return behind == 0 ? null : part(Author.OUTSIDE, first, behind - 1);
  }

  /** Who wrote {@code part} and what stands around it, when this explains it. Otherwise null. */
  Part explain(Part part) {
    int from = query.at(part.from());
    int to = query.at(part.to() - 1);
    if (first <= from && to < behind) return statement();
    // Many programs count the lines first, with select count(*) from (...). He has only written the same words in his own statement.
    if (behind > 0 && (to < first || from >= behind)) return new Part(Author.PROGRAM, part.from(), part.to(), sent.text(), place);
    if (query.language() == Language.LDAP || !sent.areClosed(sent.all())) return null;
    int same = 0;
    for (int there = 0; there + to - from < sent.list().size() && same < MOST; there++) {
      int size = 0;
      while (from + size <= to && isSame(from + size, there + size)) size++;
      if (from + size <= to) continue;
      same++;
      while (isSame(from + size, there + size)) size++;
      int before = 0;
      while (isSame(from - before - 1, there - before - 1)) before++;
      if (isOperand(query, from - before - 1) && isOperand(sent, there - before - 1) && compares(from - before, from + size)) return part(Author.PROGRAM, from - before, from + size - 1);
    }
    return null;
  }

  private Part part(Author author, int from, int to) {
    return new Part(author, query.list().get(from).from(), query.list().get(to).to(), sent.text(), place);
  }

  /** Where the statement ends in the query that begins there with word number {@code here}, or 0 when the program changed more than the places in it. */
  private int end(int here, int there) {
    int size = sent.list().size();
    if (size > there && sent.is(size - 1, ';')) size--;
    while (there < size) {
      if (isSame(here, there)) {
        here++;
        there = sent.behindComments(there + 1);
        if (there < size) here = query.behindComments(here);
        continue;
      }
      int next = behindPlace(here, there, size);
      if (next < 0) return 0;
      // Nobody can say what belongs to a place at the end. So it is only a value.
      if (next == size) return query.behindValues(here);
      there = next;
      while (!goesOn(here, there, size)) here++;
    }
    return here;
  }

  /** Where the statement goes on behind the place that begins at {@code there}, or -1 when there is none. */
  private int behindPlace(int here, int there, int size) {
    if (sent.text(sent.list().get(there)).chars().noneMatch(c -> PLACE.indexOf(c) >= 0)) return -1;
    for (int next = there + 1; next <= size && next - there <= LONGEST_PLACE; next++) {
      if (next == size) return next;
      for (int i = here; i < query.list().size() && i - here < FARTHEST; i++) if (goesOn(i, next, size)) return next;
    }
    return -1;
  }

  private boolean goesOn(int here, int there, int size) {
    return isSame(here, there) && (there + 1 == size || isSame(here + 1, there + 1));
  }

  /** Whether the words from {@code from} on only compare what stands in front of them with values. Another column may follow, which the program has to name. */
  private boolean compares(int from, int behind) {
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

  private boolean isSame(int here, int there) {
    if (here < 0 || there < 0 || here >= query.list().size() || there >= sent.list().size()) return false;
    Token one = query.list().get(here);
    Token other = sent.list().get(there);
    return one.kind() == other.kind() && one.to() - one.from() == other.to() - other.from() && Index.fold(query.text(one)).equals(sent.text(other));
  }
}
