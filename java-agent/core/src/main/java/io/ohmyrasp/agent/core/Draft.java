package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;
import java.util.regex.Pattern;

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
  /** So many words are compared at most to find what the program translated. */
  private static final int COMPARED = 1 << 18;
  /** A value in the shape of a query. */
  private static final String VALUE = "(?:(?:- )?\\?(?: \\. \\?)?|null|true|false)";
  /**
   * What compares something that stands in front of it with values, once. A second time would be a condition of its own, as in
   * {@code id = 0 = 0}. Another column may follow, which the program has to name.
   */
  private static final Pattern COMPARISON = Pattern.compile("(?i)(?:(?:, " + VALUE + "|\\)) )*+(?:(?:[<>=!~] )++" + VALUE + "|is (?:not )?" + VALUE + "|(?:not )?(?:(?:[ir]?like|regexp) " + VALUE + "|between " + VALUE
      + " and " + VALUE + "|in \\( " + VALUE + "(?: , " + VALUE + ")*+ \\)))(?: \\))*+(?: (?:and|or)(?: (?:not|\\())*+)?");

  /** The words that he sent, without the sign that ends a statement. */
  private final Tokens sent;
  private final int size;
  private final String place;

  /** @param source all that he sent as one, in one case as the index has it */
  Draft(Input source) {
    // A backslash is no longer one there, and a hash sign begins a place more often than a comment.
    Tokens words = Tokens.read(source.text(), Language.SQL).withoutComments();
    int last = words.list().size() - 1;
    sent = !words.list().isEmpty() && words.is(last, ';') ? new Tokens(words.text(), words.language(), words.list().subList(0, last)) : words;
    size = sent.list().size();
    place = source.place();
  }

  /** The statement in the query that begins there with word number {@code first} and is this one with its places filled in, or null. */
  Part statement(Tokens query, int first) {
    int behind = end(query, first);
    return behind == 0 ? null : part(Author.OUTSIDE, query, first, behind - 1);
  }

  /** What the program wrote when it put his question into the language of the query, with {@code part} in it. Otherwise null. */
  Part translation(Tokens query, Part part) {
    if (!sent.areClosed(sent.all())) return null;
    int from = query.at(part.from());
    int to = query.at(part.to() - 1);
    for (int there = 0, compared = 0; there < size && compared < COMPARED; there++) {
      int behind = from + run(query, from, there, size);
      compared += behind - from + 1;
      if (behind <= to) continue;
      int before = 0;
      while (isSame(query, from - before - 1, there - before - 1)) before++;
      Part whole = part(Author.PROGRAM, query, from - before, behind - 1);
      if (COMPARISON.matcher(query.shape(whole)).matches()) return whole;
    }
    return null;
  }

  private Part part(Author author, Tokens query, int from, int to) {
    return new Part(author, query.list().get(from).from(), query.list().get(to).to(), sent.text(), place);
  }

  /** Where the statement ends in the query that begins there with word number {@code here}, or 0 when the program changed more than the places in it. */
  private int end(Tokens query, int here) {
    int same = 0;
    int there = 0;
    while (true) {
      int run = run(query, here, there, size);
      same += run;
      here += run;
      there += run;
      if (there == size) return same < LEAST ? 0 : here;
      int behind = behindPlace(there);
      here = behind == there ? 0 : behindFilling(query, here, there, behind);
      if (here == 0) return 0;
      there = behind;
    }
  }

  /** How many words are the same in both from here on, up to {@code most}. */
  private int run(Tokens query, int here, int there, int most) {
    int same = 0;
    while (same < most && isSame(query, here + same, there + same)) same++;
    return same;
  }

  /**
   * The number of the first word behind the places that begin with word number {@code at}, or {@code at} when none does. A
   * place ends with the bracket that closes it, or with the word that touches its sign.
   */
  private int behindPlace(int at) {
    int depth = 0;
    int behind = at;
    while (behind < size && behind - at < MOST && (depth > 0 || isMarked(sent.list().get(behind)) || behind > at && isNameBeside(behind))) {
      char c = sent.text().charAt(sent.list().get(behind++).from());
      if ("[{".indexOf(c) >= 0) depth++;
      else if ("]}".indexOf(c) >= 0) depth--;
    }
    return depth == 0 ? behind : at;
  }

  /** Whether word number {@code at} is a name or a number and touches what stands in front of it. */
  private boolean isNameBeside(int at) {
    Token token = sent.list().get(at);
    return (token.kind() == Kind.WORD || token.kind() == Kind.NUMBER) && token.from() == sent.list().get(at - 1).to();
  }

  /**
   * Where the query goes on as the statement does behind its place from {@code begin} to {@code behind}, or 0 when it does not.
   * What the program filled in there begins with word number {@code here}.
   */
  private int behindFilling(Tokens query, int here, int begin, int behind) {
    int next = behind;
    while (next < size && next - behind < MOST && behindPlace(next) == next) next++;
    int depth = 0;
    for (int i = here; i - here < FARTHEST; i++) {
      // All that he wrote up to his next place has to stand there.
      if (depth == 0 && next > behind && run(query, i, behind, next - behind) == next - behind) return i;
      // What fills a place at the end goes as far as the query does.
      if (i == query.list().size() || query.is(i, ';') || query.is(i, ')') && --depth < 0) return behind < size ? 0 : i;
      if (query.is(i, '(')) depth++;
      if (depth == 0 && query.isOneOf(i, CLAUSES) && !isWithin(query, i, begin, behind)) return 0;
    }
    return 0;
  }

  private boolean isMarked(Token token) {
    for (int i = token.from(); i < token.to(); i++) if (PLACE.indexOf(sent.text().charAt(i)) >= 0) return true;
    return false;
  }

  private boolean isWithin(Tokens query, int here, int from, int to) {
    for (int there = from; there < to; there++) if (isSame(query, here, there)) return true;
    return false;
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
