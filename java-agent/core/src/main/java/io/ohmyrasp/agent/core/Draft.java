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
  /** So many words has a place at most, and so many of the words behind it tell where the statement goes on. */
  private static final int MOST = 1 << 6;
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

  /**
   * The number of the first word behind the places that begin with word number {@code at}, or {@code at} when none does. A
   * place ends with the bracket that closes it, or with the word that touches its sign.
   */
  private int behindPlace(int at) {
    int depth = 0;
    int behind = at;
    int last = Math.min(size, at + MOST);
    while (behind < last && (depth > 0 || isMarked(sent.list().get(behind)) || behind > at && isNameBeside(behind))) {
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

  private boolean isMarked(Token token) {
    for (int i = token.from(); i < token.to(); i++) if (PLACE.indexOf(sent.text().charAt(i)) >= 0) return true;
    return false;
  }

  /** A query that is compared with what was sent. */
  static final class Comparison {
    private final Tokens query;
    /** So many words are looked at, however often. Whoever sends more only wants to keep us busy. */
    private final Budget words = new Budget(1 << 20);

    Comparison(Tokens query) {
      this.query = query;
    }

    /** The statement that begins with word number {@code first} and is this draft with its places filled in, or null. */
    Part statement(Draft draft, int first) {
      int same = 0;
      int here = first;
      int there = 0;
      while (true) {
        int run = run(draft, here, there, draft.size);
        same += run;
        here += run;
        there += run;
        if (there == draft.size) return same < LEAST ? null : part(Author.OUTSIDE, draft, first, here - 1);
        int behind = draft.behindPlace(there);
        int filled = behind == there ? -1 : filled(draft, here, there, behind);
        if (filled < 0) return null;
        here += filled;
        there = behind;
      }
    }

    /** What the program wrote when it put the question of the draft into the language of the query, with {@code part} in it. Otherwise null. */
    Part translation(Draft draft, Part part) {
      if (!draft.sent.areClosed(draft.sent.all())) return null;
      int from = query.at(part.from());
      int to = query.at(part.to() - 1);
      for (int there = 0; there < draft.size; there++) {
        int behind = from + run(draft, from, there, draft.size);
        if (behind <= to) continue;
        int before = 0;
        while (isSame(draft, from - before - 1, there - before - 1)) before++;
        Part whole = part(Author.PROGRAM, draft, from - before, behind - 1);
        if (COMPARISON.matcher(query.shape(whole)).matches()) return whole;
      }
      return null;
    }

    private Part part(Author author, Draft draft, int from, int to) {
      return new Part(author, query.list().get(from).from(), query.list().get(to).to(), draft.sent.text(), draft.place);
    }

    /** How many words are the same in both from here on, up to {@code most}. */
    private int run(Draft draft, int here, int there, int most) {
      int same = 0;
      while (same < most && isSame(draft, here + same, there + same)) same++;
      return same;
    }

    /**
     * How many words the program put into the place from word number {@code begin} to {@code behind}, or -1 when it did not
     * only do that. In the query they begin with word number {@code here}, and behind them it goes on as the draft does.
     */
    private int filled(Draft draft, int here, int begin, int behind) {
      int next = behind;
      int last = Math.min(draft.size, behind + MOST);
      while (next < last && draft.behindPlace(next) == next) next++;
      int depth = 0;
      for (int i = here; ; i++) {
        // All that he wrote up to his next place has to stand there.
        if (depth == 0 && next > behind && run(draft, i, behind, next - behind) == next - behind) return i - here;
        // What fills a place at the end goes as far as the query does.
        if (!words.spend(1) || i == query.list().size() || query.is(i, ';') || query.is(i, ')') && --depth < 0) return behind < draft.size ? -1 : i - here;
        if (query.is(i, '(')) depth++;
        if (depth == 0 && query.isOneOf(i, CLAUSES) && !isWithin(draft, i, begin, behind)) return -1;
      }
    }

    private boolean isWithin(Draft draft, int here, int from, int to) {
      for (int there = from; there < to; there++) if (isSame(draft, here, there)) return true;
      return false;
    }

    private boolean isSame(Draft draft, int here, int there) {
      if (here < 0 || there < 0 || here >= query.list().size() || there >= draft.size || !words.spend(1)) return false;
      Token one = query.list().get(here);
      Token other = draft.sent.list().get(there);
      if (one.kind() != other.kind() || one.to() - one.from() != other.to() - other.from()) return false;
      for (int i = one.from(), k = other.from(); i < one.to(); i++, k++) if (Index.fold(query.text().charAt(i)) != draft.sent.text().charAt(k)) return false;
      return true;
    }
  }
}
