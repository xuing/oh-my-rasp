package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Operation.Look;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntPredicate;
import java.util.regex.Pattern;

/**
 * A stretch of an operation's text with one author.
 *
 * @param known the author's text that this stretch was found in, or null when the author is unknown. What was sent is in one
 *     case there.
 * @param place where that text came from, or null
 */
public record Part(Author author, int from, int to, String known, String place) {
  /** So many letters do not stand in a row by chance. */
  private static final int SURE = 1 << 4;
  /** Words, paths and options without a value. */
  private static final Pattern WORDS = Pattern.compile("[\\w./+:-]++(?: [\\w./+:-]++)*+");
  /** The name of a program, or its path from the directory on where the one that starts it works. */
  private static final Pattern PROGRAM = Pattern.compile("[\\w.][\\w./\\\\-]*+");
  /** What stands between the words of a command, or of a list of them. */
  private static final Pattern BETWEEN_WORDS = Pattern.compile("[\\s'\",\\[]+");
  /** What stands at the beginning of a script in front of the program that shall read it. */
  private static final Pattern READ_BY = Pattern.compile("#! ?(?:/[\\w./-]*/env (?:-s )?)?$");

  /**
   * Splits {@code text}, which is text number {@code index} of the operation, by author. Every character belongs to the
   * longest known text that covers it, because a long match is a better explanation than a short one. When the program and
   * someone else explain a character equally well, the program wrote it: a request that says {@code sh} did not write the
   * {@code sh} in the program's own code.
   *
   * @param readsCode whether to look at the strings in the program's code
   */
  static List<Part> split(String text, int index, Observation seen, boolean readsCode) {
    Operation operation = seen.operation();
    Look look = operation.look(index);
    boolean shared = look == Look.STRETCHES || look == Look.WHOLE;
    var known = new Part[text.length()];
    if (seen.request() instanceof Request request) {
      request.index().find(text, look, picks(operation, index), (input, from, to) -> mark(known, sent(operation, text, input, from, to)));
      if (operation instanceof Query query) for (Part statement : query.statements(request.index().statements())) mark(known, statement);
    }
    Author rest = Author.UNKNOWN;
    if (seen.content() instanceof Content content) {
      Author author = content.author();
      if (content.text() != null) new Operand(plain(text, operation)).find(new Input(null, plain(content.text(), operation)), shared, (input, from, to) -> mark(known, new Part(author, from, to, input.text(), null)));
      // Content that cannot be shown cannot be searched either. What nobody else wrote came out of it.
      else rest = author;
    }
    if (readsCode) findCode(text, index, seen, (input, from, to) -> mark(known, new Part(Author.PROGRAM, from, to, input.text(), null)));

    if (readsCode && operation instanceof Query query && seen.request() instanceof Request request) readAround(parts(known, rest), known, query, request.index());
    List<Part> parts = parts(known, rest);
    // A script that nobody wrote shares words with every program. That does not make it partly the program's.
    boolean isNobodys = rest == Author.UNKNOWN && operation.isCode(index) && parts.stream().anyMatch(part -> part.author == Author.UNKNOWN)
        && parts.stream().allMatch(part -> part.author == Author.UNKNOWN || part.author == Author.PROGRAM && part.isWordOf(text));
    return isNobodys ? List.of(new Part(rest, 0, text.length(), null, null)) : parts;
  }

  /** All of {@code text}, for whoever does not ask who wrote it. */
  static Part all(String text) {
    return new Part(Author.UNKNOWN, 0, text.length(), null, null);
  }

  /** Java writes a path of Windows with other separators than everybody else. */
  private static String plain(String text, Operation operation) {
    return operation instanceof UseFile ? text.replace('\\', '/') : text;
  }

  private static Index.Picks picks(Operation operation, int index) {
    return (text, source, from, to) -> {
      var part = new Part(Author.OUTSIDE, from, to, source.text(), source.place());
      return !(source.isMessage() && part.isNoise(text)) && operation.mayBePicked(index, text, part);
    };
  }

  /** Whether this is a word by chance. Among the bytes of a picture some are letters, and a program divides a text at its blanks. */
  private boolean isNoise(String text) {
    return size() < Operand.STRETCH && known.length() < SURE
        && !isAnywhere(text, end -> (end == known.length() || known.charAt(end) <= ' ') && (end == size() || known.charAt(end - size() - 1) <= ' '));
  }

  /** What stands in {@code text} and was sent. Whoever wrote only the beginning of a word in a query did not write that word. */
  private static Part sent(Operation operation, String text, Input input, int from, int to) {
    boolean isCut = operation instanceof Query && to < text.length() && isWordCharacter(text.charAt(to));
    while (isCut && to > from && isWordCharacter(text.charAt(to - 1))) to--;
    return new Part(Author.OUTSIDE, from, to, input.text(), input.place());
  }

  private static List<Part> parts(Part[] known, Author rest) {
    var parts = new ArrayList<Part>();
    for (int from = 0, to; from < known.length; from = to) {
      to = from + 1;
      while (to < known.length && known[to] == known[from]) to++;
      Part whole = known[from];
      parts.add(whole == null
          ? new Part(rest, from, to, null, null)
          : new Part(whole.author, from, to, whole.known, whole.place));
    }
    return parts;
  }

  /**
   * Looks for a better explanation of the parts that decide something in a query: in everything that was sent together with
   * them. One that nobody finds an explanation for is enough to refuse the query, so that is the last one.
   */
  private static void readAround(List<Part> parts, Part[] known, Query query, Index sent) {
    Draft draft = null;
    var words = new Draft.Comparison(Tokens.of(query.text(), query.language()));
    for (Part part : parts) {
      if (part.author != Author.OUTSIDE || query.decidedBy(0, part) == null || query.isAll(query.text(), part)) continue;
      Part better = draft == null ? null : words.translation(draft, part);
      if (better == null) {
        for (Input input : sent.around(Index.fold(part.known))) {
          draft = new Draft(input);
          better = words.translation(draft, part);
          if (better != null) break;
        }
      }
      if (better == null) return;
      mark(known, better);
    }
  }

  /**
   * What speaks for itself in {@code text}, whatever longer text explains it as well: a client can send the whole statement
   * along with the value that changes it. There may be several parts for one stretch.
   */
  static List<Part> each(String text, int index, Observation seen) {
    var parts = new ArrayList<Part>();
    Look look = seen.operation().isCode(index) ? Look.VALUES : seen.operation().look(index);
    Operand.Found sent = (input, from, to) -> {
      parts.add(sent(seen.operation(), text, input, from, to));
    };
    String folded = Index.fold(text);
    seen.request().index().findEach(folded, look, picks(seen.operation(), index), sent);
    // Of a program and of a page more is compared, and a name stays a name.
    if (seen.operation() instanceof Query query) seen.request().index().findCleaned(folded, query, sent);
    else if (seen.operation().look(index) == Look.STRETCHES) seen.request().index().findCleaned(folded, null, sent);
    if (parts.isEmpty()) return parts;
    // Here too the program wrote what its own strings explain as well.
    var explained = new int[text.length()];
    findCode(text, index, seen, (input, from, to) -> {
      for (int i = from; i < to; i++) explained[i] = Math.max(explained[i], to - from);
    });
    var others = new ArrayList<Part>();
    for (Part part : parts) {
      for (int from = part.from, to; from < part.to; from = to + 1) {
        for (to = from; to < part.to && explained[to] < part.to - part.from; to++) {}
        if (from < to) others.add(new Part(part.author, from, to, part.known, part.place));
      }
    }
    return others;
  }

  /** Finds the strings in the program's code that stand in {@code text}. */
  private static void findCode(String text, int index, Observation seen, Operand.Found found) {
    var operand = new Operand(text);
    for (String literal : seen.operation().isWord(index) ? seen.runningLiterals() : seen.literals()) {
      if (seen.operation().mayComeFrom(index, literal)) operand.find(new Input(null, literal), false, found);
    }
  }

  private static void mark(Part[] known, Part part) {
    for (int i = part.from; i < part.to; ) {
      Part before = known[i];
      // Nothing that explains less stands anywhere between its ends.
      if (before != null && !part.explainsMoreThan(before)) i = before.to;
      else while (i < part.to && known[i] == before) known[i++] = part;
    }
  }

  private boolean explainsMoreThan(Part other) {
    return size() > other.size() || size() == other.size() && author == Author.PROGRAM;
  }

  int size() {
    return to - from;
  }

  /**
   * Whether this is a single word of {@code text}. Programs and requests share their words, so one that turns up in both
   * says nothing about who wrote what stands around it.
   */
  boolean isWordOf(String text) {
    if (known == null || text.charAt(from) == '-') return false;
    for (int i = from; i < to; i++) if (!isWordCharacter(text.charAt(i)) && text.charAt(i) != '-') return false;
    return true;
  }

  /**
   * Whether the author wrote a longer path that only begins like the one in {@code text}. Two files on one disk share
   * their first directories.
   */
  boolean isOfAnotherPath(String text) {
    return known != null && !isAnywhere(text, end -> Operand.separate(known, end));
  }

  /**
   * Whether the author wrote this part of {@code text} in one place where {@code test} holds for where it ends. One is
   * enough, because he may have written it in other places only to mislead us.
   */
  boolean isAnywhere(String text, IntPredicate test) {
    String piece = text.substring(from, to);
    for (int at = inKnown(piece, 0); at >= 0; at = inKnown(piece, at + 1)) if (test.test(at + piece.length())) return true;
    return false;
  }

  /** Whether the author wrote {@code words} in front of {@code piece}, with nothing but blanks, quotes and commas in between. */
  boolean isBehind(List<String> words, String piece) {
    return withoutSigns(known).contains(withoutSigns(String.join("", words) + piece));
  }

  private static String withoutSigns(String text) {
    return BETWEEN_WORDS.matcher(Index.fold(text)).replaceAll("");
  }

  /**
   * Whether the author only mentions these words of the command {@code text}, as people do in a sentence, between two others, or
   * as a script does that says in its first line who shall read it. A command of his may also begin like that one.
   * Whoever hands over a list of words hands over the one behind them too, with which the command goes on then, there or in its
   * argument {@code next}, and a program that takes one out of the list takes the first.
   */
  boolean isMentioned(String text, String next) {
    String words = text.substring(from, to).trim();
    if (!WORDS.matcher(words).matches()) return false;
    char blank = blank();
    for (int at = known.indexOf(words), end; at >= 0; at = known.indexOf(words, at + 1)) {
      if (!Operand.isApart(known, at, words.length()) || READ_BY.matcher(known).region(Math.max(0, at - 64), at).find()) continue;
      end = at + words.length();
      boolean isBehindAWord = at > 1 && isWordCharacter(known.charAt(at - 2)) && known.charAt(at - 1) == blank;
      if (!isBehindAWord && (at > 0 || !words.contains(" ")) || end + 1 >= known.length() || known.charAt(end) != blank) return false;
      int behind = end + 1;
      while (behind < known.length() && known.charAt(behind) > ' ' && known.charAt(behind) != blank && "\"<&".indexOf(known.charAt(behind)) < 0) behind++;
      String word = known.substring(end + 1, behind);
      if (Operand.standsIn(text, word, to) || Operand.standsIn(Index.fold(next), word, 0)) return false;
    }
    return true;
  }

  /**
   * Whether this is the name of a program in {@code text} by chance. Who chose the program brought its arguments too, and
   * {@code next} is the first one. In a sentence it stands right beside the name. When the name is a value by itself, the argument
   * is another one, wherever that stands.
   */
  boolean isByChance(String text, String next) {
    String piece = text.substring(from, to);
    if (known == null || next.isEmpty() || !isWordOf(text) && (!PROGRAM.matcher(piece).matches() || Places.climbs(piece))) return false;
    String word = Index.fold(next);
    int argument = known.indexOf(word);
    while (argument >= 0 && !isInKnown(word, argument)) argument = known.indexOf(word, argument + 1);
    char blank = blank();
    return argument < 0 || !isAnywhere(text, end -> isInKnown(piece, end - size()) && (!isInSentence(end - size(), end, blank) || isBeside(word, end - size(), end)));
  }

  /** What stands between the words of the author. An address and a form have no blanks as they are sent, and a plus sign for each. */
  private char blank() {
    return known.indexOf(' ') < 0 ? '+' : ' ';
  }

  /** Whether another word stands beside what is from {@code from} to {@code to} in the author's text, with a blank in between. */
  private boolean isInSentence(int from, int to, char blank) {
    if (from > 1 && known.charAt(from - 1) == blank && isWordCharacter(known.charAt(from - 2))) return true;
    int behind = to < known.length() && ",:;!?".indexOf(known.charAt(to)) >= 0 ? to + 1 : to;
    return behind + 1 < known.length() && known.charAt(behind) == blank && isWordCharacter(known.charAt(behind + 1));
  }

  /** Whether {@code word} stands beside what is from {@code from} to {@code to} in the author's text, with only signs in between. */
  private boolean isBeside(String word, int from, int to) {
    while (to < known.length() && !isWordCharacter(known.charAt(to)) && !isInKnown(word, to)) to++;
    while (from > 0 && !isWordCharacter(known.charAt(from - 1)) && !isInKnown(word, from - word.length())) from--;
    return isInKnown(word, to) || isInKnown(word, from - word.length());
  }

  /** Whether {@code word} stands there in the author's text, and not as a piece of a longer one. */
  private boolean isInKnown(String word, int at) {
    return known.regionMatches(at, word, 0, word.length()) && Operand.isWhole(known, at, word.length());
  }

  /** Whether nothing but space stands beside this in {@code text}. */
  boolean isAllOf(String text) {
    return text.substring(0, from).isBlank() && text.substring(to).isBlank();
  }

  /** Whether nothing but space stands beside this on its lines of {@code text}. */
  boolean isLinesOf(String text) {
    int end = text.charAt(to - 1) == '\n' ? to : text.indexOf('\n', to);
    return text.substring(text.lastIndexOf('\n', from - 1) + 1, from).isBlank() && text.substring(to, end == -1 ? text.length() : end).isBlank();
  }

  /** What is left of this part in the stretch from {@code from} to {@code to}, which begins at zero then. */
  Part within(int from, int to) {
    return new Part(author, Math.max(this.from, from) - from, Math.max(from, Math.min(this.to, to)) - from, known, place);
  }

  /** Where {@code piece} of an operation stands in the author's text from {@code from} on, or -1. */
  int inKnown(String piece, int from) {
    int at = known.indexOf(piece, from);
    return at >= 0 ? at : known.indexOf(Index.fold(piece), from);
  }

  /** Whether every request says this somewhere, so that the client chose nothing by it. */
  boolean isReturnAddress() {
    return Input.isReturnAddress(place);
  }

  boolean touches(int from, int to) {
    return from < this.to && this.from < to;
  }

  boolean covers(int from, int to) {
    return this.from <= from && to <= this.to;
  }

  /** Whether all that stands between the two places is a single word. */
  static boolean isWord(String text, int from, int to) {
    while (from < to && isWordCharacter(text.charAt(from))) from++;
    return from == to;
  }

  static boolean isWordCharacter(char c) {
    return c == '_' || Character.isLetterOrDigit(c);
  }
}
