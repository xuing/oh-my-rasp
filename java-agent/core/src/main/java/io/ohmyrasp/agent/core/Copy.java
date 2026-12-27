package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Index.Picks;
import io.ohmyrasp.agent.core.Operand.Found;
import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.IntStream;

/**
 * A program, ready to be laid beside what somebody sent. A product indents a script, puts it into a function of its own, fills in
 * places or writes it all anew, and somebody may have sent another version of it before. So blanks do not count, and what both have in
 * common stands in the same order in both.
 */
final class Copy {
  /**
   * A text without its blanks.
   *
   * @param places where each character of it stands in the text
   * @param lines where its lines begin and where the last one ends, in halves: between two characters, so that none stands there
   */
  private record Words(String text, String words, int[] places, int[] lines) {
    static Words of(String text) {
      var words = new StringBuilder(text.length());
      var lines = IntStream.builder().add(-1);
      for (int i = 0; i < text.length(); i++) {
        if (text.charAt(i) > ' ') words.append(text.charAt(i));
        else if (text.charAt(i) == '\n') lines.add(2 * words.length() - 1);
      }
      var places = new int[words.length()];
      for (int i = 0, size = 0; i < text.length(); i++) if (text.charAt(i) > ' ') places[size++] = i;
      return new Words(text, words.toString(), places, lines.add(2 * words.length() - 1).build().toArray());
    }

    /** The first character of the line in which number {@code at} stands. */
    int begin(int at) {
      return (lines[line(at) - 1] + 1) / 2;
    }

    /** The first character behind that line. */
    int end(int at) {
      return (lines[line(at)] + 1) / 2;
    }

    /** The number of the first line that begins behind number {@code at}. */
    private int line(int at) {
      return -1 - Arrays.binarySearch(lines, 2 * at);
    }

    /** Whether the character before number {@code at} and that one stand in the same word. */
    boolean isInWord(int at) {
      return at > 0 && at < places.length && places[at] == places[at - 1] + 1 && Part.isWordCharacter(words.charAt(at - 1)) && Part.isWordCharacter(words.charAt(at));
    }
  }

  /**
   * What both have in common.
   *
   * @param here where it begins in the program, and {@code there} in what was sent
   */
  private record Stretch(int here, int there, int size) {
    int end() {
      return here + size;
    }

    int endThere() {
      return there + size;
    }

    /** What is left of it between two others in both texts, or null when that says nothing. */
    Stretch between(Stretch before, Stretch behind) {
      int from = before == null ? 0 : Math.max(0, Math.max(before.end() - here, before.endThere() - there));
      int to = behind == null ? size : Math.min(size, Math.min(behind.here - here, behind.there - there));
      return to - from < Operand.STRETCH ? null : new Stretch(here + from, there + from, to - from);
    }
  }

  /** Lines of a program with so many characters in them are not in two texts by chance. */
  private static final int LONG = 1 << 6;

  private final Words program;
  private final Operand operand;
  /** Whether everything of a text stands there that is most of the program. Then what resembles that text tells nothing more. */
  private boolean isThere;

  Copy(String text) {
    program = Words.of(text);
    operand = new Operand(program.words);
  }


  /**
   * Finds what is almost all of {@code input}, whole lines that were copied out of it, and everything that belongs together when most
   * of the program came out of it.
   *
   * @param mayPick whether somebody may have picked what stands there out of the input
   */
  void find(Input input, Picks mayPick, Found found) {
    if (!operand.mayShareWords(input.text())) return;
    Words sent = Words.of(input.text());
    var common = new ArrayList<Stretch>();
    // Short ones count, too, when they stand between the others in both.
    operand.findShared(sent.words, Operand.STRETCH, (here, there, size) -> addWords(common, sent, here, there, size));
    operand.forget();
    int size = 0;
    TreeMap<Integer, Stretch> row = inOrder(sent, common);
    for (Stretch each : row.values()) {
      size += each.size;
      Stretch copied = Operand.isNearlyAll(each.size, sent.words.length()) ? each : linesOf(each, sent);
      if (copied != null) tell(input, copied, copied, false, sent, mayPick, found);
      isThere |= each.size == sent.words.length() && Operand.isMost(each.size, program.words.length());
    }
    boolean isMost = Operand.isMost(size, program.words.length());
    var together = new ArrayList<Stretch>();
    for (Stretch each : row.values()) {
      if (!together.isEmpty() && isApart(together.get(together.size() - 1), each, sent)) {
        find(input, together, isMost, sent, mayPick, found);
        together.clear();
      }
      together.add(each);
    }
    if (!together.isEmpty()) find(input, together, isMost, sent, mayPick, found);
  }

  /**
   * Adds a stretch without the words at its ends that go on in another way in what was sent. Whoever wrote {@code create()} did not
   * write {@code createIfNeeded()}. When his text begins or ends there, the program has added to his word, and when the program does,
   * it has cut that.
   */
  private void addWords(List<Stretch> common, Words sent, int here, int there, int size) {
    int from = here;
    int to = here + size;
    if (there > 0 && from > 0 && (program.isInWord(from) || sent.isInWord(there))) do from++; while (program.isInWord(from));
    boolean goesOn = there + size < sent.words.length() && to < program.words.length();
    if (goesOn && (program.isInWord(to) || sent.isInWord(there + size))) do to--; while (program.isInWord(to));
    if (to - from >= Operand.STRETCH) common.add(new Stretch(from, there + from - here, to - from));
  }

  /** The longest stretches, and of the others what stands between two of them in what was sent as well. */
  private TreeMap<Integer, Stretch> inOrder(Words sent, List<Stretch> common) {
    var row = new TreeMap<Integer, Stretch>();
    common.sort(Comparator.comparingInt(Stretch::size).reversed());
    var again = new Budget(Operand.AGAIN);
    for (Stretch each : common) {
      Map.Entry<Integer, Stretch> floor = row.floorEntry(each.here);
      Map.Entry<Integer, Stretch> higher = row.higherEntry(each.here);
      Stretch before = floor == null ? null : floor.getValue();
      Stretch behind = higher == null ? null : higher.getValue();
      Stretch free = each.between(before, behind);
      // He may have written the same once more behind that.
      if (free == null && before != null && again.allows(1)) {
        int there = sent.words.indexOf(program.words.substring(each.here, each.end()), before.endThere());
        again.spend((there == -1 ? sent.words.length() : there) - before.endThere());
        if (there != -1) free = new Stretch(each.here, there, each.size).between(before, behind);
      }
      if (free != null) row.put(free.here, free);
    }
    return row;
  }

  /**
   * The lines that are whole in both, or null when these are few, or when they do not close what they open. A program may take them
   * out of something that is written in a way that we do not know, and put them into a long script of its own.
   */
  private Stretch linesOf(Stretch each, Words sent) {
    int from = program.end(each.here - 1);
    int to = program.begin(each.end());
    int away = each.there - each.here;
    if (to - from < LONG || sent.begin(from + away) != from + away || sent.end(to + away - 1) != to + away) return null;
    int depth = 0;
    for (int i = from; i < to && depth >= 0; i++) depth += Tokens.bracket(program.words.charAt(i));
    return depth == 0 ? new Stretch(from, from + away, to - from) : null;
  }

  /** Whether a line of the program ends between the two, and none of what was sent. Then he did not write the one behind the other. */
  private boolean isApart(Stretch before, Stretch behind, Words sent) {
    // Many lines end alike, with a bracket. Then what follows begins with the end of one line in the program, and of another one in what was sent.
    int rest = program.end(behind.here) - behind.here;
    if (rest >= behind.size) rest = 0;
    return program.end(before.end() - 1) <= behind.here && sent.end(before.endThere() - 1) > behind.there + rest;
  }

  private void find(Input input, List<Stretch> together, boolean isMost, Words sent, Picks mayPick, Found found) {
    // At both ends there may be a line of the program into which it wrote a value of his. That line is none of his script.
    while (together.size() > 1 && isValue(together.get(0), null, together.get(1))) together.remove(0);
    for (int last = together.size() - 1; last > 0 && isValue(together.get(last), together.get(last - 1), null); last--) together.remove(last);
    Stretch first = together.get(0);
    Stretch last = together.get(together.size() - 1);
    int size = 0;
    for (Stretch each : together) size += each.size;
    int width = last.end() - first.here;
    // A message names many things, and a short script soon holds two of them.
    if (!Operand.isMost(size, width) || !Operand.isMost(width, last.endThere() - first.there)) return;
    if (isMost || Operand.isNearlyAll(size, sent.words.length())) tell(input, first, last, isMost && !isThere, sent, mayPick, found);
  }

  /** Whether the program's own words stand on both sides of the stretch in its line. */
  private boolean isValue(Stretch stretch, Stretch before, Stretch behind) {
    int from = program.begin(stretch.here);
    int to = program.end(stretch.here);
    return stretch.here > from && stretch.end() < to && (before == null || before.end() <= from) && (behind == null || behind.here >= to);
  }


  /** @param isVersion whether he wrote most of the program. Then a line in which both begin or end is his, although he has changed it */
  private void tell(Input input, Stretch first, Stretch last, boolean isVersion, Words sent, Picks mayPick, Found found) {
    int from = program.places[first.here];
    int to = program.places[last.end() - 1] + 1;
    if (!mayPick.test(program.text, input, from, to)) return;
    // A line of the program may end with the same sign as what stands in front of his script.
    int rest = program.end(first.here) - first.here;
    if (first.here > program.begin(first.here) && rest < Operand.STRETCH) from = program.places[first.here + rest];
    int begin = program.begin(first.here);
    int end = program.end(last.end() - 1);
    if (isVersion && last.end() > program.end(first.here) && sent.begin(first.there) < first.there) from = program.places[begin];
    if (isVersion && first.here < program.begin(last.end() - 1) && sent.end(last.endThere() - 1) > last.endThere()) to = program.places[end - 1] + 1;
    found.at(input, from, to);
  }
}
