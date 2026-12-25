package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayList;
import java.util.List;

/**
 * A stretch of an operation's text with one author.
 *
 * @param known the author's text that this stretch was found in, or null when the author is unknown. What was sent is in one
 *     case there.
 * @param place where that text came from, or null
 */
public record Part(Author author, int from, int to, String known, String place) {

  /**
   * Splits {@code text}, which is text number {@code index} of the operation, by author. Every character belongs to the
   * longest known text that covers it, because a long match is a better explanation than a short one. When the program and
   * someone else explain a character equally well, the program wrote it: a request that says {@code sh} did not write the
   * {@code sh} in the program's own code.
   *
   * <p>A client can send more than one explanation, and a long harmless one with the attack. So a part that was sent
   * somewhere else is a part of its own, although a longer one covers it.
   *
   * @param readsCode whether to look at the strings in the program's code
   */
  static List<Part> split(String text, int index, Observation seen, boolean readsCode) {
    Operation operation = seen.operation();
    boolean shared = operation.isRare();
    var known = new Part[text.length()];
    var beside = new ArrayList<Part>();
    if (seen.request() instanceof Request request) {
      request.index().find(text, shared, (part, isBeside) -> {
        mark(known, part);
        if (isBeside) beside.add(part);
      });
    }
    var operand = new Operand(text);
    Author rest = Author.UNKNOWN;
    if (seen.content() instanceof Content content) {
      Author author = content.author();
      if (content.text() != null) operand.find(new Input(null, content.text()), shared, (input, from, to) -> mark(known, new Part(author, from, to, input.text(), null)));
      // Content that cannot be shown cannot be searched either. What nobody else wrote came out of it.
      else rest = author;
    }
    var program = new int[text.length()]; // how long the longest of its texts is that explains a character
    Iterable<String> literals = !readsCode ? List.of() : operation.isWord(index) ? seen.runningLiterals() : seen.literals();
    for (String literal : literals) {
      if (operation.mayComeFrom(index, literal)) {
        operand.find(new Input(null, literal), false, (input, from, to) -> {
          mark(known, new Part(Author.PROGRAM, from, to, literal, null));
          for (int i = from; i < to; i++) program[i] = Math.max(program[i], to - from);
        });
      }
    }

    var parts = new ArrayList<Part>();
    for (int from = 0, to; from < text.length(); from = to) {
      to = from + 1;
      while (to < text.length() && known[to] == known[from]) to++;
      Part whole = known[from];
      parts.add(whole == null
          ? new Part(rest, from, to, null, null)
          : new Part(whole.author, from, to, whole.known, whole.place));
    }
    for (Part part : beside) {
      for (int from = part.from, to; from < part.to; from = to + 1) {
        for (to = from; to < part.to && program[to] < part.size(); to++) {}
        if (from < to) parts.add(new Part(part.author, from, to, part.known, part.place));
      }
    }
    return parts;
  }

  /** Return addresses explain only what nothing else does. Otherwise a client could hide its choice behind one. */
  private static void mark(Part[] known, Part part) {
    boolean weak = part.isReturnAddress();
    Part last = null;
    boolean better = false;
    for (int i = part.from; i < part.to; i++) {
      Part before = known[i];
      if (before == null) {
        known[i] = part;
        continue;
      }
      if (before != last) {
        last = before;
        boolean longer = part.size() > before.size() || part.size() == before.size() && part.author == Author.PROGRAM;
        better = weak == before.isReturnAddress() ? longer : !weak;
      }
      if (better) known[i] = part;
    }
  }

  private int size() {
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
    if (known == null) return false;
    String piece = text.substring(from, to);
    for (int at = inKnown(piece, 0); at >= 0; at = inKnown(piece, at + 1)) {
      if (Operand.separate(known, at + piece.length())) return false;
    }
    return true;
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

  static boolean isWordCharacter(char c) {
    return c == '_' || Character.isLetterOrDigit(c);
  }
}
