package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Something a Java program is about to do to the world outside its own memory. The list is short and closed, because the
 * platform offers no other ways. Each operation says which texts it consists of and what a part of such a text decides.
 */
public sealed interface Operation permits Start, Query, Evaluate, UseFile, Connect, Load, Include, Database, Create, Assign, Serve, Resolve, Show {

  /** The texts that say what to do. */
  List<String> texts();

  /** What somebody decides who chooses the operation itself, or null when that is harmless. */
  default Choice whole() {
    return null;
  }

  /** What somebody gets for whom the program does this, whatever he wrote, or null when it depends on what he wrote. */
  default Choice given() {
    return null;
  }

  /** What {@code part} of text number {@code index} decides, or null when it only fills in a value. */
  Choice decidedBy(int index, Part part);

  /**
   * The same for somebody whom this thread does not serve, so that it may be doing this for somebody else.
   *
   * @param bringsFile whether he may have sent a file
   */
  default Choice decidedElsewhere(int index, Part part, boolean bringsFile) {
    return decidedBy(index, part);
  }

  /** Whether text number {@code index} may have been taken from {@code literal}, a string in the program's code. */
  default boolean mayComeFrom(int index, String literal) {
    return true;
  }

  /**
   * Whether the program may have picked this part of text number {@code index} out of something longer that somebody sent, as it
   * does when it splits a list. It has to say something by itself. One word in a language does not when there is more, because
   * most programs and people use the same ones, and neither do the signs beside it. Nor does a directory that the file is in.
   */
  default boolean mayBePicked(int index, String text, Part part) {
    if (part.covers(0, text.length())) return true;
    return isCode(index) ? Written.countWords(text, part.from(), part.to()) > 1 : !Places.isAbove(text, part.from(), part.to());
  }

  /**
   * Whether text number {@code index} is one word that says by itself what happens. A word such as {@code id} is in the code
   * of most programs, so it counts as the program's own only when a method that is running holds it.
   */
  default boolean isWord(int index) {
    return false;
  }

  /**
   * Whether text number {@code index} is written in a language, so that somebody may hand in all of it. What stands in there is
   * then only a piece of what he said. The others name something: a file, a place, a type, a program.
   */
  default boolean isCode(int index) {
    return false;
  }

  /** Whether the author of {@code part} says all there is to say in {@code text}, and the program at most adds something around it. */
  default boolean isAll(String text, Part part) {
    return part.covers(0, text.length());
  }

  /**
   * Whether the author of {@code part} asks for something by it, even when the program does the same without being asked.
   * Somebody may only have used the same words. But most operations do not say all that happens, such as who gets to see the file.
   */
  default boolean isAsked(Part part) {
    return true;
  }

  /** Whether it can be seen at once, without looking at who wrote what, that nobody decided anything here. */
  default boolean isHarmless(Request request) {
    return false;
  }

  /** Whether nobody but an attacker does this, whoever seems to have written it. */
  default boolean isKnownAttack() {
    return false;
  }

  /** Whether it matters so much that a person should look at it when nobody can say who chose it. */
  default boolean isGrave() {
    Choice whole = whole();
    return whole != null && whole.when(Author.UNKNOWN) != Action.ALLOW;
  }

  /**
   * Whether it is worth comparing with everything that came in lately, and not only with what this thread is busy with.
   * Without that, work done in another thread has no author.
   */
  default boolean isTelling() {
    return true;
  }

  /**
   * Whether programs are told of it long before they do it. A command, an address or a file stands in the settings, and is
   * used when a timer or somebody else's request comes.
   */
  default boolean isKept() {
    return false;
  }

  /**
   * What an operation has in common with those that differ from it only in values nobody can do harm with. When nobody
   * decided anything in one of them, nobody did in the others.
   */
  default Object shape() {
    return this;
  }

  /** What to look for in a text of an operation, to tell what others wrote there. */
  enum Look {
    /** What was sent as such, or most of it. Two programs in one language have pieces in common, whoever wrote them. */
    VALUES,
    /** Pieces of it as well, which a program gets when it splits a list. */
    PIECES,
    /** Any stretch that both have in common as well. That finds text the program cut or decoded in part, and costs more. */
    STRETCHES,
    /** Such stretches, and no piece by itself. Whoever asks about code sends pieces that are in the code of others, too. */
    WHOLE
  }

  /** What to look for in text number {@code index}. Operations that are done all the time leave out the last. */
  default Look look(int index) {
    return Look.STRETCHES;
  }
}
