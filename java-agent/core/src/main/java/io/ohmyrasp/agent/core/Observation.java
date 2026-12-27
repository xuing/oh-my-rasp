package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Set;

/**
 * One operation that is about to happen, with everything we know about where it came from. The agent builds it from a
 * running program, a test from a file; the judgement cannot tell the difference. The agent works out a fact only when
 * it is asked for, because most operations are settled without the expensive ones.
 */
public interface Observation {
  Operation operation();

  /** The calls that led here, innermost first. */
  List<Frame> stack();

  /**
   * Whether the code of {@code caller} holds the name of the method {@code called} as text, together with its class.
   * Code that calls a method by reflection needs that text, unless something else told it the name.
   */
  boolean holdsNameOf(Frame called, Frame caller);

  /** The request being served, or null. */
  Request request();

  /** What is being interpreted right now, or null when we know of nothing. */
  Content content();

  /** Whether the program does the same without being asked, too: it asked this before, started this, went there or was told to. */
  boolean isUsual();

  /** Whether the program did the same before, but for values nobody can do harm with, and nobody from outside had decided anything. */
  default boolean isRoutine() {
    return false;
  }

  /**
   * Whether the file came with the same message as an application or as code that runs here. Its pages and its libraries can do
   * no more than the rest of it, and that was judged when it came.
   */
  boolean isBrought();

  /** The strings written in the code that is on the stack. */
  Iterable<String> literals();

  /** Those of them that stand in the methods which are running. */
  Iterable<String> runningLiterals();

  /**
   * An observation whose facts are all known already.
   *
   * @param silent the calls whose caller does not hold the name, each as {@link #call} writes it
   */
  record Known(Operation operation, List<Frame> stack, Set<String> silent, Request request, Content content, List<String> literals,
      List<String> runningLiterals, boolean isUsual, boolean isBrought) implements Observation {
    public Known(Operation operation, List<Frame> stack, Set<String> silent, Request request, Content content, List<String> literals,
        List<String> runningLiterals, boolean isUsual) {
      this(operation, stack, silent, request, content, literals, runningLiterals, isUsual, false);
    }

    @Override
    public boolean holdsNameOf(Frame called, Frame caller) {
      return !silent.contains(call(called, caller));
    }

    public static String call(Frame called, Frame caller) {
      return caller.type() + " > " + called;
    }
  }
}
