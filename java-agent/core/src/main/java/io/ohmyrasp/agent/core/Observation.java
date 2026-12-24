package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * One operation that is about to happen, with everything we know about where it came from. The agent builds it from a
 * running program, a test from a file; the judgement cannot tell the difference. The agent works out a fact only when
 * it is asked for, because most operations are settled without the expensive ones.
 */
public interface Observation {
  Operation operation();

  /** The calls that led here, innermost first. */
  List<Frame> stack();

  /** The request being served, or null. */
  Request request();

  /** What is being interpreted right now, or null when we know of nothing. */
  Content content();

  /** The strings written in the code that is on the stack. */
  Iterable<String> literals();

  /** An observation whose facts are all known already. */
  record Known(Operation operation, List<Frame> stack, Request request, Content content, List<String> literals)
      implements Observation {}
}
