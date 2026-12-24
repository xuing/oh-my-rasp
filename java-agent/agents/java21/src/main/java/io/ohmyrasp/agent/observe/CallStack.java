package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Frame;
import java.lang.StackWalker.Option;
import java.lang.StackWalker.StackFrame;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

/**
 * The calls that led to an operation, without our own.
 *
 * @param frames what the judgement needs to know of each, innermost first
 * @param code the code of each
 */
record CallStack(List<Frame> frames, List<Code> code) {
  private static final StackWalker WALKER = StackWalker.getInstance(Set.of(Option.RETAIN_CLASS_REFERENCE, Option.SHOW_HIDDEN_FRAMES));
  private static final Function<Stream<StackFrame>, CallStack> READ = CallStack::read;
  private static final int DEPTH = 128;

  static CallStack walk() {
    return WALKER.walk(READ);
  }

  private static CallStack read(Stream<StackFrame> stream) {
    var frames = new ArrayList<Frame>(32);
    var code = new ArrayList<Code>(32);
    for (Iterator<StackFrame> left = stream.iterator(); left.hasNext() && frames.size() < DEPTH; ) {
      StackFrame frame = left.next();
      Class<?> type = frame.getDeclaringClass();
      String name = type.getName();
      if (name.startsWith("io.ohmyrasp.agent.") || frames.isEmpty() && name.equals("java.security.AccessController")) continue;
      Code here = Code.of(type);
      frames.add(new Frame(name, frame.getMethodName(), here.kind));
      code.add(here);
    }
    return new CallStack(frames, code);
  }

  Code codeOf(Frame frame) {
    for (int i = 0; i < frames.size(); i++) if (frames.get(i) == frame) return code.get(i);
    throw new IllegalArgumentException(frame.toString());
  }
}
