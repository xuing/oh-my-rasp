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
 * The calls that led to an operation.
 *
 * @param frames what the judgement needs to know of each, innermost first
 * @param code the code of each
 */
record CallStack(List<Frame> frames, List<Code> code) {
  private static final StackWalker WALKER = StackWalker.getInstance(Set.of(Option.RETAIN_CLASS_REFERENCE, Option.SHOW_HIDDEN_FRAMES));
  private static final Function<Stream<StackFrame>, CallStack> READ = CallStack::read;
  private static final int DEPTH = 96;

  static CallStack walk() {
    return WALKER.walk(READ);
  }

  private static CallStack read(Stream<StackFrame> stream) {
    var frames = new ArrayList<Frame>(32);
    var code = new ArrayList<Code>(32);
    StackFrame reached = null; // the platform method that the next frame called
    boolean reflected = false; // it was called by reflection
    boolean unnamed = false;   // and no frame above it has named it yet
    boolean settled = false;   // some code of the program answered for it
    for (Iterator<StackFrame> left = stream.iterator(); left.hasNext() && frames.size() < DEPTH; ) {
      StackFrame frame = left.next();
      Class<?> type = frame.getDeclaringClass();
      String name = type.getName();
      if (name.startsWith("io.ohmyrasp.agent.")) continue;
      if (isProxy(name)) continue;
      if (reached != null && isReflection(name)) {
        reflected = true;
        continue;
      }
      Code here = Code.of(type);
      boolean platform = here.kind == Frame.Kind.PLATFORM;
      boolean names;
      if (reached == null || settled || !reflected || platform && !unnamed && !runsData(name)) names = true;
      else names = here.spells(reached.getClassName(), reached.getMethodName());
      frames.add(new Frame(name, frame.getMethodName(), here.kind, names));
      code.add(here);
      if (!names) unnamed = true;
      else if (!platform) settled = true;
      else if (!settled) {
        reached = frame;
        reflected = false;
        unnamed = false;
      }
    }
    return new CallStack(frames, code);
  }

  /** The machinery that calls a method it was given. It answers for nobody. */
  private static boolean isReflection(String type) {
    return type.startsWith("java.lang.reflect.") || type.startsWith("java.lang.invoke.") || type.startsWith("jdk.internal.reflect.")
        || type.startsWith("sun.reflect.") || type.equals("java.lang.Class");
  }

  /** A class the platform made to pass calls of an interface on. Whoever called it named the interface's method. */
  private static boolean isProxy(String type) {
    return type.startsWith("jdk.proxy") || type.startsWith("com.sun.proxy.$Proxy");
  }

  /** Classes of the platform that call what data names. What any other class of the platform calls is the platform's own affair. */
  private static boolean runsData(String type) {
    return type.startsWith("java.beans.") || type.startsWith("com.sun.beans.") || type.startsWith("java.io.ObjectInputStream")
        || type.startsWith("java.io.ObjectStreamClass") || type.startsWith("com.sun.org.apache.xalan.internal.") || type.startsWith("jdk.nashorn.");
  }
}
