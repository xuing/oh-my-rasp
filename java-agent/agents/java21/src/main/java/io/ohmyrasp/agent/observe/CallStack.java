package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.platform.Platform;
import java.util.ArrayList;
import java.util.List;

/**
 * The calls that led to an operation, without our own.
 *
 * @param frames what the judgement needs to know of each, innermost first
 * @param code the code of each
 */
record CallStack(List<Frame> frames, List<Code> code) {
  private static final int DEPTH = 128;

  /** One of them as the platform tells it. */
  private record Call(Class<?> type, String name, Object call) {
    String method() {
      return Platform.get().methodOf(call);
    }
  }

  /** The same before anybody asks what the code of a class says. That may take a lock, and a thread that loads a class holds some. */
  static final class Walk {
    private final List<Call> calls = new ArrayList<>(32);

    Walk() {
      Platform.get().callers((type, name, call) -> {
        // The first calls are ours, and the one that has us work with our own permissions.
        if (!name.startsWith("io.ohmyrasp.agent.") && (!calls.isEmpty() || !name.equals("java.security.AccessController"))) calls.add(new Call(type, name, call));
        return calls.size() < DEPTH;
      });
    }

    /** Whether this thread is loading a class. */
    boolean isLoading() {
      for (Call each : calls) if ((each.type == null || ClassLoader.class.isAssignableFrom(each.type)) && each.method().equals("loadClass")) return true;
      return false;
    }

    CallStack stack() {
      var frames = new ArrayList<Frame>(calls.size());
      var code = new ArrayList<Code>(calls.size());
      for (Call each : calls) {
        Code here = Code.of(each.type);
        frames.add(new Frame(each.name, each::method, here.kind));
        code.add(here);
      }
      int script = 0;
      while (script < code.size() && (code.get(script).kind != Frame.Kind.GENERATED || !code.get(script).isScript())) script++;
      if (script < code.size()) countLibraryAsPlatform(frames, code, script);
      return new CallStack(frames, code);
    }
  }

  static CallStack walk() {
    return new Walk().stack();
  }

  /** Whether a type whose name has both of these parts is at work. */
  static boolean has(String part, String other) {
    boolean[] found = {false};
    Platform.get().callers((type, name, call) -> !(found[0] = name.contains(part) && name.contains(other)));
    return found[0];
  }

  /** What the platform is to Java code, the library of its language is to a script. What it does was asked for by the script. */
  private static void countLibraryAsPlatform(List<Frame> frames, List<Code> code, int script) {
    for (int i = 0; i < script; i++) {
      Frame frame = frames.get(i);
      if (code.get(i).isLibraryOf(code.get(script))) frames.set(i, new Frame(frame.type(), frame.name(), Frame.Kind.PLATFORM));
    }
  }

  Code codeOf(Frame frame) {
    for (int i = 0; i < frames.size(); i++) if (frames.get(i) == frame) return code.get(i);
    throw new IllegalArgumentException(frame.toString());
  }
}
