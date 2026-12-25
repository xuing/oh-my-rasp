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

  static CallStack walk() {
    var frames = new ArrayList<Frame>(32);
    var code = new ArrayList<Code>(32);
    Platform.get().callers((type, name, method) -> {
      // The first calls are ours, and the one that has us work with our own permissions.
      if (name.startsWith("io.ohmyrasp.agent.") || frames.isEmpty() && name.equals("java.security.AccessController")) return true;
      Code here = Code.of(type);
      frames.add(new Frame(name, method, here.kind));
      code.add(here);
      return frames.size() < DEPTH;
    });
    int script = 0;
    while (script < code.size() && (code.get(script).kind != Frame.Kind.GENERATED || !code.get(script).isScript())) script++;
    if (script < code.size()) countLibraryAsPlatform(frames, code, script);
    return new CallStack(frames, code);
  }

  /** Whether this thread is loading a class. */
  static boolean isLoading() {
    boolean[] found = {false};
    Platform.get().callers((type, name, method) -> !(found[0] = method.equals("loadClass") && (type == null || ClassLoader.class.isAssignableFrom(type))));
    return found[0];
  }

  /** Whether a type whose name has both of these parts is at work. */
  static boolean has(String part, String other) {
    boolean[] found = {false};
    Platform.get().callers((type, name, method) -> !(found[0] = name.contains(part) && name.contains(other)));
    return found[0];
  }

  /** What the platform is to Java code, the library of its language is to a script. What it does was asked for by the script. */
  private static void countLibraryAsPlatform(List<Frame> frames, List<Code> code, int script) {
    for (int i = 0; i < script; i++) {
      Frame frame = frames.get(i);
      if (code.get(i).isLibraryOf(code.get(script))) frames.set(i, new Frame(frame.type(), frame.method(), Frame.Kind.PLATFORM));
    }
  }

  Code codeOf(Frame frame) {
    for (int i = 0; i < frames.size(); i++) if (frames.get(i) == frame) return code.get(i);
    throw new IllegalArgumentException(frame.toString());
  }
}
