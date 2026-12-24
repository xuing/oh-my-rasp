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
    return new CallStack(frames, code);
  }

  Code codeOf(Frame frame) {
    for (int i = 0; i < frames.size(); i++) if (frames.get(i) == frame) return code.get(i);
    throw new IllegalArgumentException(frame.toString());
  }
}
