package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import java.util.List;

/**
 * What is being interpreted in this thread. An interpreter reports its text when it starts; that it is still at work
 * shows on the stack, so nobody has to report the end.
 */
public final class Contents {
  private static final Content OBJECTS = new Content(Content.Kind.OBJECTS, null);
  private static final ThreadLocal<Contents> BEGUN = new ThreadLocal<>();

  private final Content.Kind kind;
  private final Object source;
  private final String type;
  private final String method;
  private final Contents outer;

  private Contents(Content.Kind kind, Object source, Frame interpreter, Contents outer) {
    this.kind = kind;
    this.source = source;
    this.type = interpreter.type();
    this.method = interpreter.method();
    this.outer = outer;
  }

  /** The interpreter whose method calls this starts to interpret {@code source}: a text, or an object that shows its text. */
  static void begin(Content.Kind kind, Object source) {
    List<Frame> stack = CallStack.walk().frames();
    for (Frame frame : stack) {
      if (frame.kind() == Frame.Kind.PLATFORM) continue;
      Contents outer = BEGUN.get();
      while (outer != null && !outer.isOn(stack)) outer = outer.outer;
      BEGUN.set(new Contents(kind, source, frame, outer));
      return;
    }
  }

  /** The innermost content whose interpreter is on the stack, or null. */
  static Content on(CallStack stack) {
    List<Frame> frames = stack.frames();
    Contents begun = BEGUN.get();
    while (begun != null && !begun.isOn(frames)) begun = begun.outer;
    if (begun != null) return new Content(begun.kind, String.valueOf(begun.source));
    for (Frame frame : frames) if (rebuildsObjects(frame)) return OBJECTS;
    return null;
  }

  private boolean isOn(List<Frame> stack) {
    for (Frame frame : stack) if (frame.type().equals(type) && frame.method().equals(method)) return true;
    return false;
  }

  private static boolean rebuildsObjects(Frame frame) {
    return frame.type().equals("java.io.ObjectInputStream") && frame.method().startsWith("read") || frame.type().equals("java.beans.XMLDecoder");
  }
}
