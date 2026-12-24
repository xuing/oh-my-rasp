package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import java.util.List;

/**
 * What is being interpreted in this thread. An interpreter reports its text when it starts; that it is still at work
 * shows on the stack, so nobody has to report the end.
 */
public final class Contents {
  private static final Content OBJECTS = new Content(Content.Kind.OBJECTS, null, false);
  private static final Content OBJECTS_SENT = new Content(Content.Kind.OBJECTS, null, true);
  private static final Content SCRIPT = new Content(Content.Kind.SCRIPT, null, false);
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

  /**
   * The interpreter whose method calls this starts to interpret {@code source}: a text, or an object that shows its text.
   * Objects are reported only when the request brought them; others show on the stack by themselves.
   */
  static void begin(Content.Kind kind, Object source) {
    List<Frame> stack = CallStack.walk().frames();
    for (Frame frame : stack) {
      if (frame.kind() == Frame.Kind.PLATFORM) continue;
      Contents outer = BEGUN.get();
      while (outer != null && outer.positionOn(stack) < 0) outer = outer.outer;
      BEGUN.set(new Contents(kind, source, frame, outer));
      return;
    }
  }

  /**
   * The innermost content whose interpreter is on the stack, or null.
   *
   * @param request the request being served, or null
   */
  static Content on(CallStack stack, Inputs request) {
    List<Frame> frames = stack.frames();
    Contents begun = BEGUN.get();
    while (begun != null && begun.positionOn(frames) < 0) begun = begun.outer;
    int end = begun == null ? frames.size() : begun.positionOn(frames);
    boolean script = false;
    for (int i = 0; i < end; i++) {
      if (rebuildsObjects(frames.get(i))) return begun != null && begun.kind == Content.Kind.OBJECTS ? OBJECTS_SENT : OBJECTS;
      script |= stack.code().get(i).isScript();
    }
    if (begun != null && begun.kind == Content.Kind.OBJECTS) return OBJECTS_SENT;
    if (begun == null || script && begun.kind != Content.Kind.SCRIPT) return script ? SCRIPT : null;
    String text = textOf(begun.source);
    return new Content(begun.kind, text, request != null && !text.isBlank() && request.brought(text.trim()));
  }

  /** What an object says that stands for its text: the environment in which FreeMarker runs a template, a parsed expression. */
  private static final String[] SHOWING_TEXT = {"getMainTemplate", "getTemplate", "getExpressionString"};

  private static String textOf(Object source) {
    if (source instanceof String text) return text;
    for (String question : SHOWING_TEXT) if (Ask.of(source, question) instanceof Object shown) return shown.toString();
    return source.toString();
  }

  private int positionOn(List<Frame> stack) {
    for (int i = 0; i < stack.size(); i++) {
      if (stack.get(i).type().equals(type) && stack.get(i).method().equals(method)) return i;
    }
    return -1;
  }

  private static boolean rebuildsObjects(Frame frame) {
    return frame.type().equals("java.io.ObjectInputStream") && frame.method().startsWith("read") || frame.type().equals("java.beans.XMLDecoder");
  }
}
