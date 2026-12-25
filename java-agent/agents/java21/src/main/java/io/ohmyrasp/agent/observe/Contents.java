package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.util.WeakOwners;
import java.util.List;
import java.util.Set;
import org.objectweb.asm.ClassReader;

/**
 * What is being interpreted in this thread. An interpreter reports its text when it starts; that it is still at work
 * shows on the stack, so nobody has to report the end. A script may also be compiled now and run later, by a trigger or a
 * schedule. The engines make a class loader for each script, and by that we know its classes again.
 */
public final class Contents {
  private static final Content OBJECTS = new Content(Content.Kind.OBJECTS, null, false);
  private static final Content OBJECTS_SENT = new Content(Content.Kind.OBJECTS, null, true);
  private static final Content SCRIPT = new Content(Content.Kind.SCRIPT, null, false);
  private static final ThreadLocal<Contents> BEGUN = new ThreadLocal<>();
  /** The scripts that somebody outside sent, by the class loader that holds their classes. */
  private static final WeakOwners<Content> COMPILED = new WeakOwners<>();

  private final Content.Kind kind;
  private final Object source;
  /** What was asked of the program when this began, or null. */
  private final Sent request;
  private final String type;
  private final String method;
  private final Contents outer;

  private Contents(Content.Kind kind, Object source, Sent request, Frame interpreter, Contents outer) {
    this.kind = kind;
    this.source = source;
    this.request = request;
    this.type = interpreter.type();
    this.method = interpreter.method();
    this.outer = outer;
  }

  /**
   * The interpreter whose method calls this starts to interpret {@code source}: a text, or an object that shows its text.
   * Objects are reported only when the request brought them; others show on the stack by themselves.
   */
  static void begin(Content.Kind kind, Object source, Sent request) {
    List<Frame> stack = CallStack.walk().frames();
    int caller = callerOn(stack);
    if (caller == stack.size()) return;
    Contents outer = BEGUN.get();
    while (outer != null && outer.positionOn(stack, 0) < 0) outer = outer.outer;
    BEGUN.set(new Contents(kind, source, request, stack.get(caller), outer));
  }

  /** The request that this thread served is answered. What was interpreted for it is over. */
  static void forget() {
    Contents begun = BEGUN.get();
    if (begun == null) return;
    List<Frame> stack = CallStack.walk().frames();
    while (begun != null && begun.positionOn(stack, 0) < 0) begun = begun.outer;
    if (begun == null) BEGUN.remove();
    else BEGUN.set(begun);
  }

  /** Whether the interpreter whose method calls this got {@code text} from another one that is at work on it. */
  static boolean isHandedOn(String text) {
    Contents begun = BEGUN.get();
    if (begun == null || !text.equals(begun.source)) return false;
    List<Frame> stack = CallStack.walk().frames();
    return begun.positionOn(stack, callerOn(stack) + 1) >= 0;
  }

  /** Where the interpreter is that called us. Some of them are called through the platform. */
  private static int callerOn(List<Frame> stack) {
    int at = 0;
    while (at < stack.size() && stack.get(at).kind() == Frame.Kind.PLATFORM) at++;
    return at;
  }

  /**
   * The innermost content whose interpreter is on the stack, or null.
   *
   * @param request the request being served, or null
   */
  static Content on(CallStack stack, Sent request) {
    List<Frame> frames = stack.frames();
    Contents begun = BEGUN.get();
    while (begun != null && begun.positionOn(frames, 0) < 0) begun = begun.outer;
    int end = begun == null ? frames.size() : begun.positionOn(frames, 0);
    boolean script = false;
    for (int i = 0; i < end; i++) {
      if (rebuildsObjects(frames.get(i))) return begun != null && begun.kind == Content.Kind.OBJECTS ? OBJECTS_SENT : OBJECTS;
      Code code = stack.code().get(i);
      if (!code.isScript()) continue;
      if (code.compiled != null) return code.compiled;
      script = true;
    }
    if (begun != null && begun.kind == Content.Kind.OBJECTS) return OBJECTS_SENT;
    if (begun == null || script && begun.kind != Content.Kind.SCRIPT) return script ? SCRIPT : null;
    return begun.content(request);
  }

  /** What is interpreted here, for {@code request} or for the one that was served when it began. */
  private Content content(Sent now) {
    String text = textOf(source);
    if (text.isBlank()) return new Content(kind, text, false);
    if (request != null && request.brought(text.trim())) return new Content(kind, text, true, request.caller());
    if (now != null && now != request && now.brought(text.trim())) return new Content(kind, text, true, now.caller());
    return new Content(kind, text, false);
  }

  /** The names of what a compiled script extends or implements, as class files write them. */
  private static final Set<String> SCRIPTS = Set.of("groovy/lang/Script", "groovy/lang/GroovyObject", "org/mozilla/javascript/Script",
      "org/openjdk/nashorn/internal/scripts/JS", "jdk/nashorn/internal/scripts/JS");

  /** A class is being defined in this thread. This runs inside its loader, so it only looks at names. */
  public static void defined(ClassLoader loader, byte[] file) {
    Contents innermost = BEGUN.get();
    if (loader == null || innermost == null || COMPILED.get(loader) != null || !isScript(file)) return;
    Platform.get().callers((type, name, method) -> {
      for (Contents begun = innermost; begun != null; begun = begun.outer) {
        if (!begun.type.equals(name) || !begun.method.equals(method)) continue;
        Content content = begun.kind == Content.Kind.SCRIPT ? begun.content(null) : SCRIPT;
        if (content.outside()) COMPILED.putIfAbsent(loader, content);
        return false;
      }
      return true;
    });
  }

  private static boolean isScript(byte[] file) {
    var header = new ClassReader(file);
    if (SCRIPTS.contains(header.getSuperName())) return true;
    for (String type : header.getInterfaces()) if (SCRIPTS.contains(type)) return true;
    return false;
  }

  /** The script from outside that {@code type} belongs to if it is one, or null. */
  static Content compiled(Class<?> type) {
    ClassLoader loader = type.getClassLoader();
    return loader == null ? null : COMPILED.get(loader);
  }

  /** What an object says that stands for its text: the environment in which FreeMarker runs a template, a parsed expression. */
  private static final String[] SHOWING_TEXT = {"getMainTemplate", "getTemplate", "getExpressionString", "getScriptText", "toStringAST"};

  static String textOf(Object source) {
    if (source instanceof CharSequence text) return text.toString();
    for (String question : SHOWING_TEXT) if (Ask.of(source, question) instanceof Object shown) return shown.toString();
    return source.toString();
  }

  private int positionOn(List<Frame> stack, int from) {
    for (int i = from; i < stack.size(); i++) {
      if (stack.get(i).type().equals(type) && stack.get(i).method().equals(method)) return i;
    }
    return -1;
  }

  /**
   * Whether a host is looked up only because an object stream holds a map of URLs. Nobody keeps such a map, but it needs
   * nothing except the platform, so attackers send one to learn whether their stream is read.
   */
  static boolean hashesUrl() {
    boolean[] hashes = {false};
    Platform.get().callers((type, name, method) -> {
      hashes[0] = name.equals("java.net.URL") && method.equals("hashCode");
      return !hashes[0] && (name.startsWith("java.net.") || name.startsWith("io.ohmyrasp.agent."));
    });
    return hashes[0] && on(CallStack.walk(), null) instanceof Content content && content.kind() == Content.Kind.OBJECTS;
  }

  private static boolean rebuildsObjects(Frame frame) {
    return frame.type().equals("java.io.ObjectInputStream") && frame.method().startsWith("read") || frame.type().equals("java.beans.XMLDecoder");
  }
}
