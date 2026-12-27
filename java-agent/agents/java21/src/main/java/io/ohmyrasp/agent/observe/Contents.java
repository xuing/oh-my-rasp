package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.util.WeakOwners;
import java.io.InputStream;
import java.io.Reader;
import java.lang.ref.SoftReference;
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
  private static final Content SCRIPT = new Content(Content.Kind.SCRIPT, null, false);
  /** What a thread began to interpret last. It holds objects of the program, and a thread may outlive that program. */
  private static final ThreadLocal<SoftReference<Contents>> BEGUN = new ThreadLocal<>();
  /** The scripts that somebody outside sent, by the class loader that holds their classes. */
  private static final WeakOwners<Content> COMPILED = new WeakOwners<>();
  /** The texts of expressions and templates, by what their engines made of them. */
  private static final WeakOwners<String> READ = new WeakOwners<>();

  private final SoftReference<Contents> here = new SoftReference<>(this);
  private final Content.Kind kind;
  private final Object source;
  /** The interpreter, and what led to it. */
  private final List<Frame> calls;
  private final Contents outer;
  /** What was asked of the program when this began, or null. */
  private Sent request;

  private Contents(Content.Kind kind, Object source, List<Frame> calls, Contents outer) {
    this.kind = kind;
    this.source = source;
    this.calls = calls;
    this.outer = outer;
  }

  /**
   * The interpreter whose method calls this is given {@code source}: a text, or an object that shows its text. An object
   * stream is not reported, because it shows on the stack by itself.
   *
   * @return what is to {@link #begin}, or null when another interpreter that is at work on it handed it on
   */
  static Contents given(Content.Kind kind, Object source) {
    List<Frame> stack = CallStack.walk().frames();
    int caller = callerOn(stack);
    // What this method worked on before is over, although it is on the stack again.
    Contents outer = begun();
    if (outer != null) outer = until(outer, stack, caller + 1);
    if (outer != null && (source == outer.source || source instanceof String text && outer.source instanceof String given && isSame(text, given))) return null;
    return new Contents(kind, source, stack.subList(caller, stack.size()), outer);
  }

  /** Whether an interpreter that was {@code given} a text handed it on as {@code text}. BeanShell ends the last statement for its caller. */
  private static boolean isSame(String text, String given) {
    String asked = given.trim();
    String handed = text.trim();
    return handed.startsWith(asked) && (handed.length() == asked.length() || handed.length() == asked.length() + 1 && handed.endsWith(";"));
  }

  private static Contents begun() {
    SoftReference<Contents> last = BEGUN.get();
    return last == null ? null : last.get();
  }

  void begin(Sent request) {
    if (calls.isEmpty()) return;
    this.request = request;
    BEGUN.set(here);
  }

  /** The request that this thread served is answered. What was interpreted for it is over. */
  static void forget() {
    Contents begun = begun();
    if (begun == null) return;
    until(begun, CallStack.walk().frames(), 0);
  }

  /** Forgets what is over: whose interpreter is not on the stack behind {@code from}. */
  private static Contents until(Contents begun, List<Frame> stack, int from) {
    Contents innermost = begun;
    while (begun != null && begun.positionOn(stack, from) < 0) begun = begun.outer;
    if (begun == null) BEGUN.remove();
    else if (begun != innermost) BEGUN.set(begun.here);
    return begun;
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
    Contents begun = begun();
    while (begun != null && begun.positionOn(frames, 0) < 0) begun = begun.outer;
    int end = begun == null ? frames.size() : begun.positionOn(frames, 0);
    boolean script = false;
    for (int i = 0; i < end; i++) {
      if (rebuildsObjects(frames.get(i))) return OBJECTS;
      Code code = stack.code().get(i);
      if (!code.isScript()) continue;
      if (code.compiled != null) return code.compiled;
      script = true;
    }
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
    Contents innermost = begun();
    if (loader == null || innermost == null || COMPILED.get(loader) != null || !isScript(file)) return;
    Platform.get().callers((type, name, call) -> {
      for (Contents begun = innermost; begun != null; begun = begun.outer) {
        Frame interpreter = begun.calls.get(0);
        if (!interpreter.type().equals(name) || !interpreter.method().equals(Platform.get().methodOf(call))) continue;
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

  /** @param text the text that {@code made} was made of, or something made of the same text */
  static void read(Object made, Object text) {
    READ.putIfAbsent(made, text instanceof CharSequence ? Ask.text(text) : readFrom(text));
  }

  /** The interpreter whose method calls this has read what it was given, and made {@code made} of it. */
  static void readAs(Object made) {
    List<Frame> stack = CallStack.walk().frames();
    if (begun() instanceof Contents begun && begun.isAt(stack, callerOn(stack))) READ.putIfAbsent(made, textOf(begun.source));
  }

  /** The text of {@code made}, or nothing when it is not known. */
  static String readFrom(Object made) {
    String text = READ.get(made);
    return text == null ? "" : text;
  }

  /** What an object says that stands for its text: the environment in which FreeMarker runs a template, a parsed expression. */
  private static final String[] SHOWING_TEXT = {"getMainTemplate", "getTemplate", "getExpressionString", "getScriptText", "toStringAST", "getCharacters"};

  static String textOf(Object source) {
    if (source instanceof CharSequence) return Ask.text(source);
    // An array may be longer than the text in it.
    if (source instanceof char[] text) return new String(text).trim();
    if (source instanceof Reader || source instanceof InputStream) return Ahead.of(source);
    for (String question : SHOWING_TEXT) if (Ask.of(source, question) instanceof Object shown) return Ask.text(shown);
    return Ask.text(source);
  }

  /** Where the interpreter is on {@code stack}, or -1 when it is done. */
  private int positionOn(List<Frame> stack, int from) {
    for (int i = from; i < stack.size(); i++) if (isAt(stack, i)) return i;
    return -1;
  }

  /** Another call of the same interpreter has come another way. Neither stack may be a whole one. */
  private boolean isAt(List<Frame> stack, int at) {
    int common = Math.min(calls.size(), stack.size() - at);
    for (int i = 0; i < common; i++) {
      Frame call = calls.get(i);
      Frame other = stack.get(at + i);
      if (!call.type().equals(other.type()) || !call.method().equals(other.method())) return false;
    }
    return common > 0;
  }

  /**
   * Whether a host is looked up only because an object stream holds a map of URLs. Nobody keeps such a map, but it needs
   * nothing except the platform, so attackers send one to learn whether their stream is read.
   */
  static boolean hashesUrl() {
    boolean[] hashes = {false, false};
    Platform.get().callers((type, name, call) -> {
      hashes[1] = hashes[0] && name.startsWith("java.util.");
      if (hashes[0]) return false;
      hashes[0] = name.equals("java.net.URL") && Platform.get().methodOf(call).equals("hashCode");
      return hashes[0] || name.startsWith("java.net.") || name.startsWith("io.ohmyrasp.agent.");
    });
    return hashes[1] && on(CallStack.walk(), null) instanceof Content content && content.kind() == Content.Kind.OBJECTS;
  }

  private static boolean rebuildsObjects(Frame frame) {
    return frame.type().equals("java.io.ObjectInputStream") && frame.method().startsWith("read") || frame.type().equals("java.beans.XMLDecoder");
  }
}
