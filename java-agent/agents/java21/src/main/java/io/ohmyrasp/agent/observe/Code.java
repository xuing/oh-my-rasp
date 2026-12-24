package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.io.File;
import java.io.IOException;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.net.URISyntaxException;
import java.net.URL;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipFile;

/**
 * What the code of one class says: the strings it contains, the names it spells, and whether a file of the program holds
 * it. All of it is read from the class as the virtual machine has it, on first use, and kept with the class.
 */
final class Code {
  private static final ClassValue<Code> OF = new ClassValue<>() {
    @Override
    protected Code computeValue(Class<?> type) {
      Class<?> writer = writerOf(type);
      return writer == null ? new Code(type) : of(writer);
    }
  };

  // The platform's own reader of constant pools; it is there for annotations. Null where it cannot be used.
  private static Method pool;
  private static Method size;
  private static Method tag;
  private static Method member;
  private static Method string;
  private static Method loadedClass;

  private final Class<?> type;
  final Frame.Kind kind;
  private final Map<String, Boolean> spells = new ConcurrentHashMap<>(4);
  private volatile List<String> literals;
  private volatile Boolean script;

  private Code(Class<?> type) {
    this.type = type;
    this.kind = kindOf(type);
  }

  /** Gives this class access to the platform's reader. Without it every class is taken to name what it calls. */
  static void open(Instrumentation instrumentation) throws ReflectiveOperationException {
    Set<Module> us = Set.of(Code.class.getModule());
    Method found = Class.class.getDeclaredMethod("getConstantPool");
    Class<?> reader = found.getReturnType();
    instrumentation.redefineModule(Object.class.getModule(), Set.of(), Map.of(),
        Map.of("java.lang", us, reader.getPackageName(), us), Set.of(), Map.of());
    found.setAccessible(true);
    size = accessible(reader, "getSize");
    tag = accessible(reader, "getTagAt", int.class);
    member = accessible(reader, "getMemberRefInfoAt", int.class);
    string = accessible(reader, "getStringAt", int.class);
    loadedClass = accessible(reader, "getClassAtIfLoaded", int.class);
    pool = found;
  }

  private static Method accessible(Class<?> type, String name, Class<?>... parameters) throws ReflectiveOperationException {
    Method method = type.getDeclaredMethod(name, parameters);
    method.setAccessible(true);
    return method;
  }

  static boolean isReadable() {
    return pool != null;
  }

  /** The code of a class that has a call in progress. The virtual machine crashes when we read a class that was never used. */
  static Code of(Class<?> type) {
    return OF.get(type);
  }

  /**
   * The class in which a lambda is written, if {@code type} is what the platform made for a lambda, or null. That is the
   * class to ask for the strings and the names. The nest host is another one, which may never have been used.
   */
  private static Class<?> writerOf(Class<?> type) {
    String name = type.getName();
    int made = name.indexOf("$$Lambda");
    // Only the platform can put a slash into the name of a class.
    if (made <= 0 || name.indexOf('/', made) < 0) return null;
    boolean entered = AgentOwnIo.enter();
    try {
      return Class.forName(name.substring(0, made), false, type.getClassLoader());
    } catch (ClassNotFoundException | LinkageError unnamed) {
      return null;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** What the compiled scripts of a programming language are, as far as their engine keeps them apart by type. */
  private static final Set<String> SCRIPTS = Set.of("groovy.lang.GroovyObject", "clojure.lang.IFn", "org.python.core.PyRunnable",
      "org.mozilla.javascript.Script", "org.mozilla.javascript.Callable", "org.openjdk.nashorn.internal.scripts.JS", "jdk.nashorn.internal.scripts.JS",
      "kotlin.script.templates.standard.ScriptTemplateWithArgs", "kotlin.script.templates.standard.ScriptTemplateWithBindings");

  /** Interpreters of programming languages that run a script without making a class of it. */
  private static final List<String> INTERPRETERS = List.of("org.python.core.", "org.jruby.", "bsh.", "org.mozilla.javascript.Interpreter",
      "com.oracle.truffle.", "org.luaj.vm2.", "REPL.$JShell$", "$line");

  /** Whether a script in a programming language is at work here: this class was made from one, or runs one. */
  boolean isScript() {
    Boolean known = script;
    if (known == null) {
      String name = type.getName();
      boolean found = kind == Frame.Kind.GENERATED && isScript(type);
      for (String interpreter : INTERPRETERS) found |= name.startsWith(interpreter);
      script = known = found;
    }
    return known;
  }

  private static boolean isScript(Class<?> type) {
    for (Class<?> at = type; at != null; at = at.getSuperclass()) {
      if (SCRIPTS.contains(at.getName())) return true;
      for (Class<?> each : at.getInterfaces()) if (isScript(each)) return true;
    }
    return false;
  }

  /**
   * Whether this code holds the name of a method as text, together with its class. Code that calls a method by
   * reflection needs that text; code that was handed the method by data does not have it. That the class calls the
   * same method directly somewhere else proves nothing.
   */
  boolean spells(String owner, String method) {
    String key = owner + '.' + method;
    Boolean known = spells.get(key);
    if (known == null) {
      known = search(owner, method);
      spells.put(key, known);
    }
    return known;
  }

  private boolean search(String owner, String method) {
    if (pool == null) return true;
    String path = owner.replace('.', '/');
    boolean methodSeen = method.equals("<init>");
    boolean ownerSeen = false;
    try {
      Object entries = pool.invoke(type);
      int count = entries == null ? 0 : (int) size.invoke(entries);
      for (int i = 1; i < count && !(methodSeen && ownerSeen); i++) {
        switch (tag.invoke(entries, i).toString()) {
          case "STRING" -> {
            Object text = string.invoke(entries, i);
            if (method.equals(text)) methodSeen = true;
            else if (owner.equals(text)) ownerSeen = true;
          }
          case "METHODREF", "INTERFACEMETHODREF", "FIELDREF" -> {
            if (((String[]) member.invoke(entries, i))[0].equals(path)) ownerSeen = true;
          }
          case "CLASS" -> {
            if (loadedClass.invoke(entries, i) instanceof Class<?> mentioned && mentioned.getName().equals(owner)) ownerSeen = true;
          }
          default -> { }
        }
      }
      return methodSeen && ownerSeen;
    } catch (ReflectiveOperationException | RuntimeException unreadable) {
      return true;
    }
  }

  /** The strings written in this code. Of a concatenation, the pieces between the values. */
  List<String> literals() {
    List<String> known = literals;
    if (known == null) literals = known = readLiterals();
    return known;
  }

  private List<String> readLiterals() {
    var found = new ArrayList<String>();
    if (pool == null) return found;
    try {
      Object entries = pool.invoke(type);
      int count = entries == null ? 0 : (int) size.invoke(entries);
      for (int i = 1; i < count; i++) {
        if (!tag.invoke(entries, i).toString().equals("STRING")) continue;
        String text = (String) string.invoke(entries, i);
        int from = 0;
        for (int at = 0; at <= text.length(); at++) {
          // The compiler marks the place of a value with one of these two characters.
          if (at < text.length() && text.charAt(at) != '\1' && text.charAt(at) != '\2') continue;
          if (at - from > 1) found.add(text.substring(from, at));
          from = at + 1;
        }
      }
    } catch (ReflectiveOperationException | RuntimeException unreadable) {
      return found;
    }
    return found;
  }

  private static Frame.Kind kindOf(Class<?> type) {
    ClassLoader loader = type.getClassLoader();
    if (loader == null || loader == ClassLoader.getPlatformClassLoader()) return Frame.Kind.PLATFORM;
    if (type.isHidden()) return Frame.Kind.GENERATED;
    // A class fetched from another machine is not the program's, and asking its loader would fetch it again.
    ProtectionDomain domain = type.getProtectionDomain();
    CodeSource source = domain == null ? null : domain.getCodeSource();
    URL location = source == null ? null : source.getLocation();
    if (location != null && location.getProtocol().startsWith("http")) return Frame.Kind.GENERATED;
    String file = type.getName().replace('.', '/') + ".class";
    boolean entered = AgentOwnIo.enter();
    try {
      return loader.getResource(file) != null || holds(location, file) ? Frame.Kind.PROGRAM : Frame.Kind.GENERATED;
    } catch (RuntimeException | LinkageError unanswered) {
      return Frame.Kind.PROGRAM;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** Whether the archive or directory the class says it is from holds it. A loader that was closed finds nothing any more. */
  private static boolean holds(URL location, String file) {
    if (location == null || !location.getProtocol().equals("file")) return false;
    try {
      File place = new File(location.toURI());
      if (place.isDirectory()) return new File(place, file).isFile();
      try (var archive = new ZipFile(place)) {
        return archive.getEntry(file) != null;
      }
    } catch (IOException | URISyntaxException unreadable) {
      return false;
    }
  }
}
