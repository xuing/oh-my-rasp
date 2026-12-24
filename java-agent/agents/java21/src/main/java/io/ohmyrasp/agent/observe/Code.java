package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.net.URL;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * What the code of one class says: the strings it contains, the names it spells, and whether a file of the program holds
 * it. All of it is read from the class as the virtual machine has it, on first use, and kept with the class.
 */
final class Code {
  private static final ClassValue<Code> OF = new ClassValue<>() {
    @Override
    protected Code computeValue(Class<?> type) {
      return new Code(type);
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

  /** The code of {@code type}. A class the platform makes for a lambda speaks for the class the lambda is written in. */
  static Code of(Class<?> type) {
    if (type.isHidden() && type.getName().contains("$$Lambda")) type = type.getNestHost();
    return OF.get(type);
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
    if (pool == null || kind == Frame.Kind.PLATFORM) return found;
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
    boolean entered = AgentOwnIo.enter();
    try {
      return loader.getResource(type.getName().replace('.', '/') + ".class") != null ? Frame.Kind.PROGRAM : Frame.Kind.GENERATED;
    } catch (RuntimeException | LinkageError unanswered) {
      return Frame.Kind.PROGRAM;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }
}
