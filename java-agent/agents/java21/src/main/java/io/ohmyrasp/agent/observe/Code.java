package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.ref.SoftReference;
import java.net.URISyntaxException;
import java.net.URL;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * What the code of one class says: the strings it contains, the names it spells, and whether a file of the program holds
 * it. All of it comes from the class file, which every Java reads alike. It is read on first use and kept with the class.
 */
final class Code {
  private static final ClassValue<Code> OF = new ClassValue<>() {
    @Override
    protected Code computeValue(Class<?> type) {
      Class<?> writer = writerOf(type);
      return writer == null ? new Code(type, kindOf(type)) : of(writer);
    }
  };

  /** Stands for a class that the platform does not tell. It does that only for some of its own. */
  private static final Code NOT_TOLD = new Code(null, Frame.Kind.PLATFORM);

  private final Class<?> type;
  final Frame.Kind kind;
  /** The text from outside that this class was compiled from, if it is a script, or null. */
  final Content compiled;
  private final Map<String, Boolean> spells = new ConcurrentHashMap<>(4);
  private volatile SoftReference<Constants> constants;
  private volatile SoftReference<Map<String, List<String>>> byMethod;
  private volatile Boolean script;
  /** A class that the program made while it runs, such as a proxy, has no file. To look for it again asks all its loaders. */
  private volatile boolean hasNoFile;

  private Code(Class<?> type, Frame.Kind kind) {
    this.type = type;
    this.kind = kind;
    this.compiled = type == null ? null : Contents.compiled(type);
  }

  static Code of(Class<?> type) {
    return type == null ? NOT_TOLD : OF.get(type);
  }

  /**
   * The class in which a lambda is written, if {@code type} is what the platform made for a lambda, or null. That is the
   * class to ask for the strings and the names.
   */
  private static Class<?> writerOf(Class<?> type) {
    int made = type.getName().indexOf("$$Lambda");
    if (made <= 0 || !isUnnamed(type)) return null;
    ThreadMark entered = AgentOwnIo.enter();
    try {
      return Class.forName(type.getName().substring(0, made), false, type.getClassLoader());
    } catch (ClassNotFoundException | LinkageError unnamed) {
      return null;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** Whether other code cannot name this class. Only the platform makes such a class, and puts a slash into its name. */
  private static boolean isUnnamed(Class<?> type) {
    return type.getName().indexOf('/') >= 0;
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
    if (type == null) return false;
    Boolean known = script;
    if (known == null) {
      String name = type.getName();
      boolean found = language() != null;
      for (String interpreter : INTERPRETERS) found |= name.startsWith(interpreter);
      script = known = found;
    }
    return known;
  }

  /** The type of its language that a compiled script extends or implements, or null when this class is no such script. */
  private Class<?> language() {
    return kind == Frame.Kind.GENERATED ? languageOf(type) : null;
  }

  /**
   * The same for one class. A program may be written in the language of its scripts. So what one of its classes implements says
   * nothing about those that extend it, such as a proxy. Only what the library of the language has above it does.
   */
  private static Class<?> languageOf(Class<?> type) {
    for (Class<?> at = type; at != null; at = at.getSuperclass()) {
      if (SCRIPTS.contains(at.getName())) return at;
      for (Class<?> each : at.getInterfaces()) {
        if (languageOf(each) instanceof Class<?> found && (of(at).kind == Frame.Kind.GENERATED || at.getProtectionDomain() == found.getProtectionDomain())) return found;
      }
    }
    return null;
  }

  /** Where Groovy keeps the small classes that it makes, until version 3, for the calls in its code. The parents of those are there, too. */
  private static final String GROOVY_CALLS = "org.codehaus.groovy.runtime.callsite.";

  /**
   * Whether {@code type} is one of those. It only passes a call on, so whoever wrote the call is the next one on the stack. A script
   * can put a class of its own into the same loader. If that is more than such a call, a thread could begin with it, and nobody
   * would see the script.
   */
  private static boolean isCallOfGroovy(Class<?> type) {
    ClassLoader loader = type.getClassLoader();
    return loader != null && loader.getClass().getName().equals(GROOVY_CALLS + "CallSiteClassLoader")
        && type.getSuperclass() instanceof Class<?> parent && parent.getName().startsWith(GROOVY_CALLS) && type.getInterfaces().length == 0;
  }

  /** Whether this belongs to the library of the language that {@code script} is written in. */
  boolean isLibraryOf(Code script) {
    return type != null && script.language() instanceof Class<?> language && type.getProtectionDomain() == language.getProtectionDomain();
  }

  /**
   * Whether this code holds the name of a method as text, together with its class. Code that calls a method by
   * reflection needs that text; code that was handed the method by data does not have it. That the class calls the
   * same method directly somewhere else proves nothing. A class that we cannot read is taken to hold it.
   */
  boolean spells(String owner, String method) {
    String key = owner + '.' + method;
    Boolean known = spells.get(key);
    if (known == null) {
      Constants held = constants();
      known = held == null || (method.equals("<init>") || held.strings().contains(method))
          && (held.strings().contains(owner) || held.types().contains(owner.replace('.', '/')));
      spells.put(key, known);
    }
    return known;
  }

  /** The strings written in this code. */
  List<String> literals() {
    Constants held = constants();
    return held == null ? List.of() : held.strings();
  }

  /** Those of them that stand in {@code method}. */
  List<String> literals(String method) {
    if (type == null) return List.of();
    Map<String, List<String>> known = byMethod == null ? null : byMethod.get();
    if (known == null) {
      known = tried(Constants::byMethod);
      if (known == null) return literals();
      byMethod = new SoftReference<>(known);
    }
    return known.getOrDefault(method, List.of());
  }

  private Constants constants() {
    if (type == null) return null;
    Constants known = constants == null ? null : constants.get();
    if (known == null) {
      known = tried(Constants::read);
      if (known != null) constants = new SoftReference<>(known);
    }
    return known;
  }

  private interface Reader<T> {
    T read(DataInputStream file) throws IOException;
  }

  /** What {@code reader} makes of the class file, or null when nobody can read it. */
  private <T> T tried(Reader<T> reader) {
    if (hasNoFile) return null;
    ThreadMark entered = AgentOwnIo.enter();
    try {
      return read(reader);
    } catch (IOException | RuntimeException | LinkageError unreadable) {
      return null;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  private <T> T read(Reader<T> reader) throws IOException {
    String file = fileOf(type);
    ClassLoader loader = type.getClassLoader();
    InputStream found = loader == null ? ClassLoader.getSystemResourceAsStream(file) : loader.getResourceAsStream(file);
    if (found != null) {
      try (var data = new DataInputStream(new BufferedInputStream(found))) {
        return reader.read(data);
      }
    }
    File place = placeOf(type);
    hasNoFile = place == null;
    if (hasNoFile) return null;
    try (var archive = new ZipFile(place)) {
      ZipEntry entry = archive.getEntry(file);
      hasNoFile = entry == null;
      return entry == null ? null : reader.read(new DataInputStream(new BufferedInputStream(archive.getInputStream(entry))));
    }
  }

  private static String fileOf(Class<?> type) {
    return type.getName().replace('.', '/') + ".class";
  }

  private static URL sourceOf(Class<?> type) {
    ProtectionDomain domain = type.getProtectionDomain();
    CodeSource source = domain == null ? null : domain.getCodeSource();
    return source == null ? null : source.getLocation();
  }

  /** The archive or directory of this machine that the class says it is from, or null. */
  private static File placeOf(Class<?> type) {
    URL source = sourceOf(type);
    if (source == null || !source.getProtocol().equals("file")) return null;
    try {
      return new File(source.toURI());
    } catch (URISyntaxException | IllegalArgumentException unusual) {
      return new File(source.getPath());
    }
  }

  private static Frame.Kind kindOf(Class<?> type) {
    if (Platform.get().platformClass(type) || isCallOfGroovy(type)) return Frame.Kind.PLATFORM;
    if (isUnnamed(type)) return Frame.Kind.GENERATED;
    // A class fetched from another machine is not the program's, and asking its loader would fetch it again.
    URL source = sourceOf(type);
    if (source != null && source.getProtocol().startsWith("http")) return Frame.Kind.GENERATED;
    ThreadMark entered = AgentOwnIo.enter();
    try {
      ClassLoader loader = type.getClassLoader();
      boolean held = loader != null && loader.getResource(fileOf(type)) != null || isInPlace(type);
      return held ? Frame.Kind.PROGRAM : Frame.Kind.GENERATED;
    } catch (RuntimeException | LinkageError unanswered) {
      return Frame.Kind.PROGRAM;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** A loader that was closed finds nothing any more, but the file is still there. */
  private static boolean isInPlace(Class<?> type) {
    File place = placeOf(type);
    if (place == null) return false;
    if (place.isDirectory()) return new File(place, fileOf(type)).isFile();
    try (var archive = new ZipFile(place)) {
      return archive.getEntry(fileOf(type)) != null;
    } catch (IOException unreadable) {
      return false;
    }
  }
}
