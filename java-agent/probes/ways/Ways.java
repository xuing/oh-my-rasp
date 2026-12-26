import io.ohmyrasp.agent.shaded.asm.ClassReader;
import io.ohmyrasp.agent.shaded.asm.ClassVisitor;
import io.ohmyrasp.agent.shaded.asm.Handle;
import io.ohmyrasp.agent.shaded.asm.MethodVisitor;
import io.ohmyrasp.agent.shaded.asm.ModuleVisitor;
import io.ohmyrasp.agent.shaded.asm.Opcodes;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.lang.instrument.ClassFileTransformer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

/**
 * Reads every class file of the JDK that runs it and prints which public methods reach the operating system without passing
 * a hook of the agent. What counts as the operating system, as a hook and as harmless comes from ways.toml through
 * check.py: one record for each line of the standard input, its fields divided by tabs.
 */
public final class Ways {
  /** A class of the JDK. */
  private static final class Type {
    final String name;
    final String module;
    int access;
    String parent;
    String[] interfaces = {};
    /** The class around this one, or null. */
    String outer;
    final Map<String, Body> methods = new LinkedHashMap<String, Body>();
    final List<Type> children = new ArrayList<Type>();

    Type(String name, String module) {
      this.name = name;
      this.module = module;
    }
  }

  /** A method that a class declares. */
  private static final class Body {
    final Type type;
    final int access;
    /** The name and the types, such as {@code close()V}. */
    final String signature;
    /** The methods of the agent that it calls, once the agent has changed it. */
    Set<String> hooks = Collections.emptySet();
    Set<Body> callers;

    Body(Type type, int access, String signature) {
      this.type = type;
      this.access = access;
      this.signature = signature;
    }

    boolean is(int flag) {
      return (access & flag) != 0;
    }

    @Override public String toString() {
      return type.name + '.' + signature;
    }
  }

  /** Something the JDK does with the operating system that the agent has to see. */
  private static final class Kind {
    final Set<String> ends = new LinkedHashSet<String>();
    final Set<String> hooks = new LinkedHashSet<String>();
    /** Methods behind which nothing has to be seen. */
    final Set<String> harmless = new LinkedHashSet<String>();
  }

  /** The method that does the work of an object, by the interface that says so. */
  private static final Map<String, String> WORK = new HashMap<String, String>();
  static {
    WORK.put("java/lang/Runnable", "run()V");
    WORK.put("java/util/concurrent/Callable", "call()Ljava/lang/Object;");
    WORK.put("java/security/PrivilegedAction", "run()Ljava/lang/Object;");
    WORK.put("java/security/PrivilegedExceptionAction", "run()Ljava/lang/Object;");
  }
  private static final String LOADED = "<clinit>()V";
  /** An object stream calls it, private or not. */
  private static final String READ = "readObject(Ljava/io/ObjectInputStream;)V";
  /** Stands for whoever calls a function that a static field holds. */
  private static final String KEPT = "<a function in a static field>";

  private static final Map<String, Type> TYPES = new HashMap<String, Type>();
  /** Who calls: the signature, the class that the call names, and the methods with such a call in them. */
  private static final Map<String, Map<String, List<Body>>> VIRTUAL = new HashMap<String, Map<String, List<Body>>>();
  private static final Map<String, Map<String, List<Body>>> EXACT = new HashMap<String, Map<String, List<Body>>>();
  private static final Map<String, String> POOL = new HashMap<String, String>();
  private static final Set<String> EXPORTED = new HashSet<String>();
  /** The same for Java 8, where no module says what is for programs. */
  private static final List<String> EXPORTED_BEFORE_MODULES = new ArrayList<String>();
  /** Native methods that do nothing of any kind. */
  private static final List<String> NATIVES = new ArrayList<String>();
  private static final Map<String, Kind> KINDS = new LinkedHashMap<String, Kind>();
  /** Public methods of objects that a program never gets. */
  private static final Set<String> HIDDEN = new LinkedHashSet<String>();
  private static final Set<Body> CLOSED = new HashSet<Body>();
  private static final Set<Body> CLOSED_AND_MET = new HashSet<Body>();
  private static int problems;

  // ---- reading the JDK ---------------------------------------------------------------------------

  private interface Reader {
    void read(String module, byte[] file) throws Exception;
  }

  private static void everyClass(Reader reader) throws Exception {
    File old = new File(System.getProperty("java.home"), "lib/rt.jar");
    if (!old.isFile()) {
      List<Path> files = new ArrayList<Path>();
      try (Stream<Path> all = Files.walk(FileSystems.getFileSystem(URI.create("jrt:/")).getPath("/modules"))) {
        for (Path each : (Iterable<Path>) all::iterator) if (each.toString().endsWith(".class")) files.add(each);
      }
      for (Path each : files) reader.read(each.getName(1).toString(), Files.readAllBytes(each));
      return;
    }
    for (File directory : new File[] {old.getParentFile(), new File(old.getParentFile(), "ext")}) {
      for (File each : directory.listFiles()) {
        if (!each.getName().endsWith(".jar")) continue;
        try (JarFile jar = new JarFile(each)) {
          for (JarEntry entry : Collections.list(jar.entries())) {
            if (entry.getName().endsWith(".class")) reader.read(each.getName(), HookMap.bytes(jar.getInputStream(entry)));
          }
        }
      }
    }
  }

  private static String pooled(String text) {
    String known = POOL.putIfAbsent(text, text);
    return known == null ? text : known;
  }

  private static void add(Map<String, Map<String, List<Body>>> calls, String signature, String owner, Body caller) {
    Map<String, List<Body>> owners = calls.get(signature);
    if (owners == null) calls.put(pooled(signature), owners = new HashMap<String, List<Body>>());
    List<Body> callers = owners.get(owner);
    if (callers == null) owners.put(pooled(owner), callers = new ArrayList<Body>(2));
    if (callers.isEmpty() || callers.get(callers.size() - 1) != caller) callers.add(caller);
  }

  private static void scan(String module, byte[] file) {
    ClassReader reader = new ClassReader(file);
    final Type type = new Type(pooled(reader.getClassName()), pooled(module));
    TYPES.put(type.name, type);
    reader.accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public void visit(int version, int access, String name, String signature, String parent, String[] interfaces) {
        type.access = access;
        type.parent = parent == null ? null : pooled(parent);
        type.interfaces = interfaces == null ? new String[0] : interfaces;
      }

      @Override public ModuleVisitor visitModule(String name, int access, String version) {
        return new ModuleVisitor(Opcodes.ASM9) {
          @Override public void visitExport(String name, int access, String... modules) {
            if (modules == null || modules.length == 0) EXPORTED.add(name);
          }
        };
      }

      @Override public void visitInnerClass(String name, String outer, String simple, int access) {
        if (!name.equals(type.name)) return;
        type.outer = outer;
        // The class file calls a protected class public, and one that is local belongs to nobody.
        if (outer == null) type.access &= ~Opcodes.ACC_PUBLIC;
      }

      @Override public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        final Body body = new Body(type, access, pooled(name + descriptor));
        final Body kept = body.signature.equals(LOADED) ? new Body(type, Opcodes.ACC_PUBLIC, KEPT) : body;
        type.methods.put(body.signature, body);
        return new MethodVisitor(Opcodes.ASM9) {
          @Override public void visitMethodInsn(int opcode, String owner, String method, String types, boolean isInterface) {
            boolean exact = opcode == Opcodes.INVOKESTATIC || opcode == Opcodes.INVOKESPECIAL;
            add(exact ? EXACT : VIRTUAL, method + types, owner, body);
          }

          /** A lambda is called by the method that makes it. */
          @Override public void visitInvokeDynamicInsn(String method, String types, Handle bootstrap, Object... arguments) {
            for (Object each : arguments) visitLdcInsn(each);
          }

          @Override public void visitLdcInsn(Object value) {
            if (!(value instanceof Handle)) return;
            Handle handle = (Handle) value;
            if (handle.getTag() < Opcodes.H_INVOKEVIRTUAL) return;
            boolean exact = handle.getTag() != Opcodes.H_INVOKEVIRTUAL && handle.getTag() != Opcodes.H_INVOKEINTERFACE;
            add(exact ? EXACT : VIRTUAL, handle.getName() + handle.getDesc(), handle.getOwner(), kept);
          }
        };
      }
    }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
  }

  /** The loader that the JDK gives a module: null for the one that starts it. The agent takes a closer look at the others. */
  private static Map<String, ClassLoader> loaders() throws Exception {
    Map<String, ClassLoader> loaders = new HashMap<String, ClassLoader>();
    if (EXPORTED.isEmpty()) return loaders;
    Object layer = Class.forName("java.lang.ModuleLayer").getMethod("boot").invoke(null);
    for (Object module : (Set<?>) layer.getClass().getMethod("modules").invoke(layer)) {
      Class<?> type = Class.forName("java.lang.Module");
      loaders.put((String) type.getMethod("getName").invoke(module), (ClassLoader) type.getMethod("getClassLoader").invoke(module));
    }
    return loaders;
  }

  /** Has the agent change every class, and notes which of its methods each method then calls. */
  private static void hook(final Map<String, ClassLoader> loaders) throws Exception {
    final ClassFileTransformer agent = (ClassFileTransformer) Class.forName("io.ohmyrasp.agent.asm.OhMyRaspTransformer").getConstructor().newInstance();
    everyClass(new Reader() {
      @Override public void read(String module, byte[] file) throws Exception {
        String name = new ClassReader(file).getClassName();
        byte[] changed = agent.transform(loaders.get(module), name, null, null, file);
        for (Map.Entry<String, Map<String, Integer>> each : HookMap.gains(file, changed).entrySet()) {
          Set<String> hooks = new TreeSet<String>();
          for (String called : each.getValue().keySet()) hooks.add(called.substring(called.lastIndexOf('.') + 1));
          TYPES.get(name).methods.get(each.getKey().replace(" ", "")).hooks = hooks;
        }
      }
    });
  }

  // ---- the graph ---------------------------------------------------------------------------------

  private static List<Type> parents(Type type) {
    List<Type> parents = new ArrayList<Type>();
    if (type.parent != null && TYPES.containsKey(type.parent)) parents.add(TYPES.get(type.parent));
    for (String each : type.interfaces) if (TYPES.containsKey(each)) parents.add(TYPES.get(each));
    return parents;
  }

  private static void ancestors(Type type, Set<Type> into) {
    if (!into.add(type)) return;
    for (Type each : parents(type)) ancestors(each, into);
  }

  /** The classes whose objects run {@code body} when its signature is called: the one that declares it and those that inherit it. */
  private static Set<Type> heirs(Body body) {
    Set<Type> heirs = new LinkedHashSet<Type>();
    ArrayDeque<Type> next = new ArrayDeque<Type>(Collections.singleton(body.type));
    while (!next.isEmpty()) {
      Type type = next.remove();
      if (type != body.type && type.methods.containsKey(body.signature) || !heirs.add(type)) continue;
      next.addAll(type.children);
    }
    return heirs;
  }

  /** Whether {@code body} is the work of an object that only holds work. */
  private static boolean isWork(Body body) {
    if (!body.is(Opcodes.ACC_PUBLIC) || body.is(Opcodes.ACC_STATIC) || !WORK.containsValue(body.signature)) return false;
    Set<Type> all = new LinkedHashSet<Type>();
    ancestors(body.type, all);
    for (Type each : all) if (body.signature.equals(WORK.get(each.name))) return true;
    return false;
  }

  /** The methods that may call {@code body}. */
  private static Set<Body> callers(Body body) {
    if (body.callers != null) return body.callers;
    Set<Body> callers = body.callers = new LinkedHashSet<Body>();
    // What a class does when it is loaded gets nothing from the method that happened to be the first to use it.
    if (body.signature.equals(LOADED)) return callers;
    Map<String, List<Body>> exact = EXACT.getOrDefault(body.signature, Collections.<String, List<Body>>emptyMap());
    Map<String, List<Body>> virtual = VIRTUAL.getOrDefault(body.signature, Collections.<String, List<Body>>emptyMap());
    List<Body> none = Collections.emptyList();
    if (body.is(Opcodes.ACC_PRIVATE)) {
      // Later versions of Java call a private method like any other.
      callers.addAll(exact.getOrDefault(body.type.name, none));
      callers.addAll(virtual.getOrDefault(body.type.name, none));
      return callers;
    }
    Set<Type> heirs = heirs(body);
    for (Type each : heirs) callers.addAll(exact.getOrDefault(each.name, none));
    if (body.is(Opcodes.ACC_STATIC) || body.signature.startsWith("<init>")) return callers;
    if (isWork(body)) {
      // Whoever makes the object has it do its work. Otherwise everything that starts a thread would reach everything.
      for (Body each : body.type.methods.values()) if (each.signature.startsWith("<init>")) callers.add(each);
      return callers;
    }
    Set<Type> named = new LinkedHashSet<Type>();
    for (Type each : heirs) ancestors(each, named);
    for (Type each : named) callers.addAll(virtual.getOrDefault(each.name, none));
    return callers;
  }

  private static boolean isExported(Type type) {
    for (Type each = type; each != null; each = each.outer == null ? null : TYPES.get(each.outer)) if ((each.access & Opcodes.ACC_PUBLIC) == 0) return false;
    if (!EXPORTED.isEmpty()) return EXPORTED.contains(type.name.substring(0, Math.max(0, type.name.lastIndexOf('/'))));
    for (String each : EXPORTED_BEFORE_MODULES) if (type.name.startsWith(each)) return true;
    return false;
  }

  /** The method by which a program can have {@code body} run, or null. */
  private static String open(Body body) {
    if (body.signature.equals(KEPT) || body.signature.equals(READ)) return body.toString();
    if (!body.is(Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) return null;
    if (CLOSED.contains(body)) {
      CLOSED_AND_MET.add(body);
      return null;
    }
    if (isExported(body.type)) return body.toString();
    if (body.signature.startsWith("<init>")) return null;
    // A class for programs may inherit it from one that is not.
    for (Type each : heirs(body)) if (isExported(each)) return each.name + '.' + body.signature;
    if (body.is(Opcodes.ACC_STATIC) || !body.is(Opcodes.ACC_PUBLIC) || isWork(body)) return null;
    Set<Type> known = new LinkedHashSet<Type>();
    for (Type each : heirs(body)) ancestors(each, known);
    for (Type each : known) {
      Body declared = each.methods.get(body.signature);
      if (declared != null && declared.is(Opcodes.ACC_PUBLIC) && isExported(each)) return declared.toString();
    }
    return null;
  }

  /** What comes back from the end of one kind, up to the hooks, to what is harmless and to what a program can call. */
  private static final class Search {
    /** Each method that reaches an end, and the one that it calls to get there. */
    final Map<Body, Body> next = new LinkedHashMap<Body, Body>();
    final Set<Body> hooked = new LinkedHashSet<Body>();
    final Set<Body> harmless = new LinkedHashSet<Body>();
    /** What a program can call, with the shortest way first. */
    final Map<String, Body> ways = new LinkedHashMap<String, Body>();

    /** @param missing a method whose hook does not count, or null */
    Search(Kind kind, Collection<Body> ends, Collection<Body> harmless, Body missing) {
      ArrayDeque<Body> found = new ArrayDeque<Body>(ends);
      for (Body each : ends) next.put(each, null);
      while (!found.isEmpty()) {
        Body body = found.remove();
        if (harmless.contains(body)) {
          this.harmless.add(body);
          continue;
        }
        if (body != missing && !Collections.disjoint(body.hooks, kind.hooks)) {
          hooked.add(body);
          continue;
        }
        String way = open(body);
        if (way != null) {
          // Whatever else calls this one leads through it.
          if (!ways.containsKey(way)) ways.put(way, body);
          continue;
        }
        for (Body caller : callers(body)) {
          if (next.containsKey(caller)) continue;
          next.put(caller, body);
          found.add(caller);
        }
      }
    }

    String path(String way) {
      StringBuilder path = new StringBuilder(way);
      for (Body each = ways.get(way); each != null; each = next.get(each)) if (!each.toString().equals(way)) path.append("\n    -> ").append(each);
      return path.toString();
    }
  }

  // ---- the questions -----------------------------------------------------------------------------

  /** Whether {@code pattern} means the method: its class and name, with or without the types, or what they begin with and a star. */
  private static boolean matches(String pattern, Body body) {
    String whole = body.toString();
    if (pattern.endsWith("*")) return whole.startsWith(pattern.substring(0, pattern.length() - 1));
    return whole.startsWith(pattern) && (whole.length() == pattern.length() || pattern.indexOf('(') < 0 && whole.charAt(pattern.length()) == '(');
  }

  private static List<Body> find(String pattern) {
    List<Body> found = new ArrayList<Body>();
    Type only = TYPES.get(pattern.substring(0, Math.max(0, pattern.indexOf('.'))));
    for (Type type : only != null ? Collections.singleton(only) : TYPES.values()) {
      for (Body body : type.methods.values()) if (matches(pattern, body)) found.add(body);
    }
    return found;
  }

  private static void problem(String what) {
    problems++;
    System.out.println(what);
  }

  /** The methods that each of {@code patterns} means. */
  private static Map<String, List<Body>> find(Collection<String> patterns) {
    Map<String, List<Body>> found = new LinkedHashMap<String, List<Body>>();
    for (String each : patterns) found.put(each, find(each));
    return found;
  }

  private static Set<Body> all(Map<String, List<Body>> found) {
    Set<Body> all = new LinkedHashSet<Body>();
    for (List<Body> each : found.values()) all.addAll(each);
    return all;
  }

  /** An entry that explains nothing any more would explain something new one day. */
  private static void askWhetherNeeded(String name, Map<String, List<Body>> entries, Set<Body> met) {
    for (Map.Entry<String, List<Body>> each : entries.entrySet()) {
      if (Collections.disjoint(each.getValue(), met)) problem("NOT NEEDED " + name + ": nothing gets to " + each.getKey());
    }
  }

  private static void ask(String name, Kind kind) {
    Map<String, List<Body>> found = find(kind.ends);
    for (Map.Entry<String, List<Body>> each : found.entrySet()) if (each.getValue().isEmpty()) problem("GONE " + name + ": " + each.getKey());
    Set<Body> ends = all(found);
    Map<String, List<Body>> entries = find(kind.harmless);
    Set<Body> harmless = all(entries);
    Search search = new Search(kind, ends, harmless, null);
    for (String way : search.ways.keySet()) problem("WAY " + name + ": " + search.path(way));
    askWhetherNeeded(name, entries, search.harmless);
    Set<String> met = new HashSet<String>();
    for (Body each : search.hooked) met.addAll(each.hooks);
    for (String each : kind.hooks) if (!met.contains(each)) problem("NOT NEEDED " + name + ": nothing passes the hook " + each);
    // A mistake in the graph would look like good news. So each hook is taken away once, and then there has to be a way, or
    // another hook that stood behind this one.
    for (Body each : search.hooked) {
      Search without = new Search(kind, ends, harmless, each);
      if (without.ways.isEmpty() && search.hooked.containsAll(without.hooked)) problem("BLIND " + name + ": no way is found without the hook in " + each);
    }
    System.out.printf("  %s: %d method(s) at the end, %d with a hook, %d harmless%n", name, ends.size(), search.hooked.size(), search.harmless.size());
  }

  /** Every native method is the end of some kind, or somebody has said that it does nothing of any. */
  private static void askForNatives() {
    Set<Body> known = new HashSet<Body>();
    for (Kind kind : KINDS.values()) for (String each : kind.ends) known.addAll(find(each));
    for (Type type : TYPES.values()) {
      for (Body body : type.methods.values()) {
        if (!body.is(Opcodes.ACC_NATIVE) || known.contains(body)) continue;
        boolean isKnown = false;
        for (String each : NATIVES) isKnown |= matches(each, body);
        if (!isKnown) problem("NATIVE " + body + " in " + type.module);
      }
    }
  }

  public static void main(String[] arguments) throws Exception {
    BufferedReader data = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    for (String line; (line = data.readLine()) != null;) {
      String[] fields = line.split("\t");
      if (fields[0].equals("exported")) EXPORTED_BEFORE_MODULES.add(fields[1]);
      else if (fields[0].equals("native")) NATIVES.add(fields[1]);
      else if (fields[0].equals("hidden")) HIDDEN.add(fields[1]);
      else {
        if (!KINDS.containsKey(fields[1])) KINDS.put(fields[1], new Kind());
        Kind kind = KINDS.get(fields[1]);
        if (fields[0].equals("end")) kind.ends.add(fields[2]);
        else if (fields[0].equals("hook")) kind.hooks.add(fields[2]);
        else kind.harmless.add(fields[2]);
      }
    }
    everyClass(new Reader() {
      @Override public void read(String module, byte[] file) {
        scan(module, file);
      }
    });
    for (Type type : TYPES.values()) for (Type each : parents(type)) each.children.add(type);
    hook(loaders());
    System.out.println(TYPES.size() + " classes of Java " + System.getProperty("java.version"));
    askForNatives();
    Map<String, List<Body>> hidden = find(HIDDEN);
    CLOSED.addAll(all(hidden));
    for (Map.Entry<String, Kind> each : KINDS.entrySet()) ask(each.getKey(), each.getValue());
    askWhetherNeeded("hidden", hidden, CLOSED_AND_MET);
    if (problems > 0) System.exit(2);
  }
}
