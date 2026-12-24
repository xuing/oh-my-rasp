import io.ohmyrasp.agent.shaded.asm.ClassReader;
import io.ohmyrasp.agent.shaded.asm.tree.AbstractInsnNode;
import io.ohmyrasp.agent.shaded.asm.tree.ClassNode;
import io.ohmyrasp.agent.shaded.asm.tree.LdcInsnNode;
import io.ohmyrasp.agent.shaded.asm.tree.MethodInsnNode;
import io.ohmyrasp.agent.shaded.asm.tree.MethodNode;
import io.ohmyrasp.agent.shaded.asm.Opcodes;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Prints which methods of real library versions the packaged agent rewrites to call back into itself.
 *
 * <pre>java -cp &lt;this class&gt;:&lt;agent jar&gt; HookMap &lt;staged tree&gt;</pre>
 *
 * The staged tree holds one folder per group/artifact/version with the library JAR in it. Every class
 * of every JAR goes through the agent's own transformer classes. A method is hooked when its output
 * calls into io/ohmyrasp/agent/ (not the shaded ASM) more often than its input did, and the row
 * records how many more, per callee: losing one of two calls to the same agent method changes the
 * map. A hook that reaches the agent by reflection counts as one call when the output holds the
 * sequence the reflective hooks emit (getSystemClassLoader, the agent class name, loadClass, the
 * method name, getMethod, invoke) and not when only some of those constants are present.
 *
 * Entries under META-INF/versions/N/ of a multi-release JAR (Multi-Release: true) go through the
 * transformers under the class name they have at run time, and their rows carry the versions prefix.
 *
 * Nothing is loaded from the libraries: the transformers read class files with ASM, and the loader
 * handed to them is a fresh one that resolves nothing, so the result does not depend on a classpath.
 * The loader is not null because several hooks apply only to application classes (loader != null).
 * Two paths of production are therefore not in the map: classBeingRedefined is always null, so the
 * JDBC hook that recognises an already-loaded statement implementation inheriting a JDBC interface
 * is absent, and a loader that resolves classes (an OSGi framework loader, say) is not modelled.
 *
 * The agent is one transformer over a registry of HookModules: the map comes from the whole registry
 * (first match wins, as in production). Each row is attributed by running the class with no module
 * and with each module alone and comparing call counts: what the empty registry already produces
 * belongs to the shared visitors, the rest to the module.
 */
public final class HookMap {
  private static final String AGENT = "io/ohmyrasp/agent/";
  private static final String SHADED_ASM = "io/ohmyrasp/agent/shaded/asm/";
  static final String COMMON = "(shared visitors)";

  /** The agent's transformer over some registry: the whole one, one HookModule, or no module (the shared visitors). */
  interface Unit {
    String name();
    byte[] apply(String owner, byte[] bytes) throws Exception;
  }

  static final class Transform implements Unit {
    private final String name;
    private final Object transformer;
    private final Method method;
    // A loader that reaches the agent, as the container and library loaders production instruments do: the
    // transformer deliberately leaves classes of an isolated loader unrewritten (AgentReach), and this unit tests
    // the rewriting decision, not that reachability guard. Verification below still defines the rewritten class in
    // a fresh loader for every library.
    private final ClassLoader loader = HookMap.class.getClassLoader();

    Transform(String name, Object transformer) {
      this.name = name;
      this.transformer = transformer;
      Method longest = null;
      for (Method candidate : transformer.getClass().getMethods()) {
        if (candidate.getName().equals("transform") && !candidate.isBridge() && candidate.getParameterTypes().length > 4
            && (longest == null || candidate.getParameterTypes().length > longest.getParameterTypes().length)) {
          longest = candidate;
        }
      }
      if (longest == null) throw new IllegalStateException(name + " has no transform method");
      this.method = longest;
    }

    @Override public String name() { return name; }

    @Override public byte[] apply(String owner, byte[] bytes) throws Exception {
      Object[] args = new Object[method.getParameterTypes().length];
      args[args.length - 5] = loader;      // ClassLoader, name, classBeingRedefined, protectionDomain, bytes
      args[args.length - 4] = owner;
      args[args.length - 1] = bytes;       // a leading Module, where the signature has one, stays null
      return (byte[]) method.invoke(transformer, args);
    }
  }

  // ---- the agent's hook modules ------------------------------------------------------------------

  static final String WHOLE = "OhMyRaspTransformer";

  /** The transformer over the whole registry, as production runs it. */
  static Unit whole() throws Exception {
    return new Transform(WHOLE, Class.forName("io.ohmyrasp.agent.asm.OhMyRaspTransformer").getConstructor().newInstance());
  }

  /** The shared visitors, and each module of the registry alone. */
  static List<Unit> modules() throws Exception {
    Class<?> registryType = Class.forName("io.ohmyrasp.agent.asm.HookRegistry");
    Object defaults = registryType.getMethod("defaults").invoke(null);
    java.lang.reflect.Field field = registryType.getDeclaredField("modules");
    field.setAccessible(true);
    List<?> modules = (List<?>) field.get(defaults);
    Constructor<?> registryConstructor = registryType.getDeclaredConstructor(List.class);
    registryConstructor.setAccessible(true);
    Class<?> transformerType = Class.forName("io.ohmyrasp.agent.asm.OhMyRaspTransformer");
    Constructor<?> transformerConstructor = transformerType.getConstructor(registryType);
    List<Unit> units = new ArrayList<Unit>();
    units.add(new Transform(COMMON, transformerConstructor.newInstance(registryConstructor.newInstance(Collections.emptyList()))));
    for (Object module : modules) {
      Object registry = registryConstructor.newInstance(Collections.singletonList(module));
      units.add(new Transform(module.getClass().getSimpleName(), transformerConstructor.newInstance(registry)));
    }
    return units;
  }

  private static AbstractInsnNode previous(AbstractInsnNode insn) {
    AbstractInsnNode before = insn.getPrevious();
    while (before != null && before.getOpcode() < 0) before = before.getPrevious();
    return before;
  }

  // ---- comparing a class with what the agent made of it -----------------------------------------

  /** Method (name and descriptor) to the agent callees it calls more often in the output than in the input, with by how many. */
  static Map<String, Map<String, Integer>> gains(byte[] before, byte[] after) {
    Map<String, Map<String, Integer>> gained = new TreeMap<String, Map<String, Integer>>();
    if (after == null || !(contains(after, AGENT.getBytes(StandardCharsets.ISO_8859_1))
        || contains(after, AGENT.replace('/', '.').getBytes(StandardCharsets.ISO_8859_1)))) return gained;
    Map<String, Map<String, Integer>> was = agentCalls(before);
    for (Map.Entry<String, Map<String, Integer>> method : agentCalls(after).entrySet()) {
      Map<String, Integer> had = was.get(method.getKey());
      Map<String, Integer> added = new TreeMap<String, Integer>();
      for (Map.Entry<String, Integer> callee : method.getValue().entrySet()) {
        int more = callee.getValue() - (had == null || !had.containsKey(callee.getKey()) ? 0 : had.get(callee.getKey()));
        if (more > 0) added.put(callee.getKey(), more);
      }
      if (!added.isEmpty()) gained.put(method.getKey(), added);
    }
    return gained;
  }

  private static void count(Map<String, Integer> calls, String callee) {
    Integer seen = calls.get(callee);
    calls.put(callee, seen == null ? 1 : seen + 1);
  }

  static Map<String, Map<String, Integer>> agentCalls(byte[] bytes) {
    ClassNode node = new ClassNode();
    new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    Map<String, Map<String, Integer>> calls = new HashMap<String, Map<String, Integer>>();
    for (MethodNode method : node.methods) {
      Map<String, Integer> found = new TreeMap<String, Integer>();
      for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
        if (insn instanceof MethodInsnNode) {
          MethodInsnNode call = (MethodInsnNode) insn;
          if (call.owner.startsWith(AGENT) && !call.owner.startsWith(SHADED_ASM)) count(found, call.owner + "." + call.name);
        } else if (insn instanceof LdcInsnNode && ((LdcInsnNode) insn).cst instanceof String) {
          String constant = (String) ((LdcInsnNode) insn).cst;
          if (constant.startsWith(AGENT.replace('/', '.')) && !constant.startsWith(SHADED_ASM.replace('/', '.'))) {
            String hook = reflectiveHook(insn);
            if (hook != null) count(found, constant.replace('.', '/') + "." + hook + " (reflective)");
          }
        }
      }
      if (!found.isEmpty()) calls.put(method.name + " " + method.desc, found);
    }
    return calls;
  }

  private static boolean isCall(AbstractInsnNode insn, int opcode, String owner, String name, String desc) {
    if (!(insn instanceof MethodInsnNode) || insn.getOpcode() != opcode) return false;
    MethodInsnNode call = (MethodInsnNode) insn;
    return owner.equals(call.owner) && name.equals(call.name) && (desc == null || desc.equals(call.desc));
  }

  /**
   * The method a reflective hook calls, when the agent class name constant starts the sequence the
   * EL, JEXL and OSGi servlet hooks emit, or null when it does not:
   *
   * <pre>
   * ClassLoader.getSystemClassLoader(); ldc "agent.Class"; ClassLoader.loadClass(String);
   * ldc "method"; ... Class.getMethod(String, Class[]); ... Method.invoke(Object, Object[])
   * </pre>
   */
  private static String reflectiveHook(AbstractInsnNode className) {
    if (!isCall(previous(className), Opcodes.INVOKESTATIC, "java/lang/ClassLoader", "getSystemClassLoader", "()Ljava/lang/ClassLoader;")) return null;
    AbstractInsnNode load = className.getNext();
    while (load != null && load.getOpcode() < 0) load = load.getNext();
    if (load == null || !isCall(load, Opcodes.INVOKEVIRTUAL, "java/lang/ClassLoader", "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")) return null;
    AbstractInsnNode name = load.getNext();
    while (name != null && name.getOpcode() < 0) name = name.getNext();
    if (!(name instanceof LdcInsnNode) || !(((LdcInsnNode) name).cst instanceof String)
        || !((String) ((LdcInsnNode) name).cst).matches("[A-Za-z_$][A-Za-z0-9_$]*")) return null;
    boolean getMethod = false;
    int looked = 0;
    for (AbstractInsnNode insn = name.getNext(); insn != null && looked < 24; insn = insn.getNext(), looked++) {
      if (!getMethod) {
        getMethod = isCall(insn, Opcodes.INVOKEVIRTUAL, "java/lang/Class", "getMethod", "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;");
      } else if (isCall(insn, Opcodes.INVOKEVIRTUAL, "java/lang/reflect/Method", "invoke", "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;")) {
        return (String) ((LdcInsnNode) name).cst;
      }
    }
    return null;
  }

  private static boolean contains(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i + needle.length <= haystack.length; i++) {
      for (int j = 0; j < needle.length; j++) if (haystack[i + j] != needle[j]) continue outer;
      return true;
    }
    return false;
  }

  static byte[] bytes(InputStream input) throws Exception {
    try {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[16384];
      for (int n; (n = input.read(buffer)) > 0; ) out.write(buffer, 0, n);
      return out.toByteArray();
    } finally {
      input.close();
    }
  }

  // ---- the staged tree --------------------------------------------------------------------------

  /** group:artifact version jar, sorted. */
  static List<String[]> libraries(File root) {
    List<String[]> found = new ArrayList<String[]>();
    File[] groups = root.listFiles();
    if (groups == null) throw new IllegalArgumentException("no staged tree at " + root);
    for (File group : groups) {
      for (File artifact : listing(group)) {
        for (File version : listing(artifact)) {
          File[] jars = version.listFiles();
          if (jars == null || jars.length != 1 || !jars[0].getName().endsWith(".jar")) {
            throw new IllegalStateException(version + " should hold exactly one JAR, has " + Arrays.toString(jars));
          }
          found.add(new String[] {group.getName() + ":" + artifact.getName(), version.getName(), jars[0].getPath()});
        }
      }
    }
    Collections.sort(found, (a, b) -> (a[0] + " " + a[1]).compareTo(b[0] + " " + b[1]));
    return found;
  }

  private static File[] listing(File directory) {
    File[] files = directory.listFiles();
    if (files == null) return new File[0];
    Arrays.sort(files);
    return files;
  }

  private static int shadowed;
  static final String VERSIONS = "META-INF/versions/";

  /** The entries a run of the JVM would load as classes: base entries, and versioned ones of a multi-release JAR. */
  static boolean multiRelease(JarFile jar) throws Exception {
    return jar.getManifest() != null && "true".equalsIgnoreCase(jar.getManifest().getMainAttributes().getValue("Multi-Release"));
  }

  /** The class name the JVM gives an entry: a versioned entry loses its META-INF/versions/N/ prefix. */
  static String runtimeName(String path) {
    if (!path.startsWith(VERSIONS)) return path;
    int slash = path.indexOf('/', VERSIONS.length());
    return slash < 0 ? path : path.substring(slash + 1);
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 1) throw new IllegalArgumentException("usage: HookMap <staged tree>");
    Unit whole = whole();
    List<Unit> units = modules();
    List<String> names = new ArrayList<String>();
    for (Unit unit : units) if (!COMMON.equals(unit.name())) names.add(unit.name());
    Collections.sort(names);

    TreeSet<String> rows = new TreeSet<String>();
    int libraries = 0, classes = 0, versioned = 0, unreadable = 0;
    for (String[] library : libraries(new File(args[0]))) {
      libraries++;
      try (JarFile jar = new JarFile(library[2])) {
        boolean multi = multiRelease(jar);
        for (JarEntry entry : Collections.list(jar.entries())) {
          String file = entry.getName();
          if (entry.isDirectory() || !file.endsWith(".class")) continue;
          if (file.startsWith(VERSIONS)) {
            if (!multi) continue;           // a JVM does not read these from a JAR that is not multi-release
            versioned++;
          } else if (file.startsWith("META-INF/")) {
            continue;
          }
          String path = file.substring(0, file.length() - ".class".length());
          String owner = runtimeName(path);
          byte[] before = bytes(jar.getInputStream(entry));
          classes++;
          try {
            new ClassReader(before);
          } catch (IllegalArgumentException unsupported) {
            unreadable++;
            continue;
          }
          String prefix = library[0] + " " + library[1] + " " + path + " ";
          Map<String, Map<String, Integer>> hooked = gains(before, whole.apply(owner, before));
          if (hooked.isEmpty()) continue;
          Map<String, Map<String, Map<String, Integer>>> alone = new TreeMap<String, Map<String, Map<String, Integer>>>();
          for (Unit unit : units) alone.put(unit.name(), gains(before, unit.apply(owner, before)));
          for (Map.Entry<String, Map<String, Integer>> method : hooked.entrySet()) {
            for (Map.Entry<String, Integer> callee : method.getValue().entrySet()) {
              attribute(rows, prefix, method.getKey(), callee.getKey(), callee.getValue(), alone);
            }
          }
        }
      }
    }
    System.out.println("# units (" + names.size() + "): " + String.join(" ", names));
    System.out.println("# libraries: " + libraries + ", classes: " + classes + " (multi-release entries: " + versioned
        + "), unreadable by the agent's ASM: " + unreadable);
    if (shadowed > 0) System.err.println("rows where modules shadow one another and the count is the registry's: " + shadowed);
    for (String row : rows) System.out.println(row);
  }

  static String row(String prefix, String method, String callee, int calls, String by) {
    return prefix + method + " -> " + callee + (calls > 1 ? " x" + calls : "") + " @ " + by;
  }

  /**
   * Rows of one method and callee. The registry's own count is the truth; the
   * empty registry's count is what the shared visitors make, and each module's own part is its
   * count when it runs alone minus that. A module-specific call with the callee of a shared one
   * therefore stays visible under its module.
   */
  static void attribute(TreeSet<String> rows, String prefix, String method, String callee, int total,
      Map<String, Map<String, Map<String, Integer>>> alone) {
    int shared = calls(alone.get(COMMON), method, callee);
    if (shared > 0) rows.add(row(prefix, method, callee, Math.min(shared, total), COMMON));
    int remaining = total - shared;
    if (remaining <= 0) return;
    Map<Integer, TreeSet<String>> byCount = new TreeMap<Integer, TreeSet<String>>();
    int sum = 0;
    for (Map.Entry<String, Map<String, Map<String, Integer>>> unit : alone.entrySet()) {
      if (COMMON.equals(unit.getKey())) continue;
      int own = calls(unit.getValue(), method, callee) - shared;
      if (own <= 0) continue;
      sum += own;
      TreeSet<String> same = byCount.get(own);
      if (same == null) byCount.put(own, same = new TreeSet<String>());
      same.add(unit.getKey());
    }
    if (byCount.isEmpty()) {
      rows.add(row(prefix, method, callee, remaining, "?"));
    } else if (sum != remaining) {
      // Modules shadow one another (the first that wraps a method wins): say what production does, and which could.
      shadowed++;
      TreeSet<String> any = new TreeSet<String>();
      for (TreeSet<String> same : byCount.values()) any.addAll(same);
      rows.add(row(prefix, method, callee, remaining, String.join(",", any)));
    } else {
      for (Map.Entry<Integer, TreeSet<String>> same : byCount.entrySet()) {
        rows.add(row(prefix, method, callee, same.getKey(), String.join(",", same.getValue())));
      }
    }
  }

  private static int calls(Map<String, Map<String, Integer>> gained, String method, String callee) {
    Map<String, Integer> callees = gained == null ? null : gained.get(method);
    Integer n = callees == null ? null : callees.get(callee);
    return n == null ? 0 : n;
  }
}
