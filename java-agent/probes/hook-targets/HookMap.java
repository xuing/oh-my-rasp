import io.ohmyrasp.agent.shaded.asm.ClassReader;
import io.ohmyrasp.agent.shaded.asm.tree.AbstractInsnNode;
import io.ohmyrasp.agent.shaded.asm.tree.ClassNode;
import io.ohmyrasp.agent.shaded.asm.tree.MethodInsnNode;
import io.ohmyrasp.agent.shaded.asm.tree.MethodNode;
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
 * Puts every class of every staged library through the packaged agent's transformer and prints which methods come out
 * with calls of the agent that they did not have before. The class files are not loaded, so nothing depends on what else
 * is there.
 *
 * <pre>java -cp &lt;this class&gt;:&lt;agent jar&gt; HookMap &lt;staged tree&gt;</pre>
 *
 * The staged tree is {@code <group>/<artifact>/<version>/<one jar>}. A row is one agent method that one method calls:
 *
 * <pre>group:artifact version class method descriptor -&gt; owner.method [xN] @ module[,module]</pre>
 *
 * with N the number of calls when there is more than one. The modules are those that add the call when they run alone.
 */
public final class HookMap {
  private static final String AGENT = "io/ohmyrasp/agent/";
  private static final String SHADED_ASM = "io/ohmyrasp/agent/shaded/asm/";

  /** The agent's transformer over the whole registry, or over one module of it. */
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

  /** Each module of the registry alone. */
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
    for (Object module : modules) {
      Object registry = registryConstructor.newInstance(Collections.singletonList(module));
      units.add(new Transform(module.getClass().getSimpleName(), transformerConstructor.newInstance(registry)));
    }
    return units;
  }

  // ---- comparing a class with what the agent made of it -----------------------------------------

  /** Method (name and descriptor) to the agent callees it calls more often in the output than in the input, with by how many. */
  static Map<String, Map<String, Integer>> gains(byte[] before, byte[] after) {
    Map<String, Map<String, Integer>> gained = new TreeMap<String, Map<String, Integer>>();
    if (after == null || !contains(after, AGENT.getBytes(StandardCharsets.ISO_8859_1))) return gained;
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
        }
      }
      if (!found.isEmpty()) calls.put(method.name + " " + method.desc, found);
    }
    return calls;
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
    for (Unit unit : units) names.add(unit.name());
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
          } else if (file.startsWith("META-INF/") || file.contains(".jar/")) {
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
              List<String> by = new ArrayList<String>();
              for (Map.Entry<String, Map<String, Map<String, Integer>>> unit : alone.entrySet()) {
                Map<String, Integer> own = unit.getValue().get(method.getKey());
                if (own != null && own.containsKey(callee.getKey())) by.add(unit.getKey());
              }
              int calls = callee.getValue();
              rows.add(prefix + method.getKey() + " -> " + callee.getKey() + (calls > 1 ? " x" + calls : "") + " @ " + String.join(",", by));
            }
          }
        }
      }
    }
    System.out.println("# units (" + names.size() + "): " + String.join(" ", names));
    System.out.println("# libraries: " + libraries + ", classes: " + classes + " (multi-release entries: " + versioned
        + "), unreadable by the agent's ASM: " + unreadable);
    for (String row : rows) System.out.println(row);
  }
}
