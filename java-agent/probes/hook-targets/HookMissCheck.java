import io.ohmyrasp.agent.hookmiss.HookExpectation;
import io.ohmyrasp.agent.hookmiss.HookExpectations;
import io.ohmyrasp.agent.hookmiss.HookMissSink;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import io.ohmyrasp.agent.shaded.asm.ClassReader;
import io.ohmyrasp.agent.shaded.asm.ClassVisitor;
import io.ohmyrasp.agent.shaded.asm.MethodVisitor;
import io.ohmyrasp.agent.shaded.asm.Opcodes;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.File;
import java.lang.instrument.ClassFileTransformer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Runs the packaged agent's own transformer over its default registry, with its run-time hook-miss report on, over
 * the classes of the staged library JARs that the agent's expectation table names, and prints what the report sees.
 *
 * <pre>java -cp &lt;this class&gt;:&lt;agent jar&gt; HookMissCheck &lt;staged tree&gt;</pre>
 *
 * The table is the one in the agent JAR ({@code META-INF/ohmyrasp/hook-expectations/primary.txt}), the report
 * writes inline to a recorder, and it forgets what it reported before each class, so every library version counts
 * on its own. Two kinds of line:
 *
 * <pre>
 * claimed &lt;unit&gt; &lt;class&gt; &lt;library&gt; &lt;version&gt; &lt;methods of the class with a name the unit looks for&gt;
 * report &lt;unit&gt; &lt;class&gt; &lt;library&gt; &lt;version&gt; &lt;reason&gt;
 * </pre>
 *
 * check.py derives from the recorded map which claimed pairs the report must report.
 */
public final class HookMissCheck {
  private static final Pattern REPORT = Pattern.compile("^\"unit\":\"([^\"]+)\",\"class\":\"([^\"]+)\",\"reason\":\"([^\"]+)\"");
  private static final ClassLoader APPLICATION = new ClassLoader(null) {
    @Override protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
      if (name.startsWith("io.ohmyrasp.agent.")) return HookMissCheck.class.getClassLoader().loadClass(name);
      throw new ClassNotFoundException(name);
    }
  };

  public static void main(String[] args) throws Exception {
    if (args.length != 1) throw new IllegalArgumentException("usage: HookMissCheck <staged tree>");
    HookExpectations table = HookExpectations.load("primary");
    final List<String> written = new ArrayList<String>();
    HookMisses.start(table, new HookMissSink() {
      @Override public void write(String diagnostic, String fields) {
        if (!"hook_miss".equals(diagnostic)) throw new IllegalStateException("the limit was reached within one class: " + fields);
        written.add(fields);
      }

      @Override public ThreadMark enterOwnIo() {
        return null;
      }

      @Override public void exitOwnIo(ThreadMark entered) {}
    }, true);

    Class<?> registryType = Class.forName("io.ohmyrasp.agent.asm.HookRegistry");
    Object registry = registryType.getMethod("defaults").invoke(null);
    ClassFileTransformer transformer = (ClassFileTransformer)
        Class.forName("io.ohmyrasp.agent.asm.OhMyRaspTransformer").getConstructor(registryType).newInstance(registry);

    int checked = 0;
    for (String[] library : HookMap.libraries(new File(args[0]))) {
      try (JarFile jar = new JarFile(library[2])) {
        boolean multi = HookMap.multiRelease(jar);
        for (JarEntry entry : Collections.list(jar.entries())) {
          String file = entry.getName();
          if (entry.isDirectory() || !file.endsWith(".class")) continue;
          if (file.startsWith(HookMap.VERSIONS) ? !multi : file.startsWith("META-INF/") || file.contains(".jar/")) continue;
          String owner = HookMap.runtimeName(file.substring(0, file.length() - ".class".length()));
          HookExpectation[] expected = table.forClass(owner);
          if (expected == null) continue;
          byte[] bytes = HookMap.bytes(jar.getInputStream(entry));
          String where = library[0] + " " + library[1];
          for (HookExpectation expectation : expected) {
            System.out.println("claimed " + expectation.unit + " " + owner + " " + where + " " + named(bytes, expectation));
          }
          HookMisses.forget();
          written.clear();
          // The transform every Java version has; Java 9 and later wrap it in one with a leading Module.
          transformer.transform(APPLICATION, owner, null, null, bytes);
          for (String fields : written) {
            Matcher matcher = REPORT.matcher(fields);
            if (!matcher.find()) throw new IllegalStateException("not a hook-miss line: " + fields);
            System.out.println("report " + matcher.group(1) + " " + matcher.group(2).replace('.', '/') + " " + where + " " + matcher.group(3));
          }
          checked++;
        }
      }
    }
    System.err.println("hook-miss check: " + checked + " library classes the table names, " + table.size() + " table pairs");
  }

  /** How many methods of the class have a name the unit looks for. */
  static int named(byte[] bytes, final HookExpectation expectation) {
    final int[] count = new int[1];
    new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        if (expectation.looksFor(name)) count[0]++;
        return null;
      }
    }, ClassReader.SKIP_CODE);
    return count[0];
  }
}
