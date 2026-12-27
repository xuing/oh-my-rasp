import io.ohmyrasp.agent.asm.HookRegistry;
import java.io.File;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Collects what the agent makes of the classes of the platform. Java 8 source.
 *
 * <p>{@code main} writes the names of the classes that this JDK has and the hook tables name. As a second Java agent beside
 * the one under test, {@code before=NAMES} runs ahead of it, so that all of them are there when it comes. {@code
 * after=NAMES=DIRECTORY} runs when it has started, and writes each class as the agent made it, and what the JVM refused.
 */
public final class RewrittenClasses {
  public static void main(String[] arguments) throws IOException {
    HookRegistry registry = HookRegistry.defaults();
    Set<String> present = new TreeSet<String>();
    Set<String> absent = new TreeSet<String>(registry.ofThePlatform());
    int named = absent.size();
    for (String file : filesOfThePlatform()) {
      if (!file.endsWith(".class")) continue;
      String name = file.substring(0, file.length() - 6);
      // A line with a star names classes that ofThePlatform does not list.
      if (registry.names(name)) present.add(name.replace('/', '.'));
    }
    for (Iterator<String> each = present.iterator(); each.hasNext();) {
      String name = each.next();
      try {
        Class.forName(name, false, ClassLoader.getSystemClassLoader());
        absent.remove(name);
      } catch (ClassNotFoundException leftOut) {
        // The JDK has it in a module or an archive that a program does not get by itself.
        absent.add(name);
        each.remove();
      }
    }
    Files.write(Paths.get(arguments[0]), present, StandardCharsets.UTF_8);
    System.out.println(present.size() + " classes of the platform to verify. This Java does not have or not load: " + absent);
    if (absent.size() * 2 > named) throw new IllegalStateException("most of the " + named + " classes that the hook tables name are not found");
  }

  private static List<String> filesOfThePlatform() throws IOException {
    List<String> files = new ArrayList<String>();
    File library = new File(System.getProperty("java.home"), "lib");
    if (!new File(library, "rt.jar").isFile()) {
      Path modules = FileSystems.getFileSystem(URI.create("jrt:/")).getPath("/modules");
      for (Iterator<Path> all = Files.walk(modules).iterator(); all.hasNext();) {
        Path file = all.next();
        if (file.getNameCount() > 2) files.add(file.subpath(2, file.getNameCount()).toString());
      }
      return files;
    }
    for (File directory : new File[] {library, new File(library, "ext"), new File(library, "../../lib")}) {
      File[] archives = directory.listFiles();
      if (archives == null) continue;
      for (File archive : archives) {
        if (!archive.getName().endsWith(".jar")) continue;
        try (JarFile jar = new JarFile(archive)) {
          for (JarEntry entry : Collections.list(jar.entries())) files.add(entry.getName());
        }
      }
    }
    return files;
  }

  public static void premain(String options, Instrumentation jvm) throws Exception {
    String[] parts = options.split("=");
    List<String> names = Files.readAllLines(Paths.get(parts[1]), StandardCharsets.UTF_8);
    if (parts[0].equals("before")) {
      for (String name : names) linked(name);
      return;
    }
    Path directory = Files.createDirectory(Paths.get(parts[2]));
    Written written = new Written();
    List<String> refused = new ArrayList<String>();
    // The JVM asks the transformers in the order in which they came, so this one gets what the agent under test made.
    jvm.addTransformer(written, true);
    for (String name : names) {
      try {
        // BootstrapAgent keeps to itself what the JVM said to its own retransformation. The JVM says the same again here.
        jvm.retransformClasses(linked(name));
      } catch (Throwable failure) {
        refused.add(name + ": " + failure.toString().replaceAll("\\s+", " "));
      }
    }
    for (Map.Entry<String, byte[]> file : written.files.entrySet()) {
      if (names.contains(file.getKey())) Files.write(directory.resolve(file.getKey() + ".class"), file.getValue());
    }
    Files.write(directory.resolve("refused.txt"), refused, StandardCharsets.UTF_8);
  }

  /** The class after the JVM has verified it, where it does. It cannot list the methods before that. */
  private static Class<?> linked(String name) throws ClassNotFoundException {
    Class<?> type = Class.forName(name, false, ClassLoader.getSystemClassLoader());
    type.getDeclaredMethods();
    return type;
  }

  private static final class Written implements ClassFileTransformer {
    final Map<String, byte[]> files = new ConcurrentHashMap<String, byte[]>();

    @Override
    public byte[] transform(ClassLoader loader, String name, Class<?> loaded, ProtectionDomain domain, byte[] file) {
      if (loaded != null) files.put(loaded.getName(), file);
      return null;
    }
  }
}
