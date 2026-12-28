import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A shield that changes nothing and keeps the class files that name OhMyRASP, each in the form that the JVM took last. It is
 * installed behind OhMyRASP, so it sees each class after it, and looks at every class once then.
 */
public final class Witness implements Shield, ClassFileTransformer {
  /** A shield has its classes in a package named after the release. */
  private static final Pattern OURS = Pattern.compile("io/(ohmyrasp|r[0-9a-f]{7})/agent/");

  /** Holds the class files that name it. Whether they call it as well is for others to find out. */
  private final Path directory = Paths.get(System.getProperty("java.io.tmpdir"), "witness");
  private Instrumentation instrumentation;

  @Override public void install(Context context) throws Exception {
    instrumentation = context.instrumentation();
    Files.createDirectories(directory);
    instrumentation.addTransformer(this, true);
    List<Class<?>> all = new ArrayList<>();
    for (Class<?> loaded : instrumentation.getAllLoadedClasses()) {
      // Java 8 breaks down when it writes out one of the classes that it makes for method handles. Their names have a slash.
      boolean isMade = loaded.getName().indexOf('/') >= 0;
      if (instrumentation.isModifiableClass(loaded) && !loaded.isArray() && !isMade && !OURS.matcher(loaded.getName().replace('.', '/')).lookingAt()) all.add(loaded);
    }
    instrumentation.retransformClasses(all.toArray(new Class<?>[0]));
  }

  /** The JVM makes such classes for calls by reflection, also for those of the agent to itself. */
  private static final String ACCESSOR = "/reflect/Generated";

  @Override public byte[] transform(ClassLoader loader, String name, Class<?> loaded, ProtectionDomain domain, byte[] file) {
    // The program loads some of its own classes again and lets go of them, and nobody says when they are gone.
    if (name == null || name.equals("Witness") || name.contains(ACCESSOR) || OURS.matcher(name).lookingAt() || loader != null && loader.getClass().getName().endsWith("URLClassLoader")) return null;
    String key = name + '@' + System.identityHashCode(loader);
    boolean names = OURS.matcher(new String(file, StandardCharsets.ISO_8859_1)).find();
    try {
      Path kept = directory.resolve(key.replace('/', '.') + ".class");
      if (names) Files.write(kept, file);
      else Files.deleteIfExists(kept);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
    return null;
  }

  @Override public void uninstall() throws IOException {
    instrumentation.removeTransformer(this);
    try (DirectoryStream<Path> files = Files.newDirectoryStream(directory)) {
      for (Path file : files) Files.delete(file);
    }
  }
}
