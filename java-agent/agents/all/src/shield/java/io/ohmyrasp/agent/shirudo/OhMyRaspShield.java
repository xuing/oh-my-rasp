package io.ohmyrasp.agent.shirudo;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/**
 * What the package for shirudo gives to shirudo's agent, which runs in each JVM and calls {@link #install} and
 * {@link #uninstall}.
 *
 * <p>Our hooks have to be on the bootstrap search, because classes of the platform call them, and the JVM takes only a JAR
 * file there. The one that shirudo keeps cannot be it. It holds this class, which the bootstrap loader must never find:
 * shirudo's loader asks that one first, and there this class would not see shirudo's. And we have been read from memory, so
 * by now the file may be another one. So we write a JAR into a directory that only the user of the JVM can enter, have the
 * JVM open it, and delete it. The JVM keeps it open, and nobody can change it.
 *
 * <p>The JVM keeps the classes too, until it ends, and takes no others under the same names. So each release goes into a
 * package named after what is in it, {@code io.r1a2b3c4} in place of {@code io.ohmyrasp}. When a release comes back, its
 * classes are there already. Another one finds its names free.
 *
 * <p>This class has a loader of its own and uses nothing of ours but by name, since only the classes on the bootstrap
 * search count.
 */
public final class OhMyRaspShield implements Shield {
  /** The names of all that goes to the bootstrap search, one in each line. The build writes it. */
  private static final String ENTRIES = "META-INF/ohmyrasp/shield.txt";
  /** What our classes name themselves by. The name of a release has the same length, so nothing in a class file moves. */
  private static final byte[] OURS = "ohmyrasp".getBytes(StandardCharsets.US_ASCII);

  /** Takes the agent out. Whoever has it can do that, so it stays in here. */
  private AutoCloseable running;

  @Override
  public void install(Context context) throws Exception {
    Map<String, byte[]> entries = entries();
    String release = release(entries);
    File directory = Files.createTempDirectory("ohmyrasp").toFile();
    File jar = new File(directory, "ohmyrasp.jar");
    try {
      write(entries, release.getBytes(StandardCharsets.US_ASCII), jar);
      Class<?> launcher = launcher(release);
      if (launcher == null) {
        append(context.instrumentation(), jar);
        launcher = launcher(release);
      }
      if (launcher == null) throw new IllegalStateException("the JVM does not find OhMyRASP after it took the JAR");
      running = (AutoCloseable) launcher.getMethod("startShield", Instrumentation.class, File.class).invoke(null, context.instrumentation(), jar);
    } catch (InvocationTargetException failure) {
      Throwable cause = failure.getCause();
      if (cause instanceof Error) throw (Error) cause;
      throw cause instanceof Exception ? (Exception) cause : failure;
    } finally {
      // Nobody else can get at what may stay there.
      jar.delete();
      directory.delete();
    }
  }

  @Override
  public void uninstall() throws Exception {
    AutoCloseable ending = running;
    running = null;
    if (ending != null) ending.close();
  }

  /** The launcher of that release on the bootstrap search, or null while the JVM does not hold it. */
  private static Class<?> launcher(String release) {
    try {
      return Class.forName("io." + release + ".agent.launch.AgentLauncher", true, null);
    } catch (ClassNotFoundException none) {
      return null;
    }
  }

  private static void append(Instrumentation instrumentation, File file) throws IOException {
    try (JarFile jar = new JarFile(file)) {
      instrumentation.appendToBootstrapClassLoaderSearch(jar);
    }
  }

  /** All that we carry but this class, by name. */
  private static Map<String, byte[]> entries() throws IOException {
    Map<String, byte[]> entries = new LinkedHashMap<>();
    for (String name : new String(read(ENTRIES), StandardCharsets.UTF_8).split("\n")) entries.put(name, read(name));
    return entries;
  }

  /** The name of a release. The same classes have the same one, whoever built them and whatever the settings beside them say. */
  private static String release(Map<String, byte[]> entries) throws Exception {
    MessageDigest classes = MessageDigest.getInstance("SHA-256");
    for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
      if (!entry.getKey().endsWith(".class")) continue;
      classes.update(entry.getKey().getBytes(StandardCharsets.UTF_8));
      classes.update(entry.getValue());
    }
    // A name begins with a letter.
    StringBuilder name = new StringBuilder("r");
    byte[] digest = classes.digest();
    for (int i = 0; name.length() < OURS.length; i++) name.append(Character.forDigit(digest[i] & 15, 16));
    return name.toString();
  }

  private static void write(Map<String, byte[]> entries, byte[] release, File jar) throws IOException {
    Manifest manifest = new Manifest();
    manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
    // The agent refuses a JAR with this and without the settings that belong to the package.
    manifest.getMainAttributes().putValue("OhMyRasp-Shirudo-Upatch", "true");
    try (JarOutputStream out = new JarOutputStream(new FileOutputStream(jar), manifest)) {
      out.setLevel(1);
      for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
        String name = entry.getKey();
        byte[] data = entry.getValue();
        // The other list of names, of the classes that the agent loads first.
        if (name.endsWith(".class") || name.startsWith("META-INF/ohmyrasp/preload/")) {
          name = new String(renamed(name.getBytes(StandardCharsets.UTF_8), release), StandardCharsets.UTF_8);
          data = renamed(data, release);
        }
        out.putNextEntry(new JarEntry(name));
        out.write(data);
        out.closeEntry();
      }
    }
  }

  /** {@code data} with the release in place of our name in every {@code io/ohmyrasp/} and {@code io.ohmyrasp.}. */
  private static byte[] renamed(byte[] data, byte[] release) {
    byte[] renamed = data.clone();
    for (int at = 3; at + OURS.length < data.length; at++) {
      byte between = data[at - 1];
      if (data[at] != OURS[0] || between != '/' && between != '.' || data[at - 2] != 'o' || data[at - 3] != 'i' || data[at + OURS.length] != between) continue;
      int same = 0;
      while (same < OURS.length && data[at + same] == OURS[same]) same++;
      if (same == OURS.length) System.arraycopy(release, 0, renamed, at, release.length);
    }
    return renamed;
  }

  private static byte[] read(String name) throws IOException {
    try (InputStream in = OhMyRaspShield.class.getClassLoader().getResourceAsStream(name)) {
      if (in == null) throw new IllegalStateException("the package has no " + name);
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] piece = new byte[8192];
      for (int count = in.read(piece); count >= 0; count = in.read(piece)) out.write(piece, 0, count);
      return out.toByteArray();
    }
  }
}
