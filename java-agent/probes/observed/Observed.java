import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

/**
 * Uses libraries one after the other. Each is alone with its own dependencies, so that two versions of one library can
 * be used in the same program.
 */
public final class Observed {
  private Observed() {}

  /** @param arguments a directory to work in, then for each use its name, its class and the directory of its libraries */
  public static void main(String[] arguments) throws Exception {
    URL classes = Observed.class.getProtectionDomain().getCodeSource().getLocation();
    for (int i = 1; i < arguments.length; i += 3) {
      File here = new File(arguments[0], arguments[i]);
      Files.createDirectory(here.toPath());
      System.out.println("use " + arguments[i]);
      List<URL> path = new ArrayList<>();
      path.add(classes);
      File[] libraries = new File(arguments[i + 2]).listFiles();
      if (libraries != null) for (File library : libraries) path.add(library.toURI().toURL());
      ClassLoader loader = new URLClassLoader(path.toArray(new URL[0]), ClassLoader.getSystemClassLoader().getParent());
      Thread.currentThread().setContextClassLoader(loader);
      // The recording shows by this file where a use begins.
      Files.write(new File(here, "begin").toPath(), new byte[0]);
      try {
        loader.loadClass("Use").getMethod("of", String.class, File.class).invoke(null, arguments[i + 1], here);
      } catch (InvocationTargetException failed) {
        System.out.println("failed");
        System.err.println(arguments[i] + " failed");
        failed.getCause().printStackTrace();
      }
    }
    System.out.flush();
    // Some libraries leave threads behind.
    Runtime.getRuntime().halt(0);
  }
}
