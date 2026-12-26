package sun.misc;

/** Compile-only: the part of the class of JDK 8 that the agent calls. */
public class Launcher {
  public static Launcher getLauncher() {
    throw new UnsupportedOperationException();
  }

  public ClassLoader getClassLoader() {
    throw new UnsupportedOperationException();
  }
}
