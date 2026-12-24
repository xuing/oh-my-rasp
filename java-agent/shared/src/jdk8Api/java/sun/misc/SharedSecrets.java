package sun.misc;

/** Compile-time stand-in for the JDK 8 class of this name. Never packaged; see shared/build.gradle.kts. */
public class SharedSecrets {
  public static JavaLangAccess getJavaLangAccess() {
    throw new UnsupportedOperationException();
  }
}
