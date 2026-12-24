package sun.misc;

/** Compile-time stand-in for the JDK 8 interface of this name. Never packaged; see shared/build.gradle.kts. */
public interface JavaLangAccess {
  int getStackTraceDepth(Throwable t);

  StackTraceElement getStackTraceElement(Throwable t, int i);
}
