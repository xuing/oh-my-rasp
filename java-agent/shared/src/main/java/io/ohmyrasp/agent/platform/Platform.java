package io.ohmyrasp.agent.platform;

import java.io.InputStream;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;

/**
 * Everything the agent does differently from one JDK to another. The agent is one JAR for Java 8 and every later
 * Java; a difference between JDKs is written here once, as a method with one implementation per JDK range, and
 * nothing outside this package asks which Java it runs on. A new difference becomes a new method here, not a version
 * test at the place that found it.
 *
 * <p>The implementation is chosen once, when this class initialises: {@link Jdk8Platform} on Java 8, and
 * {@code Jdk9Platform} on Java 9 and later. {@code Jdk9Platform} and its helpers live in the source set
 * {@code shared/src/jdk9}, are compiled for Java 9 and are never loaded on Java 8; the build does not lower them, so
 * they call the real {@code StackWalker}, {@code Module} and {@code ObjectInputFilter}. The classes named
 * {@code Jdk8*} are never loaded on Java 9 and later ({@link #runs}).
 *
 * <p>Hooks call these methods inside JDK classes: no implementation may use a lambda, a method reference or any
 * other {@code invokedynamic} site, and none may load a class of ours for the first time (the preload list names
 * them all).
 */
public abstract class Platform {
  private static final Platform CURRENT = choose();

  Platform() {}

  public static Platform get() {
    return CURRENT;
  }

  private static Platform choose() {
    String specification = System.getProperty("java.specification.version", "");
    if (specification.startsWith("1.")) return new Jdk8Platform();
    try {
      return (Platform) Class.forName("io.ohmyrasp.agent.platform.Jdk9Platform", true, Platform.class.getClassLoader())
          .getDeclaredConstructor().newInstance();
    } catch (ReflectiveOperationException | LinkageError missing) {
      throw new IllegalStateException("the agent JAR holds no platform implementation for Java " + specification, missing);
    }
  }

  /**
   * Whether a class of this package, named by its binary name, can load on the running Java. The preload skips the
   * ones that cannot: an implementation for another JDK range names types this JDK does not have.
   */
  public static boolean runs(String className) {
    return !className.startsWith("io.ohmyrasp.agent.platform.Jdk") || className.startsWith(CURRENT.ownClasses());
  }

  /**
   * The names of the system properties. This class is not lowered to Java 8. In one that is, the tool replaces the call
   * by its own, which gives the program a property that it did not have.
   */
  public static Set<String> propertyNames() {
    return System.getProperties().stringPropertyNames();
  }

  /** The common start of the binary names of this implementation's classes, for example {@code ...platform.Jdk8}. */
  abstract String ownClasses();

  // ---- The call stack ----

  /** Receives the class name of one frame; returns false to stop the walk. */
  public interface FrameNames {
    boolean frame(String className);
  }

  /**
   * Walks the calling thread's stack from the caller of this method outwards, reflection frames included, and stops
   * when {@code names} returns false. Frames are read one at a time: a caller that stops early does not pay for the
   * rest of the stack.
   */
  public abstract void callerNames(FrameNames names);

  /** The classes of the calling thread's frames, innermost first and at most {@code limit}, as the VM holds them. */
  public abstract Class<?>[] callerClasses(int limit);

  /** Receives one frame; returns false to stop the walk. */
  public interface Frames {
    /**
     * @param type the class called {@code className}, or null where the platform does not tell it: only for its own
     * @param call what {@link #methodOf} knows the method of, also after the walk
     */
    boolean frame(Class<?> type, String className, Object call);
  }

  /** The name of the method of a call. The platform takes longer to tell it than for the rest of a walk, and few are needed. */
  public abstract String methodOf(Object call);

  /**
   * Walks the calling thread's stack from the caller of this method outwards, with every frame the platform can show:
   * reflection, and the classes it makes for lambdas and method handles.
   */
  public abstract void callers(Frames frames);

  /** Whether {@code type} belongs to the Java platform itself, and neither to the program nor to a library. */
  public abstract boolean platformClass(Class<?> type);

  // ---- Threads ----

  /**
   * A new thread, not started, that runs {@code task} and has none of the creating thread's inheritable
   * thread-locals.
   */
  public abstract Thread isolatedThread(Runnable task, String name);

  // ---- Modules ----

  /** Whether code outside {@code type}'s module may call its public methods: its package is exported to everyone. */
  public abstract boolean exported(Class<?> type);

  /**
   * Whether {@code type} is the JDK's own compiler class: defined by the {@code jdk.compiler} module of the boot
   * layer, or on Java 8 by the JDK's tool class loader.
   */
  public abstract boolean platformCompiler(Class<?> type);

  /** The class file of the JDK's own compiler class {@code internalName}, or null when this JDK has no compiler. */
  public abstract InputStream platformCompilerClass(String internalName);

  /** Whether the frame is code of the JDK's own compiler. */
  public abstract boolean platformCompilerFrame(StackTraceElement frame);

  // ---- The class check of java.io.ObjectInputStream ----

  /** The agent's decision on one class a stream is about to deserialize. Set once at start by the agent. */
  public interface SerialClassCheck {
    /** True to reject {@code serialClass}; never throws. {@code stream} is the stream being read, when known. */
    boolean rejects(Class<?> serialClass, java.io.ObjectInputStream stream);
  }

  /** Installs the decision the woven {@code ObjectInputStream} asks. */
  public static void serialClassCheck(SerialClassCheck check) {
    SerialClassChecks.check = check;
  }

  /**
   * The visitor that weaves the class check into the method {@code name}{@code descriptor} of
   * {@code java.io.ObjectInputStream}, or {@code visitor} itself for a method that needs none. Java 9 and later
   * have the stream's own filter check, and the agent decides there, before the application's filter. Java 8 has it
   * only from 8u121, so there the agent decides where the stream has resolved the class, which is the same moment.
   * A rejection is the {@code InvalidClassException} the JDK's own filter throws on either.
   */
  public abstract MethodVisitor serialClassCheck(MethodVisitor visitor, String name, String descriptor);
}
