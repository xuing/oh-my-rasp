package io.ohmyrasp.agent.platform;

import java.io.InputStream;
import java.text.Normalizer;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import sun.misc.JavaLangAccess;
import sun.misc.SharedSecrets;

/** Java 8: no modules, no {@code StackWalker}, and a stream filter only from 8u121. */
final class Jdk8Platform extends Platform {
  private static final String SELF = Jdk8Platform.class.getName();
  private static final String CHECKS = "io/ohmyrasp/agent/platform/Jdk8SerialChecks";
  private static final String STREAM = "java/io/ObjectInputStream";
  private static final String TOOLS = "javax.tools.ToolProvider";

  /** Reads one frame of a filled-in Throwable at a time; null on a JVM that does not offer it. */
  private final JavaLangAccess frames = javaLangAccess();
  private final Frames classes = new Frames();

  Jdk8Platform() {
    // This Java reads its tables of letters from an archive when it meets the first one outside ASCII. Our hooks would see
    // that in the middle of our own work, which needs the tables. So they are read now, before any hook acts.
    Normalizer.normalize("\uff41", Normalizer.Form.NFKC);
  }

  @Override String ownClasses() {
    return "io.ohmyrasp.agent.platform.Jdk8";
  }

  private static JavaLangAccess javaLangAccess() {
    try {
      return SharedSecrets.getJavaLangAccess();
    } catch (Throwable unavailable) {
      return null;
    }
  }

  @Override public void callerNames(FrameNames names) {
    Throwable here = new Throwable();
    JavaLangAccess access = frames;
    if (access == null) {
      StackTraceElement[] all = here.getStackTrace();
      for (int i = 0; i < all.length; i++) {
        if (i == 0 && SELF.equals(all[i].getClassName())) continue;
        if (!names.frame(all[i].getClassName())) return;
      }
      return;
    }
    // The VM has recorded the frames; each element is built only when it is asked for.
    int depth = access.getStackTraceDepth(here);
    for (int i = 0; i < depth; i++) {
      String name = access.getStackTraceElement(here, i).getClassName();
      if (i == 0 && SELF.equals(name)) continue;
      if (!names.frame(name)) return;
    }
  }

  /** The classes of this thread's frames, innermost first. */
  private static final class Frames extends SecurityManager {
    Class<?>[] classes() {
      return getClassContext();
    }
  }

  @Override public Class<?>[] callerClasses(int limit) {
    Class<?>[] all = classes.classes();
    int from = 0;
    while (from < all.length && (all[from] == Frames.class || all[from] == Jdk8Platform.class)) from++;
    Class<?>[] callers = new Class<?>[Math.min(limit, all.length - from)];
    System.arraycopy(all, from, callers, 0, callers.length);
    return callers;
  }

  @Override public void callers(Platform.Frames visitor) {
    Class<?>[] known = classes.classes();
    int next = 0;
    while (next < known.length && (known[next] == Frames.class || known[next] == Jdk8Platform.class)) next++;
    Throwable here = new Throwable();
    JavaLangAccess access = frames;
    StackTraceElement[] all = access == null ? here.getStackTrace() : null;
    int depth = access == null ? all.length : access.getStackTraceDepth(here);
    boolean own = true;
    for (int i = 0; i < depth; i++) {
      StackTraceElement frame = access == null ? all[i] : access.getStackTraceElement(here, i);
      String name = frame.getClassName();
      if (own && SELF.equals(name)) continue;
      own = false;
      // The VM leaves native methods and what reflection is made of out of the list of classes. What it made for a lambda
      // is in the list, and a trace does not show it.
      int at = next;
      while (at < known.length && !known[at].getName().equals(name) && isUnnamed(known[at])) at++;
      Class<?> type = at < known.length && known[at].getName().equals(name) ? known[at] : null;
      if (type != null && !frame.isNativeMethod()) next = at + 1;
      if (!visitor.frame(type, name, frame)) return;
    }
  }

  @Override public String methodOf(Object call) {
    return ((StackTraceElement) call).getMethodName();
  }

  /** Whether other code cannot name this class. */
  private static boolean isUnnamed(Class<?> type) {
    return type.getName().indexOf('/') >= 0;
  }

  @Override public boolean platformClass(Class<?> type) {
    ClassLoader loader = type.getClassLoader();
    return loader == null || loader == EXTENSIONS;
  }

  /** The loader of the JDK's extension directory: the one above the loader of the class path. */
  private static final ClassLoader EXTENSIONS = sun.misc.Launcher.getLauncher().getClassLoader().getParent();

  @Override public Thread isolatedThread(Runnable task, String name) {
    // Java 8 always copies the creator's inheritable thread-locals, and has the program make each copy. So the creator has none
    // meanwhile.
    Thread creator = Thread.currentThread();
    try {
      java.lang.reflect.Field inheritable = Thread.class.getDeclaredField("inheritableThreadLocals");
      inheritable.setAccessible(true);
      Object own = inheritable.get(creator);
      inheritable.set(creator, null);
      try {
        return new Thread(null, task, name);
      } finally {
        inheritable.set(creator, own);
      }
    } catch (ReflectiveOperationException | RuntimeException unavailable) {
      // A JVM that lays Thread out differently: the copies stay, and no thread of ours ever reads one.
      return new Thread(null, task, name);
    }
  }

  @Override public boolean exported(Class<?> type) {
    return true;
  }

  @Override public boolean platformCompiler(Class<?> type) {
    ClassLoader tools = toolLoader();
    return tools != null && type.getClassLoader() == tools;
  }

  @Override public InputStream platformCompilerClass(String internalName) {
    ClassLoader tools = toolLoader();
    return tools == null ? null : tools.getResourceAsStream(internalName + ".class");
  }

  @Override public boolean platformCompilerFrame(StackTraceElement frame) {
    // A frame names no loader on Java 8: nothing shows that it is the JDK's own compiler.
    return false;
  }

  /** The loader the JDK reads its own tools.jar with; null on a JRE. The agent cannot link javax.tools directly. */
  private static ClassLoader toolLoader() {
    try {
      return (ClassLoader) Class.forName(TOOLS, false, null).getMethod("getSystemToolClassLoader").invoke(null);
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
      return null;
    }
  }

  @Override public MethodVisitor serialClassCheck(MethodVisitor visitor, String name, String descriptor) {
    final String resolver;
    final String resolverDescriptor;
    final String check;
    if ("readNonProxyDesc".equals(name)) {
      resolver = "resolveClass";
      resolverDescriptor = "(Ljava/io/ObjectStreamClass;)Ljava/lang/Class;";
      check = "resolved";
    } else if ("readProxyDesc".equals(name)) {
      resolver = "resolveProxyClass";
      resolverDescriptor = "([Ljava/lang/String;)Ljava/lang/Class;";
      check = "proxyResolved";
    } else {
      return visitor;
    }
    return new MethodVisitor(Opcodes.ASM9, visitor) {
      @Override public void visitMethodInsn(int opcode, String owner, String method, String desc, boolean itf) {
        super.visitMethodInsn(opcode, owner, method, desc, itf);
        if (opcode == Opcodes.INVOKEVIRTUAL && STREAM.equals(owner) && resolver.equals(method)
            && resolverDescriptor.equals(desc)) {
          super.visitInsn(Opcodes.DUP);
          super.visitVarInsn(Opcodes.ALOAD, 0);
          super.visitMethodInsn(Opcodes.INVOKESTATIC, CHECKS, check, "(Ljava/lang/Class;L" + STREAM + ";)V", false);
        }
      }
    };
  }
}
