package io.ohmyrasp.agent.file;

import io.ohmyrasp.agent.hook.HookActivation;
import java.io.File;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Iterator;

/** The specific class file being opened by javac, never a directory-wide grant. */
public final class JavacClassOutput {
  private static final String FILE = "com.sun.tools.javac.file.PathFileObject";
  private static final ThreadLocal<JavacClassOutput> CURRENT = new ThreadLocal<JavacClassOutput>();

  private final JavacClassOutput parent;
  private final Object lifetime;
  private final Object file;
  private final Object manager;

  private JavacClassOutput(Object file, Object manager) {
    this.parent = CURRENT.get();
    this.lifetime = HookActivation.lifetime();
    this.file = file;
    this.manager = manager;
  }

  public static Object enter(Object file, Object manager) {
    if (HookActivation.inactive()) return null;
    JavacClassOutput scope = new JavacClassOutput(file, manager);
    CURRENT.set(scope);
    return scope;
  }

  public static void exit(Object token) {
    if (token == null) return;
    if (CURRENT.get() != token) return;
    JavacClassOutput parent = ((JavacClassOutput) token).parent;
    if (parent == null) CURRENT.remove();
    else CURRENT.set(parent);
  }

  /** Called only for a background deployment-artifact finding. Missing evidence keeps the finding. */
  public static boolean matches(Object destination) {
    if (!(destination instanceof Path)) return false;
    JavacClassOutput scope = CURRENT.get();
    if (scope == null || scope.lifetime != HookActivation.lifetime() || HookActivation.inactive()) return false;
    try {
      Path path = (Path) destination;
      return path.getClass().getClassLoader() == null && HostFileSystem.contains(path)
          && compilerCaller() && scope.output(path);
    } catch (Throwable unavailable) {
      return false;
    }
  }

  private static boolean compilerCaller() throws ReflectiveOperationException {
    Method module = StackTraceElement.class.getMethod("getModuleName");
    StackTraceElement[] stack = new Throwable().getStackTrace();
    for (int i = 0; i + 3 < stack.length; i++) {
      if ("java.nio.file.Files".equals(stack[i].getClassName()) && "newOutputStream".equals(stack[i].getMethodName())) {
        return frame(module, stack[i + 1], FILE, "openOutputStream")
            && frame(module, stack[i + 2], "com.sun.tools.javac.jvm.ClassWriter", "writeClass")
            && frame(module, stack[i + 3], "com.sun.tools.javac.main.JavaCompiler", "genCode");
      }
    }
    return false;
  }

  private static boolean frame(Method module, StackTraceElement frame, String owner, String name)
      throws ReflectiveOperationException {
    return owner.equals(frame.getClassName()) && name.equals(frame.getMethodName())
        && "jdk.compiler".equals(module.invoke(frame));
  }

  // The bootstrap agent cannot link javax.tools directly. Use the exported API only on
  // the built-in file manager and directory object from the boot layer's jdk.compiler.
  boolean output(Path path) throws Exception {
    if (file == null || manager == null) return false;
    Class<?> type = manager.getClass();
    if (!"com.sun.tools.javac.file.JavacFileManager".equals(type.getName())
        || !"com.sun.tools.javac.file.PathFileObject$DirectoryFileObject".equals(file.getClass().getName())) {
      return false;
    }
    Method getModule = Class.class.getMethod("getModule");
    Object module = getModule.invoke(type);
    if (module != getModule.invoke(file.getClass())
        || !"jdk.compiler".equals(module.getClass().getMethod("getName").invoke(module))
        || module.getClass().getMethod("getLayer").invoke(module)
            != Class.forName("java.lang.ModuleLayer").getMethod("boot").invoke(null)) return false;
    ClassLoader loader = type.getClassLoader();
    Class<?> api = Class.forName("javax.tools.StandardJavaFileManager", false, loader);
    Class<?> location = Class.forName("javax.tools.JavaFileManager$Location", false, loader);
    Object classes = Class.forName("javax.tools.StandardLocation", false, loader).getField("CLASS_OUTPUT").get(null);
    if (api.getMethod("asPath", Class.forName("javax.tools.FileObject", false, loader)).invoke(manager, file) != path) {
      return false;
    }
    Iterable<?> roots = (Iterable<?>) api.getMethod("getLocation", location).invoke(manager, classes);
    if (roots == null) return false;
    Iterator<?> it = roots.iterator();
    if (!it.hasNext()) return false;
    Object root = it.next();
    if (root.getClass() != File.class || it.hasNext()) return false;
    String binary = (String) api.getMethod("inferBinaryName", location,
        Class.forName("javax.tools.JavaFileObject", false, loader)).invoke(manager, classes, file);
    return exactOutput(((File) root).toPath(), binary, path);
  }

  static boolean exactOutput(Path root, String binary, Path path) throws java.io.IOException {
    if (!ScriptFileWrite.packageOnly(path.toString()) || !root.isAbsolute()
        || !root.equals(root.normalize()) || !ScriptFileWrite.buildRoot(root.toString())
        || !path.startsWith(root) || !path.equals(path.normalize())
        || binary == null || binary.startsWith(".") || binary.endsWith(".") || binary.contains("..")
        || binary.indexOf('/') >= 0 || binary.indexOf('\\') >= 0
        || !root.resolve(binary.replace('.', '/') + ".class").equals(path)) return false;
    Path parent = path.getParent();
    if (!parent.equals(parent.toRealPath())) return false;
    LinkOption[] noLinks = {LinkOption.NOFOLLOW_LINKS};
    return Files.notExists(path, noLinks) || (Files.isRegularFile(path, noLinks)
        && Integer.valueOf(1).equals(Files.getAttribute(path, "unix:nlink", noLinks)));
  }
}
