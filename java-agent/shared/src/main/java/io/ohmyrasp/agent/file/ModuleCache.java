package io.ohmyrasp.agent.file;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.xml.SystemArchiveOrigins;
import java.io.FileOutputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.function.Consumer;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;

/** Evidence for reporting a class-loader cache operation. Never changes enforcement. */
public final class ModuleCache {
  public static final String BASIS = "module_cache_class";
  public static final String MESSAGE = "Class loader opened a module cache destination";
  public static final String LOCAL_MESSAGE = "Class loader opened a cache destination from an unverified local archive";
  public static final String LOCAL_OPERATION = "JarFile.getInputStream";

  /** Both cases identify the operation. Only a read-only startup origin qualifies for observation. */
  public static final class Origin {
    public final String member;
    public final boolean readOnlyStartup;

    private Origin(String member, boolean readOnlyStartup) {
      this.member = member;
      this.readOnlyStartup = readOnlyStartup;
    }
  }

  private static final ThreadLocal<ModuleCache> NEXT = new ThreadLocal<ModuleCache>();
  private static final ThreadLocal<Boolean> INSPECTING = new ThreadLocal<Boolean>();
  private final Object lifetime = HookActivation.lifetime();
  private final WeakReference<JarFile> archive;
  private final WeakReference<Object> stream;
  private final WeakReference<Class<?>> caller;
  private final WeakReference<Class<?>> loader;
  private final String method;
  private final StackTraceElement callSite;
  private final String name;

  private ModuleCache(JarFile jar, Object input, String name, Class<?> caller, Class<?> loader,
      String method, StackTraceElement callSite) {
    archive = new WeakReference<JarFile>(jar);
    stream = new WeakReference<Object>(input);
    this.name = name;
    this.caller = new WeakReference<Class<?>>(caller);
    this.loader = new WeakReference<Class<?>>(loader);
    this.method = method;
    this.callSite = callSite;
  }

  /** Called on a successful return of the JDK JarFile reader. Never call an application getter. */
  public static void opened(Object input, Object jar, Object entry) {
    if (HookActivation.inactive()) return;
    if (NEXT.get() != null) NEXT.remove();
    try {
      if (input == null || jar == null || entry == null || jar.getClass() != JarFile.class
          || entry.getClass().getClassLoader() != null || input.getClass().getClassLoader() != null
          || !"java.util.jar.JarFile$JarFileEntry".equals(entry.getClass().getName())) return;
      String member;
      INSPECTING.set(Boolean.TRUE);
      try {
        member = ((ZipEntry) entry).getName();
      } finally {
        INSPECTING.remove();
      }
      if (!classMember(member)) return;
      Class<?>[] stack = frames();
      int i = after(stack, JarFile.class);
      if (i < 0 || i + 1 >= stack.length || !URLClassLoader.class.isAssignableFrom(stack[i + 1])) return;
      ClassLoader system = ClassLoader.getSystemClassLoader();
      if (system == null || stack[i].getClassLoader() != system || stack[i + 1].getClassLoader() != system
          || !sameCode(stack[i], stack[i + 1])) return;
      StackTraceElement[] trace = new Throwable().getStackTrace();
      int site = frame(trace, stack[i], stack[i + 1]);
      if (site >= 0) NEXT.set(new ModuleCache((JarFile) jar, input, member, stack[i], stack[i + 1],
          trace[site].getMethodName(), trace[site + 1]));
    } catch (Throwable unavailable) {
      // Never affect class loading on incomplete evidence.
    }
  }

  /** On older lines ZipEntry.getName is itself a hook. Our metadata read must not change its evidence. */
  public static boolean inspecting() {
    return INSPECTING.get() != null;
  }

  public static ModuleCache take() {
    ModuleCache current = NEXT.get();
    if (current != null) NEXT.remove();
    return current;
  }

  /** The same class-loader operation must still be live when the output stream opens. */
  public Origin origin(String path) {
    try {
      if (HookActivation.inactive() || lifetime != HookActivation.lifetime() || stream.get() == null
          || path == null || !path.endsWith(name)) return null;
      Class<?>[] stack = frames();
      int i = after(stack, FileOutputStream.class);
      if (i < 0 || i + 2 >= stack.length || stack[i] != caller.get()
          || stack[i + 1] != stack[i] || stack[i + 2] != loader.get()) return null;
      StackTraceElement[] trace = new Throwable().getStackTrace();
      int site = frame(trace, stack[i + 1], stack[i + 2]);
      if (site < 0 || !method.equals(trace[site].getMethodName()) || !callSite.equals(trace[site + 1])) return null;
      JarFile jar = archive.get();
      String temp = SystemArchiveOrigins.startupTemporaryDirectory();
      if (jar == null || temp == null || jar.size() == 0) return null;
      Path root = Paths.get(temp);
      if (root.getClass().getClassLoader() != null || !root.isAbsolute() || root.getParent() == null
          || !destination(root, path, name)) return null;
      Path source = Paths.get(jar.getName());
      if (!source.isAbsolute() || source.getParent() == null || source.getParent().getParent() == null
          || !ScriptFileWrite.nonDeploymentRoot(source.toString())) return null;
      boolean local = source.startsWith(root);
      if (local && !besideMember(source, path, name)) return null;
      if (!source.equals(source.toRealPath()) || !Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) return null;
      if (local) return new Origin(name, false);
      if (Files.isWritable(source) || Files.isWritable(source.getParent())
          || !SystemArchiveOrigins.startupDirectory(source.getParent())) return null;
      return new Origin(name, true);
    } catch (Throwable unavailable) {
      return null;
    }
  }

  // A module loader may unpack a temporary copy next to the package tree.
  // Even a byte-for-byte copy in that directory is not a trusted startup archive.
  static boolean besideMember(Path archive, String path, String member) {
    Path parent = archive.getParent();
    return parent != null && archive.getFileName().toString().endsWith(".jar")
        && archive.equals(archive.normalize()) && parent.resolve(member).toString().equals(path);
  }

  private static int frame(StackTraceElement[] trace, Class<?> caller, Class<?> loader) {
    for (int i = 0; i + 1 < trace.length; i++) {
      if (caller.getName().equals(trace[i].getClassName()) && loader.getName().equals(trace[i + 1].getClassName())) {
        return i;
      }
    }
    return -1;
  }

  static boolean classMember(String name) {
    if (name == null || name.length() > 512 || !name.endsWith(".class") || !name.contains("/html/")) return false;
    String[] parts = name.substring(0, name.length() - 6).split("/", -1);
    boolean html = false;
    for (int i = 0; i < parts.length; i++) {
      String part = parts[i];
      if (part.isEmpty()) return false;
      if ("html".equals(part)) {
        if (html || i == 0 || i == parts.length - 1) return false;
        html = true;
      } else if (!ScriptFileWrite.nonDeploymentRoot(part)) return false;
      for (int j = 0; j < part.length(); j++) {
        char c = part.charAt(j);
        if (c > 127 || Character.isISOControl(c)
            || !(j == 0 ? Character.isJavaIdentifierStart(c) : Character.isJavaIdentifierPart(c))) return false;
      }
    }
    return html;
  }

  static boolean destination(Path temp, String raw, String member) throws java.io.IOException {
    if (raw.length() > 1024 || !raw.endsWith("/" + member) || !classMember(member)) return false;
    String prefix = raw.substring(0, raw.length() - member.length());
    if (!ScriptFileWrite.nonDeploymentRoot(prefix) || prefix.indexOf('\\') >= 0
        || prefix.indexOf(':') >= 0 || prefix.indexOf('%') >= 0) return false;
    for (int i = 0; i < prefix.length(); i++) if (Character.isISOControl(prefix.charAt(i))) return false;
    Path path = Paths.get(raw);
    if (!path.startsWith(temp) || !raw.equals(path.toString()) || !path.equals(path.normalize())) return false;
    Path relative = temp.relativize(Paths.get(prefix));
    boolean cache = false;
    for (int i = 0; i < relative.getNameCount(); i++) {
      String part = relative.getName(i).toString();
      if (!cache && part.matches("\\.(?:[a-zA-Z0-9_-]+-)?cache") && i + 1 < relative.getNameCount()) cache = true;
      else if (!part.matches("[a-zA-Z0-9_-]+")) return false;
    }
    return cache && path.getParent().equals(path.getParent().toRealPath())
        && Files.notExists(path, LinkOption.NOFOLLOW_LINKS);
  }

  private static boolean sameCode(Class<?> a, Class<?> b) throws Exception {
    URL location = a.getProtectionDomain().getCodeSource().getLocation();
    return "file".equals(location.getProtocol()) && location.toURI().equals(
        b.getProtectionDomain().getCodeSource().getLocation().toURI());
  }

  private static int after(Class<?>[] stack, Class<?> owner) {
    if (stack == null) return -1;
    int index = 0;
    while (index < stack.length && stack[index] != owner) index++;
    while (index < stack.length && stack[index] == owner) index++;
    return index == stack.length ? -1 : index;
  }

  // A VM class reference is required. Never resolve a caller just by its name.
  private static Class<?>[] frames() throws ReflectiveOperationException {
    Class<?>[] classes = ContainerDeployment.callerClasses();
    if (classes != null) return classes;
    Class<?> walker = Class.forName("java.lang.StackWalker");
    Class<?> option = Class.forName("java.lang.StackWalker$Option");
    Object instance = walker.getMethod("getInstance", option).invoke(null, option.getField("RETAIN_CLASS_REFERENCE").get(null));
    final Method type = Class.forName("java.lang.StackWalker$StackFrame").getMethod("getDeclaringClass");
    final ArrayList<Class<?>> callers = new ArrayList<Class<?>>();
    walker.getMethod("forEach", Consumer.class).invoke(instance, new Consumer<Object>() {
      @Override public void accept(Object frame) {
        try {
          if (callers.size() < 32) callers.add((Class<?>) type.invoke(frame));
        } catch (ReflectiveOperationException failure) {
          throw new IllegalStateException(failure);
        }
      }
    });
    return callers.toArray(new Class<?>[callers.size()]);
  }
}
