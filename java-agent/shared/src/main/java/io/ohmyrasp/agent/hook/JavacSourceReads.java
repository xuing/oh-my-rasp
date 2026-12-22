package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.util.WeakOwners;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

/** Bind javac's actual source read to its submitted file without asking the application for a preview. */
public final class JavacSourceReads {
  /** Present on the JDK implementation only when its normal return was rewritten to check the returned content. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.METHOD)
  public @interface Observed {}

  /** One submitted task's handler. It receives the exact result of the real source read. */
  public interface Observer { void read(CharSequence source); }

  private static final Class<?> COPIED_LIST = Collections.unmodifiableList(new ArrayList<Object>()).getClass();
  private static final String WRAPPER = "com.sun.tools.javac.api.ClientCodeWrapper";
  private static final ClassValue<Boolean> PLATFORM = new ClassValue<Boolean>() {
    @Override protected Boolean computeValue(Class<?> wrapper) {
      try {
        Method getModule;
        try {
          getModule = Class.class.getMethod("getModule");
        } catch (NoSuchMethodException java8) {
          Class<?> provider = Class.forName("javax.tools.ToolProvider", false, null);
          return wrapper.getClassLoader() == provider.getMethod("getSystemToolClassLoader").invoke(null);
        }
        Object module = getModule.invoke(wrapper);
        Class<?> layer = Class.forName("java.lang.ModuleLayer", false, null);
        return "jdk.compiler".equals(module.getClass().getMethod("getName").invoke(module))
            && module.getClass().getMethod("getLayer").invoke(module) == layer.getMethod("boot").invoke(null);
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) { return false; }
    }
  };
  private final WeakOwners<Binding> bound = new WeakOwners<Binding>();
  private final JavacUnitTraversal.Observer fallback;

  private static final class Binding extends WeakReference<Object> {
    final Object lifetime = HookActivation.lifetime();
    final Observer observer;
    Binding(Object file, Observer observer) { super(file); this.observer = observer; }
  }

  public JavacSourceReads(JavacUnitTraversal.Observer fallback) { this.fallback = fallback; }

  // Only passed into the platform wrapper's own copy operation, never passed to an arbitrary provider.
  private final class Input implements Iterable<Object> {
    final Iterable<?> original;
    final Class<?> wrapper;
    final Object lifetime = HookActivation.lifetime();
    final List<Object> files = new ArrayList<Object>();
    final Observer observer;
    boolean copying = true;
    Input(Iterable<?> original, Class<?> wrapper, Observer observer) {
      this.original = original; this.wrapper = wrapper; this.observer = observer;
    }
    JavacSourceReads owner() { return JavacSourceReads.this; }
    @Override public Iterator<Object> iterator() {
      final Iterator<?> it = original.iterator();
      if (it == null) return null;
      return new Iterator<Object>() {
        @Override public boolean hasNext() { return it.hasNext(); }
        @Override public Object next() {
          Object file = it.next();
          if (!HookActivation.inactive() && lifetime == HookActivation.lifetime()) {
            if (copying) files.add(file);
            else fallback.inspect(file);
          }
          return file;
        }
        @Override public void remove() { it.remove(); }
      };
    }
  }

  public Iterable<?> collect(Iterable<?> original, Class<?> wrapper, Observer observer) {
    if (!WRAPPER.equals(wrapper.getName()) || !PLATFORM.get(wrapper)) return JavacUnitTraversal.checking(original, fallback);
    return new Input(JavacUnitTraversal.original(original, fallback), wrapper, observer);
  }

  /** Never ask an application file object for a name or URI. Only javac's own plain files qualify. */
  public static boolean mavenSource(Object file) {
    if (file == null) return false;
    Class<?> type = file.getClass();
    String name = type.getName();
    if (!"com.sun.tools.javac.file.RegularFileObject".equals(name)
        && !"com.sun.tools.javac.file.PathFileObject$SimpleFileObject".equals(name)) return false;
    try {
      if (!PLATFORM.get(type) || !mavenCompiler(Thread.currentThread().getStackTrace())) return false;
      Class<?> api = Class.forName("javax.tools.FileObject", false, type.getClassLoader());
      Object path = api.getMethod("getName").invoke(file);
      return path instanceof String && projectSource((String) path);
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
      return false;
    }
  }

  static boolean projectSource(String path) {
    if (path == null || !path.startsWith("/") || !path.endsWith(".java")
        || path.contains("//") || path.contains("/../") || path.contains("/./")
        || path.indexOf('\\') >= 0 || path.indexOf('%') >= 0) return false;
    return path.indexOf("/src/main/java/") > 0 || path.indexOf("/src/test/java/") > 0;
  }

  static boolean mavenCompiler(StackTraceElement[] frames) {
    // Only a direct Maven -> Plexus -> standard tool invocation. A nested compiler task
    // created by a processor or script has a different caller and is checked normally.
    int i = 0;
    while (i < frames.length && !"com.sun.tools.javac.api.JavacTool".equals(frames[i].getClassName())) i++;
    if (i == frames.length) return false;
    while (i < frames.length && frame(frames[i], "com.sun.tools.javac.api.JavacTool", "getTask")) i++;
    return i + 4 < frames.length
        && frame(frames[i], "org.codehaus.plexus.compiler.javac.JavaxToolsCompiler", "compileInProcess")
        && frame(frames[i + 1], "org.codehaus.plexus.compiler.javac.JavacCompiler", "performCompile")
        && frame(frames[i + 2], "org.apache.maven.plugin.compiler.AbstractCompilerMojo", "execute")
        && (frame(frames[i + 3], "org.apache.maven.plugin.compiler.CompilerMojo", "execute")
            || frame(frames[i + 3], "org.apache.maven.plugin.compiler.TestCompilerMojo", "execute"))
        && frame(frames[i + 4], "org.apache.maven.plugin.DefaultBuildPluginManager", "executeMojo");
  }

  private static boolean frame(StackTraceElement frame, String type, String method) {
    return type.equals(frame.getClassName()) && method.equals(frame.getMethodName());
  }

  public void finish(Iterable<?> handoff, Iterable<?> result) {
    if (!(handoff instanceof Input)) return;
    Input input = (Input) handoff;
    if (input.owner() != this || !input.copying || input.lifetime != HookActivation.lifetime()) return;
    input.copying = false;
    try {
      // The standard adapter copies to a new ArrayList and returns its unmodifiable view.
      List<?> copy = result != null && result.getClass() == COPIED_LIST ? (List<?>) result : null;
      if (copy != null && copy.size() != input.files.size()) copy = null;
      for (int i = 0; i < input.files.size(); i++) {
        Object original = input.files.get(i);
        if (copy == null || !bind(copy.get(i), original, input.wrapper, input.observer)) fallback.inspect(original);
      }
    } finally {
      input.files.clear();
    }
  }

  private boolean bind(Object copy, Object original, Class<?> wrapper, Observer observer) {
    if (copy == null || original == null || copy == original
        || copy.getClass().getClassLoader() != wrapper.getClassLoader()
        || !"com.sun.tools.javac.api.ClientCodeWrapper$WrappedJavaFileObject".equals(copy.getClass().getName())) return false;
    try {
      Method read = copy.getClass().getMethod("getCharContent", Boolean.TYPE);
      Class<?> owner = read.getDeclaringClass();
      if (!"com.sun.tools.javac.api.ClientCodeWrapper$WrappedFileObject".equals(owner.getName())
          || owner.getEnclosingClass() != wrapper || !read.isAnnotationPresent(Observed.class)) return false;
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) { return false; }
    Binding binding = new Binding(original, observer);
    return bound.putIfAbsent(copy, binding) == binding;
  }

  public void observed(CharSequence text, Object wrapper, Object source) {
    Binding value = bound.get(wrapper);
    if (value != null && value.lifetime == HookActivation.lifetime() && value.get() == source) value.observer.read(text);
  }
}
