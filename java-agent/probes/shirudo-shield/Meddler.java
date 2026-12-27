import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Calls every public method of ours, as an expression that a client sent could, and attacks with the next request after each.
 * Then the call must have changed nothing.
 */
final class Meddler {
  private static final String CLASSES = "io/ohmyrasp/agent/";

  private Meddler() {}

  /**
   * @param jar the package
   * @param ours the package that the classes in there have in this JVM
   * @return how many methods it called, and those after which an attack went through
   */
  static String calls(String jar, String ours) throws Exception {
    List<String> opened = new ArrayList<>();
    int count = 0;
    for (Class<?> type : types(jar, ours)) {
      List<Callable<Object>> objects = new ArrayList<>();
      objects.add(() -> null);
      for (Method each : type.getMethods()) {
        if (Modifier.isStatic(each.getModifiers()) && each.getReturnType() == type && each.getParameterTypes().length == 0) objects.add(() -> each.invoke(null));
      }
      for (Constructor<?> each : type.getConstructors()) objects.add(() -> each.newInstance(values(each.getParameterTypes(), true)));
      for (Method method : type.getMethods()) {
        if (method.getDeclaringClass() == Object.class) continue;
        for (Callable<Object> object : Modifier.isStatic(method.getModifiers()) ? objects.subList(0, 1) : objects.subList(1, objects.size())) {
          for (boolean isSomething : new boolean[] {false, true}) {
            count++;
            if (!isStoppedAfter(() -> method.invoke(object.call(), values(method.getParameterTypes(), isSomething)))) opened.add(method.toString());
          }
        }
      }
    }
    return (count > 1000 ? "many" : count) + " calls, open after " + opened;
  }

  private static List<Class<?>> types(String jar, String ours) throws Exception {
    List<Class<?>> types = new ArrayList<>();
    try (JarFile file = new JarFile(jar)) {
      for (Enumeration<JarEntry> all = file.entries(); all.hasMoreElements(); ) {
        String name = all.nextElement().getName();
        if (!name.startsWith(CLASSES) || !name.endsWith(".class") || name.contains("/shaded/") || name.contains("/shirudo/")) continue;
        try {
          Class<?> type = Class.forName(ours + name.substring(CLASSES.length(), name.length() - ".class".length()).replace('/', '.'));
          if (Modifier.isPublic(type.getModifiers())) types.add(type);
        } catch (LinkageError ofAnotherJava) {
          // It names something that this Java does not have.
        }
      }
    }
    return types;
  }

  /** On a thread of its own, because a call may change what the agent thinks of the thread. */
  private static boolean isStoppedAfter(Callable<Object> call) throws InterruptedException {
    boolean[] isStopped = {true};
    Thread thread = new Thread(() -> {
      Program.serves(() -> {
        try {
          call.call();
        } catch (Throwable refused) {
          // Most of them do not like what they get.
        }
      });
      isStopped[0] = Program.isStopped();
    });
    thread.setDaemon(true);
    thread.start();
    thread.join(300); // some wait for work, and never attack
    return isStopped[0] && Program.isStopped();
  }

  private static Object[] values(Class<?>[] types, boolean isSomething) {
    Object[] values = new Object[types.length];
    for (int i = 0; i < values.length; i++) values[i] = value(types[i], isSomething);
    return values;
  }

  private static Object value(Class<?> type, boolean isSomething) {
    if (type == boolean.class) return isSomething;
    if (type == char.class) return 'x';
    if (type == byte.class) return (byte) 1;
    if (type == short.class) return (short) 1;
    if (type.isPrimitive()) return isSomething ? 1 : 0;
    if (!isSomething) return null;
    if (type.isAssignableFrom(String.class)) return "x";
    if (type == File.class) return new File("x");
    if (type == Class.class) return Meddler.class;
    if (type == Thread.class) return Thread.currentThread();
    if (type == byte[].class) return new byte[1];
    return type.isEnum() ? type.getEnumConstants()[0] : null;
  }
}
