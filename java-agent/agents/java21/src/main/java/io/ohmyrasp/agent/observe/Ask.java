package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.platform.Platform;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Calls public methods of the program's objects, whose types the agent cannot name. No answer is null. */
public final class Ask {
  /** Stands for a method that a type does not have. */
  private static final Object NONE = new Object();

  /** The methods that somebody asked for before, of every type. */
  private static final ClassValue<Map<String, Object>> METHODS = new ClassValue<>() {
    @Override
    protected Map<String, Object> computeValue(Class<?> type) {
      return new ConcurrentHashMap<>();
    }
  };

  /** Set while this thread waits for an answer. */
  private static final ThreadLocal<Boolean> ASKING = new ThreadLocal<>();

  private Ask() {}

  /** The class called {@code name} as {@code loader}, or the loader of the current work, knows it, or null. */
  static Class<?> type(String name, ClassLoader loader) {
    for (ClassLoader each : new ClassLoader[] {loader, Thread.currentThread().getContextClassLoader()}) {
      if (each == null) continue;
      try {
        return Class.forName(name, false, each);
      } catch (ClassNotFoundException | LinkageError unknown) {
        // The other one may know it.
      }
    }
    return null;
  }

  /** What a chain of calls without arguments leads to. It starts at an object, or at the static methods of a class. */
  public static Object of(Object start, String... calls) {
    Object at = start;
    for (String call : calls) {
      if (at == null) return null;
      at = invoke(at, call);
    }
    return at;
  }

  public static Object with(Object receiver, String call, Object argument) {
    return receiver == null ? null : invoke(receiver, call, argument);
  }

  /** The answer as text, or "". */
  public static String text(Object receiver, String call) {
    Object answer = of(receiver, call);
    return answer == null ? "" : answer.toString();
  }

  /** What {@code object} says as text, or "" when it cannot. The program would not have asked it, and must not fail because we did. */
  static String text(Object object) {
    try {
      String text = object.toString();
      return text == null ? "" : text;
    } catch (RuntimeException | Error broken) {
      return "";
    }
  }

  /** Whether {@code type}, or something that it extends or implements, has one of these names. */
  static boolean isA(Class<?> type, String... names) {
    if (type == null) return false;
    for (String name : names) if (type.getName().equals(name)) return true;
    for (Class<?> each : type.getInterfaces()) if (isA(each, names)) return true;
    return isA(type.getSuperclass(), names);
  }

  private static Object invoke(Object receiver, String name, Object... arguments) {
    Class<?> type = receiver instanceof Class<?> named ? named : receiver.getClass();
    Map<String, Object> known = METHODS.get(type);
    String key = arguments.length == 0 ? name : name + ' ' + arguments[0].getClass().getName();
    try {
      Object method = known.get(key);
      if (method == null) {
        method = find(type, name, arguments);
        known.put(key, method == null ? NONE : method);
      }
      if (!(method instanceof Method callable)) return null;
      // To answer us, the program may load a session that an attacker wrote. That is judged like everything else it does,
      // only without another question.
      if (ASKING.get() != null) return null;
      ASKING.set(true);
      try {
        return callable.invoke(receiver, arguments);
      } finally {
        ASKING.remove();
      }
    } catch (InvocationTargetException refused) {
      return null;
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unusable) {
      return null;
    }
  }

  /** The method as a public type declares it, because the class of the object itself is often not public. */
  private static Method find(Class<?> type, String name, Object[] arguments) {
    for (Class<?> at = type; at != null; at = at.getSuperclass()) {
      if (Modifier.isPublic(at.getModifiers()) && Platform.get().exported(at)) {
        Method method = declared(at, name, arguments);
        if (method != null) return method;
      }
      for (Class<?> each : at.getInterfaces()) {
        Method method = find(each, name, arguments);
        if (method != null) return method;
      }
    }
    return null;
  }

  private static Method declared(Class<?> type, String name, Object[] arguments) {
    for (Method method : type.getDeclaredMethods()) {
      if (!method.getName().equals(name) || !Modifier.isPublic(method.getModifiers()) || method.isBridge()) continue;
      Class<?>[] parameters = method.getParameterTypes();
      if (parameters.length != arguments.length) continue;
      if (parameters.length == 0 || parameters[0].isInstance(arguments[0]) || parameters[0] == boolean.class && arguments[0] instanceof Boolean) {
        return method;
      }
    }
    return null;
  }
}
