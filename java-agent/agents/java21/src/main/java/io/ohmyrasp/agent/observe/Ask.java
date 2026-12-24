package io.ohmyrasp.agent.observe;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/** Calls public methods of the program's objects, whose types the agent cannot name. No answer is null. */
final class Ask {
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
  static Object of(Object start, String... calls) {
    Object at = start;
    for (String call : calls) {
      if (at == null) return null;
      at = invoke(at, call);
    }
    return at;
  }

  static Object with(Object receiver, String call, Object argument) {
    return receiver == null ? null : invoke(receiver, call, argument);
  }

  private static Object invoke(Object receiver, String name, Object... arguments) {
    Class<?> type = receiver instanceof Class<?> named ? named : receiver.getClass();
    try {
      Method method = find(type, name, arguments);
      return method == null ? null : method.invoke(receiver, arguments);
    } catch (InvocationTargetException refused) {
      return null;
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unusable) {
      return null;
    }
  }

  /** The method as a public type declares it, because the class of the object itself is often not public. */
  private static Method find(Class<?> type, String name, Object[] arguments) {
    for (Class<?> at = type; at != null; at = at.getSuperclass()) {
      if (Modifier.isPublic(at.getModifiers())) {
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
