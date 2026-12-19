package io.ohmyrasp.agent.http;

import java.lang.reflect.Field;

/** A native path for built-in classification only. Explicit wrapper policies still read the wrapper. */
public final class InitialServletUri {
  private InitialServletUri() {}

  private static final ClassValue<Field> STANDARD_DELEGATE = new ClassValue<Field>() {
    @Override protected Field computeValue(Class<?> type) {
      for (Class<?> base = type; base != null; base = base.getSuperclass()) {
        String name = base.getName();
        if (!"javax.servlet.ServletRequestWrapper".equals(name)
            && !"jakarta.servlet.ServletRequestWrapper".equals(name)) continue;
        try {
          // A wrapper with its own delegate contract cannot be bound through this field.
          if (type.getMethod("getRequest").getDeclaringClass() != base) return null;
          Field field = base.getDeclaredField("request");
          field.setAccessible(true);
          return field;
        } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
          return null;
        }
      }
      return null;
    }
  };

  public static String forRequest(Object request) {
    Object original = unwrap(request);
    if (original == null) return null;
    if (UndertowRequestUri.REQUEST.equals(original.getClass().getName())) {
      try {
        return UndertowRequestUri.read(original);
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
    return JettyRequestUri.readNative(original);
  }

  static Object unwrap(Object request) {
    try {
      for (int depth = 0; request != null && depth < 32; depth++) {
        Field delegate = STANDARD_DELEGATE.get(request.getClass());
        if (delegate == null) return request;
        request = delegate.get(request);
      }
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
      // Unreadable and cyclic wrappers supply no native path.
    }
    return null;
  }
}
