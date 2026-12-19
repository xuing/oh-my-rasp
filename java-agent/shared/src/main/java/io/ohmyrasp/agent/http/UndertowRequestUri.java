package io.ohmyrasp.agent.http;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/** Resolve an initial Undertow servlet request only inside its own live exchange. */
final class UndertowRequestUri {
  static final String REQUEST = "io.undertow.servlet.spec.HttpServletRequestImpl";
  private static final String CONTEXT = "io.undertow.servlet.handlers.ServletRequestContext";

  private UndertowRequestUri() {}

  private static final ClassValue<Access> ACCESS = new ClassValue<Access>() {
    @Override protected Access computeValue(Class<?> type) {
      try {
        return new Access(type);
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  static String read(Object request) throws ReflectiveOperationException {
    Access access = ACCESS.get(request.getClass());
    return access == null ? null : access.read(request);
  }

  private static final class Access {
    private final Class<?> contextType;
    private final Method current;
    private final Method original;
    private final Method dispatcher;
    private final Method exchange;
    private final Method complete;
    private final Field key;
    private final Method attachment;
    private final Method uri;

    Access(Class<?> requestType) throws ReflectiveOperationException {
      contextType = Class.forName(CONTEXT, false, requestType.getClassLoader());
      current = contextType.getDeclaredMethod("current");
      original = contextType.getDeclaredMethod("getOriginalRequest");
      dispatcher = contextType.getDeclaredMethod("getDispatcherType");
      key = contextType.getDeclaredField("ATTACHMENT_KEY");
      exchange = requestType.getDeclaredMethod("getExchange");
      Class<?> transport = exchange.getReturnType();
      if (!Modifier.isFinal(requestType.getModifiers()) || original.getReturnType() != requestType
          || !Modifier.isFinal(transport.getModifiers()) || !"io.undertow.server.HttpServerExchange".equals(transport.getName())) {
        throw new NoSuchMethodException();
      }
      complete = transport.getMethod("isComplete");
      attachment = transport.getMethod("getAttachment", key.getType());
      uri = requestType.getDeclaredMethod("getRequestURI");
    }

    String read(Object request) throws ReflectiveOperationException {
      Object context = current.invoke(null);
      if (context == null || context.getClass() != contextType || original.invoke(context) != request) return null;
      Object dispatch = dispatcher.invoke(context);
      if (!(dispatch instanceof Enum<?>) || !"REQUEST".equals(((Enum<?>) dispatch).name())) return null;
      Object active = exchange.invoke(request);
      if (active == null || !Boolean.FALSE.equals(complete.invoke(active))
          || attachment.invoke(active, key.get(null)) != context) return null;
      Object path = uri.invoke(request);
      return path instanceof String && !((String) path).isEmpty() ? (String) path : null;
    }
  }
}
