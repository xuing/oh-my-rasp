package io.ohmyrasp.agent.http;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

/** The native URI of an initial Jetty HTTP/1 servlet request, while its connection is current. */
public final class JettyRequestUri {
  private static final String REQUEST = "org.eclipse.jetty.server.Request";

  private JettyRequestUri() {}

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

  private static final ClassValue<Access> NATIVE = new ClassValue<Access>() {
    @Override protected Access computeValue(Class<?> type) {
      try {
        return new Access(type);
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  /** No dispatch state is kept on a pooled request or carried to another thread. */
  public static String forInitialRequest(Object request) {
    try {
      for (int depth = 0; request != null && depth < 32; depth++) {
        Class<?> type = request.getClass();
        if (REQUEST.equals(type.getName())) {
          Access nativeAccess = NATIVE.get(type);
          return nativeAccess == null ? null : nativeAccess.read(request);
        }
        if (JettyMappedDispatch.EE10.equals(type.getName()) || JettyMappedDispatch.EE11.equals(type.getName())) {
          return JettyMappedDispatch.forRequest(request);
        }
        Field delegate = STANDARD_DELEGATE.get(type);
        if (delegate == null) return null;
        request = delegate.get(request);
      }
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
      // Unsupported transports and opaque wrappers retain their existing classification path.
    }
    return null;
  }

  private static final ClassValue<Class<?>> CHANNEL_GETTER_OWNER = new ClassValue<Class<?>>() {
    @Override protected Class<?> computeValue(Class<?> actual) {
      try {
        Class<?> owner = actual.getMethod("getRequest").getDeclaringClass();
        return actual.getMethod("getHttpTransport").getDeclaringClass() == owner ? owner : null;
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  private static final ClassValue<Method> CURRENT_CONNECTION = new ClassValue<Method>() {
    @Override protected Method computeValue(Class<?> type) {
      if (!"org.eclipse.jetty.server.HttpConnection".equals(type.getName())) return null;
      try {
        Method current = type.getDeclaredMethod("getCurrentConnection");
        return current.getReturnType() == type && java.lang.reflect.Modifier.isStatic(current.getModifiers())
            ? current : null;
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  private static final class Access {
    final Method channel;
    final Method channelRequest;
    final Method transport;
    final Method dispatchType;
    final Method uri;

    Access(Class<?> requestType) throws ReflectiveOperationException {
      channel = requestType.getDeclaredMethod("getHttpChannel");
      Class<?> channelType = channel.getReturnType();
      if (!"org.eclipse.jetty.server.HttpChannel".equals(channelType.getName())) {
        throw new NoSuchMethodException("Jetty HTTP channel");
      }
      channelRequest = channelType.getDeclaredMethod("getRequest");
      transport = channelType.getDeclaredMethod("getHttpTransport");
      if (channelRequest.getReturnType() != requestType) throw new NoSuchMethodException("channel request");
      dispatchType = requestType.getDeclaredMethod("getDispatcherType");
      uri = requestType.getDeclaredMethod("getRequestURI");
    }

    String read(Object request) throws ReflectiveOperationException {
      Object activeChannel = channel.invoke(request);
      if (activeChannel == null || CHANNEL_GETTER_OWNER.get(activeChannel.getClass()) != channel.getReturnType()
          || channelRequest.invoke(activeChannel) != request) return null;
      Object connection = transport.invoke(activeChannel);
      if (connection == null || connection.getClass().getClassLoader() != request.getClass().getClassLoader()) return null;
      Method current = CURRENT_CONNECTION.get(connection.getClass());
      if (current == null || current.invoke(null) != connection) return null;
      Object dispatch = dispatchType.invoke(request);
      if (!(dispatch instanceof Enum<?>) || !"REQUEST".equals(((Enum<?>) dispatch).name())) return null;
      Object path = uri.invoke(request);
      return path instanceof String && !((String) path).isEmpty() ? (String) path : null;
    }
  }
}
