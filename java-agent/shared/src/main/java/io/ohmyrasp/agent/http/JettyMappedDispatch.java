package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.hook.HookActivation;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/** Bind Jetty 12 EE10/EE11 servlet mappings to the current native HTTP/1 request. */
public final class JettyMappedDispatch {
  static final String EE10 = "org.eclipse.jetty.ee10.servlet.ServletApiRequest";
  static final String EE11 = "org.eclipse.jetty.ee11.servlet.ServletApiRequest";
  private static final String CONNECTION = "org.eclipse.jetty.server.internal.HttpConnection";
  private static final String RAW = "org.eclipse.jetty.server.internal.HttpChannelState$ChannelRequest";
  private static final ThreadLocal<Frame> CURRENT = new ThreadLocal<Frame>();

  private JettyMappedDispatch() {}

  /** The container calls this path only for its initial DISPATCH action. */
  public static Object enterChannel(Object channel) {
    if (HookActivation.inactive()) return null;
    Frame parent = CURRENT.get();
    Frame frame = new Frame(parent, parent == null ? channel : null, null);
    CURRENT.set(frame);
    return frame;
  }

  public static Object enter(Object mapping, Object request) {
    if (HookActivation.inactive()) return null;
    Frame parent = CURRENT.get();
    // A nested mapping masks the outer one, even when application code passes the original
    // request again. In particular the Jetty base request still reports REQUEST during include.
    Object receiver = parent != null && parent.channel != null && parent.lifetime == HookActivation.lifetime()
        && initial(mapping, request, parent.channel) ? request : null;
    Frame frame = new Frame(parent, null, receiver);
    CURRENT.set(frame);
    return frame;
  }

  private static boolean initial(Object mapping, Object request, Object channel) {
    if (mapping == null || request == null) return false;
    Class<?> owner = mapping.getClass();
    Class<?> receiver = request.getClass();
    boolean sameEdition = ("org.eclipse.jetty.ee10.servlet.ServletHandler$MappedServlet".equals(owner.getName())
        && EE10.equals(receiver.getName())) || ("org.eclipse.jetty.ee11.servlet.ServletHandler$MappedServlet".equals(owner.getName())
        && EE11.equals(receiver.getName()));
    if (!sameEdition) return false;
    try {
      Field field = SERVLET_CHANNEL.get(receiver);
      return owner.getClassLoader() == receiver.getClassLoader() && field != null && field.get(request) == channel;
    } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
      return false;
    }
  }

  private static final ClassValue<Field> SERVLET_CHANNEL = new ClassValue<Field>() {
    @Override protected Field computeValue(Class<?> type) {
      try {
        Field field = type.getDeclaredField("_servletChannel");
        field.setAccessible(true);
        return field;
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  public static void leave(Object token) {
    if (token == null) return;
    Frame parent = ((Frame) token).parent;
    if (parent == null) CURRENT.remove();
    else CURRENT.set(parent);
  }

  private static final class Frame {
    final Frame parent;
    final Object channel;
    final Object receiver;
    final Object lifetime = HookActivation.lifetime();
    Frame(Frame parent, Object channel, Object receiver) {
      this.parent = parent;
      this.channel = channel;
      this.receiver = receiver;
    }
  }

  private static final ClassValue<Field> LINK = new ClassValue<Field>() {
    @Override protected Field computeValue(Class<?> type) {
      try {
        Field field;
        if (EE10.equals(type.getName()) || EE11.equals(type.getName())) {
          field = type.getDeclaredField("_servletContextRequest");
        } else {
          Class<?> owner = type.getMethod("getWrapped").getDeclaringClass();
          if (!"org.eclipse.jetty.server.Request$Wrapper".equals(owner.getName())) return null;
          field = owner.getDeclaredField("_request");
        }
        field.setAccessible(true);
        return field;
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  private static final ClassValue<NativeRequest> REQUEST = new ClassValue<NativeRequest>() {
    @Override protected NativeRequest computeValue(Class<?> type) {
      try {
        return new NativeRequest(type);
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  private static final ClassValue<Http1> HTTP1 = new ClassValue<Http1>() {
    @Override protected Http1 computeValue(Class<?> type) {
      try {
        return new Http1(type);
      } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
        return null;
      }
    }
  };

  static String forRequest(Object servlet) throws ReflectiveOperationException {
    Frame frame = CURRENT.get();
    if (frame == null || frame.receiver != servlet || frame.lifetime != HookActivation.lifetime()) return null;
    Object receiver = servlet;
    for (int depth = 0; receiver != null && depth < 32; depth++) {
      Class<?> type = receiver.getClass();
      if (RAW.equals(type.getName())) {
        NativeRequest access = REQUEST.get(type);
        return access == null ? null : access.read(receiver);
      }
      Field link = LINK.get(type);
      if (link == null) break;
      receiver = link.get(receiver);
    }
    return null;
  }

  private static final class NativeRequest {
    final Method metadata;
    final Method uri;
    final Method path;

    NativeRequest(Class<?> type) throws ReflectiveOperationException {
      metadata = type.getDeclaredMethod("getConnectionMetaData");
      uri = type.getDeclaredMethod("getHttpURI");
      path = uri.getReturnType().getMethod("getPath");
    }

    String read(Object raw) throws ReflectiveOperationException {
      Object connection = metadata.invoke(raw);
      if (connection == null || !CONNECTION.equals(connection.getClass().getName())
          || connection.getClass().getClassLoader() != raw.getClass().getClassLoader()) return null;
      Http1 transport = HTTP1.get(connection.getClass());
      if (transport == null || !transport.owns(connection, raw)) return null;
      Object target = uri.invoke(raw);
      if (target == null || !"org.eclipse.jetty.http.HttpURI$Immutable".equals(target.getClass().getName())
          || target.getClass().getClassLoader() != path.getDeclaringClass().getClassLoader()) return null;
      Object value = path.invoke(target);
      return value instanceof String && !((String) value).isEmpty() ? (String) value : null;
    }
  }

  private static final class Http1 {
    final Method current;
    final Method channel;
    final Method request;

    Http1(Class<?> type) throws ReflectiveOperationException {
      current = type.getDeclaredMethod("getCurrentConnection");
      channel = type.getDeclaredMethod("getHttpChannel");
      request = channel.getReturnType().getMethod("getRequest");
    }

    boolean owns(Object connection, Object raw) throws ReflectiveOperationException {
      if (current.invoke(null) != connection) return false;
      Object activeChannel = channel.invoke(connection);
      return activeChannel != null && "org.eclipse.jetty.server.internal.HttpChannelState".equals(activeChannel.getClass().getName())
          && activeChannel.getClass().getClassLoader() == connection.getClass().getClassLoader()
          && request.invoke(activeChannel) == raw;
    }
  }
}
