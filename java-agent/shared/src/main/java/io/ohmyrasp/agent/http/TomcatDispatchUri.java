package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.redact.EventRedactor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/** The container's URI for the currently executing Tomcat dispatch, distinct from a wrapper's business URI. */
public final class TomcatDispatchUri {
  private static final ThreadLocal<Frame> CURRENT = new ThreadLocal<Frame>();

  private TomcatDispatchUri() {}

  private static final ClassValue<Method> STANDARD_DELEGATE = new ClassValue<Method>() {
    @Override protected Method computeValue(Class<?> type) {
      try {
        Method getter = type.getMethod("getRequest");
        String owner = getter.getDeclaringClass().getName();
        return "javax.servlet.ServletRequestWrapper".equals(owner)
            || "jakarta.servlet.ServletRequestWrapper".equals(owner) ? getter : null;
      } catch (ReflectiveOperationException | RuntimeException unavailable) {
        return null;
      }
    }
  };

  /** A missing field (or inaccessible module) masks the enclosing dispatch instead of reusing its route. */
  private static final ClassValue<Field> TARGET = new ClassValue<Field>() {
    @Override protected Field computeValue(Class<?> type) {
      try {
        if (!"org.apache.catalina.core.ApplicationDispatcher".equals(type.getName())) return null;
        Field field = type.getDeclaredField("requestURI");
        if (field.getType() != String.class) return null;
        field.setAccessible(true);
        return field;
      } catch (ReflectiveOperationException | RuntimeException unavailable) {
        return null;
      }
    }
  };

  public static Object enterValve(Object connector) {
    if (HookActivation.inactive()) return null;
    return push(connector, null);
  }

  public static Object enterDispatcher(Object dispatcher, Object receiver) {
    if (HookActivation.inactive()) return null;
    return push(receiver, dispatcher);
  }

  private static Frame push(Object receiver, Object dispatcher) {
    Frame frame = new Frame(receiver, dispatcher, CURRENT.get());
    CURRENT.set(frame);
    return frame;
  }

  public static void leave(Object token) {
    if (token == null) return;
    Frame frame = (Frame) token;
    if (frame.parent == null) CURRENT.remove();
    else CURRENT.set(frame.parent);
  }

  /** Returns null when the active container route cannot be bound to this exact request or its standard delegate. */
  public static String forRequest(Object request) {
    Frame frame = CURRENT.get();
    if (frame == null || request == null || frame.lifetime != HookActivation.lifetime()) return null;
    try {
      if (!frame.resolved) frame.resolve();
      if (frame.uri == null || frame.uri.isEmpty()) return null;
      Object receiver = request;
      for (int depth = 0; receiver != null && depth < 32; depth++) {
        if (receiver == frame.receiver || receiver == frame.facade) return frame.uri;
        Method delegate = STANDARD_DELEGATE.get(receiver.getClass());
        if (delegate == null) break;
        receiver = delegate.invoke(receiver);
      }
    } catch (ReflectiveOperationException | RuntimeException unavailable) {
      // A nonstandard wrapper or an inaccessible container supplies no evidence of a native route.
    }
    return null;
  }

  /** Only the path goes in rule receipts, even if an application URI accessor also supplied a query or fragment. */
  public static String eventPath(String uri) {
    int end = uri.length();
    int query = uri.indexOf('?');
    if (query >= 0) end = query;
    int fragment = uri.indexOf('#');
    if (fragment >= 0) end = Math.min(end, fragment);
    String path = EventRedactor.redactRequestUri(uri.substring(0, end));
    return path.substring(0, Math.min(path.length(), 1200));
  }

  private static final class Frame {
    final Frame parent;
    final Object receiver;
    final Object dispatcher;
    final Object lifetime = HookActivation.lifetime();
    boolean resolved;
    Object facade;
    String uri;

    Frame(Object receiver, Object dispatcher, Frame parent) {
      this.receiver = receiver;
      this.dispatcher = dispatcher;
      this.parent = parent;
    }

    void resolve() throws ReflectiveOperationException {
      resolved = true;
      if (dispatcher != null) {
        Field target = TARGET.get(dispatcher.getClass());
        if (target != null) uri = (String) target.get(dispatcher);
      } else if (receiver != null && "org.apache.catalina.connector.Request".equals(receiver.getClass().getName())) {
        Class<?> type = receiver.getClass();
        facade = type.getMethod("getRequest").invoke(receiver);
        uri = (String) type.getMethod("getRequestURI").invoke(receiver);
      }
    }
  }
}
