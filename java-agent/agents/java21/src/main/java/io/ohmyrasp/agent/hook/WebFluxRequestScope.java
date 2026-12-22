package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.RequestContext;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Collections;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.Map;

/** Optional bridge to the application's Reactor context-propagation SPI; no framework types on the bootstrap path. */
public final class WebFluxRequestScope {
  private static final Object KEY = new Object();
  private static final ThreadLocal<Snapshot> CURRENT = new ThreadLocal<>();
  private static final int MAX_TEXT = 2048;
  private static final int MAX_VALUES = 64;
  private static volatile boolean installed;

  private record Snapshot(Object lifetime, RequestContext request) {}
  private record Scope(Snapshot previous, Snapshot captured, Bridge bridge) {}

  private static final ClassValue<Bridge> BRIDGES = new ClassValue<>() {
    @Override protected Bridge computeValue(Class<?> requestClass) {
      try {
        return new Bridge(requestClass.getClassLoader());
      } catch (ReflectiveOperationException | LinkageError | RuntimeException unavailable) {
        return null;
      }
    }
  };

  // ClassValue follows the application's loader lifetime. Registration is keyed by the registry class
  // because multiple WebFlux applications can share one Micrometer registry.
  private static final Set<Registration> REGISTERED = Collections.newSetFromMap(new WeakHashMap<>());
  private static final ClassValue<Registration> ACCESSORS = new ClassValue<>() {
    @Override protected Registration computeValue(Class<?> registryClass) {
      try {
        return new Registration(registryClass);
      } catch (ReflectiveOperationException | LinkageError | RuntimeException unavailable) {
        return null;
      }
    }
  };

  private static final class Registration {
    final Object registry, accessor;
    final Method register, remove;
    volatile Object lifetime;

    Registration(Class<?> type) throws ReflectiveOperationException {
      Class<?> spi = type.getClassLoader().loadClass("io.micrometer.context.ThreadLocalAccessor");
      registry = type.getMethod("getInstance").invoke(null);
      register = type.getMethod("registerThreadLocalAccessor", spi);
      remove = type.getMethod("removeThreadLocalAccessor", Object.class);
      accessor = Proxy.newProxyInstance(spi.getClassLoader(), new Class<?>[]{spi}, new Accessor());
    }

    boolean install() throws ReflectiveOperationException {
      Object epoch = HookActivation.lifetime();
      if (epoch == lifetime) return true;
      synchronized (REGISTERED) {
        if (!HookActivation.active() || epoch != HookActivation.lifetime()) return false;
        if (lifetime != epoch) {
          register.invoke(registry, accessor);
          REGISTERED.add(this);
          lifetime = epoch;
          installed = true;
        }
      }
      return true;
    }
  }

  /** Release only this agent's accessor when undoing an installation. */
  public static void stop() {
    synchronized (REGISTERED) {
      for (Registration registration : REGISTERED) {
        try {
          registration.remove.invoke(registration.registry, KEY);
        } catch (ReflectiveOperationException | LinkageError | RuntimeException unavailable) {
          // Epoch checks keep a retained accessor inert.
        }
        registration.lifetime = null;
      }
      REGISTERED.clear();
      installed = false;
    }
    CURRENT.remove();
  }

  private WebFluxRequestScope() {}

  static RequestContext currentOr(RequestContext fallback) {
    if (!installed || HookActivation.inactive()) return fallback;
    Snapshot snapshot = CURRENT.get();
    return snapshot != null && snapshot.lifetime == HookActivation.lifetime() ? snapshot.request : fallback;
  }

  public static Object enter(Object request) {
    if (HookActivation.inactive()) return null;
    Object lifetime = HookActivation.lifetime();
    Snapshot previous = installed ? CURRENT.get() : null;
    try {
      if (request != null && !HookEmission.detectionDisabled()) {
        Bridge bridge = BRIDGES.get(request.getClass());
        if (bridge != null && bridge.enabled()) {
          Snapshot captured = new Snapshot(lifetime, bridge.snapshot(request));
          if (HookActivation.active() && lifetime == HookActivation.lifetime()) {
            Scope scope = new Scope(previous, captured, bridge);
            CURRENT.set(captured);
            return scope;
          }
        }
      }
    } catch (ReflectiveOperationException | LinkageError | RuntimeException unavailable) {
      // A missing or incompatible optional integration must not interrupt the application.
    }
    if (previous == null) return null;
    CURRENT.remove();
    return new Scope(previous, null, null);
  }

  public static Object attach(Object publisher, Object token) {
    if (HookActivation.inactive()) return publisher;
    if (!(token instanceof Scope scope) || scope.captured == null || scope.captured.lifetime != HookActivation.lifetime()
        || publisher == null) return publisher;
    try {
      return scope.bridge.contextWrite.invoke(publisher, scope.bridge.contextOf.invoke(null, KEY, scope.captured));
    } catch (ReflectiveOperationException | LinkageError | RuntimeException unavailable) {
      return publisher;
    }
  }

  public static void exit(Object token) {
    if (token == null) return;
    restore(((Scope) token).previous);
  }

  private static void restore(Object value) {
    if (value instanceof Snapshot snapshot && snapshot.lifetime == HookActivation.lifetime() && HookActivation.active()) {
      CURRENT.set(snapshot);
    } else {
      CURRENT.remove();
    }
  }

  private static final class Accessor implements InvocationHandler {
    @Override public Object invoke(Object self, Method method, Object[] args) {
      switch (method.getName()) {
        case "key": return KEY;
        case "getValue":
          Snapshot snapshot = CURRENT.get();
          return HookActivation.active() && snapshot != null && snapshot.lifetime == HookActivation.lifetime() ? snapshot : null;
        case "setValue": case "restore": case "reset":
          restore(args == null || args.length == 0 ? null : args[0]);
          return null;
        case "equals": return self == args[0];
        case "hashCode": return System.identityHashCode(self);
        case "toString": return "OhMyRASP WebFlux request accessor";
        default: throw new UnsupportedOperationException(method.getName());
      }
    }
  }

  private static final class Bridge {
    final Method autoEnabled, requestUri, remoteAddress, httpMethod, methodName, queryParams, headers, firstHeader, contextOf, contextWrite;
    final Class<?> registryType;

    Bridge(ClassLoader loader) throws ReflectiveOperationException {
      Class<?> request = loader.loadClass("org.springframework.http.server.reactive.ServerHttpRequest");
      requestUri = request.getMethod("getURI");
      remoteAddress = request.getMethod("getRemoteAddress");
      httpMethod = request.getMethod("getMethod");
      methodName = httpMethod.getReturnType().getMethod("name");
      queryParams = request.getMethod("getQueryParams");
      headers = request.getMethod("getHeaders");
      firstHeader = headers.getReturnType().getMethod("getFirst", String.class);
      autoEnabled = loader.loadClass("reactor.core.publisher.Hooks").getMethod("isAutomaticContextPropagationEnabled");
      registryType = loader.loadClass("io.micrometer.context.ContextRegistry");
      contextOf = loader.loadClass("reactor.util.context.Context").getMethod("of", Object.class, Object.class);
      contextWrite = loader.loadClass("reactor.core.publisher.Mono")
          .getMethod("contextWrite", loader.loadClass("reactor.util.context.ContextView"));
    }

    boolean enabled() throws ReflectiveOperationException {
      if (!Boolean.TRUE.equals(autoEnabled.invoke(null))) return false;
      Registration registration = ACCESSORS.get(registryType);
      return registration != null && registration.install();
    }

    RequestContext snapshot(Object request) throws ReflectiveOperationException {
      URI uri = (URI) requestUri.invoke(request);
      String method = (String) methodName.invoke(httpMethod.invoke(request));
      String query = uri.getRawQuery();
      boolean copyQuery = query != null && query.length() <= MAX_TEXT;
      Map<String, List<String>> parameters = copyQuery ? copyParameters((Map<?, ?>) queryParams.invoke(request)) : Map.of();
      Object requestHeaders = headers.invoke(request);
      var retained = new LinkedHashMap<String, String>();
      for (String name : List.of("content-type", "accept", "user-agent")) {
        if (firstHeader.invoke(requestHeaders, name) instanceof String text && text.length() <= MAX_TEXT) {
          retained.put(name, text);
        }
      }
      String path = uri.getRawPath();
      return new RequestContext(method, path != null && path.length() <= MAX_TEXT ? path : "",
          copyQuery ? query : "", parameters, retained).withRemoteAddr(peer(remoteAddress.invoke(request)));
    }

    /** The address of the connection's peer, without a name lookup, or "" when the server does not know it. */
    private static String peer(Object remoteAddress) {
      return remoteAddress instanceof InetSocketAddress socket && socket.getAddress() != null
          ? socket.getAddress().getHostAddress() : "";
    }
  }

  private static Map<String, List<String>> copyParameters(Map<?, ?> values) {
    var out = new LinkedHashMap<String, List<String>>();
    int remaining = MAX_VALUES;
    int keys = 0;
    for (var entry : values.entrySet()) {
      if (remaining <= 0 || keys++ >= MAX_VALUES) break;
      if (!(entry.getKey() instanceof String key) || key.length() > MAX_TEXT || !(entry.getValue() instanceof List<?> items)) continue;
      var copy = new ArrayList<String>();
      for (Object item : items) {
        if (remaining-- <= 0) break;
        if (item instanceof String text && text.length() <= MAX_TEXT) copy.add(text);
      }
      out.put(key, List.copyOf(copy));
    }
    return out;
  }

}
