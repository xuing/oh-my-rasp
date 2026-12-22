package io.ohmyrasp.agent.naming;

import io.ohmyrasp.agent.hook.HookActivation;

/** Connect the JDK's routing operand and the provider handoff within one lookup. */
public final class LookupRoute {
  public static final String LOGIN_LOOKUP = "JndiLoginModule.lookup";
  private static final ThreadLocal<LookupRoute> CURRENT = new ThreadLocal<LookupRoute>();
  private final LookupRoute parent;
  private final Object initial;
  private final Object name;
  private final String operation;
  private String url;
  private Object provider;

  private LookupRoute(LookupRoute parent, Object initial, Object name, String operation) {
    this.parent = parent;
    this.initial = initial;
    this.name = name;
    this.operation = operation;
  }

  public static String basis(String operation) {
    if ("declared_lookup".equals(operation)) return "lookup_name_only";
    return operation.startsWith("URLContext.") ? "provider_root_lookup" : "url_scheme_selection";
  }

  /** Opens the frame of one lookup; returns it as the token {@link #exit} takes, or null while the hooks are off. */
  public static Object enter(Object initial, Object name, String operation) {
    if (HookActivation.inactive()) return null;
    LookupRoute caller = CURRENT.get();
    // An operation-less parent marks the exact receiver and operand supplied by the login module.
    if (caller != null && caller.operation == null && caller.initial == initial && caller.name == name)
      operation = LOGIN_LOOKUP;
    LookupRoute frame = new LookupRoute(caller, initial, name, operation);
    CURRENT.set(frame);
    return frame;
  }

  /**
   * Stands in for the login module's {@code context.lookup(url)}: keeps the call site attached only to the matching
   * lookup, including on exceptional return. While the hooks are off it is that lookup alone.
   */
  public static Object loginLookup(javax.naming.InitialContext context, String url) throws javax.naming.NamingException {
    if (HookActivation.inactive()) return context.lookup(url);
    LookupRoute frame = new LookupRoute(CURRENT.get(), context, url, null);
    CURRENT.set(frame);
    try {
      return context.lookup(url);
    } finally {
      exit(frame);
    }
  }

  /** Closes the frame {@code token} opened: the thread's frame is its parent again. Null opened none. */
  public static void exit(Object token) {
    if (token == null) return;
    LookupRoute parent = ((LookupRoute) token).parent;
    if (parent == null) CURRENT.remove();
    else CURRENT.set(parent);
  }

  public static String selecting(String url, String scheme, Object initial, Object name) {
    if (HookActivation.inactive()) return null;
    LookupRoute frame = CURRENT.get();
    if (frame == null || frame.initial != initial || frame.name != name || scheme == null
        || !hasRemoteDelimiter(url, scheme)) return null;
    frame.url = url;
    return frame.operation;
  }

  private static boolean hasRemoteDelimiter(String url, String scheme) {
    int offset = scheme.length();
    if (url.regionMatches(offset, "://", 0, 3)) return true;
    return ("dns".equalsIgnoreCase(scheme) || "iiopname".equalsIgnoreCase(scheme))
        && url.length() > offset + 1
        && url.charAt(offset) == ':'
        && url.charAt(offset + 1) != '/';
  }

  /**
   * Returns the effective {@code Context.PROVIDER_URL} from {@code env} when a relative lookup
   * reaches {@code InitialContext.getDefaultInitCtx()} without an already-observed URL scheme,
   * recording it on the active lookup frame. Returns {@code null} when hooks are off, no matching
   * lookup frame is active, a URL scheme was already inspected, or no provider URL is configured.
   */
  public static String providerUrl(java.util.Hashtable<?, ?> env, Object initial, Object name) {
    if (HookActivation.inactive()) return null;
    LookupRoute frame = CURRENT.get();
    if (frame == null || frame.initial != initial || frame.name != name || frame.url != null || env == null) {
      return null;
    }
    Object raw = env.get("java.naming.provider.url");
    if (!(raw instanceof String)) return null;
    String candidate = firstProviderUrl((String) raw);
    if (candidate == null) return null;
    frame.url = candidate;
    return candidate;
  }

  /**
   * Returns the active lookup operation paired with {@link #providerUrl}, or {@code null} when no
   * provider URL was selected or hooks are off.
   */
  public static String providerOperation(String url, Object initial, Object name) {
    if (HookActivation.inactive()) return null;
    if (url == null) return null;
    LookupRoute frame = CURRENT.get();
    if (frame == null || frame.initial != initial || frame.name != name) return null;
    return frame.operation;
  }

  private static String firstProviderUrl(String raw) {
    int len = raw.length();
    int i = 0;
    String first = null;
    while (i < len) {
      while (i < len && raw.charAt(i) <= ' ') i++;
      if (i >= len) break;
      int start = i;
      while (i < len && raw.charAt(i) > ' ') i++;
      String token = raw.substring(start, i);
      if (first == null) first = token;
      int colon = token.indexOf(':');
      if (colon > 0 && hasRemoteDelimiter(token, token.substring(0, colon))) {
        return token;
      }
    }
    return first;
  }

  public static void dispatch(Object provider, Object name) {
    if (HookActivation.inactive()) return;
    LookupRoute frame = CURRENT.get();
    if (frame != null && frame.name == name) frame.provider = provider;
  }

  public static boolean observedAtSelection(Object provider, String url) {
    LookupRoute frame = CURRENT.get();
    if (frame == null || frame.provider != provider || url == null || !url.equals(frame.url)) return false;
    frame.provider = null;
    return true;
  }

  /**
   * Constructing {@code new InitialContext()} (or probing a local {@code java:comp/...} binding
   * when no {@code java:} URL factory is registered) with a loopback {@code rmi://}
   * {@code PROVIDER_URL} delegates through {@code RegistryContextFactory.getInitialContext ->
   * GenericURLContext.lookup} with a bare registry root URL (no entry path) solely to obtain the
   * {@code RegistryContext} handle; no remote object is looked up or deserialized. Allow only
   * outside HTTP requests, for bare loopback {@code rmi://} roots.
   */
  public static boolean isLoopbackRegistryContextInit(String url, String operation, boolean inRequest) {
    if (inRequest || !"URLContext.lookup".equals(operation) || !isBareLoopbackRmiUrl(url)) {
      return false;
    }
    LookupRoute frame = CURRENT.get();
    if (frame == null) {
      return isInitialContextRegistryFactoryStack(Thread.currentThread().getStackTrace(), false);
    }
    return isLocalJavaNamespaceName(frame.name)
        && isInitialContextRegistryFactoryStack(Thread.currentThread().getStackTrace(), true);
  }

  /**
   * Standard Java EE startup probes (e.g. {@code SolrResourceLoader.locateSolrHome}) look up
   * {@code java:comp/env/...}. When no {@code java:} URL context factory is registered,
   * {@code InitialContext.getURLOrDefaultInitCtx} falls through to {@code getDefaultInitCtx()}
   * with the container's startup {@code PROVIDER_URL}. Skip only outside HTTP requests, only for
   * standard local {@code java:} namespace names, and only for bare loopback {@code rmi://} roots.
   */
  public static boolean isStartupLocalJavaNamespaceFallback(String url, String operation, boolean inRequest) {
    if (inRequest
        || (!"InitialContext.lookup".equals(operation) && !"InitialContext.lookupLink".equals(operation))) {
      return false;
    }
    LookupRoute frame = CURRENT.get();
    if (frame == null || !isLocalJavaNamespaceName(frame.name)) {
      return false;
    }
    return isBareLoopbackRmiUrl(url);
  }

  static boolean isLocalJavaNamespaceName(Object name) {
    if (!(name instanceof String)) return false;
    String value = (String) name;
    return value.startsWith("java:comp/")
        || value.startsWith("java:global/")
        || value.startsWith("java:app/")
        || value.startsWith("java:module/")
        || "java:comp".equals(value);
  }

  /** Check the endpoint only. The caller must independently establish the JDK connector frame. */
  public static boolean isLocalJmxRegistry(String url) {
    if (url == null || !url.endsWith("/jmxrmi")) return false;
    String registry = url.substring(0, url.length() - "/jmxrmi".length());
    return !registry.endsWith("/") && !registry.endsWith(":") && isBareLoopbackRmiUrl(registry, true);
  }

  static boolean isBareLoopbackRmiUrl(String url) {
    return isBareLoopbackRmiUrl(url, false);
  }

  private static boolean isBareLoopbackRmiUrl(String url, boolean checkPort) {
    if (url == null || url.length() < 7 || !url.regionMatches(true, 0, "rmi://", 0, 6)) {
      return false;
    }
    try {
      java.net.URI uri = new java.net.URI(url);
      if (checkPort && (uri.getPort() == 0 || uri.getPort() > 65535)) return false;
      if (uri.isOpaque()
          || uri.getRawUserInfo() != null
          || uri.getRawQuery() != null
          || uri.getRawFragment() != null) {
        return false;
      }
      String path = uri.getRawPath();
      if (path != null && !path.isEmpty() && !"/".equals(path)) {
        return false;
      }
      String host = uri.getHost();
      if (host == null) {
        return false;
      }
      if (host.startsWith("[") && host.endsWith("]")) {
        host = host.substring(1, host.length() - 1);
      }
      host = host.toLowerCase(java.util.Locale.ROOT);
      return "127.0.0.1".equals(host)
          || "localhost".equals(host)
          || "::1".equals(host)
          || "0:0:0:0:0:0:0:1".equals(host);
    } catch (java.net.URISyntaxException invalid) {
      return false;
    }
  }

  static boolean isInitialContextRegistryFactoryStack(StackTraceElement[] stack) {
    return isInitialContextRegistryFactoryStack(stack, false);
  }

  static boolean isInitialContextRegistryFactoryStack(StackTraceElement[] stack, boolean allowDefaultInitCtx) {
    if (stack == null) return false;
    boolean sawRegistryFactory = false;
    for (StackTraceElement frame : stack) {
      String owner = frame.getClassName();
      String method = frame.getMethodName();
      if ("com.sun.jndi.rmi.registry.RegistryContextFactory".equals(owner)
          && "getInitialContext".equals(method)) {
        sawRegistryFactory = true;
      } else if (sawRegistryFactory && "javax.naming.InitialContext".equals(owner)) {
        if ("<init>".equals(method)) {
          return true;
        }
        if (allowDefaultInitCtx && "getDefaultInitCtx".equals(method)) {
          return true;
        }
        if ("lookup".equals(method) || "lookupLink".equals(method)) {
          return false;
        }
      }
    }
    return false;
  }
}
