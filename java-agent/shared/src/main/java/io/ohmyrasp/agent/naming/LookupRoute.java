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
}
