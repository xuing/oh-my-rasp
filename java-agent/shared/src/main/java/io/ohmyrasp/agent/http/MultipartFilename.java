package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.hook.HookActivation;
import java.lang.ref.WeakReference;
import io.ohmyrasp.agent.util.WeakOwners;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

/** Classify the receiver's actual multipart contracts without invoking application getters. */
public final class MultipartFilename {
  public static final String HTML_NAME = "html_filename_only";

  /** Inspect the unmodified operand. Normalizing a path or trimming a suffix can hide a second signal. */
  public static boolean plainHtmlName(String name) {
    if (name == null || name.length() > 255) return false;
    int dot = name.indexOf('.');
    if (dot < 1 || (!".html".equalsIgnoreCase(name.substring(dot))
        && !".htm".equalsIgnoreCase(name.substring(dot)))) return false;
    for (int i = 0; i < dot; i++) {
      char c = name.charAt(i);
      if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
          || c == '-' || c == '_')) return false;
    }
    return true;
  }

  public static final int PART = 1;
  public static final int SPRING = 2;
  public static final int KNOWN = 4;
  public static final int SERVLET_REQUEST = 8;
  public static final int SPRING_REQUEST = 16;
  private static final int SERVLET = 32;
  private static final int PRESENCE = 64;
  private static final int BASENAME = 128;
  private static final WeakOwners<WeakReference<Object>> WRAPPED = new WeakOwners<WeakReference<Object>>();
  private static final ClassValue<Integer> CONTRACTS = new ClassValue<Integer>() {
    @Override protected Integer computeValue(Class<?> type) {
      String name = type.getName();
      if ((name.equals("javax.servlet.http.Part") || name.equals("jakarta.servlet.http.Part"))
          && hasGetter(type, "getSubmittedFileName")) return PART;
      if (name.equals("org.springframework.web.multipart.MultipartFile") && hasGetter(type, "getOriginalFilename")) return SPRING;
      if (type.isInterface() && (name.equals("javax.servlet.http.HttpServletRequest")
          || name.equals("jakarta.servlet.http.HttpServletRequest"))) return SERVLET_REQUEST;
      if (type.isInterface() && name.equals("org.springframework.web.multipart.MultipartRequest")) return SPRING_REQUEST;
      if (type.isInterface() && (name.equals("javax.servlet.Servlet") || name.equals("jakarta.servlet.Servlet"))) return SERVLET;
      int mask = type.getSuperclass() == null ? 0 : get(type.getSuperclass());
      for (Class<?> contract : type.getInterfaces()) mask |= get(contract);
      return mask;
    }
  };

  private static final ThreadLocal<Scope> CURRENT = new ThreadLocal<Scope>();

  private MultipartFilename() {}

  private static boolean hasGetter(Class<?> type, String name) {
    if (!type.isInterface()) return false;
    try {
      java.lang.reflect.Method method = type.getMethod(name);
      return method.getReturnType() == String.class && !java.lang.reflect.Modifier.isStatic(method.getModifiers());
    } catch (NoSuchMethodException absent) {
      return false;
    }
  }

  private static int contracts(Class<?> type) {
    try { return CONTRACTS.get(type); }
    catch (LinkageError | SecurityException unavailable) { return 0; }
  }

  /** On attach a getter may belong to an inherited class that does not itself implement the API. */
  public static Set<Class<?>> loadedOwners(Class<?>[] classes) {
    Set<Class<?>> owners = Collections.newSetFromMap(new IdentityHashMap<Class<?>, Boolean>());
    for (Class<?> type : classes) {
      if (type.isArray() || type.isPrimitive()) continue;
      try {
        if (type.getClassLoader() == null) continue;
      } catch (SecurityException unavailable) {
        continue;
      }
      int mask = contracts(type);
      if ((mask & SERVLET) != 0) {
        // Active servlet classes can contain already-loaded bulk consumers.
        for (Class<?> owner = type; owner != null && owner != Object.class; owner = owner.getSuperclass()) owners.add(owner);
      }
      if ((mask & PART) != 0) addOwner(owners, type, "getSubmittedFileName");
      if ((mask & SPRING) != 0) addOwner(owners, type, "getOriginalFilename");
      if ((mask & SERVLET_REQUEST) != 0) {
        addOwner(owners, type, "getPart", String.class);
        addOwner(owners, type, "getParts");
      }
      if ((mask & SPRING_REQUEST) != 0) {
        addOwner(owners, type, "getFile", String.class);
        addOwner(owners, type, "getFiles", String.class);
      }
    }
    return owners;
  }

  private static void addOwner(Set<Class<?>> owners, Class<?> type, String name, Class<?>... parameters) {
    try { owners.add(type.getMethod(name, parameters).getDeclaringClass()); }
    catch (NoSuchMethodException | LinkageError | SecurityException unavailable) {
      // Earlier Servlet versions have no submitted-name contract.
    }
  }

  public static void wrapped(Object wrapper, Object request) {
    if (HookActivation.inactive()) return;
    if (request == null || wrapper == request) WRAPPED.remove(wrapper);
    else WRAPPED.put(wrapper, new WeakReference<Object>(request));
  }

  private static boolean wraps(Object wrapper, Object request) {
    WeakReference<Object> parent = WRAPPED.get(wrapper);
    if (parent == null) return false;
    Set<Object> seen = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    while (parent != null) {
      Object next = parent.get();
      if (next == request) return true;
      if (next == null || !seen.add(next)) break;
      parent = WRAPPED.get(next);
    }
    return false;
  }

  // A wrapper created before dynamic attach has no observed constructor write. Read only the
  // standard wrapper's own delegate field; an overridden application getter may have side effects.
  private static final ClassValue<java.lang.reflect.Field> WRAPPER_FIELD = new ClassValue<java.lang.reflect.Field>() {
    @Override protected java.lang.reflect.Field computeValue(Class<?> type) {
      for (Class<?> at = type; at != null; at = at.getSuperclass()) {
        String name = at.getName();
        if (!name.equals("javax.servlet.ServletRequestWrapper") && !name.equals("jakarta.servlet.ServletRequestWrapper")) continue;
        try {
          java.lang.reflect.Field field = at.getDeclaredField("request");
          if (!field.getType().getName().equals(name.substring(0, name.length() - "Wrapper".length()))) return null;
          field.setAccessible(true);
          return field;
        } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) { return null; }
      }
      return null;
    }
  };

  private static Object delegate(Object receiver) {
    WeakReference<Object> previous = WRAPPED.get(receiver);
    if (previous != null) return previous.get();
    java.lang.reflect.Field field = WRAPPER_FIELD.get(receiver.getClass());
    if (field == null) return null;
    try { return field.get(receiver); }
    catch (IllegalAccessException unavailable) { return null; }
  }

  static Object rootRequest(Object receiver) {
    if (receiver == null) return null;
    Object original = receiver;
    Object next = delegate(receiver);
    if (next == null) return receiver;
    Set<Object> seen = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    while (next != null && seen.add(receiver)) {
      receiver = next;
      next = delegate(receiver);
    }
    return next == null ? receiver : original;
  }

  static boolean relatedRequests(Object first, Object second) {
    if (first == second) return true;
    if (first == null || second == null) return false;
    Object root = rootRequest(first);
    return root != null && root == rootRequest(second);
  }

  static boolean servletRequest(Object receiver) {
    return receiver != null && (contracts(receiver.getClass()) & SERVLET_REQUEST) != 0;
  }

  static boolean source(Object dispatch, Object lookup, int kind) {
    return dispatch != null && (contracts(lookup.getClass()) & kind) != 0
        && (dispatch == lookup || wraps(lookup, dispatch) || wraps(dispatch, lookup));
  }

  static int partKinds(Object value) { return value == null ? 0 : contracts(value.getClass()) & (PART | SPRING); }

  private static final class Scope {
    final Scope parent;
    final Object receiver;
    final int kind;
    Object request;
    Object expectedPart;
    boolean projection;
    String pendingName;
    String filename, basis, algorithm, policyDigest;
    Scope(Scope parent, Object receiver, int kind) { this.parent = parent; this.receiver = receiver; this.kind = kind; }
  }

  /** A caller whose bytecode consumes the name before it can escape. No request-wide exemption. */
  public static Object enterUse(boolean presence) {
    if (HookActivation.inactive()) return null;
    Scope scope = new Scope(CURRENT.get(), null, presence ? PRESENCE : BASENAME);
    CURRENT.set(scope);
    return scope;
  }

  public static void expectPart(Object part) {
    if (HookActivation.inactive()) return;
    Scope use = CURRENT.get();
    if (use != null && (use.kind == PRESENCE || use.kind == BASENAME)) use.expectedPart = part;
  }

  /** Only the immediately enclosing, receiver-bound invocation can consume the proof. */
  public static String projectedLeaf(String raw, ControlSnapshot control, boolean managedPolicy) {
    if (HookActivation.inactive() || managedPolicy || control == null || !control.usesDefaultRules()) return null;
    Scope getter = CURRENT.get();
    if (getter == null || !getter.projection || raw == null) return null;
    int slash = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'));
    if (slash < 0 || slash == raw.length() - 1) return null;
    // Encodings, device syntax and expression syntax are not a plain path projection.
    for (int i = 0; i < raw.length(); i++) {
      char c = raw.charAt(i);
      if (c < 32 || c == 127 || c == '%' || c == ':' || c == '$' || c == '#' || c == '{' || c == '}') return null;
    }
    String leaf = raw.substring(slash + 1);
    if (leaf.equals(".") || leaf.equals("..") || !leaf.equals(leaf.trim()) || leaf.endsWith(".")
        || ArchiveUploadPolicy.isArchive(leaf)) return null;
    return leaf;
  }

  /** The presence check discards the value. A basename must be verified before any further use. */
  public static void deferProjection(String raw) {
    Scope use = CURRENT.get().parent;
    if (use.kind == BASENAME) use.pendingName = raw;
  }

  /** On mismatch return the original for ordinary enforcement. Never change the application value. */
  public static String unresolvedProjection(String result) {
    if (HookActivation.inactive()) return null;
    Scope use = CURRENT.get();
    if (use == null || use.kind != BASENAME || use.pendingName == null) return null;
    String raw = use.pendingName;
    use.pendingName = null;
    int start = 1 + Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'));
    return result != null && result.length() == raw.length() - start && raw.endsWith(result) ? null : raw;
  }

  /** Enters one filename getter; returns the scope it opened, as the token {@link #exit} takes, or null when none. */
  public static Object enter(Object receiver, int kind) {
    if (HookActivation.inactive()) return null;
    boolean eligible = kind == KNOWN || (contracts(receiver.getClass()) & kind) != 0;
    Scope parent = CURRENT.get();
    if (!eligible && parent == null) return null;
    Scope scope = new Scope(parent, eligible ? receiver : null, kind);
    if (parent != null && parent.expectedPart != null) {
      scope.projection = eligible && kind == PART && parent.expectedPart == receiver;
      parent.expectedPart = null;
    }
    CURRENT.set(scope);
    return scope;
  }

  public static boolean eligible() {
    Scope scope = CURRENT.get();
    return scope != null && scope.receiver != null;
  }

  public static Object receiver() {
    Scope scope = CURRENT.get();
    return scope == null ? null : scope.receiver;
  }

  public static int kind() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.kind;
  }

  /** Leaves the getter {@code token} entered: the thread's scope is its parent again. Null entered none. */
  public static void exit(Object token) {
    if (token == null) return;
    Scope parent = ((Scope) token).parent;
    if (parent == null) CURRENT.remove();
    else CURRENT.set(parent);
  }

  /** A delegate and its wrapper may expose the same decision. Each denial still evaluates live. */
  public static boolean repeated(Object request, String filename, String algorithm, String basis, String policyDigest) {
    Scope scope = CURRENT.get();
    if (scope == null || scope.receiver == null) return false;
    boolean repeat = scope.request == request && filename.equals(scope.filename)
        && algorithm.equals(scope.algorithm) && basis.equals(scope.basis) && java.util.Objects.equals(policyDigest, scope.policyDigest);
    Scope parent = scope.parent;
    if (parent != null && parent.receiver == scope.receiver) {
      parent.request = request;
      parent.filename = filename;
      parent.algorithm = algorithm;
      parent.basis = basis;
      parent.policyDigest = policyDigest;
    }
    return repeat;
  }
}
