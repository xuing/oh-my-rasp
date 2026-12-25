package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Request.Caller;
import java.lang.ref.WeakReference;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Reads from the program's own login whether it let the client in. Asked only when an operation is about to be refused. */
public final class Login {
  private static final Keeper SPRING_SECURITY = new Keeper("org.springframework.security.core.context.SecurityContextHolder");
  private static final Keeper SHIRO = new Keeper("org.apache.shiro.util.ThreadContext");
  /** Products with a login of their own keep the user in the session, under a name of their own. */
  private static final String[] USERS = {"userLogin" /* OFBiz */};

  private Login() {}

  /** A class that many programs bring along. It knows whom the current thread works for. */
  private static final class Keeper {
    final String name;
    /** The loaders that hold it, one for each application. */
    final List<WeakReference<ClassLoader>> loaders = new CopyOnWriteArrayList<>();

    Keeper(String name) {
      this.name = name;
    }

    /** The class that the application at work uses, or null while there is none. */
    Class<?> type() {
      if (loaders.isEmpty()) return null;
      ClassLoader holder = null;
      for (WeakReference<ClassLoader> each : loaders) if (each.get() != null) holder = each.get();
      for (ClassLoader at = Thread.currentThread().getContextClassLoader(); at != null; at = at.getParent()) {
        for (WeakReference<ClassLoader> each : loaders) if (each.get() == at) return in(at);
      }
      return holder == null ? null : in(holder);
    }

    /** The JVM knows what a loader holds and does not ask it. */
    private Class<?> in(ClassLoader holder) {
      try {
        return Class.forName(name, false, holder);
      } catch (ClassNotFoundException | LinkageError broken) {
        return null;
      }
    }
  }

  /**
   * A loader gets a class. We remember who holds a login and never ask a loader for one: it takes locks and opens files,
   * and with those it comes back to us.
   *
   * @param className the name as class files write it
   */
  public static void defined(ClassLoader loader, String className) {
    Keeper keeper = className.equals("org/springframework/security/core/context/SecurityContextHolder") ? SPRING_SECURITY
        : className.equals("org/apache/shiro/util/ThreadContext") ? SHIRO : null;
    if (keeper == null || loader == null) return;
    keeper.loaders.removeIf(each -> each.get() == null || each.get() == loader);
    keeper.loaders.add(new WeakReference<>(loader));
  }

  /** @param request the servlet request as the program sees it, or null */
  static Caller caller(Object request) {
    if (request != null && Ask.of(request, "getUserPrincipal") != null) return Caller.LET_IN;
    Caller known = springSecurity();
    if (known == Caller.NOT_KNOWN) known = shiro();
    if (known == Caller.NOT_KNOWN) known = session(request);
    return known;
  }

  private static Caller springSecurity() {
    Object token = Ask.of(SPRING_SECURITY.type(), "getContext", "getAuthentication");
    if (token == null) return Caller.NOT_KNOWN;
    if (token.getClass().getSimpleName().startsWith("Anonymous")) return Caller.STRANGER;
    return Boolean.TRUE.equals(Ask.of(token, "isAuthenticated")) ? Caller.LET_IN : Caller.STRANGER;
  }

  private static Caller shiro() {
    Object subject = Ask.of(SHIRO.type(), "getSubject");
    if (subject == null) return Caller.NOT_KNOWN;
    if (Boolean.TRUE.equals(Ask.of(subject, "isAuthenticated"))) return Caller.LET_IN;
    return Boolean.TRUE.equals(Ask.of(subject, "isRemembered")) ? Caller.NOT_KNOWN : Caller.STRANGER;
  }

  private static Caller session(Object request) {
    Object session = request == null ? null : Ask.with(request, "getSession", false);
    if (session == null) return Caller.NOT_KNOWN;
    for (String user : USERS) if (Ask.with(session, "getAttribute", user) != null) return Caller.LET_IN;
    return Caller.NOT_KNOWN;
  }
}
