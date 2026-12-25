package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.util.WeakOwners;
import java.lang.ref.WeakReference;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Reads from the program's own login whether it let the client in. Asked only when an operation is about to be refused. */
final class Login {
  /** What is there of the logins that we know, by the loader of the program and the name of the class. */
  private static final WeakOwners<Map<String, WeakReference<Class<?>>>> LOGINS = new WeakOwners<>();

  private Login() {}

  private static Class<?> type(String name, ClassLoader program) {
    if (program == null) return null;
    Map<String, WeakReference<Class<?>>> known = LOGINS.get(program);
    if (known == null) known = LOGINS.putIfAbsent(program, new ConcurrentHashMap<>());
    return known.computeIfAbsent(name, missing -> new WeakReference<>(Ask.type(name, program))).get();
  }

  /** @param request the servlet request as the program sees it, or null */
  static Caller caller(Object request) {
    if (request != null && Ask.of(request, "getUserPrincipal") != null) return Caller.LET_IN;
    ClassLoader program = request == null ? Thread.currentThread().getContextClassLoader() : request.getClass().getClassLoader();
    Caller known = springSecurity(program);
    if (known == Caller.NOT_KNOWN) known = shiro(program);
    if (known == Caller.NOT_KNOWN) known = session(request);
    return known;
  }

  private static Caller springSecurity(ClassLoader program) {
    Object token = Ask.of(type("org.springframework.security.core.context.SecurityContextHolder", program), "getContext", "getAuthentication");
    if (token == null) return Caller.NOT_KNOWN;
    if (token.getClass().getSimpleName().startsWith("Anonymous")) return Caller.STRANGER;
    return Boolean.TRUE.equals(Ask.of(token, "isAuthenticated")) ? Caller.LET_IN : Caller.STRANGER;
  }

  private static Caller shiro(ClassLoader program) {
    Object subject = Ask.of(type("org.apache.shiro.util.ThreadContext", program), "getSubject");
    if (subject == null) return Caller.NOT_KNOWN;
    if (Boolean.TRUE.equals(Ask.of(subject, "isAuthenticated"))) return Caller.LET_IN;
    return Boolean.TRUE.equals(Ask.of(subject, "isRemembered")) ? Caller.NOT_KNOWN : Caller.STRANGER;
  }

  /** Products with a login of their own keep the user in the session, under a name of their own. */
  private static final String[] USERS = {"userLogin" /* OFBiz */};

  private static Caller session(Object request) {
    Object session = request == null ? null : Ask.with(request, "getSession", false);
    if (session == null) return Caller.NOT_KNOWN;
    for (String user : USERS) if (Ask.with(session, "getAttribute", user) != null) return Caller.LET_IN;
    return Caller.NOT_KNOWN;
  }
}
