package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.util.WeakOwners;
import java.lang.ref.WeakReference;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** Reads from the program's own login whether it let the client in. Asked only when an operation is about to be refused. */
public final class Login {
  private static final Keeper SPRING_SECURITY = new Keeper("org.springframework.security.core.context.SecurityContextHolder");
  private static final Keeper SHIRO = new Keeper("org.apache.shiro.util.ThreadContext");
  private static final Keeper SURENESS = new Keeper("com.usthe.sureness.util.SurenessContextHolder");
  private static final Keeper SA_TOKEN = new Keeper("cn.dev33.satoken.context.SaHolder");
  private static final Keeper KEYCLOAK = new Keeper("org.keycloak.utils.KeycloakSessionUtil");
  private static final Keeper SONARQUBE = new Keeper("org.sonar.server.user.ThreadLocalUserSession");
  private static final Keeper DATAEASE = new Keeper("io.dataease.utils.AuthUtils");
  private static final Keeper DATAEASE_LICENSE = new Keeper("io.dataease.license.utils.LicenseUtil");
  // Metabase is written in Clojure. The last one is there when it has set up the variable that we ask for.
  private static final Keeper CLOJURE_NAME = new Keeper("clojure.lang.Symbol");
  private static final Keeper CLOJURE_VARIABLE = new Keeper("clojure.lang.Var");
  private static final Keeper METABASE = new Keeper("metabase.api.common__init");
  static final List<Keeper> KEEPERS = List.of(SPRING_SECURITY, SHIRO, SURENESS, SA_TOKEN, KEYCLOAK, SONARQUBE, DATAEASE, DATAEASE_LICENSE, CLOJURE_NAME, CLOJURE_VARIABLE, METABASE);

  // Products with a login of their own keep whom they let in under a name of their own. One belongs here when the product sets
  // it only after it has checked who the client is, and never for a guest.
  private static final List<String> IN_SESSION = List.of("userLogin" /* OFBiz */, "jive.admin.authToken" /* Openfire */,
      "org.securityfilter.filter.SecurityRequestWrapper.PRINCIPAL" /* SecurityFilter, as in XWiki */);
  /** It keeps something for guests, too, and that says who was let in. */
  private static final String IN_OPENMRS = "__openmrs_user_context";
  /** The web pages of Camunda keep a list there of those whose password they have checked. A guest has an empty one. */
  private static final String IN_CAMUNDA = "authenticatedUser";
  private static final String KEPT_BY_CAMUNDA = "org.camunda.bpm.webapp.impl.security.auth.Authentications";
  /** Any program may use these names, also for a form that a stranger filled in. So the type of what it keeps there counts, too. */
  private static final Map<String, String> OF_TYPE = Map.of(
      "loginAccount" /* GitBucket, in the session, and in the request of a program with a token */, "gitbucket.core.model.Account",
      "userInfo" /* RocketMQ's dashboard, in the session */, "org.apache.rocketmq.dashboard.model.UserInfo");
  /** These look the client up again for each request. The calls lead from what they keep there to him. */
  private static final Map<String, String[]> IN_REQUEST = Map.of(
      "XXL_JOB_LOGIN_IDENTITY" /* XXL-JOB 2 */, new String[0],
      "xxl_sso_user" /* XXL-SSO, as in XXL-JOB 3 */, new String[0],
      "session.user" /* DolphinScheduler */, new String[0],
      "org.apache.solr.servlet.HttpSolrCall" /* Solr */, new String[] {"getReq", "getUserPrincipal"});

  /** What somebody may show to the administration of GlassFish, beside a certificate and the cookie with the same token. */
  private static final List<String> SHOWN_TO_GLASSFISH = List.of("Authorization", "X-GlassFish-authToken", "X-Auth-Token");
  private static final String COOKIE_OF_GLASSFISH = "gfresttoken=";
  /** How Elasticsearch calls it when somebody showed a password, a key or a token. It has other words for a guest and for its own work. */
  private static final List<String> PROVED_TO_ELASTICSEARCH = List.of("REALM", "API_KEY", "TOKEN");

  /** The loaders of the programs where Spring Security has let somebody in since the start. A server may run several. */
  static final WeakOwners<Boolean> USED = new WeakOwners<>();

  private Login() {}

  /**
   * Whether it may mean nothing that this login does not know somebody. Many programs have Spring Security only for their
   * passwords or against forged forms, and let people in by themselves. Then it knows nobody.
   */
  static boolean isInDoubt() {
    Class<?> login = SPRING_SECURITY.type();
    return login != null && USED.get(login.getClassLoader()) == null;
  }

  /** A class that many programs bring along. It knows whom the current thread works for. */
  static final class Keeper {
    final String name;
    /** The same as class files write it. */
    final String path;
    /** The loaders that hold it, one for each application. */
    final List<WeakReference<ClassLoader>> loaders = new CopyOnWriteArrayList<>();

    Keeper(String name) {
      this.name = name;
      path = name.replace('.', '/');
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
    for (Keeper keeper : KEEPERS) {
      if (loader == null || !className.equals(keeper.path)) continue;
      keeper.loaders.removeIf(each -> each.get() == null || each.get() == loader);
      keeper.loaders.add(new WeakReference<>(loader));
    }
  }

  /** @param request the servlet request as the program sees it, or null */
  static Caller caller(Object request) {
    // A login that keeps him to itself said so while this thread was in it.
    if (request != null && (Ask.of(request, "getUserPrincipal") != null || OhMyRaspHooks.currentRequest().caller() == Caller.LET_IN)) return Caller.LET_IN;
    Caller known = springSecurity();
    if (known == Caller.NOT_KNOWN) known = shiro();
    if (known == Caller.NOT_KNOWN) known = metabase();
    if (known == Caller.NOT_KNOWN && isInKeycloak()) known = Caller.LET_IN;
    // A product with a login of its own may have one of these for something else, and then that knows nobody.
    if (known != Caller.LET_IN && request != null && (isInSureness(request) || isInSonarQube(request) || isInDataEase(request) || isInRequest(request) || isInSession(request))) known = Caller.LET_IN;
    return known;
  }

  /**
   * A program on Reactor keeps whom it let in with the request, where no thread knows him.
   *
   * @param login the work that finds out who sent {@code exchange}
   * @return the same work, which tells us too
   */
  public static Object awaited(Object login, Object exchange) {
    Consumer<Object> hears = context -> {
      if (!HookActivation.inactive()) Operations.quietly(() -> checked(exchange, context));
    };
    Object telling = Arrivals.any() ? Ask.with(login, "doOnNext", hears) : null;
    return telling == null ? login : telling;
  }

  /** The login of a program on Reactor has checked who sent {@code exchange}, and {@code context} says it. */
  public static void checked(Object exchange, Object context) {
    Caller client = whoHas(Ask.of(context, "getAuthentication"));
    if (client != Caller.NOT_KNOWN) says(client, Ask.of(exchange, "getRequest"), "getURI");
  }

  /** Undertow's own login has checked who sent {@code exchange}. The management of WildFly has that login and no servlets. */
  public static void inUndertow(Object exchange, Object account) {
    note(clientOf(exchange), Ask.text(exchange, "getRequestURI"), Ask.of(account, "getPrincipal"));
  }

  /**
   * This thread has read a message of a client of JBoss Remoting, such as the command line of WildFly. He showed who he is when
   * he connected, and that holds for all that he sends.
   */
  public static void inRemoting(Object channel) {
    note(clientOf(channel), "", Ask.of(channel, "getConnection", "getLocalIdentity", "getPrincipal"));
  }

  /**
   * This thread has read a message for Neo4j. The connection has the name of whoever logged in, and an empty one where nobody
   * has to. A browser speaks through a WebSocket that it opened with a request for this page.
   */
  public static void inNeo4j(Object connection) {
    String name = Ask.text(connection, "username");
    note(Ask.of(connection, "clientAddress"), "/", name.isEmpty() ? null : name);
  }

  /**
   * The administration of GlassFish has let somebody in as {@code subject}. While the administrator has no password it does that
   * for everybody on the same machine, and a proxy there may speak for others. So whoever shows nothing does not count.
   */
  public static void inGlassFish(Object subject, Object request) {
    boolean shows = Ask.with(request, "getHeader", "Cookie") instanceof String cookies && cookies.contains(COOKIE_OF_GLASSFISH);
    for (String name : SHOWN_TO_GLASSFISH) shows = shows || Ask.with(request, "getHeader", name) != null;
    if (shows || Ask.of(request, "getUserPrincipal") != null) note(clientOf(Ask.of(request, "getRequest")), Ask.text(request, "getRequestURI"), subject);
  }

  /** Kestra has compared the name and the password that {@code request} brings with those of its only user. */
  public static void inKestra(boolean isRight, Object request) {
    if (isRight) says(Caller.LET_IN, request, "getUri");
  }

  /** Elasticsearch has found out for whom it does the work of {@code context}. Only the work on a request from outside has an address there. */
  public static void inElasticsearch(Object authentication, Object context) {
    if (PROVED_TO_ELASTICSEARCH.contains(Ask.text(authentication, "getAuthenticationType"))) note(Ask.with(context, "getTransient", "_rest_remote_address"), "", authentication);
  }

  /** The API of Camunda has compared the name and the password that the request of this thread brings. */
  public static void inCamunda(Object result) {
    if (Boolean.TRUE.equals(Ask.of(result, "isAuthenticated"))) letIn();
  }

  /** Mirth Connect knows a user for the request of this thread. */
  public static void inMirth() {
    letIn();
  }

  /** CloudBeaver has found the session of the request of this thread. Every visitor has one, and only somebody who logged in has a user there. */
  public static void inCloudBeaver(Object session) {
    if (Ask.of(session, "getUser") != null) letIn();
  }

  /** A program says to JAX-RS for whom {@code request} is. Like a servlet it has no user for a guest. Quarkus has Vert.x Web below that and no servlets. */
  public static void inContext(Object request, Object context) {
    Object user = Ask.of(context, "getUserPrincipal");
    if (user == null) return;
    letIn();
    inVertx(Ask.of(request, "getServerRequestContext", "getContext"), user);
  }

  /** Dependency-Track 4 keeps the owner of the right key or token with the request of this thread. */
  public static void inDependencyTrack(Object request) {
    if (Ask.with(request, "getProperty", "Principal") != null) letIn();
  }

  /**
   * Sa-Token has found the number of {@code user} under the token of the request of this thread. While the program works in the
   * name of somebody else, it answers with that one, whoever the client is.
   */
  public static void inSaToken(Object user, Object logic) {
    // A program asks this again and again for one request.
    if (user == null || OhMyRaspHooks.currentRequest().caller() == Caller.LET_IN) return;
    if (Boolean.FALSE.equals(Ask.of(logic, "isSwitch"))) says(Caller.LET_IN, Ask.of(SA_TOKEN.type(), "getRequest", "getSource"), "getURI");
  }

  /** pac4j has {@code profiles} of whoever sent the request of this thread. Where a program lets guests pass, they have one, too. */
  public static void inPac4j(Object profiles) {
    if (profiles instanceof Map<?, ?> known) for (Object each : known.values()) if (each != null && !isAnonymous(each)) letIn();
  }

  /**
   * A login has checked who {@code user} is, and Vert.x Web keeps him with the request. Quarkus has a user for a guest, too. So has
   * pac4j, which does not say in every version whether there is anybody.
   */
  public static void inVertx(Object context, Object user) {
    if (user == null || isOf("org.pac4j.vertx.auth.Pac4jUser", user)) return;
    Caller client = Boolean.TRUE.equals(Ask.of(user, "getSecurityIdentity", "isAnonymous")) ? Caller.NOT_KNOWN : Caller.LET_IN;
    Object request = Ask.of(context, "request");
    if (Ask.of(request, "connection", "channel", "remoteAddress") instanceof InetSocketAddress address) Arrivals.known(address, Ask.text(request, "path"), client);
  }

  /** Micronaut Security has asked everything that can tell who sent {@code request}, and {@code user} is null when nobody knows him. */
  public static void inMicronaut(Object request, Object user) {
    says(user == null ? Caller.NOT_KNOWN : Caller.LET_IN, request, "getUri");
  }

  /** Whoever sent the request of this thread has proved who he is. Threads that help with it know only the message, so that says it too. */
  private static void letIn() {
    RequestContext request = OhMyRaspHooks.currentRequest();
    request.setCaller(Caller.LET_IN);
    if (ServedRequest.is(request)) Arrivals.known(ServedRequest.object(), Caller.LET_IN);
  }

  /**
   * A login says who sent {@code request}, which is one of Spring or Micronaut. Where they have no servlets it says itself from where it came.
   *
   * @param client {@code NOT_KNOWN} when the login has looked for him and found nobody
   * @param address how they call the address of the page
   */
  private static void says(Caller client, Object request, String address) {
    if (client == Caller.LET_IN) letIn();
    // When a server in front names the client in a header, Spring may take him for the one who connected. Netty below it knows better.
    Object connected = Ask.of(request, "getNativeRequest", "connectionRemoteAddress");
    if ((connected == null ? Ask.of(request, "getRemoteAddress") : connected) instanceof InetSocketAddress from) Arrivals.known(from, Ask.text(Ask.of(request, address), "getRawPath"), client);
  }

  private static Object clientOf(Object served) {
    return Ask.of(served, "getConnection", "getPeerAddress");
  }

  /** Notes on the request for {@code page} that came from {@code client} whom the login knows. */
  private static void note(Object client, String page, Object known) {
    if (known != null && client instanceof InetSocketAddress address) Arrivals.known(address, page, isAnonymous(known) ? Caller.STRANGER : Caller.LET_IN);
  }

  private static boolean isAnonymous(Object known) {
    return known.getClass().getSimpleName().startsWith("Anonymous");
  }

  private static Caller springSecurity() {
    return whoHas(Ask.of(SPRING_SECURITY.type(), "getContext", "getAuthentication"));
  }

  /** @param token what Spring Security knows of somebody, or null */
  private static Caller whoHas(Object token) {
    if (token == null) return Caller.NOT_KNOWN;
    if (isAnonymous(token) || !Boolean.TRUE.equals(Ask.of(token, "isAuthenticated"))) return Caller.STRANGER;
    if (isInDoubt()) USED.put(SPRING_SECURITY.type().getClassLoader(), true);
    return Caller.LET_IN;
  }

  private static Caller shiro() {
    Object subject = Ask.of(SHIRO.type(), "getSubject");
    if (subject == null) return Caller.NOT_KNOWN;
    if (Boolean.TRUE.equals(Ask.of(subject, "isAuthenticated"))) return Caller.LET_IN;
    return Boolean.TRUE.equals(Ask.of(subject, "isRemembered")) ? Caller.NOT_KNOWN : Caller.STRANGER;
  }

  /**
   * For each request it binds the number of whoever sent it, once it has checked his session or his key, and nothing for a guest.
   * The threads that go on with the request have the same. All others have bound nothing at all, and that says nothing.
   */
  private static Caller metabase() {
    Object name = METABASE.type() == null ? null : Ask.with(CLOJURE_NAME.type(), "intern", "metabase.api.common/*current-user-id*");
    Object user = name == null ? null : Ask.with(CLOJURE_VARIABLE.type(), "find", name);
    if (Ask.of(user, "getThreadBinding") == null) return Caller.NOT_KNOWN;
    return Ask.of(user, "deref") == null ? Caller.STRANGER : Caller.LET_IN;
  }

  /** It forgets nobody when a thread goes on to speak WebSocket. So whom it knows must have asked for the page that is served now. */
  private static boolean isInSureness(Object request) {
    Object subject = Ask.of(SURENESS.type(), "getBindSubject");
    if (subject == null) return false;
    String page = Ask.text(request, "getContextPath") + '/' + Ask.text(request, "getServletPath") + Ask.text(request, "getPathInfo");
    return (page.replace("//", "/") + "===" + Ask.text(request, "getMethod")).equalsIgnoreCase(Ask.text(subject, "getTargetResource"));
  }

  /** It names a user only after it has checked his token or his cookie, and forgets him when the request ends. */
  private static boolean isInKeycloak() {
    return Ask.of(KEYCLOAK.type(), "getKeycloakSession", "getContext", "getUserSession") != null;
  }

  /** It notes in each request who sent it, once it has checked him, or a dash. Many programs may use this name for something else. */
  private static boolean isInSonarQube(Object request) {
    Object name = SONARQUBE.type() == null ? null : Ask.with(request, "getAttribute", "LOGIN");
    return name != null && !name.equals("-");
  }

  /**
   * Its first filter believes what a token says, also the token of a page that is open to everybody. The next one checks the
   * signature of all others, unless there is a license. Then a gateway in front does that, and nobody here can see whether it did.
   */
  private static boolean isInDataEase(Object request) {
    return Ask.of(DATAEASE.type(), "getUser") != null && Ask.with(request, "getHeader", "X-DE-LINK-TOKEN") == null
        && Boolean.FALSE.equals(Ask.of(DATAEASE_LICENSE.type(), "licenseValid"));
  }

  /** Struts takes a name that it does not know for an expression, so we only ask for one that is there. */
  private static boolean isInRequest(Object request) {
    for (String name : Ask.names(request, "getAttributeNames")) {
      String[] calls = IN_REQUEST.get(name);
      String type = OF_TYPE.get(name);
      if (calls == null && type == null) continue;
      Object kept = Ask.with(request, "getAttribute", name);
      // Whoever speaks AJP with an old Tomcat adds attributes as he likes, but only texts.
      if (type != null ? isOf(type, kept) : !(kept instanceof String) && Ask.of(kept, calls) != null) return true;
    }
    return false;
  }

  private static boolean isInSession(Object request) {
    Object session = Ask.with(request, "getSession", false);
    if (session == null) return false;
    for (String name : IN_SESSION) if (Ask.with(session, "getAttribute", name) != null) return true;
    for (Map.Entry<String, String> each : OF_TYPE.entrySet()) if (isOf(each.getValue(), Ask.with(session, "getAttribute", each.getKey()))) return true;
    Object people = Ask.with(session, "getAttribute", IN_CAMUNDA);
    if (isOf(KEPT_BY_CAMUNDA, people) && Ask.of(people, "getAuthentications") instanceof List<?> known && !known.isEmpty()) return true;
    return Ask.of(Ask.with(session, "getAttribute", IN_OPENMRS), "getAuthenticatedUser") != null;
  }

  private static boolean isOf(String type, Object kept) {
    return kept != null && kept.getClass().getName().equals(type);
  }
}
