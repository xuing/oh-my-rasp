package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import clojure.lang.Symbol;
import clojure.lang.Var;
import com.usthe.sureness.util.SurenessContextHolder;
import gitbucket.core.model.Account;
import io.dataease.license.utils.LicenseUtil;
import io.dataease.utils.AuthUtils;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Request.From;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.observe.Login;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;
import metabase.api.common__init;
import org.apache.rocketmq.dashboard.model.UserInfo;
import org.apache.shiro.util.ThreadContext;
import org.camunda.bpm.webapp.impl.security.auth.Authentications;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.utils.KeycloakSessionUtil;
import org.sonar.server.user.ThreadLocalUserSession;
import org.springframework.security.core.context.SecurityContextHolder;

/** Who the client is, by the program's own login, and where he is. What he may do hangs on both. */
class CallerTest extends ProgramTest {
  /** A session that knows one name. */
  public record Session(String name, Object kept) {
    Session(String name) {
      this(name, "somebody");
    }

    public Object getAttribute(String asked) {
      return asked.equals(name) ? kept : null;
    }
  }

  @BeforeAll
  static void theProgramLoadedThem() {
    for (Class<?> login : List.of(SecurityContextHolder.class, ThreadContext.class, SurenessContextHolder.class, KeycloakSessionUtil.class,
        ThreadLocalUserSession.class, AuthUtils.class, LicenseUtil.class, Symbol.class, Var.class, common__init.class)) {
      Login.defined(login.getClassLoader(), login.getName().replace('.', '/'));
    }
  }

  @AfterEach
  void nobody() {
    SecurityContextHolder.login = null;
    ThreadContext.subject = null;
    SurenessContextHolder.subject = null;
    KeycloakSessionUtil.user = null;
    AuthUtils.user = null;
    LicenseUtil.valid = false;
  }

  private Caller caller(FakeRequest request) {
    var found = new Caller[1];
    serve(request, () -> found[0] = client().caller());
    return found[0];
  }

  private From from(FakeRequest request) {
    var found = new From[1];
    serve(request, () -> found[0] = client().from());
    return found[0];
  }

  /** Whom the agent sees behind something that the program does now. */
  private Request client() {
    OhMyRaspHooks.beforeRead("/srv/a.txt");
    return operations.get(operations.size() - 1).request();
  }

  private static FakeRequest page() {
    return FakeRequest.get("/page");
  }

  @Test
  void theServerMayKnowHim() {
    assertEquals(Caller.NOT_KNOWN, caller(page()));
    assertEquals(Caller.LET_IN, caller(page().user("alice")));
  }

  /** These products put him there after they compared his password, and nobody else. */
  @ParameterizedTest
  @ValueSource(strings = {"userLogin", "jive.admin.authToken", "org.securityfilter.filter.SecurityRequestWrapper.PRINCIPAL"})
  void theSessionMayKnowHim(String name) {
    assertEquals(Caller.LET_IN, caller(page().session(new Session(name))));
    assertEquals(Caller.NOT_KNOWN, caller(page().session(new Session("theme"))));
    assertEquals(Caller.NOT_KNOWN, caller(page().with(name, "alice").attribute(name, "alice")));
  }

  /** What OpenMRS keeps in the session of every visitor. */
  public record Visitor(Object getAuthenticatedUser) {}

  @Test
  void openMrsKnowsHim() {
    String name = "__openmrs_user_context";
    assertEquals(Caller.LET_IN, caller(page().session(new Session(name, new Visitor("alice")))));
    assertEquals(Caller.NOT_KNOWN, caller(page().session(new Session(name, new Visitor(null))).with("getAuthenticatedUser", "alice")));
  }

  @Test
  void theWebPagesOfCamundaKnowHim() {
    String name = "authenticatedUser";
    assertEquals(Caller.LET_IN, caller(page().session(new Session(name, new Authentications(List.of("alice"))))));
    for (Object other : List.of(new Authentications(List.of()), "alice", new Visitor("alice"))) assertEquals(Caller.NOT_KNOWN, caller(page().session(new Session(name, other))));
  }

  /** What the login of Camunda's API says of the password that it has just compared. */
  public record Checked(boolean isAuthenticated) {}

  /** It says so to nobody else, neither in the request nor in the session. */
  @Test
  void aLoginMaySayItOnlyWhileItChecks() {
    serve(page().with("user", "alice"), () -> {
      OhMyRaspHooks.afterCamundaLogin(new Checked(false));
      assertEquals(Caller.NOT_KNOWN, client().caller());
      OhMyRaspHooks.afterCamundaLogin(new Checked(true));
      assertEquals(Caller.LET_IN, client().caller());
      assertEquals(Caller.LET_IN, client().caller());
    });
    assertEquals(Caller.NOT_KNOWN, caller(page()), "the next one on the same thread is somebody else");
  }

  /** What Mirth Connect keeps in the session has names that other programs use for something else, so its own method has to say it. */
  @Test
  void theServletsOfMirthKnowHim() {
    for (String name : List.of("user", "authorized")) assertEquals(Caller.NOT_KNOWN, caller(page().session(new Session(name, true))));
    serve(page(), () -> {
      OhMyRaspHooks.afterMirthLogin();
      assertEquals(Caller.LET_IN, client().caller());
    });
    assertEquals(Caller.NOT_KNOWN, caller(page()));
    // A thread that serves nobody asks as well, and there are many of those.
    OhMyRaspHooks.afterMirthLogin();
    assertEquals(Caller.NOT_KNOWN, OhMyRaspHooks.currentRequest().caller());
  }

  /** What CloudBeaver keeps for every visitor. */
  public record Visit(Object getUser) {}

  /** It has a session for whoever opens the page, also where nobody has to log in. */
  @Test
  void theSessionsOfCloudBeaverKnowHim() {
    serve(page().with("user", "alice"), () -> {
      for (Visit visit : new Visit[] {null, new Visit(null)}) {
        OhMyRaspHooks.afterCloudBeaverLogin(visit);
        assertEquals(Caller.NOT_KNOWN, client().caller());
      }
      OhMyRaspHooks.afterCloudBeaverLogin(new Visit("alice"));
      assertEquals(Caller.LET_IN, client().caller());
    });
    assertEquals(Caller.NOT_KNOWN, caller(page()), "the next one on the same thread is somebody else");
  }

  /** What a filter gives JAX-RS when it knows for whom a request is. */
  public record ForSomebody(Object getUserPrincipal) {}

  /** The request as a filter of Dependency-Track 4 sees it. */
  public record Filtered(Object property) {
    public Object getProperty(String name) {
      return name.equals("Principal") ? property : null;
    }
  }

  /** Many products have a filter of their own on JAX-RS that looks for a key or a token, and the server knows nothing of that. */
  @Test
  void aFilterOfAProgramSaysForWhomARequestIs() {
    serve(page(), () -> {
      OhMyRaspHooks.beforeSecurityContext("the request", new ForSomebody(null));
      OhMyRaspHooks.afterDependencyTrackLogin(new Filtered(null));
      assertEquals(Caller.NOT_KNOWN, client().caller());
      OhMyRaspHooks.beforeSecurityContext("the request", new ForSomebody("cleo"));
      assertEquals(Caller.LET_IN, client().caller());
    });
    serve(page(), () -> {
      OhMyRaspHooks.afterDependencyTrackLogin(new Filtered("a key"));
      assertEquals(Caller.LET_IN, client().caller());
    });
    assertEquals(Caller.NOT_KNOWN, caller(page()));
  }

  static Stream<Arguments> ofProducts() {
    return Stream.of(Arguments.of("loginAccount", new Account("alice")), Arguments.of("userInfo", new UserInfo("alice")));
  }

  /** Any program may use these names for a form that a stranger filled in. */
  @ParameterizedTest
  @MethodSource("ofProducts")
  void theTypeSaysWhoseItIs(String name, Object somebody) {
    assertEquals(Caller.LET_IN, caller(page().session(new Session(name, somebody))));
    assertEquals(Caller.LET_IN, caller(page().attribute(name, somebody)));
    for (Object other : List.of("alice", new Visitor("alice"))) {
      assertEquals(Caller.NOT_KNOWN, caller(page().session(new Session(name, other))));
      assertEquals(Caller.NOT_KNOWN, caller(page().attribute(name, other)));
    }
  }

  /** As in RocketMQ's dashboard, which has Spring Security only for a token against forged forms. */
  @Test
  void aProductMayKnowWhomSpringSecurityDoesNot() {
    SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
    assertEquals(Caller.LET_IN, caller(page().session(new Session("userInfo", new UserInfo("alice")))));
    assertEquals(Caller.STRANGER, caller(page().session(new Session("theme"))));
  }

  /** These products put him there after they compared his cookie or his token with their database. A client can only send that, or a parameter. */
  @ParameterizedTest
  @ValueSource(strings = {"XXL_JOB_LOGIN_IDENTITY", "xxl_sso_user", "session.user"})
  void theRequestMayKnowHim(String name) {
    assertEquals(Caller.LET_IN, caller(page().attribute(name, List.of("alice"))));
    assertEquals(Caller.NOT_KNOWN, caller(page().attribute("theme", List.of("alice"))));
    // An old Tomcat lets everybody who speaks AJP with it add attributes, as CVE-2020-1938 showed. They can only be texts.
    assertEquals(Caller.NOT_KNOWN, caller(page().attribute(name, "alice")));
    assertEquals(Caller.NOT_KNOWN, caller(page().header("Cookie", name + "=7b7d").with(name, "alice")));
  }

  /** What Solr keeps in each request that it answers. */
  public record SolrCall(Object getReq) {}

  /** Solr puts his name around the request for its own use, after it compared his password. */
  @Test
  void solrKnowsHim() {
    String name = "org.apache.solr.servlet.HttpSolrCall";
    assertEquals(Caller.LET_IN, caller(page().attribute(name, new SolrCall(new FakeRequest.Wrapper(page(), "alice")))));
    assertEquals(Caller.NOT_KNOWN, caller(page().attribute(name, new SolrCall(page())).with("getReq", "alice")));
  }

  /** As in Struts, which evaluates the name of an attribute that it does not have. */
  public record Evaluating(FakeRequest getRequest) {
    public Enumeration<String> getAttributeNames() {
      return getRequest.getAttributeNames();
    }

    public Object getAttribute(String name) {
      Object value = getRequest.getAttribute(name);
      return value != null ? value : fail("evaluated " + name);
    }
  }

  @Test
  void nobodyIsAskedForAnAttributeThatIsNotThere() {
    var request = page().attribute("theme", "dark");
    serve(request, () -> serve(new Evaluating(request), () -> assertEquals(Caller.NOT_KNOWN, client().caller())));
  }

  @Test
  void surenessKnowsWhoAskedForThisPage() {
    SurenessContextHolder.subject = new SurenessContextHolder.Subject("/page===get");
    assertEquals(Caller.LET_IN, caller(page()));
    // Somebody spoke WebSocket in this thread before, and nobody has to log in for the page that it serves now.
    SurenessContextHolder.subject = new SurenessContextHolder.Subject("/socket===get");
    assertEquals(Caller.NOT_KNOWN, caller(page()));
    SurenessContextHolder.subject = null;
    assertEquals(Caller.NOT_KNOWN, caller(page()));
  }

  @Test
  void keycloakKnowsWhoseTokenItChecked() {
    KeycloakSessionUtil.user = "alice";
    assertEquals(Caller.LET_IN, caller(page()));
    KeycloakSessionUtil.user = null;
    assertEquals(Caller.NOT_KNOWN, caller(page()));
  }

  @Test
  void dataEaseKnowsHimWhenItHasCheckedHisToken() {
    assertEquals(Caller.NOT_KNOWN, caller(page()));
    AuthUtils.user = "alice";
    assertEquals(Caller.LET_IN, caller(page()));
    // Whoever opens a page that is shared with everybody gets a token, too, and the same thread keeps what that says.
    assertEquals(Caller.NOT_KNOWN, caller(page().header("X-DE-LINK-TOKEN", "eyJ1aWQiOjF9")));
    LicenseUtil.valid = true;
    assertEquals(Caller.NOT_KNOWN, caller(page()));
  }

  @Test
  void metabaseKnowsWhomThisThreadServes() {
    Var.with(1, () -> assertEquals(Caller.LET_IN, caller(page())));
    // A guest, who may look at some pages.
    Var.with(null, () -> assertEquals(Caller.STRANGER, caller(page())));
    // This thread serves nobody.
    assertEquals(Caller.NOT_KNOWN, caller(page()));
  }

  /** Clojure throws when somebody asks it for a namespace that it does not have. */
  @Test
  void anotherVersionOfMetabaseMayKeepHimElsewhere() {
    String before = Var.namespace;
    Var.namespace = "metabase.elsewhere";
    try {
      Var.with(1, () -> assertEquals(Caller.NOT_KNOWN, caller(page())));
    } finally {
      Var.namespace = before;
    }
  }

  @Test
  void sonarQubeKnowsHimAndNotesADashForAnybodyElse() {
    assertEquals(Caller.LET_IN, caller(page().attribute("LOGIN", "alice")));
    assertEquals(Caller.NOT_KNOWN, caller(page().attribute("LOGIN", "-")));
    assertEquals(Caller.NOT_KNOWN, caller(page().with("LOGIN", "alice")));
  }

  @Test
  void aFilterOfTheProgramMayKnowHim() {
    var request = page();
    serve(request, () -> {
      serve(new FakeRequest.Wrapper(request, "alice"), () -> assertEquals(Caller.LET_IN, client().caller()));
    });
  }

  @Test
  void springSecurityKnowsHim() {
    SecurityContextHolder.login = new SecurityContextHolder.UsernamePasswordAuthenticationToken(true);
    assertEquals(Caller.LET_IN, caller(page()));
    SecurityContextHolder.login = new SecurityContextHolder.UsernamePasswordAuthenticationToken(false);
    assertEquals(Caller.STRANGER, caller(page()));
    SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
    assertEquals(Caller.STRANGER, caller(page()));
  }

  /** As after a start. */
  static void nobodyCameYet() throws ReflectiveOperationException {
    Field isUsed = Login.class.getDeclaredField("isUsed");
    isUsed.setAccessible(true);
    isUsed.set(null, false);
  }

  /** Many programs have it only for their passwords or against forged forms, and let people in by themselves. It knows none of those. */
  @Test
  void springSecurityIsBelievedOnceItHasLetSomebodyIn() throws ReflectiveOperationException {
    nobodyCameYet();
    Object guest = new SecurityContextHolder.AnonymousAuthenticationToken(true);
    SecurityContextHolder.login = guest;
    var shown = Map.of("Cookie", "lang=en; JSESSIONID=node01x2k9d8w7q6v5", "Authorization", "Bearer eyJhbGciOiJub25lIn0", "X-API-Key", "mb_1");
    shown.forEach((name, value) -> assertEquals(Caller.NOT_KNOWN, caller(page().header(name, value)), name));
    // No login at all can know somebody who shows nothing.
    assertEquals(Caller.STRANGER, caller(page()));
    assertEquals(Caller.STRANGER, caller(page().header("Cookie", "lang=en").header("Accept-Language", "en")));
    SecurityContextHolder.login = new SecurityContextHolder.UsernamePasswordAuthenticationToken(true);
    assertEquals(Caller.LET_IN, caller(page()));
    SecurityContextHolder.login = guest;
    shown.forEach((name, value) -> assertEquals(Caller.STRANGER, caller(page().header(name, value)), name));
  }

  @Test
  void shiroKnowsHim() {
    ThreadContext.subject = new ThreadContext.Subject(true, false);
    assertEquals(Caller.LET_IN, caller(page()));
    ThreadContext.subject = new ThreadContext.Subject(false, false);
    assertEquals(Caller.STRANGER, caller(page()));
    // Anybody can have made the cookie, as CVE-2016-4437 showed.
    ThreadContext.subject = new ThreadContext.Subject(false, true);
    assertEquals(Caller.NOT_KNOWN, caller(page()));
  }

  /** The browser adds the login of whoever looks at a page of another site to the forms that this page sends. */
  @Test
  void aFormOfAnotherSiteDoesNotSpeakForHim() {
    String form = "application/x-www-form-urlencoded";
    for (String type : List.of(form, "multipart/form-data; boundary=x", "text/plain;charset=UTF-8")) assertEquals(Caller.STRANGER, caller(sent(type, "cross-site")), type);
    assertEquals(Caller.STRANGER, caller(sent("", "cross-site").header("Authorization", "Basic YWxpY2U6eA==")));
    for (String site : List.of("same-origin", "same-site", "none")) assertEquals(Caller.LET_IN, caller(sent(form, site)), site);
    // Whoever follows a link of another site asks for the page himself.
    assertEquals(Caller.LET_IN, caller(page().user("alice").header("Sec-Fetch-Site", "cross-site")));
    // A front end may be at another address than the program. Before the browser sends this, it asks the program whether it may.
    assertEquals(Caller.LET_IN, caller(sent("application/json", "cross-site")));
    assertEquals(Caller.LET_IN, caller(sent(form, "cross-site").header("Authorization", "Bearer eyJhbGciOiJub25lIn0")));
    // A server in front of this one may have changed the name by which the browser called us.
    assertEquals(Caller.LET_IN, caller(FakeRequest.form("/page").user("alice").header("Host", "10.1.2.3").header("Origin", "https://shop.example")));
  }

  private static FakeRequest sent(String type, String site) {
    return FakeRequest.post("/page", type, "").user("alice").header("Sec-Fetch-Site", site);
  }

  /** A session that tells what it was asked for. */
  public record Curious(List<String> questions) {
    public Object getAttribute(String asked) {
      questions.add(asked);
      return null;
    }
  }

  /**
   * While a loader loads a class, it holds locks. To answer us, the program may need a class that another thread is loading,
   * and that thread may wait for one of these locks. MeterSphere stood still like that, one time in four.
   */
  @Test
  void aClassLoaderAtWorkIsLeftAlone() {
    var questions = new ArrayList<String>();
    FakeRequest request = FakeRequest.get("/show").with("name", "/etc/shadow").session(new Curious(questions));
    Executable looks = () -> {
      OhMyRaspHooks.beforeRead(request.getParameter("name"));
      OhMyRaspHooks.afterList(new String[0], request.getParameter("name"));
      OhMyRaspHooks.beforeUrlOpen(URI.create("file:" + request.getParameter("name")).toURL());
    };
    var loader = new ClassLoader(null) {
      @Override
      protected Class<?> loadClass(String name, boolean resolve) {
        allowed(looks);
        return Object.class;
      }
    };
    serve(request, () -> {
      questions.clear();
      loader.loadClass("shop.Order");
      assertEquals(List.of(), questions);
      assertEquals(List.of(), events());
      refused(looks);
      assertEquals("userLogin", questions.get(0));
      assertEquals(List.of("read_private block"), events());
    });
  }

  @Test
  void aServerInFrontSaysForWhomItAsks() {
    assertEquals(From.FAR, from(page().from("192.0.2.1", 1)));
    assertEquals(From.NEAR, from(page().from("10.1.2.3", 1)));
    assertEquals(From.NEAR, from(page().from("127.0.0.1", 1).header("Host", "shop.example")));
    assertEquals(From.NEAR, from(page().from("10.1.2.3", 1).header("X-Forwarded-For", "10.9.9.9")));
    for (List<String> header : List.of(List.of("X-Forwarded-For", "10.9.9.9, 192.0.2.1"), List.of("X-Real-IP", "192.0.2.1:4711"),
        List.of("Forwarded", "proto=https;for=\"[2001:db8::1]:4711\";by=10.0.0.1"))) {
      assertEquals(From.FAR, from(page().from("10.1.2.3", 1).header(header.get(0), header.get(1))), header.toString());
    }
  }

  @Test
  void whoeverAsksOnThisMachineForThisMachineSeemsToBeOnIt() {
    assertEquals(From.SEEMS_HERE, from(page().from("127.0.0.1", 1).header("Host", "localhost:8080")));
    assertEquals(From.SEEMS_HERE, from(page().from("0:0:0:0:0:0:0:1", 1).header("Host", "[::1]:8080")));
    assertEquals(From.SEEMS_HERE, from(page().from("127.0.0.1", 1)));
    assertEquals(From.NEAR, from(page().from("10.1.2.3", 1).header("Host", "localhost:8080")));
    // Any of these may be from a server in front of this one.
    for (List<String> header : List.of(List.of("Host", "shop.example"), List.of("Connection", "close"), List.of("X-Forwarded-Proto", "https"), List.of("Via", "1.1 edge"))) {
      assertEquals(From.NEAR, from(page().from("127.0.0.1", 1).header("Host", "localhost:8080").header(header.get(0), header.get(1))), header.toString());
    }
  }

  @Test
  void aProgramThatAsksItselfIsItsOwnClient() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket()) {
      OhMyRaspHooks.beforeConnect(client, new InetSocketAddress(server.getInetAddress(), server.getLocalPort()));
      client.connect(new InetSocketAddress("127.0.0.1", server.getLocalPort()));
      assertEquals(From.HERE, from(page().from("127.0.0.1", client.getLocalPort()).to(server.getLocalPort())));
      assertEquals(From.SEEMS_HERE, from(page().from("127.0.0.1", client.getLocalPort() ^ 1).to(server.getLocalPort())));
      assertEquals(From.SEEMS_HERE, from(page().from("127.0.0.1", client.getLocalPort()).to(server.getLocalPort() ^ 1)));
      assertEquals(From.FAR, from(page().from("192.0.2.7", client.getLocalPort()).to(server.getLocalPort())));
      // It writes the addresses of its own pages as it likes.
      serve(FakeRequest.get("/a/..;/b").from("127.0.0.1", client.getLocalPort()).to(server.getLocalPort()), () -> {});
      assertEquals(List.of(), events());
      // Clients keep a connection open and come back to it when many others have come and gone.
      for (int i = 0; i < 300; i++) {
        try (var other = new Socket()) {
          OhMyRaspHooks.beforeConnect(other, server.getLocalSocketAddress());
          other.connect(new InetSocketAddress("127.0.0.1", server.getLocalPort()));
          server.accept().close();
        }
      }
      assertEquals(From.HERE, from(page().from("127.0.0.1", client.getLocalPort()).to(server.getLocalPort())));
    }
  }

  /** The client of the platform connects in a thread of its own. */
  @Test
  void whoAsksIsKnownInAnotherThreadThatHelps() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket()) {
      OhMyRaspHooks.beforeConnect(client, new InetSocketAddress(server.getInetAddress(), server.getLocalPort()));
      client.connect(new InetSocketAddress("127.0.0.1", server.getLocalPort()));
      sends(FakeRequest.get("/forward?to=http://localhost:8099").from("127.0.0.1", client.getLocalPort()).to(server.getLocalPort()), "http://localhost:8099/hello", "127.0.0.1");
      assertEquals(List.of(), events());
    }
    sends(FakeRequest.get("/fetch?from=http://10.0.0.5/a").user("alice"), "http://10.0.0.5/a", "10.0.0.5");
    assertEquals(List.of("connect_private log"), events());
  }

  private void sends(FakeRequest request, String place, String address) {
    var message = new Object();
    URI uri = URI.create(place);
    serve(request, () -> {
      OhMyRaspHooks.beforeExchange(message, uri);
      CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeExchangeConnect(message, uri, new InetSocketAddress(address, uri.getPort() < 0 ? 80 : uri.getPort())))).join();
    });
  }

  private void fetches(FakeRequest request, String place) {
    serve(request.with("place", place), () -> OhMyRaspHooks.beforeUrlOpen(URI.create(request.getParameter("place")).toURL()));
  }

  @Test
  void onlyWhoIsLetInOrNearMaySendTheProgramIntoTheNetwork() {
    var inside = "http://10.0.0.5/status";
    refused(() -> fetches(page(), inside));
    assertEquals(List.of("connect_private block"), events());
    fetches(page().user("alice"), inside);
    assertEquals(List.of("connect_private block", "connect_private log"), events());
    fetches(page().from("10.1.2.3", 1), inside);
    fetches(page(), "http://192.0.2.80/status");
    assertEquals(2, events().size());
    // Nobody may ask for what the machine tells only itself.
    refused(() -> fetches(page().user("alice"), "http://169.254.169.254/latest/meta-data/"));
    assertEquals("connect_inside block", events().get(2));
  }
}
