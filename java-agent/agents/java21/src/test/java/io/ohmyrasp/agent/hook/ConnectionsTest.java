package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import clojure.lang.Symbol;
import clojure.lang.Var;
import example.Tools;
import io.ohmyrasp.agent.fake.Directory;
import io.ohmyrasp.agent.fake.FakeApplication;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.observe.Login;
import io.ohmyrasp.agent.observe.Operations;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import metabase.api.common__init;
import org.apache.shiro.util.ThreadContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.context.SecurityContextHolder;

/** What comes in on a connection that somebody else opened counts as sent, whatever the server is. */
class ConnectionsTest extends ProgramTest {
  /** As Netty has it: the channel that accepted this one, and both ends. */
  public record Channel(Object parent, InetSocketAddress remoteAddress, InetSocketAddress localAddress) {}

  public record Pipeline(Channel channel) {}

  public record Connecting(Object pipeline) {}

  public record Message(ByteBuffer nioBuffer) {}

  private static final InetSocketAddress FAR = new InetSocketAddress("192.0.2.1", 4711);
  private static final InetSocketAddress HERE = new InetSocketAddress("10.0.0.7", 80);

  private static ByteBuffer read(String text) {
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    return ByteBuffer.allocate(512).put(bytes);
  }

  private static String asksFor(String name) {
    return "GET /find?name=" + name + " HTTP/1.1\r\nHost: shop\r\n\r\n";
  }

  private void arrivesFrom(InetSocketAddress client, String message) {
    arrivesFrom(client, message.getBytes(StandardCharsets.UTF_8));
  }

  private void arrivesFrom(InetSocketAddress client, byte[] message) {
    OhMyRaspHooks.beforeNettyRead(new Pipeline(new Channel("server", client, HERE)), new Message(ByteBuffer.wrap(message)));
  }

  /** A message comes in on a new connection, and {@code how} is the way in which the server reads it. */
  private void arrives(String how, String message) {
    var connection = new Object();
    ByteBuffer buffer = read(message);
    int count = buffer.position();
    if (!how.equals("netty")) OhMyRaspHooks.afterAccept(connection);
    switch (how) {
      case "array" -> OhMyRaspHooks.afterReceive(count, connection, buffer.array(), 0);
      case "buffer" -> OhMyRaspHooks.afterReceive(count, connection, buffer);
      case "buffers" -> {
        var buffers = new ByteBuffer[] {ByteBuffer.allocate(5), ByteBuffer.allocate(512)};
        Object token = OhMyRaspHooks.beforeReceive(connection, buffers, 0, 2);
        buffers[0].put(buffer.array(), 0, 5);
        buffers[1].put(buffer.array(), 5, count - 5);
        OhMyRaspHooks.afterReceive(connection, token);
      }
      case "stream" -> {
        var stream = new Object();
        OhMyRaspHooks.afterStreamOpen(stream, connection);
        OhMyRaspHooks.afterReceive(count, stream, buffer.array(), 0);
      }
      default -> OhMyRaspHooks.beforeNettyRead(new Pipeline(new Channel("server", FAR, HERE)), new Message(ByteBuffer.wrap(buffer.array(), 0, count)));
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"array", "buffer", "buffers", "stream", "netty"})
  void whatAThreadReadsDecidesWhatItDoes(String how) {
    arrives(how, asksFor("ldap://" + how + ".example/a"));
    refused(() -> OhMyRaspHooks.beforeLookup("ldap://" + how + ".example/a"));
    assertEquals(List.of("load_code block"), events());
    arrives(how, asksFor("lamp"));
    allowed(() -> OhMyRaspHooks.beforeLookup("ldap://own-" + how + ".example/a"));
  }

  @Test
  void anotherThreadMayDoTheWork() {
    arrives("array", asksFor("ldap://elsewhere.example/a"));
    CompletableFuture.runAsync(() -> {
      refused(() -> OhMyRaspHooks.beforeLookup("ldap://elsewhere.example/a"));
      allowed(() -> OhMyRaspHooks.beforeLookup("ldap://of-the-program.example/a"));
    }).join();
    assertEquals(List.of("load_code block"), events());
    assertEquals("/find", address());
  }

  /** The login knows him only in the thread that serves him, and an HTTP client connects in one of its own. */
  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void aThreadThatHelpsKnowsWhatTheLoginSaid(boolean isLetIn) {
    String page = "/tell?chat=http://10.0.0." + (isLetIn ? 21 : 22) + "/hook";
    arrives("netty", "GET " + page + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    URI chat = URI.create(page.substring(page.indexOf('=') + 1));
    Executable tells = () -> OhMyRaspHooks.beforeUrlOpen(chat.toURL());
    Executable connects = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(chat.getHost(), 80));
    serve(FakeRequest.get(page).from("192.0.2.1", 4711).user(isLetIn ? "alice" : null), () -> {
      if (isLetIn) allowed(tells);
      else refused(tells);
      CompletableFuture.runAsync(() -> {
        if (isLetIn) allowed(connects);
        else refused(connects);
      }).join();
    });
    assertEquals(List.of("connect_private " + (isLetIn ? "log" : "block")), events().stream().distinct().toList());
  }

  /** As CloudBeaver tries out a database: its login speaks to the thread that serves him, and that waits for one that goes there. */
  @ParameterizedTest
  @CsvSource({"true, 10.0.0.23", "false, 10.0.0.24"})
  void aThreadThatHelpsKnowsWhomALoginOfTheProgramLetIn(boolean isLetIn, String machine) {
    String page = "/test?url=http://" + machine + "/stock";
    arrives("netty", "POST " + page + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    Executable asks = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://" + machine + "/stock").toURL());
    serve(FakeRequest.form(page).from("192.0.2.1", 4711), () -> {
      OhMyRaspHooks.afterCloudBeaverLogin(new CallerTest.Visit(isLetIn ? "alice" : null));
      CompletableFuture.runAsync(() -> {
        if (isLetIn) allowed(asks);
        else refused(asks);
      }).join();
    });
    assertEquals(List.of("connect_private " + (isLetIn ? "log" : "block")), events());
  }

  /** As XXL-JOB starts a job: a pool goes there while the thread that serves him still writes the answer. */
  @ParameterizedTest
  @CsvSource({"GET, true, http://10.0.0.31/run", "POST, true, http://10.0.0.32/run", "GET, false, http://10.0.0.33/run", "POST, false, http://10.0.0.34/run"})
  void aThreadThatIsFasterThanTheAnswerWaitsForTheLogin(String method, boolean isLetIn, String machine) {
    String page = "/start?on=" + machine;
    arrives("netty", method + " " + page + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    var asks = new AtomicBoolean();
    var pool = new AtomicReference<CompletableFuture<Void>>();
    var request = (method.equals("GET") ? FakeRequest.get(page) : FakeRequest.form(page)).from("192.0.2.1", 4711);
    serve(request, () -> {
      pool.set(CompletableFuture.runAsync(() -> {
        asks.set(true);
        Executable starts = () -> OhMyRaspHooks.beforeUrlOpen(URI.create(machine).toURL());
        if (isLetIn) allowed(starts);
        else refused(starts);
      }));
      for (long end = System.nanoTime() + 30_000_000L; !asks.get() || System.nanoTime() < end; ) Thread.onSpinWait();
      // Its login looks him up as late as this.
      if (isLetIn) request.user("alice");
    });
    pool.get().join();
    assertEquals(List.of("connect_private " + (isLetIn ? "log" : "block")), events());
  }

  /** Apache's HTTP client connects for everybody in one thread. After a refusal it goes on with the next, if it is one that {@code connect} may throw. */
  @Test
  void aThreadThatConnectsForEverybodyIsReadyForARefusal() {
    arrives("array", asksFor("http://10.0.0.37:8080/"));
    CompletableFuture.runAsync(() -> assertThrows(SecurityException.class, () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("10.0.0.37", 8080)))).join();
    assertEquals(List.of("connect_private block"), events());
  }

  /** As Solr copies an index: it answers at once, and a thread of its own goes there. */
  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void aThreadThatGoesOnAfterTheAnswerKnowsWhatTheLoginSaid(boolean isLetIn) {
    String machine = "http://10.0.0." + (isLetIn ? 35 : 36) + "/index";
    String page = "/copy?from=" + machine.replace(":", "%3A").replace("/", "%2F");
    arrives("netty", "GET " + page + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    serve(FakeRequest.get(page).from("192.0.2.1", 4711).user(isLetIn ? "alice" : null), () -> {});
    CompletableFuture.runAsync(() -> {
      Executable goes = () -> OhMyRaspHooks.beforeUrlOpen(URI.create(machine).toURL());
      if (isLetIn) allowed(goes);
      else refused(goes);
    }).join();
    assertEquals(List.of("connect_private " + (isLetIn ? "log" : "block")), events());
  }

  /** As in STOMP, where a client says which host it speaks to. */
  @Test
  void everyMachineCallsItselfLocalhost() {
    arrives("array", asksFor("localhost"));
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("localhost", 5432)))).join();
    assertEquals(List.of(), events());
    arrives("array", asksFor("localhost:5433"));
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("localhost", 5433)))).join();
    assertEquals(List.of("connect_inside log"), events());
  }

  /** As a service registers where its health can be read. */
  @Test
  void aTimerThatGoesWhereSomebodySentItIsToldOfOnce() {
    var here = new InetSocketAddress("127.0.0.1", 4711);
    byte[] register = "POST /instances HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 28\r\n\r\nhttp://localhost:8081/health".getBytes(StandardCharsets.UTF_8);
    OhMyRaspHooks.beforeNettyRead(new Pipeline(new Channel("server", here, new InetSocketAddress("127.0.0.1", 8080))), new Message(ByteBuffer.wrap(register)));
    for (int i = 0; i < 3; i++) {
      CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://localhost:8081/health").toURL()))).join();
    }
    assertEquals(List.of("connect_inside log"), events());
  }

  /** As in XXL-JOB, where the page for the login takes parameters, too. */
  @Test
  void aStrangerCannotStopWhatSomebodySetUp() {
    Executable starts = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.41/run").toURL());
    String sets = "/jobs?machine=http://10.0.0.41/";
    arrives("netty", "POST " + sets + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    serve(FakeRequest.form(sets).from("192.0.2.1", 4711).user("alice"), () -> {});
    CompletableFuture.runAsync(() -> allowed(starts)).join();
    for (String machine : List.of("http://10.0.0.41/run", "http://10.0.0.42/run")) arrives("netty", asksFor(machine));
    CompletableFuture.runAsync(() -> {
      allowed(starts);
      refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.42/run").toURL()));
    }).join();
    assertEquals(List.of("connect_private log", "connect_private block"), events());
  }

  /** A client chooses its port, and nothing keeps it from having the same one as somebody who was let in. */
  @Test
  void theLoginSpeaksOfOneClientAndNotOfAnotherWithTheSamePort() {
    arrivesFrom(FAR, "POST /save HTTP/1.1\r\nHost: shop\r\n\r\n");
    arrivesFrom(new InetSocketAddress("198.51.100.9", FAR.getPort()), asksFor("http://10.0.0.61:8080/admin"));
    serve(FakeRequest.form("/save").from("192.0.2.1", FAR.getPort()).user("alice"), () -> {});
    connects("10.0.0.61", false);
    assertEquals(List.of("connect_private block"), events());
  }

  /** Threads that help remember for whom they worked before, and Shiro even hands that on to every thread that one of them starts. */
  @Test
  void whatTheLoginSaidOfAMessageCountsMoreThanWhomAThreadRemembers() {
    Login.defined(ThreadContext.class.getClassLoader(), ThreadContext.class.getName().replace('.', '/'));
    String page = "/find?name=http://10.0.0.62:8080/admin";
    arrives("netty", "GET " + page + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    try {
      ThreadContext.subject = new ThreadContext.Subject(false, false);
      serve(FakeRequest.get(page).from("192.0.2.1", 4711), () -> {});
      ThreadContext.subject = new ThreadContext.Subject(true, false);
      connects("10.0.0.62", false);
    } finally {
      ThreadContext.subject = null;
    }
    assertEquals(List.of("connect_private block"), events());
  }

  /** As a scanner that sends one request after a start, before anybody has logged in. Another login could only know somebody who shows something. */
  @ParameterizedTest
  @CsvSource({"10.0.1.63, false", "10.0.1.64, true"})
  void aLoginThatHasLetNobodyInIsBelievedOfWhoeverShowsNothing(String machine, boolean shows) throws ReflectiveOperationException {
    Login.defined(SecurityContextHolder.class.getClassLoader(), SecurityContextHolder.class.getName().replace('.', '/'));
    CallerTest.nobodyCameYet();
    String page = "/ping?machine=" + machine;
    String session = shows ? "JSESSIONID=node01x2k9d8w7q6v5" : "lang=en";
    arrives("netty", "POST " + page + " HTTP/1.1\r\nHost: shop\r\nCookie: " + session + "\r\n\r\n");
    try {
      SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
      serve(FakeRequest.form(page).from("192.0.2.1", 4711).header("Cookie", session), () -> {});
    } finally {
      SecurityContextHolder.login = null;
    }
    Executable asks = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://" + machine + ":8080/status").toURL());
    CompletableFuture.runAsync(() -> {
      if (shows) allowed(asks);
      else refused(asks);
    }).join();
    assertEquals(List.of("connect_private " + (shows ? "log" : "block")), events());
  }

  private void connects(String host, boolean isAllowed) {
    Executable connects = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(host, 8080));
    CompletableFuture.runAsync(() -> {
      if (isAllowed) allowed(connects);
      else refused(connects);
    }).join();
  }

  /** A client that names only the machine asks for less than one that says what to do there. It may be the same one. */
  @Test
  void nobodyIsExcusedByAMessageThatAsksForLess() {
    arrives("array", asksFor("http://10.0.0.51:8080/admin"));
    arrives("array", asksFor("10.0.0.51"));
    connects("10.0.0.51", false);
    assertEquals(List.of("connect_private block"), events());
  }

  /** What one says is longer and more like it, and leads elsewhere. */
  @Test
  void nobodyIsHiddenBehindAMessageThatSaysMore() {
    arrives("array", asksFor("http://10.0.0.54:8080/run"));
    arrives("array", asksFor("10.0.0.55"));
    connects("10.0.0.55", true);
    arrives("array", asksFor("http://10.0.0.56:8080/run&to=10.0.0.57"));
    connects("10.0.0.57", true);
    assertEquals(List.of("connect_private log", "connect_private log"), events());
  }

  @Test
  void whatSomebodyUnknownMayAskForIsNoHabitOfTheProgram() {
    arrives("array", asksFor("10.0.0.52"));
    connects("10.0.0.52", true);
    arrives("array", asksFor("http://10.0.0.52:8080/admin"));
    connects("10.0.0.52", false);
    assertEquals(List.of("connect_private log", "connect_private block"), events());
  }

  /** A service says where it is, and the program looks after it from then on. People who look at the list name it too. */
  @Test
  void whatSomebodyMayAskForIsAHabitOfTheProgram() {
    arrivesFrom(new InetSocketAddress("10.0.0.9", 4711), asksFor("http://10.0.0.58:8080/health"));
    Executable looks = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.58:8080/health").toURL());
    CompletableFuture.runAsync(() -> allowed(looks)).join();
    arrivesFrom(FAR, asksFor("http://10.0.0.58:8080/health"));
    CompletableFuture.runAsync(() -> allowed(looks)).join();
    // The first time may be while the program serves somebody else.
    arrivesFrom(new InetSocketAddress("10.0.0.9", 4712), asksFor("http://10.0.0.59:8080/health"));
    Executable looksThere = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.59:8080/health").toURL());
    serve(FakeRequest.get("/any"), () -> allowed(looksThere));
    arrivesFrom(FAR, asksFor("http://10.0.0.59:8080/health"));
    CompletableFuture.runAsync(() -> allowed(looksThere)).join();
    assertEquals(List.of(), events());
    arrivesFrom(FAR, asksFor("http://10.0.0.58:8080/stop"));
    CompletableFuture.runAsync(() -> refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.58:8080/stop").toURL()))).join();
    assertEquals(List.of("connect_private block"), events());
  }

  /** Work that is done later, as Reactor has it. */
  public static final class Later {
    private Consumer<Object> listener;

    public Later doOnNext(Consumer<Object> listener) {
      this.listener = listener;
      return this;
    }
  }

  public record Exchange(Sent getRequest) {}

  public record Sent(InetSocketAddress getRemoteAddress, URI getURI) {}

  public record Context(Object getAuthentication) {}

  public record Token(boolean isAuthenticated) {}

  /** A program on Reactor keeps the login with the request. The thread that finds it may have read what somebody else sent by then. */
  @Test
  void aProgramWithoutServletsSaysWhoSentWhichRequest() {
    int port = 4800;
    for (String how : List.of("loads", "saves", "says nothing")) {
      var client = new InetSocketAddress("192.0.2.1", ++port);
      var other = new InetSocketAddress("192.0.2.2", port);
      String host = "10.0.0." + (port - 4740);
      arrivesFrom(client, "GET /sync?from=http://" + host + "/a HTTP/1.1\r\nHost: shop\r\n\r\n");
      arrivesFrom(other, "GET /sync?from=http://" + host + "/b HTTP/1.1\r\nHost: shop\r\n\r\n");
      var exchange = new Exchange(new Sent(client, URI.create("http://shop/sync?from=http://" + host + "/a")));
      if (how.equals("loads")) {
        var work = new Later();
        assertSame(work, OhMyRaspHooks.afterLoginLoad(work, exchange));
        work.listener.accept(new Context(new Token(true)));
      }
      if (how.equals("saves")) OhMyRaspHooks.beforeLoginSave(exchange, new Context(new Token(true)));
      Executable goes = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://" + host + "/a").toURL());
      CompletableFuture.runAsync(() -> {
        if (how.equals("says nothing")) refused(goes);
        else allowed(goes);
        refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://" + host + "/b").toURL()));
      }).join();
    }
  }

  public record Peer(InetSocketAddress getPeerAddress, Person getLocalIdentity) {}

  public record Person(Object getPrincipal) {}

  /** As Elytron calls somebody who did not say who he is. */
  public record AnonymousPrincipal() {}

  /** An exchange of Undertow, a channel of Remoting, and what Grizzly read. */
  public record Asked(Peer getConnection, String getRequestURI) {}

  /** As Grizzly hands it to the administration of GlassFish. */
  public record ToGlassFish(Asked getRequest, String getRequestURI, Object getUserPrincipal, Map<String, String> headers) {
    public String getHeader(String name) {
      return headers.get(name);
    }
  }

  private static void says(String server, InetSocketAddress client, Object principal, Map<String, String> shown) {
    var asked = new Asked(new Peer(client, new Person(principal)), "/management");
    switch (server) {
      case "undertow" -> OhMyRaspHooks.afterUndertowLogin(asked, new Person(principal));
      case "remoting" -> OhMyRaspHooks.beforeRemotingMessage(asked);
      default -> OhMyRaspHooks.afterGlassFishLogin("subject", new ToGlassFish(asked, "/management", null, shown));
    }
  }

  private void brings(InetSocketAddress client, String program) {
    String packed = "PK\u0003\u0004 index.jsp";
    arrivesFrom(client, "POST /management?name=" + program + " HTTP/1.1\r\nHost: shop\r\nContent-Length: " + packed.length() + "\r\n\r\n" + packed);
  }

  /** Servers have a management that takes programs, and no servlet can say there who sent one. */
  @ParameterizedTest
  @CsvSource({"undertow, ann", "undertow, anonymous", "undertow, nobody", "remoting, ann", "remoting, anonymous", "remoting, nobody", "glassfish, ann", "glassfish, anonymous", "glassfish, nobody"})
  void whomTheManagementOfAServerLetsInMayBringAProgram(String server, String who) {
    boolean isLetIn = who.equals("ann");
    // Those who may bring one kind of program have not brought the other.
    String program = server + '-' + who + (isLetIn ? ".war" : ".ear");
    brings(FAR, program);
    // Somebody else has the same port, and this thread read last what he sent.
    arrivesFrom(new InetSocketAddress("192.0.2.2", FAR.getPort()), asksFor("lamp"));
    // GlassFish takes whoever shows nothing for an administrator without a password.
    if (!who.equals("nobody")) says(server, FAR, isLetIn ? "ann" : new AnonymousPrincipal(), isLetIn ? Map.of("Authorization", "Basic YW5uOnRlYQ==") : Map.of("Cookie", "tea=1"));
    Executable deploys = () -> OhMyRaspHooks.beforeWrite("/srv/apps/" + program);
    CompletableFuture.runAsync(() -> {
      if (isLetIn) allowed(deploys);
      else refused(deploys);
    }).join();
    assertEquals(List.of(isLetIn ? "deploy log" : "deploy block"), events());
  }

  /** A connection to Neo4j. Its name is empty where nobody has to log in. */
  public record ToNeo4j(InetSocketAddress clientAddress, String username) {}

  /** Everybody who uses Neo4j speaks its own protocol, which says once who he is. Its page in the browser does so through a WebSocket. */
  @ParameterizedTest
  @CsvSource({"ann, false, true", "ann, true, true", "'', false, false", ", true, false"})
  void whoeverLoggedInToNeo4jMayLoadATableFromInside(String name, boolean isInBrowser, boolean isLetIn) {
    String table = "http://10.0.0.7" + (isInBrowser ? 1 : 2) + ":8080/" + name + ".csv";
    byte[] asks = ("\0\u0054LOAD CSV FROM '" + table + "' AS line RETURN line").getBytes(StandardCharsets.UTF_8);
    var message = new ByteArrayOutputStream();
    if (isInBrowser) {
      message.writeBytes("GET / HTTP/1.1\r\nHost: shop\r\nUpgrade: websocket\r\n\r\n".getBytes(StandardCharsets.UTF_8));
      byte[] key = {0x37, -6, 0x21, 0x3d};
      message.writeBytes(new byte[] {(byte) 0x82, (byte) (0x80 | asks.length), key[0], key[1], key[2], key[3]});
      for (int i = 0; i < asks.length; i++) asks[i] ^= key[i & 3];
    }
    message.writeBytes(asks);
    arrivesFrom(FAR, message.toByteArray());
    OhMyRaspHooks.beforeNeo4jMessage(new ToNeo4j(FAR, name));
    Executable loads = () -> OhMyRaspHooks.beforeUrlOpen(URI.create(table).toURL());
    CompletableFuture.runAsync(() -> {
      if (isLetIn) allowed(loads);
      else refused(loads);
    }).join();
    assertEquals(List.of(isLetIn ? "connect_private log" : "connect_private block"), events());
  }

  /**
   * The command line of Jenkins opens a WebSocket with a name and a password, and nothing that it sends through that has them
   * again. The jobs that it makes run in threads of their own. A page of another site can open one in the name of whoever looks at it.
   */
  @ParameterizedTest
  @CsvSource({"ann, same-origin, true", "ann, , true", "ann, cross-site, false", ", , false"})
  void whoeverOpensASocketSendsWhatComesThroughIt(String name, String site, boolean isLetIn) {
    var client = new InetSocketAddress("192.0.2.1", 5200 + (name + site).hashCode() % 90);
    String script = "tar -cf /srv/out/" + name + "-" + site + ".tar /srv/tea; date";
    byte[] says = ("job: " + script + "\n").getBytes(StandardCharsets.UTF_8);
    var message = new ByteArrayOutputStream();
    message.writeBytes("GET /cli/ws HTTP/1.1\r\nHost: shop\r\nUpgrade: websocket\r\n\r\n".getBytes(StandardCharsets.UTF_8));
    message.writeBytes(new byte[] {(byte) 0x82, (byte) (0x80 | says.length), 0, 0, 0, 0});
    message.writeBytes(says);
    arrivesFrom(client, message.toByteArray());
    var opens = FakeRequest.get("/cli/ws").from(client.getHostString(), client.getPort()).header("Upgrade", "websocket").user(name);
    if (site != null) opens.header("Sec-Fetch-Site", site);
    serve(opens, () -> {});
    Executable builds = () -> OhMyRaspHooks.beforeStart(new String[] {"/bin/sh", "-c", script});
    CompletableFuture.runAsync(() -> {
      if (isLetIn) allowed(builds);
      else refused(builds);
    }).join();
    assertEquals(List.of(isLetIn ? "run_script log" : "run_script block"), events());
  }

  /** A request to Kestra, which is built on Micronaut and has no servlets. */
  public record ToKestra(InetSocketAddress getRemoteAddress, URI getUri) {}

  /** Kestra runs a flow long after somebody sent it, on threads that serve nobody. */
  @ParameterizedTest
  @CsvSource({"true, 10.0.0.81", "false, 10.0.0.82"})
  void whoeverKnowsThePasswordOfKestraMayWriteAFlowThatAsksAMachineInside(boolean isRight, String machine) {
    String flow = "uri: http://" + machine + "/orders";
    arrivesFrom(FAR, "POST /api/v1/main/flows HTTP/1.1\r\nHost: shop\r\nContent-Type: application/x-yaml\r\nContent-Length: " + flow.length() + "\r\n\r\n" + flow);
    OhMyRaspHooks.afterKestraLogin(isRight, new ToKestra(FAR, URI.create("/api/v1/main/flows")));
    Executable asks = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://" + machine + "/orders").toURL());
    CompletableFuture.runAsync(() -> {
      if (isRight) allowed(asks);
      else refused(asks);
    }).join();
    assertEquals(List.of(isRight ? "connect_private log" : "connect_private block"), events());
  }

  /** What belongs to one piece of work of Elasticsearch, with the address of whoever asked for it, or null. */
  public record WorkOfElasticsearch(InetSocketAddress client) {
    public Object getTransient(String name) {
      return name.equals("_rest_remote_address") ? client : null;
    }
  }

  public record KnownToElasticsearch(String getAuthenticationType) {}

  /** A watch goes off long after somebody wrote it, on threads that serve nobody. Meanwhile Elasticsearch does work of its own. */
  @ParameterizedTest
  @CsvSource({"REALM, 10.0.0.91", "API_KEY, 10.0.0.92", "TOKEN, 10.0.0.93", "ANONYMOUS, 10.0.0.94", "INTERNAL, 10.0.0.95"})
  void whoeverProvedToElasticsearchWhoHeIsMayWriteAWatchThatAsksAMachineInside(String how, String machine) {
    boolean isLetIn = !how.equals("ANONYMOUS") && !how.equals("INTERNAL");
    String watch = "{\"url\": \"http://" + machine + "/stock\"}";
    arrivesFrom(FAR, "PUT /_watcher/watch/stock HTTP/1.1\r\nHost: shop\r\nContent-Type: application/json\r\nContent-Length: " + watch.length() + "\r\n\r\n" + watch);
    OhMyRaspHooks.afterElasticsearchLogin(new KnownToElasticsearch("REALM"), new WorkOfElasticsearch(null));
    OhMyRaspHooks.afterElasticsearchLogin(new KnownToElasticsearch(how), new WorkOfElasticsearch(FAR));
    Executable asks = () -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://" + machine + "/stock").toURL());
    CompletableFuture.runAsync(() -> {
      if (isLetIn) allowed(asks);
      else refused(asks);
    }).join();
    assertEquals(List.of(isLetIn ? "connect_private log" : "connect_private block"), events());
  }

  /** A stranger asks on the server about a page of his own machine, and the program goes to another page of itself for the first time. */
  @Test
  void aConnectionIsForThePageThatWasNamedBefore() throws Exception {
    var machine = InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
    for (int port : new int[] {8461, 8471}) {
      String asks = "{\"query\": \"why do http://localhost:" + port + "/api and http://localhost:" + (port + 1) + "/api return 404?\"}";
      arrivesFrom(FAR, "POST /search HTTP/1.1\r\nHost: shop\r\nContent-Type: application/json\r\nContent-Length: " + asks.length() + "\r\n\r\n" + asks);
      // Somebody else only names the place. That is written down for the page, and does not make it a habit.
      if (port == 8471) arrivesFrom(FAR, asksFor("localhost%3A" + port));
      CompletableFuture.runAsync(() -> {
        allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://localhost:" + port + "/images/logo.png").toURL()));
        allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(machine, port)));
        // Of a connection to another place nobody knows for which page it is.
        refused(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(machine, port + 1)));
      }).join();
    }
    assertEquals(List.of("connect_inside block", "connect_inside log", "connect_inside block"), events());
  }

  /** Everything is in there, also the passwords of others. Nobody says so in the request, and nobody else is to blame for it. */
  @Test
  void theMemoryIsForThePeopleWhoRunTheProgram() {
    Executable dumps = () -> OhMyRaspHooks.beforeDump("/tmp/heapdump7431.hprof");
    serve(FakeRequest.get("/actuator/heapdump"), () -> refused(dumps));
    serve(FakeRequest.get("/actuator/heapdump").user("ann"), () -> allowed(dumps));
    serve(FakeRequest.get("/actuator/heapdump").from("10.0.0.9", 4712), () -> allowed(dumps));
    assertEquals(List.of("read_memory block", "read_memory log"), events());
    // A server without servlets works in the thread that read the message. Another thread does it by itself.
    arrivesFrom(FAR, "GET /actuator/heapdump HTTP/1.1\r\nHost: shop\r\n\r\n");
    refused(dumps);
    CompletableFuture.runAsync(() -> allowed(dumps)).join();
    assertEquals(List.of("read_memory block"), events().subList(2, events().size()));
  }

  /** What GlassFish hands out counts as much as a password. */
  @ParameterizedTest
  @CsvSource({"X-GlassFish-authToken, 81fe", "X-Auth-Token, 81fe", "Cookie, tea=1; gfresttoken=81fe"})
  void whoeverShowsATokenOfGlassFishWasLetIn(String header, String shown) {
    brings(FAR, header + ".war");
    says("glassfish", FAR, null, Map.of(header, shown));
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/" + header + ".war"))).join();
  }

  /** Many servers look for new applications in a thread of their own. */
  @Test
  void aServerMayUnpackLaterWhatSomebodyBrought() {
    var manager = new FakeApplication(Path.of("/srv/apps/manager"));
    for (boolean isLetIn : new boolean[] {true, false}) {
      String name = isLetIn ? "garden" : "pond";
      String brings = "/deploy?path=/" + name + "&holds=" + name + "-tips.jsp";
      arrivesFrom(FAR, "POST " + brings + " HTTP/1.1\r\nHost: shop\r\nContent-Length: 6\r\n\r\nPK\u0003\u0004 1");
      serve(FakeRequest.form(brings).from("192.0.2.1", 4711).in(manager).user(isLetIn ? "alice" : null), () -> allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/" + name + ".war")));
      Executable unpacks = () -> OhMyRaspHooks.beforeWrite("/srv/apps/" + name + "/" + name + "-tips.jsp");
      CompletableFuture.runAsync(() -> {
        if (isLetIn) allowed(unpacks);
        else refused(unpacks);
        refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/shop/" + name + "-tips.jsp"));
      }).join();
    }
  }

  /** OpenMRS loads the module that an administrator sends, and then puts the pages of that among its own. */
  @Test
  void whoeverBringsCodeBringsItsPages(@TempDir Path directory) throws IOException {
    var clinic = new FakeApplication(Path.of("/srv/apps/clinic"));
    for (boolean isLetIn : new boolean[] {true, false}) {
      String name = isLetIn ? "fern" : "moss";
      String brings = "/modules?holds=" + name + "-tips.jsp";
      Path module = Files.writeString(directory.resolve(name + ".jar"), (name + "PK").repeat(20));
      arrives("netty", "POST " + brings + " HTTP/1.1\r\nHost: shop\r\nContent-Length: " + Files.size(module) + "\r\n\r\n" + Files.readString(module));
      Executable writes = () -> OhMyRaspHooks.beforeWrite("/srv/apps/clinic/WEB-INF/view/" + name + "-tips.jsp");
      serve(FakeRequest.form(brings).from("192.0.2.1", 4711).in(clinic).user(isLetIn ? "alice" : null), () -> {
        allowed(() -> OhMyRaspHooks.beforeClassLoader(new URL[] {module.toUri().toURL()}));
        if (isLetIn) allowed(writes);
        else refused(writes);
      });
      serve(FakeRequest.form(brings + "&again=1").from("192.0.2.1", 4712).in(clinic).user("alice"), () -> refused(writes));
    }
    assertEquals(List.of("run_script log", "write_runnable block", "run_script log", "write_runnable block", "write_runnable block"), events());
  }

  /** It does so in a thread of its own, and the one that serves the administrator waits for it. */
  @Test
  void whoeverWaitsForTheCodeBringsItsPages(@TempDir Path directory) throws IOException {
    var clinic = new FakeApplication(Path.of("/srv/apps/clinic"));
    for (boolean isLetIn : new boolean[] {true, false}) {
      String name = isLetIn ? "heather" : "lichen";
      String brings = "/modules?holds=" + name + "-tips.jsp";
      Path module = Files.writeString(directory.resolve(name + ".jar"), (name + "PK").repeat(20));
      arrives("netty", "POST " + brings + " HTTP/1.1\r\nHost: shop\r\nContent-Length: " + Files.size(module) + "\r\n\r\n" + Files.readString(module));
      serve(FakeRequest.form(brings).from("192.0.2.1", 4711).in(clinic).user(isLetIn ? "alice" : null), () -> {
        allowed(() -> OhMyRaspHooks.beforeWrite(module.toString()));
        CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeClassLoader(new URL[] {module.toUri().toURL()}))).join();
        Executable writes = () -> OhMyRaspHooks.beforeWrite("/srv/apps/clinic/WEB-INF/view/" + name + "-tips.jsp");
        if (isLetIn) allowed(writes);
        else refused(writes);
      });
    }
    assertEquals(List.of("run_script log", "run_script log", "write_runnable block"), events());
  }

  /** The program goes there for one of them, so the other one does not matter, not even before the first time. */
  @Test
  void whoeverMaySendsTheProgramThereWhateverAStrangerSays() {
    String sets = "/jobs?machine=http://10.0.0.53:8080/";
    arrives("netty", "POST " + sets + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    serve(FakeRequest.form(sets).from("192.0.2.1", 4711).user("alice"), () -> {});
    arrives("array", asksFor("http://10.0.0.53:8080/run"));
    connects("10.0.0.53", true);
    CompletableFuture.runAsync(() -> refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.53:8080/run").toURL()))).join();
    assertEquals(List.of("connect_private log", "connect_private block"), events());
  }

  private static void asks(String statement) {
    OhMyRaspHooks.beforeSql(new Object(), statement);
  }

  /** People change a script or a question and run it again. Who sent it the last time is not known here. */
  @Test
  void whoeverChangesWhatHeSentMayRunItAgain() {
    var versions = List.of("select plum from garden", "select plum from garden where ripe = 1", "select plum, pear from garden where ripe = 1");
    for (String version : versions) {
      arrives("array", asksFor(version.replace(" ", "%20")));
      CompletableFuture.runAsync(() -> allowed(() -> Tools.ask(version, ConnectionsTest::asks))).join();
    }
    String saved = "echo watering the plums\n";
    // The first one came from another machine of the company.
    arrivesFrom(new InetSocketAddress("10.0.0.9", 4713), saved);
    for (String script : List.of(saved + "echo done", saved + "date; echo done")) {
      arrives("array", asksFor(script.replace(" ", "%20").replace("\n", "%0A").replace(";", "%3B")));
      CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeContent("/srv/jobs/plums.sh", script.getBytes(StandardCharsets.UTF_8)))).join();
    }
    assertEquals(List.of("query_grammar log", "query_grammar log", "query_grammar log"), events());
  }

  /** Jenkins writes each step of a job into a file before it runs it. A stranger who said one of its commands may not stop that. */
  @Test
  void whoeverSentAllOfAScriptWroteIt() {
    metabase();
    String script = "echo \"hello $WHO\"; uname -a; date > made.txt";
    Executable writes = () -> OhMyRaspHooks.beforeContent("/srv/jobs/step-1/script.sh", script.getBytes(StandardCharsets.UTF_8));
    arrives("array", asksFor("uname%20-a"));
    CompletableFuture.runAsync(() -> refused(writes)).join();
    arrives("array", posts(HER_SESSION, "/job/tea", "{\"steps\": \"node {\\n  sh '" + script.replace("\"", "\\\"") + "'\\n}\"}"));
    Var.with(1, () -> asks("insert into jobs (steps) values (?)"));
    CompletableFuture.runAsync(() -> allowed(writes)).join();
    assertEquals(List.of("write_code block"), events());
  }

  /** Stirling-PDF asks itself for each step of a plan that she sends. A stranger who only named the machine may not stop that. */
  @Test
  void whoeverNamedThePageAskedForIt() throws Exception {
    String plan = "/plan?steps=/api/v1/rotate-pdf";
    for (int port : new int[] {8481, 8482}) arrivesFrom(FAR, asksFor("http://localhost:" + port));
    arrives("netty", "POST " + plan + " HTTP/1.1\r\nHost: shop\r\nContent-Length: 0\r\n\r\n");
    serve(FakeRequest.form(plan).from("192.0.2.1", 4711).user("alice"), () -> {
      allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://localhost:8481/api/v1/rotate-pdf").toURL()));
      refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://localhost:8482/api/v1/delete-pdf").toURL()));
    });
    assertEquals(List.of("connect_inside block"), events());
  }

  /** Jenkins has started again, and a job runs the script that stands in its file since long ago. */
  @Test
  void nobodyWroteLatelyWhatStoodThereBefore(@TempDir Path jobs) throws Exception {
    String script = "git clean -xdf\r\necho \"it's <clean>\" & ./tidy.sh";
    Path before = Files.writeString(jobs.resolve("tidy.xml"), "<project><command>" + script.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xd;") + "</command></project>");
    Files.setLastModifiedTime(before, FileTime.fromMillis(0));
    Path since = Files.writeString(jobs.resolve("sweep.xml"), "<project><command>git clean -xdf\n./sweep.sh</command></project>");
    var starts = new Thread(() -> {
      for (Path file : List.of(before, since)) OhMyRaspHooks.beforeRead(file);
    });
    starts.start();
    starts.join();
    arrives("array", asksFor("git%20clean%20-xdf"));
    CompletableFuture.runAsync(() -> {
      allowed(() -> OhMyRaspHooks.beforeContent("/srv/jobs/step-2/script.sh", script.getBytes(StandardCharsets.UTF_8)));
      refused(() -> OhMyRaspHooks.beforeContent("/srv/jobs/step-3/script.sh", "git clean -xdf\n./sweep.sh".getBytes(StandardCharsets.UTF_8)));
    }).join();
    assertEquals(List.of("write_code block"), events());
  }

  /** Metabase keeps pieces of questions under a name. The thread that asks the database knows whom it does that for. */
  @ParameterizedTest
  @CsvSource({"1, true, plum", ", false, damson"})
  void whoeverIsLoggedInMayPutASavedPieceIntoHisQuestion(Integer user, boolean isAllowed, String tree) {
    metabase();
    String piece = "size = 'small' and " + tree + " = 1";
    arrives("array", posts(user == null ? "" : HER_SESSION, "/pieces", "{\"name\": \"small ones\", \"content\": \"" + piece + "\"}"));
    Var.with(user, () -> asks("insert into saved (what) values (?)"));
    arrives("array", posts(user == null ? "" : HER_SESSION, "/ask", "{\"query\": \"select " + tree + " from garden where {{piece: small ones}} order by " + tree + "\"}"));
    CompletableFuture.runAsync(() -> Var.with(user, () -> {
      Executable asks = () -> asks("-- user 1\nselect " + tree + " from garden where " + piece + " order by " + tree);
      if (isAllowed) allowed(asks);
      else refused(asks);
    })).join();
    assertEquals(List.of("query_grammar " + (isAllowed ? "log" : "block")), events());
  }

  /** Somebody saves a question and shows the answer to everybody. The thread that works for a guest then asks what she wrote. */
  @Test
  void aGuestMayLookAtWhatSomebodyElseSaved() {
    metabase();
    arrives("array", posts("/questions", "{\"query\": \"select plum from garden where ripe = {{ripe}}\"}"));
    arrives("array", "GET /shown/7?ripe=1 HTTP/1.1\r\nHost: shop\r\n\r\n");
    Executable asks = () -> asks("select plum from garden where ripe = 1");
    CompletableFuture.runAsync(() -> Var.with(null, () -> allowed(asks))).join();
    // What this thread read last came from him.
    arrives("array", posts("/ask", "{\"query\": \"select pear from garden where ripe = 1\"}"));
    Var.with(null, () -> refused(() -> asks("select pear from garden where ripe = 1")));
    assertEquals(List.of("query_grammar log", "query_grammar block"), events());
  }

  /** The question has a piece in it that she had saved before. Who that was is known since she saved it. */
  @ParameterizedTest
  @CsvSource({", fig", "1, plum"})
  void aGuestMayLookAtAQuestionWithASavedPiece(Integer saves, String tree) {
    metabase();
    String piece = "size = 'big' and " + tree + " = 1";
    String shows = saves == null ? "" : HER_SESSION;
    for (String saved : List.of(posts(shows, "/pieces", "{\"content\": \"" + piece + "\"}"), posts(shows, "/questions", "{\"query\": \"select name from orchard where {{piece: " + tree + "}} order by " + tree + "\"}"))) {
      arrives("array", saved);
      Var.with(saves, () -> allowed(() -> asks("insert into saved (what) values (?)")));
    }
    arrives("array", "GET /shown/" + tree + " HTTP/1.1\r\nHost: shop\r\n\r\n");
    Executable asks = () -> asks("select name from orchard where " + piece + " order by " + tree);
    CompletableFuture.runAsync(() -> Var.with(null, () -> {
      if (saves != null) allowed(asks);
      else refused(asks);
    })).join();
    assertEquals(List.of("query_grammar " + (saves != null ? "log" : "block")), events());
  }

  /** One thread reads the head of every request, and leaves the rest to others. They go on with a request of somebody else. */
  @Test
  void aThreadDoesNotTakeAGuestForWhomItWorksForNext() throws Exception {
    metabase();
    URL place = URI.create("http://10.0.0.71/plums.csv").toURL();
    String asks = posts("/fetch", "{\"from\": \"" + place + "\"}");
    int head = asks.indexOf("\r\n\r\n") + 4;
    var connection = new Pipeline(new Channel("server", FAR, HERE));
    OhMyRaspHooks.beforeNettyRead(connection, new Message(ByteBuffer.wrap(asks.substring(0, head).getBytes(StandardCharsets.US_ASCII))));
    CompletableFuture.runAsync(() -> {
      OhMyRaspHooks.beforeNettyRead(connection, new Message(ByteBuffer.wrap(asks.substring(head).getBytes(StandardCharsets.US_ASCII))));
      Var.with(1, () -> allowed(() -> asks("insert into saved (what) values (?)")));
    }).join();
    CompletableFuture.runAsync(() -> refused(() -> OhMyRaspHooks.beforeUrlOpen(place))).join();
    assertEquals(List.of("connect_private block"), events());
  }

  private static void metabase() {
    for (Class<?> each : List.of(Symbol.class, Var.class, common__init.class)) Login.defined(each.getClassLoader(), each.getName().replace('.', '/'));
  }

  private static final String HER_SESSION = "Cookie: lang=en; metabase.SESSION=5f1d0c9e-83d6-4b9e-9d4a-aa1d2f3c4b5e\r\n";

  private static String posts(String page, String json) {
    return posts("", page, json);
  }

  /** @param headers what shows who sends it */
  private static String posts(String headers, String page, String json) {
    return "POST " + page + " HTTP/1.1\r\nHost: shop\r\n" + headers + "Content-Type: application/json\r\nContent-Length: " + json.length() + "\r\n\r\n" + json;
  }

  /** A thread that works for her does something with what a stranger left there. That does not make him somebody whom the program let in. */
  @Test
  void whatAStrangerLeftIsNotHersBecauseAThreadWorksForHer() throws Throwable {
    metabase();
    int[] number = {72};
    // Whoever opens what came in, with the login of hers on a thread that read nothing.
    BiFunction<String, String, Executable> opens = (headers, name) -> {
      String place = "http://10.0.0." + number[0]++ + "/plums.csv";
      arrives("array", "GET /health?" + name + "=" + place + " HTTP/1.1\r\nHost: shop\r\n" + headers + "\r\n");
      return () -> CompletableFuture.runAsync(() -> Var.with(1, () -> {
        Executable open = () -> OhMyRaspHooks.beforeUrlOpen(URI.create(place).toURL());
        if (name.equals("hers")) allowed(open);
        else refused(open);
      })).join();
    };
    // So many others came since that nobody is known who was let in. Then whatever a message shows may be hers.
    for (int i = 0; i < 1 << 12; i++) arrives("array", "GET /tea HTTP/1.1\r\nHost: shop\r\n\r\n");
    opens.apply("", "his").execute();
    opens.apply("Cookie: lang=en\r\n", "his").execute();
    opens.apply(HER_SESSION, "hers").execute();
    opens.apply("X-API-Key: mb_1\r\n", "hers").execute();
    arrives("array", posts(HER_SESSION, "/ask", "{}"));
    Var.with(1, () -> asks("select 1"));
    opens.apply("Cookie: metabase.SESSION=00000000-0000-0000-0000-000000000000\r\n", "his").execute();
    opens.apply("X-API-Key: mb_1\r\n", "his").execute();
    opens.apply(HER_SESSION, "hers").execute();
    String route = "Cookie: route=4f1b2c3d5e6a7b8c9d0e1f2a; metabase.SESSION=";
    arrives("array", posts(route + "7a1d0c9e-83d6-4b9e-9d4a-aa1d2f3c4b5e\r\n", "/ask", "{}"));
    Var.with(1, () -> asks("select 1"));
    opens.apply(route + "00000000-0000-0000-0000-000000000000\r\n", "his").execute();
    opens.apply("Cookie: route=4f1b2c3d5e6a7b8c9d0e1f2a\r\n", "his").execute();
  }

  /** Jenkins' command line brings its words with one request, and is let in with another. Nobody asks the login for the first. */
  @Test
  void whoeverShowsAllThatSheShowedIsShe() {
    metabase();
    for (String user : List.of("alice", "mallory")) {
      String shows = "Authorization: Basic " + Base64.getEncoder().encodeToString((user + ":shop").getBytes(StandardCharsets.US_ASCII)) + "\r\n";
      String place = "http://10.0.0." + (user.equals("alice") ? 91 : 92) + "/plums.csv";
      arrives("array", posts(shows, "/cli?side=upload", "{\"from\": \"" + place + "\"}"));
      if (user.equals("alice")) {
        arrives("array", posts(shows, "/cli?side=download", "{}"));
        Var.with(1, () -> asks("select 1"));
      }
      CompletableFuture.runAsync(() -> {
        Executable opens = () -> OhMyRaspHooks.beforeUrlOpen(URI.create(place).toURL());
        if (user.equals("alice")) allowed(opens);
        else refused(opens);
      }).join();
    }
    assertEquals(List.of("connect_private log", "connect_private block"), events());
  }

  /** The words of the program around it say that it was put in there, whoever sends the whole statement after that. */
  @Test
  void whatWasPutIntoAStatementIsNoVersionOfIt() {
    String value = "fig' or 'a'='a";
    var statement = new AtomicReference<String>();
    Tools.report(value, statement::set);
    arrives("array", asksFor(value.replace(" ", "%20")));
    arrives("array", asksFor(statement.get().replace(" ", "%20")));
    CompletableFuture.runAsync(() -> refused(() -> Tools.report(value, ConnectionsTest::asks))).join();
    // Nor does it help to send that before.
    String other = "date' or 'b'='b";
    Tools.report(other, statement::set);
    arrives("array", asksFor(statement.get().replace(" ", "%20")));
    arrives("array", asksFor(other.replace(" ", "%20")));
    CompletableFuture.runAsync(() -> refused(() -> Tools.ask(statement.get(), ConnectionsTest::asks))).join();
    assertEquals(List.of("query_grammar block", "query_grammar block"), events());
  }

  /** Two people of a company write a question together. One keeps a piece of it under a name, and the other leaves a place open for that. */
  @Test
  void whoeverLeavesAPlaceOpenAnswersForThoseWhoMayAskAsWell() {
    int port = 4720;
    for (String end : List.of("", " order by plum")) {
      for (boolean isLetIn : new boolean[] {true, false}) {
        // What a person may ask for is a habit of the program from then on.
        String piece = (isLetIn ? "colour = 'blue' and size < " : "age > 3 or ripe = ") + port;
        String saves = "/pieces?content=" + piece.replace(" ", "%20").replace("<", "%3C");
        arrivesFrom(new InetSocketAddress("192.0.2.1", ++port), "POST " + saves + " HTTP/1.1\r\nHost: shop\r\n\r\n");
        serve(FakeRequest.form(saves).from("192.0.2.1", port).user(isLetIn ? "bob" : null), () -> {});
        String asks = "/questions?asks=" + ("select plum from hedge" + end.length() + " where ${piece}" + end).replace(" ", "%20").replace("{", "%7B").replace("}", "%7D");
        arrivesFrom(new InetSocketAddress("192.0.2.1", ++port), "POST " + asks + " HTTP/1.1\r\nHost: shop\r\n\r\n");
        serve(FakeRequest.form(asks).from("192.0.2.1", port).user("alice"), () -> {});
        Executable runs = () -> Tools.ask("select plum from hedge" + end.length() + " where " + piece + end, ConnectionsTest::asks);
        CompletableFuture.runAsync(() -> {
          if (isLetIn) allowed(runs);
          else refused(runs);
        }).join();
      }
    }
    assertEquals(List.of("query_grammar log", "query_grammar block", "query_grammar log", "query_grammar block"), events());
  }

  private String address() {
    return log().replaceFirst("(?s).*\"uri\":\"([^\"]*)\".*", "$1");
  }

  @Test
  void whatTheProgramDidBeforeNobodyCanHaveStopped() {
    // A pool looks up its directory by itself.
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeLookup("ldap://directory.example/users"))).join();
    // A request does it too, and has nothing to do with it.
    serve(FakeRequest.get("/any"), () -> OhMyRaspHooks.beforeLookup("ldap://mirror.example/users"));
    for (String own : List.of("ldap://directory.example/users", "ldap://mirror.example/users")) {
      arrives("array", asksFor(own));
      CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeLookup(own))).join();
    }
    // Nothing that we know tells where the second one is from.
    assertEquals(List.of("load_code log"), events());
  }

  @Test
  void whatTheProgramFetchesByItselfIsNotSentByAnybody() {
    var own = new Object();
    ByteBuffer answer = read(asksFor("ldap://answer.example/a"));
    OhMyRaspHooks.afterReceive(answer.position(), own, answer);
    var alike = new Pipeline(new Channel(null, FAR, HERE));
    OhMyRaspHooks.beforeNettyRead(alike, new Message(ByteBuffer.wrap(answer.array(), 0, answer.position())));
    allowed(() -> OhMyRaspHooks.beforeLookup("ldap://answer.example/a"));
  }

  // ---- Where a request sends the program ----

  /** Where the name leads nobody knows at first. That the program has gone there says nothing, because the client had it do so. */
  @Test
  void whoeverNamesAServerIsAskedOnceItsAddressIsKnown() throws Exception {
    var inside = InetAddress.getByAddress("target.example", new byte[] {10, 0, 0, 63});
    var outside = InetAddress.getByAddress("target.example", new byte[] {(byte) 192, 0, 2, 63});
    URL url = URI.create("http://target.example:18080/").toURL();
    for (int round = 0; round < 2; round++) {
      serve(FakeRequest.form("/test?url=http://target.example:18080/"), () -> {
        allowed(() -> OhMyRaspHooks.beforeUrlOpen(url));
        allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(outside, 18080)));
        int told = events().size();
        // Nobody can say whether the program let the client in, so it is not refused.
        allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(inside, 18080)));
        assertEquals(List.of("connect_private log"), events().subList(told, events().size()));
      });
    }
    assertEquals(2, events().size());
  }

  /** A program that opens one file of its own does not open every other one. */
  @Test
  void eachFileIsAPlaceOfItsOwn() throws Exception {
    URL own = URI.create("file:/srv/app/conf/rules.xml").toURL();
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeUrlOpen(own))).join();
    arrives("array", asksFor("file:/srv/app/conf/rules.xml"));
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeUrlOpen(own))).join();
    arrives("array", asksFor("file:/srv/app/keys/secret.key"));
    CompletableFuture.runAsync(() -> refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("file:/srv/app/keys/secret.key").toURL()))).join();
    assertEquals(List.of("read_elsewhere block"), events());
  }

  /** Either way it is one connection, and we tell of it once. */
  @Test
  void aHostIsKnownByTheNameThatTheRequestGaveIt() throws Exception {
    var address = InetAddress.getByAddress(new byte[] {10, 0, 0, 5});
    for (String host : List.of("wiki.corp.example", "167772165", "012.0.5")) {
      int before = events().size();
      serve(FakeRequest.get("/ping?host=" + host), () -> {
        OhMyRaspHooks.beforeDnsLookup(host);
        OhMyRaspHooks.afterDnsLookup(new InetAddress[] {address}, host);
        allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(address, 80)));
      });
      assertEquals(List.of("connect_private log"), events().subList(before, events().size()), host);
    }
    // The program's own, for the same request.
    int before = events().size();
    serve(FakeRequest.get("/ping?host=17"), () -> allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(address, 80))));
    assertEquals(before, events().size());
  }

  /** Neo4j looks a name up by itself and goes on with the number, so that nobody can change the answer in between. */
  @Test
  void aProgramMayGoOnWithTheNumberThatItFound() throws Exception {
    var address = InetAddress.getByAddress(new byte[] {10, 0, 0, 62});
    arrives("array", asksFor("http://10.0.0.62/plums.csv"));
    Executable loads = () -> {
      OhMyRaspHooks.afterDnsLookup(new InetAddress[] {address}, "files.example");
      OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.62/pears.csv").toURL());
      // The platform looks the number up once more before it connects.
      OhMyRaspHooks.afterDnsLookup(new InetAddress[] {address}, "10.0.0.62");
      OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(address, 80));
    };
    serve(FakeRequest.get("/load?from=http://files.example/pears.csv").user("ann"), () -> allowed(loads));
    assertEquals(List.of("connect_private log"), events());
    // A thread that serves no request of a container works on a message.
    CompletableFuture.runAsync(() -> {
      arrives("array", asksFor("http://files.example/pears.csv"));
      allowed(loads);
    }).join();
    assertEquals(List.of("connect_private log"), events().subList(1, events().size()));
    // Whoever says the number asks for that, whatever else the program looks up.
    serve(FakeRequest.get("/load?from=http://10.0.0.62/pears.csv"), () -> refused(loads));
    assertEquals(List.of("connect_private block"), events().subList(2, events().size()));
  }

  @Test
  void aServerThatTheRequestNamedMayNotSendTheProgramInside() throws Exception {
    URL named = URI.create("http://192.0.2.9/a").toURL();
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/a"), () -> {
      allowed(() -> OhMyRaspHooks.beforeUrlOpen(named));
      refused(() -> OhMyRaspHooks.beforeRedirect(new Object(), URI.create("http://169.254.169.254/latest/").toURL(), named));
    });
    // A client that works on threads of its own.
    var first = new Object();
    var second = new Object();
    var third = new Object();
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/a"), () -> OhMyRaspHooks.beforeExchange(first, URI.create("http://192.0.2.9/a")));
    CompletableFuture.runAsync(() -> {
      OhMyRaspHooks.afterRetry(second, first);
      refused(() -> OhMyRaspHooks.afterRedirect(third, second, URI.create("http://192.0.2.9/a"), URI.create("http://169.254.169.254/latest/")));
      refused(() -> OhMyRaspHooks.beforeExchangeConnect(third, URI.create("http://192.0.2.9/a"), new InetSocketAddress("169.254.169.254", 80)));
      refused(() -> OhMyRaspHooks.beforeExchangeConnect(second, URI.create("http://192.0.2.9/a"), new InetSocketAddress("169.254.169.254", 80)));
      allowed(() -> OhMyRaspHooks.beforeExchangeConnect(new Object(), URI.create("http://192.0.2.9/a"), new InetSocketAddress("169.254.169.254", 80)));
    }).join();
  }

  /** The program asks 192.0.2.9 for a page and reads {@code answer} in the way {@code how}, in two pieces. */
  private static void fetches(String how, String answer) throws Exception {
    var pipeline = new Object();
    var channel = new Connecting(pipeline);
    OhMyRaspHooks.beforeConnect(channel, new InetSocketAddress("192.0.2.9", 80));
    var stream = new Object();
    OhMyRaspHooks.afterStreamOpen(stream, channel);
    SSLEngine engine = SSLContext.getDefault().createSSLEngine();
    engine.setUseClientMode(true);
    for (String piece : List.of(answer.substring(0, 9), answer.substring(9))) {
      ByteBuffer plain = read(piece);
      int count = plain.position();
      switch (how) {
        case "stream" -> OhMyRaspHooks.afterReceive(count, stream, plain.array(), 0);
        case "channel" -> OhMyRaspHooks.afterReceive(count, channel, plain);
        case "netty" -> OhMyRaspHooks.beforeNettyRead(pipeline, new Message(ByteBuffer.wrap(plain.array(), 0, count)));
        default -> {
          OhMyRaspHooks.afterReceive(2, channel, ByteBuffer.allocate(256).put(new byte[] {0x16, 3}));
          var buffers = new ByteBuffer[] {ByteBuffer.allocate(256)};
          Object token = OhMyRaspHooks.beforeReceive(engine, buffers, 0, 1);
          buffers[0].put(plain.array(), 0, count);
          OhMyRaspHooks.afterReceive(engine, token);
        }
      }
    }
  }

  private static final String SENT_INSIDE = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 302 Found\r\nlocation: http://10.0.0.5:8080/a\r\n\r\nmoved";

  private static void connectsInside() {
    OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("10.0.0.5", 8080));
  }

  @ParameterizedTest
  @ValueSource(strings = {"stream", "channel", "encrypted", "netty"})
  void anAnswerThatSendsTheProgramInsideIsFollowedByNoClient(String how) {
    // The client is one that has no hook of its own.
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/a"), () -> {
      fetches(how, SENT_INSIDE);
      allowed(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("10.0.0.5", 5432)));
      refused(ConnectionsTest::connectsInside);
    });
    assertEquals(List.of("connect_private block"), events());
  }

  /** The agent is taken out and comes back while the program works for a request. Of the answer it has seen all that counts. */
  @Test
  void anAnswerThatSendsTheProgramInsideCountsAlsoWhenTheAgentWasAway() {
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/a"), () -> {
      fetches("channel", SENT_INSIDE);
      HooksActiveListener.turnOff();
      Operations.forgetAll();
      HooksActiveListener.turnOn();
      refused(ConnectionsTest::connectsInside);
    });
  }

  @Test
  void anAnswerThatIsOnlyHandedOnSaysNothingAboutTheNextRequest() {
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/a"), () -> fetches("channel", SENT_INSIDE));
    serve(FakeRequest.get("/orders"), () -> allowed(ConnectionsTest::connectsInside));
    // The page of a server that the program knows by itself.
    serve(FakeRequest.get("/orders"), () -> {
      fetches("channel", SENT_INSIDE);
      allowed(ConnectionsTest::connectsInside);
    });
  }

  @Test
  void whatANamedServerAnswersIsTheWordOfTheRequest() throws Exception {
    byte[] answer = "job=/etc/passwd\n".getBytes(StandardCharsets.UTF_8);
    for (String host : List.of("192.0.2.9", "192.0.2.10")) {
      var connection = new URLConnection(URI.create("http://" + host + "/jobs").toURL()) {
        @Override
        public void connect() {}
      };
      serve(FakeRequest.get("/fetch?from=http://192.0.2.9/jobs"), () -> {
        var stream = new Object();
        OhMyRaspHooks.afterAnswer(stream, connection);
        OhMyRaspHooks.afterAnswerRead(answer.length, stream, answer, 0);
        if (host.equals("192.0.2.9")) refused(() -> OhMyRaspHooks.beforeRead("/etc/passwd"));
        else allowed(() -> OhMyRaspHooks.beforeRead("/etc/passwd"));
      });
    }
  }

  /** A program may leave a body without asking what is in it. What we find there when it is done must not keep the thread busy with it. */
  @Test
  void whatIsFoundAtTheEndDoesNotStayWithTheThread() {
    byte[] body = ("id=17&class.module.classLoader.resources.context.parent.pipeline.first.pattern=x&note=" + "a".repeat(5000)).getBytes(StandardCharsets.UTF_8);
    arrivesFrom(new InetSocketAddress("192.0.2.1", 1), "POST /save HTTP/1.1\r\nHost: shop\r\nContent-Length: " + body.length + "\r\n\r\n");
    var request = FakeRequest.post("/save", "application/x-www-form-urlencoded", body);
    Object entered = OhMyRaspHooks.enterRequest(request, response);
    OhMyRaspHooks.exitBodyRead(200, OhMyRaspHooks.enterBodyRead(request), body, 0);
    refused(() -> OhMyRaspHooks.exitRequest(entered));
    assertFalse(OhMyRaspHooks.currentRequest().active());
    serve(FakeRequest.get("/next"), () -> {
      assertEquals("/next", OhMyRaspHooks.currentRequest().uri());
      allowed(() -> OhMyRaspHooks.beforeRead("/srv/a.txt"));
    });
  }

  @Test
  void whereANamedServerSendsTheProgramOnToAnswersForItToo() throws Exception {
    byte[] answer = "job=/etc/passwd\n".getBytes(StandardCharsets.UTF_8);
    URL named = URI.create("http://192.0.2.9/jobs").toURL();
    URL next = URI.create("http://192.0.2.10/jobs").toURL();
    var connection = new URLConnection(next) {
      @Override
      public void connect() {}
    };
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/jobs"), () -> {
      var stream = new Object();
      allowed(() -> OhMyRaspHooks.beforeRedirect(connection, next, named));
      OhMyRaspHooks.afterAnswer(stream, connection);
      OhMyRaspHooks.afterAnswerRead(answer.length, stream, answer, 0);
      refused(() -> OhMyRaspHooks.beforeRead("/etc/passwd"));
    });
  }

  @Test
  void membersOfAClusterOnOneMachineMayNameIt() {
    byte[] message = "ask http://127.0.0.1:3888/members now".getBytes(StandardCharsets.UTF_8);
    // Who connects to an address of his own machine comes from that address.
    for (boolean here : new boolean[] {true, false}) {
      var channel = new Channel("server", here ? new InetSocketAddress("10.0.0.7", 4711) : new InetSocketAddress("10.0.0.8", 4711), HERE);
      OhMyRaspHooks.beforeNettyRead(new Pipeline(channel), new Message(ByteBuffer.wrap(message)));
      Executable connects = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("127.0.0.1", 3888));
      if (here) allowed(connects);
      else refused(connects);
    }
  }

  @Test
  void aDirectoryMayHaveManyPlacesAndEachCounts() {
    serve(FakeRequest.get("/login?mirror=rmi://192.0.2.9/users"), () -> refused(() -> OhMyRaspHooks.beforeDirectory(
        Map.of("java.naming.provider.url", "rmi://directory.corp/users rmi://192.0.2.9/users"))));
  }

  /** As whoever sets up a product tells it where the people of the company are kept. Only an object from there may bring code. */
  @Test
  void whoeverNamesADirectoryMayHaveTheProgramConnectToIt() {
    var directory = new Directory("ldaps://directory.corp/users ldap://192.0.2.9/users");
    serve(FakeRequest.get("/setup?server=ldap://192.0.2.9/users"), () -> {
      allowed(() -> OhMyRaspHooks.beforeDirectory(directory.getEnvironment()));
      allowed(() -> OhMyRaspHooks.beforeLookup(directory, "java:comp/env/jdbc/shop"));
      assertEquals(List.of(), events());
      refused(() -> OhMyRaspHooks.beforeLookup(directory, "cn=anna"));
    });
    serve(FakeRequest.get("/login?name=anna"), () -> allowed(() -> OhMyRaspHooks.beforeLookup(new Directory("ldap://directory.corp"), "cn=anna")));
  }

  @Test
  void aProgramThatRunsWithoutARequestConnectsAsItLikes() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket()) {
      allowed(() -> OhMyRaspHooks.beforeConnect(client, new InetSocketAddress("127.0.0.1", server.getLocalPort())));
      allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://169.254.169.254/latest/meta-data/").toURL()));
    }
    assertEquals(List.of(), events());
  }
}
