package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ProgramTest;
import java.lang.reflect.InvocationTargetException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.pac4j.vertx.auth.Pac4jUser;

/** The logins that many programs share. The agent has changed them as it does in a program, so they tell it whom they let in. */
class LoginsTest extends ProgramTest {
  private static final InetSocketAddress FAR = new InetSocketAddress("192.0.2.1", 4711);

  private final ClassLoader library = ClassFiles.library("cn.dev33.satoken.", "org.pac4j.core.", "io.vertx.ext.web.", "io.micronaut.security.", "org.jboss.resteasy.reactive.");

  private Object make(String type, Object... given) throws Exception {
    return library.loadClass(type).getConstructors()[0].newInstance(given);
  }

  /** Calls the only method of that name. */
  private static Object call(Object target, String name, Object... given) throws Throwable {
    for (var method : target.getClass().getMethods()) {
      if (!method.getName().equals(name)) continue;
      try {
        return method.invoke(target, given);
      } catch (InvocationTargetException thrown) {
        throw thrown.getCause();
      }
    }
    throw new NoSuchMethodException(name);
  }

  private static Caller client() {
    return OhMyRaspHooks.currentRequest().caller();
  }

  @ParameterizedTest
  @ValueSource(strings = {"getLoginId", "getLoginIdDefaultNull"})
  void saTokenKnowsWhoseTokenItFound(String asks) {
    String logic = "cn.dev33.satoken.stp.StpLogic";
    serve(FakeRequest.get("/orders"), () -> {
      if (asks.equals("getLoginId")) assertThrows(SecurityException.class, () -> call(make(logic, null, false), asks));
      else call(make(logic, null, false), asks);
      // The program goes on in the name of somebody else, for whoever asked.
      call(make(logic, "robot", true), asks);
      assertEquals(Caller.NOT_KNOWN, client());
      call(make(logic, "ann", false), asks);
      assertEquals(Caller.LET_IN, client());
    });
  }

  @Test
  void pac4jKnowsWhomItLetIn() {
    String manager = "org.pac4j.core.profile.ProfileManager";
    serve(FakeRequest.get("/orders"), () -> {
      call(make(manager, Map.of()), "count");
      Object guest = make("org.pac4j.core.profile.AnonymousProfile");
      call(make(manager, Map.of("AnonymousClient", guest)), "count");
      assertEquals(Caller.NOT_KNOWN, client());
      call(make(manager, Map.of("AnonymousClient", guest, "FormClient", "ann")), "count");
      assertEquals(Caller.LET_IN, client());
    });
  }

  /** As Netty has it, on which programs without servlets run: the channel that accepted this one, and both ends. */
  public record Channel(Object parent, InetSocketAddress remoteAddress, InetSocketAddress localAddress) {}

  public record Pipeline(Channel channel) {}

  public record Message(ByteBuffer nioBuffer) {}

  /** A request as Micronaut has it. */
  public record AskedMicronaut(InetSocketAddress getRemoteAddress, URI getUri) {}

  /** A request as Spring has it. When a server in front names the client in a header, only Netty below still knows from where it came. */
  public record AskedSpring(InetSocketAddress getRemoteAddress, URI getURI, AskedNetty getNativeRequest) {}

  public record AskedNetty(InetSocketAddress connectionRemoteAddress) {}

  /** A request as Vert.x has it, with the connection on which it came. */
  public record AskedVertx(Connection connection, String path) {}

  public record Connection(Channel channel) {}

  /** A user as Quarkus has him, and it has one for a guest, too. */
  public record QuarkusHttpUser(Identity getSecurityIdentity) {}

  public record Identity(boolean isAnonymous) {}

  /** What leads a filter on JAX-RS to the request as Vert.x has it, and what the filter says of whoever sent that. */
  public record Below(Object getContext) {}

  public record ForSomebody(Object getUserPrincipal) {}

  /** The login says who sent the request that came in on {@code channel}. */
  private void says(String login, Channel channel, String who) throws Throwable {
    var page = URI.create("/fetch");
    Object vertx = make("io.vertx.ext.web.impl.RoutingContextImpl", new AskedVertx(new Connection(channel), "/fetch"));
    switch (login) {
      case "Sa-Token" -> {
        var named = new InetSocketAddress("203.0.113.7", channel.remoteAddress().getPort());
        library.loadClass("cn.dev33.satoken.context.SaHolder").getField("source").set(null, new AskedSpring(named, page, new AskedNetty(channel.remoteAddress())));
        call(make("cn.dev33.satoken.stp.StpLogic", who, false), "getLoginIdDefaultNull");
      }
      case "Vert.x 4" -> call(vertx, "setUser", who);
      case "Vert.x 5" -> call(make("io.vertx.ext.web.impl.UserContextImpl", vertx), "setUser", who);
      case "Quarkus" -> call(vertx, "setUser", new QuarkusHttpUser(new Identity(who == null)));
      case "a filter on Quarkus" -> call(make("org.jboss.resteasy.reactive.server.jaxrs.ContainerRequestContextImpl", new Below(vertx)), "setSecurityContext", new ForSomebody(who));
      default -> call(make("io.micronaut.security.filters.SecurityFilter"), "doFilter", new AskedMicronaut(channel.remoteAddress(), page), who);
    }
  }

  /** The thread that finds out who sent a request may have read another one since, and yet another thread fetches what was asked for. */
  @ParameterizedTest
  @CsvSource({"Sa-Token, 1", "Vert.x 4, 2", "Vert.x 5, 3", "Quarkus, 4", "a filter on Quarkus, 5", "Micronaut, 6"})
  void aLoginWithoutServletsSaysWhoSentWhichRequest(String login, int number) throws Throwable {
    for (String who : new String[] {"ann", null}) {
      String inside = "http://10.0.1." + (number * 2 + (who == null ? 1 : 0)) + "/orders";
      var channel = new Channel("server", FAR, new InetSocketAddress("10.0.0.7", 80));
      arrives(channel, "GET /fetch?from=" + inside);
      arrives(new Channel("server", new InetSocketAddress("192.0.2.2", FAR.getPort()), channel.localAddress()), "GET /lamps");
      says(login, channel, who);
      Executable fetches = () -> OhMyRaspHooks.beforeUrlOpen(URI.create(inside).toURL());
      CompletableFuture.runAsync(() -> {
        if (who == null) refused(fetches);
        else allowed(fetches);
      }).join();
    }
    assertEquals(List.of("connect_private log", "connect_private block"), events());
  }

  /**
   * Quarkus and Micronaut ask everything in the program that can tell who somebody is, and nobody else can know a guest who shows
   * nothing. Another login may know one who shows a key. Vert.x by itself never says that somebody is a guest.
   */
  @ParameterizedTest
  @CsvSource({"Quarkus, '', 1, false", "Micronaut, '', 2, false", "Quarkus, X-API-Key: 0f1e2d3c4b5a, 3, true", "Micronaut, Authorization: Basic YW5uOm1pbGs=, 4, true", "Vert.x 5, '', 5, true"})
  void aGuestWhoShowsNothingIsAStranger(String login, String shown, int number, boolean isAllowed) throws Throwable {
    String inside = "http://geo-db" + number + ":8080/orders";
    var channel = new Channel("server", FAR, new InetSocketAddress("10.0.0.7", 80));
    arrives(channel, "GET /fetch?from=" + inside, shown);
    says(login, channel, null);
    Executable fetches = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(InetAddress.getByAddress("geo-db" + number, new byte[] {10, 0, 2, (byte) number}), 8080));
    CompletableFuture.runAsync(() -> {
      if (isAllowed) allowed(fetches);
      else refused(fetches);
    }).join();
    assertEquals(List.of(isAllowed ? "connect_private log" : "connect_private block"), events());
  }

  /** Only some of its versions say whether there is anybody. */
  @Test
  void theUserThatPac4jHasOnVertxMayBeNobody() throws Throwable {
    String inside = "http://10.0.3.2/orders";
    var channel = new Channel("server", FAR, new InetSocketAddress("10.0.0.7", 80));
    arrives(channel, "GET /fetch?from=" + inside);
    call(make("io.vertx.ext.web.impl.RoutingContextImpl", new AskedVertx(new Connection(channel), "/fetch")), "setUser", new Pac4jUser(List.of()));
    CompletableFuture.runAsync(() -> refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create(inside).toURL()))).join();
    assertEquals(List.of("connect_private block"), events());
  }

  /** The program's own filter may have let him in before Quarkus looks for him. */
  @Test
  void whoeverWasLetInIsNoGuestForAnotherLogin() throws Throwable {
    String inside = "http://10.0.3.1/orders";
    var channel = new Channel("server", FAR, new InetSocketAddress("10.0.0.7", 80));
    arrives(channel, "GET /fetch?key=0f1e2d3c4b5a&from=" + inside);
    says("a filter on Quarkus", channel, "robot");
    says("Quarkus", channel, null);
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create(inside).toURL()))).join();
    assertEquals(List.of("connect_private log"), events());
  }

  private static void arrives(Channel channel, String asks, String... shown) {
    String head = asks + " HTTP/1.1\r\nHost: shop\r\n";
    for (String each : shown) if (!each.isEmpty()) head += each + "\r\n";
    OhMyRaspHooks.beforeNettyRead(new Pipeline(channel), new Message(ByteBuffer.wrap((head + "\r\n").getBytes(StandardCharsets.UTF_8))));
  }
}
