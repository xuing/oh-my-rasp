package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Language;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.model.RequestContext;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.zip.GZIPOutputStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.junit.jupiter.api.Test;

class ArrivalsTest {

  /** One connection from outside; each call of {@code sends} is one read of the server. */
  private static final class Client {
    private final Object connection = new Object();

    Client() {
      Arrivals.accepted(connection);
    }

    Client sends(byte[] bytes) {
      ByteBuffer buffer = ByteBuffer.allocate(bytes.length + 8).put(bytes);
      Arrivals.received(connection, buffer, bytes.length);
      return this;
    }

    Client sends(String text) {
      return sends(text.getBytes(StandardCharsets.UTF_8));
    }
  }

  private static Set<String> textsAt(String place) {
    return Arrivals.here().index().inputs().stream().filter(input -> input.place().equals(place)).map(Input::text).collect(Collectors.toSet());
  }

  private static Load load(String from) {
    return new Load(from, false);
  }

  /** The message that {@code operation} is compared with when this thread does it, and no servlet container says for whom. */
  private static Arrival behind(Operation operation) {
    var seen = new Live(operation, RequestContext.empty(), null);
    Sent request = seen.request();
    if (request == null) seen.remember(Verdict.NOTHING);
    return (Arrival) request;
  }

  @Test
  void aRequestIsTakenApartAsAServletContainerDoes() {
    new Client().sends("POST /a%20b?x=1&y=two HTTP/1.1\r\nHost: shop\r\nContent-Type: application/json\r\nContent-Length: 29\r\n\r\n")
        .sends("{\"job\":{\"file\":\"/srv/a.txt\"}}");
    assertTrue(textsAt("path").contains("/a b"));
    assertTrue(textsAt("parameter y").contains("two"));
    assertTrue(textsAt("header host").contains("shop"));
    assertTrue(Arrivals.here().index().inputs().stream().anyMatch(input -> input.text().equals("/srv/a.txt")));
    assertEquals("/a%20b", Arrivals.here().context().uri());
  }

  @Test
  void aBodyInPiecesOrPackedIsReadAsAWhole() throws Exception {
    new Client().sends("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n")
        .sends("8\r\nfile=/sr\r\n").sends("7\r\nv/a.txt\r\n0\r\n\r\n");
    assertTrue(textsAt("parameter file").contains("/srv/a.txt"));

    var packed = new ByteArrayOutputStream();
    try (var out = new GZIPOutputStream(packed)) {
      out.write("file=/srv/b.txt".getBytes(StandardCharsets.UTF_8));
    }
    new Client().sends("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\n\r\n").sends(packed.toByteArray());
    assertTrue(textsAt("parameter file").contains("/srv/b.txt"));
    // Few servers care when a client says this and does not do it.
    new Client().sends("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\n\r\nfile=/srv/c.txt");
    assertTrue(textsAt("parameter file").contains("/srv/c.txt"));
  }

  @Test
  void theNextRequestOnTheSameConnectionIsAnotherMessage() {
    Client client = new Client().sends("GET /first HTTP/1.1\r\nHost: shop\r\n\r\n");
    client.sends("GET /second HTTP/1.1\r\nHost: shop\r\n\r\n");
    assertTrue(textsAt("path").contains("/second"));
    assertTrue(!textsAt("path").contains("/first"));
  }

  /** The program answers and does the work later. What its login said by then was about whoever looked at a page of another site. */
  @Test
  void aFormOfAnotherSiteDoesNotSpeakForWhomTheProgramLetIn() {
    for (String site : List.of("same-origin", "cross-site")) {
      new Client().sends("POST /jobs HTTP/1.1\r\nHost: shop\r\nSec-Fetch-Site: " + site
          + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\n\r\ncommand=id");
      Arrivals.here().answered(Request.Caller.LET_IN);
      assertEquals(site.equals("cross-site") ? Request.Caller.STRANGER : Request.Caller.LET_IN, Arrivals.here().caller());
    }
  }

  @Test
  void textsAreFoundInAProtocolThatNobodyKnows() {
    byte[] message = {0, 0, 0, 40, 1, 7, 'c', 'o', 'm', 'm', 'a', 'n', 'd', 0, 9, 'u', 'n', 'a', 'm', 'e', ' ', '-', 'a', 'v', 0, 2, 'i', 'd', (byte) 0xFF, 3, 'a', 'b', 'c'};
    List<String> found = Strings.in(message, message.length);
    assertTrue(found.containsAll(List.of("command", "uname -av", "id", "abc")), found::toString);
  }

  @Test
  void aLengthMayLookLikeLetters() {
    String text = "select name, price from goods where shop = 12 and name like 'a%' order by name";
    assertEquals(78, text.length());
    for (String before : new String[] {"N", "0N", "\0\0\0N"}) {
      byte[] message = (before + text + "q\0").getBytes(StandardCharsets.ISO_8859_1);
      assertTrue(Strings.in(message, message.length).contains(text), before);
    }
    byte[] longer = ("\1N" + text.repeat(5) + "q\0").getBytes(StandardCharsets.ISO_8859_1);
    assertTrue(Strings.in(longer, longer.length).contains(text.repeat(5).substring(0, 334)));
  }

  @Test
  void workInAnotherThreadIsFoundByWhatItDoes() {
    new Client().sends("GET /lookup?name=ldap://one.example/a HTTP/1.1\r\n\r\n");
    new Client().sends("GET /news HTTP/1.1\r\n\r\n");
    Arrival behind = CompletableFuture.supplyAsync(() -> behind(load("ldap://one.example/a"))).join();
    assertNotNull(behind);
    assertEquals("/lookup", behind.context().uri());
    assertNull(behind(load("ldap://of.the.program.itself/a")));
    assertNull(behind(new Start(List.of("uptime"), List.of(), null)));
  }

  @Test
  void whatTheProgramDoesAnywayNobodyCanAskFor() {
    new Client().sends("GET /lookup?name=ldap://asked.example/a HTTP/1.1\r\n\r\n");
    for (int i = 0; i < 2; i++) assertNotNull(CompletableFuture.supplyAsync(() -> behind(load("ldap://asked.example/a"))).join());

    Load own = load("ldap://directory.corp.example/users");
    assertNull(behind(own));
    CompletableFuture.runAsync(() -> new Client().sends("GET /lookup?name=ldap://directory.corp.example/users HTTP/1.1\r\n\r\n")).join();
    assertNull(behind(own));
    // The thread that serves the message does what it asks for.
    new Client().sends("GET /lookup?name=ldap://directory.corp.example/users HTTP/1.1\r\n\r\n");
    assertNotNull(behind(own));
  }

  @Test
  void aStatementInAnotherThreadIsComparedByItsShape() {
    new Client().sends("GET /find?name=' or 1=1 -- HTTP/1.1\r\n\r\n");
    assertNull(elsewhere("SELECT * FROM t WHERE name = 'a'"));
    assertNotNull(elsewhere("SELECT * FROM t WHERE name = '' or 1=1 -- '"));
    assertNotNull(elsewhere("SELECT * FROM t WHERE name = '' or 1=1 -- '"));
  }

  private static Arrival elsewhere(String statement) {
    return CompletableFuture.supplyAsync(() -> behind(new Query(statement, Language.SQL))).join();
  }

  @Test
  void whatIsEncryptedIsNotKeptAndOldMessagesMakeRoom() {
    byte[] hello = "  the-name-of-a-server.example".getBytes(StandardCharsets.UTF_8);
    hello[0] = 0x16;
    hello[1] = 3;
    new Client().sends(hello);
    assertTrue(Arrivals.here().index().inputs().isEmpty());

    new Client().sends("GET /lookup?name=ldap://old.example/a HTTP/1.1\r\n\r\n");
    for (int i = 0; i < 1100; i++) new Client().sends("GET /news/" + i + " HTTP/1.1\r\n\r\n");
    assertNull(behind(load("ldap://old.example/a")));
  }

  @Test
  void aProgramOnThisMachineIsKnownUnlessItMayStandInFrontOfOthers() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket("127.0.0.1", server.getLocalPort()); Socket accepted = server.accept()) {
      Arrivals.accepted(accepted);
      Arrivals.received(accepted, new byte[] {1, 2, 3, 'a', 'b', 'c'}, 0, 6);
      assertEquals(Request.From.HERE, Arrivals.here().from());
      assertEquals(Request.Caller.PEER, Arrivals.here().caller());

      Arrivals.accepted(accepted);
      byte[] request = "GET /news HTTP/1.1\r\nHost: shop.example\r\n\r\n".getBytes(StandardCharsets.UTF_8);
      Arrivals.received(accepted, request, 0, request.length);
      assertEquals(Request.From.NEAR, Arrivals.here().from());
      assertEquals(Request.Caller.NOT_KNOWN, Arrivals.here().caller());

      Arrivals.accepted(accepted);
      byte[] preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.UTF_8);
      Arrivals.received(accepted, preface, 0, preface.length);
      assertEquals(Request.Caller.NOT_KNOWN, Arrivals.here().caller());

      Arrivals.accepted(accepted);
      byte[] opening = "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nX-Forwarded-For: 8.8.8.8\r\n\r\n".getBytes(StandardCharsets.UTF_8);
      Arrivals.received(accepted, opening, 0, opening.length);
      Arrivals.received(accepted, new byte[] {(byte) 0x81, (byte) 0x82, 0, 0, 0, 0, 'h', 'i'}, 0, 8);
      assertEquals("hi", Arrivals.here().context().body());
      assertEquals(Request.From.FAR, Arrivals.here().from());
      assertEquals(Request.Caller.NOT_KNOWN, Arrivals.here().caller());
    }
  }

  /** One thread greets the client and reads his first request with that, and another one decrypts it. */
  @Test
  void whoeverDecryptsARequestItIsFromTheSameClient() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket("127.0.0.1", server.getLocalPort()); Socket accepted = server.accept()) {
      SSLEngine engine = SSLContext.getDefault().createSSLEngine();
      engine.setUseClientMode(false);
      Arrivals.accepted(accepted);
      Arrivals.received(accepted, new byte[] {0x16, 3, 1, 0}, 0, 4);
      decrypts(engine, "");
      CompletableFuture.runAsync(() -> {
        Arrivals.goOn(null);
        decrypts(engine, asksFor("lamp"));
        assertEquals(Arrival.MAY_FIT, Arrivals.here().fits(client.getLocalPort(), "127.0.0.1", "/"));
        assertEquals(server.getLocalPort(), Arrivals.here().port());
      }).join();
    }
  }

  @Test
  void whatTheProgramSaysToItselfIsNobodyElsesWordWhenItIsEncryptedEither() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket()) {
      var target = new InetSocketAddress("127.0.0.1", server.getLocalPort());
      OwnConnections.opened(client, target);
      client.connect(target);
      SSLEngine engine = SSLContext.getDefault().createSSLEngine();
      engine.setUseClientMode(false);
      Socket accepted = server.accept();
      Arrivals.accepted(accepted);
      Arrivals.received(accepted, new byte[] {0x16, 3, 1, 0}, 0, 4);
      decrypts(engine, "");
      decrypts(engine, asksFor("ldap://my.own.example/a"));
      assertNull(Arrivals.here());
      assertNull(behind(load("ldap://my.own.example/a")));
      accepted.close();
    }
  }

  private static String asksFor(String name) {
    return "GET /find?name=" + name + " HTTP/1.1\r\nHost: shop\r\n\r\n";
  }

  private static void decrypts(SSLEngine engine, String text) {
    var buffers = new ByteBuffer[] {ByteBuffer.allocate(256)};
    assertTrue(Arrivals.hears(engine));
    Filling filling = Filling.of(buffers, 0, 1);
    buffers[0].put(text.getBytes(StandardCharsets.UTF_8));
    Arrivals.received(engine, filling);
  }

  @Test
  void aProxyBesideTheProgramSpeaksForOthers() {
    var own = new InetSocketAddress("10.0.0.5", 9876);
    assertTrue(Arrivals.isHere(new InetSocketAddress("127.0.0.1", 4711), new InetSocketAddress("127.0.0.1", 9876)));
    assertTrue(Arrivals.isHere(new InetSocketAddress("::1", 4711), new InetSocketAddress("::1", 9876)));
    assertTrue(Arrivals.isHere(new InetSocketAddress("10.0.0.5", 4711), own));
    assertFalse(Arrivals.isHere(new InetSocketAddress("10.0.0.6", 4711), own));
    assertFalse(Arrivals.isHere(new InetSocketAddress("127.0.0.6", 4711), own));
  }

  @Test
  void aProgramThatOnlyConnectsToOthersReceivesNothingFromOutside() {
    var connection = new Object();
    Arrival before = Arrivals.here();
    ByteBuffer answer = ByteBuffer.allocate(64).put("GET /lookup?name=ldap://mine.example/a HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.UTF_8));
    Arrivals.received(connection, answer, answer.position());
    assertEquals(before, Arrivals.here());
    assertNull(behind(load("ldap://mine.example/a")));
  }

  /** One of the two readings is told less, because it looks into a body itself. It has to see each name that the other one finds. */
  @Test
  void aGlanceSeesWhatTheWholeReadingFinds() throws Exception {
    int found = 0;
    for (String said : List.of("stock.internal", "http://stock.internal/a b", "../../conf/shop.xml", "it's stock.internal", "a \"stock.internal\" b", "<b>stock.internal</b>", "a&b=stock.internal", "\u00e9 stock.internal")) {
      for (UnaryOperator<String> way : List.<UnaryOperator<String>>of(text -> text, text -> URLEncoder.encode(text, StandardCharsets.UTF_8), text -> Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8)))) {
        String text = way.apply(said);
        for (byte[] request : requests(text)) {
          new Client().sends(request);
          Arrival here = Arrivals.here();
          Glance glance = here.glance(Glance.For.WORDS);
          for (String name : List.of("stock.internal", "shop.xml")) {
            if (here.index().inputs().stream().noneMatch(input -> input.text().contains(name))) continue;
            found++;
            assertTrue(glance.mayName(name), () -> name + " in " + new String(request, StandardCharsets.UTF_8));
          }
          // Of a request that names a file, no read is harmless.
          boolean goesUp = here.index().inputs().stream().anyMatch(input -> input.text().contains("../../conf/shop.xml"));
          if (goesUp) assertFalse(new UseFile("/srv/shop/a.txt", UseFile.Use.READ, UseFile.Kept.NOT_KNOWN).isHarmless(here), () -> new String(request, StandardCharsets.UTF_8));
        }
      }
    }
    assertTrue(found > 500, "only " + found + " were found at all");
  }

  /** The text in each place of a request where a client can write it, as each kind of body, and packed. */
  private static List<byte[]> requests(String text) throws IOException {
    String address = URLEncoder.encode(text, StandardCharsets.UTF_8);
    String json = text.replace("\"", "\\\"");
    String xml = text.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;");
    String part = "--x\r\nContent-Disposition: form-data; name=\"%s\"%s\r\n\r\n%s\r\n--x--\r\n";
    var requests = new ArrayList<byte[]>();
    for (String head : List.of("GET /a?q=" + address + " HTTP/1.1\r\n", "GET /" + address.replace("%2F", "/") + "/b HTTP/1.1\r\n", "GET / HTTP/1.1\r\nX-Shop: " + text + "\r\n", "GET / HTTP/1.1\r\nCookie: a=1; b=" + address + "\r\n")) requests.add((head + "Host: shop\r\n\r\n").getBytes(StandardCharsets.UTF_8));
    for (String[] each : new String[][] {
        {"application/x-www-form-urlencoded", "a=1&note=" + address + "&b=2"}, {"application/x-www-form-urlencoded", address + "=1"}, {"application/x-www-form-urlencoded", "{\"note\":\"" + json + "\"}"},
        {"application/json", "{\"id\":7,\"note\":\"" + json + "\",\"n\":[1,\"b\"]}"}, {"application/json", "[\"" + json + "\"]"}, {"application/json", "note=" + address}, {"text/plain", text}, {"application/xml", "<job id='3'><note>" + xml + "</note></job>"},
        {"application/xml", "<job note=\"" + xml + "\"/>"}, {"application/octet-stream", "\0\1\2\0" + text + "\0\1\2\0"},
        {"multipart/form-data; boundary=x", part.formatted("note", "", text)}, {"multipart/form-data; boundary=x", part.formatted(text.replace("\"", "%22"), "", "1")},
        {"multipart/form-data; boundary=x", part.formatted("file", "; filename=\"a.txt\"\r\nContent-Type: text/plain", text)}, {"multipart/form-data; boundary=x", part.formatted("file", "; filename=\"" + text.replace("\"", "%22") + "\"", "1")},
        {"multipart/form-data; boundary=x", part.formatted("file", "; filename=\"a.bin\"", "\0\1\2\0\ufffd" + text + "\0\1\2\0")}}) {
      for (Charset charset : each[0].contains("json") ? List.of(StandardCharsets.UTF_8, StandardCharsets.UTF_16LE) : List.of(StandardCharsets.UTF_8)) {
        for (boolean isPacked : new boolean[] {false, true}) {
          byte[] body = each[1].getBytes(charset);
          if (isPacked) {
            var packed = new ByteArrayOutputStream();
            try (var out = new GZIPOutputStream(packed)) {
              out.write(body);
            }
            body = packed.toByteArray();
          }
          var request = new ByteArrayOutputStream();
          request.writeBytes(("POST /a HTTP/1.1\r\nHost: shop\r\nContent-Type: " + each[0] + (charset == StandardCharsets.UTF_8 ? "" : "; charset=" + charset) + (isPacked ? "\r\nContent-Encoding: gzip" : "")
              + "\r\nContent-Length: " + body.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
          request.writeBytes(body);
          requests.add(request.toByteArray());
        }
      }
    }
    return requests;
  }
}
