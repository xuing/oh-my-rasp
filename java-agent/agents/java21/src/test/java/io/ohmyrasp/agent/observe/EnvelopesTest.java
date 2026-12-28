package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.model.RequestContext;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.stream.IntStream;
import java.util.zip.Deflater;
import java.util.zip.Inflater;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What clients of all kinds said to a server, as it was recorded behind the encryption, and what else somebody could say. */
class EnvelopesTest {

  /** What came in on one connection, which was read in pieces that end at {@code cuts}. */
  private static List<Arrival> read(byte[] said, int... cuts) {
    var connection = new Object();
    Arrivals.accepted(connection);
    Arrivals.Connection own = null;
    int from = 0;
    for (int i = 0; i <= cuts.length; i++) {
      int to = i < cuts.length ? cuts[i] : said.length;
      Arrivals.received(connection, said, from, to - from);
      from = to;
      if (own == null && Arrivals.here() != null) own = Arrivals.here().connection;
    }
    var messages = new ArrayList<Arrival>();
    for (Arrival each : Arrivals.lately()) if (each.connection == own) messages.add(0, each);
    return messages;
  }

  /** The requests among {@code messages}, each with its body. */
  private static List<String> requests(List<Arrival> messages) {
    var requests = new ArrayList<String>();
    for (Arrival each : messages) {
      RequestContext request = each.context();
      if (!request.method().isEmpty()) requests.add(request.method() + ' ' + request.uri() + (request.query().isEmpty() ? "" : '?' + request.query()) + ' ' + shortened(request.body()));
    }
    return requests;
  }

  private static String shortened(String text) {
    return text.length() < 200 ? text : text.length() + " letters that end with " + text.substring(text.length() - 40);
  }

  private static byte[] recording(String name) throws IOException {
    try (InputStream in = EnvelopesTest.class.getResourceAsStream("wire/" + name + ".bin")) {
      return in.readAllBytes();
    }
  }

  private static List<String> recorded(String name) throws IOException {
    return requests(read(recording(name)));
  }

  private static boolean says(List<Arrival> messages, String text) {
    for (Arrival each : messages) for (Input input : each.index().inputs()) if (input.text().equals(text)) return true;
    return false;
  }

  @ParameterizedTest
  @ValueSource(strings = {"curl-http2", "curl-upgrade", "jdk-upgrade", "node-http2", "chromium-http2", "chromium-socket", "jdk-socket", "grpc-java"})
  void itDoesNotMatterHowAConnectionIsCut(String name) throws IOException {
    byte[] said = recording(name);
    List<String> whole = recorded(name);
    for (int cut = 1; cut < said.length; cut += 1 + said.length / 3000) assertEquals(whole, requests(read(said, cut)), "cut at " + cut);
    int[] everywhere = new int[said.length - 1];
    for (int i = 0; i < everywhere.length; i++) everywhere[i] = i + 1;
    assertEquals(whole, requests(read(said, everywhere)));
  }

  @Test
  void requestsOverHttp2AreLikeAnyOther() throws IOException {
    assertEquals(List.of("GET /find?name=%2Fsrv%2Freports%2Fmay.txt ", "POST /find file=/srv/reports/june.txt"), recorded("curl-http2"));
    assertEquals(recorded("curl-http2"), recorded("curl-upgrade"));
    RequestContext first = read(recording("curl-http2")).stream().map(Arrival::context).filter(each -> each.uri().equals("/find")).findFirst().orElseThrow();
    assertEquals("localhost:9401", first.headerValue("host"));
    assertEquals("north", first.headerValue("x-shop"));
    assertEquals("a=1; b=/srv/b.txt", first.headerValue("cookie"));
    assertTrue(says(read(recording("curl-http2")), "/srv/reports/may.txt"));
  }

  @Test
  void headersAfterTheBodyAndThoseCutIntoManyFramesAreHeadersToo() throws IOException {
    List<Arrival> messages = read(recording("node-http2"));
    assertEquals(List.of("POST /trailers file=/srv/reports/may.txt"), requests(messages));
    assertTrue(says(messages, "/srv/reports/sum.txt"));

    var cut = new ByteArrayOutputStream();
    byte[] said = recording("curl-http2");
    cut.write(said, 0, Http2.PREFACE.length);
    for (int at = Http2.PREFACE.length; at < said.length; ) {
      int length = ByteBuffer.wrap(said, at, 4).getInt() >>> 8;
      byte[] content = Arrays.copyOfRange(said, at + 9, at + 9 + length);
      int kind = said[at + 3];
      int flags = said[at + 4];
      int stream = ByteBuffer.wrap(said, at + 5, 4).getInt();
      if (kind != 1) cut.writeBytes(frame(kind, flags, stream, content));
      for (int from = 0; kind == 1 && from < length; from += 5) {
        int isLast = from + 5 >= length ? 4 : 0;
        cut.writeBytes(frame(from == 0 ? 1 : 9, (from == 0 ? flags & ~4 : 0) | isLast, stream, Arrays.copyOfRange(content, from, Math.min(from + 5, length))));
      }
      at += 9 + length;
    }
    assertEquals(recorded("curl-http2"), requests(read(cut.toByteArray())));
  }

  @Test
  void aBrowserSendsItsMessagesInOneConnectionOrInTwo() throws IOException {
    List<String> socket = List.of(" {\"op\":\"first\",\"file\":\"/srv/reports/july.txt\"}", " {\"op\":\"second\",\"file\":\"/srv/reports/july.txt\"}",
        " 6357 letters that end with play \",\"file\":\"/srv/reports/august.txt\"}", " {\"op\":\"last\",\"file\":\"/srv/reports/july.txt\"}");
    for (String name : List.of("chromium-socket", "chromium-http2")) {
      List<Arrival> messages = read(recording(name));
      List<String> requests = requests(messages);
      String opening = (name.equals("chromium-socket") ? "GET" : "CONNECT") + " /ws?room=blue";
      int first = requests.indexOf(opening + ' ');
      for (int i = 0; i < socket.size(); i++) assertEquals(opening + socket.get(i), requests.get(first + 1 + i));
      // The last two hold bytes that are no letters: a message with a number in it, and the reason to close.
      assertTrue(says(messages, "/srv/reports/sept.txt"));
      assertTrue(says(messages, "the shop closes at eight"));
      assertTrue(says(messages, "blue"));
    }
    assertTrue(recorded("chromium-http2").containsAll(List.of("POST /form file=%2Fsrv%2Freports%2Fmay.txt&by=x", "POST /json?id=7 {\"job\":{\"file\":\"/srv/reports/june.txt\"}}")));
    assertEquals(List.of("GET /ws?room=green ", "GET /ws?room=green {\"op\":\"read\",\"file\":\"/srv/reports/may.txt\"}", "GET /ws?room=green are you there?"),
        recorded("jdk-socket").subList(0, 3));
  }

  @Test
  void eachMessageOfACallIsReadByItself() throws IOException {
    List<Arrival> messages = read(recording("grpc-java"));
    messages.removeIf(each -> each.context().method().isEmpty());
    assertEquals(List.of("/shop.Reports/Copy", "/shop.Reports/Copy", "/shop.Reports/Copy", "/shop.Reports/Read"), messages.stream().map(each -> each.context().uri()).toList());
    List<String> files = List.of("may", "june", "july", "august");
    for (int i = 0; i < files.size(); i++) assertTrue(says(messages.subList(i, i + 1), "/srv/reports/" + files.get(i) + ".txt"));
  }

  @Test
  void theExamplesOfTheStandardAreRead() {
    String[] plain = {"828684410f7777772e6578616d706c652e636f6d", "828684be58086e6f2d6361636865", "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"};
    String[] packed = {"828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf", "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"};
    for (String[] blocks : List.of(plain, packed)) {
      var table = new HeaderTable();
      assertEquals(":method=GET :scheme=http :path=/ :authority=www.example.com", said(table, blocks[0]));
      assertEquals(":method=GET :scheme=http :path=/ :authority=www.example.com cache-control=no-cache", said(table, blocks[1]));
      assertEquals(":method=GET :scheme=https :path=/index.html :authority=www.example.com custom-key=custom-value", said(table, blocks[2]));
    }
    // These need a table of 256 bytes, which forgets.
    var small = new HeaderTable();
    assertEquals(":status=302 cache-control=private date=Mon, 21 Oct 2013 20:13:21 GMT location=https://www.example.com",
        said(small, "3fe101" + "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3"));
    assertEquals(":status=307 cache-control=private date=Mon, 21 Oct 2013 20:13:21 GMT location=https://www.example.com", said(small, "4883640effc1c0bf"));
    assertEquals(":status=200 cache-control=private date=Mon, 21 Oct 2013 20:13:22 GMT location=https://www.example.com content-encoding=gzip"
        + " set-cookie=foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        said(small, "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"));
    assertFalse(small.read(HexFormat.of().parseHex("ff"), (name, value) -> {}));
  }

  private static String said(HeaderTable table, String block) {
    var headers = new ArrayList<String>();
    assertTrue(table.read(HexFormat.of().parseHex(block), (name, value) -> headers.add(name + '=' + value)));
    return String.join(" ", headers);
  }

  // Nobody can hide something by saying that it is something else.

  private static final String HIDDEN = "{\"file\":\"/srv/hidden/name.txt\"}";

  private static void assertSeen(byte[]... pieces) {
    var whole = new ByteArrayOutputStream();
    int[] cuts = new int[pieces.length - 1];
    for (int i = 0; i < pieces.length; i++) {
      whole.writeBytes(pieces[i]);
      if (i < cuts.length) cuts[i] = whole.size();
    }
    assertTrue(says(read(whole.toByteArray(), cuts), "/srv/hidden/name.txt"), "in pieces");
    assertTrue(says(read(whole.toByteArray()), "/srv/hidden/name.txt"), "in one piece");
  }

  private static byte[] ascii(String text) {
    return text.getBytes(StandardCharsets.US_ASCII);
  }

  private static byte[] joined(byte[]... pieces) {
    var whole = new ByteArrayOutputStream();
    for (byte[] each : pieces) whole.writeBytes(each);
    return whole.toByteArray();
  }

  private static byte[] frame(int kind, int flags, int stream, byte[] content) {
    return joined(ByteBuffer.allocate(9).putInt(content.length << 8 | kind).put((byte) flags).putInt(stream).array(), content);
  }

  /** A frame of a WebSocket, masked with {@code key}. */
  private static byte[] masked(int first, int key, byte[] content) {
    var frame = ByteBuffer.allocate(14 + content.length).put((byte) first);
    if (content.length < 126) frame.put((byte) (content.length | 128));
    else if (content.length < 1 << 16) frame.put((byte) (126 | 128)).putShort((short) content.length);
    else frame.put((byte) (127 | 128)).putLong(content.length);
    frame.putInt(key);
    for (int i = 0; i < content.length; i++) frame.put((byte) (content[i] ^ key >> 24 - 8 * (i & 3)));
    return Arrays.copyOf(frame.array(), frame.position());
  }

  private static byte[] header(String name, String value) {
    return joined(new byte[] {0, (byte) name.length()}, ascii(name), new byte[] {(byte) value.length()}, ascii(value));
  }

  private static final byte[] HANDSHAKE = ascii("GET /ws HTTP/1.1\r\nHost: shop\r\nUpgrade: websocket\r\n\r\n");

  @Test
  void aBodyStaysABodyWhateverTheHeadersSay() {
    byte[] body = joined(new byte[] {(byte) 0x82, (byte) 0xFF}, new byte[12], ascii(HIDDEN));
    assertSeen(ascii("POST /a HTTP/1.1\r\nUpgrade: websocket\r\nContent-Length: " + body.length + "\r\n\r\n"), body);
    assertSeen(ascii("POST /a HTTP/1.1\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\n\r\n"), ascii(Integer.toHexString(body.length) + "\r\n"), body, ascii("\r\n0\r\n\r\n"));
    byte[] frames = joined(Http2.PREFACE, frame(4, 0, 0, new byte[0]), frame(66, 0, 0, ascii(HIDDEN)));
    assertSeen(ascii("POST /a HTTP/1.1\r\nContent-Length: " + frames.length + "\r\n\r\n"), frames);
  }

  @Test
  void whatAServerReadsAfterTheRequestIsReadToo() {
    byte[] message = masked(0x81, 0x9A8B7C6D, ascii(HIDDEN));
    assertSeen(HANDSHAKE, message);
    assertSeen(ascii("GET /ws HTTP/1.1\r\nUpgrade: WebSocket\r\nContent-Length: 3\r\n\r\n"), ascii("abc"), message);
    assertSeen(ascii("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\n\r\n"), ascii("3;x=y\r\nabc\r\n0\r\nlast: line\r\n\r\n"), message);
    byte[] ask = joined(header(":method", "POST"), header(":path", "/a"), header("transfer-encoding", "chunked"), header("content-encoding", "gzip"));
    byte[] request = joined(frame(1, 4, 1, ask), frame(0, 1, 1, ascii(HIDDEN)));
    assertSeen(Http2.PREFACE, request);
    assertSeen(ascii("GET /old HTTP/1.1\r\nUpgrade: h2c\r\n\r\n"), Http2.PREFACE, request);
    assertSeen(ascii("GET /old HTTP/1.1\r\nHost: shop\r\n\r\n"), Http2.PREFACE, request);
    assertSeen(Http2.PREFACE, frame(1, 4, 1, joined(header(":method", "GET"), header(":path", "/"), header("x-note", "a\nb: " + HIDDEN))));
  }

  @Test
  void whatIsNoFrameIsReadAsItIs() {
    assertSeen(HANDSHAKE, ascii(HIDDEN));
    // Another protocol may take the frame for a line of text.
    assertSeen(HANDSHAKE, new byte[] {(byte) 0x82, (byte) (HIDDEN.length() | 128), 9, 8, 7, 6}, ascii(HIDDEN));
    assertSeen(Http2.PREFACE, ascii("\n" + HIDDEN + "\n"));
    assertSeen(Http2.PREFACE, frame(6, 0, 0, ascii(HIDDEN)));
    assertSeen(Http2.PREFACE, frame(0, 1, 7, ascii(HIDDEN)));
    assertSeen(Http2.PREFACE, frame(0, 8, 1, joined(new byte[] {(byte) (HIDDEN.length() + 1), 0}, ascii(HIDDEN))));
    assertSeen(Http2.PREFACE, frame(1, 4, 1, joined(new byte[] {(byte) 0x80}, ascii(HIDDEN))));
  }

  // What a client can make it cost.

  private static byte[] packed(byte[] text, int level) {
    var deflater = new Deflater(level, true);
    deflater.setInput(text);
    byte[] packed = new byte[text.length + 100];
    int size = deflater.deflate(packed, 0, packed.length, Deflater.SYNC_FLUSH);
    deflater.end();
    return Arrays.copyOf(packed, size - 4);
  }

  @Test
  void aMessageThatUnpacksToTooMuchDoesNoHarmAndTheNextIsRead() {
    byte[] bomb = masked(0xC1, 0x01020304, packed(new byte[1 << 27], 9));
    byte[] next = masked(0xC1, 0x01020304, packed(ascii(HIDDEN), 9));
    assertTimeout(Duration.ofMillis(500), () -> assertSeen(HANDSHAKE, bomb, next));
    // A last block of two bytes, again and again.
    byte[] ends = new byte[1 << 20];
    for (int i = 0; i < ends.length; i += 2) ends[i] = 3;
    assertTimeout(Duration.ofSeconds(1), () -> assertSeen(HANDSHAKE, masked(0xC1, 0x01020304, ends), next));
  }

  @Test
  void manySocketsTakeTurnsAndEachIsStillRead() {
    byte[] message = masked(0xC1, 0x01020304, packed(ascii(HIDDEN), 9));
    var sockets = new ArrayList<Object>();
    for (int i = 0; i < 5000; i++) sockets.add(new Object());
    for (Object each : sockets) {
      Arrivals.accepted(each);
      Arrivals.received(each, HANDSHAKE, 0, HANDSHAKE.length);
    }
    // Most of the requests that opened them are forgotten by now.
    System.gc();
    for (int round = 0; round < 2; round++) {
      for (Object each : sockets) {
        Arrivals.received(each, message, 0, message.length);
        assertEquals(HIDDEN, Arrivals.here().context().body());
      }
    }
  }

  /** Each that unpacks takes memory that is not Java's, and the classes of an agent that was taken out stay in the JVM. */
  @Test
  void anAgentThatIsTakenOutKeepsNothingThatUnpacks() {
    assertSeen(HANDSHAKE, masked(0xC1, 0x01020304, packed(ascii(HIDDEN), 9)));
    List<Inflater> open = unpacking();
    assertFalse(open.isEmpty());
    Arrivals.forgetAll();
    assertEquals(List.of(), unpacking());
    for (Inflater each : open) assertThrows(RuntimeException.class, each::getBytesRead, "it was not closed");
  }

  private static List<Inflater> unpacking() {
    return IntStream.range(0, WebSocket.INFLATERS.length()).mapToObj(WebSocket.INFLATERS::get).filter(Objects::nonNull).toList();
  }

  @Test
  void aConnectionKnowsWhatItSpeaksWhenItsRequestIsForgotten() {
    byte[] old = ascii("GET /old HTTP/1.1\r\nUpgrade: h2c\r\n\r\n");
    byte[] request = joined(Http2.PREFACE, frame(1, 4, 1, joined(header(":method", "POST"), header(":path", "/a"))), frame(0, 1, 1, ascii(HIDDEN)));
    var sockets = new ArrayList<Object>();
    for (int i = 0; i <= Arrivals.KEPT; i++) sockets.add(new Object());
    for (Object each : sockets) {
      Arrivals.accepted(each);
      Arrivals.received(each, old, 0, old.length);
    }
    System.gc();
    Arrivals.received(sockets.get(0), request, 0, request.length);
    assertEquals(HIDDEN, Arrivals.here().context().body());
  }

  @Test
  void headersThatUnpackToTooMuchDoNoHarm() {
    // One long header, which is said again with a single byte.
    byte[] kept = joined(new byte[] {0x40, 1, 'a', 0x7F, (byte) 0xE1, 0x1D}, new byte[4000 - 32]);
    byte[] again = new byte[1 << 14];
    Arrays.fill(again, (byte) 0xBE);
    var said = new ByteArrayOutputStream();
    said.writeBytes(Http2.PREFACE);
    said.writeBytes(frame(1, 4, 1, kept));
    for (int stream = 3; stream < 2000; stream += 2) said.writeBytes(frame(1, 4, stream, again));
    said.writeBytes(frame(1, 0, 2001, kept));
    for (int i = 0; i < 100_000; i++) said.writeBytes(frame(9, 0, 2001, new byte[] {0}));
    said.writeBytes(frame(9, 4, 2001, new byte[0]));
    said.writeBytes(frame(1, 5, 2003, joined(header(":path", "/a"), header("x-note", HIDDEN))));
    assertTimeout(Duration.ofSeconds(2), () -> assertTrue(says(read(said.toByteArray()), "/srv/hidden/name.txt")));
  }

  @Test
  void nothingAClientSaysIsTooStrange() throws IOException {
    var random = new java.util.Random(7);
    for (String name : List.of("curl-upgrade", "node-http2", "chromium-http2", "chromium-socket", "jdk-socket", "grpc-java")) {
      byte[] said = recording(name);
      for (int i = 0; i < 4000; i++) {
        byte[] strange = said.clone();
        for (int each = 0; each <= i % 5; each++) strange[random.nextInt(strange.length)] = (byte) random.nextInt();
        requests(read(strange, random.nextInt(strange.length)));
      }
    }
  }
}
