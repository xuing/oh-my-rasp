package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class RequestBodyTest {
  /** The stream the request reads its body from in these tests. */
  static final Object SOURCE = new Object();

  /** What the recorder asks a servlet request, through the same public method names. */
  public static final class FakeRequest {
    private final String contentType;
    private final String encoding;
    private final long length;
    private final String coding;

    FakeRequest(String contentType, String encoding, long length, String coding) {
      this.contentType = contentType;
      this.encoding = encoding;
      this.length = length;
      this.coding = coding;
    }

    public String getContentType() { return contentType; }
    public String getCharacterEncoding() { return encoding; }
    public long getContentLengthLong() { return length; }
    public String getHeader(String name) { return "Content-Encoding".equals(name) ? coding : null; }
  }

  @AfterEach
  void leaveRequest() {
    RequestBodyCapture.end();
  }

  private static RequestBody request(String contentType, String encoding, long length) {
    return request(new FakeRequest(contentType, encoding, length, null));
  }

  private static RequestBody request(Object servletRequest) {
    RequestBodyCapture.begin(servletRequest);
    RequestBody body = RequestBodyCapture.current();
    assertNotNull(body);
    return body;
  }

  private static boolean read(byte[] bytes, int offset, int count) {
    Object[] token = RequestBodyCapture.enter(SOURCE);
    assertNotNull(token, "the read is recorded");
    return RequestBodyCapture.exitBytes(count, token, bytes, offset);
  }

  @Test
  void nothingIsRecordedOnAThreadThatServesNoRequest() {
    RequestBodyCapture.end();
    assertNull(RequestBodyCapture.enter(SOURCE));
    assertFalse(RequestBodyCapture.exitBytes(3, null, new byte[3], 0));
  }

  @Test
  void nothingIsAllocatedForTheBodyBeforeItsFirstByte() throws Exception {
    RequestBody body = request("application/json", "UTF-8", 10);
    java.lang.reflect.Field bytes = RequestBody.class.getDeclaredField("bytes");
    bytes.setAccessible(true);
    // A thread that served a body before keeps its buffer for the next request: start from a fresh thread.
    final Object[] seen = new Object[2];
    Thread fresh = new Thread(new Runnable() {
      @Override public void run() {
        try {
          RequestBodyCapture.begin(new FakeRequest("application/json", "UTF-8", 10, null));
          seen[0] = bytes.get(RequestBodyCapture.current());
          Object[] token = RequestBodyCapture.enter(SOURCE);
          RequestBodyCapture.exitBytes(-1, token, null, 0);
          seen[1] = bytes.get(RequestBodyCapture.current());
        } catch (Exception failure) {
          seen[0] = failure;
        }
      }
    });
    fresh.start();
    fresh.join();
    assertNull(seen[0]);
    assertNull(seen[1], "an empty body allocates nothing");
    assertNull(body.snapshot());
  }

  @Test
  void theBodyCompletesWhenTheBytesReachContentLength() {
    byte[] json = "{\"host\":\"127.0.0.1; id\"}".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("application/json", null, json.length);
    assertFalse(read(json, 0, 10));
    int prefix = body.snapshot().version();
    assertTrue(read(json, 10, json.length - 10), "the read that reaches Content-Length completes the body");
    assertTrue(body.snapshot().version() > prefix);
    assertTrue(body.done());
    assertNull(RequestBodyCapture.enter(SOURCE), "a completed body records nothing more: a wrapper's replay is not counted");
    assertEquals("{\"host\":\"127.0.0.1; id\"}", body.snapshot().text());
    assertEquals(Collections.singletonList("127.0.0.1; id"), body.snapshot().values().parameters().get("host"));
  }

  @Test
  void endOfStreamCompletesABodyOfUnknownLength() {
    byte[] text = "a=1".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("application/x-www-form-urlencoded", null, -1);
    assertFalse(read(text, 0, text.length));
    assertTrue(read(new byte[8], 0, -1));
    assertEquals(Collections.singletonList("1"), body.snapshot().values().parameters().get("a"));
  }

  @Test
  void theCapStopsRecordingAndMarksTheBodyTruncated() {
    byte[] big = new byte[RequestBody.MAX_UNITS + 100];
    Arrays.fill(big, (byte) 'a');
    RequestBody body = request("text/plain", null, big.length);
    assertTrue(read(big, 0, big.length));
    assertTrue(body.truncated());
    assertEquals(RequestBody.MAX_UNITS, body.snapshot().text().length());
    assertTrue(body.snapshot().truncated());
    assertNull(RequestBodyCapture.enter(SOURCE), "past the cap a read is a thread-local read and a branch");
  }

  @Test
  void aBodyExactlyAtTheCapIsComplete() {
    byte[] exact = new byte[RequestBody.MAX_UNITS];
    Arrays.fill(exact, (byte) 'a');
    RequestBody body = request("text/plain", null, exact.length);
    assertTrue(read(exact, 0, exact.length));
    assertFalse(body.truncated());
  }

  private static String form(String... parts) {
    StringBuilder out = new StringBuilder();
    for (String part : parts) out.append("--XyZ\r\nContent-Disposition: form-data; ").append(part).append("\r\n");
    return out.append("--XyZ--\r\n").toString();
  }

  /** Reads {@code text} in pieces of {@code size} bytes and returns the values recorded. */
  private static Map<String, List<String>> multipart(String text, int size) {
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("multipart/form-data; boundary=XyZ", null, bytes.length);
    for (int at = 0; at < bytes.length; at += size) read(bytes, at, Math.min(size, bytes.length - at));
    assertTrue(body.done());
    return body.snapshot().values().parameters();
  }

  @Test
  void aMultipartBodyGivesTheNamesAndValuesOfItsParts() {
    String text = form("name=\"to\"\r\n\r\n../webapps", "name=\"file\"; filename=\"shell.jsp\"\r\nContent-Type: image/png\r\n\r\n<% run(); %>");
    for (int size : new int[] {1, 2, 7, 64, 4096}) {
      Map<String, List<String>> values = multipart(text, size);
      assertEquals(Collections.singletonList("../webapps"), values.get("to"), "read " + size + " at a time");
      assertTrue(values.get("file").containsAll(Arrays.asList("shell.jsp", "image/png", "<% run(); %>")), values.toString());
      leaveRequest();
    }
  }

  @Test
  void aLargeFileDoesNotHideThePartsBehindIt() {
    char[] data = new char[3 * RequestBody.MAX_UNITS];
    Arrays.fill(data, 'x');
    for (int i = 0; i < data.length; i += 50) data[i] = '\n';
    String text = form("name=\"a\"; filename=\"a.png\"\r\n\r\n" + new String(data), "name=\"b\"; filename=\"b.jsp\"\r\n\r\nend");
    for (int size : new int[] {1000, 8192, text.length()}) {
      Map<String, List<String>> values = multipart(text, size);
      assertTrue(values.get("b").containsAll(Arrays.asList("b.jsp", "end")), values.keySet().toString());
      assertEquals(PartsFilter.CONTENT_KEPT - 1, values.get("a").get(values.get("a").size() - 1).length());
      leaveRequest();
    }
  }

  /** Only of a file nobody expects to see all. */
  @Test
  void aLongFieldIsKept() {
    char[] data = new char[3 * PartsFilter.CONTENT_KEPT];
    Arrays.fill(data, ' ');
    Map<String, List<String>> values = multipart(form("name=\"filename\"\r\n\r\n" + new String(data) + "x' or 1=1", "name=\"b\"\r\n\r\nend"), 8192);
    assertTrue(values.get("filename").get(0).endsWith("x' or 1=1"));
    assertEquals(Collections.singletonList("end"), values.get("b"));
  }

  /** A program may put away one file before it reads the next. */
  @Test
  void aPartIsHandedOutWhenTheNextOneBegins() {
    byte[] bytes = form("name=\"a\"; filename=\"a.png\"\r\n\r\n" + String.join("", Collections.nCopies(3000, "abc\n")), "name=\"b\"\r\n\r\none",
        "name=\"c\"\r\n\r\ntwo", "name=\"d\"\r\n\r\nthree").getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("multipart/form-data; boundary=XyZ", null, -1);
    Map<String, List<String>> known = new HashMap<String, List<String>>();
    for (int at = 0; at < bytes.length; at += 10) {
      read(bytes, at, Math.min(10, bytes.length - at));
      RequestBodySnapshot piece = body.next();
      if (piece != null) known.putAll(piece.values().parameters());
      if (at > bytes.length - 50) assertEquals(Collections.singletonList("one"), known.get("b"));
    }
    assertEquals(Collections.singletonList("two"), known.get("c"));
  }

  /** A reader of XML or JSON goes by the bytes, so a client may choose an encoding that few expect. */
  @Test
  void theBytesShowHowTheyAreEncoded() {
    String xml = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY b SYSTEM \"file:///etc/passwd\">]><a>&b;</a>";
    for (String charset : new String[] {"UTF-8", "UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32", "UTF-32LE", "IBM037"}) {
      byte[] bytes = xml.getBytes(Charset.forName(charset));
      for (String said : new String[] {null, "UTF-8"}) {
        RequestBody body = request("application/xml", said, bytes.length);
        read(bytes, 0, 40);
        body.next();
        read(bytes, 40, bytes.length - 40);
        assertEquals(xml, body.next().text(), charset);
        leaveRequest();
      }
    }
  }

  @Test
  void jsonMayBeInAnyEncodingToo() {
    for (String json : new String[] {"{\"a\": \"\u8336\"}", "\"\u8336 and cups\"", " [1]"}) {
      for (Charset charset : new Charset[] {StandardCharsets.UTF_16BE, StandardCharsets.UTF_16LE}) {
        byte[] bytes = json.getBytes(charset);
        assertEquals(json, RequestBodySnapshot.of(bytes, null).text(), json + " in " + charset);
      }
    }
  }

  /** Neo4j's page in the browser sends messages like this, and so does whatever Java writes with {@code writeUTF}. */
  @Test
  void aTextBehindItsLengthIsStillAText() {
    byte[] text = "ask http://shop.example/tea".getBytes(StandardCharsets.UTF_8);
    for (int length = 1; length < 256; length++) {
      if (length == '"') continue;
      for (int first : new int[] {0, length}) {
        byte[] message = new byte[text.length + 2];
        message[0] = (byte) first;
        message[1] = (byte) (length - first);
        System.arraycopy(text, 0, message, 2, text.length);
        String read = RequestBodySnapshot.of(message, null).text();
        assertTrue(read.contains("http://shop.example/tea"), first + " " + (length - first) + " gave " + read);
      }
    }
  }

  @Test
  void aLineOfDashesInAFileIsContent() {
    String sql = "-- a comment\n--\n--- another\nselect 1;\n--x\nname without end";
    assertTrue(multipart(form("name=\"f\"\r\n\r\n" + sql, "name=\"g\"\r\n\r\nv"), 3).get("f").contains(sql));
  }

  /** Servers differ in which boundary they take, in how they read the header, and in what they decode. */
  @Test
  void aPartIsSeenHoweverItsNameIsWritten() {
    for (String name : new String[] {"filename=shell.jsp", "filename = \"shell.jsp\"", "FileName=\"shell.jsp\"", "filename=\"a.txt\"; filename=\"shell.jsp\"",
        "\r\n filename=\"shell.jsp\"", "filename=\"shell.jsp", "filename=\"=?UTF-8?B?c2hlbGwuanNw?=\"", "filename=\"=?utf-8?Q?shell=2Ejsp?=\""}) {
      byte[] bytes = form("name=\"f\"; " + name + "\r\n\r\nx").getBytes(StandardCharsets.UTF_8);
      RequestBody body = request("multipart/form-data; boundary=other; boundary=XyZ", null, bytes.length);
      read(bytes, 0, bytes.length);
      String values = body.snapshot().values().parameters().get("f").toString();
      assertTrue(values.contains("shell.jsp"), name + " gave " + values);
      leaveRequest();
    }
  }

  @Test
  void aBodyThatIsNotTextKeepsItsBeginning() {
    byte[] bytes = new byte[RequestBody.MAX_BINARY * 2];
    byte[] command = "touch /tmp/x".getBytes(StandardCharsets.UTF_8);
    Arrays.fill(bytes, (byte) 0xAC);
    System.arraycopy(command, 0, bytes, 500, command.length);
    RequestBody body = request("application/octet-stream", null, bytes.length);
    read(bytes, 0, bytes.length);
    assertTrue(body.snapshot().text().contains("touch /tmp/x"));
    assertEquals(RequestBody.MAX_BINARY, body.snapshot().text().length());
  }

  @Test
  void aReadInsideARecordedReadIsNotRecordedAgain() {
    RequestBody body = request("text/plain", null, -1);
    Object[] outer = RequestBodyCapture.enter(SOURCE);
    assertNotNull(outer);
    assertNull(RequestBodyCapture.enter(SOURCE), "the wrapped stream's read, inside the wrapper's");
    RequestBodyCapture.exitBytes(2, null, "ab".getBytes(StandardCharsets.UTF_8), 0);
    RequestBodyCapture.exitBytes(2, outer, "ab".getBytes(StandardCharsets.UTF_8), 0);
    assertEquals("ab", body.snapshot().text());
    assertNotNull(RequestBodyCapture.enter(SOURCE), "the next outermost read records again");
  }

  @Test
  void aCharacterSplitAcrossTwoReadsDecodesWhole() {
    byte[] bytes = "{\"q\":\"\u4e2d\u6587\"}".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("application/json; charset=UTF-8", null, bytes.length);
    int split = 8; // inside the first CJK character's three bytes
    read(bytes, 0, split);
    assertEquals("{\"q\":\"", body.snapshot().text(), "the incomplete character waits for its last bytes");
    assertTrue(read(bytes, split, bytes.length - split));
    assertEquals(Collections.singletonList("\u4e2d\u6587"), body.snapshot().values().parameters().get("q"));
  }

  @Test
  void theRequestsCharsetDecodesTheBytes() {
    byte[] bytes = "{\"q\":\"caf\u00e9\"}".getBytes(StandardCharsets.ISO_8859_1);
    RequestBody body = request("application/json", "ISO-8859-1", bytes.length);
    assertTrue(read(bytes, 0, bytes.length));
    assertEquals(Collections.singletonList("caf\u00e9"), body.snapshot().values().parameters().get("q"));
  }

  @Test
  void aPackedBodyIsUnpackedAsFarAsItIsThere() throws Exception {
    String text = "{\"q\":\"packed\"}";
    ByteArrayOutputStream packed = new ByteArrayOutputStream();
    GZIPOutputStream out = new GZIPOutputStream(packed);
    out.write(text.getBytes(StandardCharsets.UTF_8));
    out.close();
    byte[] bytes = packed.toByteArray();
    RequestBody body = request(new FakeRequest("application/json", null, bytes.length, "gzip"));
    read(bytes, 0, bytes.length - 6);
    assertEquals(text, body.next().text(), "only the checksum is missing");
    read(bytes, bytes.length - 6, 6);
    read(bytes, 0, -1);
    assertEquals(text, body.next().text());
    // The server unpacked it, and what the client said of its length is about something else.
    body = request(new FakeRequest("application/json", null, 3, "gzip"));
    read(text.getBytes(StandardCharsets.UTF_8), 0, 6);
    read(text.getBytes(StandardCharsets.UTF_8), 6, text.length() - 6);
    assertEquals(Collections.singletonList("packed"), body.next().values().parameters().get("q"));
  }

  @Test
  void aBodyWithNoContentTypeIsReadAsJsonWhenItLooksLikeJson() {
    byte[] bytes = "{\"exePath\":\"id\"}".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request(null, null, bytes.length);
    assertTrue(read(bytes, 0, bytes.length));
    assertEquals(Collections.singletonList("id"), body.snapshot().values().parameters().get("exePath"));
  }

  @Test
  void theReaderPathRecordsCharactersAndLines() {
    RequestBody body = request("application/json", "UTF-8", -1);
    Object[] token = RequestBodyCapture.enter(SOURCE);
    RequestBodyCapture.exitChars(4, token, "{\"a\":".toCharArray(), 1);
    token = RequestBodyCapture.enter(SOURCE);
    RequestBodyCapture.exitChar('x', token);
    token = RequestBodyCapture.enter(SOURCE);
    assertFalse(RequestBodyCapture.exitLine("\"b\"}", token));
    token = RequestBodyCapture.enter(SOURCE);
    assertTrue(RequestBodyCapture.exitLine(null, token));
    assertEquals("\"a\":x\"b\"}", body.snapshot().text(), "readLine's last line had no terminator to record");
  }

  @Test
  void aReaderCompletesByContentLengthInUtf8ButKeepsRecording() {
    String text = "{\"q\":\"\u00e9\"}"; // 10 bytes in UTF-8, 9 chars
    RequestBody body = request("application/json", "UTF-8", text.getBytes(StandardCharsets.UTF_8).length);
    Object[] token = RequestBodyCapture.enter(SOURCE);
    assertTrue(RequestBodyCapture.exitChars(text.length(), token, text.toCharArray(), 0));
    assertFalse(body.done());
    int estimated = body.snapshot().version();
    token = RequestBodyCapture.enter(SOURCE);
    assertTrue(RequestBodyCapture.exitChar(-1, token), "end of stream completes the body: a state of its own");
    assertTrue(body.snapshot().version() > estimated);
  }

  @Test
  void byteBuffersAndWholeArraysAreRecorded() {
    RequestBody body = request("text/plain", null, -1);
    ByteBuffer buffer = ByteBuffer.allocate(16);
    buffer.put("xx".getBytes(StandardCharsets.UTF_8));
    Object[] token = RequestBodyCapture.enter(SOURCE, buffer);
    buffer.put("ab".getBytes(StandardCharsets.UTF_8)); // a read that advances the position past its bytes
    RequestBodyCapture.exitBuffer(2, token, buffer);
    token = RequestBodyCapture.enter(SOURCE);
    assertTrue(RequestBodyCapture.exitAll("cd".getBytes(StandardCharsets.UTF_8), token, true));
    assertEquals("abcd", body.snapshot().text());
    RequestBodyCapture.end();
    RequestBody chars = request("text/plain", null, -1);
    CharBuffer read = CharBuffer.allocate(8);
    token = RequestBodyCapture.enter(SOURCE, read);
    read.put("hey");
    RequestBodyCapture.exitCharBuffer(3, token, read);
    assertEquals("hey", chars.snapshot().text());
  }

  @Test
  void aSnapshotIsBuiltOncePerState() {
    RequestBody body = request("text/plain", null, -1);
    read("ab".getBytes(StandardCharsets.UTF_8), 0, 2);
    RequestBodySnapshot first = body.snapshot();
    assertSame(first, body.snapshot());
    read("cd".getBytes(StandardCharsets.UTF_8), 0, 2);
    assertTrue(body.snapshot().version() > first.version());
    assertEquals("abcd", body.snapshot().text());
  }

  @Test
  void theNextRequestStartsEmpty() {
    RequestBody body = request("text/plain", null, -1);
    read("ab".getBytes(StandardCharsets.UTF_8), 0, 2);
    RequestBodyCapture.end();
    assertNull(RequestBodyCapture.enter(SOURCE));
    RequestBody next = request("text/plain", null, -1);
    assertSame(body, next, "one recorder per thread");
    assertNull(next.snapshot());
    assertEquals(0, next.version());
  }

  // ---- review fixes: the buffer contract, ownership, exceptions, retention, final states, budget ----------------

  /** Tomcat's read(ByteBuffer): the bytes go in at the position, which is restored; the limit ends after them. */
  private static int tomcatRead(ByteBuffer to, byte[] data) {
    to.put(data);
    to.limit(to.position());
    to.position(to.position() - data.length);
    return data.length;
  }

  @Test
  void aBufferReadIsRecordedFromWhereTheBufferStoodOnBothContracts() {
    byte[] data = "{\"cmd\":\"id\"}".getBytes(StandardCharsets.UTF_8);
    for (boolean direct : new boolean[] {false, true}) {
      for (int position : new int[] {0, 7}) {
        for (boolean tomcat : new boolean[] {false, true}) {
          RequestBody body = request("application/json", "UTF-8", data.length);
          ByteBuffer buffer = direct ? ByteBuffer.allocateDirect(64) : ByteBuffer.allocate(64);
          while (buffer.hasRemaining()) buffer.put((byte) 'x'); // bytes before the read's position are not the body
          buffer.clear();
          buffer.position(position);
          Object[] token = RequestBodyCapture.enter(SOURCE, buffer);
          int count;
          if (tomcat) {
            count = tomcatRead(buffer, data);
          } else {
            buffer.put(data);
            count = data.length;
          }
          int positionAfter = buffer.position();
          int limitAfter = buffer.limit();
          assertTrue(RequestBodyCapture.exitBuffer(count, token, buffer));
          String label = (direct ? "direct" : "heap") + " position " + position + (tomcat ? " tomcat" : " nio");
          assertEquals("{\"cmd\":\"id\"}", body.snapshot().text(), label);
          assertEquals(positionAfter, buffer.position(), "the recorder leaves the position: " + label);
          assertEquals(limitAfter, buffer.limit(), "the recorder leaves the limit: " + label);
          RequestBodyCapture.end();
        }
      }
    }
  }

  @Test
  void onlyTheStreamTheRequestReadFirstIsRecorded() {
    RequestBody body = request("text/plain", null, -1);
    read("ab".getBytes(StandardCharsets.UTF_8), 0, 2);
    Object mock = new Object();
    assertNull(RequestBodyCapture.enter(mock), "another stream read on the thread: a mock, a replay, another request's");
    assertNotNull(RequestBodyCapture.enter(SOURCE), "the request's own stream still records");
    RequestBodyCapture.end();
    request("text/plain", null, -1);
    Object[] token = RequestBodyCapture.enter(mock);
    assertNotNull(token, "the next request binds to the stream it reads first");
    RequestBodyCapture.exitBytes(1, token, new byte[] {'z'}, 0);
    assertNull(RequestBodyCapture.enter(SOURCE));
  }

  @Test
  void aReadThatThrowsReleasesTheRecorderForTheRetry() {
    RequestBody body = request("text/plain", null, -1);
    Object[] failed = RequestBodyCapture.enter(SOURCE);
    assertNotNull(failed);
    failed[0] = null; // what the rewritten method does when the read throws
    read("ok".getBytes(StandardCharsets.UTF_8), 0, 2);
    assertEquals("ok", body.snapshot().text(), "the retry is recorded");
  }

  @Test
  void anInnerReadThatThrowsDoesNotReleaseTheOuterReadsClaim() {
    RequestBody body = request("text/plain", null, -1);
    Object[] outer = RequestBodyCapture.enter(SOURCE);
    assertNotNull(outer);
    // The inner read throws, and the outer read catches it. It was given nothing that it could empty.
    assertNull(RequestBodyCapture.enter(SOURCE), "the read the outer read makes");
    assertNull(RequestBodyCapture.enter(SOURCE), "the outer read still holds the claim: its next inner read records nothing");
    RequestBodyCapture.exitByte('a', null);
    RequestBodyCapture.exitBytes(2, outer, "ab".getBytes(StandardCharsets.UTF_8), 0);
    assertEquals("ab", body.snapshot().text(), "the outer read's bytes, once");
  }

  /** One unrelated read that fails to return data, in each way a read can, before the request's own stream. */
  @Test
  void aReadThatReturnsNoDataClaimsNothing() {
    for (int way = 0; way < 4; way++) {
      RequestBody body = request("text/plain", null, 2);
      Object unrelated = new Object();
      Object[] token = RequestBodyCapture.enter(unrelated);
      assertNotNull(token, "a candidate while no read returned data");
      switch (way) {
        case 0: token[0] = null; break;                                                   // it threw
        case 1: assertFalse(RequestBodyCapture.exitBytes(0, token, new byte[4], 0)); break; // it read nothing
        case 2: assertFalse(RequestBodyCapture.exitBytes(-1, token, new byte[4], 0)); break; // end of its stream
        default: assertFalse(RequestBodyCapture.exitAll(new byte[0], token, true)); break;  // readAllBytes, empty
      }
      assertFalse(body.done(), "way " + way + ": the unrelated stream did not end the request's body");
      assertTrue(read("ok".getBytes(StandardCharsets.UTF_8), 0, 2), "way " + way + ": the request's own stream records");
      assertEquals("ok", body.snapshot().text());
      assertNull(RequestBodyCapture.enter(unrelated), "way " + way + ": the stream that returned data owns the body");
      RequestBodyCapture.end();
    }
  }

  @Test
  void theStreamThatReturnsDataFirstOwnsTheBodyInEitherOrder() {
    Object other = new Object();
    for (boolean ownFirst : new boolean[] {true, false}) {
      RequestBody body = request("text/plain", null, -1);
      Object first = ownFirst ? SOURCE : other;
      Object second = ownFirst ? other : SOURCE;
      Object[] token = RequestBodyCapture.enter(first);
      RequestBodyCapture.exitBytes(1, token, new byte[] {'1'}, 0);
      assertNull(RequestBodyCapture.enter(second), "the other stream records nothing");
      RequestBodyCapture.exitBytes(1, null, new byte[] {'2'}, 0);
      token = RequestBodyCapture.enter(first);
      RequestBodyCapture.exitBytes(1, token, new byte[] {'3'}, 0);
      assertEquals("13", body.snapshot().text());
      RequestBodyCapture.end();
    }
  }

  @Test
  void aDeniedRequestThrowsTheSameBlockOnEveryLaterReadOfItsStream() {
    request("application/json", null, -1);
    read("{".getBytes(StandardCharsets.UTF_8), 0, 1);
    RuntimeException block = new RuntimeException("blocked");
    RequestBodyCapture.deny(block);
    for (int i = 0; i < 2; i++) {
      try {
        RequestBodyCapture.enter(SOURCE);
        throw new AssertionError("the read went on");
      } catch (RuntimeException thrown) {
        assertSame(block, thrown);
      }
    }
    assertNull(RequestBodyCapture.enter(new Object()), "a read of another stream is not interrupted");
    RequestBodyCapture.exitBytes(1, null, new byte[] {'x'}, 0);
    RequestBodyCapture.end();
    request("application/json", null, -1);
    assertNotNull(RequestBodyCapture.enter(SOURCE), "the next request is not denied");
  }

  /**
   * A failure while a read is recorded stops recording and releases the claim. No input makes the recorder fail,
   * so the failure is made by corrupting its buffer: the next copy into it throws.
   */
  @Test
  void aFailureWhileRecordingStopsRecordingAndReleasesTheClaim() throws Exception {
    RequestBody body = request("text/plain", null, -1);
    read("ab".getBytes(StandardCharsets.UTF_8), 0, 2);
    java.lang.reflect.Field bytes = RequestBody.class.getDeclaredField("bytes");
    bytes.setAccessible(true);
    bytes.set(body, new byte[1]); // shorter than the two bytes recorded: growing it throws
    Object[] token = RequestBodyCapture.enter(SOURCE);
    assertNotNull(token);
    assertTrue(RequestBodyCapture.exitBytes(2, token, "cd".getBytes(StandardCharsets.UTF_8), 0),
        "the failure ends the body: its last state is decided");
    assertTrue(body.done());
    assertNull(RequestBodyCapture.enter(SOURCE), "recording stopped");
    RequestBodyCapture.exitBytes(1, null, new byte[1], 0);
    assertNull(token[0], "the failed read released its claim");
  }

  /** A thread that has used up its stack leaves a record in the middle, and cannot call anything to say so. */
  @Test
  void aBodyCountsAsCutWhenARecordBrokeOff() {
    for (boolean isReadOn : new boolean[] {false, true}) {
      RequestBody body = request("text/plain", null, -1);
      read("ab".getBytes(StandardCharsets.UTF_8), 0, 2);
      assertFalse(body.next().truncated());
      Object[] token = RequestBodyCapture.enter(SOURCE);
      body.recording = true;
      assertFalse(body.saysMore(), "the read goes on");
      token[0] = null;
      if (isReadOn) assertNull(RequestBodyCapture.enter(SOURCE), "nobody knows what the next bytes would follow");
      assertTrue(body.saysMore());
      RequestBodySnapshot known = body.next();
      assertEquals("ab", known.text());
      assertTrue(known.truncated());
      assertNull(body.next(), "it is told once");
      RequestBodyCapture.end();
    }
  }

  @Test
  void aBodyThatWasHandedOutAsAWholeIsHandedOutAgainWhenMoreComesThanIsKept() {
    byte[] big = new byte[RequestBody.MAX_UNITS];
    Arrays.fill(big, (byte) 'a');
    RequestBody body = request("text/plain", null, -1);
    read(big, 0, big.length);
    assertFalse(body.next().truncated());
    read(big, 0, 1);
    assertTrue(body.next().truncated());
  }

  /** Some have taken all the memory there is for bodies, and then somebody else comes. */
  @Test
  void theBeginningOfABodyIsKeptWhateverTheOthersTake() throws Exception {
    byte[] big = new byte[RequestBody.MAX_UNITS];
    Arrays.fill(big, (byte) 'b');
    int others = (int) (Math.max(1L << 24, Runtime.getRuntime().maxMemory() >> 5) / big.length) + 2;
    CountDownLatch taken = new CountDownLatch(others);
    CountDownLatch isOver = new CountDownLatch(1);
    for (int i = 0; i < others; i++) {
      Thread other = new Thread() {
        @Override public void run() {
          RequestBody body = request("text/plain", null, -1);
          while (!body.done()) read(big, 0, 1 << 14);
          taken.countDown();
          try {
            isOver.await();
          } catch (InterruptedException stop) {
            interrupt();
          }
          RequestBodyCapture.end();
        }
      };
      other.setDaemon(true);
      other.start();
    }
    try {
      taken.await();
      for (String type : new String[] {"application/octet-stream", "text/plain"}) {
        RequestBody body = request(type, null, -1);
        read(big, 0, 1 << 15);
        RequestBodySnapshot known = body.next();
        assertEquals(1 << 14, known.text().length(), type);
        assertTrue(known.truncated());
        RequestBodyCapture.end();
      }
      RequestBody body = request("text/plain", null, -1);
      Object[] token = RequestBodyCapture.enter(SOURCE);
      RequestBodyCapture.exitChars(1 << 15, token, new String(big, 0, 1 << 15, StandardCharsets.US_ASCII).toCharArray(), 0);
      assertEquals(1 << 13, body.next().text().length());
    } finally {
      isOver.countDown();
    }
  }

  /** The others have left too little to double the room for this one, and the program reads it byte by byte. */
  @Test
  void whereLittleIsLeftABodyIsNotCopiedForEachByte() throws Exception {
    AtomicLong taken = (AtomicLong) field(null, "TAKEN");
    byte[] text = new byte[1 << 16];
    Arrays.fill(text, (byte) 'a');
    RequestBody body = request("text/plain", null, -1);
    read(text, 0, text.length);
    long others = (Long) field(null, "BUDGET") - taken.get() - 40_000;
    taken.addAndGet(others);
    try {
      int copies = 0;
      for (int i = 0; i < 30_000; i++) {
        Object before = field(body, "bytes");
        read(text, 0, 1);
        if (field(body, "bytes") != before) copies++;
      }
      assertEquals(text.length + 30_000, body.next().text().length());
      assertTrue(copies < 20, copies + " times all of it was copied");
    } finally {
      taken.addAndGet(-others);
    }
  }

  private static Object field(RequestBody body, String name) throws Exception {
    java.lang.reflect.Field field = RequestBody.class.getDeclaredField(name);
    field.setAccessible(true);
    return field.get(body);
  }

  @Test
  void theEndOfTheRequestOverwritesTheRecordedBytesAndCharacters() throws Exception {
    byte[] secret = "{\"password\":\"hunter2-Secret\"}".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("application/json", null, -1);
    read(secret, 0, secret.length);
    byte[] kept = (byte[]) field(body, "bytes");
    RequestBodyCapture.end();
    for (byte b : kept) assertEquals(0, b, "a byte of the last request is left on the idle thread");
    assertSame(kept, field(body, "bytes"), "a small buffer is kept, zeroed, for the next request");

    request("text/plain", null, -1);
    Object[] token = RequestBodyCapture.enter(SOURCE);
    RequestBodyCapture.exitChars(6, token, "secret".toCharArray(), 0);
    char[] chars = (char[]) field(body, "chars");
    RequestBodyCapture.end();
    for (char c : chars) assertEquals('\0', c);

    byte[] large = new byte[5000];
    Arrays.fill(large, (byte) 's');
    request("text/plain", null, -1);
    read(large, 0, 1000);
    byte[] small = (byte[]) field(body, "bytes");
    read(large, 1000, 4000); // grows the buffer: the old copy is overwritten
    for (byte b : small) assertEquals(0, b, "the buffer the recorder grew out of keeps nothing");
    byte[] grown = (byte[]) field(body, "bytes");
    RequestBodyCapture.end();
    for (byte b : grown) assertEquals(0, b);
    assertNull(field(body, "bytes"), "a buffer larger than the kept size is dropped");
    assertNull(field(body, "source"));
    assertNull(field(body, "snapshot"));
  }

  @Test
  void aThreadReusedWithoutAnEndStillStartsClean() throws Exception {
    RequestBody body = request("text/plain", null, -1);
    read("secret".getBytes(StandardCharsets.UTF_8), 0, 6);
    byte[] kept = (byte[]) field(body, "bytes");
    // The next request starts on the thread without the last one having ended (an exit hook that did not run).
    RequestBodyCapture.begin(new FakeRequest("text/plain", null, -1, null));
    for (byte b : kept) assertEquals(0, b);
  }

  @Test
  void endOfStreamMakesTheCompleteBodyAStateOfItsOwn() {
    byte[] text = "{\"q\":\"\u00e9\"}".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("application/json", null, -1);
    assertFalse(read(text, 0, text.length), "no Content-Length: the body may go on");
    RequestBodySnapshot prefix = body.snapshot();
    Object[] token = RequestBodyCapture.enter(SOURCE);
    assertTrue(RequestBodyCapture.exitBytes(-1, token, null, 0), "end of stream: the complete body is decided");
    assertTrue(body.snapshot().version() > prefix.version(), "a prefix decided before end of stream is decided again");
    token = RequestBodyCapture.enter(SOURCE);
    assertNull(token, "nothing is recorded after the end");
  }

  @Test
  void aLineIsFollowedByItsTerminatorOnlyWhenAnotherRecordFollows() {
    RequestBody body = request("text/plain", "UTF-8", -1);
    Object[] token = RequestBodyCapture.enter(SOURCE);
    RequestBodyCapture.exitLine("a", token);
    token = RequestBodyCapture.enter(SOURCE);
    RequestBodyCapture.exitLine("b", token);
    token = RequestBodyCapture.enter(SOURCE);
    RequestBodyCapture.exitLine(null, token);
    assertEquals("a\nb", body.snapshot().text());
  }

  /**
   * Reads {@code text} bit by bit. Each of {@code values}, which stand in it in this order, has to be handed out as soon as
   * the program has it, together with what is around it.
   */
  private void handsOut(String type, Charset charset, String text, String... values) {
    byte[] bytes = text.getBytes(charset);
    for (int size : new int[] {1, 7, 100, 8192}) {
      RequestBody body = request(type, charset.name(), -1);
      long handedOut = 0;
      int next = 0;
      for (int at = 0; at < bytes.length; at += size) {
        read(bytes, at, Math.min(size, bytes.length - at));
        String so = new String(bytes, 0, Math.min(at + size, bytes.length), charset);
        RequestBodySnapshot piece = body.next();
        if (piece != null) handedOut += piece.text().length();
        for (; next < values.length && so.contains(values[next]); next++) {
          assertNotNull(piece, values[next]);
          assertTrue(piece.text().contains(values[next]), size + " at a time, " + values[next] + " is not in " + piece.text());
        }
      }
      assertEquals(values.length, next);
      assertTrue(handedOut < 12L * text.length() + 1000, handedOut + " characters handed out of " + text.length() + ", " + size + " at a time");
      read(bytes, 0, -1);
      RequestBodySnapshot whole = body.next();
      if (whole != null) assertEquals(text.replace("\ufeff", ""), whole.text());
      leaveRequest();
    }
  }

  @Test
  void aValueIsHandedOutWholeAsSoonAsTheProgramHasIt() {
    String much = String.join("", Collections.nCopies(3000, "word "));
    Charset utf8 = StandardCharsets.UTF_8;
    handsOut("application/json", utf8, "[{\"id\":1,\"a\":\"" + much + "\"},{\"b\":\"x' or \\\"\\u00e9\"},{\"c\":\"" + much + "\u4e2d\",\"d\":\"e\"}]",
        "\"" + much + "\"", "\"x' or \\\"\\u00e9\"", "\"" + much + "\u4e2d\"", "\"e\"");
    handsOut("application/x-ndjson+json", utf8, "{\"a\":\"b\"}\nbroken \" line\n{\"c\":\"" + much + "\"}\n{\"d\":\"e\"}\n", "\"b\"", "\"" + much + "\"", "\"e\"");
    handsOut("application/xml", utf8, "\ufeff<a b=\"c\">" + much + "</a>\n<d><![CDATA[1 < 2 and <" + much + "]]></d><e>don't</e>",
        "\"c\">", ">" + much + "<", "<![CDATA[1 < 2 and <" + much + "]]>", "<e>don't<");
    handsOut("text/csv", utf8, "id,name\n1,x' or 1=1\n2," + much + "\n3,\"y\"\n", "id,name\n", "1,x' or 1=1\n", "2," + much + "\n", "3,\"y\"\n");
    handsOut("application/x-www-form-urlencoded", utf8, "a=1&b=x%27+or+1&c=" + much.trim() + "&d=2&", "a=1&", "b=x%27+or+1&", "c=" + much.trim() + "&", "d=2&");
  }

  @Test
  void aBodyIsHandedOutPieceByPieceAndThenAsAWhole() {
    StringBuilder text = new StringBuilder();
    while (text.length() < 40000) text.append("line ").append(text.length()).append(" \u00e9\n");
    byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
    RequestBody body = request("text/plain", "UTF-8", bytes.length);
    int handedOut = 0;
    for (int at = 0; at < bytes.length; at += 10000) {
      read(bytes, at, Math.min(10000, bytes.length - at));
      if (body.done()) break;
      RequestBodySnapshot piece = body.next();
      assertEquals(at > 0, piece.goesOn());
      int from = text.indexOf(piece.text());
      assertTrue(from >= 0 && from <= handedOut, "nothing is left out");
      handedOut = from + piece.text().length();
      assertNull(body.next(), "nothing is new");
    }
    assertEquals(text.toString(), body.next().text());
    assertNull(body.next());
    // Most programs read all of it before they do anything.
    body = request("text/plain", "UTF-8", -1);
    read(bytes, 0, 10000);
    read(bytes, 10000, bytes.length - 10000);
    assertEquals(text.toString(), body.next().text());
    read(bytes, 0, -1);
    assertNull(body.next(), "that it ends here says nothing new");
  }

  @Test
  void aByteOrderMarkDoesNotHideAJsonBody() {
    byte[] json = "\uFEFF{\"exePath\":\"id\"}".getBytes(StandardCharsets.UTF_8);
    RequestBody body = request(null, null, json.length);
    assertTrue(read(json, 0, json.length));
    assertEquals("{\"exePath\":\"id\"}", body.snapshot().text());
    assertEquals(Collections.singletonList("id"), body.snapshot().values().parameters().get("exePath"));
  }
}
