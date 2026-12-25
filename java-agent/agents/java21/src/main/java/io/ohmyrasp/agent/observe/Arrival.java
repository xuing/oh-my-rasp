package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.model.RequestContext;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.ref.SoftReference;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.AbstractMap.SimpleImmutableEntry;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/** A message as it came in over a connection, or as much of it as there is so far. */
final class Arrival extends Sent {
  /** Bytes kept of a request, and of a message whose end we do not know. */
  private static final int MOST = 1 << 20;
  private static final int MOST_UNKNOWN = 1 << 16;
  /** What follows after such a pause is another message, unless the first one is a request that says how long it is. */
  private static final long PAUSE = 1_000_000_000L;

  final Arrivals.Connection connection;
  private final Arrivals.Room room;
  private byte[] bytes = {};
  private int size;
  private long touched = System.nanoTime();
  private boolean isRequest;
  private SoftReference<List<Input>> inputs = new SoftReference<>(null);
  private SoftReference<Http> http = new SoftReference<>(null);

  Arrival(Arrivals.Connection connection, Arrivals.Room room) {
    this.connection = connection;
    this.room = room;
  }

  /** Whether {@code piece}, which came in over the same connection, belongs to this message. */
  synchronized boolean goesOn(ByteBuffer piece) {
    if (isRequest(piece)) return false;
    return isRequest || size < MOST_UNKNOWN && System.nanoTime() - touched < PAUSE;
  }

  /** How long ago the last piece came, in nanoseconds. */
  synchronized long age(long now) {
    return now - touched;
  }

  synchronized void add(ByteBuffer piece) {
    touched = System.nanoTime();
    if (size == 0) isRequest = isRequest(piece);
    int more = Math.min(piece.remaining(), (isRequest ? MOST : MOST_UNKNOWN) - size);
    if (more <= 0) return;
    if (size + more > bytes.length) {
      int larger = Math.max(size + more, Math.min(MOST, bytes.length * 2));
      if (!room.take(larger - bytes.length)) return;
      bytes = Arrays.copyOf(bytes, larger);
    }
    piece.get(bytes, size, more);
    size += more;
    inputs.clear();
    http.clear();
  }

  private static boolean isRequest(ByteBuffer piece) {
    return startsRequest(piece) && !startsNewerHttp(piece);
  }

  /** Whether the bytes are {@code PRI * HTTP/2.0}, with which a client says that it will speak in frames from now on. */
  private static boolean startsNewerHttp(ByteBuffer piece) {
    int at = piece.position();
    return piece.remaining() > 4 && piece.get(at) == 'P' && piece.get(at + 1) == 'R' && piece.get(at + 2) == 'I' && piece.get(at + 4) == '*';
  }

  /** Whether the bytes begin like {@code GET /}. Many protocols of text begin a message with a word like that. */
  static boolean startsRequest(ByteBuffer piece) {
    int at = piece.position();
    int from = at;
    while (at < piece.limit() && piece.get(at) >= 'A' && piece.get(at) <= 'Z') at++;
    return at - from >= 3 && at + 1 < piece.limit() && piece.get(at) == ' ' && piece.get(at + 1) > ' ';
  }

  @Override
  public synchronized List<Input> inputs() {
    List<Input> known = inputs.get();
    if (known != null) return known;
    var written = new Written();
    if (http() instanceof Http request) request.writeTo(written);
    else for (String text : Strings.in(bytes, size)) written.add("message", text);
    known = written.all();
    inputs = new SoftReference<>(known);
    return known;
  }

  private Http http() {
    Http known = http.get();
    if (known == null && isRequest) http = new SoftReference<>(known = Http.read(bytes, size));
    return known;
  }

  @Override
  public Caller caller() {
    return connection.speaksHttp || from() == From.FAR ? Login.caller(null) : Caller.PEER;
  }

  @Override
  public synchronized From from() {
    // A server in front of this one, on the same machine, speaks HTTP and does not always say for whom.
    if (connection.isHere && !connection.speaksHttp || OwnConnections.has(connection.client)) return From.HERE;
    return isDistant(address(), http() instanceof Http request ? request.headers : List.of()) ? From.FAR : From.NEAR;
  }

  private String address() {
    InetSocketAddress client = connection.client;
    return client == null || client.getAddress() == null ? "" : client.getAddress().getHostAddress();
  }

  /** The message as the rest of the agent writes a request down. */
  synchronized RequestContext context() {
    if (!(http() instanceof Http request)) return new RequestContext("", "tcp", "", Map.of(), Map.of()).withRemoteAddr(address());
    var headers = new LinkedHashMap<String, String>();
    for (Map.Entry<String, String> header : request.headers) headers.putIfAbsent(header.getKey(), header.getValue());
    return new RequestContext(request.method, request.path, request.query, request.parameters, headers).withRemoteAddr(address());
  }

  /** A request of HTTP/1. Nothing is checked, because that is what the server does. */
  private record Http(String method, String path, String query, List<Map.Entry<String, String>> headers, Map<String, List<String>> parameters, String body) {

    /** Reads what {@code size} bytes say, or null when they speak something else. */
    static Http read(byte[] bytes, int size) {
      int end = 0;
      while (end < size && !(bytes[end] == '\n' && (end + 1 == size || bytes[end + 1] == '\n' || bytes[end + 1] == '\r'))) end++;
      String[] lines = new String(bytes, 0, end, StandardCharsets.ISO_8859_1).split("\r?\n");
      String[] first = lines[0].split(" ");
      if (first.length < 2 || first.length > 2 && !first[first.length - 1].startsWith("HTTP/1.")) return null;

      String target = lines[0].substring(first[0].length() + 1, first.length > 2 ? lines[0].lastIndexOf(' ') : lines[0].length());
      if (target.startsWith("http://") || target.startsWith("https://")) target = target.substring(Math.max(target.indexOf('/', 8), 0));
      int question = target.indexOf('?');
      String path = question < 0 ? target : target.substring(0, question);
      String query = question < 0 ? "" : target.substring(question + 1);

      var headers = new ArrayList<Map.Entry<String, String>>();
      for (int i = 1; i < lines.length; i++) {
        int colon = lines[i].indexOf(':');
        if (colon > 0) headers.add(new SimpleImmutableEntry<>(lines[i].substring(0, colon).trim(), lines[i].substring(colon + 1).trim()));
      }
      int from = end + 1;
      while (from < size && bytes[from] == '\r') from++;
      if (from < size && bytes[from] == '\n') from++;
      byte[] sent = from >= size ? new byte[0] : Arrays.copyOfRange(bytes, from, size);
      if (header(headers, "Transfer-Encoding").toLowerCase(java.util.Locale.ROOT).contains("chunked")) sent = joined(sent);
      if (header(headers, "Content-Encoding").toLowerCase(java.util.Locale.ROOT).contains("gzip")) sent = unpacked(sent);
      RequestBodySnapshot body = RequestBodySnapshot.of(sent, header(headers, "Content-Type"));

      var parameters = new LinkedHashMap<>(ServletQueryParameters.parse(query));
      for (Map.Entry<String, List<String>> field : body.values().parameters().entrySet()) {
        var values = new ArrayList<>(parameters.getOrDefault(field.getKey(), List.of()));
        values.addAll(field.getValue());
        parameters.put(field.getKey(), values);
      }
      return new Http(first[0], path, query, headers, parameters, body.isText() ? body.text() : "");
    }

    void writeTo(Written written) {
      written.addRequest(parameters, headers, path, query, body);
    }

    private static String header(List<Map.Entry<String, String>> headers, String name) {
      for (Map.Entry<String, String> header : headers) if (header.getKey().equalsIgnoreCase(name)) return header.getValue();
      return "";
    }

    /** The pieces of a body that came one by one, each after a line with its length. */
    private static byte[] joined(byte[] pieces) {
      var whole = new ByteArrayOutputStream();
      int at = 0;
      while (at < pieces.length) {
        int length = 0;
        for (int digit; at < pieces.length && (digit = Character.digit(pieces[at], 16)) >= 0; at++) length = Math.min(length * 16 + digit, MOST);
        while (at < pieces.length && pieces[at] != '\n') at++;
        at++;
        if (length == 0 || at >= pieces.length) break;
        length = Math.min(length, pieces.length - at);
        whole.write(pieces, at, length);
        at += length;
        while (at < pieces.length && (pieces[at] == '\r' || pieces[at] == '\n')) at++;
      }
      return whole.toByteArray();
    }

    private static byte[] unpacked(byte[] packed) {
      var whole = new ByteArrayOutputStream();
      try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(packed))) {
        byte[] some = new byte[8192];
        for (int count; whole.size() < MOST && (count = in.read(some)) > 0; ) whole.write(some, 0, count);
      } catch (IOException notThereYet) {
        // What could be read so far has to do.
      }
      return whole.toByteArray();
    }
  }
}
