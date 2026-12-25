package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.hook.ServedRequest;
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
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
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
  final SoftReference<Arrival> here = new SoftReference<>(this);
  private final Arrivals.Room room;
  private byte[] bytes = {};
  private int size;
  private long touched = System.nanoTime();
  private boolean isRequest;
  private boolean isJoined;
  /** What the program's login said of the client when the program had answered, or null while it had not. */
  private volatile Caller answered;
  private SoftReference<Http> http = new SoftReference<>(null);
  private SoftReference<RequestContext> context = new SoftReference<>(null);

  Arrival(Arrivals.Connection connection, Arrivals.Room room) {
    this.connection = connection;
    this.room = room;
  }

  /** Whether {@code piece}, which came in over the same connection, belongs to this message. */
  synchronized boolean goesOn(ByteBuffer piece) {
    if (isRequest(piece)) return false;
    return isRequest || size < MOST_UNKNOWN && System.nanoTime() - touched < PAUSE;
  }

  boolean isFrom(int port) {
    return connection.client != null && connection.client.getPort() == port;
  }

  void answered(Caller client) {
    answered = client;
  }

  @Override
  public boolean isAnswered() {
    return answered != null;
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
    changed();
    http.clear();
    context.clear();
    if (isJoined) Arrivals.grew(this);
    isJoined = false;
  }

  synchronized boolean holds(byte[] piece) {
    for (int from = 0; from <= size - piece.length; from++) {
      int at = 0;
      while (at < piece.length && bytes[from + at] == piece[at]) at++;
      if (at == piece.length) return true;
    }
    return false;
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
  synchronized Index read() {
    var written = new Written();
    writeInto(written);
    return written.all();
  }

  private void writeInto(Written written) {
    if (http() instanceof Http request) written.addRequest(context(), request.path, request.query);
    else for (String text : Strings.in(bytes, size)) written.add("message", text);
  }

  /** Adds what it says to {@code others}, and will tell {@link Arrivals} when it says more. */
  synchronized void join(Written others) {
    isJoined = true;
    writeInto(others);
  }

  private Http http() {
    Http known = http.get();
    if (known == null && isRequest) http = new SoftReference<>(known = Http.read(bytes, size));
    return known;
  }

  @Override
  public Caller caller() {
    if (answered != null) return answered;
    if (!connection.speaksHttp && from() != From.FAR) return Caller.PEER;
    // Where this thread serves a request, the login speaks of the one who sent that.
    return ServedRequest.object() == null ? Login.caller(null) : Caller.NOT_KNOWN;
  }

  @Override
  public synchronized From from() {
    // A server in front of this one, on the same machine, speaks HTTP and does not always say for whom.
    if (connection.isHere && !connection.speaksHttp) return From.HERE;
    return isDistant(address(), http() instanceof Http request ? request.headers : Map.of()) ? From.FAR : From.NEAR;
  }

  @Override
  public int port() {
    return connection.port;
  }

  private String address() {
    InetSocketAddress client = connection.client;
    return client == null || client.getAddress() == null ? "" : client.getAddress().getHostAddress();
  }

  /** The message as the rest of the agent writes a request down. */
  synchronized RequestContext context() {
    RequestContext known = context.get();
    if (known != null) return known;
    if (http() instanceof Http request) {
      known = new RequestContext(request.method, request.path, request.query, ServletQueryParameters.parse(request.query), request.headers).withRemoteAddr(address());
      if (request.body != null) known.observeBody(request.body);
    } else {
      known = new RequestContext("", "tcp", "", Map.of(), Map.of()).withRemoteAddr(address());
    }
    context = new SoftReference<>(known);
    return known;
  }

  /**
   * A request of HTTP/1. Nothing is checked, because that is what the server does.
   *
   * @param body null when there is none
   */
  private record Http(String method, String path, String query, Map<String, String> headers, RequestBodySnapshot body) {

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

      var headers = new LinkedHashMap<String, String>();
      for (int i = 1; i < lines.length; i++) {
        int colon = lines[i].indexOf(':');
        if (colon < 1) continue;
        String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
        // A header that came more than once is one list.
        String between = name.equals("cookie") ? "; " : ", ";
        headers.merge(name, lines[i].substring(colon + 1).trim(), (known, next) -> known + between + next);
      }
      int from = end + 1;
      while (from < size && bytes[from] == '\r') from++;
      if (from < size && bytes[from] == '\n') from++;
      byte[] sent = from >= size ? new byte[0] : Arrays.copyOfRange(bytes, from, size);
      if (headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT).contains("chunked")) sent = joined(sent);
      if (headers.getOrDefault("content-encoding", "").toLowerCase(Locale.ROOT).contains("gzip")) sent = unpacked(sent);
      return new Http(first[0], path, query, headers, sent.length == 0 ? null : RequestBodySnapshot.of(sent, headers.get("content-type")));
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
