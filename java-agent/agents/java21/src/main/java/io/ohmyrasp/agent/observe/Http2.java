package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.observe.Arrivals.Connection;
import io.ohmyrasp.agent.observe.Arrivals.Envelope;
import io.ohmyrasp.agent.observe.Arrivals.Growing;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * HTTP/2 (RFC 9113) as a client sends it. The requests on one connection are cut into frames, which may come in any order,
 * and their headers are packed. Each request is written down as HTTP/1 would say it, so nobody else has to know.
 *
 * <p>Nothing is checked, because that is what the server does. What is no part of a request is read as it is. Somebody could
 * tell a server that speaks something else that this is HTTP/2, only to hide the rest from us.
 */
final class Http2 implements Envelope {
  /** With this a client says that it speaks in frames from now on. */
  static final byte[] PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

  // Kinds of frames, and what the flags of a frame say.
  private static final int DATA = 0;
  private static final int HEADERS = 1;
  private static final int RESET = 3;
  private static final int CONTINUATION = 9;
  private static final int ENDS_REQUEST = 1;
  private static final int ENDS_HEADERS = 4;
  private static final int PADDED = 8;
  private static final int PRIORITY = 0x20;
  /** How long the frames are that always have the same length, by their kinds. There is nothing in them for us. */
  private static final List<Integer> LENGTHS = List.of(-1, -1, 5, 4, -1, -1, 8, -1, 4);

  /** Requests of one connection that are open at the same time. What comes for others is read as it is. */
  private static final int MOST_OPEN = 1 << 10;

  /** A request that is not at its end. */
  private static final class Stream {
    final Growing message;
    /** Whether the client says that nothing follows, except for more of its headers. */
    boolean isLast;
    /** Where another header belongs, or 0 before the first ones were read, and where those begin that are still packed. */
    int head;
    int packed;
    /** What its body is packed in, or null. */
    Envelope frames;

    Stream(Connection connection) {
      message = new Growing(connection, new byte[0]);
    }
  }

  private final Connection connection;
  private final HeaderTable table = new HeaderTable();
  private final Map<Integer, Stream> open = new HashMap<>();

  // The frame that is being read.
  private final byte[] start = new byte[9];
  private int known;
  private int kind;
  private int flags;
  private int length;
  private int left;
  /** Bytes in front of the content, and behind it. */
  private int before;
  private int padding;
  private Stream stream;
  /** The request whose headers are being read. */
  private Stream asking;

  Http2(Connection connection) {
    this.connection = connection;
  }

  /** How many bytes of the preface there are when {@code piece} goes on after the first {@code said} of them. */
  static int countSaid(ByteBuffer piece, int said) {
    for (int at = piece.position(); said < PREFACE.length && at < piece.limit() && piece.get(at) == PREFACE[said]; at++) said++;
    return said;
  }

  @Override
  public boolean receive(ByteBuffer piece) {
    while (piece.hasRemaining()) {
      if (known < start.length) {
        start[known++] = piece.get();
        if (known == start.length) begin();
      } else if (before > 0) {
        int next = piece.get() & 255;
        if ((flags & PADDED) != 0) padding = Math.min(next, left - before);
        flags &= ~PADDED;
        before--;
        left--;
      } else {
        boolean isContent = left > padding;
        ByteBuffer part = Arrivals.cut(piece, isContent ? left - padding : left);
        left -= part.remaining();
        if (isContent) read(part);
        else readPadding(part);
      }
      if (known == start.length && left == 0) end();
    }
    return true;
  }

  private void begin() {
    left = length = (start[0] & 255) << 16 | (start[1] & 255) << 8 | start[2] & 255;
    kind = start[3];
    flags = start[4];
    int number = ByteBuffer.wrap(start, 5, 4).getInt() & Integer.MAX_VALUE;
    if (kind != DATA && kind != HEADERS) flags &= ~PADDED;
    before = Math.min(((flags & PADDED) != 0 ? 1 : 0) + (kind == HEADERS && (flags & PRIORITY) != 0 ? 5 : 0), left);
    padding = 0;
    stream = kind == CONTINUATION ? asking : open.get(number);
    if (kind == HEADERS) {
      if (stream == null) {
        stream = new Stream(connection);
        if (open.size() < MOST_OPEN) open.put(number, stream);
      }
      asking = stream;
      asking.packed = asking.message.now().size();
    }
    boolean isLast = (kind == DATA || kind == HEADERS) && (flags & ENDS_REQUEST) != 0;
    if (isLast && stream != null) stream.isLast = true;
    if (isLast || kind == RESET) open.remove(number);
  }

  private void read(ByteBuffer part) {
    boolean isHeader = kind == HEADERS || kind == CONTINUATION;
    if (stream == null || !isHeader && kind != DATA) {
      if (kind < 0 || kind >= LENGTHS.size() || LENGTHS.get(kind) != length) connection.plain(part);
    } else if (isHeader || stream.frames == null) {
      stream.message.now().add(part);
    } else if (!stream.frames.receive(part)) {
      stream.frames = null;
      stream.message.now().add(part);
    }
  }

  /** A client fills up with zeros. */
  private void readPadding(ByteBuffer part) {
    while (part.hasRemaining()) if (part.get() != 0) connection.plain(part);
  }

  private void end() {
    known = 0;
    boolean endsHeaders = (kind == HEADERS || kind == CONTINUATION) && (flags & ENDS_HEADERS) != 0 && asking != null;
    if (endsHeaders) write(asking);
    if (endsHeaders) asking = null;
    if ((endsHeaders || kind == DATA) && stream != null && stream.isLast) stream.message.finish();
  }

  /** Writes down what a block of headers says, as lines of HTTP/1. What comes after the body is a header too. */
  private void write(Stream stream) {
    Arrival message = stream.message.now();
    byte[] packed = message.cut(stream.packed);
    var lines = new StringBuilder();
    var asked = new HashMap<String, String>();
    boolean isWhole = table.read(packed, (name, value) -> {
      // An honest client names what is in the table once, and letters take five bits or more.
      if (lines.length() > 2 * (table.limit() + packed.length)) return;
      if (stream.head == 0 && name.startsWith(":") && asked.putIfAbsent(name, value) == null) return;
      // The frames say how long the body is, and nothing else does.
      String known = name.equals("transfer-encoding") ? "te" : name.startsWith(":") ? name.substring(1) : name;
      lines.append(known).append(": ").append(value).append("\r\n");
    });
    int at = stream.head;
    if (at == 0) {
      lines.insert(0, first(asked));
      stream.head = lines.length();
      lines.append("\r\n");
    }
    byte[] text = lines.toString().getBytes(StandardCharsets.ISO_8859_1);
    message.insert(at, text);
    if (!isWhole) message.add(ByteBuffer.wrap(packed));
    if (at > 0) return;
    if (asked.getOrDefault(":protocol", "").equals("websocket")) stream.frames = new WebSocket(connection, text);
    else if (lines.indexOf("\ncontent-type: " + Grpc.TYPE) > 0) stream.frames = new Grpc(stream.message, connection, text);
  }

  private static String first(Map<String, String> asked) {
    String host = asked.getOrDefault(":authority", "");
    // Who only wants to be connected names no page.
    String page = asked.getOrDefault(":path", host.isEmpty() ? "/" : host);
    return asked.getOrDefault(":method", "GET") + ' ' + page + " HTTP/1.1\r\n" + (host.isEmpty() ? "" : "host: " + host + "\r\n")
        + (asked.containsKey(":protocol") ? "upgrade: " + asked.get(":protocol") + "\r\n" : "");
  }
}
