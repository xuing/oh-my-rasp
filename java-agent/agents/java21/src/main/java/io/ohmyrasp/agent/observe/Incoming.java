package io.ohmyrasp.agent.observe;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * What comes in on a connection that the program opened. Of a server that speaks HTTP we read the headers of its answers, to
 * learn where it sends the program. Everything else is left alone.
 */
final class Incoming {
  private static final byte[] BEGINNING = "HTTP/1.".getBytes(StandardCharsets.US_ASCII);
  /** Where the number of an answer stands, such as 302. */
  private static final int STATUS = BEGINNING.length + 2;
  /** Of an answer with more headers than this we do not know where it leads. */
  private static final int MOST = 1 << 18;

  /** The connection that this thread read something encrypted from last. The same thread decrypts it right after that. */
  private static final ThreadLocal<Incoming> ENCRYPTED = new ThreadLocal<>();

  private enum Speech { NOT_KNOWN, HTTP_1, HTTP_2, ENCRYPTED, OTHER }

  /** The type of the socket, and the address of the server. Both are null until the first bytes show them. */
  private String client;
  private String server;
  private Speech speech = Speech.NOT_KNOWN;
  /** The headers of HTTP/1 that are being read. */
  private final StringBuilder head = new StringBuilder();
  private Frames frames;

  Incoming(String client, String server) {
    this.client = client;
    this.server = server;
  }

  /** What was encrypted on a connection that will show itself. */
  static Incoming decrypted() {
    return new Incoming(null, null);
  }

  /** Whether this thread has read something that somebody is going to decrypt. */
  static boolean isEncrypted() {
    return ENCRYPTED.get() != null;
  }

  /** The same connection as others see it who read it in another form. */
  Incoming within() {
    return new Incoming(client, server);
  }

  /** The bytes from {@code at} to {@code end} came in. */
  synchronized void read(ByteBuffer from, int at, int end) {
    if (speech == Speech.OTHER || at >= end) return;
    if (server == null) {
      Incoming encrypted = ENCRYPTED.get();
      client = encrypted == null ? null : encrypted.client;
      server = encrypted == null ? null : encrypted.server;
    }
    if (speech == Speech.NOT_KNOWN && head.length() == 0) speech = begunWith(from.get(at));
    if (speech == Speech.ENCRYPTED) ENCRYPTED.set(this);
    else if (speech == Speech.HTTP_2) frames.read(from, at, end);
    else if (speech != Speech.OTHER) readHead(from, at, end);
  }

  private Speech begunWith(byte first) {
    if (server == null) return Speech.OTHER;
    if (first == 0x16) return Speech.ENCRYPTED;
    if (first != 0) return Speech.NOT_KNOWN;
    frames = new Frames();
    return Speech.HTTP_2;
  }

  private void readHead(ByteBuffer from, int at, int end) {
    for (; at < end; at++) {
      byte next = from.get(at);
      if (head.length() < BEGINNING.length && next != BEGINNING[head.length()] || head.length() > MOST) {
        // The rest of an answer, or no HTTP at all.
        if (speech != Speech.HTTP_1 || head.length() > MOST) speech = Speech.OTHER;
        head.setLength(0);
        return;
      }
      head.append((char) (next & 255));
      if (next != '\n' || !isWhole()) continue;
      speech = Speech.HTTP_1;
      char kind = head.charAt(STATUS);
      if (kind == '3') {
        for (String line : head.toString().split("\n")) {
          int name = line.indexOf(':');
          if (name > 0 && line.substring(0, name).trim().equalsIgnoreCase("location")) Redirects.named(line.substring(name + 1).trim(), server, client);
        }
      }
      head.setLength(0);
      // Other headers follow only when these said that the answer is still to come.
      if (kind != '1') return;
    }
  }

  private boolean isWhole() {
    int last = head.length() - 2;
    return last > STATUS && (head.charAt(last) == '\n' || head.charAt(last) == '\r' && head.charAt(last - 1) == '\n');
  }

  /** HTTP/2 (RFC 9113) as a server sends it. Its answers are cut into frames, and their headers are packed. */
  private final class Frames {
    private static final int HEADERS = 1;
    private static final int SETTINGS = 4;
    private static final int CONTINUATION = 9;
    private static final int ENDS_HEADERS = 4;
    private static final int PADDED = 8;
    private static final int PRIORITY = 0x20;

    private final HeaderTable table = new HeaderTable();
    /** What stands in front of each frame: its length, its kind, what is special about it, and the number of the answer. */
    private final byte[] start = new byte[9];
    private int known;
    private int left;
    private final ByteArrayOutputStream frame = new ByteArrayOutputStream();
    private final ByteArrayOutputStream headers = new ByteArrayOutputStream();
    private boolean isFirst = true;

    void read(ByteBuffer from, int at, int end) {
      while (at < end && speech == Speech.HTTP_2) {
        if (known < start.length) {
          start[known++] = from.get(at++);
          if (known < start.length) continue;
          left = (start[0] & 255) << 16 | (start[1] & 255) << 8 | start[2] & 255;
          // A server says first how it wants to be spoken to.
          if (isFirst && start[3] != SETTINGS) speech = Speech.OTHER;
          isFirst = false;
        }
        int count = Math.min(left, end - at);
        if (start[3] == HEADERS || start[3] == CONTINUATION) for (int i = 0; i < count; i++) frame.write(from.get(at + i));
        at += count;
        left -= count;
        if (left == 0) end();
      }
    }

    private void end() {
      known = 0;
      if (frame.size() == 0) return;
      byte[] bytes = frame.toByteArray();
      frame.reset();
      boolean begins = start[3] == HEADERS;
      int from = begins ? ((start[4] & PADDED) != 0 ? 1 : 0) + ((start[4] & PRIORITY) != 0 ? 5 : 0) : 0;
      int to = bytes.length - (begins && (start[4] & PADDED) != 0 ? bytes[0] & 255 : 0);
      if (from > to || headers.size() > MOST) {
        speech = Speech.OTHER;
        return;
      }
      headers.write(bytes, from, to - from);
      if ((start[4] & ENDS_HEADERS) == 0) return;
      var said = new String[2];
      table.read(headers.toByteArray(), (name, value) -> {
        if (name.equals(":status")) said[0] = value;
        else if (name.equals("location")) said[1] = value;
      });
      headers.reset();
      if (said[0] != null && said[0].startsWith("3") && said[1] != null) Redirects.named(said[1], server, client);
    }
  }
}
