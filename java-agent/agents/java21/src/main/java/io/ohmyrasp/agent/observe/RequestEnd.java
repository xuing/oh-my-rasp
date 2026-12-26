package io.ohmyrasp.agent.observe;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Finds where a request of HTTP/1 ends. The client may go on in another protocol from there, and only the exact end tells
 * that from a body, which can look like anything.
 */
final class RequestEnd {
  private static final byte[] LENGTH = name("content-length:");
  private static final byte[] ENCODING = name("transfer-encoding:");
  private static final byte[] UPGRADE = name("upgrade:");

  /** The parts of a request. A body has a length, or it comes in chunks with a line before each and some after the last one. */
  private enum Part { HEAD, BODY, CHUNK_LENGTH, CHUNK, LAST_LINES, NOTHING }

  private Part next = Part.HEAD;
  /** How much of the head was looked at, and where its last line began. */
  private int head;
  private int line;
  private boolean opensSocket;
  private boolean isLast;
  private boolean isChunked;
  /** Bytes still to come of the body or the chunk. */
  private long left;
  private int inLine;

  private static byte[] name(String name) {
    return name.getBytes(StandardCharsets.US_ASCII);
  }

  /** Reads the head, which is at the beginning of {@code bytes}. @return how long it is, or -1 when some of it is missing */
  int readHead(byte[] bytes, int size) {
    while (next == Part.HEAD) {
      int at = endOfLine(bytes, head, size);
      head = Math.min(at + 1, size);
      if (at == size) return -1;
      if (at == line || at == line + 1 && bytes[line] == '\r') next = isChunked ? Part.CHUNK_LENGTH : left > 0 ? Part.BODY : Part.NOTHING;
      else readLine(bytes, at);
      line = at + 1;
    }
    return head;
  }

  /** Every request comes through here, so this looks at eight bytes at a time. */
  private static int endOfLine(byte[] bytes, int from, int size) {
    ByteBuffer all = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    int at = from;
    for (; at + 8 <= size; at += 8) {
      long others = all.getLong(at) ^ 0x0A0A0A0A0A0A0A0AL;
      long found = others - 0x0101010101010101L & ~others & 0x8080808080808080L;
      if (found != 0) return at + (Long.numberOfTrailingZeros(found) >> 3);
    }
    while (at < size && bytes[at] != '\n') at++;
    return at;
  }

  private void readLine(byte[] bytes, int end) {
    if (isAbout(bytes, end, UPGRADE)) {
      isLast = true;
      opensSocket |= value(bytes, end).contains("websocket");
    } else if (isAbout(bytes, end, ENCODING)) isChunked |= value(bytes, end).contains("chunked");
    else if (isAbout(bytes, end, LENGTH)) {
      left = 0;
      for (int i = line + LENGTH.length; i < end; i++) if (bytes[i] >= '0' && bytes[i] <= '9') left = Math.min(left * 10 + bytes[i] - '0', Long.MAX_VALUE >> 4);
    }
  }

  private boolean isAbout(byte[] bytes, int end, byte[] name) {
    if (line + name.length > end) return false;
    for (int i = 0; i < name.length; i++) if (bytes[line + i] != name[i] && (bytes[line + i] | 0x20) != name[i]) return false;
    return true;
  }

  private String value(byte[] bytes, int end) {
    return new String(bytes, line, Math.min(end - line, 256), StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
  }

  boolean hasHead() {
    return next != Part.HEAD;
  }

  /** Nothing is missing any more. */
  boolean isWhole() {
    return next == Part.NOTHING;
  }

  /** Whether the client asked to go on in another protocol. */
  boolean isLast() {
    return isLast;
  }

  /** Whether the client asked to go on with a WebSocket. */
  boolean opensSocket() {
    return opensSocket;
  }

  /** @return where in {@code piece}, which goes on after the head or somewhere in the body, the request ends or the piece does */
  int readBody(ByteBuffer piece) {
    int here = piece.position();
    while (here < piece.limit() && next != Part.NOTHING) {
      if (next == Part.BODY || next == Part.CHUNK) {
        long some = Math.min(left, piece.limit() - here);
        here += (int) some;
        left -= some;
        if (left == 0) next = next == Part.BODY ? Part.NOTHING : Part.CHUNK_LENGTH;
        continue;
      }
      byte letter = piece.get(here++);
      if (letter == '\n') endLine();
      else if (letter != '\r') {
        // Something may follow the length, after a semicolon.
        int digit = next == Part.CHUNK_LENGTH && inLine >= 0 ? Character.digit(letter, 16) : -1;
        if (digit >= 0) left = Math.min(left * 16 + digit, Long.MAX_VALUE >> 5);
        inLine = digit >= 0 ? inLine + 1 : -1;
      }
    }
    return here;
  }

  private void endLine() {
    // The line after a chunk is empty.
    if (next == Part.LAST_LINES && inLine == 0) next = Part.NOTHING;
    else if (next == Part.CHUNK_LENGTH && inLine != 0) next = left > 0 ? Part.CHUNK : Part.LAST_LINES;
    inLine = 0;
  }
}
