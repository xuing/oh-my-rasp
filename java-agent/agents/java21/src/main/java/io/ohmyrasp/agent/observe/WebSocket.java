package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.observe.Arrivals.Connection;
import io.ohmyrasp.agent.observe.Arrivals.Envelope;
import io.ohmyrasp.agent.observe.Arrivals.Growing;
import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * What a client sends over a WebSocket (RFC 6455). It comes in frames, each masked with a key of its own, and a message may
 * be packed (RFC 7692). A message is written down as the body of the request that opened the socket, so it has the path,
 * the headers and the client of that one.
 *
 * <p>Nobody has to take what looks like frames for frames. Where text can be read without the key, it is read as it is, too.
 */
final class WebSocket implements Envelope {
  /** What a frame carries. The last three are for the connection, may come between the frames of a message, and have to be short. */
  private static final int MORE = 0;
  private static final int BINARY = 2;
  private static final int CLOSE = 8;
  private static final int PONG = 10;
  /** A shorter word for the connection decides nothing. Many clients send one every few seconds. */
  private static final int SHORT = 8;
  /** A message that was unpacked may be this large, and this many times larger than it came. After that it is there to do harm. */
  private static final int MOST = 1 << 20;
  private static final int MOST_TIMES = 1 << 6;
  /**
   * Those that unpack, the oldest of which makes room for the next. One takes forty kilobytes that are not Java's, and a
   * server may have many thousand sockets open. All together take as much as the messages may.
   */
  static final AtomicReferenceArray<Inflater> INFLATERS = new AtomicReferenceArray<>((int) Math.min(Arrivals.BUDGET / 40_000, 1 << 16));
  private static final AtomicInteger NEXT = new AtomicInteger();
  /** A client leaves this out at the end of a packed message. */
  private static final byte[] END = {0, 0, -1, -1};

  private final Connection connection;
  private final byte[] opening;

  // The frame that is being read. It starts with two bytes, the rest of its length, and the key.
  private final byte[] start = new byte[14];
  private int known;
  private int needed = 2;
  private long left;
  private int read;

  private Growing message;
  private Growing word;
  private boolean isPacked;
  /** Knows what the last messages said, because the next one may refer to it. */
  private Inflater inflater;
  private int place;
  private long allowed;

  /** @param request the head of the request that opened the socket */
  WebSocket(Connection connection, byte[] request) {
    this.connection = connection;
    opening = Growing.opening(request);
  }

  /** Whether a first frame may start with this byte. */
  static boolean mayBegin(byte first) {
    int kind = first & 15;
    return isKnown(first) && kind != MORE;
  }

  private static boolean isKnown(byte first) {
    int kind = first & 15;
    return (first & 0x30) == 0 && (kind <= BINARY || kind >= CLOSE && kind <= PONG && first < 0);
  }

  @Override
  public boolean receive(ByteBuffer piece) {
    while (piece.hasRemaining()) {
      if (known < needed) {
        start[known++] = piece.get();
        if (known == 1 && !isKnown(start[0])) return giveUp();
        if (known == 2) needed = 2 + ((start[1] & 127) == 126 ? 2 : (start[1] & 127) == 127 ? 8 : 0) + (start[1] < 0 ? 4 : 0);
        if (known < needed) continue;
        begin();
        if (left < 0) return giveUp();
      } else {
        byte[] some = new byte[(int) Math.min(Math.min(left, piece.remaining()), 1 << 13)];
        piece.get(some);
        left -= some.length;
        read(some);
      }
      if (left == 0) end();
    }
    return true;
  }

  /** This is something else. */
  private boolean giveUp() {
    connection.plain(ByteBuffer.wrap(start, 0, known));
    close();
    return false;
  }

  private void begin() {
    int length = start[1] & 127;
    left = length < 126 ? length : length == 126 ? ByteBuffer.wrap(start).getShort(2) & 0xFFFF : ByteBuffer.wrap(start).getLong(2);
    read = 0;
    int kind = start[0] & 15;
    word = kind >= CLOSE && left > SHORT ? new Growing(connection, opening) : null;
    if (kind == MORE && message != null || kind >= CLOSE) return;
    message = new Growing(connection, opening);
    isPacked = (start[0] & 0x40) != 0;
    allowed = MOST;
  }

  private void read(byte[] some) {
    if (start[1] < 0) {
      if (Strings.holdsText(some)) connection.plain(ByteBuffer.wrap(some.clone()));
      unmask(some);
    }
    if ((start[0] & 15) >= CLOSE) {
      if (word != null) word.now().add(ByteBuffer.wrap(some));
    } else if (isPacked) {
      allowed += (long) MOST_TIMES * some.length;
      unpack(some);
    } else message.now().add(ByteBuffer.wrap(some));
  }

  private void unmask(byte[] some) {
    // The key as the next byte finds it, twice.
    int key = Integer.rotateLeft(ByteBuffer.wrap(start).getInt(needed - 4), 8 * (read & 3));
    long twice = (long) key << 32 | key & 0xFFFFFFFFL;
    ByteBuffer bytes = ByteBuffer.wrap(some);
    int at = 0;
    for (; at + 8 <= some.length; at += 8) bytes.putLong(at, bytes.getLong(at) ^ twice);
    for (; at < some.length; at++) some[at] ^= (byte) (key >> 24 - 8 * (at & 3));
    read += some.length & 3;
  }

  private void end() {
    known = 0;
    needed = 2;
    int kind = start[0] & 15;
    if (word != null) word.finish();
    if (kind == CLOSE) close();
    if (kind >= CLOSE || start[0] >= 0) return;
    if (isPacked) unpack(END);
    message.finish();
    message = null;
  }

  private void unpack(byte[] packed) {
    if (allowed < 0) return;
    if (inflater == null || INFLATERS.get(place) != inflater) open();
    inflater.setInput(packed);
    byte[] text = new byte[Math.min(1 << 13, 64 + 8 * packed.length)];
    try {
      for (int count; (count = inflater.inflate(text)) > 0 || inflater.finished(); ) {
        if (count > 0) message.now().add(ByteBuffer.wrap(text, 0, count));
        if ((allowed -= count) < 0) break;
        if (!inflater.finished()) continue;
        // The client may begin anew at any time. That takes us longer than it takes the client.
        allowed -= 1 << 12;
        int rest = inflater.getRemaining();
        inflater.reset();
        if (rest == 0) return;
        inflater.setInput(packed, packed.length - rest, rest);
      }
    } catch (DataFormatException | NullPointerException | IllegalStateException broken) {
      // Or it had to make room just now. What Java throws then depends on its version.
      allowed = -1;
    }
    // A client that packs each message by itself can still be read afterwards.
    if (allowed < 0) close();
  }

  private void open() {
    inflater = new Inflater(true);
    place = Math.floorMod(NEXT.getAndIncrement(), INFLATERS.length());
    Inflater oldest = INFLATERS.getAndSet(place, inflater);
    if (oldest != null) oldest.end();
  }

  /** The agent was taken out, and its classes stay. Whoever unpacks something at this moment finds that closed, as when it had to make room. */
  static void forgetAll() {
    for (int at = 0; at < INFLATERS.length(); at++) {
      Inflater open = INFLATERS.getAndSet(at, null);
      if (open != null) open.end();
    }
  }

  private void close() {
    if (inflater != null) inflater.end();
    inflater = null;
  }
}
