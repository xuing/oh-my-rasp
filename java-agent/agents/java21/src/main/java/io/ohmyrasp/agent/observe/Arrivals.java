package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.util.WeakOwners;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import javax.net.ssl.SSLEngine;

/**
 * What came in lately over connections that others opened to this program. Every server reads from a socket of the
 * platform, whatever protocol it speaks and whoever wrote it, so this needs to know none of them.
 *
 * <p>A servlet container says more about a request than its bytes do. {@link Inputs} asks it, and comes first. This is
 * for all other servers, and for work that a server hands to another thread.
 */
public final class Arrivals {
  /** Messages kept. The work for one may start in another thread, but not much later. */
  private static final int KEPT = 1 << 10;
  /** Bytes that all of them may take together, beyond the first ones of each. */
  private static final long BUDGET = Math.max(1L << 24, Runtime.getRuntime().maxMemory() >> 5);
  private static final int FREE = 1 << 12;
  /** Operations that were compared with everything there was at the time. A program does the same things over and over. */
  private static final int COMPARED = 1 << 10;

  private static final AtomicReferenceArray<Room> LATELY = new AtomicReferenceArray<>(KEPT);
  private static final AtomicLong COUNT = new AtomicLong();
  private static final AtomicLong TAKEN = new AtomicLong();
  private static final WeakOwners<Connection> CONNECTIONS = new WeakOwners<>();
  /** What this thread read last. */
  private static final ThreadLocal<Arrival> HERE = new ThreadLocal<>();
  private static final Map<Operation, Long> SEEN = new LinkedHashMap<>(16, 0.75f, true) {
    @Override
    protected boolean removeEldestEntry(Map.Entry<Operation, Long> eldest) {
      return size() > COMPARED;
    }
  };

  private Arrivals() {}

  /** One of the places for a message, with the bytes that it takes. */
  static final class Room {
    private final Arrival message;
    private long taken;
    private boolean left;

    Room(Connection connection) {
      message = new Arrival(connection, this);
    }

    /** Whether there are {@code more} bytes left for it. */
    boolean take(int more) {
      if (left) return false;
      long counted = Math.max(0, taken + more - FREE) - Math.max(0, taken - FREE);
      if (TAKEN.addAndGet(counted) > BUDGET) {
        TAKEN.addAndGet(-counted);
        return false;
      }
      taken += more;
      return true;
    }

    /** Another message gets the place. Whoever still holds this one can read it, but it does not grow any more. */
    void leave() {
      synchronized (message) {
        TAKEN.addAndGet(-Math.max(0, taken - FREE));
        left = true;
      }
    }
  }

  static final class Connection {
    /** Who opened it, or null when it does not say. */
    final InetSocketAddress client;
    /** Whether that was somebody on this machine. */
    final boolean isHere;
    /** What it began with. */
    volatile boolean speaksHttp;
    private WeakReference<Arrival> last = new WeakReference<>(null);
    private boolean begun;
    /** What comes in is encrypted. It comes a second time when it was decrypted. */
    private boolean secret;

    Connection(InetSocketAddress client, boolean isHere) {
      this.client = client;
      this.isHere = isHere;
    }

    /** The same connection as others see it who read it in another form. */
    Connection within() {
      return new Connection(client, isHere);
    }

    void receive(ByteBuffer piece) {
      if (!begun) {
        begun = true;
        int at = piece.position();
        secret = piece.remaining() > 2 && piece.get(at) == 0x16 && piece.get(at + 1) == 3;
        speaksHttp = Arrival.startsRequest(piece);
      }
      Arrival message = last.get();
      if (message == null || !secret && !message.goesOn(piece)) {
        var room = new Room(this);
        last = new WeakReference<>(message = room.message);
        if (!secret) keep(room);
      }
      HERE.set(message);
      if (!secret) message.add(piece);
    }
  }

  private static void keep(Room room) {
    Room before = LATELY.getAndSet((int) (COUNT.getAndIncrement() % KEPT), room);
    if (before != null) before.leave();
  }

  /** Somebody connected to this program. */
  static void accepted(Object connection) {
    if (connection == null) return;
    SocketAddress client = null;
    SocketAddress own = null;
    try {
      if (connection instanceof Socket socket) {
        client = socket.getRemoteSocketAddress();
        own = socket.getLocalSocketAddress();
      } else if (connection instanceof SocketChannel channel) {
        client = channel.getRemoteAddress();
        own = channel.getLocalAddress();
      }
    } catch (IOException gone) {
      // It is closed already, and nothing will be read from it.
    }
    CONNECTIONS.put(connection, new Connection(client instanceof InetSocketAddress known ? known : null, isHere(client, own)));
  }

  /** Whether both ends are on this machine. Who connects to an address of his own machine comes from that address. */
  private static boolean isHere(SocketAddress client, SocketAddress own) {
    if (!(client instanceof InetSocketAddress there)) return client != null; // a file, which only this machine has
    return there.getAddress().isLoopbackAddress() || own instanceof InetSocketAddress here && there.getAddress().equals(here.getAddress());
  }

  /** The program reads from {@code socket} through {@code stream}. An encrypted connection has two of them. */
  static void openedStream(Object stream, Object socket) {
    Connection connection = stream == null ? null : CONNECTIONS.get(socket);
    if (connection != null) CONNECTIONS.putIfAbsent(stream, connection.within());
  }

  static void received(Object from, byte[] buffer, int offset, int count) {
    if (count <= 0) return;
    Connection connection = CONNECTIONS.get(from);
    if (connection != null) connection.receive(ByteBuffer.wrap(buffer, offset, count));
  }

  /** {@code count} bytes stand in front of the position of {@code buffer}. */
  static void received(Object from, ByteBuffer buffer, int count) {
    if (count <= 0) return;
    Connection connection = CONNECTIONS.get(from);
    if (connection != null) connection.receive(between(buffer, buffer.position() - count));
  }

  /** Where the buffers stand that somebody is about to read into, or null when it does not matter. */
  static int[] positions(Object from, ByteBuffer[] buffers, int offset, int length) {
    if (buffers == null || offset < 0 || length < 0 || offset > buffers.length - length || connectionOf(from) == null) return null;
    int[] positions = new int[length];
    for (int i = 0; i < length; i++) positions[i] = buffers[offset + i] == null ? 0 : buffers[offset + i].position();
    return positions;
  }

  static void received(Object from, ByteBuffer[] buffers, int offset, int[] positions) {
    Connection connection = connectionOf(from);
    if (connection == null) return;
    for (int i = 0; i < positions.length; i++) {
      ByteBuffer buffer = buffers[offset + i];
      if (buffer != null && buffer.position() > positions[i]) connection.receive(between(buffer, positions[i]));
    }
  }

  private static Connection connectionOf(Object from) {
    Connection known = CONNECTIONS.get(from);
    if (known != null || !(from instanceof SSLEngine engine) || engine.getUseClientMode()) return known;
    // The bytes that it decrypts were read by this thread just now.
    Arrival encrypted = HERE.get();
    return CONNECTIONS.putIfAbsent(engine, encrypted == null ? new Connection(null, false) : encrypted.connection.within());
  }

  /** What was put into {@code buffer} from {@code position} on. The casts are for Java 8, where these methods return something else. */
  private static ByteBuffer between(ByteBuffer buffer, int position) {
    ByteBuffer piece = buffer.duplicate();
    ((Buffer) piece).limit(buffer.position());
    ((Buffer) piece).position(position);
    return piece;
  }

  static boolean any() {
    return COUNT.get() > 0;
  }

  /** What this thread read last, or null. */
  static Arrival here() {
    return HERE.get();
  }

  /** The message that asked for {@code operation}, or null when none of them has anything to do with it. */
  static Arrival behind(Operation operation) {
    long count = COUNT.get();
    if (count == 0) return null;
    // A program uses files all the time.
    if (operation instanceof UseFile && operation.isHarmless(null)) return null;
    Arrival here = HERE.get();
    if (here != null && Judge.isBehind(here, operation)) return here;
    if (!operation.isTelling()) return null;
    Long compared = null;
    if (isShort(operation)) synchronized (SEEN) {
      compared = SEEN.put(operation, count);
    }
    for (long at = count - 1; at >= Math.max(count - KEPT, compared == null ? 0 : compared); at--) {
      Room room = LATELY.get((int) (at % KEPT));
      if (room == null || room.message == here || !Judge.isBehind(room.message, operation)) continue;
      synchronized (SEEN) {
        SEEN.remove(operation);
      }
      return room.message;
    }
    return null;
  }

  private static boolean isShort(Operation operation) {
    int size = 0;
    for (String text : operation.texts()) size += text.length();
    return size < FREE;
  }
}
