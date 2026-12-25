package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.util.WeakOwners;
import java.io.IOException;
import java.lang.ref.SoftReference;
import java.lang.ref.WeakReference;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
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
  /** Messages kept, and for how long. The work for one may start in another thread, but not much later. */
  private static final int KEPT = 1 << 10;
  private static final long LATELY_ENDS = TimeUnit.MINUTES.toNanos(10);
  /** Bytes that all of them may take together, beyond the first ones of each. */
  private static final long BUDGET = Math.max(1L << 24, Runtime.getRuntime().maxMemory() >> 5);
  private static final int FREE = 1 << 12;

  private static final AtomicReferenceArray<Room> LATELY = new AtomicReferenceArray<>(KEPT);
  private static final AtomicLong COUNT = new AtomicLong();
  private static final AtomicLong TAKEN = new AtomicLong();
  private static final WeakOwners<Connection> CONNECTIONS = new WeakOwners<>();
  /** All of them in one index, which is only made when somebody asks. */
  private static SoftReference<Together> together = new SoftReference<>(null);
  /** Those of them that got longer since they were put there. */
  private static final Queue<Arrival> GROWN = new ConcurrentLinkedQueue<>();
  /** What this thread read last. A server has many threads, and most of them wait, so memory comes first. */
  private static final ThreadLocal<SoftReference<Arrival>> HERE = new ThreadLocal<>();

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
    /** The port of this machine to which it leads, or 0 when it does not say. */
    final int port;
    /** What it began with. */
    volatile boolean speaksHttp;
    private WeakReference<Arrival> last = new WeakReference<>(null);
    private boolean begun;
    /** What comes in is encrypted. It comes a second time when it was decrypted. */
    private boolean secret;
    /** This program is the client too. When it passes on what others told it, we heard that from them. */
    private boolean own;

    Connection(SocketAddress client, SocketAddress own) {
      this(client instanceof InetSocketAddress known ? known : null, isHere(client, own), own instanceof InetSocketAddress here ? here.getPort() : 0);
    }

    private Connection(InetSocketAddress client, boolean isHere, int port) {
      this.client = client;
      this.isHere = isHere;
      this.port = port;
    }

    /** The same connection as others see it who read it in another form. */
    Connection within() {
      return new Connection(client, isHere, port);
    }

    void receive(ByteBuffer piece) {
      if (!begun) {
        begun = true;
        int at = piece.position();
        secret = piece.remaining() > 2 && piece.get(at) == 0x16 && piece.get(at + 1) == 3;
        speaksHttp = Arrival.startsRequest(piece);
        own = OwnConnections.has(client);
      }
      if (own) {
        HERE.remove();
        return;
      }
      Arrival message = last.get();
      if (message == null || !secret && !message.goesOn(piece)) {
        var room = new Room(this);
        last = new WeakReference<>(message = room.message);
        if (!secret) keep(room);
      }
      HERE.set(message.here);
      if (!secret) message.add(piece);
    }
  }

  /** Stands for all connections that this program opened itself, where we see only that something came back. */
  private static final Connection OPENED_BY_THE_PROGRAM = new Connection(null, null);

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
    CONNECTIONS.put(connection, new Connection(client, own));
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
    if (connection != null) connection.receive(between(buffer, buffer.position() - count, buffer.position()));
  }

  /** Netty read past the platform, and {@code count} bytes stand at the end of {@code buffer}. Nobody told us of the connection before. */
  static void receivedByNetty(Object channel, ByteBuffer buffer, int count) {
    if (count <= 0) return;
    Connection connection = CONNECTIONS.get(channel);
    if (connection == null) {
      boolean accepted = Ask.of(channel, "parent") != null;
      connection = CONNECTIONS.putIfAbsent(channel, !accepted ? OPENED_BY_THE_PROGRAM
          : new Connection((SocketAddress) Ask.of(channel, "remoteAddress"), (SocketAddress) Ask.of(channel, "localAddress")));
    }
    if (connection != OPENED_BY_THE_PROGRAM) connection.receive(between(buffer, buffer.limit() - count, buffer.limit()));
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
      if (buffer != null && buffer.position() > positions[i]) connection.receive(between(buffer, positions[i], buffer.position()));
    }
  }

  private static Connection connectionOf(Object from) {
    Connection known = CONNECTIONS.get(from);
    if (known != null || !(from instanceof SSLEngine engine) || engine.getUseClientMode()) return known;
    // The bytes that it decrypts were read by this thread just now.
    Arrival encrypted = here();
    return CONNECTIONS.putIfAbsent(engine, encrypted == null ? new Connection(null, null) : encrypted.connection.within());
  }

  /** A stretch of {@code buffer}. The casts are for Java 8, where these methods return something else. */
  private static ByteBuffer between(ByteBuffer buffer, int from, int to) {
    ByteBuffer piece = buffer.duplicate();
    ((Buffer) piece).limit(to);
    ((Buffer) piece).position(from);
    return piece;
  }

  static boolean any() {
    return COUNT.get() > 0;
  }

  /** The message that came in as number {@code at}, or the one that took its place, or null. */
  private static Arrival kept(long at) {
    Room room = LATELY.get((int) (at % KEPT));
    return room == null ? null : room.message;
  }

  /** The message with what this thread serves: {@code request} if a servlet container says so, and else what it read last. */
  private static Arrival served(Object request) {
    Arrival here = here();
    if (!(Ask.of(request, "getRemotePort") instanceof Integer port) || here != null && here.isFrom(port)) return here;
    long count = COUNT.get();
    for (long at = count - 1; at >= Math.max(count - KEPT, 0); at--) if (kept(at) instanceof Arrival message && message.isFrom(port)) return message;
    return null;
  }

  /** The program has answered {@code request}, and its login still knows the client. */
  static void answered(Object request) {
    // Nobody sets anything up by looking at a page.
    if (any() && !Ask.text(request, "getMethod").equals("GET") && served(request) instanceof Arrival message) message.answered(Login.caller(request));
  }

  /** What this thread read last, or null. */
  static Arrival here() {
    SoftReference<Arrival> last = HERE.get();
    return last == null ? null : last.get();
  }

  /** This thread goes on with the work for {@code message}, or with something else when that is null. */
  static void goOn(Arrival message) {
    if (message == null) HERE.remove();
    else HERE.set(message.here);
  }

  /** What somebody sent lately with {@code piece} in it, or null. */
  static Sent holding(byte[] piece) {
    long count = COUNT.get();
    for (long at = count - 1; at >= Math.max(count - KEPT, 0); at--) {
      if (!(kept(at) instanceof Arrival message) || !message.holds(piece)) continue;
      RequestContext serving = OhMyRaspHooks.currentRequest();
      return serving.active() && message == served(ServedRequest.object()) ? Inputs.of(serving) : message;
    }
    return null;
  }

  /** What many messages say together. */
  private static final class Together {
    final Written written = new Written();
    final long first;
    long next;

    Together(long first) {
      this.first = first;
      next = first;
    }
  }

  static void grew(Arrival message) {
    GROWN.add(message);
  }

  /**
   * Whether one of the messages says something that matters for {@code operation}. A program does thousands of things of
   * which nobody outside knows, and this is much less work than to ask each message.
   */
  private static synchronized boolean isNamed(Operation operation, long count) {
    Together all = together.get();
    if (all == null || count - all.first > 2 * KEPT) together = new SoftReference<>(all = new Together(Math.max(count - KEPT, 0)));
    for (; all.next < count; all.next++) if (kept(all.next) instanceof Arrival message) message.join(all.written);
    for (Arrival message = GROWN.poll(); message != null; message = GROWN.poll()) message.join(all.written);
    var sent = new Request.Known(all.written.all(), Request.Caller.STRANGER, Request.From.FAR, false, 0);
    return Judge.asked(sent, operation).choice() != null;
  }

  /** The message that asked for {@code operation}, other than the one with what this thread serves, or null when none did. */
  static Arrival behind(Operation operation) {
    long count = COUNT.get();
    if (count == 0 || !isNamed(operation, count)) return null;
    Arrival served = served(ServedRequest.object());
    Arrival allowed = null;
    long now = System.nanoTime();
    for (long at = count - 1; at >= Math.max(count - KEPT, 0); at--) {
      Arrival message = kept(at);
      if (message == null || message == served || message.age(now) > LATELY_ENDS) continue;
      Verdict asked = Judge.asked(message, operation);
      if (asked.action() != Action.ALLOW) return message;
      if (asked.choice() != null && allowed == null) allowed = message;
    }
    return allowed;
  }
}
