package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Part;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Request.Cause;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.util.WeakOwners;
import java.io.File;
import java.io.IOException;
import java.lang.ref.SoftReference;
import java.lang.ref.WeakReference;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.function.BiPredicate;
import java.util.function.Predicate;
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
  static final int KEPT = 1 << 10;
  private static final long LATELY_ENDS = TimeUnit.MINUTES.toNanos(10);
  /** Bytes that all of them may take together, beyond the first ones of each. */
  static final long BUDGET = Math.max(1L << 24, Runtime.getRuntime().maxMemory() >> 5);
  static final int FREE = 1 << 12;

  private static final AtomicReferenceArray<Room> LATELY = new AtomicReferenceArray<>(KEPT);
  /** How many there were so far. Each is in its place before it is counted. */
  private static volatile long count;
  /** How often one said more after somebody had looked at it together with the others. */
  private static final AtomicLong MORE = new AtomicLong();
  private static final AtomicLong TAKEN = new AtomicLong();
  private static final WeakOwners<Connection> CONNECTIONS = new WeakOwners<>();
  /** Whether there was ever one with code in an archive. Few programs take any. */
  private static volatile boolean haveCode;
  /** What this thread read last. A server has many threads, and most of them wait, so memory comes first. */
  private static final ThreadLocal<SoftReference<Arrival>> HERE = new ThreadLocal<>();

  private Arrivals() {}

  /** One of the places for a message, with the bytes that it takes. */
  static final class Room {
    private final Arrival message;
    private long taken;
    private boolean left;

    Room(Connection connection, byte[] opening) {
      message = new Arrival(connection, this, opening);
    }

    boolean left() {
      return left;
    }

    /** Whether there are {@code more} bytes left for it. */
    boolean take(int more) {
      if (left) return false;
      long counted = Math.max(0, taken + more - FREE) - Math.max(0, taken - FREE);
      if (counted > 0 && TAKEN.addAndGet(counted) > BUDGET) {
        TAKEN.addAndGet(-counted);
        return false;
      }
      taken += more;
      return true;
    }

    /** Another message gets the place. Whoever still holds this one can read it, but it does not grow any more. */
    void leave() {
      synchronized (message) {
        if (taken > FREE) TAKEN.addAndGet(FREE - taken);
        left = true;
      }
    }
  }

  /** What the messages on a connection are packed in after the client has left HTTP/1. */
  interface Envelope {
    /** Takes the next piece apart. @return false when it is something else. What was not looked at is left in the piece then */
    boolean receive(ByteBuffer piece);
  }

  /**
   * A message that is taken out of an envelope piece by piece. When it had to make room for others before its end, another one
   * takes what follows.
   */
  static final class Growing {
    /** An envelope keeps the head of a request for as long as it lives. */
    private static final int MOST_KEPT = 1 << 12;

    private final Connection connection;
    private final byte[] opening;
    private WeakReference<Arrival> message = new WeakReference<>(null);

    /** @param opening the head of the request that the message belongs to, or nothing when it has one itself */
    Growing(Connection connection, byte[] opening) {
      this.connection = connection;
      this.opening = opening;
    }

    /** The message, which this thread is busy with. */
    Arrival now() {
      Arrival known = message.get();
      if (known == null || known.hasLeft()) message = new WeakReference<>(known = connection.begin(opening));
      HERE.set(known.here);
      return known;
    }

    /** There is no more of it. */
    void finish() {
      if (message.get() instanceof Arrival known) known.finish();
    }

    /** The head of a request for the messages that follow it, without what it says of its own body. */
    static byte[] opening(byte[] head) {
      var kept = new StringBuilder();
      for (String line : Arrival.LINES.split(new String(head, StandardCharsets.ISO_8859_1))) {
        String name = line.substring(0, Math.max(line.indexOf(':'), 0)).trim().toLowerCase(Locale.ROOT);
        boolean isOfBody = name.equals("transfer-encoding") || name.startsWith("content-") && line.indexOf(Grpc.TYPE) < 0;
        if (!line.isEmpty() && !isOfBody && kept.length() + line.length() < MOST_KEPT) kept.append(line).append("\r\n");
      }
      return kept.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1);
    }
  }

  static final class Connection {
    /** The first bytes show what a connection speaks. They may come one by one. */
    private static final int FIRST = 16;

    /** Who opened it, or null when it does not say. */
    final InetSocketAddress client;
    /** Whether that was somebody on this machine. */
    final boolean isHere;
    /** The port of this machine to which it leads, or 0 when it does not say. */
    final int port;
    /** Whether Netty told us of it, because the platform did not. */
    private final boolean isOfNetty;
    /** What it began with. */
    volatile boolean speaksHttp;
    /** Whether the program had let in whoever opened a WebSocket here. What comes through that says no more who sent it. */
    volatile boolean isLetIn;
    private WeakReference<Arrival> last = new WeakReference<>(null);
    private long received;
    /** What comes in is encrypted. It comes a second time when it was decrypted. */
    private boolean secret;
    /** Whether this program is the client too, or null before anything came. When it passes on what others told it, we heard that from them. */
    private volatile Boolean own;
    /** What the messages are packed in, or null while they come as they are. */
    private Envelope envelope;
    /** How much of the preface of HTTP/2 the client has said. */
    private int preface;
    /** Whether nothing is missing of the last request. The client may go on in another protocol only behind that. */
    private boolean isBetween;
    /** The WebSocket for which it asked, or null. We may have forgotten the request long before the first frame comes. */
    private WebSocket asked;
    /** Whether it asked for that or for another protocol. */
    private boolean isLast;

    Connection(SocketAddress client, SocketAddress own, boolean isOfNetty) {
      this(client instanceof InetSocketAddress known ? known : null, isHere(client, own), own instanceof InetSocketAddress here ? here.getPort() : 0, isOfNetty);
    }

    private Connection(InetSocketAddress client, boolean isHere, int port, boolean isOfNetty) {
      this.client = client;
      this.isHere = isHere;
      this.port = port;
      this.isOfNetty = isOfNetty;
    }

    synchronized boolean hasReceived() {
      return received > 0;
    }

    /** The same connection as others see it who read it in another form. */
    Connection within() {
      return new Connection(client, isHere, port, isOfNetty);
    }

    void receive(ByteBuffer piece) {
      // This asks sockets of the program, which may have locks. So we have none ourselves yet.
      if (own == null) own = OwnConnections.has(client, port);
      takeApart(piece);
    }

    private synchronized void takeApart(ByteBuffer piece) {
      if (received == 0) {
        int at = piece.position();
        secret = piece.remaining() > 2 && piece.get(at) == 0x16 && piece.get(at + 1) == 3;
      }
      if (own || secret) {
        received++;
        if (secret) HERE.set(marker().here);
        else HERE.remove();
        return;
      }
      while (piece.hasRemaining()) {
        if (envelope != null) {
          if (envelope.receive(piece)) return;
          envelope = null;
        } else if (!isLeftForAnother(piece)) {
          take(piece);
        }
      }
    }

    /** Stands for what is encrypted, which is not kept. Whatever this thread decrypts next came over this connection. */
    private Arrival marker() {
      Arrival known = last.get();
      if (known == null) last = new WeakReference<>(known = new Room(this, null).message);
      return known;
    }

    /** Whether the client speaks another protocol from here on. It may say so only where a request could begin. */
    private boolean isLeftForAnother(ByteBuffer piece) {
      int said = Http2.countSaid(piece, preface);
      int more = said - preface;
      boolean isPreface = said == Http2.PREFACE.length || more == piece.remaining();
      isPreface = isPreface && (preface > 0 || received == 0 || isBetween);
      preface = isPreface && said < Http2.PREFACE.length ? said : 0;
      if (isPreface && preface == 0) {
        move(piece, piece.position() + more);
        // Whoever serves this has something to hold on to before the first request comes.
        plain(ByteBuffer.wrap(Http2.PREFACE));
        speaksHttp = true;
        envelope = new Http2(this);
        return true;
      }
      byte first = piece.get(piece.position());
      if (asked != null && WebSocket.mayBegin(first) && !Arrival.startsRequest(piece)) {
        envelope = asked;
      } else if (isLast && first >= 0 && first < '\t') {
        // No server takes this for a request, so the two have agreed on a protocol of their own. That is a connection for itself,
        // and says nothing about the requests before.
        Connection rest = within();
        envelope = next -> {
          rest.receive(next);
          return true;
        };
      }
      return envelope != null;
    }

    /** Reads a piece as it is. */
    void plain(ByteBuffer piece) {
      while (piece.hasRemaining()) take(piece);
    }

    /** Takes as much of a piece as belongs to one message. */
    private void take(ByteBuffer piece) {
      Arrival message = last.get();
      if (message == null || !message.goesOn(piece)) last = new WeakReference<>(message = begin(null));
      HERE.set(message.here);
      int before = piece.position();
      message.add(piece);
      // The server waits for us, so we never look at the same bytes again.
      if (piece.position() == before) move(piece, piece.limit());
      if (received < FIRST) speaksHttp |= message.isRequest();
      received += piece.position() - before;
      isBetween = message.isWhole();
      isLast = message.isLast();
      asked = message.opensSocket() ? new WebSocket(this, message.head()) : null;
    }

    /** A new message, with the head of the request that it belongs to when it came in an envelope. */
    Arrival begin(byte[] opening) {
      var room = new Room(this, opening);
      keep(room);
      return room.message;
    }
  }

  /** Stands for the connections of Netty that the program opened itself, and for those where we see already what comes in. */
  private static final Connection LEFT_OUT = new Connection(null, null, true);

  private static void keep(Room room) {
    Room before;
    synchronized (LATELY) {
      before = LATELY.getAndSet((int) (count % KEPT), room);
      count++;
    }
    if (before != null) before.leave();
  }

  /** Lets go of every message and every connection. Blank messages take the places, because some thread may still go through them. */
  static void forgetAll() {
    CONNECTIONS.clear();
    WebSocket.forgetAll();
    for (int at = 0; at < KEPT; at++) {
      Room before = LATELY.get(at);
      if (before != null && LATELY.compareAndSet(at, before, new Room(LEFT_OUT, null))) before.leave();
    }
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
      } else if (connection instanceof AsynchronousSocketChannel channel) {
        client = channel.getRemoteAddress();
        own = channel.getLocalAddress();
      }
    } catch (IOException gone) {
      // It is closed already, and nothing will be read from it.
    }
    CONNECTIONS.put(connection, new Connection(client, own, false));
  }

  /**
   * Whether both ends are on this machine. Who connects to an address of his own machine comes from that address. What a
   * service mesh puts in front of a program speaks for others, and shows it by a loopback address of its own, 127.0.0.6.
   */
  static boolean isHere(SocketAddress client, SocketAddress own) {
    if (!(client instanceof InetSocketAddress there)) return client != null; // a file, which only this machine has
    byte[] address = there.getAddress().getAddress();
    return there.getAddress().isLoopbackAddress() && address[address.length - 1] == 1
        || own instanceof InetSocketAddress here && there.getAddress().equals(here.getAddress());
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

  /** A transport of Netty hands on {@code message}, which it just read. */
  static void receivedByNetty(Object pipeline, Object message) {
    Connection connection = CONNECTIONS.get(pipeline);
    if (connection == LEFT_OUT || !(Ask.of(message, "nioBuffer") instanceof ByteBuffer piece)) return;
    if (connection == null) connection = CONNECTIONS.putIfAbsent(pipeline, connectionOfNetty(Ask.of(pipeline, "channel")));
    if (connection != LEFT_OUT) connection.receive(piece);
  }

  private static Connection connectionOfNetty(Object channel) {
    Object parent = Ask.of(channel, "parent");
    Object client = Ask.of(channel, "remoteAddress");
    Object own = Ask.of(channel, "localAddress");
    if (Ask.of(parent, "sslEngine") instanceof SSLEngine engine) {
      // One of the streams of a connection over QUIC. Both sides may open one.
      if (engine.getUseClientMode()) return LEFT_OUT;
      client = Ask.of(parent, "remoteSocketAddress");
      own = Ask.of(parent, "localSocketAddress");
    }
    boolean isWithinTheProgram = client != null && client.getClass().getName().endsWith(".channel.local.LocalAddress");
    if (parent == null || isWithinTheProgram) return LEFT_OUT;
    var connection = new Connection((SocketAddress) client, (SocketAddress) own, true);
    // When it came through a socket of the platform, this thread read it there a moment ago.
    Arrival here = here();
    boolean isKnown = here != null && !here.connection.isOfNetty && Objects.equals(here.connection.client, connection.client);
    return isKnown ? LEFT_OUT : connection;
  }

  /** Whether what comes out of {@code from} was sent by somebody who connected to the program. */
  static boolean hears(Object from) {
    return connectionOf(from) != null;
  }

  static void received(Object from, Filling filling) {
    Connection connection = connectionOf(from);
    if (connection != null) filling.each((buffer, start) -> connection.receive(between(buffer, start, buffer.position())));
  }

  private static Connection connectionOf(Object from) {
    Connection known = CONNECTIONS.get(from);
    if (known != null && (known.client != null || known.hasReceived())) return known;
    if (!(from instanceof SSLEngine engine) || engine.getUseClientMode()) return known;
    // This thread read just now what it decrypts first. Another one may go on with that, and does not know from where it came.
    Arrival encrypted = here();
    Connection found = encrypted == null || !encrypted.connection.secret ? new Connection(null, null, false) : encrypted.connection.within();
    CONNECTIONS.put(engine, found);
    return found;
  }

  /** A stretch of {@code buffer}. The casts are for Java 8, where these methods return something else. */
  private static ByteBuffer between(ByteBuffer buffer, int from, int to) {
    ByteBuffer piece = buffer.duplicate();
    ((Buffer) piece).limit(to);
    ((Buffer) piece).position(from);
    return piece;
  }

  static void move(ByteBuffer piece, int to) {
    ((Buffer) piece).position(to);
  }

  /** Takes the next bytes out of {@code piece}, {@code most} of them when there are so many. */
  static ByteBuffer cut(ByteBuffer piece, long most) {
    int from = piece.position();
    int to = from + (int) Math.min(most, piece.remaining());
    move(piece, to);
    return between(piece, from, to);
  }

  static boolean any() {
    return count > 0;
  }

  static long count() {
    return count;
  }

  static long more() {
    return MORE.get();
  }

  static void saysMore() {
    MORE.incrementAndGet();
  }

  /** The number of the first message that is still kept. */
  static long oldest() {
    return Math.max(count - KEPT, 0);
  }

  /** The messages that are kept, the latest first. */
  static Iterable<Arrival> lately() {
    long last = count;
    return () -> new Iterator<Arrival>() {
      private long at = last;

      @Override
      public boolean hasNext() {
        return at > 0 && at > last - KEPT;
      }

      @Override
      public Arrival next() {
        return kept(--at);
      }
    };
  }

  /** The message that came in as number {@code at}, or the one that took its place. */
  static Arrival kept(long at) {
    return LATELY.get((int) (at % KEPT)).message;
  }

  /** The message with what this thread serves: {@code request} if a servlet container says so, and else what it read last. */
  static Arrival served(Object request) {
    if (!(Ask.of(request, "getRemotePort") instanceof Integer port)) return here();
    return sent(port, Address.plain(Ask.text(request, "getRemoteAddr")), Ask.text(request, "getRequestURI"));
  }

  /** The request for {@code page} that came from {@code port} at {@code address}, or what fits best, or null. */
  private static Arrival sent(int port, String address, String page) {
    Arrival here = here();
    int most = here == null ? 0 : here.fits(port, address, page);
    Arrival best = most == 0 ? null : here;
    for (Arrival message : lately()) {
      if (most == Arrival.FITS) break;
      int fits = message.fits(port, address, page);
      if (fits <= most) continue;
      most = fits;
      best = message;
    }
    return best;
  }

  /** The program's login said who sent {@code request}. Threads that help with it may not be able to ask. */
  static void known(Object request, Caller client) {
    if (any() && served(request) instanceof Arrival message) message.known(client);
  }

  /**
   * This thread, which serves {@code request}, hands something to somebody who cannot say for whom. It writes a file that another
   * thread is going to use, or connects to this machine, where the program itself may answer. It may wait for that, so that
   * nobody can ask it meanwhile.
   */
  static void handsOver(RequestContext request) {
    if (!any() || request.caller() == Caller.LET_IN || Login.caller(ServedRequest.object()) != Caller.LET_IN) return;
    request.setCaller(Caller.LET_IN);
    known(ServedRequest.object(), Caller.LET_IN);
  }

  /** This thread serves no request that we know. When it is at work on what it read last, nobody can say later for whom that was. */
  static void learns() {
    if (here() instanceof Arrival message) message.learn();
  }

  /**
   * The program's login said who sent the request for {@code page}, whatever this thread is busy with.
   *
   * @param caller {@code NOT_KNOWN} when it has looked for him and found nobody
   */
  static void known(InetSocketAddress client, String page, Caller caller) {
    if (!any() || client.getAddress() == null) return;
    String address = Address.plain(client.getAddress().getHostAddress());
    // It says that of one message, and another one may come from the same port.
    if (sent(client.getPort(), address, page) instanceof Arrival message && message.fits(client.getPort(), address, page) >= Arrival.MAY_FIT) {
      if (caller == Caller.NOT_KNOWN) message.unknown();
      else message.known(caller);
    }
  }

  /** The program has answered {@code request}, and its login still knows the client. */
  static void answered(Object request, boolean isAwaited) {
    // Nobody sets anything up by looking at a page. But the program may go on with it, and fetch what it names.
    boolean looks = Ask.text(request, "getMethod").equals("GET");
    boolean opensSocket = looks && opensSocket();
    if (!any() || looks && !isAwaited && !opensSocket && !namesAddress() || !(served(request) instanceof Arrival message)) return;
    Caller client = Login.caller(request);
    // Over HTTP/2 a server in front of this one speaks for many at once.
    message.connection.isLetIn = opensSocket && client == Caller.LET_IN && message.opensSocket();
    if (looks) message.known(client);
    else message.answered(client);
  }

  /** Whether the request that this thread serves opens a WebSocket, and no page of another site made the browser do that. */
  private static boolean opensSocket() {
    Map<String, String> headers = OhMyRaspHooks.currentRequest().headers();
    return "websocket".equalsIgnoreCase(headers.get("upgrade")) && Sent.cause(headers) != Cause.ANOTHER_SITE;
  }

  /** Whether the request that this thread serves names a whole address. Few pages do, so it costs little to ask who wants to see one. */
  private static boolean namesAddress() {
    for (List<String> values : OhMyRaspHooks.currentRequest().parameters().values()) for (String value : values) if (value.contains("://")) return true;
    return false;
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
    return last(message -> message.holds(piece));
  }

  /** What somebody sent lately with an archive in it out of which {@code file} came, or null. */
  static Sent unpacked(File file) {
    if (!haveCode) return null;
    String place = SentFile.place(file);
    return last(message -> message.unpacked(place));
  }

  /** The program is about to put what lies at {@code from} at {@code to}. */
  static void follow(File from, File to) {
    if (!haveCode) return;
    String old = SentFile.place(from);
    String now = SentFile.place(to);
    for (Arrival message : lately()) message.follows(old, now);
  }

  /** An archive in one of them has code in it, and the program unpacked that. */
  static void bringCode() {
    haveCode = true;
  }

  private static Sent last(Predicate<Arrival> fits) {
    for (Arrival message : lately()) {
      if (!fits.test(message)) continue;
      RequestContext serving = OhMyRaspHooks.currentRequest();
      return serving.active() && message == served(ServedRequest.object()) ? Inputs.of(serving) : message;
    }
    return null;
  }

  /**
   * The message that asked for an operation, other than the one with what this thread serves, or null when none did. Of
   * several it is the one that asked for the most, so that nobody hides one behind another. But what the program does for
   * somebody who may ask, nobody else can have stopped by naming it.
   */
  static Sent behind(Observation seen) {
    if (!any()) return null;
    Operation operation = seen.operation();
    boolean isProgram = operation instanceof Evaluate;
    // A program does thousands of things of which nobody outside knows, and this is much less work than to ask each message.
    boolean isNamed = Together.names(operation);
    if (!isNamed && !isProgram) return null;
    Arrival served = served(ServedRequest.object());
    Sent first = null;
    Verdict most = Verdict.NOTHING;
    var asking = new LinkedHashMap<Sent, Verdict>();
    long now = System.nanoTime();
    for (Arrival each : lately()) {
      if (each.age(now) > LATELY_ENDS) continue;
      Sent message = each;
      Verdict asked = !isNamed || each == served ? Verdict.NOTHING : Judge.asked(message, operation, false);
      // People send the processes of an engine or the pages of a site in an archive.
      if (asked.choice() == null && isProgram && each.texts() instanceof SentFile texts) {
        RequestContext serving = OhMyRaspHooks.currentRequest();
        // Only this thread can ask who sent it.
        if (each == served && serving.active()) Inputs.of(serving).caller();
        asked = Judge.asked(message = texts, operation, false);
      }
      if (asked.choice() == null && mayMean(message, operation)) asking.put(message, asked);
      if (asked.choice() == null || isDraft(each, asked, seen)) continue;
      if (first == null || asked.action().compareTo(most.action()) > 0) {
        first = message;
        most = asked;
      }
      asking.put(message, asked);
    }
    if (most.action() != Action.BLOCK) return first;
    asking.keySet().removeIf(message -> asking.get(message).action() != Action.BLOCK && message.caller() != Caller.LET_IN);
    for (Map.Entry<Sent, Verdict> each : asking.entrySet()) {
      if (each.getValue().action() == Action.BLOCK) continue;
      first = notExcused(operation, asking, each.getKey());
      if (first == null) return each.getKey();
    }
    // A job that was set up before the program started runs the script that it had then.
    String blamed = asking.get(first).text();
    return operation.isCode(operation.texts().indexOf(blamed)) && Settings.hold(blamed) ? null : first;
  }

  /**
   * One of those who may not ask for {@code operation} and chose something in it that others did not say, or null when there is
   * none. Then the program does it for the one who sent {@code message}, whom it let in.
   *
   * <p>Whoever names the same file or server as he does, or only the server of a page that somebody asked for, chose nothing, and neither does whoever says a word of its name. Of a
   * script he must have written what stands beside it, too, because somebody may have filled in a place there. People keep a piece
   * of a question under a name, and leave a place open for it in another one, so of a question everybody whom the program let in
   * may have written a piece.
   */
  private static Sent notExcused(Operation operation, Map<Sent, Verdict> asking, Sent message) {
    Verdict question = asking.get(message);
    BiPredicate<String, Part> isExcused = (text, part) -> {
      String piece = text.substring(part.from(), part.to());
      if (operation instanceof Connect && mayMean(message, operation)) return true;
      if (operation instanceof Query) return part.from() >= question.from() && part.from() <= question.to() && isLetIn(asking.keySet(), piece);
      return operation.isCode(operation.texts().indexOf(text)) ? message.index().explains(text, part.from(), part.to()) : message.brought(piece) || message.brought(nameAround(text, part.to()));
    };
    for (Map.Entry<Sent, Verdict> each : asking.entrySet()) {
      if (each.getValue().action() == Action.BLOCK && Judge.asked(each.getKey(), operation, false, isExcused).action() == Action.BLOCK) return each.getKey();
    }
    return null;
  }

  /**
   * Whether somebody may have asked for this although he decided nothing: he says the page that the program asks for, the name of
   * the file, or all that it writes into that.
   */
  private static boolean mayMean(Sent message, Operation operation) {
    if (operation instanceof Connect to) return to.page().indexOf('/') > 0 && message.brought(to.page());
    if (!(operation instanceof UseFile file)) return false;
    String name = nameAround(file.path(), file.path().length());
    return !name.isEmpty() && message.brought(name) || file.content() != null && message.brought(file.content());
  }

  /** The whole name in a path that stands around {@code at}. */
  private static String nameAround(String path, int at) {
    int from = at;
    int to = at;
    while (from > 0 && path.charAt(from - 1) != '/' && path.charAt(from - 1) != '\\') from--;
    while (to < path.length() && path.charAt(to) != '/' && path.charAt(to) != '\\') to++;
    return path.substring(from, to);
  }

  private static boolean isLetIn(Set<Sent> senders, String piece) {
    for (Sent message : senders) if (message.brought(piece) && message.caller() == Caller.LET_IN) return true;
    return false;
  }

  /**
   * Whether {@code message} only holds what a text looked like before: somebody sent all of it later, as people do who change
   * a script and run it again. It is no draft when words of the program stand beside the piece. Then the program put it there.
   */
  private static boolean isDraft(Arrival message, Verdict asked, Observation seen) {
    String text = asked.text();
    if (asked.part().length() == text.length()) return false;
    for (Arrival later : lately()) {
      if (later == message) return false;
      if (!later.brought(text)) continue;
      for (String own : seen.literals()) {
        if (own.trim().indexOf(' ') > 0 && (text.startsWith(own, asked.to()) || text.startsWith(own, asked.from() - own.length()))) return false;
      }
      return true;
    }
    return false;
  }
}
