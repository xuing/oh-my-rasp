package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.channels.NetworkChannel;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * The connections that this program opened to its own machine. Some programs ask themselves for their own pages, for
 * example to have them compiled, and write the addresses as they like. Others talk to a database that runs inside them.
 */
final class OwnConnections {
  static final int KEPT = 1 << 10;

  /**
   * A connection is known by both of its ends. The platform gives out the port at our end again when another connection leads
   * somewhere else, and to anybody on this machine as soon as this one is closed.
   *
   * @param target the port to which it leads
   */
  private record Opened(WeakReference<Object> socket, int target) {
    /** Our end, or null when it is not open. */
    InetSocketAddress end() {
      return endOf(socket.get());
    }
  }

  private static final AtomicReferenceArray<Opened> OPENED = new AtomicReferenceArray<>(KEPT);
  private static final AtomicInteger NEXT = new AtomicInteger();
  private static final long MINUTE = 60_000_000_000L;
  /** The addresses of this machine, and when we asked for them. */
  private static volatile Set<InetAddress> addresses;
  private static volatile long asked;

  private OwnConnections() {}

  /**
   * {@code socket} is about to be connected. It gets its port only then, so we remember the socket, as long as it is open:
   * a client keeps connections and uses them again much later. When all places are taken by open ones, the oldest has to go.
   */
  static void opened(Object socket, InetSocketAddress target) {
    if (target.getAddress() == null || !isThisMachine(target.getAddress())) return;
    int oldest = NEXT.getAndIncrement();
    int tries = 0;
    while (tries < KEPT && isOpen(OPENED.get(Math.floorMod(oldest + tries, KEPT)))) tries++;
    int place = Math.floorMod(oldest + tries, KEPT);
    // What connects a channel of Netty may be a part of it, which does not know when that is closed.
    Object channel = Ask.of(socket, "voidPromise", "channel");
    OPENED.set(place, new Opened(new WeakReference<>(channel == null ? socket : channel), target.getPort()));
  }

  private static boolean isOpen(Opened connection) {
    return connection != null && connection.end() != null;
  }

  /** Whether {@code client}, who connected to {@code ownPort} of this machine, is this program. */
  static boolean has(InetSocketAddress client, int ownPort) {
    return client != null && client.getAddress() != null && has(client.getAddress().getHostAddress(), client.getPort(), ownPort);
  }

  static boolean has(String address, int port, int ownPort) {
    if (port <= 0) return false;
    for (int i = 0; i < KEPT; i++) {
      Opened connection = OPENED.get(i);
      if (connection != null && connection.target == ownPort && connection.end() instanceof InetSocketAddress end && end.getPort() == port
          && Address.plain(end.getAddress().getHostAddress()).equals(Address.plain(address))) return true;
    }
    return false;
  }

  /** Our end of {@code socket}, or null when it is not open. */
  private static InetSocketAddress endOf(Object socket) {
    if (socket instanceof Socket plain) {
      // Somebody may close it meanwhile, and then it has none.
      int port = plain.isConnected() && !plain.isClosed() ? plain.getLocalPort() : -1;
      return port < 0 ? null : new InetSocketAddress(plain.getLocalAddress(), port);
    }
    try {
      // Netty has channels of its own, which still say where they were when they are closed.
      Object own = socket instanceof NetworkChannel channel ? channel.getLocalAddress() : Boolean.TRUE.equals(Ask.of(socket, "isOpen")) ? Ask.of(socket, "localAddress") : null;
      return own instanceof InetSocketAddress end && end.getAddress() != null ? end : null;
    } catch (IOException closed) {
      return null;
    }
  }

  private static boolean isThisMachine(InetAddress target) {
    if (target.isLoopbackAddress() || target.isAnyLocalAddress()) return true;
    long now = System.nanoTime();
    Set<InetAddress> known = addresses;
    if (known == null || now - asked > MINUTE) {
      asked = now;
      addresses = known = ask();
    }
    return known.contains(target);
  }

  private static Set<InetAddress> ask() {
    var found = new HashSet<InetAddress>();
    try {
      for (NetworkInterface each : Collections.list(NetworkInterface.getNetworkInterfaces())) found.addAll(Collections.list(each.getInetAddresses()));
    } catch (IOException | RuntimeException unknown) {
      // The loopback addresses are known without asking.
    }
    return found;
  }
}
