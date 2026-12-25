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
  private static final int KEPT = 256;
  private static final AtomicReferenceArray<WeakReference<Object>> OPENED = new AtomicReferenceArray<>(KEPT);
  private static final AtomicInteger NEXT = new AtomicInteger();
  private static final long MINUTE = 60_000_000_000L;
  /** The addresses of this machine, and when we asked for them. */
  private static volatile Set<InetAddress> addresses;
  private static volatile long asked;

  private OwnConnections() {}

  /**
   * {@code socket} is about to be connected. It gets its port only then, so we remember the socket, as long as it is open:
   * a client keeps connections and uses them again much later.
   */
  static void opened(Object socket, InetAddress target) {
    if (target == null || !isThisMachine(target)) return;
    int place = Math.floorMod(NEXT.getAndIncrement(), KEPT);
    for (int tries = 1; tries < KEPT && isOpen(OPENED.get(place)); tries++) place = Math.floorMod(NEXT.getAndIncrement(), KEPT);
    OPENED.set(place, new WeakReference<>(socket));
  }

  private static boolean isOpen(WeakReference<Object> opened) {
    return opened != null && endOf(opened.get()) != null;
  }

  /** Whether the servlet request came in over one of them. */
  static boolean brought(Object request) {
    return Ask.of(request, "getRemoteAddr") instanceof String address && Ask.of(request, "getRemotePort") instanceof Integer port
        && isOtherEnd(address, port);
  }

  /** Whether {@code client} is the other end of one of them. */
  static boolean has(InetSocketAddress client) {
    return client != null && client.getAddress() != null && isOtherEnd(client.getAddress().getHostAddress(), client.getPort());
  }

  private static boolean isOtherEnd(String address, int port) {
    if (port <= 0) return false;
    for (int i = 0; i < KEPT; i++) {
      WeakReference<Object> opened = OPENED.get(i);
      if (opened != null && endOf(opened.get()) instanceof InetSocketAddress end && end.getPort() == port
          && Address.plain(end.getAddress().getHostAddress()).equals(Address.plain(address))) return true;
    }
    return false;
  }

  /** Our end of {@code socket}, or null when it is not connected. */
  private static InetSocketAddress endOf(Object socket) {
    if (socket instanceof Socket plain) {
      return plain.isConnected() && !plain.isClosed() ? new InetSocketAddress(plain.getLocalAddress(), plain.getLocalPort()) : null;
    }
    try {
      // Netty has channels of its own.
      Object own = socket instanceof NetworkChannel channel ? channel.getLocalAddress() : Ask.of(socket, "localAddress");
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
