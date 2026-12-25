package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.channels.NetworkChannel;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * The connections that this program opened to its own machine. Some programs ask themselves for their own pages, for
 * example to have them compiled, and write the addresses as they like.
 */
final class OwnConnections {
  private static final int KEPT = 64;
  private static final AtomicReferenceArray<WeakReference<Object>> OPENED = new AtomicReferenceArray<>(KEPT);
  private static final AtomicInteger NEXT = new AtomicInteger();

  private OwnConnections() {}

  /** {@code socket} is about to be connected. It gets its port only then, so we remember the socket. */
  static void opened(Object socket, InetAddress target) {
    if (target != null && (target.isLoopbackAddress() || target.isAnyLocalAddress())) {
      OPENED.set(Math.floorMod(NEXT.getAndIncrement(), KEPT), new WeakReference<>(socket));
    }
  }

  /** Whether the servlet request came in over one of them. */
  static boolean brought(Object request) {
    return Ask.of(request, "getRemoteAddr") instanceof String address && Address.isInside(address)
        && Ask.of(request, "getRemotePort") instanceof Integer port && isPort(port);
  }

  /** Whether {@code client} is the other end of one of them. */
  static boolean has(InetSocketAddress client) {
    return client != null && client.getAddress() != null && client.getAddress().isLoopbackAddress() && isPort(client.getPort());
  }

  private static boolean isPort(int port) {
    if (port <= 0) return false;
    for (int i = 0; i < KEPT; i++) {
      WeakReference<Object> opened = OPENED.get(i);
      if (opened != null && portOf(opened.get()) == port) return true;
    }
    return false;
  }

  private static int portOf(Object socket) {
    if (socket instanceof Socket plain) return plain.isClosed() ? -1 : plain.getLocalPort();
    try {
      return socket instanceof NetworkChannel channel && channel.getLocalAddress() instanceof InetSocketAddress local ? local.getPort() : -1;
    } catch (IOException closed) {
      return -1;
    }
  }
}
