package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.util.WeakOwners;
import java.io.UnsupportedEncodingException;
import java.lang.ref.WeakReference;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.channels.NetworkChannel;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;

/**
 * Servers that send the program on to another one. A client that follows opens the next connection by itself, to a place that
 * neither the program nor the request ever named. Only the answer of the first server shows who did. So we read the beginning of
 * what comes in on the connections that the program opened, whichever client that is for, and look whether it then goes there.
 * A program that only hands such an answer on, as a proxy does, does not.
 */
final class Redirects {
  private static final int KEPT = 64;
  /** Work without a request has nothing else that shows what belongs together. */
  private static final long SOON = TimeUnit.MINUTES.toNanos(1);

  /** By what the program reads from: a socket, a stream of it, a pipeline of Netty, or what decrypts. */
  private static final WeakOwners<Incoming> OPENED = new WeakOwners<>();
  private static final AtomicReferenceArray<Place> NAMED = new AtomicReferenceArray<>(KEPT);
  private static final AtomicInteger NEXT = new AtomicInteger();

  private Redirects() {}

  /**
   * Where the server {@code by} sent the program to. The port is 0 when it did not say.
   *
   * @param addresses what the program found for the host since then. Some clients connect to an address without its name
   */
  private record Place(String host, int port, String by, String client, WeakReference<RequestContext> request, long thread, long when, Set<String> addresses) {
    boolean isMeant(String host, String address, int port) {
      return (this.port == 0 || this.port == port) && (this.host.equals(Address.plain(host)) || address != null && addresses.contains(address));
    }

    /**
     * Whether the connection that {@code client} opens now belongs to the same work. In a request that is all that is done for it.
     * Clients that do not wait have threads of their own, and the next one may go on.
     */
    boolean isFollowedBy(String client, RequestContext request) {
      RequestContext before = this.request.get();
      if (request.active() || before != null && before.active()) return before == request;
      return System.nanoTime() - when < SOON && (thread == Thread.currentThread().getId() || this.client.equals(client));
    }
  }

  /** The program connects {@code socket} to {@code server}. */
  static void opened(Object socket, String server) {
    String client = socket.getClass().getName();
    OPENED.put(socket, new Incoming(client, server));
    if (socket instanceof Socket || socket instanceof NetworkChannel) return;
    // Netty has channels of its own, and tells us what they read where it hands that on.
    Object pipeline = Ask.of(socket, "pipeline");
    if (pipeline != null) OPENED.put(pipeline, new Incoming(client, server));
  }

  /** The program reads from {@code socket} through {@code stream}. An encrypted connection has two of them. */
  static void openedStream(Object stream, Object socket) {
    if (stream == null || socket == null) return;
    Incoming opened = OPENED.get(socket);
    if (opened != null) OPENED.putIfAbsent(stream, opened.within());
    // This one was put around a socket that is connected already. What it reads there says which.
    else if (socket instanceof SSLSocket secure && secure.getUseClientMode()) OPENED.putIfAbsent(stream, Incoming.decrypted());
  }

  /** Whether {@code from} hands out what comes in on a connection that the program opened. */
  private static boolean reads(Object from) {
    if (OPENED.get(from) != null) return true;
    if (!(from instanceof SSLEngine engine) || !engine.getUseClientMode() || !Incoming.isEncrypted()) return false;
    OPENED.put(from, Incoming.decrypted());
    return true;
  }

  /** Where the buffers stand that the program is about to read into, or null when it does not matter. */
  static int[] positions(Object from, ByteBuffer[] buffers, int offset, int length) {
    if (buffers == null || offset < 0 || length < 0 || offset > buffers.length - length || !reads(from)) return null;
    int[] positions = new int[length];
    for (int i = 0; i < length; i++) positions[i] = buffers[offset + i] == null ? 0 : buffers[offset + i].position();
    return positions;
  }

  static void read(Object from, ByteBuffer[] buffers, int offset, int[] positions) {
    Incoming opened = OPENED.get(from);
    if (opened == null) return;
    for (int i = 0; i < positions.length; i++) {
      ByteBuffer buffer = buffers[offset + i];
      if (buffer != null) opened.read(buffer, positions[i], buffer.position());
    }
  }

  static void read(Object from, byte[] buffer, int offset, int count) {
    Incoming opened = OPENED.get(from);
    if (opened != null) opened.read(ByteBuffer.wrap(buffer), offset, offset + count);
  }

  /** {@code count} bytes stand in front of the position of {@code buffer}. */
  static void read(Object from, ByteBuffer buffer, int count) {
    Incoming opened = OPENED.get(from);
    if (opened != null) opened.read(buffer, buffer.position() - count, buffer.position());
  }

  static void readByNetty(Object pipeline, Object message) {
    Incoming opened = OPENED.get(pipeline);
    if (opened != null && Ask.of(message, "nioBuffer") instanceof ByteBuffer piece) opened.read(piece, piece.position(), piece.limit());
  }

  /** The answer of {@code server} says to go on to {@code place}. One without a host is on the same server. */
  static void named(String place, String server, String client) {
    int from = place.indexOf("//") + 2;
    if (from < 2 || from > 2 && place.charAt(from - 3) != ':') return;
    int to = from;
    while (to < place.length() && "/?#\\".indexOf(place.charAt(to)) < 0) to++;
    from = Math.max(from, place.lastIndexOf('@', to - 1) + 1);
    int colon = place.lastIndexOf(':', to - 1);
    boolean saysPort = colon >= from && colon > place.lastIndexOf(']', to - 1);
    String host = place.substring(from, saysPort ? colon : to);
    int port = place.regionMatches(true, 0, "https:", 0, 6) ? 443 : place.regionMatches(true, 0, "http:", 0, 5) ? 80 : 0;
    try {
      if (saysPort && colon + 1 < to) port = Integer.parseInt(place.substring(colon + 1, to));
      // Some clients take a host like this and others do not.
      if (host.indexOf('%') >= 0) host = URLDecoder.decode(host, "UTF-8");
    } catch (IllegalArgumentException | UnsupportedEncodingException wrong) {
      return;
    }
    NAMED.set(Math.floorMod(NEXT.getAndIncrement(), KEPT),
        new Place(Address.plain(host), port, server, client, new WeakReference<>(OhMyRaspHooks.currentRequest()), Thread.currentThread().getId(), System.nanoTime(),
            ConcurrentHashMap.newKeySet()));
  }

  /** The program looked for {@code host}. */
  static void found(String host, InetAddress[] found) {
    if (NEXT.get() == 0) return;
    String name = Address.plain(host);
    for (int i = 0; i < KEPT; i++) {
      Place named = NAMED.get(i);
      if (named != null && named.host.equals(name)) for (InetAddress each : found) named.addresses.add(each.getHostAddress());
    }
  }

  /** The server that sent the program to the place where {@code socket} is about to be connected, or null. */
  static String senderTo(String host, String address, int port, Object socket, RequestContext request) {
    for (int i = 0; i < KEPT; i++) {
      Place named = NAMED.get(i);
      if (named != null && named.isMeant(host, address, port) && named.isFollowedBy(socket.getClass().getName(), request)) return named.by;
    }
    return null;
  }
}
