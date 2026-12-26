package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.util.ArrayList;
import org.junit.jupiter.api.Test;

class OwnConnectionsTest {
  private static final InetSocketAddress DATABASE = new InetSocketAddress("127.0.0.1", 5432);

  /** A channel that goes past the platform, as Netty has them. It remembers where it was. */
  public static final class Channel {
    private final InetSocketAddress own;
    private boolean closed;

    Channel(int port) {
      own = new InetSocketAddress("127.0.0.1", port);
    }

    public boolean isOpen() {
      return !closed;
    }

    public SocketAddress localAddress() {
      return own;
    }

    /** The answer that nobody waits for. It leads to the channel. */
    public Promise voidPromise() {
      return new Promise(this);
    }
  }

  public record Promise(Channel channel) {}

  /** What connects a channel for io_uring. */
  public record Part(Channel channel) {
    public SocketAddress localAddress() {
      return channel.localAddress();
    }

    public Promise voidPromise() {
      return channel.voidPromise();
    }
  }

  @Test
  void aPortBelongsToTheProgramOnlyWhileItsConnectionIsOpen() {
    var alone = new Channel(41001);
    var connected = new Channel(41002);
    OwnConnections.opened(alone, DATABASE);
    OwnConnections.opened(new Part(connected), DATABASE);
    assertTrue(OwnConnections.has(alone.own, 5432));
    assertTrue(OwnConnections.has(connected.own, 5432));
    alone.closed = true;
    connected.closed = true;
    assertFalse(OwnConnections.has(alone.own, 5432));
    assertFalse(OwnConnections.has(connected.own, 5432));
  }

  /** The client of a program keeps connections in a pool, also those that the other end has closed long ago. */
  @Test
  void theNewestConnectionsAreKnownHoweverManyAreOpen() {
    var pool = new ArrayList<Channel>();
    for (int i = 0; i < 2 * OwnConnections.KEPT; i++) {
      pool.add(new Channel(10_000 + i));
      OwnConnections.opened(pool.get(i), DATABASE);
    }
    var asks = new Channel(42001);
    OwnConnections.opened(asks, DATABASE);
    pool.add(asks);
    for (int i = 0; i < 100; i++) {
      pool.add(new Channel(43_000 + i));
      OwnConnections.opened(pool.get(pool.size() - 1), DATABASE);
    }
    assertTrue(OwnConnections.has(asks.own, 5432));
    for (Channel each : pool) each.closed = true;
    assertFalse(OwnConnections.has(asks.own, 5432));
  }

  /** The platform lets two connections begin at the same port when they lead to different ones. */
  @Test
  void whoComesFromThePortOfAnotherConnectionIsSomebodyElse() throws Exception {
    try (var database = new ServerSocket(0); var client = new Socket()) {
      var target = new InetSocketAddress("127.0.0.1", database.getLocalPort());
      OwnConnections.opened(client, target);
      client.connect(target);
      var own = (InetSocketAddress) client.getLocalSocketAddress();
      assertTrue(OwnConnections.has(own, target.getPort()));
      assertFalse(OwnConnections.has(own, 8080));
      assertFalse(OwnConnections.has(new InetSocketAddress("127.0.0.2", own.getPort()), target.getPort()));
    }
  }
}
