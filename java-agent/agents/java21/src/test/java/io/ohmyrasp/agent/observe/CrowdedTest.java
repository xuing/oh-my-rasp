package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.model.RequestContext;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

/** Many clients and many threads at once: that nothing gets lost between them, and what the recorder of messages takes for it. */
class CrowdedTest {

  private interface Work {
    void of(int thread) throws Exception;
  }

  private static void atOnce(int threads, Work work) throws Exception {
    try (var pool = Executors.newFixedThreadPool(threads)) {
      var ready = new CountDownLatch(threads);
      var all = new ArrayList<Future<?>>();
      for (int i = 0; i < threads; i++) {
        int thread = i;
        all.add(pool.submit(() -> {
          ready.countDown();
          ready.await();
          work.of(thread);
          return null;
        }));
      }
      for (Future<?> each : all) each.get(1, TimeUnit.MINUTES);
    }
  }

  /** The end at the server of a connection from outside. */
  private static class Accepted extends Socket {
    private final InetSocketAddress client;

    Accepted(String address, int port) {
      client = new InetSocketAddress(address, port);
      Arrivals.accepted(this);
    }

    @Override
    public SocketAddress getRemoteSocketAddress() {
      return client;
    }

    @Override
    public SocketAddress getLocalSocketAddress() {
      return new InetSocketAddress("192.0.2.1", 80);
    }

    void receives(byte[] bytes) {
      Arrivals.received(this, bytes, 0, bytes.length);
    }

    void receives(String text) {
      receives(text.getBytes(StandardCharsets.UTF_8));
    }
  }

  /** Who asked for the operation, when a thread that serves nobody does it. */
  private static Sent behind(Operation operation) {
    Arrivals.goOn(null);
    return Arrivals.behind(new Live(operation, RequestContext.empty(), null));
  }

  /** A glance tells whether somebody named a place. For a program that starts everything has to be taken apart. */
  private static Operation asked(int number) {
    String name = "asked-" + number;
    return number % 2 == 0 ? new Load("ldap://" + name + "/a", false) : new Start(List.of("/srv/tools/" + name), List.of(), null);
  }

  @Test
  void threadsThatAskAtTheSameTimeShareOneIndex() throws Exception {
    int before = Together.inUse().number;
    String news = "text=" + "a new day in the shop ".repeat(400);
    atOnce(8, thread -> {
      var client = new Accepted("192.0.2.7", 5000 + thread);
      for (int i = 0; i < 100; i++) {
        if (thread == 0) client.receives("POST /news HTTP/1.1\r\nContent-Length: " + news.length() + "\r\n\r\n" + news);
        assertNull(behind(new Start(List.of("/opt/of-the-program-" + i), List.of(), null)));
      }
    });
    int made = Together.inUse().number - before;
    assertTrue(made <= 1, made + " were made");
  }

  /** While more of it may come a message stands beside the others. Then it goes among them, and is in one of the two places all the time. */
  @Test
  void aMessageIsSeenAllTheTime() throws Exception {
    var isOver = new AtomicBoolean();
    atOnce(4, thread -> {
      for (int i = 0; thread > 0 && !isOver.get(); i++) behind(asked(-1 - i % 2));
      if (thread > 0) return;
      try {
        var client = new Accepted("192.0.2.7", 5000);
        for (int i = 0; i < 600; i++) {
          Operation asked = asked(i);
          client.receives("POST /do?what=" + asked.texts().get(0) + " HTTP/1.1\r\nContent-Length: 2\r\n\r\na");
          Sent early = behind(asked);
          client.receives("b");
          Sent late = behind(asked);
          assertTrue(early != null && late != null, asked + (early == null ? " while more may come" : " when all is there"));
        }
      } finally {
        isOver.set(true);
      }
    });
  }

  /** A client may send many requests without waiting for the answers, and then a server reads them all at once. */
  @Test
  void aRequestTakesNoMoreRoomThanItIsLong() {
    String request = "GET /news?day=" + "1".repeat((int) (Arrivals.BUDGET >> 19)) + " HTTP/1.1\r\n\r\n";
    new Accepted("192.0.2.7", 5000).receives(request.repeat(Arrivals.KEPT));

    String body = "text=" + "a".repeat(100_000) + "&name=ldap://directory.example/a";
    new Accepted("192.0.2.8", 5000).receives("POST /lookup HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + body.length() + "\r\n\r\n" + body);
    assertTrue(Arrivals.here().index().inputs().stream().anyMatch(input -> input.text().equals("ldap://directory.example/a")));
  }

  /** Somebody sends a long file, and meanwhile the program works for others. What is not kept is no reason to look at the rest again. */
  @Test
  void aLongFileIsNotLookedAtAgainForEachPiece() {
    var client = new Accepted("192.0.2.7", 5000);
    client.receives("POST /files HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: 9000000\r\n\r\nfor stock-a.example ");
    Arrival file = Arrivals.here();
    Glance first = file.glance(Glance.For.WORDS);
    assertTrue(first.mayName("stock-a.example"));
    client.receives("and stock-b.example ");
    assertTrue(file.glance(Glance.For.WORDS).mayName("stock-b.example"));
    client.receives(new byte[Arrival.MOST]);
    Glance all = file.glance(Glance.For.WORDS);
    client.receives(new byte[1 << 16]);
    assertSame(all, file.glance(Glance.For.WORDS));
    assertSame(file, Arrivals.here());
    assertTrue(file.isCut() || !file.isWhole());
  }

  private static byte[] frame(int kind, int flags, int stream, int... content) {
    byte[] frame = new byte[9 + content.length];
    frame[2] = (byte) content.length;
    frame[3] = (byte) kind;
    frame[4] = (byte) flags;
    frame[8] = (byte) stream;
    for (int i = 0; i < content.length; i++) frame[9 + i] = (byte) content[i];
    return frame;
  }

  /** Over HTTP/2 the headers of the next request may come while the program answers the last one. */
  @Test
  void whatTheLoginSaysIsAboutTheRequestThatIsAnswered() {
    var client = new Accepted("192.0.2.7", 5000);
    client.receives(Http2.PREFACE);
    client.receives(frame(1, 5, 1, 0x82, 0x86, 4, 5, '/', 'j', 'o', 'b', 's'));
    Arrival jobs = Arrivals.here();
    assertEquals("/jobs", jobs.context().uri());
    client.receives(frame(1, 0, 3, 0x82, 0x86, 4));
    assertNotSame(jobs, Arrivals.here());

    Arrivals.goOn(null);
    Arrivals.known(client.client, "/jobs", Caller.LET_IN);
    assertEquals(Caller.LET_IN, jobs.caller());
  }

  /** What a program puts around its sockets may have locks, and whoever holds one may be about to read from the same connection. */
  @Test
  void theProgramsSocketsAreNotAskedUnderOurLock() throws Exception {
    var server = new Accepted("127.0.0.1", 5000);
    var isStuck = new AtomicBoolean();
    OwnConnections.opened(new Socket() {
      @Override
      public boolean isConnected() {
        if (!Thread.currentThread().getName().equals("the first to read")) return true;
        var another = new Thread(() -> server.receives("b"));
        another.setDaemon(true);
        another.start();
        try {
          another.join(3_000);
        } catch (InterruptedException stop) {
          Thread.currentThread().interrupt();
        }
        isStuck.set(another.isAlive());
        return true;
      }
    }, new InetSocketAddress("127.0.0.1", 80));

    var first = new Thread(() -> server.receives("a"), "the first to read");
    first.start();
    first.join(20_000);
    assertFalse(isStuck.get());
  }
}
