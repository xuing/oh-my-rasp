package io.ohmyrasp.agent.hookmiss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.ohmyrasp.agent.util.ThreadMark;
import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

/**
 * When and on which thread the hook-miss worker runs: never created on the thread that reports a miss (a
 * class-loading thread), created once on the thread that commits the start, without the inheritable thread-locals of
 * that thread; and a stopped report takes no more misses, drops what is queued and writes nothing of a line in
 * progress.
 */
final class HookMissLifecycleTest {
  private static final HookExpectations TABLE = HookExpectations.parse("U a/B report m()V\nU a/C report m()V\n");

  @AfterEach
  void stop() {
    HookMisses.stop();
  }

  @Test
  void aMissIsQueuedWithoutAThreadUntilTheStartCommitsAndTheWorkerIsCreatedOnce() throws Exception {
    Recorder recorder = new Recorder();
    HookMisses.startHeld(TABLE, recorder);
    int threadsBefore = workerThreads();

    miss("a/B", null);
    assertNull(HookMisses.workerThread(), "reporting a miss created the worker");
    assertEquals(threadsBefore, workerThreads(), "reporting a miss created a thread");
    assertTrue(recorder.lines.isEmpty(), "a held report wrote a line");

    HookMisses.release();
    Thread worker = HookMisses.workerThread();
    assertNotNull(worker, "the commit did not create the worker");
    assertTrue(HookMisses.awaitIdle(5000), "the worker did not write the queued miss");
    assertEquals(1, recorder.lines.size());

    miss("a/C", null);
    assertTrue(HookMisses.awaitIdle(5000));
    assertEquals(2, recorder.lines.size());
    assertSame(worker, HookMisses.workerThread(), "a later miss got a new worker");
    assertTrue(worker.isAlive() && worker.isDaemon());
    assertNull(worker.getContextClassLoader());
  }

  /**
   * The host daemon tells by the name of the worker whether the agent runs in a JVM and checks anything. An older
   * JDK 8 gives the system no thread names, so the worker writes its own.
   */
  @Test
  void theWorkerHasTheNameThatTheDaemonLooksFor() throws Exception {
    final Path name = Paths.get("/proc/thread-self/comm");
    assumeTrue(Files.exists(name), "only Linux has it");
    final List<String> read = new ArrayList<String>();
    Thread nameless = new Thread("java") {
      @Override public void run() {
        try {
          HookMisses.showName(HookMisses.RUNNING, new Recorder());
          read.addAll(Files.readAllLines(name));
        } catch (IOException failure) {
          read.add(failure.toString());
        }
      }
    };
    nameless.start();
    nameless.join(5000);
    assertEquals(Collections.singletonList(HookMisses.RUNNING), read);
    // join() can return a moment before the system has removed the thread and its name.
    assertShown();

    Recorder recorder = new Recorder();
    HookMisses.startHeld(TABLE, recorder);
    assertEquals(Collections.emptyList(), marks(), "shown before the start committed");
    HookMisses.release();
    assertShown(HookMisses.RUNNING);
    HookMisses.show(false);
    assertShown(HookMisses.SWITCHED_OFF);
    HookMisses.show(true);
    assertShown(HookMisses.RUNNING);
    miss("a/B", null);
    assertTrue(HookMisses.awaitIdle(5000));
    assertEquals(1, recorder.lines.size());
    HookMisses.close();
    assertShown();
  }

  /** Waits until the agent's marks among the threads of this JVM are these. */
  private static void assertShown(String... names) throws Exception {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (!marks().equals(Arrays.asList(names)) && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertEquals(Arrays.asList(names), marks());
  }

  private static List<String> marks() throws IOException {
    List<String> names = shown();
    names.retainAll(Arrays.asList(HookMisses.RUNNING, HookMisses.SWITCHED_OFF));
    return names;
  }

  /** The names of this JVM's threads as another process sees them. */
  private static List<String> shown() throws IOException {
    List<String> names = new ArrayList<String>();
    for (File task : new File("/proc/self/task").listFiles()) {
      try {
        names.addAll(Files.readAllLines(new File(task, "comm").toPath()));
      } catch (IOException ended) {
        // The thread is gone.
      }
    }
    return names;
  }

  /** The worker does not run an application's childValue, nor keep the value it would have inherited (JDK 9+). */
  @Test
  void theWorkerInheritsNoInheritableThreadLocal() throws Exception {
    final AtomicInteger childValues = new AtomicInteger();
    InheritableThreadLocal<Object> application = new InheritableThreadLocal<Object>() {
      @Override protected Object childValue(Object parent) {
        childValues.incrementAndGet();
        return parent;
      }
    };
    application.set(new Object());
    final Object[] seen = {"not run"};
    final CountDownLatch written = new CountDownLatch(1);
    HookMisses.startHeld(TABLE, new Recorder() {
      @Override public void write(String diagnostic, String fields) {
        seen[0] = application.get();
        written.countDown();
      }
    });
    miss("a/B", null);
    try {
      HookMisses.release();
    } finally {
      application.remove();
    }
    assertTrue(written.await(5, TimeUnit.SECONDS));
    assertEquals(0, childValues.get(), "creating the worker ran the application's childValue");
    assertNull(seen[0], "the worker inherited the application's value");
  }

  @Test
  void stopEndsTheWorkerDropsTheQueueAndTakesNoMoreMisses() throws Exception {
    Recorder recorder = new Recorder();
    HookMisses.startHeld(TABLE, recorder);
    HookMisses.release();
    Thread worker = HookMisses.workerThread();

    HookMisses.stop();
    worker.join(5000);
    assertFalse(worker.isAlive(), "stop left the worker running");
    assertNull(HookMisses.table());
    miss("a/B", null);
    assertTrue(recorder.lines.isEmpty());
  }

  /** A failed start: what classes loaded during it reported is dropped, and no worker is ever created. */
  @Test
  void aHeldReportThatIsStoppedNeverCreatesAWorker() {
    Recorder recorder = new Recorder();
    HookMisses.startHeld(TABLE, recorder);
    miss("a/B", null);
    HookMisses.stop();
    HookMisses.release();
    assertNull(HookMisses.workerThread());
    assertTrue(recorder.lines.isEmpty());
  }

  /**
   * The worker is reading the manifest version of the JAR a miss came from (inside the sink's own-I/O mark, the one
   * step of a line left to the worker now that the class-loading thread copies the methods and the location) when
   * the report is stopped, and the stop does not wait for it beyond its bound: the line it was building is not
   * written once it goes on.
   */
  @Test
  void aLineInProgressWhenTheReportStopsIsNotWritten() throws Exception {
    final CountDownLatch inManifestRead = new CountDownLatch(1);
    final CountDownLatch goOn = new CountDownLatch(1);
    final Thread[] reader = new Thread[1];
    Recorder recorder = new Recorder() {
      @Override public ThreadMark enterOwnIo() {
        reader[0] = Thread.currentThread();
        inManifestRead.countDown();
        awaitUninterruptibly(goOn);
        return null;
      }
    };
    HookMisses.startHeld(TABLE, recorder);
    miss("a/B", new ProtectionDomain(new CodeSource(new URL("file:/nonexistent/library-1.0.jar"),
        (Certificate[]) null), null));
    assertEquals(1, inManifestRead.getCount(), "the class-loading thread read the JAR: it only copies strings");
    HookMisses.release();
    Thread worker = HookMisses.workerThread();
    assertTrue(inManifestRead.await(5, TimeUnit.SECONDS), "the worker did not reach the manifest read");
    assertSame(worker, reader[0], "the manifest was read on another thread than the worker");

    long began = System.nanoTime();
    HookMisses.stop();
    assertTrue(System.nanoTime() - began < TimeUnit.SECONDS.toNanos(3), "stop waited for the stuck worker");
    goOn.countDown();
    worker.join(5000);
    assertFalse(worker.isAlive());
    assertTrue(recorder.lines.isEmpty(), "a stopped report wrote the line it was building: " + recorder.lines);
  }

  @Test
  void awaitIdleReturnsAtOnceForAHeldOrStoppedReport() {
    HookMisses.startHeld(TABLE, new Recorder());
    miss("a/B", null);
    long began = System.nanoTime();
    assertTrue(HookMisses.awaitIdle(5000), "a held report has nothing it will write");
    HookMisses.stop();
    assertTrue(HookMisses.awaitIdle(5000));
    assertTrue(System.nanoTime() - began < TimeUnit.SECONDS.toNanos(1));
  }

  /**
   * A worker of an earlier start that comes back from its writer late, after a new start, cannot end the new start's
   * work: what the new worker is writing still counts at JVM exit. (Until this round one busy flag served every
   * generation, and the old worker's return cleared it, so the exit wait returned while the new line was in progress.)
   */
  @Test
  void anOldWorkerEndingLateLeavesTheNewStartsLineInProgress() throws Exception {
    final CountDownLatch firstWriting = new CountDownLatch(1);
    final CountDownLatch firstGoOn = new CountDownLatch(1);
    final CountDownLatch secondWriting = new CountDownLatch(1);
    final CountDownLatch secondGoOn = new CountDownLatch(1);
    HookMisses.startHeld(TABLE, new Recorder() {
      @Override public void write(String diagnostic, String fields) {
        firstWriting.countDown();
        awaitUninterruptibly(firstGoOn);
      }
    });
    miss("a/B", null);
    HookMisses.release();
    Thread first = HookMisses.workerThread();
    assertTrue(firstWriting.await(5, TimeUnit.SECONDS), "the first worker never wrote");

    HookMisses.startHeld(TABLE, new Recorder() {
      @Override public void write(String diagnostic, String fields) {
        secondWriting.countDown();
        awaitUninterruptibly(secondGoOn);
      }
    });
    miss("a/B", null);
    HookMisses.release();
    try {
      assertTrue(secondWriting.await(5, TimeUnit.SECONDS), "the second worker never wrote");
      firstGoOn.countDown();
      first.join(5000);
      assertFalse(first.isAlive(), "the first worker did not end");
      assertFalse(HookMisses.awaitIdle(200), "the exit wait returned while the new start's line was being written");
    } finally {
      firstGoOn.countDown();
      secondGoOn.countDown();
    }
    assertTrue(HookMisses.awaitIdle(5000));
  }

  /** After close, at JVM exit: no miss is taken, the worker ends, and nothing more is written. */
  @Test
  void afterCloseNoMissIsTakenAndNothingIsWritten() throws Exception {
    Recorder recorder = new Recorder();
    HookMisses.startHeld(TABLE, recorder);
    HookMisses.release();
    Thread worker = HookMisses.workerThread();
    assertNotNull(worker);
    assertTrue(worker.isAlive(), "release returned before the worker started");

    HookMisses.close();
    miss("a/C", null);

    worker.join(5000);
    assertFalse(worker.isAlive(), "the worker did not end after close");
    assertNull(HookMisses.table());
    assertNull(HookMisses.workerThread());
    assertTrue(recorder.lines.isEmpty(), recorder.lines.toString());
  }

  /** Close does not wait for a worker stuck in its writer, and that worker writes nothing more once it comes back. */
  @Test
  void closeDoesNotWaitForAWorkerStuckInItsWriter() throws Exception {
    final CountDownLatch writing = new CountDownLatch(1);
    final CountDownLatch goOn = new CountDownLatch(1);
    final AtomicInteger written = new AtomicInteger();
    HookMisses.startHeld(TABLE, new Recorder() {
      @Override public void write(String diagnostic, String fields) {
        writing.countDown();
        awaitUninterruptibly(goOn);
        written.incrementAndGet();
      }
    });
    miss("a/B", null);
    miss("a/C", null);
    HookMisses.release();
    Thread worker = HookMisses.workerThread();
    assertTrue(writing.await(5, TimeUnit.SECONDS));
    long began = System.nanoTime();
    HookMisses.close();
    assertTrue(System.nanoTime() - began < TimeUnit.MILLISECONDS.toNanos(500), "close waited for the worker");
    goOn.countDown();
    worker.join(5000);
    assertFalse(worker.isAlive());
    assertEquals(1, written.get(), "the line queued behind the stuck one was written after close");
  }

  private static void miss(String className, ProtectionDomain domain) {
    HookMisses.miss(TABLE.forClass(className)[0], plainClass(className), domain, HookMisses.NO_AGENT_CALL, null);
  }

  private static int workerThreads() {
    int count = 0;
    for (Thread thread : Thread.getAllStackTraces().keySet()) {
      if (thread.isAlive() && thread.getName().equals(HookMisses.RUNNING)) {
        count++;
      }
    }
    return count;
  }

  private static void awaitUninterruptibly(CountDownLatch latch) {
    boolean interrupted = false;
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException e) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  /** A class with a method {@code m()V} and no call into the agent. */
  private static byte[] plainClass(String name) {
    ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, name, null, "java/lang/Object", null);
    writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "m", "()V", null, null).visitEnd();
    writer.visitEnd();
    return writer.toByteArray();
  }

  private static class Recorder implements HookMissSink {
    final List<String> lines = Collections.synchronizedList(new ArrayList<String>());

    @Override public void write(String diagnostic, String fields) {
      lines.add(diagnostic + " " + fields);
    }

    @Override public ThreadMark enterOwnIo() {
      return null;
    }

    @Override public void exitOwnIo(ThreadMark entered) {}
  }
}
