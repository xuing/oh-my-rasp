package io.ohmyrasp.agent.hookmiss;

import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * The run-time hook-miss report: one diagnostic line per (hook unit, class) per JVM when a unit that is meant to
 * instrument a loaded library class did not, so a library release that renamed or changed a hooked method is
 * reported where it runs instead of passing silently.
 *
 * <p>What counts as a miss is decided by the transformer, after its own work is done: a class of the
 * {@link HookExpectations} table that the unit selects went through the unit and none of the methods the unit is
 * recorded instrumenting there calls the agent methods the unit is recorded adding ({@link AgentCalls}). It calls
 * {@link #miss} on the class-loading thread, where it copies a few bounded strings out of the class and its code
 * source (the methods with the names the unit looks for, the location), marks the pair, queues it and wakes the
 * worker: no I/O, no thread created, no lock the writer holds across I/O, no class of the agent loaded for the
 * first time (the start preloads every class here), and nothing kept that refers to the class's
 * loader. The worker thread is created once per start, on the start's own thread, when the start commits
 * ({@link #release}; {@link #start} for a report that is not held), and waits for work from then on: it reads the
 * {@code Implementation-Version} of a plain JAR (marked as the agent's own I/O, bounded by the JAR's and the
 * manifest's size) and writes the diagnostic line through the {@link HookMissSink}, which has its own bounded path
 * and never uses the detections' queue. Anything the worker's sink throws drops its line and is counted
 * ({@link #sinkFailures}).
 *
 * <p>Each start and each {@link #stop} begins a new generation. A worker serves one generation: when the report is
 * stopped or started again it ends without taking more work, and a line it is still building is dropped before it
 * reaches the sink, so a stopped report writes nothing more. At JVM exit the event writer calls {@link #awaitIdle}
 * and then {@link #close} before it drains its own queue, so a line in progress gets a bounded time to reach it
 * and nothing reaches it afterwards.
 *
 * <p>A failure of the agent itself ({@link #failed}) goes the same way, because it leaves a call unchecked as well.
 *
 * <p>At most {@link #LIMIT} lines per JVM, then one {@code hook_miss_suppressed} line and nothing more, charged when
 * a miss is queued: the table holds a few hundred pairs, a library release that breaks a hook usually breaks one to
 * a few classes, and the cap keeps a JVM that runs many such libraries to a few dozen lines (each a few hundred
 * bytes to about 2 KiB) and the queue to that many small candidates.
 */
public final class HookMisses {
  /** The most hook-miss lines a JVM writes before the one suppressed line. */
  public static final int LIMIT = 32;
  /** The most methods listed in {@code looked_for} or {@code found}. */
  static final int MAX_LISTED = 16;
  /** The longest text member, in characters, before it is cut. */
  static final int MAX_TEXT = 512;

  /**
   * The name of the worker, which says to the host that the agent runs in this JVM. The worker starts when the start
   * has committed and ends when the JVM exits, whatever the settings are. The host daemon reads the names of the
   * threads in {@code /proc}. It has both names from {@code contracts/agent-daemon/running.properties}.
   */
  public static final String RUNNING = "ohmyrasp-on";
  /** Its name while the mode is off: the agent runs and checks nothing. */
  public static final String SWITCHED_OFF = "ohmyrasp-off";

  /** The unit ran and none of the class's methods gained a call into the agent. */
  public static final String NO_AGENT_CALL = "no_agent_call";
  /** The transformer threw while it rewrote the class. */
  public static final String TRANSFORM_FAILED = "transform_failed";

  private static final Object LOCK = new Object();
  private static volatile HookExpectations table;
  // Guarded by LOCK: the report's current generation, null while it is off.
  private static Generation current;
  // Guarded by LOCK: what this JVM reported, whichever generation reported it.
  private static final Set<HookExpectation> SEEN = new HashSet<HookExpectation>();
  // Guarded by LOCK: the failures of the agent that this JVM reported.
  private static final Set<String> FAILED = new HashSet<String>();
  private static int written;
  private static boolean suppressed;
  private static final AtomicLong SINK_FAILURES = new AtomicLong();

  /**
   * One start of the report, ended by {@link #stop}, {@link #close} or the next start. It owns everything a worker
   * touches: the writer, the queue, the worker and whether a line is being written, so a worker of an ended generation
   * can neither take a later generation's misses, nor clear its {@code busy}, nor reach its writer.
   */
  private static final class Generation {
    final HookMissSink sink;
    final boolean inline;
    // Guarded by LOCK.
    final List<Candidate> pending = new ArrayList<Candidate>();
    // Guarded by LOCK: misses are queued but no worker starts until release(): a start that can still fail holds it.
    boolean held;
    // Guarded by LOCK: the worker, once started (published only after Thread.start() returned).
    Thread worker;
    // Guarded by LOCK: whether the worker is building or writing a line it took from pending.
    boolean busy;
    // False once the generation has ended; written under LOCK, read without it as the last check before the writer.
    volatile boolean open = true;
    // Guarded by LOCK: the name the worker should have.
    String name = RUNNING;

    Generation(HookMissSink sink, boolean inline, boolean held) {
      this.sink = sink;
      this.inline = inline;
      this.held = held;
    }
  }

  private HookMisses() {}

  /**
   * Turns the report on with this table and writer and starts its worker on the calling thread, for tests and tools.
   * The agent's start uses {@link #startHeld} and {@link #release}.
   */
  public static void start(HookExpectations expectations, HookMissSink target) {
    start(expectations, target, false);
  }

  /**
   * As {@link #start(HookExpectations, HookMissSink)}; with {@code writeInline} each line is written on the thread
   * that reports the miss and what the writer throws reaches that thread, for tests and the hook-targets probe.
   */
  public static void start(HookExpectations expectations, HookMissSink target, boolean writeInline) {
    start(expectations, target, writeInline, false);
  }

  /**
   * As {@link #start(HookExpectations, HookMissSink)}, for a start that can still fail after its transformer is
   * added: misses are marked and queued as usual, but no worker thread exists, and nothing is written, until
   * {@link #release}. The start calls {@link #release} once it has committed, on its own thread, and {@link #stop}
   * when it fails, which drops what was queued: a failed start leaves no thread and writes no line.
   */
  public static void startHeld(HookExpectations expectations, HookMissSink target) {
    start(expectations, target, false, true);
  }

  private static void start(HookExpectations expectations, HookMissSink target, boolean writeInline, boolean hold) {
    if (target == null) {
      throw new IllegalArgumentException("no writer");
    }
    Thread previous = null;
    synchronized (LOCK) {
      Generation ended = current;
      if (ended != null) {
        end(ended);
        previous = ended.worker;
      }
      SEEN.clear();
      FAILED.clear();
      written = 0;
      suppressed = false;
      SINK_FAILURES.set(0);
      Generation next = new Generation(target, writeInline, hold);
      current = next;
      table = expectations;
      if (!hold && !writeInline) {
        startWorker(next);
      }
    }
    if (previous != null) {
      previous.interrupt();
    }
  }

  /**
   * Ends the hold of {@link #startHeld}: the start has committed. Creates the worker here, on the start's thread,
   * which writes what was queued during the start and waits for later misses. Never throws: a worker that cannot be
   * created turns the report off.
   */
  public static void release() {
    synchronized (LOCK) {
      Generation generation = current;
      if (generation == null || !generation.held) {
        return;
      }
      generation.held = false;
      startWorker(generation);
    }
  }

  /**
   * Turns the report off: no miss is taken from now on, what is queued is dropped, the worker ends (it is waited for
   * at most {@code STOP_JOIN_MILLIS}) and a line it was building is not written. A worker stuck in its sink's I/O is
   * not waited for: it writes nothing more once that call returns.
   */
  public static void stop() {
    Thread previous = turnOff();
    if (previous != null && previous != Thread.currentThread()) {
      boolean interrupted = Thread.interrupted();
      try {
        previous.interrupt();
        previous.join(STOP_JOIN_MILLIS);
      } catch (InterruptedException e) {
        interrupted = true;
      } finally {
        if (interrupted) {
          Thread.currentThread().interrupt();
        }
      }
    }
  }

  /**
   * Closes the report's admission without waiting for anything, for a JVM that is exiting: as {@link #stop}, but the
   * worker is only told to end. The event writer's shutdown hook calls it after {@link #awaitIdle}: from then on no
   * miss is taken and no line reaches a writer, except one whose write call had already begun.
   */
  public static void close() {
    Thread previous = turnOff();
    if (previous != null && previous != Thread.currentThread()) {
      previous.interrupt();
    }
  }

  /** Ends the current generation and turns the report off; returns that generation's worker, or null. */
  private static Thread turnOff() {
    synchronized (LOCK) {
      Generation ended = current;
      current = null;
      table = null;
      if (ended == null) {
        return null;
      }
      end(ended);
      return ended.worker;
    }
  }

  /** Under LOCK: {@code generation} takes and writes nothing more, and its worker wakes up to end. */
  private static void end(Generation generation) {
    generation.open = false;
    generation.held = false;
    generation.pending.clear();
    LOCK.notifyAll();
  }

  /** Says to the host whether the agent checks anything now: names the worker {@link #RUNNING} or {@link #SWITCHED_OFF}. */
  public static void show(boolean checks) {
    synchronized (LOCK) {
      if (current != null) {
        current.name = checks ? RUNNING : SWITCHED_OFF;
        LOCK.notifyAll();
      }
    }
  }

  /** How long {@link #stop} waits for the worker to end. */
  static final long STOP_JOIN_MILLIS = 1000;

  /**
   * Waits at most {@code millis} for the worker to write what is queued and the line it is building, for a JVM that
   * is exiting: the event writer's shutdown hook calls it before it closes the report ({@link #close}). Returns at
   * once when the report is off, held (nothing of a start that has not committed is written) or has no worker.
   *
   * @return whether nothing was left
   */
  public static boolean awaitIdle(long millis) {
    long deadline = System.nanoTime() + millis * 1000000L;
    synchronized (LOCK) {
      Generation generation = current;
      while (generation != null && current == generation && generation.worker != null && !generation.held
          && (generation.busy || !generation.pending.isEmpty())) {
        long left = deadline - System.nanoTime();
        if (left <= 0) {
          return false;
        }
        try {
          LOCK.wait(Math.max(1L, left / 1000000L));
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          return false;
        }
      }
      return true;
    }
  }

  /** Starts counting again, as in a new JVM: every pair can be reported once more, and the limit starts from zero. */
  public static void forget() {
    synchronized (LOCK) {
      SEEN.clear();
      FAILED.clear();
      written = 0;
      suppressed = false;
    }
  }

  /** The table while the report is on, else null. The transformer reads it once per class it transforms. */
  public static HookExpectations table() {
    return table;
  }

  /**
   * Whether a miss of {@code expectation} would be kept now: the report is on, the pair has not been reported in
   * this JVM and the limit has not made suppression final. The transformer asks before it reads a class for a
   * verdict, so a pair already reported costs a lookup and no scan.
   */
  public static boolean wants(HookExpectation expectation) {
    synchronized (LOCK) {
      return table != null && current != null && !SEEN.contains(expectation) && !(written >= LIMIT && suppressed);
    }
  }

  /**
   * On the class-loading thread: the unit of {@code expectation} did not instrument the class in {@code classFile},
   * the bytes it was given. Reads what the diagnostic will say from {@code classFile} and {@code domain} now, as a
   * few bounded strings, and keeps neither of them or anything that refers to the class's loader; then marks the
   * pair and queues it. A pair already reported in this JVM is ignored, and so is one the table exempts for this
   * class (see {@link HookExpectation#absentIsVersionGap}), which does not use the pair up, so a broken release
   * loaded after an older exempt one is still reported. {@code failure} is what the transform threw, or null.
   *
   * <p>The first qualifying miss of a (unit, class) pair is the one reported, whichever class loader, library
   * version or retransformation it comes from: the report says that a hook did not apply somewhere in this JVM,
   * and {@code code_source} and {@code implementation_version} say where.
   */
  public static void miss(HookExpectation expectation, byte[] classFile, ProtectionDomain domain, String reason,
      Throwable failure) {
    if (!wants(expectation)) {
      return;
    }
    Candidate candidate = Candidate.of(expectation, classFile, domain, reason, failure);
    if (candidate == null) {
      return;
    }
    Candidate now = null;
    Generation inlineGeneration = null;
    synchronized (LOCK) {
      Generation generation = current;
      if (table == null || generation == null || !SEEN.add(expectation)) {
        return;
      }
      // Charged when queued: what waits is bounded by LIMIT and one suppressed line, whatever the sink does.
      if (written < LIMIT) {
        written++;
      } else if (!suppressed) {
        suppressed = true;
        candidate = Candidate.suppressedLine();
      } else {
        return;
      }
      if (generation.inline) {
        now = candidate;
        inlineGeneration = generation;
      } else {
        // Queued for the worker, which exists once the start committed; never a thread created here.
        generation.pending.add(candidate);
        LOCK.notifyAll();
      }
    }
    if (now != null) {
      process(now, new Served(inlineGeneration));
    }
  }

  /**
   * The agent itself failed inside {@code hook}. The program goes on as if there were no agent, so this one call was not
   * checked. Each place where that happens gets one line, and there are at most {@link #LIMIT} of them. Only the type of
   * {@code failure} is told, because its message may quote what a client sent.
   */
  public static void failed(String hook, Throwable failure) {
    synchronized (LOCK) {
      if (current == null || FAILED.size() >= LIMIT) {
        return;
      }
    }
    String at = "";
    for (StackTraceElement frame : failure.getStackTrace()) {
      if (frame.getClassName().startsWith("io.ohmyrasp.agent.")) {
        at = frame.getClassName() + '.' + frame.getMethodName() + ':' + frame.getLineNumber();
        break;
      }
    }
    String fields = "\"hook\":" + quote(hook) + ",\"exception\":" + quote(failure.getClass().getName()) + ",\"at\":" + quote(at)
        + ",\"message\":" + quote("The agent failed inside this hook. The program went on, and the call was not checked. Report this line.");
    Generation now = null;
    synchronized (LOCK) {
      Generation generation = current;
      if (generation == null || FAILED.size() >= LIMIT || !FAILED.add(fields)) {
        return;
      }
      if (generation.inline) {
        now = generation;
      } else {
        generation.pending.add(Candidate.failure(fields));
        LOCK.notifyAll();
      }
    }
    if (now != null) {
      process(Candidate.failure(fields), new Served(now));
    }
  }

  /** How many candidates wait for the worker, for a test of the queue's bound. */
  static int queued() {
    synchronized (LOCK) {
      return current == null ? 0 : current.pending.size();
    }
  }

  /** How many lines the sink failed to take (it threw, on the worker); they were dropped and are not retried. */
  public static long sinkFailures() {
    return SINK_FAILURES.get();
  }

  /**
   * Under LOCK, on the calling thread (a start's, never a class-loading thread's): creates and starts the worker of
   * {@code generation} and publishes it only once it runs, so {@link #stop}, which takes the same lock, always finds
   * either no worker or one that has started. It is a daemon with no context loader that inherits no inheritable
   * thread-local, so no application {@code childValue} runs and no application value is kept alive by it. When that
   * fails the report is turned off.
   */
  private static void startWorker(Generation generation) {
    if (current != generation || !generation.open || generation.worker != null) {
      return;
    }
    Thread created;
    try {
      created = Platform.get().isolatedThread(new Drain(generation), generation.name);
      created.setDaemon(true);
      created.setContextClassLoader(null);
      created.start();
    } catch (Throwable failure) {
      current = null;
      table = null;
      end(generation);
      return;
    }
    generation.worker = created;
  }

  /**
   * Gives the calling thread this name, also for the system. Most JVMs tell the system themselves, but an older JDK 8,
   * such as 8u171, does not. Only the thread itself can change what the system knows.
   */
  static void showName(String text, HookMissSink sink) {
    Thread self = Thread.currentThread();
    if (!self.getName().equals(text)) {
      self.setName(text);
    }
    ThreadMark ownIo = sink.enterOwnIo();
    try {
      FileOutputStream name = new FileOutputStream("/proc/thread-self/comm");
      try {
        name.write(text.getBytes(StandardCharsets.US_ASCII));
      } finally {
        name.close();
      }
    } catch (IOException notHere) {
      // Another system than Linux, or a Linux before 3.17.
    } finally {
      sink.exitOwnIo(ownIo);
    }
  }

  /** The worker of one generation: waits for its misses and writes them, until the generation ends. */
  private static final class Drain implements Runnable {
    private final Generation served;

    Drain(Generation served) {
      this.served = served;
    }

    @Override
    public void run() {
      String shown = "";
      while (true) {
        String name;
        Candidate next = null;
        synchronized (LOCK) {
          while (served.open && served.pending.isEmpty() && shown.equals(served.name)) {
            try {
              LOCK.wait();
            } catch (InterruptedException interrupted) {
              // stop(), close() or a new start: the open check decides.
              if (!served.open) {
                return;
              }
            }
          }
          if (!served.open) {
            return;
          }
          name = served.name;
          if (shown.equals(name)) {
            next = served.pending.remove(0);
            served.busy = true;
          }
        }
        if (next == null) {
          shown = name;
          try {
            showName(name, served.sink);
          } catch (Throwable unseen) {
            // Only the daemon's list of JVMs suffers.
          }
          continue;
        }
        try {
          process(next, new Served(served));
        } catch (Throwable dropped) {
          // A diagnostic never disturbs the application: the line is lost and counted, the worker goes on.
          SINK_FAILURES.incrementAndGet();
        } finally {
          synchronized (LOCK) {
            served.busy = false;
            LOCK.notifyAll();
          }
        }
      }
    }
  }

  /**
   * The writer of one generation: a line reaches it only while that generation is open, checked as the last step
   * before the call (the event writer then checks its own admission before its output call). A generation that
   * ends after that check lets the one call already begun finish on its own.
   */
  private static final class Served implements HookMissSink {
    private final Generation served;

    Served(Generation served) {
      this.served = served;
    }

    @Override
    public void write(String diagnostic, String fields) {
      if (!served.open) {
        return;
      }
      served.sink.write(diagnostic, fields);
    }

    @Override
    public ThreadMark enterOwnIo() {
      return served.sink.enterOwnIo();
    }

    @Override
    public void exitOwnIo(ThreadMark entered) {
      served.sink.exitOwnIo(entered);
    }
  }

  /** The worker thread while there is one. Tests only. */
  static Thread workerThread() {
    synchronized (LOCK) {
      return current == null ? null : current.worker;
    }
  }

  /**
   * One queued miss: a few bounded strings the class-loading thread copied from the class and its code source. It
   * holds no class file, {@code ProtectionDomain}, {@code Class} or class loader, so a candidate that waits for a
   * stalled worker cannot keep an application's loader, and with at most {@code LIMIT + 1} queued and each text at
   * most {@link #MAX_TEXT} characters, the queue holds a few hundred KiB at most.
   */
  private static final class Candidate {
    /** The pair, from the shipped table; null for the one suppressed line. */
    final HookExpectation expectation;
    final String reason;
    final String exception;
    /** The methods of the class with a name the unit looks for, at most {@link #MAX_LISTED}. */
    final List<String> found;
    /** How many more there were. */
    final int foundOmitted;
    /** Where the class came from; null when it has no code source. */
    final Origin origin;
    /** The members of the line for a failure of the agent, or null when a hook did not apply. */
    final String failure;

    private Candidate(HookExpectation expectation, String reason, String exception, List<String> found,
        int foundOmitted, Origin origin, String failure) {
      this.expectation = expectation;
      this.reason = reason;
      this.exception = exception;
      this.found = found;
      this.foundOmitted = foundOmitted;
      this.origin = origin;
      this.failure = failure;
    }

    static Candidate suppressedLine() {
      return new Candidate(null, null, null, null, 0, null, null);
    }

    static Candidate failure(String fields) {
      return new Candidate(null, null, null, null, 0, null, fields);
    }

    /** The candidate for a miss, or null when the pair is exempt for this class. */
    static Candidate of(HookExpectation expectation, byte[] classFile, ProtectionDomain domain, String reason,
        Throwable failure) {
      Found methods = methodsNamed(classFile, expectation);
      if (expectation.absentIsVersionGap && methods != null && methods.shown.isEmpty()
          && !TRANSFORM_FAILED.equals(reason)) {
        return null; // a release before the hooked code existed: see HookExpectation.absentIsVersionGap
      }
      String exception = failure == null ? null : cut(failure.getClass().getName());
      return new Candidate(expectation, reason, exception,
          methods == null ? new ArrayList<String>(0) : methods.shown, methods == null ? 0 : methods.omitted,
          Origin.of(domain), null);
    }
  }

  /** The most methods and the omitted count that {@link #methodsNamed} found. */
  static final class Found {
    final List<String> shown = new ArrayList<String>();
    int omitted;
  }

  /**
   * One queued miss, on the worker. Its methods and origin were copied when it was queued; only the
   * manifest of a plain JAR file is read here.
   */
  static void process(Candidate candidate, HookMissSink target) {
    if (candidate.failure != null) {
      target.write("hook_failure", candidate.failure);
      return;
    }
    if (candidate.expectation == null) {
      target.write("hook_miss_suppressed", "\"limit\":" + LIMIT + ",\"message\":"
          + quote("More hooks did not apply to the classes they were meant for; further hook-miss lines in this JVM are suppressed."));
      return;
    }
    String version = candidate.origin == null ? null : candidate.origin.version(target);
    target.write("hook_miss", fields(candidate, version));
  }

  /**
   * The methods of the class whose names the unit looks for, as name and descriptor, at most {@link #MAX_LISTED}
   * of them and a count of the others; null when ASM cannot read the class or it is larger than
   * {@link AgentCalls#MAX_CLASS_BYTES}.
   */
  static Found methodsNamed(byte[] classFile, final HookExpectation expectation) {
    if (classFile == null || classFile.length > AgentCalls.MAX_CLASS_BYTES) {
      return null;
    }
    final Found found = new Found();
    try {
      new ClassReader(classFile).accept(new ClassVisitor(Opcodes.ASM9) {
        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
          if (expectation.looksFor(name)) {
            if (found.shown.size() < MAX_LISTED) {
              found.shown.add(cut(name + descriptor));
            } else {
              found.omitted++;
            }
          }
          return null;
        }
      }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    } catch (RuntimeException unreadable) {
      return null;
    }
    return found;
  }

  /** The largest JAR file whose manifest is read, in bytes; a larger one has no {@code implementation_version}. */
  static final long MAX_JAR_BYTES = 256L << 20;
  /** The largest manifest read, in bytes. */
  static final int MAX_MANIFEST_BYTES = 64 << 10;

  /**
   * Where a class came from, as plain strings: its code source location (no query, no fragment, no credentials)
   * and the file name. Taken from the location's own fields on the class-loading thread, so a custom URL handler
   * is never asked to render it.
   */
  static final class Origin {
    final String path;
    final String name;
    /** The file of a plain {@code file:} location, else null. */
    final File file;

    private Origin(String path, boolean plainFile) {
      this.path = cut(path);
      this.name = cut(lastSegment(path));
      this.file = plainFile ? new File(path) : null;
    }

    static Origin of(ProtectionDomain domain) {
      try {
        CodeSource source = domain == null ? null : domain.getCodeSource();
        URL location = source == null ? null : source.getLocation();
        if (location == null) {
          return null;
        }
        String protocol = location.getProtocol();
        String path = location.getPath();
        if (path == null) {
          path = "";
        }
        if ("file".equals(protocol)) {
          return new Origin(filePath(path), true);
        }
        String host = location.getHost();
        String where = host == null || host.isEmpty() ? "" : "//" + host + (location.getPort() < 0 ? "" : ":" + location.getPort());
        return new Origin(withoutCredentials(protocol + ":" + where + path), false);
      } catch (Throwable unreadable) {
        return null;
      }
    }

    /**
     * The JAR's {@code Implementation-Version}, read on the worker with the agent's own-I/O mark set before the first
     * file call. Null when the location is not a plain {@code .jar} file, the JAR is larger than
     * {@link #MAX_JAR_BYTES}, its manifest is larger than {@link #MAX_MANIFEST_BYTES} or anything fails: the line
     * still names the file. The read is bounded by those sizes, not by a clock.
     */
    String version(HookMissSink target) {
      if (file == null || !file.getName().endsWith(".jar")) {
        return null;
      }
      ThreadMark ownIo = target.enterOwnIo();
      try {
        if (!file.isFile() || file.length() > MAX_JAR_BYTES) {
          return null;
        }
        JarFile jar = new JarFile(file, false);
        try {
          ZipEntry entry = jar.getEntry("META-INF/MANIFEST.MF");
          if (entry == null) {
            return null;
          }
          byte[] manifest = readAtMost(jar.getInputStream(entry), MAX_MANIFEST_BYTES);
          return manifest == null ? null
              : new Manifest(new ByteArrayInputStream(manifest)).getMainAttributes().getValue("Implementation-Version");
        } finally {
          jar.close();
        }
      } catch (IOException | RuntimeException unreadable) {
        return null; // No version: the line still names the file.
      } finally {
        target.exitOwnIo(ownIo);
      }
    }
  }

  /** All of {@code in}, closed, or null when it is longer than {@code limit} bytes. */
  private static byte[] readAtMost(InputStream in, int limit) throws IOException {
    try {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      for (int n = in.read(buffer); n > 0; n = in.read(buffer)) {
        out.write(buffer, 0, n);
        if (out.size() > limit) {
          return null;
        }
      }
      return out.toByteArray();
    } finally {
      in.close();
    }
  }

  /** The path of a {@code file:} URL, percent-decoded as UTF-8 and, on Windows, without the slash before the drive. */
  static String filePath(String urlPath) {
    String path = urlPath;
    if (path.indexOf('%') >= 0) {
      ByteArrayOutputStream out = new ByteArrayOutputStream(path.length());
      int i = 0;
      while (i < path.length()) {
        char ch = path.charAt(i);
        int high = ch == '%' && i + 2 < path.length() ? Character.digit(path.charAt(i + 1), 16) : -1;
        int low = high >= 0 ? Character.digit(path.charAt(i + 2), 16) : -1;
        if (low >= 0) {
          out.write(high * 16 + low);
          i += 3;
        } else {
          int length = Character.isHighSurrogate(ch) && i + 1 < path.length() ? 2 : 1;
          byte[] bytes = path.substring(i, i + length).getBytes(StandardCharsets.UTF_8);
          out.write(bytes, 0, bytes.length);
          i += length;
        }
      }
      path = new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
    if (File.separatorChar == '\\' && path.length() > 2 && path.charAt(0) == '/' && path.charAt(2) == ':') {
      path = path.substring(1);
    }
    return new File(path).getPath();
  }

  /** {@code text} without the {@code user:password@} of any {@code scheme://user:password@host} in it. */
  static String withoutCredentials(String text) {
    StringBuilder out = new StringBuilder(text.length());
    int from = 0;
    while (true) {
      int scheme = text.indexOf("://", from);
      if (scheme < 0) {
        break;
      }
      int start = scheme + 3;
      int end = start;
      while (end < text.length() && text.charAt(end) != '/' && text.charAt(end) != '!') {
        end++;
      }
      int at = text.lastIndexOf('@', end - 1);
      out.append(text, from, start);
      from = at >= start && at < end ? at + 1 : start;
    }
    return out.append(text, from, text.length()).toString();
  }

  /** The last path segment of a location: {@code x.jar} of {@code jar:file:/app.jar!/BOOT-INF/lib/x.jar!/}. */
  static String lastSegment(String path) {
    String trimmed = path;
    while (trimmed.endsWith("/") || trimmed.endsWith("!") || trimmed.endsWith("\\")) {
      trimmed = trimmed.substring(0, trimmed.length() - 1);
    }
    int slash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
    return trimmed.substring(slash + 1);
  }

  static String fields(Candidate candidate, String version) {
    HookExpectation expectation = candidate.expectation;
    String className = expectation.className.replace('/', '.');
    StringBuilder out = new StringBuilder(512);
    out.append("\"unit\":").append(quote(expectation.unit));
    out.append(",\"class\":").append(quote(className));
    out.append(",\"reason\":").append(quote(candidate.reason));
    if (candidate.exception != null) {
      out.append(",\"exception\":").append(quote(candidate.exception));
    }
    out.append(",\"looked_for\":");
    int lookedOmitted = list(out, expectation.methods, expectation.methods.length);
    out.append(",\"found\":");
    list(out, candidate.found.toArray(new String[0]), candidate.found.size());
    if (lookedOmitted > 0) {
      out.append(",\"looked_for_omitted\":").append(lookedOmitted);
    }
    if (candidate.foundOmitted > 0) {
      out.append(",\"found_omitted\":").append(candidate.foundOmitted);
    }
    Origin origin = candidate.origin;
    if (origin != null) {
      out.append(",\"code_source\":").append(quote(origin.name));
      out.append(",\"code_source_path\":").append(quote(origin.path));
      if (version != null) {
        out.append(",\"implementation_version\":").append(quote(version));
      }
    }
    out.append(",\"message\":").append(quote("Hook " + expectation.unit + " did not apply to " + className
        + ": none of the methods it looks for was instrumented, so its protection is off for this class."
        + " Report the library and its version (code_source, implementation_version)."));
    return out.toString();
  }

  /** Writes at most {@link #MAX_LISTED} of {@code values} as a JSON array; returns how many it left out. */
  private static int list(StringBuilder out, String[] values, int count) {
    out.append('[');
    int shown = Math.min(count, MAX_LISTED);
    for (int i = 0; i < shown; i++) {
      if (i > 0) {
        out.append(',');
      }
      out.append(quote(values[i]));
    }
    out.append(']');
    return count - shown;
  }

  /** {@code text} cut to {@link #MAX_TEXT} characters, never between the two halves of a surrogate pair. */
  static String cut(String text) {
    if (text == null) {
      return "";
    }
    if (text.length() <= MAX_TEXT) {
      return text;
    }
    int end = MAX_TEXT;
    if (Character.isHighSurrogate(text.charAt(end - 1))) {
      end--;
    }
    return text.substring(0, end);
  }

  /**
   * A JSON string, cut to {@link #MAX_TEXT} characters on a code point boundary, with every unpaired surrogate
   * replaced by U+FFFD so the line is valid UTF-8 whatever the text held.
   */
  static String quote(String value) {
    String text = cut(value);
    StringBuilder out = new StringBuilder(text.length() + 2);
    out.append('"');
    for (int i = 0; i < text.length(); i++) {
      char ch = text.charAt(i);
      switch (ch) {
        case '"':
          out.append("\\\"");
          break;
        case '\\':
          out.append("\\\\");
          break;
        case '\n':
          out.append("\\n");
          break;
        case '\r':
          out.append("\\r");
          break;
        case '\t':
          out.append("\\t");
          break;
        default:
          if (ch < 0x20) {
            String hex = Integer.toHexString(ch);
            out.append("\\u");
            for (int pad = hex.length(); pad < 4; pad++) {
              out.append('0');
            }
            out.append(hex);
          } else if (Character.isHighSurrogate(ch)) {
            if (i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
              out.append(ch).append(text.charAt(++i));
            } else {
              out.append('\uFFFD');
            }
          } else if (Character.isLowSurrogate(ch)) {
            out.append('\uFFFD');
          } else {
            out.append(ch);
          }
      }
    }
    return out.append('"').toString();
  }
}
