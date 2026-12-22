package io.ohmyrasp.agent.log;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.ShirudoDefaults;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Writes security events to the local NDJSON spool the daemon tails, and to
 * the console error stream.
 *
 * <p>For a file target, all output of a detection happens on a dedicated background daemon thread fed by a bounded
 * queue, so the protected request never blocks on a file write or a console write (sync mode, for
 * acceptance runs, writes on the caller's thread; so does a console target). The
 * blocking/allow decision is still made synchronously in the hook (see {@code OhMyRaspHooks}); only the reporting
 * is asynchronous. If the queue is full (a sustained event storm) the event is dropped and counted rather than
 * stalling business logic. At JVM exit the shutdown hook writes nothing itself: it lets that thread drain the queue
 * for a bounded time. Diagnostics take a path of their own ({@link #recordDiagnostic}).
 */
public final class JsonEventLogger {
  private static final Object INSTANCE_LOCK = new Object();
  private static volatile JsonEventLogger instance;

  /** Clears the shared singleton after a failed startup cancelled it, so a healthy retry starts clean. */
  public static void resetAfterUndo(JsonEventLogger undone) {
    synchronized (INSTANCE_LOCK) {
      if (instance == undone) {
        instance = null;
      }
    }
  }
  // At JVM exit, how long the shutdown hook lets the writer drain what was queued before the hook returns. The hook
  // does no output itself: what the writer has not taken by then is dropped and counted.
  private static final long SHUTDOWN_JOIN_MILLIS = 2000;
  // cancel waits at most this long for the writer to end; a writer stuck in an output call is left to it.
  private static final long CANCEL_JOIN_MILLIS = 1000;
  // At JVM exit, how long the hook-miss report may take to finish a line it is writing before its admission closes.
  private static final long DIAGNOSTIC_HANDOFF_MILLIS = 500;
  // Once shutdown has begun, a write waits this long for the write lock and then gives up.
  private static final long SHUTDOWN_LOCK_MILLIS = 1000;

  /**
   * One queued record: either a security {@code detection} (with its measured
   * in-hook latencies) or a periodic latency {@code telemetryHook} sample that
   * feeds the daemon's business-impact panel without being a detection. An agent
   * diagnostic never uses this queue: see {@link #recordDiagnostic}.
   */
  private record Sample(Detection detection, String telemetryHook, long latencyUs, long ruleEvaluationUs,
                        boolean background) {}

  private enum LogTarget {
    FILE,
    STDERR,
    STDOUT,
    NONE
  }

  private final LogTarget target;
  private final String targetName;
  private final Path logPath;
  private final BlockingQueue<Sample> queue;
  private final AtomicLong dropped = new AtomicLong();
  private final AtomicLong diagnosticsDropped = new AtomicLong();
  private final AtomicLong sampleCounter = new AtomicLong();
  // Serialises detection output to the file and the console, so concurrent writers never interleave a line. A
  // diagnostic never takes it (see recordDiagnostic).
  final ReentrantLock writeLock = new ReentrantLock();
  // How a diagnostic line reaches the spool file: one append, on the hook-miss worker's thread. Tests replace it.
  volatile DiagnosticOutput diagnosticOutput = FileAppend.INSTANCE;
  private final boolean syncWrites;
  private final int latencySampleRate;
  private final PrintStream customOut;
  private final PrintStream customErr;
  // Rule-timing telemetry aggregator flushed periodically (every 30s) and on clean shutdown by the
  // existing file writer thread. Always null for console/none targets and sync mode so Shirudo
  // standalone keeps zero background threads and sync tests stay deterministic.
  private final RuleTimer ruleTimer;
  private final long ruleTimerFlushIntervalMs;
  // Bounded pending serialized timing lines retained on the writer thread if a spool append fails,
  // retried before draining fresh samples on the next window.
  private List<String> pendingRuleTimingLines;
  private static final int MAX_PENDING_RULE_TIMING_LINES = 8;
  // Guards the start against the shutdown hook and cancel: writer, shutdownHook and shutdownBegan.
  private final Object lifecycle = new Object();
  // The writer thread and the JVM shutdown hook that flushes the queue, once start ran; null before, and
  // always for a target without a queue. Guarded by lifecycle; written once.
  private volatile Thread writer;
  private Thread shutdownHook;
  // Set by the writer when it ends: an event queued after that would never be taken.
  private volatile boolean writerDone;
  // Guarded by lifecycle: the shutdown hook has begun, so no start succeeds any more.
  private boolean shutdownBegan;
  // Cleared when the JVM's exit begins: the writer drains what is queued and ends.
  private volatile boolean running = true;
  // The admission, closed when the JVM's exit begins: from then on an event for the queue is dropped and counted
  // (a sync-mode or console write still happens on the caller's thread), no diagnostic is written, and writes wait
  // only a bounded time for the write lock.
  private volatile boolean closed;
  // Set by cancel, for a start that failed: every event from then on is dropped, and nothing is written.
  private volatile boolean cancelled;
  // Set by start, for every target (a console or none target has no writer to show it): a diagnostic is written
  // only by a logger that started and was not cancelled. Written under lifecycle.
  private volatile boolean started;

  private JsonEventLogger() {
    this(
        ShirudoDefaults.load(),
        AgentRuntime.get(),
        null,
        null,
        flag("ohmyrasp.log.sync", "OHMYRASP_LOG_SYNC"),
        null,
        null,
        RuleTimer.shared(),
        RuleTimer.DEFAULT_WINDOW_MS);
  }

  private JsonEventLogger(
      ShirudoDefaults defaults,
      AgentRuntime runtime,
      String targetOverride,
      Integer latencySampleOverride,
      boolean syncWrites,
      PrintStream customOut,
      PrintStream customErr) {
    this(
        defaults,
        runtime,
        targetOverride,
        latencySampleOverride,
        syncWrites,
        customOut,
        customErr,
        null,
        0L);
  }

  private JsonEventLogger(
      ShirudoDefaults defaults,
      AgentRuntime runtime,
      String targetOverride,
      Integer latencySampleOverride,
      boolean syncWrites,
      PrintStream customOut,
      PrintStream customErr,
      RuleTimer ruleTimer,
      long ruleTimerFlushIntervalMs) {
    ShirudoDefaults activeDefaults = defaults == null ? ShirudoDefaults.load() : defaults;
    // AgentRuntime owns the standalone decision (lock_config, then the first valid source); a
    // logger without a runtime, which only tests create, takes the baked value.
    boolean standalone = runtime != null ? runtime.isStandalone() : activeDefaults.standalone();

    String configured = resolveTarget(activeDefaults, runtime, targetOverride, standalone);
    String normalized = configured.trim().toLowerCase(Locale.ROOT);
    switch (normalized) {
      case "stderr" -> {
        this.target = LogTarget.STDERR;
        this.targetName = "stderr";
        this.logPath = null;
      }
      case "stdout" -> {
        this.target = LogTarget.STDOUT;
        this.targetName = "stdout";
        this.logPath = null;
      }
      case "none" -> {
        this.target = LogTarget.NONE;
        this.targetName = "none";
        this.logPath = null;
      }
      default -> {
        this.target = LogTarget.FILE;
        this.logPath = Path.of(configured.trim());
        this.targetName = this.logPath.toString();
      }
    }

    // Acceptance/CI determinism: write inline so the event is on disk before the
    // hook returns. Trades the no-business-latency property for repeatability.
    this.syncWrites = syncWrites;
    this.customOut = customOut;
    this.customErr = customErr;

    int defaultSampleRate =
        activeDefaults.latencySample() != null
            ? activeDefaults.latencySample()
            : (standalone ? 0 : 10);
    if (latencySampleOverride != null) {
      this.latencySampleRate = latencySampleOverride;
    } else {
      Integer argSample = runtime == null ? null : runtime.agentArgLatencySample();
      this.latencySampleRate =
          argSample != null
              ? argSample
              : intSetting("ohmyrasp.latency_sample", "OHMYRASP_LATENCY_SAMPLE", defaultSampleRate);
    }

    // Construction starts no thread and registers no shutdown hook (start does), so creating the logger, which
    // the shared one does in its class initialiser, cannot fail half-way or leave a thread behind.
    this.queue = this.target == LogTarget.FILE ? new ArrayBlockingQueue<>(queueCapacity()) : null;
    this.ruleTimer = (this.target == LogTarget.FILE && !syncWrites) ? ruleTimer : null;
    this.ruleTimerFlushIntervalMs =
        this.ruleTimer != null
            ? (ruleTimerFlushIntervalMs > 0L ? ruleTimerFlushIntervalMs : RuleTimer.DEFAULT_WINDOW_MS)
            : 0L;
  }

  /**
   * Starts the writer thread of a file target and registers the JVM shutdown hook that flushes its queue, on the
   * start thread before any hook acts. The hook is registered first: when the JVM is already shutting down that
   * throws and nothing is started. Synchronised with the shutdown hook, which then waits for a start in progress
   * and closes a logger that is fully started; a start after the hook has begun throws. A logger without a queue
   * only records that it started; a started one and a cancelled one start nothing more.
   */
  public void start() {
    synchronized (lifecycle) {
      if (cancelled) {
        return;
      }
      if (queue == null) {
        started = true;
        return;
      }
      if (started) {
        return;
      }
      if (shutdownBegan) {
        throw new IllegalStateException("the JVM is shutting down: the event writer does not start");
      }
      Thread hook = new Thread(this::shutdownForExit, "ohmyrasp-event-writer-shutdown");
      Thread thread = new Thread(this::drainLoop, "ohmyrasp-event-writer");
      thread.setDaemon(true);
      // Both handles are recorded before either is registered or started, so cancel(), the undo of a failed start,
      // removes and stops whichever of them got that far, whatever step below fails.
      shutdownHook = hook;
      writer = thread;
      Runtime.getRuntime().addShutdownHook(hook);
      try {
        thread.start();
      } catch (RuntimeException | Error failure) {
        try {
          Runtime.getRuntime().removeShutdownHook(hook);
        } catch (IllegalStateException shuttingDown) {
          // The hook runs and finds no writer to wait for.
        }
        throw failure;
      }
      started = true;
    }
  }

  /** A logger that writes nothing anywhere: the warm-up's. */
  public static JsonEventLogger discarding() {
    return new JsonEventLogger(ShirudoDefaults.absent(), null, "none", 0, true, null, null);
  }

  /** Whether this logger drops every event and error report. */
  public boolean discards() {
    return target == LogTarget.NONE;
  }

  public static JsonEventLogger get() {
    JsonEventLogger current = instance;
    if (current != null) {
      return current;
    }
    synchronized (INSTANCE_LOCK) {
      if (instance == null) {
        instance = new JsonEventLogger();
      }
      return instance;
    }
  }

  /** Creates an isolated, started logger for unit tests without touching the shared singleton. */
  public static JsonEventLogger newForTesting(
      ShirudoDefaults defaults,
      String targetOverride,
      Integer latencySampleOverride,
      boolean syncWrites,
      PrintStream out,
      PrintStream err) {
    JsonEventLogger logger =
        new JsonEventLogger(defaults, null, targetOverride, latencySampleOverride, syncWrites, out, err);
    logger.start();
    return logger;
  }

  /** Creates an isolated, started logger for unit tests from a started {@code runtime}'s settings. */
  public static JsonEventLogger newForTesting(AgentRuntime runtime, PrintStream out, PrintStream err) {
    JsonEventLogger logger = new JsonEventLogger(runtime.shirudoDefaults(), runtime, null, null, false, out, err);
    logger.start();
    return logger;
  }

  /** Creates an isolated logger for unit tests that is not started: no writer thread, no shutdown hook. */
  static JsonEventLogger unstartedForTesting(String targetOverride, PrintStream out, PrintStream err) {
    return new JsonEventLogger(ShirudoDefaults.absent(), null, targetOverride, 0, false, out, err);
  }

  /** Creates an isolated, started file logger with an explicit {@link RuleTimer} and flush interval for tests. */
  public static JsonEventLogger newForTestingWithRuleTimer(
      String targetOverride,
      boolean syncWrites,
      RuleTimer timer,
      long flushIntervalMs,
      PrintStream out,
      PrintStream err) {
    JsonEventLogger logger =
        new JsonEventLogger(
            ShirudoDefaults.absent(),
            null,
            targetOverride,
            0,
            syncWrites,
            out,
            err,
            timer,
            flushIntervalMs);
    logger.start();
    return logger;
  }

  public String logTarget() {
    return targetName;
  }

  public Path logPath() {
    return logPath;
  }

  public int latencySampleRate() {
    return latencySampleRate;
  }

  /** Number of events dropped because the async queue was saturated. */
  public long droppedCount() {
    return dropped.get();
  }

  /**
   * Number of diagnostic lines dropped: the logger was closing, a lock stayed busy, the target is {@code none}, or
   * the write failed. Counted apart from {@link #droppedCount}, which is detections.
   */
  public long diagnosticsDroppedCount() {
    return diagnosticsDropped.get();
  }

  /** Asynchronously record a detection with no measured latency. */
  public void log(Detection detection) {
    record(detection, -1, -1);
  }

  /**
   * Asynchronously record a detection together with the in-hook latency it added
   * to the request path. This is the primary entry point used by the hooks.
   */
  public void record(Detection detection, long latencyUs, long ruleEvaluationUs) {
    tryRecord(detection, latencyUs, ruleEvaluationUs);
  }

  /** True if the configured output accepted the event, including admission to its asynchronous queue. */
  public boolean tryRecord(Detection detection, long latencyUs, long ruleEvaluationUs) {
    return tryRecord(detection, latencyUs, ruleEvaluationUs, false);
  }

  public boolean tryRecord(Detection detection, long latencyUs, long ruleEvaluationUs, boolean background) {
    return detection != null && submit(new Sample(detection, null, latencyUs, ruleEvaluationUs, background));
  }

  /**
   * Record a sampled measurement of the overhead a hook adds to a normal (often
   * benign) request. Sampled 1-in-N so it costs almost nothing on the hot path,
   * yet keeps the daemon's business-latency panel populated under live traffic —
   * unlike detection latency, which is only observed when an attack fires.
   */
  public void sampleHookLatency(String hook, long latencyUs) {
    // Sync mode or non-positive sample rate disables periodic latency telemetry.
    if (latencySampleRate <= 0 || syncWrites || latencyUs < 0) {
      return;
    }
    if (latencySampleRate > 1 && sampleCounter.incrementAndGet() % latencySampleRate != 0) {
      return;
    }
    submit(new Sample(null, hook == null ? "" : hook, latencyUs, -1, false));
  }

  /**
   * Writes one additive {@code kind: "lifecycle"} startup record to the file spool only (never to
   * stdout/stderr, keeping Shirudo standalone console output and silent warm-up clean).
   */
  public void recordLifecycleStart(
      String agentLine, String startupMode, String startupOutsideRequest) {
    if (!started || cancelled || closed || target != LogTarget.FILE || logPath == null) {
      return;
    }
    String lineToken = (agentLine == null || agentLine.isBlank()) ? "java21" : agentLine.trim();
    String modeToken = (startupMode == null || startupMode.isBlank()) ? "legacy" : startupMode.trim();
    String outsideToken =
        (startupOutsideRequest == null || startupOutsideRequest.isBlank())
            ? "block"
            : startupOutsideRequest.trim();
    String json =
        lifecycleStartJson(
            lineToken,
            System.getProperty("java.version", "unknown"),
            System.getProperty("java.vendor", "unknown"),
            modeToken,
            outsideToken);
    writeFileOnlyLines(List.of(json));
  }

  static String lifecycleStartJson(
      String agentLine,
      String javaVersion,
      String javaVendor,
      String startupMode,
      String startupOutsideRequest) {
    var builder = new StringBuilder(224);
    builder.append('{');
    field(builder, "timestamp", java.time.Instant.now().toString()).append(',');
    field(builder, "kind", "lifecycle").append(',');
    builder.append("\"event\":\"ohmyrasp-").append(escape(agentLine)).append("-agent-start\",");
    field(builder, "agent_line", agentLine).append(',');
    field(builder, "java_version", javaVersion).append(',');
    field(builder, "java_vendor", javaVendor).append(',');
    field(builder, "startup_mode", startupMode).append(',');
    field(builder, "startup_outside_request", startupOutsideRequest);
    builder.append('}');
    return builder.toString();
  }

  /**
   * Record an agent diagnostic, not a detection: {@code {"timestamp":...,"kind":"diagnostic","diagnostic":<name>,
   * <fields>}}, where {@code fields} is JSON members without braces. The hook-miss report is its only writer, and
   * calls this on its own worker thread.
   *
   * <p>A diagnostic shares nothing with the detections that could make one of them wait: not their queue, not their
   * batch (so a line that could not be encoded cannot make a batch fail), not their write lock, not their console
   * stream. A file target gets the line as one UTF-8 append of its own, one write call (a detection batch is one
   * write call too, so neither splits the other's lines). A console or {@code none} target gets nothing: a
   * diagnostic stalled in the stream the detections are written to would hold them up. The line is also dropped when
   * the logger has not started, was cancelled (a start that failed), or is closing at JVM exit, checked again just
   * before the output call, and when the write fails. Each dropped line is counted in
   * {@link #diagnosticsDroppedCount}.
   */
  public void recordDiagnostic(String diagnostic, String fields) {
    try {
      if (!started || cancelled || closed || target != LogTarget.FILE) {
        diagnosticsDropped.incrementAndGet();
        return;
      }
      var builder = new StringBuilder(64 + fields.length());
      builder.append('{');
      field(builder, "timestamp", java.time.Instant.now().toString()).append(',');
      field(builder, "kind", "diagnostic").append(',');
      field(builder, "diagnostic", diagnostic).append(',');
      builder.append(fields).append('}');
      byte[] line = (withoutUnpairedSurrogates(builder.toString()) + System.lineSeparator())
          .getBytes(StandardCharsets.UTF_8);
      boolean ownIo = AgentOwnIo.enter();
      try {
        Path parent = logPath.getParent();
        if (parent != null) {
          Files.createDirectories(parent);
        }
        if (cancelled || closed) {
          diagnosticsDropped.incrementAndGet(); // a failed start or the JVM's exit came first: nothing more is written
          return;
        }
        diagnosticOutput.append(logPath, line);
      } catch (IOException e) {
        diagnosticsDropped.incrementAndGet();
      } finally {
        AgentOwnIo.exit(ownIo);
      }
    } catch (RuntimeException | Error failure) {
      diagnosticsDropped.incrementAndGet();
    }
  }

  /** How a diagnostic line reaches its file. */
  interface DiagnosticOutput {
    void append(Path path, byte[] line) throws IOException;
  }

  /** One append to the file, as {@link #appendBytes} makes it. */
  private static final class FileAppend implements DiagnosticOutput {
    static final FileAppend INSTANCE = new FileAppend();

    @Override
    public void append(Path path, byte[] line) throws IOException {
      appendBytes(path, line);
    }
  }

  /**
   * One append of {@code bytes} to {@code path}: a file opened with O_APPEND and one channel write of the whole array,
   * which the JDK hands to one write call, so what another writer appends at the same time lands before or after it,
   * never inside it.
   */
  static void appendBytes(Path path, byte[] bytes) throws IOException {
    try (FileChannel channel = FileChannel.open(path, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
        StandardOpenOption.APPEND)) {
      ByteBuffer buffer = ByteBuffer.wrap(bytes);
      while (buffer.hasRemaining()) {
        channel.write(buffer);
      }
    }
  }

  /** {@code text} with each unpaired UTF-16 surrogate replaced by U+FFFD, so that it encodes to UTF-8 without error. */
  static String withoutUnpairedSurrogates(String text) {
    StringBuilder out = null;
    for (int i = 0; i < text.length(); i++) {
      char ch = text.charAt(i);
      boolean unpaired;
      if (Character.isHighSurrogate(ch)) {
        unpaired = i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1));
        if (!unpaired) {
          if (out != null) {
            out.append(ch).append(text.charAt(i + 1));
          }
          i++;
          continue;
        }
      } else {
        unpaired = Character.isLowSurrogate(ch);
      }
      if (unpaired && out == null) {
        out = new StringBuilder(text.length()).append(text, 0, i);
      }
      if (out != null) {
        out.append(unpaired ? '\uFFFD' : ch);
      }
    }
    return out == null ? text : out.toString();
  }

  private boolean submit(Sample sample) {
    if (cancelled || target == LogTarget.NONE) return false;
    if (target != LogTarget.FILE || syncWrites) return flush(List.of(sample));
    if (closed || !queue.offer(sample)) {
      dropped.incrementAndGet();
      return false;
    }
    if (closed && writerDone && queue.remove(sample)) {
      // The writer ended during admission and cannot take this sample.
      dropped.incrementAndGet();
      return false;
    }
    return true;
  }

  /**
   * The writer: every file and console output of a queued event happens here. Ends when the logger is cancelled, or
   * once the JVM's exit has begun and the queue is empty; until then it drains what was queued.
   */
  private void drainLoop() {
    List<Sample> batch = new ArrayList<>(64);
    long lastRuleTimerFlushNanos = System.nanoTime();
    long ruleTimerIntervalNanos =
        ruleTimer != null && ruleTimerFlushIntervalMs > 0L
            ? TimeUnit.MILLISECONDS.toNanos(ruleTimerFlushIntervalMs)
            : Long.MAX_VALUE;
    try {
      while (!cancelled && (running || !queue.isEmpty())) {
        try {
          Sample first = queue.poll(200, TimeUnit.MILLISECONDS);
          if (first != null) {
            batch.clear();
            batch.add(first);
            queue.drainTo(batch, 511);
            if (cancelled) {
              return; // a failed start: what was queued is dropped, nothing is written
            }
            flush(batch);
          }
          if (ruleTimer != null && !cancelled && running) {
            long now = System.nanoTime();
            if (now - lastRuleTimerFlushNanos >= ruleTimerIntervalNanos) {
              long windowMs =
                  Math.max(1L, TimeUnit.NANOSECONDS.toMillis(now - lastRuleTimerFlushNanos));
              lastRuleTimerFlushNanos = now;
              flushRuleTimer(windowMs);
            }
          }
        } catch (InterruptedException e) {
          // cancel() interrupts, and the loop condition ends the writer; nothing else ends it while events can come.
        } catch (RuntimeException e) {
          // Never let the writer thread die from a transient failure.
          errStream().println("[OHMYRASP] event writer error: " + e);
        }
      }
      if (ruleTimer != null && !cancelled) {
        long elapsedMs =
            Math.max(1L, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastRuleTimerFlushNanos));
        try {
          flushRuleTimer(elapsedMs);
        } catch (RuntimeException e) {
          errStream().println("[OHMYRASP] event writer error: " + e);
        }
      }
    } finally {
      writerDone = true;
    }
  }

  private void flushRuleTimer(long windowMs) {
    if (ruleTimer == null || cancelled || target != LogTarget.FILE || logPath == null) {
      return;
    }
    if (pendingRuleTimingLines != null && !pendingRuleTimingLines.isEmpty()) {
      if (!writeFileOnlyLines(pendingRuleTimingLines)) {
        return;
      }
      pendingRuleTimingLines = null;
    }
    List<String> lines = ruleTimer.drainLines(windowMs, java.time.Instant.now().toString());
    if (!lines.isEmpty() && !writeFileOnlyLines(lines)) {
      pendingRuleTimingLines =
          lines.size() > MAX_PENDING_RULE_TIMING_LINES
              ? new ArrayList<>(lines.subList(0, MAX_PENDING_RULE_TIMING_LINES))
              : lines;
    }
  }

  /** Appends pre-formatted JSON lines directly to the file spool under own-I/O and writeLock (never console). */
  private boolean writeFileOnlyLines(List<String> lines) {
    if (target != LogTarget.FILE || logPath == null || lines == null || lines.isEmpty()) {
      return true;
    }
    String separator = System.lineSeparator();
    var fileBuffer = new StringBuilder(lines.size() * 256);
    for (String line : lines) {
      fileBuffer.append(line).append(separator);
    }
    byte[] bytes = fileBuffer.toString().getBytes(StandardCharsets.UTF_8);
    boolean ownIo = AgentOwnIo.enter();
    try {
      if (lockWrites()) {
        try {
          if (cancelled) {
            return false;
          }
          Path parent = logPath.getParent();
          if (parent != null) {
            Files.createDirectories(parent);
          }
          appendBytes(logPath, bytes);
          return true;
        } catch (IOException e) {
          if (!cancelled) {
            errStream().println("[OHMYRASP] failed to write event log: " + e);
          }
          return false;
        } finally {
          writeLock.unlock();
        }
      }
      return false;
    } finally {
      AgentOwnIo.exit(ownIo);
    }
  }

  /** Writes a batch as the agent's own I/O, invisible to the hooks. */
  private boolean flush(List<Sample> batch) {
    boolean ownIo = AgentOwnIo.enter();
    try {
      return write(batch);
    } finally {
      AgentOwnIo.exit(ownIo);
    }
  }

  private boolean write(List<Sample> batch) {
    StringBuilder fileBuffer = target == LogTarget.FILE ? new StringBuilder(batch.size() * 256) : null;
    StringBuilder consoleBuffer = target == LogTarget.NONE ? null : new StringBuilder(batch.size() * 256);
    String separator = System.lineSeparator();
    for (Sample sample : batch) {
      if (target == LogTarget.NONE) {
        continue;
      }
      String json =
          sample.detection() == null
              ? telemetryJson(sample.telemetryHook(), sample.latencyUs())
              : toJson(sample.detection(), sample.latencyUs(), sample.background());
      if (fileBuffer != null) {
        fileBuffer.append(json).append(separator);
      }
      // Telemetry is high-volume and uninteresting on the console; keep it off stdout/stderr.
      if (consoleBuffer != null && sample.detection() != null) {
        consoleBuffer.append("[OHMYRASP] ").append(json).append(separator);
      }
    }
    boolean fileOutput = target == LogTarget.FILE && fileBuffer != null && fileBuffer.length() > 0;
    boolean consoleOutput = consoleBuffer != null && consoleBuffer.length() > 0;
    // One lock for both outputs, so concurrent writers never interleave a line.
    if ((fileOutput || consoleOutput) && lockWrites()) {
      try {
        if (cancelled) {
          return false; // cancelled while this batch waited for the lock: a failed start writes nothing
        }
        boolean appended = false;
        if (fileOutput) {
          try {
            Path parent = logPath.getParent();
            if (parent != null) {
              Files.createDirectories(parent);
            }
            appendBytes(logPath, fileBuffer.toString().getBytes(StandardCharsets.UTF_8));
            appended = true;
          } catch (IOException e) {
            if (!cancelled) {
              errStream().println("[OHMYRASP] failed to write event log: " + e);
            }
          }
        }
        if (consoleOutput) {
          PrintStream console = target == LogTarget.STDERR ? errStream() : outStream();
          console.print(consoleBuffer);
          if (!fileOutput) return !console.checkError();
        }
        return appended;
      } finally {
        writeLock.unlock();
      }
    }
    return false;
  }

  private PrintStream outStream() {
    return customOut != null ? customOut : System.err;
  }

  private PrintStream errStream() {
    return customErr != null ? customErr : System.err;
  }

  private static String resolveTarget(
      ShirudoDefaults defaults, AgentRuntime runtime, String targetOverride, boolean standalone) {
    if (targetOverride != null && !targetOverride.isBlank()) {
      return targetOverride;
    }
    return resolveTarget(
        defaults,
        runtime == null ? null : runtime.agentArgLogTarget(),
        System.getProperty("ohmyrasp.log"),
        System.getenv("OHMYRASP_LOG"),
        standalone);
  }

  public static String resolveTarget(
      ShirudoDefaults defaults,
      String argLog,
      String sysLog,
      String envLog,
      boolean standalone) {
    boolean lockConfig = defaults != null && defaults.lockConfig();
    String bakedLog = defaults == null ? null : defaults.log();
    return StartupSettings.resolveLogTarget(
        lockConfig,
        bakedLog,
        argLog,
        null,
        sysLog,
        envLog,
        standalone,
        StartupSettings.PRIMARY_DEFAULT_LOG,
        StartupSettings.STANDALONE_DEFAULT_LOG);
  }

  /**
   * The JVM shutdown hook's work. It writes nothing itself and holds no lock while it waits, so a stalled file or
   * console cannot hold up the JVM's exit beyond its two bounded waits. Under the lifecycle lock, briefly, first: a
   * start in progress finishes and no start succeeds afterwards. Then the hook-miss report gets
   * {@value #DIAGNOSTIC_HANDOFF_MILLIS} ms to finish a line it is writing on its own thread and is closed, so no
   * diagnostic is written afterwards; then the queue is closed and drained by the writer as {@link #shutdown(long)}
   * says, within {@value #SHUTDOWN_JOIN_MILLIS} ms.
   */
  void shutdownForExit() {
    synchronized (lifecycle) {
      shutdownBegan = true;
    }
    try {
      io.ohmyrasp.agent.hookmiss.HookMisses.awaitIdle(DIAGNOSTIC_HANDOFF_MILLIS);
      io.ohmyrasp.agent.hookmiss.HookMisses.close();
    } catch (Throwable ignored) {
      // A diagnostic never holds up the events.
    }
    shutdown(SHUTDOWN_JOIN_MILLIS);
  }

  /**
   * Undoes {@link #start} for a start that failed, without writing anything: every event queued or submitted from
   * now on is dropped, the shutdown hook is removed, and the writer is told to stop and waited for at most
   * {@value #CANCEL_JOIN_MILLIS} ms. It never takes the write lock and never waits on a file or the console: a
   * writer stuck in an output call (a full pipe) is left to finish it on its own and then ends, dropping the rest.
   */
  public void cancel() {
    Thread current;
    Thread hook;
    synchronized (lifecycle) {
      cancelled = true;
      current = writer;
      hook = shutdownHook;
    }
    running = false;
    if (queue != null) {
      queue.clear();
    }
    if (hook != null) {
      try {
        Runtime.getRuntime().removeShutdownHook(hook);
      } catch (IllegalStateException shuttingDown) {
        // The JVM is exiting: the hook runs and finds the queue empty.
      }
    }
    if (current != null && current != Thread.currentThread()) {
      boolean interrupted = Thread.interrupted();
      try {
        current.interrupt();
        current.join(CANCEL_JOIN_MILLIS);
      } catch (InterruptedException e) {
        interrupted = true;
      } finally {
        if (interrupted) {
          Thread.currentThread().interrupt();
        }
      }
    }
    if (queue != null) {
      queue.clear();
    }
  }

  /** The writer thread once started, else null. Tests only. */
  Thread writerThread() {
    return writer;
  }

  /**
   * Closes the admission, so what is queued now is the writer's last work, and waits up to {@code joinMillis} for
   * the writer, a daemon thread, to write it and end. It writes nothing and takes no lock itself: what the writer has
   * not taken from the queue by then is dropped and counted, and a writer stalled in an output call is left to it.
   * An event submitted afterwards is dropped and counted, except in sync mode or for a console target, which write
   * on the caller's thread as always. Each event leaves the queue once, so none is written twice.
   */
  void shutdown(long joinMillis) {
    closed = true;
    running = false;
    Thread current;
    synchronized (lifecycle) {
      current = writer;
    }
    if (current != null && current != Thread.currentThread()) {
      boolean interrupted = Thread.interrupted();
      try {
        current.join(joinMillis);
      } catch (InterruptedException e) {
        interrupted = true;
      } finally {
        if (interrupted) {
          Thread.currentThread().interrupt();
        }
      }
    }
    if (queue != null) {
      List<Sample> left = new ArrayList<>();
      queue.drainTo(left);
      dropped.addAndGet(left.size());
    }
  }

  /** Takes the write lock; once shutdown has begun, waits at most SHUTDOWN_LOCK_MILLIS for it. */
  private boolean lockWrites() {
    if (!closed) {
      writeLock.lock();
      return true;
    }
    try {
      return writeLock.tryLock(SHUTDOWN_LOCK_MILLIS, TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  private static int queueCapacity() {
    return Math.max(256, intSetting("ohmyrasp.log.queue", "OHMYRASP_LOG_QUEUE", 8192));
  }

  private static boolean flag(String property, String env) {
    return flagValue(System.getProperty(property), System.getenv(env));
  }

  /**
   * The flag from a system property value and an environment value: the first that holds a
   * recognised boolean decides, so an unrecognised property does not hide a valid environment
   * value. Neither means false.
   */
  static boolean flagValue(String propertyValue, String envValue) {
    Boolean chosen = booleanOrNull(propertyValue);
    if (chosen == null) {
      chosen = booleanOrNull(envValue);
    }
    return Boolean.TRUE.equals(chosen);
  }

  private static Boolean booleanOrNull(String value) {
    if (value == null) {
      return null;
    }
    return switch (value.trim().toLowerCase(Locale.ROOT)) {
      case "true", "1", "yes", "on" -> Boolean.TRUE;
      case "false", "0", "no", "off" -> Boolean.FALSE;
      default -> null;
    };
  }

  private static int intSetting(String property, String env, int fallback) {
    return intValue(System.getProperty(property), System.getenv(env), fallback);
  }

  /**
   * The integer from a system property value and an environment value: the first that holds an
   * integer decides, so an invalid property does not hide a valid environment value. Neither
   * means {@code fallback}.
   */
  static int intValue(String propertyValue, String envValue, int fallback) {
    Integer chosen = intOrNull(propertyValue);
    if (chosen == null) {
      chosen = intOrNull(envValue);
    }
    return chosen == null ? fallback : chosen;
  }

  private static Integer intOrNull(String value) {
    if (value == null || value.isBlank()) {
      return null;
    }
    try {
      return Integer.valueOf(value.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /** Minimal telemetry line: a hook-overhead latency sample, not a detection. */
  private static String telemetryJson(String hook, long latencyUs) {
    var builder = new StringBuilder(160);
    builder.append('{');
    field(builder, "timestamp", java.time.Instant.now().toString()).append(',');
    field(builder, "kind", "telemetry").append(',');
    field(builder, "hook", hook == null ? "" : hook).append(',');
    field(builder, "algorithm", "hook_latency").append(',');
    field(builder, "action", "observe").append(',');
    numberField(builder, "confidence", 0).append(',');
    longField(builder, "latency_us", latencyUs);
    builder.append('}');
    return builder.toString();
  }

  private static String toJson(Detection detection, long latencyUs, boolean background) {
    var builder = new StringBuilder(512);
    builder.append('{');
    field(builder, "timestamp", detection.timestamp().toString()).append(',');
    boolean observation = "observe".equals(detection.action()) && ("fileUpload_multipart_html".equals(detection.algorithm())
        || "writeFile_script".equals(detection.algorithm()));
    field(builder, "kind", observation ? "observation" : "detection").append(',');
    field(builder, "hook", detection.hook()).append(',');
    field(builder, "algorithm", detection.algorithm()).append(',');
    field(builder, "action", detection.action()).append(',');
    if (background) field(builder, "evidence_scope", "background").append(',');
    numberField(builder, "confidence", detection.confidence()).append(',');
    if (latencyUs >= 0) {
      longField(builder, "latency_us", latencyUs).append(',');
    }
    field(builder, "message", EventRedactor.redactMessage(detection.message())).append(',');
    builder.append("\"request\":");
    request(builder, detection.request());
    builder.append(',');
    builder.append("\"details\":");
    stringMap(builder, detection.details());
    builder.append('}');
    return builder.toString();
  }

  private static void request(StringBuilder builder, RequestContext request) {
    RequestContext current = request == null ? RequestContext.empty() : request;
    builder.append('{');
    field(builder, "method", current.method()).append(',');
    field(builder, "uri", EventRedactor.redactRequestUri(current.uri())).append(',');
    field(builder, "query", redactedQuery(current.query())).append(',');
    if (!current.remoteAddr().isEmpty()) {
      field(builder, "remote_addr", current.remoteAddr()).append(',');
    }
    builder.append("\"parameters\":");
    parameterMap(builder, current.parameters());
    builder.append(',');
    builder.append("\"headers\":");
    headerMap(builder, current.headers());
    builder.append('}');
  }

  private static StringBuilder field(StringBuilder builder, String name, String value) {
    return builder.append('"').append(escape(name)).append("\":\"").append(escape(value)).append('"');
  }

  private static StringBuilder numberField(StringBuilder builder, String name, int value) {
    return builder.append('"').append(escape(name)).append("\":").append(value);
  }

  private static StringBuilder longField(StringBuilder builder, String name, long value) {
    return builder.append('"').append(escape(name)).append("\":").append(value);
  }

  private static void stringMap(StringBuilder builder, Map<String, String> map) {
    builder.append('{');
    boolean first = true;
    for (var entry : map.entrySet()) {
      if (!first) {
        builder.append(',');
      }
      first = false;
      field(builder, entry.getKey(), EventRedactor.redactDetail(entry.getKey(), entry.getValue()));
    }
    builder.append('}');
  }

  private static void headerMap(StringBuilder builder, Map<String, String> map) {
    builder.append('{');
    boolean first = true;
    for (var entry : map.entrySet()) {
      if (!first) {
        builder.append(',');
      }
      first = false;
      field(builder, entry.getKey(), EventRedactor.redactHeaderValue(entry.getKey(), entry.getValue()));
    }
    builder.append('}');
  }

  private static void parameterMap(StringBuilder builder, Map<String, List<String>> map) {
    builder.append('{');
    boolean firstEntry = true;
    for (var entry : map.entrySet()) {
      if (!firstEntry) {
        builder.append(',');
      }
      firstEntry = false;
      builder.append('"').append(escape(entry.getKey())).append("\":[");
      boolean firstValue = true;
      for (String value : entry.getValue()) {
        if (!firstValue) {
          builder.append(',');
        }
        firstValue = false;
        builder
            .append('"')
            .append(escape(EventRedactor.redactParameterValue(entry.getKey(), value)))
            .append('"');
      }
      builder.append(']');
    }
    builder.append('}');
  }

  /** The query string with sensitive parameters and URL credentials redacted: see {@link EventRedactor#redactQuery}. */
  static String redactedQuery(String query) {
    return EventRedactor.redactQuery(query);
  }

  private static String escape(String value) {
    if (value == null) {
      return "";
    }
    var builder = new StringBuilder(value.length() + 16);
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      switch (ch) {
        case '"' -> builder.append("\\\"");
        case '\\' -> builder.append("\\\\");
        case '\b' -> builder.append("\\b");
        case '\f' -> builder.append("\\f");
        case '\n' -> builder.append("\\n");
        case '\r' -> builder.append("\\r");
        case '\t' -> builder.append("\\t");
        default -> {
          if (ch < 0x20) {
            builder.append(String.format("\\u%04x", (int) ch));
          } else {
            builder.append(ch);
          }
        }
      }
    }
    return builder.toString();
  }
}
