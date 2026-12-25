package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.DetectionMode;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;

/**
 * One pass, at start, of the entries the hook modules inject on the paths every request takes, on harmless input.
 * Preloading loads and initialises every class; what is left for the first hooked call is what only running code
 * does: linking its lambdas and method references and loading the JDK classes (streams, for one) it first uses.
 * Doing that here keeps it off the first request's thread.
 *
 * <p>It calls what the changed classes call: two requests come in, one is asked for its parameters and the other for its
 * body, both run queries, one query runs without any request, and a stream of objects asks about its classes.
 *
 * <p>No side effect on the application or anything outside the agent: it runs on a thread of its own, which ends
 * with it, so no thread-local the hooks set survives it; the hooks act for that thread alone before the start
 * commits ({@link HookActivation}); the body it records is the request's own, which the request's end overwrites,
 * on that thread; every report of that thread goes to a logger that writes nothing ({@link
 * JsonEventLogger#discarding}: no event, no telemetry, no cloud error, no stderr line), whatever else is reporting
 * and however long a stalled step lasts; each input is a constant held
 * in memory, and no entry called here reads a file, opens a socket or starts a process. With detection off the
 * entries return at once, and the warm-up does nothing. A failure is ignored: the warm-up is an optimisation, not a
 * condition of starting. Run it before the transformer is registered, so no instrumented call can reach it.
 */
public final class Warmup {
  private Warmup() {}

  /** How long the start waits for the warm-up thread. */
  private static final long JOIN_MILLIS = 10_000;

  static final int STEPS = 4;

  /** One step of the pass; a test substitutes its own to stall or fail one. */
  interface Steps {
    void run(int step) throws Throwable;
  }

  /**
   * Runs the warm-up on its own thread and waits for it; never throws. Nothing process-wide is swapped for the
   * run: the worker alone sees the discarding logger ({@link OhMyRaspHooks#events}) and the hooks' activation
   * exception ({@link HookActivation}). When the wait ends before the worker does (the time is up, or this thread is
   * interrupted) the worker is cancelled: its exception ends, and it stops before its next step.
   *
   * @return how many of the {@value #STEPS} steps returned normally
   */
  public static int run() {
    return run(JOIN_MILLIS, Warmup::call);
  }

  static int run(long joinMillis, Steps steps) {
    Worker worker = null;
    try {
      worker = new Worker(steps);
      worker.thread.start();
      worker.thread.join(joinMillis);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Throwable ignored) {
      // No thread for the warm-up: the first request does this work.
    } finally {
      if (worker != null) {
        worker.cancel();
      }
      HookActivation.endWarmUp();
    }
    return worker != null && !worker.thread.isAlive() ? worker.completed : 0;
  }

  /**
   * What the warm-up's thread runs. The thread is a daemon that inherits no thread-local of the thread that starts
   * it (the application's own, when an agent attaches late), and its logger is the one that writes nothing. The
   * worker is also the thread's uncaught-exception handler: that is how a hook tells that it runs on the warm-up's
   * thread ({@link #current}), a mark the JVM keeps per thread and no thread the warm-up might start inherits.
   */
  static final class Worker implements Runnable, Thread.UncaughtExceptionHandler {
    private final Steps steps;
    private final JsonEventLogger sink = JsonEventLogger.discarding();
    final Thread thread;
    private volatile boolean cancelled;
    private volatile int completed;

    Worker(Steps steps) {
      this.steps = steps;
      thread = Platform.get().isolatedThread(this, "ohmyrasp-warmup");
      thread.setDaemon(true);
      thread.setUncaughtExceptionHandler(this);
    }

    /** The worker whose thread is running this code, or null on every other thread. */
    static Worker current() {
      return Thread.currentThread().getUncaughtExceptionHandler() instanceof Worker worker ? worker : null;
    }

    /** Nothing reaches it ({@link #run} lets nothing out), and the warm-up reports nowhere. */
    @Override public void uncaughtException(Thread thread, Throwable failure) {}

    /** The logger that writes nothing, for the hooks this thread runs. */
    JsonEventLogger sink() {
      return sink;
    }

    /** Ends the thread's activation exception now, and stops it before its next step. */
    void cancel() {
      cancelled = true;
    }

    @Override public void run() {
      HookActivation.beginWarmUp();
      // The starter ends the exception after it cancels; one that cancelled before the line above ran ended it
      // before it was granted, so it is ended here.
      if (cancelled) {
        HookActivation.endWarmUp();
        return;
      }
      try {
        for (int step = 0; step < STEPS && !cancelled; step++) {
          try {
            steps.run(step);
            completed++;
          } catch (Throwable ignored) {
            // Nothing to report: the hook did what it would for any input, and the start goes on.
          }
        }
      } finally {
        if (!cancelled) {
          HookActivation.endWarmUp();
        }
      }
    }
  }

  private static void call(int step) {
    switch (step) {
      case 0 -> {
        Request get = new Request("GET", "/index.html", "page=2&sort=name", Map.of("page", new String[] {"2"}, "sort", new String[] {"name"}),
            Map.of("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)", "Accept", "text/html", "Host", "localhost"));
        Object entered = OhMyRaspHooks.enterRequest(get, null);
        try {
          OhMyRaspHooks.afterParameterAccess("2", get, "page");
          OhMyRaspHooks.afterParameterAccess(get.getParameterMap(), get, null);
          OhMyRaspHooks.beforeSql(Statement.INSTANCE, "SELECT id, name FROM items WHERE id = ?");
        } finally {
          OhMyRaspHooks.exitRequest(entered);
        }
      }
      case 1 -> {
        byte[] body = "name=widget&count=3&tag=a&tag=b".getBytes(StandardCharsets.US_ASCII);
        Request post = new Request("POST", "/api/items", null, Map.of(),
            Map.of("User-Agent", "curl/8.5.0", "Content-Type", "application/x-www-form-urlencoded",
                "Content-Length", Integer.toString(body.length), "Cookie", "theme=dark", "Host", "localhost"));
        Object entered = OhMyRaspHooks.enterRequest(post, null);
        try {
          // The recorder follows the first object that reads inside a request. This one is ours, and nothing else reads from it.
          BodyStream stream = new BodyStream();
          Object token = OhMyRaspHooks.enterBodyRead(stream);
          if (token == null && AgentRuntime.get().mode() != DetectionMode.OFF) throw new IllegalStateException("the warm-up's body read was not recorded");
          OhMyRaspHooks.exitBodyRead(body.length, token, body, 0);
          OhMyRaspHooks.enterBodyRead(stream);
          OhMyRaspHooks.abortBodyRead();
          ByteBuffer buffer = ByteBuffer.allocate(16);
          OhMyRaspHooks.exitBodyRead(-1, OhMyRaspHooks.enterBodyRead(stream, buffer), buffer);
          OhMyRaspHooks.beforeSql(Statement.INSTANCE, "INSERT INTO items (name, count) VALUES (?, ?)");
        } finally {
          OhMyRaspHooks.exitRequest(entered);
        }
      }
      case 2 -> OhMyRaspHooks.beforeSql(Statement.INSTANCE, "SELECT id, name FROM items WHERE id = 1");
      case 3 -> {
        DeserializationGuard.INSTANCE.rejects(String.class, null);
        DeserializationGuard.INSTANCE.rejects(Integer.class, null);
      }
      default -> { }
    }
  }

  /** The stream the warm-up's request reads its body from: only its identity matters to the recorder. */
  static final class BodyStream {}

  /** A JDBC receiver for the receiver-aware SQL entry: an object of no driver, as an unknown driver's would be. */
  static final class Statement {
    static final Statement INSTANCE = new Statement();
  }

  /** A request, with the methods that the hooks ask a servlet request for. */
  public static final class Request {
    private final String method;
    private final String uri;
    private final String query;
    private final Map<String, String[]> parameters;
    private final Map<String, String> headers;

    Request(String method, String uri, String query, Map<String, String[]> parameters, Map<String, String> headers) {
      this.method = method;
      this.uri = uri;
      this.query = query;
      this.parameters = parameters;
      this.headers = headers;
    }

    public String getMethod() {
      return method;
    }

    public String getRequestURI() {
      return uri;
    }

    public String getQueryString() {
      return query;
    }

    public String getRemoteAddr() {
      return "127.0.0.1";
    }

    public Map<String, String[]> getParameterMap() {
      return parameters;
    }

    public Enumeration<String> getHeaderNames() {
      return Collections.enumeration(headers.keySet());
    }

    public Enumeration<String> getHeaders(String name) {
      return Collections.enumeration(headers.containsKey(name) ? List.of(headers.get(name)) : List.of());
    }

    public String getHeader(String name) {
      return headers.get(name);
    }

    public Object getAttribute(String name) {
      return null;
    }

    public String getContentType() {
      return headers.get("Content-Type");
    }

    public String getCharacterEncoding() {
      return null;
    }

    public long getContentLengthLong() {
      return headers.containsKey("Content-Length") ? Long.parseLong(headers.get("Content-Length")) : -1;
    }
  }
}
