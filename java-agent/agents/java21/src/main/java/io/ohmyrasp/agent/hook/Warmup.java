package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.core.Assign;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Create;
import io.ohmyrasp.agent.core.Database;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Include;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Language;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Markup;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Request.Cause;
import io.ohmyrasp.agent.core.Request.From;
import io.ohmyrasp.agent.core.Resolve;
import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.DetectionMode;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One pass, at start, of the entries the hook modules inject on the paths every request takes, on harmless input.
 * Preloading loads and initialises every class; what is left for the first hooked call is what only running code
 * does: linking its lambdas and method references and loading the JDK classes (streams, for one) it first uses.
 * Doing that here keeps it off the first request's thread.
 *
 * <p>It calls what the changed classes call: two requests come in, one is asked for its parameters and the other for
 * its body, both run queries, the second is answered with a page, one query runs without any request, and a stream
 * of objects asks about its classes. Then one operation of each kind is judged. The judgement uses classes of the
 * platform that few programs use, such as the one that knows the wide forms of digits. One that is set up for the
 * first time where hardly any of the stack is left fails, and stays broken for as long as the program runs. A client
 * decides how much is left, by what the program has to read.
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

  static final int STEPS = 5;

  /** Has one of everything that a browser runs, each with a word that the second request sent. */
  private static final String PAGE = "<!-- items --><svg><a href=\"javascript&colon;show('widget')\" onclick=\"show(&#39;widget&#39;)\">1</a></svg>"
      + "<script src=\"//localhost/widget.js\"></script><script>show('widget');</script>";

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
   * it (the application's own, when an agent attaches late), and its logger is the one that writes nothing.
   */
  static final class Worker implements Runnable, Thread.UncaughtExceptionHandler {
    /** The one that is at work, or null. Every hook asks for it, and must not have to ask a thread of the program. */
    private static volatile Worker working;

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
      working = this;
    }

    /** The worker whose thread is running this code, or null on every other thread. */
    static Worker current() {
      Worker worker = working;
      return worker != null && worker.thread == Thread.currentThread() ? worker : null;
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
        if (working == this) working = null;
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
        Object entered = OhMyRaspHooks.enterRequest(post, new Response());
        try {
          // The recorder follows the first object that reads inside a request. This one is ours, and nothing else reads from it.
          BodyStream stream = new BodyStream();
          Object[] token = OhMyRaspHooks.enterBodyRead(stream);
          if (token == null && AgentRuntime.get().mode() != DetectionMode.OFF) throw new IllegalStateException("the warm-up's body read was not recorded");
          OhMyRaspHooks.exitBodyRead(body.length, token, body, 0);
          ByteBuffer buffer = ByteBuffer.allocate(16);
          OhMyRaspHooks.exitBodyRead(-1, OhMyRaspHooks.enterBodyRead(stream, buffer), buffer);
          OhMyRaspHooks.beforeSql(Statement.INSTANCE, "INSERT INTO items (name, count) VALUES (?, ?)");
          OhMyRaspHooks.observeResponseString(PAGE, 0, PAGE.length());
        } finally {
          OhMyRaspHooks.exitRequest(entered);
        }
      }
      case 2 -> OhMyRaspHooks.beforeSql(Statement.INSTANCE, "SELECT id, name FROM items WHERE id = 1");
      case 3 -> {
        DeserializationGuard.INSTANCE.rejects(String.class, null);
        DeserializationGuard.INSTANCE.rejects(Integer.class, null);
      }
      case 4 -> judgeOneOfEach();
      default -> { }
    }
  }

  static void judgeOneOfEach() {
    var written = new Written();
    written.addPath("/a;b/%2e%2e/%u002e%u002e/etc/passwd");
    written.addHeader("authorization", "Basic bmFtZTpwYXNzd29yZA==");
    written.addParameter("value", List.of("http://\uff11\uff12\uff17.0.0.1:80/", "{\"a\": [\"\\u0069d; ls\"]}", "<a b=\"&#105;d\">${1 + 1}</a>", "' or '1'='1", "*",
        "SELECT a FROM b WHERE c = ${c} or 2 = 2",
        "H4sIAAAAAAAACA8tMUbBWyCkGAPRlE4YGAAAA", PAGE));
    var request = new io.ohmyrasp.agent.core.Request.Known(written.all(), Caller.STRANGER, From.FAR, false, false, 80, Cause.NOT_KNOWN);
    List<Operation> operations = new ArrayList<>(List.of(
        new Start(List.of("sh", "-c", "id; ls"), List.of("PATH=/bin", "PAGER=id; ls"), null),
        new Start(List.of("bash", "/srv/a.sh"), List.of(), "\\id \"$(ls)\"; ls\n"),
        new Query("SELECT a FROM b WHERE c = '' or '1'='1'", Language.SQL),
        new Query("SELECT a FROM b WHERE c = 7 or 2 = 2", Language.SQL),
        new Query("(a=*)", Language.LDAP),
        new Evaluate("${1 + 1}", Language.EXPRESSION),
        new Evaluate("a ${1 + 1} $b.c('d')", Language.TEMPLATE),
        new Evaluate("a = \"b ${1 + 1}\"; c()", Language.SCRIPT),
        new UseFile("/srv/../etc/passwd", UseFile.Use.READ, UseFile.Kept.NOT_KNOWN, null),
        new UseFile("/srv/a.jsp", UseFile.Use.WRITE, UseFile.Kept.TO_RUN, "<% id %>"),
        new UseFile("/srv/a.sh", UseFile.Use.WRITE, UseFile.Kept.NOT_KNOWN, "ls\nid; ls"),
        new Connect("http://\uff11\uff12\uff17.0.0.1:80/", "127.0.0.1", false),
        new Load("http://127.0.0.1/a.jar", false),
        new Include("file:///etc/passwd", null, false),
        new Database("jdbc:mysql://127.0.0.1/a?autoDeserialize=true"),
        new Create("java.util.HashMap"),
        new Assign("class.classLoader"),
        new Serve("/a;b/../WEB-INF/web.xml", Serve.By.CLIENT),
        new Resolve("a.example")));
    new Markup(operations::add).read(PAGE);
    for (Operation operation : operations) Judge.judge(new Observation.Known(operation, List.of(), Set.of(), request, null, List.of(), List.of(), false));
    URLEncoder.encode("/a b", StandardCharsets.UTF_8);
  }

  /** The stream the warm-up's request reads its body from: only its identity matters to the recorder. */
  static final class BodyStream {}

  /** A JDBC receiver for the receiver-aware SQL entry: an object of no driver, as an unknown driver's would be. */
  static final class Statement {
    static final Statement INSTANCE = new Statement();
  }

  /** An answer, with the methods that the hooks ask a servlet response for. */
  public static final class Response {
    public String getContentType() {
      return "text/html;charset=UTF-8";
    }

    public String getHeader(String name) {
      return null;
    }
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
