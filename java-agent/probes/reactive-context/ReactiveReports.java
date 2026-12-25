import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.adapter.HttpWebHandlerAdapter;
import reactor.core.publisher.Hooks;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;
import reactor.netty.resources.LoopResources;

public class ReactiveReports {
  private final boolean agentPresent, attributed;
  private final AtomicReference<Thread> httpThread = new AtomicReference<>();
  private static final ThreadLocal<String> APP_LOCAL = new ThreadLocal<>();
  private final AtomicInteger arrived = new AtomicInteger();
  private final Sinks.One<Boolean> both = Sinks.one();
  private final Scheduler worker = Schedulers.newSingle("report-worker");
  private final CompletableFuture<String> cancelled = new CompletableFuture<>();

  private final String report, secret;

  ReactiveReports(boolean agentPresent, boolean attributed, String report, String secret) {
    this.report = report;
    this.secret = secret;
    this.agentPresent = agentPresent;
    this.attributed = attributed;
  }

  private String current() {
    if (!agentPresent) return "";
    try {
      Class<?> hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks");
      Object request = hooks.getMethod("currentRequest").invoke(null);
      String uri = (String) request.getClass().getMethod("uri").invoke(request);
      Map<?,?> parameters = (Map<?,?>) request.getClass().getMethod("inputParameters").invoke(request);
      return uri.isEmpty() ? "" : uri + ":" + parameters.get("label");
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  private void check(String expected) {
    String actual = current();
    if (!(attributed ? expected : "").equals(actual)) throw new AssertionError("expected " + expected + ", got " + actual);
  }

  private Mono<Void> handle(ServerWebExchange exchange) {
    String path = exchange.getRequest().getURI().getPath();
    String label = exchange.getRequest().getQueryParams().getFirst("label");
    String expected = path + ":[" + label + "]";
    httpThread.compareAndSet(null, Thread.currentThread());
    if (Thread.currentThread() != httpThread.get()) throw new AssertionError("HTTP requests used different workers");
    check(expected); // synchronous assembly
    Mono<String> task;
    if (path.equals("/latency")) {
      task = Mono.fromCallable(() -> { check(expected); return "ok"; }).subscribeOn(worker);
    } else if (path.equals("/detach")) {
      task = Mono.fromCallable(() -> {
        check(expected);
        var activation = Class.forName("io.ohmyrasp.agent.hook.HookActivation");
        activation.getMethod("deactivate").invoke(null);
        Class.forName("io.ohmyrasp.agent.hook.WebFluxRequestScope").getMethod("stop").invoke(null);
        activation.getMethod("activate").invoke(null);
        check("");
        return "detached";
      }).subscribeOn(worker);
    } else if (path.equals("/file")) {
      task = Mono.fromCallable(() -> Files.readString(Path.of(label))).subscribeOn(worker);
    } else if (path.equals("/cancel")) {
      task = Mono.<String>never().doOnCancel(() -> cancelled.complete(current()))
          .timeout(Duration.ofMillis(30)).onErrorReturn("cancelled");
    } else if (path.equals("/error")) {
      AtomicInteger attempts = new AtomicInteger();
      task = Mono.defer(() -> {
        check(expected);
        if (attempts.incrementAndGet() == 1) return Mono.error(new IllegalArgumentException("retry"));
        return Mono.just("recovered");
      }).cast(String.class).subscribeOn(worker).retry(1);
    } else {
      // Both subscribers exist on the same Netty event loop before either can run the recording sink.
      task = Mono.defer(() -> {
        if (arrived.incrementAndGet() == 2) both.tryEmitValue(true);
        return both.asMono();
      }).publishOn(worker).flatMap(ignore -> Mono.deferContextual(ctx -> {
        check(expected);
        if (!"kept".equals(ctx.get("app-report-key")) || (attributed && !"kept".equals(APP_LOCAL.get()))) throw new AssertionError("application context lost");
        if (attributed) {
          // A separate, empty-context subscription must clear the outer scope, then restore it.
          String[] nested = {null};
          Mono.just("nested").map(v -> current()).contextWrite(ignored -> reactor.util.context.Context.empty())
              .subscribe(value -> nested[0] = value);
          if (!"".equals(nested[0])) throw new AssertionError("empty nested subscription inherited " + nested[0]);
          check(expected);
        }
        try {
          Process p = new ProcessBuilder("printf", "%s", "reactive-report-marker").start();
          if (!"reactive-report-marker".equals(new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8)) || p.waitFor() != 0)
            throw new AssertionError("report output changed");
        } catch (Exception e) { throw new IllegalStateException(e); }
        return Mono.just(label);
      })).contextWrite(ctx -> ctx.put("app-report-key", "kept"));
    }
    return task.flatMap(result -> {
      check(path.equals("/detach") ? "" : expected);
      byte[] content = result.getBytes(StandardCharsets.UTF_8);
      return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(content)));
    });
  }

  private CompletableFuture<String> get(HttpClient client, int port, String target) {
    return ask(client, port, target).thenApply(response -> {
      if (response.statusCode() != 200) throw new AssertionError(target + ": " + response.statusCode());
      return response.body();
    });
  }

  private CompletableFuture<HttpResponse<String>> ask(HttpClient client, int port, String target) {
    var req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+target)).header("Authorization", "test-only-reactive-header").timeout(Duration.ofSeconds(15)).build();
    return client.sendAsync(req, HttpResponse.BodyHandlers.ofString());
  }

  private void run() throws Exception {
    LoopResources loops = LoopResources.create("single-report-http", 1, true);
    var adapter = new HttpWebHandlerAdapter(this::handle);
    DisposableServer server = HttpServer.create().host("127.0.0.1").port(0).runOn(loops, false)
        .handle(new ReactorHttpHandlerAdapter(adapter)).bindNow();
    try {
      HttpClient client = HttpClient.newHttpClient(); // Closeable only from Java 21; its threads are daemons.
      int port = server.port();
      var alpha = get(client, port, "/a?label=alpha");
      var beta = get(client, port, "/b?label=beta");
      if (!alpha.get().equals("alpha") || !beta.get().equals("beta")) throw new AssertionError("mixed responses");
      if (!get(client, port, "/error?label=retry").get().equals("recovered")) throw new AssertionError("retry lost");
      if (!get(client, port, "/cancel?label=cancel").get().equals("cancelled")) throw new AssertionError("cancel lost");
      if (attributed && !cancelled.get(3, TimeUnit.SECONDS).equals("/cancel:[cancel]")) throw new AssertionError("cancel scope");
      if (attributed && !get(client, port, "/detach?label=old").get().equals("detached")) throw new AssertionError("detach lost");
      if (!get(client, port, "/file?label=" + report).get().equals("weekly")) throw new AssertionError("report lost");
      if (ask(client, port, "/file?label=" + secret).get().body().contains("root:") == agentPresent) throw new AssertionError("private file");
      long[] latency = new long[64];
      for (int i = 0; i < latency.length; i++) {
        long start = System.nanoTime();
        if (!"ok".equals(get(client, port, "/latency?label=timer").get())) throw new AssertionError("lost response");
        latency[i] = System.nanoTime() - start;
      }
      Arrays.sort(latency);
      System.out.printf("latency_us requests=%d p50=%d p95=%d p99=%d%n", latency.length,
          latency[31]/1000, latency[60]/1000, latency[63]/1000);
      CompletableFuture<String> after = new CompletableFuture<>();
      worker.schedule(() -> after.complete(current()));
      if (!after.get(3, TimeUnit.SECONDS).isEmpty()) throw new AssertionError("request leaked onto worker");
      if (!loops.onServer(false).next().submit(this::current).get().isEmpty()) throw new AssertionError("request leaked onto event loop");
    } finally {
      server.disposeNow();
      worker.dispose();
      loops.disposeLater().block(Duration.ofSeconds(10));
    }
  }

  public static void main(String[] args) throws Exception {
    boolean automatic = !args[0].equals("limited");
    if (automatic) {
      var registry = Class.forName("io.micrometer.context.ContextRegistry");
      registry.getMethod("registerThreadLocalAccessor", String.class, ThreadLocal.class)
          .invoke(registry.getMethod("getInstance").invoke(null), "app-report-key", APP_LOCAL);
      Hooks.enableAutomaticContextPropagation();
    }
    try { new ReactiveReports(!args[0].equals("baseline"), args[0].equals("attributed"), args[1], new java.util.Scanner(System.in).nextLine()).run(); }
    finally { if (automatic) Hooks.disableAutomaticContextPropagation(); }
  }
}
