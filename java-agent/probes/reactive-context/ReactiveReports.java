import io.micrometer.context.ContextRegistry;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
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

/**
 * An application without servlets. One thread reads all requests, and one other thread does most of the work. A request
 * names a file to read, or a word to print with a command.
 */
public final class ReactiveReports {
  private static final String KEY = "app-report-key";
  private static final ThreadLocal<String> LOCAL = new ThreadLocal<>();
  /** Whether Reactor takes the values of a thread along to the next one. */
  private final boolean carries;
  private final Scheduler worker = Schedulers.newSingle("report-worker");
  private final AtomicInteger arrived = new AtomicInteger();
  private final Sinks.One<Boolean> both = Sinks.one();

  private ReactiveReports(boolean carries) {
    this.carries = carries;
  }

  private String read(String file) throws Exception {
    return Files.readString(Path.of("data").resolve(file));
  }

  private String print(String word) throws Exception {
    Process process = new ProcessBuilder("printf", "%s", word).start();
    return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
  }

  private Mono<Void> handle(ServerWebExchange exchange) {
    String name = exchange.getRequest().getQueryParams().getFirst("name");
    AtomicInteger attempts = new AtomicInteger();
    Mono<String> work = switch (exchange.getRequest().getURI().getPath()) {
      case "/here" -> Mono.fromCallable(() -> read(name));
      case "/worker" -> Mono.fromCallable(() -> read(name)).subscribeOn(worker);
      case "/retry" -> Mono.fromCallable(() -> {
        if (attempts.incrementAndGet() == 1) throw new IllegalStateException("not yet");
        return read(name);
      }).subscribeOn(worker).retry(1);
      case "/timeout" -> Mono.<String>never().timeout(Duration.ofMillis(30)).onErrorResume(late -> Mono.fromCallable(() -> read(name)));
      // Each of two requests waits for the other one, and then the worker does the work for both in turn.
      case "/both" -> Mono.defer(() -> {
        if (arrived.incrementAndGet() == 2) both.tryEmitValue(true);
        return both.asMono();
      }).publishOn(worker).flatMap(ready -> Mono.deferContextual(context -> {
        // What the application itself gives along is still there.
        if (!"kept".equals(context.get(KEY)) || carries && !"kept".equals(LOCAL.get())) return Mono.error(new AssertionError("context lost"));
        return Mono.fromCallable(() -> print(name));
      })).contextWrite(context -> context.put(KEY, "kept"));
      default -> Mono.just("nothing");
    };
    return work.flatMap(text -> exchange.getResponse().writeWith(Mono.just(
        exchange.getResponse().bufferFactory().wrap(text.getBytes(StandardCharsets.UTF_8)))));
  }

  /** @param args {@code carried} when Reactor is to take values along, which needs a library */
  public static void main(String[] args) throws Exception {
    boolean carries = args[0].equals("carried");
    if (carries) {
      Registering.register();
      Hooks.enableAutomaticContextPropagation();
    }
    var adapter = new HttpWebHandlerAdapter(new ReactiveReports(carries)::handle);
    DisposableServer server = HttpServer.create().host("127.0.0.1").port(0).runOn(LoopResources.create("report-http", 1, true), false)
        .handle(new ReactorHttpHandlerAdapter(adapter)).bindNow();
    System.out.println("port " + ((InetSocketAddress) server.address()).getPort());
    while (System.in.read() >= 0) {}
    System.exit(0);
  }

  /** The library is not always there, so only this class names it. */
  private static final class Registering {
    static void register() {
      ContextRegistry.getInstance().registerThreadLocalAccessor(KEY, LOCAL);
    }
  }
}
