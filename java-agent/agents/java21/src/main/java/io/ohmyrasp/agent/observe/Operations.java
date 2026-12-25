package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Assign;
import io.ohmyrasp.agent.core.Author;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Create;
import io.ohmyrasp.agent.core.Database;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Include;
import io.ohmyrasp.agent.core.Language;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Resolve;
import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.detect.DeserializationDetector;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.hook.Findings;
import io.ohmyrasp.agent.hook.HookSupport;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.runtime.OwnRights;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URL;
import java.net.URLConnection;
import java.nio.ByteBuffer;
import java.security.PrivilegedAction;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the hooks saw, as operations. Every method says in one or two lines which operation its arguments mean, has it
 * judged and reported, and throws when the operation must not happen.
 */
public final class Operations {
  /** Engines that are there to run code. Any other engine only computes values. */
  private static final Set<String> SCRIPTS = Set.of("script", "groovy", "javascript", "python", "ruby", "beanshell", "jshell", "jiffle");

  /** Engines that are given text with expressions in it. Any other is given only the expression. */
  private static final Set<String> TEMPLATES = Set.of("template", "el");

  private Operations() {}

  private static boolean off() {
    return Findings.areOff();
  }

  private static Sent judge(Operation operation) {
    return judge(operation, null);
  }

  private static Sent judge(Operation operation, Content content) {
    return judge(operation, content, OhMyRaspHooks.currentRequest());
  }

  /** @return the request that the operation was compared with, or null */
  private static Sent judge(Operation operation, Content content, RequestContext request) {
    return OwnRights.run(new PrivilegedAction<Sent>() {
      @Override
      public Sent run() {
        long started = System.nanoTime();
        try {
          Live seen = new Live(operation, request, content);
          Verdict verdict = Checkpoint.judge(seen);
          RequestContext asking = seen.request() instanceof Arrival arrival ? arrival.context() : request;
          if (verdict.choice() == null && request.active()) Habits.whileServing(operation);
          Findings.report(operation, verdict, verdict.author() == Author.CONTENT ? seen.content() : null, asking, started);
          return seen.request();
        } catch (Throwable failure) {
          Findings.failed(operation.getClass().getSimpleName(), failure);
        }
        return null;
      }
    });
  }

  /** What this thread is busy with, or null. */
  private static Sent sent() {
    RequestContext request = OhMyRaspHooks.currentRequest();
    return request.active() ? Inputs.of(request) : Arrivals.here();
  }

  public static void start(String[] argv) {
    if (off()) return;
    List<String> command = List.of(argv);
    judge(new Start(command, List.of(), Settings.newScript(Start.scriptOf(command))));
  }

  public static void environment(Map<?, ?> variables) {
    if (off() || variables == null) return;
    for (Map.Entry<?, ?> variable : variables.entrySet()) {
      String name = String.valueOf(variable.getKey());
      String value = String.valueOf(variable.getValue());
      if (Start.runsCode(name) && !value.equals(System.getenv(name))) judge(new Start(List.of(), List.of(name + '=' + value)));
    }
  }

  public static void sql(Object receiver, String text) {
    if (off() || text == null) return;
    String driver = receiver == null ? "" : receiver.getClass().getName();
    judge(new Query(text, driver.contains("mysql") || driver.contains("mariadb") ? Language.SQL_BACKSLASH : Language.SQL));
  }

  public static void database(String url) {
    if (!off() && url != null && url.regionMatches(true, 0, "jdbc:", 0, 5)) judge(new Database(url));
  }

  public static void read(Object path) {
    file(path, UseFile.Use.READ);
  }

  public static void write(Object path) {
    file(path, UseFile.Use.WRITE);
  }

  public static void delete(Object path) {
    file(path, UseFile.Use.DELETE);
  }

  public static void list(Object path) {
    file(path, UseFile.Use.LIST);
  }

  private static void file(Object path, UseFile.Use use) {
    // A path may belong to a file system of its own, inside an archive or in memory. That is not a file of this machine.
    if (off() || path == null || !HostFileSystem.contains(path)) return;
    String member = use == UseFile.Use.WRITE ? HookSupport.ARCHIVE_ENTRY.pending() : null;
    String name = path.toString();
    if (use == UseFile.Use.READ && sent() == null) Settings.opened(name);
    boolean served = use != UseFile.Use.WRITE || !UseFile.isRunnable(name) || WebRoots.serve(name, ServedRequest.object());
    judge(new UseFile(name, use, served), member == null ? null : new Content(Content.Kind.ARCHIVE, member, false));
  }

  public static void connect(Object url) {
    connect(url, null);
  }

  /** @param address the address that the host of {@code url} turned out to have, or null */
  public static void connect(Object url, String address) {
    if (!off()) connect(url, address, OhMyRaspHooks.currentRequest());
  }

  /** @param request the request that asked for it, which another thread may be serving */
  public static void connect(Object url, String address, RequestContext request) {
    if (off() || url == null) return;
    String text = url instanceof URLConnection connection ? connection.getURL().toString() : url.toString();
    // A class loader opens an archive like this for every class. Nothing connects to anywhere.
    if (text.startsWith("jar:file:") || text.startsWith("jar:nested:") || text.startsWith("jrt:")) return;
    judge(new Connect(text, address), null, request);
  }

  /** The program opens a connection. What it is going to say on it is not known. */
  public static void open(Object socket, SocketAddress address) {
    if (off() || !(address instanceof InetSocketAddress target)) return;
    OwnConnections.opened(socket, target.getAddress());
    // Nobody from outside is there, or an HTTP client told us the whole URL just before.
    RequestContext request = OhMyRaspHooks.currentRequest();
    if (Lookups.wasJudged(target) || !request.active() && !Arrivals.any()) return;
    String host = Lookups.nameOf(target);
    String found = target.getAddress() == null ? null : target.getAddress().getHostAddress();
    judge(new Connect("tcp://" + inUrl(host) + ':' + target.getPort(), found), null, request);
    // A library may have looked up another way of writing the address than the one in the request.
    if (found != null && !found.equals(host) && Address.isNumeric(host)) {
      judge(new Connect("tcp://" + inUrl(found) + ':' + target.getPort(), found), null, request);
    }
  }

  private static String inUrl(String host) {
    return host.indexOf(':') >= 0 && !host.startsWith("[") ? '[' + host + ']' : host;
  }

  public static void resolve(String host) {
    if (!off() && host != null) judge(new Resolve(host));
  }

  /** The server at {@code from} told the program to go on to {@code to}. Who chose the first chose the second. */
  public static void redirect(Object from, String host, RequestContext request) {
    if (off() || from == null || host == null) return;
    judge(new Connect(from.toString(), host, true), null, request);
  }

  public static void sentOn(Object connection, URL from) {
    if (!off()) quietly(() -> Answers.sentOn(connection, from));
  }

  /** A server answers. What it says is the word of whoever named the server. */
  public static void answered(URLConnection connection, Object stream) {
    if (!off()) quietly(() -> Answers.begin(connection, stream));
  }

  public static void answerRead(Object stream, byte[] buffer, int from, int count) {
    if (!off()) quietly(() -> Answers.read(stream, buffer, from, count));
  }

  /** Somebody connected to this program. */
  public static void accepted(Object connection) {
    if (!off()) quietly(() -> Arrivals.accepted(connection));
  }

  public static void openedStream(Object stream, Object socket) {
    if (!off()) quietly(() -> Arrivals.openedStream(stream, socket));
  }

  public static void received(Object from, byte[] buffer, int offset, int count) {
    if (!off()) quietly(() -> Arrivals.received(from, buffer, offset, count));
  }

  public static void received(Object from, ByteBuffer buffer, int count) {
    if (!off()) quietly(() -> Arrivals.received(from, buffer, count));
  }

  public static void receivedByNetty(Object channel, ByteBuffer buffer, int count) {
    if (!off()) quietly(() -> Arrivals.receivedByNetty(channel, buffer, count));
  }

  public static Object receiving(Object from, ByteBuffer[] buffers, int offset, int length) {
    if (off()) return null;
    try {
      return Arrivals.positions(from, buffers, offset, length);
    } catch (RuntimeException | Error failure) {
      Findings.failed("note", failure);
      return null;
    }
  }

  public static void received(Object from, ByteBuffer[] buffers, int offset, Object positions) {
    if (!off()) quietly(() -> Arrivals.received(from, buffers, offset, (int[]) positions));
  }

  private static void quietly(Runnable note) {
    try {
      note.run();
    } catch (RuntimeException | Error failure) {
      Findings.failed("note", failure);
    }
  }

  /** A library replaces the variable called {@code name}, which stood in a text, by what the name says to look up. */
  public static void substitute(String name) {
    if (!off() && name != null && name.indexOf(':') > 0) Contents.begin(Content.Kind.EXPRESSION, name, sent());
  }

  public static void load(Object from) {
    if (!off() && from != null) judge(new Load(from.toString(), false));
  }

  public static void library(String path) {
    if (!off() && path != null) judge(new Load(path, true));
  }

  public static void configuration(Object locations) {
    if (off() || locations == null) return;
    for (String location : HookSupport.springConfigLocations(locations)) judge(new Load(location, false));
  }

  /** An XML parser is about to open {@code target}, which a document names. The document itself is called {@code [xml]}. */
  public static void entity(URL target, String name, Object source) {
    if (off() || target == null || "[xml]".equals(name)) return;
    include(target.toExternalForm(), HookSupport.invokeString(source, "getBaseSystemId").orElse(null), "[dtd]".equals(name));
  }

  public static void attachment(Object location) {
    if (!off() && location != null) include(location.toString(), null, false);
  }

  private static void include(String location, String base, boolean definition) {
    Sent sent = sent();
    judge(new Include(location, base, definition), new Content(Content.Kind.DOCUMENT, null, sent != null && sent.hasReferences()));
  }

  public static void evaluate(String engine, Object text) {
    if (off() || text == null) return;
    if (engine.equals("xpath")) {
      judge(new Query(text.toString(), Language.XPATH));
      return;
    }
    if (text instanceof String expression && Contents.isHandedOn(expression)) return;
    boolean script = SCRIPTS.contains(engine);
    Language language = script ? Language.SCRIPT : TEMPLATES.contains(engine) ? Language.TEMPLATE : Language.EXPRESSION;
    Sent request = text instanceof String expression ? judge(new Evaluate(expression, language)) : sent();
    Contents.begin(script ? Content.Kind.SCRIPT : Content.Kind.EXPRESSION, text, request);
  }

  /** The program writes {@code text} to {@code file}, which matters when the file is code for this server or for another program. */
  public static void generate(Object file, String text) {
    if (off() || file == null || text == null || text.isBlank()) return;
    String path = file.toString();
    boolean runnable = UseFile.isRunnable(path);
    if (!runnable && !UseFile.isScript(path)) return;
    judge(new UseFile(path, UseFile.Use.WRITE, runnable && WebRoots.serve(path, ServedRequest.object()), text.trim()));
  }

  public static void compile(Object source) {
    if (off() || source == null) return;
    String text = HookSupport.javaSourceText(source);
    if (text != null && !text.isEmpty()) judge(new Evaluate(text, Language.EXPRESSION));
  }

  public static void compileAll(Object sources) {
    if (off() || sources == null) return;
    for (String text : HookSupport.javaSourceTexts(sources)) judge(new Evaluate(text, Language.EXPRESSION));
  }

  /** Objects are read from a stream that the request brought. */
  public static void rebuildWhatItSent() {
    if (!off()) Contents.begin(Content.Kind.OBJECTS, null, null);
  }

  /** Data named a type, and a library looks for the class file of that name. */
  public static void find(String resource) {
    if (!off() && resource != null) judge(new Load(resource, false), new Content(Content.Kind.OBJECTS, null, false));
  }

  /** Data named a type to create. */
  public static void create(String type) {
    if (off() || type == null || !DeserializationDetector.isDangerousDeserializationType(type)) return;
    judge(new Create(type), new Content(Content.Kind.OBJECTS, null, false));
  }

  public static void createInsteadOf(Class<?> expected, Class<?> type) {
    if (off() || type == null || expected.isAssignableFrom(type)) return;
    judge(new Create(type.getName()), new Content(Content.Kind.OBJECTS, null, false));
  }

  /** Arguments given to the management interface: the address of a configuration, or the file to write a report to. */
  public static void manage(List<String> arguments) {
    if (off()) return;
    for (String argument : arguments) {
      for (String word : argument.split("[\\s,]+")) {
        String value = word.substring(word.indexOf('=') + 1);
        if (value.startsWith("http://") || value.startsWith("https://") || value.startsWith("ldap") || value.startsWith("rmi://")) judge(new Load(value, false));
        else if (value.indexOf('/') >= 0 || value.indexOf('\\') >= 0) judge(new UseFile(value, UseFile.Use.WRITE, true));
      }
    }
  }

  /**
   * A request comes in. None of the program's code has seen it yet.
   *
   * @param included the page of which the request says that this server is including it, or null
   */
  public static void enter(RequestContext request, String included) {
    if (off() || !request.active()) return;
    judge(new Serve(request.uri(), Serve.By.CLIENT), null, request);
    if (included != null) judge(new Serve(included, Serve.By.FORGED), null, request);
  }

  /** The program hands the request on to another page of its own. */
  public static void forward(String page) {
    if (!off() && page != null && OhMyRaspHooks.currentRequest().active()) judge(new Serve(page, Serve.By.PROGRAM));
  }

  /** The names of a form's fields may be paths into the program's objects. */
  public static void request(RequestContext request) {
    if (off() || !request.active()) return;
    for (String name : request.inputParameters().keySet()) {
      if (name.indexOf('.') >= 0 || name.indexOf('[') >= 0) judge(new Assign(name), null, request);
    }
  }
}
