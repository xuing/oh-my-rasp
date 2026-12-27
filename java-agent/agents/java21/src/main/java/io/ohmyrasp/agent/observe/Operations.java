package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Assign;
import io.ohmyrasp.agent.core.Author;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Create;
import io.ohmyrasp.agent.core.Database;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Include;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Language;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Resolve;
import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.core.Show;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.hook.Findings;
import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.runtime.OwnRights;
import io.ohmyrasp.agent.util.WeakOwners;
import java.io.File;
import java.io.InputStream;
import java.io.Reader;
import java.lang.ref.WeakReference;
import java.net.InetSocketAddress;
import java.net.MalformedURLException;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.PrivilegedAction;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.concurrent.Future;

/**
 * What the hooks saw, as operations. Every method says in one or two lines which operation its arguments mean, has it
 * judged and reported, and throws when the operation must not happen.
 */
public final class Operations {
  /** Engines that undo escapes such as the one for a quote before they read anything, as a Java compiler does. */
  private static final Set<String> UNESCAPE_FIRST = Set.of("ognl", "groovy", "beanshell", "jshell");

  /** A page that a thread is going to ask for, and the request for which it does that. A request may hold megabytes, and a thread lives long. */
  private record Page(String url, WeakReference<RequestContext> request) {}

  /** The last one that nobody refused. */
  private static final ThreadLocal<Page> PAGE = new ThreadLocal<>();
  private static final Pattern BLANKS = Pattern.compile("\\s+");
  private static final Pattern BETWEEN_WORDS = Pattern.compile("[\\s,]+");
  /** So much is looked at of what is written at once, and of what the management interface is given. */
  private static final int LONGEST_CODE = 1 << 22;
  private static final int MOST_ARGUMENTS = 1 << 10;
  private static final int DEEPEST = 4;
  /** The rights to a file as Windows numbers them. */
  private static final int FILE_READ_DATA = 0x1;
  private static final int FILE_WRITE_DATA = 0x2;
  private static final int FILE_APPEND_DATA = 0x4;
  private static final int GENERIC_ALL = 0x10000000;
  private static final int GENERIC_WRITE = 0x40000000;
  private static final int GENERIC_READ = 0x80000000;

  /** Who asked for the requests that an HTTP client sends from threads of its own. */
  private static final WeakOwners<RequestContext> ASKED_BY = new WeakOwners<>();

  /** The file that turned out last to hold no code. A log writes the same file all day. */
  private static volatile String plainFile;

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
    return judge(new Live(operation, request, content), request);
  }

  private static Sent judge(Live seen, RequestContext request) {
    return OwnRights.run(new PrivilegedAction<Sent>() {
      @Override
      public Sent run() {
        long started = System.nanoTime();
        try {
          if (seen.isLoaders()) return null;
          seen.callByName();
          Verdict verdict = Judge.judge(seen);
          if (seen.application(verdict) instanceof Live application) return judge(application, request);
          Checkpoint.passed(seen, verdict);
          seen.verdict = verdict;
          RequestContext asking = seen.request() instanceof Arrival || seen.request() instanceof SentFile ? written(seen.request()) : request;
          seen.remember(verdict);
          verdict = seen.toTell(verdict);
          if (verdict.action() == Action.RECORD && !seen.isNews(verdict, asking)) verdict = Verdict.NOTHING;
          Findings.report(seen.operation(), verdict, verdict.author() == Author.CONTENT ? seen.content() : null, asking, started);
          return seen.request();
        } catch (Throwable failure) {
          Findings.failed(seen.operation().getClass().getSimpleName(), failure);
        } finally {
          // A thread of an HTTP client works for many, and nobody tells it when one of them has got the answer.
          if (request.active() && !ServedRequest.is(request)) Inputs.forget();
        }
        return null;
      }
    });
  }

  /** What this thread is busy with, or null. */
  static Sent sent() {
    RequestContext request = OhMyRaspHooks.currentRequest();
    return request.active() ? Inputs.of(request) : Arrivals.here();
  }

  /** The same as the rest of the agent writes a request down. */
  public static RequestContext request() {
    return written(sent());
  }

  private static RequestContext written(Sent request) {
    if (request instanceof SentFile file) return written(file.message);
    return request instanceof Arrival message ? message.context() : OhMyRaspHooks.currentRequest();
  }

  /** The request that brought {@code text}, which another thread may have read, or null. */
  static RequestContext bringing(String text) {
    Sent request = sent();
    if (request == null || !request.brought(text)) request = Arrivals.holding(text.getBytes(StandardCharsets.ISO_8859_1));
    return request == null ? null : written(request);
  }

  public static void start(String[] argv) {
    if (off()) return;
    List<String> command = List.of(argv);
    List<String> files = Start.scriptsOf(command);
    String script = Settings.newScript(files);
    judge(new Start(command, List.of(), script));
    // A program that a client sent is code of his, whatever its name is here.
    for (String file : script == null ? files : List.<String>of()) if (SentFile.at(new File(file)) instanceof SentFile sent) run(sent, false);
  }

  /**
   * A library starts a program without the platform, which refuses a zero in what it is told. Below Java another argument or
   * another variable begins behind one.
   *
   * @param program the file to run, or nothing where the first word names it
   * @param environment what the program finds there, each a name, an equals sign and a value
   */
  public static void start(String program, List<?> words, Object[] environment) {
    if (off() || words == null || words.isEmpty()) return;
    var command = new String[words.size()];
    for (int i = 0; i < command.length; i++) command[i] = Ask.text(words.get(i));
    if (program != null && !program.isEmpty()) command[0] = program;
    start(command);
    var variables = new HashMap<String, String>();
    for (Object each : environment == null ? new Object[0] : environment) {
      for (String variable : Ask.text(each).split("\0")) {
        int equals = variable.indexOf('=');
        if (equals > 0) variables.put(variable.substring(0, equals), variable.substring(equals + 1));
      }
    }
    environment(variables);
  }

  public static void environment(Map<?, ?> variables) {
    if (off() || variables == null) return;
    for (Map.Entry<?, ?> variable : variables.entrySet()) {
      String name = String.valueOf(variable.getKey());
      String value = String.valueOf(variable.getValue());
      if (Start.runsCode(name) && !value.equals(System.getenv(name))) judge(new Start(List.of(), List.of(name + '=' + value), null));
    }
  }

  public static void sql(Object receiver, String text) {
    if (off() || text == null) return;
    String driver = receiver == null ? "" : receiver.getClass().getName();
    judge(new Query(text, driver.contains("mysql") || driver.contains("mariadb") ? Language.SQL_BACKSLASH : Language.SQL));
  }

  /** @param language the name of a {@link Language} */
  public static void query(String language, Object text) {
    if (!off() && text != null) judge(new Query(Ask.text(text), Language.valueOf(language)));
  }

  /** The program opens a database. The driver takes options from the address and from {@code properties}. */
  public static void database(String url, Properties properties) {
    if (off() || url == null || !url.regionMatches(true, 0, "jdbc:", 0, 5)) return;
    var opened = new StringBuilder(url);
    // The properties hold the password as well, so we only take those that a driver runs code for.
    if (properties != null) {
      for (String name : properties.stringPropertyNames()) {
        String value = properties.getProperty(name);
        if (Database.isDangerous(name, value)) opened.append(';').append(name).append('=').append(value);
      }
    }
    judge(new Database(opened.toString()));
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

  /** The program is about to put the file or the directory {@code from} at {@code to}. Whoever sent what is in it sent that. */
  public static void move(Object from, Object to) {
    if (off() || from == null || to == null || !HostFileSystem.contains(from) || !HostFileSystem.contains(to)) return;
    privately(() -> Arrivals.follow(new File(Ask.text(from)), new File(Ask.text(to))));
  }

  public static void dump(String path) {
    file(path, UseFile.Use.DUMP);
  }

  /** @param names what the program got, or null when there is no such directory */
  public static void list(Object names, Object directory) {
    if (names != null) file(directory, UseFile.Use.LIST);
  }

  /** @param mode the flags of the system call: the second bit means that the program may write */
  public static void openRandomly(String path, int mode) {
    file(path, (mode & 2) == 0 ? UseFile.Use.READ : UseFile.Use.WRITE);
  }

  /** @param directory an open directory that {@code path} starts from, or -1 */
  public static void openChannel(int directory, Object path, boolean read, boolean write) {
    if (off() || !read && !write) return;
    file(directory == -1 || !(path instanceof Path below) ? path : HostFileSystem.below(directory, below), write ? UseFile.Use.WRITE : UseFile.Use.READ);
  }

  /** @param access what Windows is asked to allow. Programs also open files to look at their dates and sizes. */
  public static void openOnWindows(String path, int access) {
    if ((access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0) file(path, UseFile.Use.WRITE);
    else if ((access & (GENERIC_READ | FILE_READ_DATA)) != 0) file(path, UseFile.Use.READ);
  }

  private static void file(Object path, UseFile.Use use) {
    // A path may belong to a file system of its own, inside an archive or in memory. That is not a file of this machine.
    if (off() || path == null || !HostFileSystem.contains(path)) return;
    String name = Ask.text(path);
    if (use == UseFile.Use.READ) Unpacking.opened(name);
    Unpacking archive = use == UseFile.Use.WRITE ? Unpacking.into(name) : null;
    Sent request = sent();
    if (use == UseFile.Use.READ && request == null) Settings.opened(name);
    judge(new UseFile(name, use, kept(name, use, request)), archive == null || !archive.leadsElsewhere() ? null : new Content(Content.Kind.ARCHIVE, archive.name(), false));
  }

  /**
   * What {@code file} is kept for. A failure of ours has to end here: a class of the platform may open the file to set itself
   * up, and could never be used again.
   */
  private static UseFile.Kept kept(String file, UseFile.Use use, Sent request) {
    try {
      if (isRun(file, use)) return UseFile.Kept.TO_RUN;
      if (request != null && request.glance(Glance.For.PATHS).mayNameFiles() && request.index().namesFiles()) return OwnRights.run((PrivilegedAction<UseFile.Kept>) () -> Keeping.at(file));
    } catch (RuntimeException | Error failure) {
      Findings.failed("UseFile", failure);
    }
    return UseFile.Kept.NOT_KNOWN;
  }

  /** Whether the program puts something where a server runs it, or changes what a server sets an application up by. */
  private static boolean isRun(String file, UseFile.Use use) {
    boolean writes = use == UseFile.Use.WRITE;
    return (writes && UseFile.isRunnable(file) || (writes || use == UseFile.Use.DELETE) && UseFile.isHidden(file)) && WebRoots.serve(file, ServedRequest.object());
  }

  public static void connect(URL url) {
    if (!off() && url != null) connect(textOf(url), null, OhMyRaspHooks.currentRequest());
  }

  /** As the platform writes an address. A protocol of the program may write it in another way, and open a connection to do so. */
  private static String textOf(URL url) {
    String server = url.getAuthority() == null || url.getAuthority().isEmpty() ? "" : "//" + url.getAuthority();
    return url.getProtocol() + ':' + server + url.getFile() + (url.getRef() == null ? "" : '#' + url.getRef());
  }

  /**
   * @param address the address that the host of {@code url} turned out to have, or null
   * @param request the request that asked for it, which another thread may be serving
   */
  private static void connect(Object url, String address, RequestContext request) {
    String text = url.toString();
    // A class loader opens an archive like this for every class. Nothing connects to anywhere.
    if (text.startsWith("jar:file:") || text.startsWith("jar:nested:") || text.startsWith("jrt:")) return;
    PAGE.remove();
    judge(new Connect(text, address, false), null, request);
    if (text.startsWith("http")) PAGE.set(new Page(text, new WeakReference<>(request)));
  }

  /** The connection for the page that this thread is going to ask for. That page says more about it than the place does. */
  private static Connect forPage(Connect connection, RequestContext request) {
    if (!(PAGE.get() instanceof Page page) || page.request.get() != request) return connection;
    var asks = new Connect(page.url, connection.address(), false);
    return asks.place().equals(connection.place()) ? asks : connection;
  }

  /** This thread, which serves {@code request}, may hand it to others soon. */
  public static void handsOver(RequestContext request) {
    if (!off()) Arrivals.handsOver(request);
  }

  /** The program opens a connection. What it is going to say on it is not known. */
  public static void open(Object socket, SocketAddress address) {
    if (off() || !(address instanceof InetSocketAddress target)) return;
    OwnConnections.opened(socket, target);
    String host = Lookups.hostOf(target);
    String found = target.getAddress() == null ? null : target.getAddress().getHostAddress();
    // An address in numbers has many spellings, and a library may have looked up another one than the request holds.
    String url = "tcp://" + inUrl(found != null && Address.isNumeric(host) ? Address.plain(found) : host) + ':' + target.getPort();
    var connect = new Connect(url, found, false);
    RequestContext request = OhMyRaspHooks.currentRequest();
    if (!request.active() && !Arrivals.any()) {
      // Nobody from outside is there. It is the program's own affair, such as its database.
      Habits.add(connect);
      return;
    }
    judge(forPage(connect, request), null, request);
    String sender = Redirects.senderTo(host, found, target.getPort(), socket, request);
    if (sender != null && !sender.equals(url)) redirect(sender, found == null ? host : found, request);
    quietly(() -> Redirects.opened(socket, url));
  }

  private static String inUrl(String host) {
    return host.indexOf(':') >= 0 && !host.startsWith("[") ? '[' + host + ']' : host;
  }

  public static void resolve(String host) {
    if (off() || host == null) return;
    judge(new Resolve(host));
    if (Contents.hashesUrl()) judge(new Create("java.net.URL"), new Content(Content.Kind.OBJECTS, null, false));
  }

  /** The server at {@code from} told the program to go on to {@code host}. Who chose the first chose the second. */
  private static void redirect(Object from, String host, RequestContext request) {
    if (host != null) judge(new Connect(from.toString(), host, true), null, request);
  }

  /** {@code connection} goes on to {@code to}, because the server at {@code from} said so. */
  public static void movedOn(Object connection, URL to, URL from) {
    if (off() || from == null || to == null || !to.getProtocol().startsWith("http")) return;
    redirect(from, to.getHost(), OhMyRaspHooks.currentRequest());
    quietly(() -> Answers.sentOn(connection, from));
  }

  /** An HTTP client is asked to send {@code message}. It works on threads of its own, but this is still the program's. */
  public static void send(Object message, URI uri) {
    if (off() || uri == null) return;
    RequestContext request = OhMyRaspHooks.currentRequest();
    if (request.active()) ASKED_BY.put(message, request);
    connect(uri, null, request);
  }

  /** The client sends {@code next} in place of {@code previous}, because the server at {@code from} said so. */
  public static void sendOn(Object next, Object previous, URI from, URI to) {
    if (off() || next == null || from == null || to == null) return;
    sendAgain(next, previous);
    redirect(from, to.getHost(), askedBy(previous));
  }

  /** The client sends the same once more, this time with a password. */
  public static void sendAgain(Object next, Object previous) {
    if (!off() && next != null && ASKED_BY.get(previous) instanceof RequestContext request) ASKED_BY.put(next, request);
  }

  /** The client knows where the host of {@code uri} is. */
  public static void sendTo(Object message, URI uri, InetSocketAddress address) {
    if (!off() && uri != null && address != null && !address.isUnresolved()) connect(uri, address.getAddress().getHostAddress(), askedBy(message));
  }

  private static RequestContext askedBy(Object message) {
    return ASKED_BY.get(message) instanceof RequestContext request ? request : RequestContext.empty();
  }

  /** A server answers. What it says is the word of whoever named the server. */
  public static void answered(URLConnection connection, Object stream) {
    if (!off()) quietly(() -> Answers.begin(connection, stream));
  }

  public static void answerRead(Object stream, byte[] buffer, int from, int count) {
    if (!off()) quietly(() -> Answers.read(stream, buffer, from, count));
  }

  /** A cipher made {@code after} of {@code count} bytes of {@code before}. */
  public static void turned(byte[] before, int from, int count, byte[] after) {
    if (off()) return;
    Sent request = sent();
    quietly(() -> Sealed.turned(request, before, from, count, after));
  }

  /** Somebody connected to this program. */
  public static void accepted(Object connection) {
    if (!off()) quietly(() -> Arrivals.accepted(connection));
  }

  public static void openedStream(Object stream, Object socket) {
    if (off()) return;
    quietly(() -> Arrivals.openedStream(stream, socket));
    quietly(() -> Redirects.openedStream(stream, socket));
  }

  public static void received(Object from, byte[] buffer, int offset, int count) {
    if (off()) return;
    quietly(() -> Arrivals.received(from, buffer, offset, count));
    quietly(() -> Redirects.read(from, buffer, offset, count));
  }

  public static void received(Object from, ByteBuffer buffer, int count) {
    if (off()) return;
    quietly(() -> Arrivals.received(from, buffer, count));
    quietly(() -> Redirects.read(from, buffer, count));
  }

  public static void receivedByNetty(Object pipeline, Object message) {
    if (off()) return;
    quietly(() -> Arrivals.receivedByNetty(pipeline, message));
    quietly(() -> Redirects.readByNetty(pipeline, message));
  }

  public static Object receiving(Object from, ByteBuffer[] buffers, int offset, int length) {
    if (off()) return null;
    try {
      return Arrivals.hears(from) || Redirects.reads(from) ? Filling.of(buffers, offset, length) : null;
    } catch (RuntimeException | Error failure) {
      Findings.failed("note", failure);
      return null;
    }
  }

  /** The program reads from an asynchronous channel. @return the handler to call when the bytes are there */
  @SuppressWarnings("unchecked")
  public static CompletionHandler<?, ?> receiving(Object from, ByteBuffer one, ByteBuffer[] several, CompletionHandler<?, ?> own) {
    if (own == null) return null;
    ByteBuffer[] buffers = several == null ? new ByteBuffer[] {one} : several;
    Object token = receiving(from, buffers, 0, buffers.length);
    return token == null ? own : new AsynchronousRead.Handler<>(from, token, (CompletionHandler<Number, Object>) own);
  }

  /** The same without a handler. @return what the program asks for the number of bytes */
  @SuppressWarnings("unchecked")
  public static Future<?> receiving(Object from, ByteBuffer buffer, Future<?> own) {
    boolean isKnown = own != null && receiving(from, new ByteBuffer[] {buffer}, 0, 1) != null;
    return isKnown ? new AsynchronousRead.Answer(from, buffer, (Future<Integer>) own) : own;
  }

  /** @param token what {@link #receiving(Object, ByteBuffer[], int, int)} gave out before */
  public static void received(Object from, Object token) {
    if (off()) return;
    quietly(() -> Arrivals.received(from, (Filling) token));
    quietly(() -> Redirects.read(from, (Filling) token));
  }

  /** The same with our own rights. */
  private static void privately(Runnable note) {
    quietly(() -> OwnRights.run((PrivilegedAction<Void>) () -> {
      note.run();
      return null;
    }));
  }

  static void quietly(Runnable note) {
    try {
      note.run();
    } catch (RuntimeException | Error failure) {
      Findings.failed("note", failure);
    }
  }

  /** A library replaces the variable called {@code name}, which stood in a text, by what the name says to look up. */
  public static void substitute(String name) {
    if (!off() && name != null && name.indexOf(':') > 0 && Contents.given(Content.Kind.EXPRESSION, name) instanceof Contents given) given.begin(sent());
  }

  /** The program asks a directory for an object. A name may be an address of its own, and then that place answers. */
  public static void lookup(Object name) {
    if (off() || name == null) return;
    String text = Ask.text(name);
    int scheme = text.indexOf(':');
    int path = text.indexOf('/');
    if (path == 0 && text.startsWith("//")) judge(new Load("rmi:" + text, false));
    else if (scheme > 0 && (path < 0 || scheme < path) && !text.startsWith("java:")) judge(new Load(text, false));
  }

  /** The same for a name that means an object in the directory to which {@code context} is connected. */
  public static void lookup(Object context, Object name) {
    if (off() || context == null || name == null) return;
    String text = Ask.text(name);
    if (text.startsWith("java:") || !(Ask.of(context, "getEnvironment") instanceof Map<?, ?> environment)) return;
    for (String place : placesOf(environment)) if (isLdap(place)) judge(new Load(place + '/' + text, false));
  }

  /**
   * The program connects to a directory. With LDAP that brings nothing yet. Products are told where the people of a company
   * are kept, and connect to see whether it is right.
   */
  public static void directory(Map<?, ?> environment) {
    if (off() || environment == null) return;
    for (String place : placesOf(environment)) if (!isLdap(place)) judge(new Load(place, false));
  }

  /** The places of a directory, of which the program takes the first that answers. */
  private static String[] placesOf(Map<?, ?> environment) {
    return Ask.with(environment, "get", "java.naming.provider.url") instanceof String places ? BLANKS.split(places.trim()) : new String[0];
  }

  private static boolean isLdap(String place) {
    return place.regionMatches(true, 0, "ldap://", 0, 7) || place.regionMatches(true, 0, "ldaps://", 0, 8);
  }

  /** A class loader is going to look for classes in {@code places}, one address or file, or more. */
  public static void loader(Object places) {
    if (off() || places == null) return;
    for (Object place : places instanceof Object[] all ? all : new Object[] {places}) {
      if (place instanceof File file && SentFile.at(file) instanceof SentFile sent) run(sent, false);
      String text = place == null ? "" : Ask.text(place);
      boolean isWithin = text.startsWith("jar:");
      if (isWithin) text = text.substring(4);
      int host = text.indexOf("://") + 3;
      // Nearly all are files of this machine, and their addresses have no host.
      if (host > 2 && host < text.length() && text.charAt(host) != '/') {
        judge(new Load(text, false));
      } else if (text.startsWith("file:")) {
        int end = isWithin ? text.indexOf("!/") : -1;
        if (SentFile.at(end < 0 ? text : text.substring(0, end)) instanceof SentFile sent) run(sent, false);
      }
    }
  }

  public static void library(String path) {
    if (off() || path == null) return;
    if (SentFile.at(new File(path)) instanceof SentFile sent) run(sent, true);
    else judge(new Load(path, true));
  }

  private static void run(SentFile sent, boolean isLibrary) {
    judge(new Live(new Load(sent.path(), isLibrary, true), sent), written(sent));
  }

  /** Spring builds objects from {@code resource}. Whoever wrote it chose their classes. */
  public static void configuration(Object resource) {
    if (!off() && Ask.of(resource, "getURL") instanceof URL place) judge(new Load(place.toString(), false));
  }

  /** Spring has read the configuration of an application. */
  public static void settings(Object environment) {
    if (!off()) quietly(() -> Settings.complete(environment));
  }

  /**
   * An XML parser is about to open {@code target}. A document itself is called {@code [xml]}, and it has the address of
   * another one only when that one names it.
   */
  public static void entity(URL target, String name, String base) {
    boolean isDocument = "[xml]".equals(name);
    if (off() || target == null || isDocument && base == null) return;
    include(target.toExternalForm(), base, "[dtd]".equals(name) || isDocument && CallStack.has("xerces.", ".impl.xs."));
  }

  /** How the readers of documents tell the address of the one at work. */
  private static final String[] BASES = {"getBaseURL", "getBaseUri", "getBaseURI", "getDocumentBaseURI"};

  /**
   * Something is about to be opened because {@code document} names it. Ordinary documents name schemas, pictures and
   * stylesheets by their public address, as they do type definitions.
   */
  public static void reference(Object target, Object document) {
    if (off() || target == null) return;
    String location = Ask.text(target);
    // What stands in the document itself is not opened.
    if (location.isEmpty() || location.startsWith("#") || location.startsWith("data:")) return;
    Object base = document;
    for (String question : BASES) if (base == document && Ask.of(document, question) instanceof Object address) base = address;
    URL from = base == null ? null : address(null, Ask.text(base));
    // Some only give the answer, not what it is made of.
    URL at = Ask.with(document, "resolveAgainstBaseUri", location) instanceof URL full ? full : address(from, location);
    include(at == null ? location : at.toExternalForm(), from == null ? null : from.toExternalForm(), true);
  }

  private static URL address(URL from, String text) {
    try {
      return new URL(from, text);
    } catch (MalformedURLException noAddress) {
      return null;
    }
  }

  public static void attachment(Object location) {
    if (!off() && location != null) include(Ask.text(location), null, false);
  }

  private static void include(String location, String base, boolean definition) {
    judge(new Include(location, base, definition), new Content(Content.Kind.DOCUMENT, null, false));
  }

  /** An interpreter is given {@code source}: a text, or an object that stands for one. */
  public static void evaluate(String engine, Object source) {
    if (off() || source == null) return;
    // FreeMarker reads its templates long before it runs them. We ask for the text of one when it does something.
    Object text = engine.equals("freemarker") ? source : Contents.textOf(source);
    // Nobody can tell what is in a reader that does not go back.
    if ("".equals(text) && (source instanceof Reader || source instanceof InputStream)) return;
    if (text instanceof String written && UNESCAPE_FIRST.contains(engine)) text = Evaluate.unescaped(written);
    Language language = languageOf(engine);
    Contents given = Contents.given(language.isScript() ? Content.Kind.SCRIPT : Content.Kind.EXPRESSION, text);
    if (given == null) return;
    Sent request = text instanceof String expression ? judge(new Evaluate(expression, language)) : sent();
    given.begin(request);
  }

  /** What an engine reads: a program, a text with expressions in it, or only an expression. */
  private static Language languageOf(String engine) {
    return switch (engine) {
      case "script", "groovy", "beanshell", "jshell", "jiffle" -> Language.SCRIPT;
      case "javascript" -> Language.JAVASCRIPT;
      case "python", "ruby" -> Language.SCRIPT_HASH;
      case "template", "el" -> Language.TEMPLATE;
      case "velocity" -> Language.TEMPLATE_DOUBLED;
      case "pebble", "jinjava", "handlebars" -> Language.TEMPLATE_BRACES;
      case "rythm" -> Language.TEMPLATE_AT;
      case "spel" -> Language.EXPRESSION_DOUBLED;
      case "jxpath" -> Language.XPATH;
      default -> Language.EXPRESSION;
    };
  }

  /**
   * An engine made something of a text, and will work on that later.
   *
   * @param text the text, or something that was made of it before
   */
  public static void read(Object made, Object text) {
    if (!off() && made != null && text != null) Contents.read(made, text);
  }

  /** The same, when the method that made it was given the text by {@link #evaluate}. */
  public static void readAs(Object made) {
    if (!off() && made != null) Contents.readAs(made);
  }

  /**
   * An engine works on what it made of a text.
   *
   * @param mayBePart whether {@code made} may stand for a part of it. We only know the text of the whole
   */
  public static void workOn(Object made, boolean mayBePart) {
    if (off() || made == null) return;
    String text = Contents.readFrom(made);
    if (!(mayBePart && text.isEmpty()) && Contents.given(Content.Kind.EXPRESSION, text) instanceof Contents given) given.begin(sent());
  }

  /** The program writes something into an open file. What it is matters when this server or another program runs the file. */
  public static void fill(String path, byte[] bytes, int from, int count) {
    if (isPlain(path) || off() || bytes == null || from < 0 || count <= 0 || count > bytes.length - from) return;
    if (Unpacking.into(path) instanceof Unpacking archive) privately(() -> archive.fills(path, bytes, from, count));
    if (!isText(path)) {
      plainFile = path;
      return;
    }
    String text = new String(bytes, from, count, StandardCharsets.UTF_8).trim();
    if (text.isEmpty()) return;
    judge(new UseFile(path, UseFile.Use.WRITE, isRun(path, UseFile.Use.WRITE) ? UseFile.Kept.TO_RUN : UseFile.Kept.NOT_KNOWN, text));
  }

  public static void fill(String path, ByteBuffer buffer) {
    if (!isPlain(path) && buffer != null) fill(path, new ByteBuffer[] {buffer}, 0, 1);
  }

  /** @param buffers one text, which may be cut anywhere */
  public static void fill(String path, ByteBuffer[] buffers, int from, int count) {
    if (isPlain(path) || off() || buffers == null || from < 0 || count > buffers.length - from) return;
    long size = 0;
    for (int i = from; i < from + count; i++) size += buffers[i].remaining();
    ByteBuffer text = ByteBuffer.allocate((int) Math.min(size, LONGEST_CODE));
    for (int i = from; i < from + count; i++) text.put(Arrivals.cut(buffers[i].duplicate(), text.remaining()));
    fill(path, text.array(), 0, text.position());
  }

  /** @param text a RandomAccessFile writes the lower half of each letter */
  public static void fill(String path, String text) {
    if (isPlain(path) || off() || text == null) return;
    byte[] bytes = new byte[text.length()];
    for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) text.charAt(i);
    fill(path, bytes, 0, bytes.length);
  }

  /** Whether the file called {@code path} holds no code. Every line of every log comes by here. */
  private static boolean isPlain(String path) {
    if (path == null || path == plainFile) return true;
    if (isText(path) || Unpacking.into(path) != null) return false;
    plainFile = path;
    return true;
  }

  /** Whether it is code that can be read: a script, or a page that a server runs. */
  private static boolean isText(String path) {
    return UseFile.isScript(path) || UseFile.isRunnable(path) && UseFile.unpacked(path) == null;
  }

  /** A compiler reads a text of Java. */
  public static void compile(CharSequence source) {
    String text = off() || source == null ? "" : Ask.text(source);
    if (!text.isEmpty()) judge(new Evaluate(Evaluate.unescaped(text), Language.JAVA));
  }

  /** Data named a type, and a library looks for the class file of that name. */
  public static void find(String resource) {
    if (!off() && resource != null) judge(new Load(resource, false), new Content(Content.Kind.OBJECTS, null, false));
  }

  /** Data named a type to create. */
  public static void create(String type) {
    if (off() || type == null || !Gadgets.contain(type)) return;
    judge(new Create(type), new Content(Content.Kind.OBJECTS, null, false));
  }

  public static void createInsteadOf(Class<?> expected, Class<?> type) {
    if (off() || type == null || expected.isAssignableFrom(type)) return;
    judge(new Create(type.getName()), new Content(Content.Kind.OBJECTS, null, false));
  }

  /** Arguments given to the management interface: the address of a configuration, or the file to write a report to. */
  public static void manage(Object[] arguments) {
    if (!off() && arguments != null) manage(arguments, DEEPEST, MOST_ARGUMENTS);
  }

  /**
   * @param deep how many lists may still stand in one another. One may stand in itself, even a thousand times
   * @param most how many arguments and words of them may still be looked at
   * @return what is left of that
   */
  private static int manage(Object[] arguments, int deep, int most) {
    int left = most;
    for (Object argument : arguments) {
      if (--left < 0) break;
      if (argument instanceof Object[] more && deep > 0) left = manage(more, deep - 1, left);
      if (!(argument instanceof String text)) continue;
      for (String word : BETWEEN_WORDS.split(text, MOST_ARGUMENTS)) {
        if (--left < 0) break;
        String value = word.substring(word.indexOf('=') + 1);
        if (value.startsWith("http://") || value.startsWith("https://") || value.startsWith("ldap") || value.startsWith("rmi://")) judge(new Load(value, false));
        else if (value.indexOf('/') >= 0 || value.indexOf('\\') >= 0) judge(new UseFile(value, UseFile.Use.WRITE, UseFile.Kept.TO_RUN));
      }
    }
    return left;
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

  /** A page that goes to a browser makes it run something here. @return whether the client wrote that */
  static boolean show(Show place) {
    RequestContext request = OhMyRaspHooks.currentRequest();
    var seen = new Live(place, request, null);
    judge(seen, request);
    return seen.verdict != null && seen.verdict.choice() != null;
  }

  /** The program read parameters. Their {@code names} may be paths into its objects. */
  public static void request(RequestContext request, Set<String> names) {
    if (off() || !request.active()) return;
    for (String name : names) {
      if (name.indexOf('.') < 0 && name.indexOf('[') < 0) continue;
      var assign = new Assign(name);
      if (request.isNew(assign)) judge(assign, null, request);
    }
  }

  /**
   * The innermost of the program's methods has answered the request. Its login may forget the client from here on.
   *
   * @param isAwaited whether another thread waits to hear who the client is
   */
  public static void answered(boolean isAwaited) {
    if (!off()) privately(() -> Arrivals.answered(ServedRequest.object(), isAwaited));
  }

  /**
   * The agent was taken out. What clients sent takes room that the program can use. And we read a connection piece by piece, so
   * when the agent comes back it knows nothing of those that are open: it has missed what came over them.
   */
  public static void forgetAll() {
    if (HookActivation.active()) return;
    Arrivals.forgetAll();
    Redirects.forgetAll();
    ServedRequest.forgetAll();
  }

  /** The request is answered. This thread will serve others. */
  public static void leave() {
    PAGE.remove();
    Inputs.forget();
    Answers.forget();
    Contents.forget();
    Unpacking.forget();
    Lookups.forget();
    Arrivals.goOn(null);
  }
}
