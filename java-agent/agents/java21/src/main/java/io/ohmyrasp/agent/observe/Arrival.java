package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Taker;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.http.Packed;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.model.RequestContext;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.lang.ref.SoftReference;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.regex.Pattern;

/** A message as it came in over a connection, or as much of it as there is so far. */
final class Arrival extends Sent {
  /** Bytes kept of a request, and of a message whose end we do not know. */
  static final int MOST = 1 << 20;
  static final Pattern LINES = Pattern.compile("\r?\n");
  private static final int MOST_OPENED = 64;
  private static final int MOST_UNPACKED = 1 << 10;
  private static final SentFile NO_TEXTS = new SentFile(null, List.of());
  /** What follows after such a pause is another message, unless the first one is a request that says how long it is. */
  private static final long PAUSE = 1_000_000_000L;

  private static final SoftReference<?> NOTHING = new SoftReference<>(null);
  /** How long to wait for the thread that serves this, and for one that does nothing meanwhile. It may wait for us. */
  private static final long PATIENCE = 1_000_000_000L;
  private static final long LITTLE_PATIENCE = 50_000_000L;
  /** All that can speak for a message being a request that a servlet container names, and what has to. Over HTTP/1 it may have come for another page. */
  static final int FITS = 5;
  static final int MAY_FIT = 4;
  /** No method has a longer name. */
  private static final int LONGEST_NAME = 16;
  /** Most heads are not longer than this. */
  private static final int USUAL_HEAD = 1 << 10;

  final Arrivals.Connection connection;
  final SoftReference<Arrival> here = new SoftReference<>(this);
  /** The thread that read the beginning of this. */
  private final long reader = Thread.currentThread().getId();
  private final Arrivals.Room room;
  private byte[] bytes = {};
  private int size;
  private long touched;
  /** The head of the request to which this belongs when it does not hold that itself, or null when nobody took it out of anything. */
  private final byte[] opening;
  private boolean isRequest;
  private boolean isCut;
  /** Whether whoever took it out of something else says that there is no more of it. */
  private boolean isOver;
  /** The numbers of the parts of what was put together that hold all that this says by now, one with its words and one with its texts, or 0. */
  private volatile int wordsIn;
  private volatile int textsIn;
  /** Where the request ends, or null when it does not say, or when the server has to know better. */
  private RequestEnd end;
  /** What the program's login said of the client while the program was at work on this, or null when nobody asked it. */
  private volatile Caller known;
  /** The same when the program had answered, or null while it had not. */
  private volatile Caller answered;
  /** Whether a login has looked for the client and found nobody. */
  private volatile boolean isGuest;
  private Set<?> credentials;
  /** Whether somebody has waited for one of them already. That was long enough. */
  private volatile boolean isWaitedFor;
  /** The files that the program took out of archives in here and that can be code, in order. Null when there were none. */
  private volatile NavigableSet<String> unpacked;
  /** What the program found when it decrypted something in here. */
  private final Queue<String> opened = new ConcurrentLinkedQueue<>();
  private SoftReference<Http> http = nothing();
  /** What the texts say that came in archives, or {@link #NO_TEXTS}. */
  private SoftReference<SentFile> texts = nothing();
  private SoftReference<RequestContext> context = nothing();

  Arrival(Arrivals.Connection connection, Arrivals.Room room, byte[] opening) {
    this.connection = connection;
    this.room = room;
    this.opening = opening;
    isRequest = opening != null;
  }

  @SuppressWarnings("unchecked")
  private static <T> SoftReference<T> nothing() {
    return (SoftReference<T>) NOTHING;
  }

  /** Whether {@code piece}, which came in over the same connection, belongs to this message. */
  synchronized boolean goesOn(ByteBuffer piece) {
    if (room.left() || isRequest(piece) && !isCutShort()) return false;
    if (isRequest) return !isWhole() || !isSomethingElse(piece);
    return isCutShort() || size < MOST_UNKNOWN && System.nanoTime() - touched < PAUSE;
  }

  /** Whether there are only the first letters of a request so far. */
  private boolean isCutShort() {
    return !isRequest && size > 0 && size < LONGEST_NAME && mayStartRequest(ByteBuffer.wrap(bytes, 0, size));
  }

  synchronized boolean isRequest() {
    return isRequest;
  }

  synchronized void finish() {
    isOver = true;
  }

  synchronized boolean hasLeft() {
    return room.left();
  }

  synchronized int size() {
    return size;
  }

  /** Whether this is a request of which nothing is missing any more. */
  synchronized boolean isWhole() {
    return end != null && end.isWhole();
  }

  /** Whether the client asks to go on in another protocol after this. */
  synchronized boolean isLast() {
    return isWhole() && end.isLast();
  }

  /** Whether the client goes on with a WebSocket after this. */
  synchronized boolean opensSocket() {
    return opening == null && isWhole() && end.opensSocket();
  }

  /** The request up to its body. */
  synchronized byte[] head() {
    return Arrays.copyOf(bytes, end.readHead(bytes, size));
  }

  /**
   * How much speaks for this being the request for {@code page} that came from {@code port} at {@code address}, or 0 when it
   * is not. Two clients may have the same port. But a server in front of this one may make the program believe in another
   * address than ours, and the program may have handed the request on to another page.
   */
  int fits(int port, String address, String page) {
    if (connection.client == null || connection.client.getPort() != port) return 0;
    // A client may send several requests before it reads the first answer.
    return 1 + (Address.plain(address()).equals(address) ? 2 : 0) + (opening == null ? 1 : 0) + (asksFor(page) ? opening == null ? 1 : 2 : 0);
  }

  /** Whether this is a request for {@code page}. Nearly always the first line says so as it is. */
  private synchronized boolean asksFor(String page) {
    int from = 0;
    while (from < size && bytes[from] != ' ') from++;
    int end = ++from + page.length();
    boolean isThere = end < size && (bytes[end] == ' ' || bytes[end] == '?') && new String(bytes, from, page.length(), StandardCharsets.ISO_8859_1).equals(page);
    return isThere || http() instanceof Http request && request.path.equals(page);
  }

  void known(Caller client) {
    known = client;
  }

  /** A login of the program has looked for the client and found nobody. Another one may have let him in, and says so itself when we know it. */
  void unknown() {
    isGuest = true;
  }

  /**
   * This thread does something, and has read nothing since this. When it read the beginning, too, it is at work on it, and the
   * program's login may know for whom. Other threads that read a part of it go on with requests that others have read.
   */
  void learn() {
    if (known == Caller.LET_IN || answered != null || reader != Thread.currentThread().getId()) return;
    Caller client = Login.caller(null);
    if (client != Caller.NOT_KNOWN) known = client;
  }

  void answered(Caller client) {
    answered = client;
  }

  @Override
  public boolean isAnswered() {
    return answered != null;
  }

  /** How long ago the last piece came, in nanoseconds. */
  synchronized long age(long now) {
    return now - touched;
  }

  /** Takes what came in next. When something else follows in the same piece after the end of this request, that is left. */
  synchronized void add(ByteBuffer piece) {
    touched = System.nanoTime();
    // Of a long file only the beginning is kept, and what comes behind that changes nothing.
    if (size == 0 || makeRoom(1) > 0) {
      http = nothing();
      texts = nothing();
      context = nothing();
      saysMore();
    }
    if (!isRequest && size < LONGEST_NAME && isRequest(size == 0 ? piece : beginningWith(piece))) begin();
    // A client may send many requests at once, and none of them is to hold what the others say.
    while (end != null && piece.hasRemaining()) {
      if (!end.hasHead()) keepHead(piece);
      else if (!end.isWhole()) keep(piece, end.readBody(piece) - piece.position());
      else if (isSomethingElse(piece)) return;
      // Some servers read whatever comes until the client is silent.
      else end = null;
    }
    keep(piece, piece.remaining());
  }

  /** What is here and a little of what comes next, which may be the first letters of a request and the others. */
  private ByteBuffer beginningWith(ByteBuffer piece) {
    byte[] both = Arrays.copyOf(bytes, size + Math.min(piece.remaining(), 2 * LONGEST_NAME));
    piece.duplicate().get(both, size, both.length - size);
    return ByteBuffer.wrap(both);
  }

  private void begin() {
    isRequest = true;
    if (opening == null) end = new RequestEnd();
  }

  /** Where the head ends shows only when it is here. So this takes some of the piece, and gives back what is behind the end. */
  private void keepHead(ByteBuffer piece) {
    int from = piece.position() - size;
    keep(piece, Math.max(size, USUAL_HEAD));
    int head = end.readHead(bytes, size);
    if (head < 0) return;
    size = head;
    Arrivals.move(piece, from + head);
  }

  /** Takes the next {@code most} bytes of {@code piece}, and keeps those for which there is room. */
  private void keep(ByteBuffer piece, int most) {
    int count = Math.min(most, piece.remaining());
    int to = piece.position() + count;
    int kept = Math.min(count, makeRoom(count));
    isCut |= kept < count;
    piece.get(bytes, size, kept);
    size += kept;
    Arrivals.move(piece, to);
  }

  /** Whether what comes after the end of this request is none of it. */
  private boolean isSomethingElse(ByteBuffer rest) {
    return end.opensSocket() || mayStartRequest(rest);
  }

  /** @return how many of {@code more} bytes there is room for */
  private int makeRoom(int more) {
    int needed = Math.min(size + more, isRequest ? MOST : MOST_UNKNOWN);
    if (needed > bytes.length) {
      int larger = Math.max(needed, Math.min(MOST, bytes.length * 2));
      if (!room.take(larger - bytes.length)) larger = Math.min(needed, Arrivals.FREE);
      if (larger > bytes.length) bytes = Arrays.copyOf(bytes, larger);
    }
    return Math.max(Math.min(needed, bytes.length) - size, 0);
  }

  /** Takes away what stands at {@code from} and after it. */
  synchronized byte[] cut(int from) {
    byte[] rest = Arrays.copyOfRange(bytes, Math.min(from, size), size);
    size -= rest.length;
    return rest;
  }

  /** Puts {@code text} at {@code at}, before what stands there. */
  synchronized void insert(int at, byte[] text) {
    byte[] rest = cut(at);
    add(ByteBuffer.wrap(text));
    add(ByteBuffer.wrap(rest));
  }

  @Override
  synchronized boolean holds(byte[] piece) {
    return holds(bytes, size, piece) || http() instanceof Http request && request.isPacked() && holds(request.body, request.body.length, piece);
  }

  private static boolean holds(byte[] bytes, int size, byte[] piece) {
    for (int from = 0; from <= size - piece.length; from++) {
      int at = 0;
      while (at < piece.length && bytes[from + at] == piece[at]) at++;
      if (at == piece.length) return true;
    }
    return false;
  }

  @Override
  synchronized void unpacks(String file) {
    NavigableSet<String> files = unpacked;
    if (files == null) unpacked = files = new ConcurrentSkipListSet<>();
    if (files.size() < MOST_UNPACKED && !files.contains(file) && room.take(file.length())) files.add(file);
    Arrivals.bringCode();
  }

  /** Whether the program took {@code file} out of an archive in here, or a class that a loader finds when that is a directory. */
  boolean unpacked(String file) {
    NavigableSet<String> files = unpacked;
    if (files == null) return false;
    if (files.contains(file)) return true;
    for (String below : below(files, file)) if (below.endsWith(".class") && SentFile.isClass(file, below)) return true;
    return false;
  }

  /** The program is about to put what lies at {@code from} at {@code to}. */
  void follows(String from, String to) {
    NavigableSet<String> files = unpacked;
    if (files == null) return;
    if (files.contains(from)) unpacks(to);
    for (String below : new ArrayList<>(below(files, from))) unpacks(to + below.substring(from.length()));
  }

  private static NavigableSet<String> below(NavigableSet<String> files, String directory) {
    return files.subSet(directory + File.separatorChar, true, directory + (char) (File.separatorChar + 1), false);
  }

  /**
   * What the texts say that are in archives in here, or null when there are none. It takes long to unpack them, and few
   * programs run what is in there, so this waits until somebody asks.
   */
  synchronized SentFile texts() {
    SentFile known = texts.get();
    if (known == null) {
      List<String> all = http() instanceof Http request ? Unpacking.texts(request.body) : List.of();
      texts = new SoftReference<>(known = all.isEmpty() ? NO_TEXTS : new SentFile(this, all));
    }
    return known == NO_TEXTS ? null : known;
  }

  /** What is no request can hold anything. */
  @Override
  public synchronized boolean bringsFile() {
    return !(http() instanceof Http request) || request.hasFile();
  }

  private static boolean isRequest(ByteBuffer piece) {
    return startsRequest(piece) && !startsNewerHttp(piece);
  }

  /** Whether the bytes are {@code PRI * HTTP/2.0}, with which a client says that it will speak in frames from now on. */
  private static boolean startsNewerHttp(ByteBuffer piece) {
    int at = piece.position();
    return piece.remaining() > 4 && piece.get(at) == 'P' && piece.get(at + 1) == 'R' && piece.get(at + 2) == 'I' && piece.get(at + 4) == '*';
  }

  /** Whether the bytes begin like {@code GET /}. Many protocols of text begin a message with a word like that. */
  static boolean startsRequest(ByteBuffer piece) {
    int blank = endOfName(piece);
    return blank - piece.position() >= 3 && blank + 1 < piece.limit() && piece.get(blank) == ' ' && piece.get(blank + 1) > ' ';
  }

  /** Whether they do so as far as they go. */
  private static boolean mayStartRequest(ByteBuffer piece) {
    int blank = endOfName(piece);
    return blank == piece.limit() || blank == piece.limit() - 1 && piece.get(blank) == ' ' || startsRequest(piece);
  }

  private static int endOfName(ByteBuffer piece) {
    int at = piece.position();
    while (at < piece.limit() && piece.get(at) >= 'A' && piece.get(at) <= 'Z') at++;
    return at;
  }

  @Override
  synchronized void tell(Taker taker) {
    if (http() instanceof Http request) {
      if (!taker.looksInside()) context().parameters().forEach(taker::addParameter);
      addHead(taker, request.headers, request.path, request.query);
      if (request.body.length > 0) for (RequestBodySnapshot body : context().bodyPieces()) addBody(taker, body, request.headers.get("content-type"));
    } else {
      for (String text : Strings.in(bytes, size)) taker.addMessage(text);
    }
    for (String text : opened) taker.add("decrypted", text);
  }

  /** Only what was decrypted last is kept, because everything is taken apart again each time. */
  @Override
  void opened(String text) {
    opened.add(text);
    if (opened.size() > MOST_OPENED) opened.remove();
    saysMore();
  }

  private synchronized void saysMore() {
    changed();
    if (wordsIn == 0 && textsIn == 0) return;
    wordsIn = 0;
    textsIn = 0;
    Arrivals.saysMore();
  }

  boolean isIn(Together.Part part) {
    return part.number == (part.words != null ? wordsIn : textsIn);
  }

  /**
   * Adds what it says to what others said.
   *
   * @return whether it is in there now. While more is coming in, all of its texts would only have to be added again
   */
  synchronized boolean join(Together.Part part, long now) {
    if (part.words != null) {
      Glance words = glance(Glance.For.WORDS);
      // What hides one message from a glance must not hide all the others.
      part.words.add(words.isHidden() ? Glance.of(index()) : words);
      wordsIn = part.number;
      return true;
    }
    if (!isOver && !isWhole() && now - touched < PAUSE) return false;
    tell(part.texts);
    textsIn = part.number;
    return true;
  }

  private Http http() {
    Http known = http.get();
    if (known == null && isRequest) {
      byte[] whole = bytes;
      int from = opening == null ? 0 : opening.length;
      if (from > 0) {
        whole = Arrays.copyOf(opening, from + size);
        System.arraycopy(bytes, 0, whole, from, size);
      }
      http = new SoftReference<>(known = Http.read(whole, from + size));
    }
    return known;
  }

  private synchronized boolean isForged() {
    return http() instanceof Http request && isForged(request.method, request.headers);
  }

  @Override
  public Caller caller() {
    if (isForged()) return Caller.STRANGER;
    if (answered == null && !connection.speaksHttp && from() != From.FAR) return Caller.PEER;
    Caller client = known();
    // Where this thread serves a request, the login speaks of the one who sent that. Where it does not, it may still know
    // somebody for whom it worked before, so what was said of this message counts more.
    if (client == Caller.NOT_KNOWN && answered == null && ServedRequest.object() == null) client = ofThisThread();
    if (client == Caller.NOT_KNOWN) {
      awaitLogin();
      client = known();
      // Jenkins' command line brings its words with one request, and is let in with another at the same time.
      if (client == Caller.NOT_KNOWN && showsWhoIsLetIn(false)) client = Caller.LET_IN;
    }
    return orBySecret(client);
  }

  /**
   * What the login says of whoever this thread works for. Only what this thread read last is surely what it works on. Anything
   * else may have been sent by somebody of whom it says nothing: a guest looks at a page on which somebody shows what she wrote,
   * and an administrator looks at what a stranger left there. But whoever is let in shows with each request who she is.
   */
  private Caller ofThisThread() {
    Caller client = Login.caller(null);
    return Arrivals.here() == this || client == Caller.LET_IN && showsWhoIsLetIn(true) ? believed(client) : Caller.NOT_KNOWN;
  }

  /**
   * Whether this shows all that somebody showed whom the program let in. One cookie of several says nothing: a server that divides
   * the work among others gives everybody the same.
   *
   * @param isAnybody whether it is enough to show anything while nobody is known who was let in
   */
  private boolean showsWhoIsLetIn(boolean isAnybody) {
    Set<?> shown = credentials();
    if (shown.isEmpty()) return false;
    boolean isOneKnown = false;
    for (Arrival each : Arrivals.lately()) {
      if (each.known != Caller.LET_IN && each.answered != Caller.LET_IN) continue;
      isOneKnown = true;
      Set<?> hers = each.credentials();
      if (!hers.isEmpty() && shown.containsAll(hers)) return true;
    }
    return isAnybody && !isOneKnown;
  }

  /** In another protocol than HTTP somebody logs in once for the whole connection. */
  @Override
  synchronized Set<?> credentials() {
    if (credentials != null) return credentials;
    Set<?> shown = http() instanceof Http request ? credentials(request.headers) : Set.of(connection);
    return isWhole() ? credentials = shown : shown;
  }

  private Caller known() {
    if (opening != null && connection.isLetIn) return Caller.LET_IN;
    Caller last = answered != null ? answered : known;
    if (last != null) return believed(last);
    // No login can know a guest who shows nothing.
    return isGuest && credentials().isEmpty() ? Caller.STRANGER : Caller.NOT_KNOWN;
  }

  /** Only the thread that serves this can ask the login, and one that helps it may be faster. */
  private void awaitLogin() {
    if (connection.client == null || isWaitedFor) return;
    isWaitedFor = true;
    long started = System.nanoTime();
    long worked = started;
    for (long now = started; answered == null && known != Caller.LET_IN && now - started < PATIENCE && now - worked < LITTLE_PATIENCE; now = System.nanoTime()) {
      Thread serving = ServedRequest.awaited(connection.client.getPort(), page -> opening == null || asksFor(page));
      if (serving == null || serving == Thread.currentThread()) return;
      if (serving.getState() == Thread.State.RUNNABLE) worked = now;
      try {
        Thread.sleep(1);
      } catch (InterruptedException stop) {
        Thread.currentThread().interrupt();
        return;
      }
    }
  }

  @Override
  public synchronized From from() {
    // A server in front of this one, on the same machine, speaks HTTP and does not always say for whom.
    if (connection.isHere && !connection.speaksHttp) return From.HERE;
    return from(address(), http() instanceof Http request ? request.headers : Map.of());
  }

  @Override
  public synchronized Cause cause() {
    return http() instanceof Http request ? cause(request.headers) : Cause.NOT_KNOWN;
  }

  /** Of a file or of what no language is written in nobody expects to see all. */
  @Override
  public synchronized boolean isCut() {
    return isCut && http() instanceof Http request && !request.isBinary();
  }

  @Override
  public int port() {
    return connection.port;
  }

  private String address() {
    InetSocketAddress client = connection.client;
    return client == null || client.getAddress() == null ? "" : client.getAddress().getHostAddress();
  }

  /** The message as the rest of the agent writes a request down. */
  synchronized RequestContext context() {
    RequestContext known = context.get();
    if (known != null) return known;
    if (http() instanceof Http request) {
      known = new RequestContext(request.method, request.path, request.query, ServletQueryParameters.parse(request.query), request.headers);
      if (request.body.length > 0) known.observeBody(RequestBodySnapshot.of(request.body, request.headers.get("content-type")));
    } else {
      known = new RequestContext("", "tcp", "", Map.of(), Map.of());
    }
    known = known.sentFrom(address(), connection.client == null ? 0 : connection.client.getPort(), connection.port);
    context = new SoftReference<>(known);
    return known;
  }

  /**
   * A request of HTTP/1. Nothing is checked, because that is what the server does.
   */
  private record Http(String method, String path, String query, Map<String, String> headers, byte[] body) {
    /** By this a part of a form says that it is a file. */
    private static final byte[] FILE_NAME = "filename".getBytes(StandardCharsets.US_ASCII);

    /** Reads what {@code size} bytes say, or null when they speak something else. */
    static Http read(byte[] bytes, int size) {
      int end = 0;
      while (end < size && !(bytes[end] == '\n' && (end + 1 == size || bytes[end + 1] == '\n' || bytes[end + 1] == '\r'))) end++;
      String[] lines = new String(bytes, 0, end, StandardCharsets.ISO_8859_1).split("\n");
      if (lines[0].endsWith("\r")) lines[0] = lines[0].substring(0, lines[0].length() - 1);
      String[] first = lines[0].split(" ");
      if (first.length < 2 || first.length > 2 && !first[first.length - 1].startsWith("HTTP/1.")) return null;

      String target = lines[0].substring(first[0].length() + 1, first.length > 2 ? lines[0].lastIndexOf(' ') : lines[0].length());
      if (target.startsWith("http://") || target.startsWith("https://")) target = target.substring(Math.max(target.indexOf('/', 8), 0));
      int question = target.indexOf('?');
      String path = question < 0 ? target : target.substring(0, question);
      String query = question < 0 ? "" : target.substring(question + 1);

      var headers = new LinkedHashMap<String, String>();
      for (int i = 1; i < lines.length; i++) {
        int colon = lines[i].indexOf(':');
        if (colon < 1) continue;
        String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
        // A header that came more than once is one list.
        String between = name.equals("cookie") ? "; " : ", ";
        headers.merge(name, lines[i].substring(colon + 1).trim(), (known, next) -> known + between + next);
      }
      int from = end + 1;
      while (from < size && bytes[from] == '\r') from++;
      if (from < size && bytes[from] == '\n') from++;
      byte[] sent = from >= size ? new byte[0] : Arrays.copyOfRange(bytes, from, size);
      if (headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT).contains("chunked")) sent = joined(sent);
      if (headers.containsKey("content-encoding")) sent = Packed.open(sent, sent.length, MOST);
      if (headers.getOrDefault("content-type", "").startsWith(Grpc.TYPE)) sent = Grpc.unpacked(sent);
      return new Http(first[0], path, query, headers, sent);
    }

    /** Whether the client sent the body in another form than it has here. */
    boolean isPacked() {
      return headers.containsKey("transfer-encoding") || headers.containsKey("content-encoding");
    }

    private boolean isMultipart() {
      return headers.getOrDefault("content-type", "").startsWith("multipart/");
    }

    /** Whether something else than text stands between the texts in the body. We leave files that somebody uploads to others. */
    boolean isBinary() {
      return !isMultipart() && holdsOther();
    }

    boolean hasFile() {
      return isMultipart() ? holds(body, body.length, FILE_NAME) : holdsOther();
    }

    private boolean holdsOther() {
      for (byte each : body) if (each >= 0 && each < '\t') return true;
      return false;
    }

    /** The pieces of a body that came one by one, each after a line with its length. */
    private static byte[] joined(byte[] pieces) {
      var whole = new ByteArrayOutputStream();
      int at = 0;
      while (at < pieces.length) {
        int length = 0;
        for (int digit; at < pieces.length && (digit = Character.digit(pieces[at], 16)) >= 0; at++) length = Math.min(length * 16 + digit, MOST);
        while (at < pieces.length && pieces[at] != '\n') at++;
        at++;
        if (length == 0 || at >= pieces.length) break;
        length = Math.min(length, pieces.length - at);
        whole.write(pieces, at, length);
        at += length;
        while (at < pieces.length && (pieces[at] == '\r' || pieces[at] == '\n')) at++;
      }
      return whole.toByteArray();
    }
  }
}
