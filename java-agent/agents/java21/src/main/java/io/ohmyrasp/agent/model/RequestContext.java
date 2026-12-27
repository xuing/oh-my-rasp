package io.ohmyrasp.agent.model;

import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A request as far as the program has read it. How it came in stands from the beginning. Parameters and the body become
 * known when the program asks for them, and this object grows with them as long as the request is served.
 *
 * <p>Only the thread that serves the request adds to it. Any other may read it at the same time.
 */
public final class RequestContext {
  /** Things remembered of one request. What comes later counts as new, so that nobody can hide behind the first ones. */
  private static final int MOST_REMEMBERED = 1024;
  /** Where nobody is served. */
  private static final RequestContext NONE = new RequestContext("", "", "", Map.of(), Map.of());

  private final String method;
  private final String uri;
  private final String query;
  private final Map<String, String> headers;
  private final Client client;
  private final String dispatcherType;
  /** Whether this is a copy, for an event, of a request that had more to tell than its address. */
  private final boolean copiedWithBody;
  /** Copies remember the same things. */
  private final Set<Object> remembered;
  private volatile Read read;

  /** Who sent the request. Copies share it. */
  private static final class Client {
    final String address;
    final int port;
    final int ownPort;
    volatile Caller caller = Caller.NOT_KNOWN;

    Client(String address, int port, int ownPort) {
      this.address = orEmpty(address);
      this.port = port;
      this.ownPort = ownPort;
    }
  }

  /** What the program has read so far. It is replaced as a whole, so that nobody sees half of a change. */
  private static final class Read {
    final Map<String, List<String>> parameters;
    /** Whether some of the parameters came in the body. */
    final boolean isForm;
    /** One piece after the other, as the program read them. */
    final List<RequestBodySnapshot> body;
    private volatile Map<String, List<String>> all;

    Read(Map<String, List<String>> parameters, boolean isForm, List<RequestBodySnapshot> body) {
      this.parameters = parameters;
      this.isForm = isForm;
      this.body = body;
    }

    RequestBodySnapshot last() {
      return body.isEmpty() ? null : body.get(body.size() - 1);
    }

    /** The parameters, and the names and values in the last piece of the body, which most often is all of it. */
    Map<String, List<String>> all() {
      if (body.isEmpty()) return parameters;
      if (all == null) all = union(parameters, last().values().parameters());
      return all;
    }
  }

  public RequestContext(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers) {
    this(method, uri, query, parameters, headers, "");
  }

  /** @param body the text of a body that is known already */
  public RequestContext(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers, String body) {
    this(orEmpty(method), orEmpty(uri), orEmpty(query), lowerCased(headers), new Client("", 0, 0), null, false, ConcurrentHashMap.newKeySet(), null);
    String text = orEmpty(body);
    if (text.length() > RequestBody.MAX_UNITS) text = text.substring(0, RequestBody.MAX_UNITS);
    read = new Read(union(Map.of(), parameters == null ? Map.of() : parameters), false,
        text.isEmpty() ? List.of() : Pieces.NONE.and(RequestBodySnapshot.of(text, this.headers.get("content-type"))));
  }

  private RequestContext(String method, String uri, String query, Map<String, String> headers, Client client,
      String dispatcherType, boolean copiedWithBody, Set<Object> remembered, Read read) {
    this.method = method;
    this.uri = uri;
    this.query = query;
    this.headers = headers;
    this.client = client;
    this.dispatcherType = dispatcherType;
    this.copiedWithBody = copiedWithBody;
    this.remembered = remembered;
    this.read = read;
  }

  /** The request where there is none. */
  public static RequestContext empty() {
    return NONE;
  }

  /** This request, sent from {@code port} at {@code address} to {@code ownPort} of this machine. A port that nobody knows is 0. */
  public RequestContext sentFrom(String address, int port, int ownPort) {
    return new RequestContext(method, uri, query, headers, new Client(address, port, ownPort), dispatcherType, copiedWithBody, remembered, read);
  }

  /** This request, handed out as {@code type}: null when the server is too old to say. */
  public RequestContext withDispatcherType(String type) {
    return new RequestContext(method, uri, query, headers, client, type, copiedWithBody, remembered, read);
  }

  // How it came in.

  public String method() {
    return method;
  }

  /** The path as the client wrote it. */
  public String uri() {
    return uri;
  }

  public String query() {
    return query;
  }

  /** By their names in lower case, in the order in which they came. */
  public Map<String, String> headers() {
    return headers;
  }

  public Optional<String> header(String name) {
    return Optional.ofNullable(name == null ? null : headers.get(name.toLowerCase(Locale.ROOT)));
  }

  public String headerValue(String name) {
    return header(name).orElse("");
  }

  /** The other end of the connection, or "". What a header claims about it is not in here. */
  public String remoteAddr() {
    return client.address;
  }

  /** The port at the other end, or 0. */
  public int remotePort() {
    return client.port;
  }

  /** The port of this machine that the client asked, or 0. */
  public int ownPort() {
    return client.ownPort;
  }

  /** What the program's login last said of the client. Only the thread that serves the request can ask it. */
  public Caller caller() {
    return client.caller;
  }

  public void setCaller(Caller caller) {
    // All threads that serve nobody have the same one.
    if (active()) client.caller = caller;
  }

  /** {@code REQUEST}, or {@code ASYNC} and the like when a server hands out a request once more, or null when nobody knows. */
  public String dispatcherType() {
    return dispatcherType;
  }

  public boolean active() {
    return !method.isBlank() || !uri.isBlank();
  }

  // What the program read.

  /** The parameters that the program has asked for, and those in the address. */
  public Map<String, List<String>> parameters() {
    return read.parameters;
  }

  /** The parameters, and the names and values in the body, a document taken apart. */
  public Map<String, List<String>> inputParameters() {
    return read.all();
  }

  /** The body as the program read it last, or "". That is all of it, unless the program works on it while it reads it. */
  public String body() {
    RequestBodySnapshot body = read.last();
    return body == null ? "" : body.text();
  }

  /** The body as far as the program has read it, piece by piece. */
  public List<RequestBodySnapshot> bodyPieces() {
    return read.body;
  }

  /** The program got these parameters. @return whether there is something new in them */
  public boolean learn(Map<String, List<String>> parameters) {
    Read before = read;
    Map<String, List<String>> after = union(before.parameters, parameters);
    if (after == before.parameters) return false;
    read = new Read(after, true, before.body);
    return true;
  }

  /** The program has read {@code piece} of the body, or all of it from the beginning. */
  public void observeBody(RequestBodySnapshot piece) {
    Read before = read;
    Pieces known = piece.goesOn() && before.body instanceof Pieces pieces ? pieces : Pieces.NONE;
    read = new Read(before.parameters, before.isForm, known.and(piece));
  }

  /** Pieces one after the other. One that comes behind them goes into the same room, so thousands of small ones take no longer than a large one. */
  private static final class Pieces extends AbstractList<RequestBodySnapshot> {
    private static final Pieces NONE = new Pieces(new RequestBodySnapshot[0], 0);

    private final RequestBodySnapshot[] room;
    private final int size;

    private Pieces(RequestBodySnapshot[] room, int size) {
      this.room = room;
      this.size = size;
    }

    Pieces and(RequestBodySnapshot piece) {
      boolean isFree = size < room.length && room[size] == null;
      RequestBodySnapshot[] larger = isFree ? room : Arrays.copyOf(Arrays.copyOf(room, size), 2 * size + 1);
      larger[size] = piece;
      return new Pieces(larger, size + 1);
    }

    @Override
    public RequestBodySnapshot get(int index) {
      if (index < 0 || index >= size) throw new IndexOutOfBoundsException(index + " of " + size);
      return room[index];
    }

    @Override
    public int size() {
      return size;
    }
  }

  /** Whether {@code something} comes up for the first time in this request. Without a request everything is new. */
  public boolean isNew(Object something) {
    if (!active()) return true;
    return remembered.size() >= MOST_REMEMBERED ? !remembered.contains(something) : remembered.add(something);
  }

  // What an event may show.

  /** Whether an event must not show the parameters as they are, because some of them came in the body. */
  public boolean bodyDerived() {
    return copiedWithBody || read.isForm || !read.body.isEmpty();
  }

  /** A copy that shows other parts instead, and no body. */
  public RequestContext rewritten(String query, Map<String, List<String>> parameters, Map<String, String> headers) {
    return new RequestContext(method, uri, orEmpty(query), lowerCased(headers), client, dispatcherType, bodyDerived(),
        remembered, new Read(union(Map.of(), parameters), false, List.of()));
  }

  public RequestContext withoutBody() {
    return rewritten(query, read.parameters, headers);
  }

  /** A copy without the parameters too. */
  public RequestContext publicEnvelope() {
    return rewritten(query, Map.of(), headers);
  }

  private static String orEmpty(String text) {
    return text == null ? "" : text;
  }

  private static Map<String, String> lowerCased(Map<String, String> headers) {
    if (headers == null || headers.isEmpty()) return Map.of();
    var copy = new LinkedHashMap<String, String>();
    for (Map.Entry<String, String> header : headers.entrySet()) copy.putIfAbsent(header.getKey().toLowerCase(Locale.ROOT), orEmpty(header.getValue()));
    return Collections.unmodifiableMap(copy);
  }

  /** Both together, each value once. When {@code more} says nothing new, it is {@code known} itself. */
  private static Map<String, List<String>> union(Map<String, List<String>> known, Map<String, ? extends Collection<String>> more) {
    Map<String, List<String>> both = null;
    for (Map.Entry<String, ? extends Collection<String>> each : more.entrySet()) {
      List<String> before = known.get(each.getKey());
      var values = new LinkedHashSet<String>(before == null ? List.of() : before);
      for (String value : each.getValue()) if (value != null) values.add(value);
      if (before != null && values.size() == before.size()) continue;
      if (both == null) both = new LinkedHashMap<>(known);
      both.put(each.getKey(), Collections.unmodifiableList(new ArrayList<>(values)));
    }
    return both == null ? known : Collections.unmodifiableMap(both);
  }
}
