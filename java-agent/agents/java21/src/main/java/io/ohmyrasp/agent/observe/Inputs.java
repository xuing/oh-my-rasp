package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The request this thread serves, each fact worked out when somebody asks for it. A program reads it bit by bit, and may work
 * on the first ones before it reads the next. So what is new is added to what is there.
 */
final class Inputs extends Sent {
  /** The last request this thread asked for. */
  private static final ThreadLocal<Inputs> LAST = new ThreadLocal<>();

  private final RequestContext context;
  /** What the program found when it decrypted something in the request. */
  private final List<String> opened = new ArrayList<>();
  // What was taken apart by now.
  private Map<String, List<String>> parameters;
  private RequestBodySnapshot body;
  private int answers;
  private int openedBefore;
  /** Set while something is added to what is there. When that fails, everything is taken apart again. */
  private boolean isBroken;

  private Inputs(RequestContext context) {
    this.context = context;
  }

  static Inputs of(RequestContext context) {
    Inputs last = LAST.get();
    if (last == null || last.context != context) LAST.set(last = new Inputs(context));
    return last;
  }

  /** Another thread may unpack it later, and only knows what came in over the connection. */
  @Override
  void brings(Path directory) {
    super.brings(directory);
    if (Arrivals.served(ServedRequest.object()) instanceof Arrival message) message.brings(directory);
  }

  /** The same for what is in it. */
  @Override
  void unpacks(String file) {
    if (Arrivals.served(ServedRequest.object()) instanceof Arrival message) message.unpacks(file);
  }

  /** Another thread may have loaded it, while this one waited. */
  @Override
  boolean brought(Path file) {
    return super.brought(file) || Arrivals.served(ServedRequest.object()) instanceof Arrival message && message.brought(file);
  }

  /** The request is answered. What it said can take a lot of room, and nobody needs it any more. */
  static void forget() {
    LAST.remove();
  }

  /** Everything a client can write in a request, each text in every form in which the program may take it up. The most telling place comes first. */
  @Override
  Written read() {
    var written = new Written();
    parameters = context.parameters();
    body = null;
    answers = 0;
    openedBefore = 0;
    addParameters(written, parameters);
    addHead(written, context, asked("request_uri", context.uri()), asked("query_string", context.query()));
    return written;
  }

  @Override
  public Index index() {
    if (isBroken) changed();
    isBroken = true;
    Written written = written();
    Map<String, List<String>> before = parameters;
    parameters = context.parameters();
    for (Map.Entry<String, List<String>> each : parameters.entrySet()) if (before.get(each.getKey()) != each.getValue()) written.addParameter(each.getKey(), each.getValue());
    List<RequestBodySnapshot> pieces = context.bodyPieces();
    for (int i = body == null ? 0 : pieces.indexOf(body) + 1; i < pieces.size(); i++) addBody(written, body = pieces.get(i), context.headers().get("content-type"));
    if (answers != Answers.size()) Answers.addTo(written, context);
    answers = Answers.size();
    while (openedBefore < opened.size()) written.add("decrypted", opened.get(openedBefore++));
    Index index = written.all();
    isBroken = false;
    return index;
  }

  @Override
  void opened(String text) {
    opened.add(text);
  }

  @Override
  boolean holds(byte[] bytes) {
    String text = new String(bytes, StandardCharsets.ISO_8859_1);
    for (RequestBodySnapshot piece : context.bodyPieces()) if (!piece.isText() && piece.text().contains(text)) return true;
    return false;
  }

  /** What the client asked for, when another thread takes the request up again under an address that the program chose. */
  private String asked(String what, String known) {
    String type = context.dispatcherType();
    if (type == null || type.equals("REQUEST") || type.equals("INCLUDE")) return known;
    return attribute("servlet." + type.toLowerCase(Locale.ROOT) + '.' + what) instanceof String asked ? asked : known;
  }

  private static Object attribute(String name) {
    Object request = ServedRequest.object();
    Object value = Ask.with(request, "getAttribute", "jakarta." + name);
    return value != null ? value : Ask.with(request, "getAttribute", "javax." + name);
  }

  @Override
  public Caller caller() {
    if (isForged(context.method(), context.headers())) return Caller.STRANGER;
    if (ServedRequest.is(context)) {
      context.setCaller(Login.caller(ServedRequest.object()));
      Arrivals.known(ServedRequest.object(), context.caller());
    }
    // A thread that helps may still know somebody for whom it worked before.
    return orBySecret(believed(context.caller() != Caller.NOT_KNOWN ? context.caller() : Login.caller(null)));
  }

  @Override
  Set<?> credentials() {
    return credentials(context.headers());
  }

  @Override
  public boolean isCut() {
    List<RequestBodySnapshot> pieces = context.bodyPieces();
    return !pieces.isEmpty() && pieces.get(pieces.size() - 1).isCut();
  }

  @Override
  public int port() {
    return context.ownPort();
  }

  @Override
  public Cause cause() {
    return cause(context.headers());
  }

  @Override
  public From from() {
    if (OwnConnections.has(context.remoteAddr(), context.remotePort(), port())) return From.HERE;
    return from(context.remoteAddr(), context.headers());
  }
}
